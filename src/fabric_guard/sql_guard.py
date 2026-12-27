"""Deterministic SQL safety guard, cost-cap rewriter, and PII masking engine."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .models import TableAsset
from .policy import PolicyConfig


@dataclass
class SqlCheckResult:
    allowed: bool
    risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL
    original_sql: str
    rewritten_sql: str
    referenced_tables: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    pii_columns_detected: List[str] = field(default_factory=list)
    enforced_limit: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def strip_sql_comments_preserve_strings(sql: str) -> str:
    """Remove -- and /* */ comments while keeping string literals intact."""
    out: List[str] = []
    i = 0
    n = len(sql)
    in_single = False
    in_double = False

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_single:
            out.append(ch)
            if ch == "'" and nxt == "'":
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            out.append(ch)
            if ch == '"' and nxt == '"':
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue

        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue

        if ch == "-" and nxt == "-":
            i += 2
            while i < n and sql[i] not in ("\n", "\r"):
                i += 1
            out.append(" ")
            continue

        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            i += 2
            out.append(" ")
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _mask_string_literals(sql: str) -> str:
    """Replace single-quoted string contents with empty quotes for safe keyword scanning."""
    return re.sub(r"'(?:''|[^'])*'", "''", sql)


def _normalize_ident(raw: str) -> str:
    cleaned = raw.strip().strip("[]\"`")
    return cleaned.lower()


def extract_referenced_tables(clean_sql: str) -> List[str]:
    """Extract table references following FROM or JOIN clauses (excluding CTE names)."""
    no_strings = _mask_string_literals(clean_sql)
    cte_names = {
        _normalize_ident(m.group(1))
        for m in re.finditer(r"(?:\bWITH\b|,)\s*([A-Za-z_][\w]*)\s+AS\s*\(", no_strings, re.IGNORECASE)
    }

    pattern = re.compile(
        r"\b(?:FROM|JOIN)\s+((?:\[[^\]]+\]|\"[^\"]+\"|[A-Za-z_][\w]*)(?:\s*\.\s*(?:\[[^\]]+\]|\"[^\"]+\"|[A-Za-z_][\w]*))?)",
        re.IGNORECASE,
    )
    found: List[str] = []
    seen = set()

    def _add_ref(raw_ref: str) -> None:
        cleaned = re.sub(r"\s*\.\s*", ".", raw_ref)
        parts = [_normalize_ident(p) for p in cleaned.split(".")]
        norm = ".".join(parts)
        if norm in cte_names or norm in ("(", "select", ""):
            return
        if norm not in seen:
            seen.add(norm)
            found.append(norm)

    for match in pattern.finditer(no_strings):
        _add_ref(match.group(1))

    # Also capture comma-joined tables inside FROM clauses (e.g., FROM a t1, schema.b t2)
    from_clause_pattern = re.compile(
        r"\bFROM\s+(.+?)(?=\bWHERE\b|\bGROUP\s+BY\b|\bORDER\s+BY\b|\bHAVING\b|\bLIMIT\b|\bUNION\b|\bINTERSECT\b|\bEXCEPT\b|\)|$)",
        re.IGNORECASE | re.DOTALL,
    )
    table_head_re = re.compile(
        r"^\s*((?:\[[^\]]+\]|\"[^\"]+\"|[A-Za-z_][\w]*)(?:\s*\.\s*(?:\[[^\]]+\]|\"[^\"]+\"|[A-Za-z_][\w]*))?)"
    )
    for fm in from_clause_pattern.finditer(no_strings):
        clause = fm.group(1)
        depth = 0
        start = 0
        segments: List[str] = []
        for idx, ch in enumerate(clause):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                segments.append(clause[start:idx])
                start = idx + 1
        segments.append(clause[start:])
        for seg in segments[1:]:
            hm = table_head_re.match(seg)
            if hm:
                _add_ref(hm.group(1))

    return found


def detect_cartesian_join(clean_sql: str) -> Optional[str]:
    """Detect explicit CROSS JOIN, comma-joins in FROM, or JOIN missing ON/USING."""
    no_strings = _mask_string_literals(clean_sql)

    if re.search(r"\bCROSS\s+JOIN\b", no_strings, re.IGNORECASE):
        return "Explicit CROSS JOIN detected (high risk of row explosion / CU exhaustion)."

    if re.search(r"\bNATURAL\s+JOIN\b", no_strings, re.IGNORECASE):
        return "NATURAL JOIN detected (implicit join keys risk silent row explosion)."

    # Check comma-separated FROM tables: FROM tbl1 [alias], tbl2
    from_clause_pattern = re.compile(
        r"\bFROM\s+(.+?)(?=\bWHERE\b|\bGROUP\s+BY\b|\bORDER\s+BY\b|\bHAVING\b|\bLIMIT\b|\bUNION\b|\bINTERSECT\b|\bEXCEPT\b|\)|$)",
        re.IGNORECASE | re.DOTALL,
    )
    for m in from_clause_pattern.finditer(no_strings):
        clause = m.group(1)
        # Ignore commas inside nested parentheses (e.g., subqueries / function args)
        depth = 0
        top_level_commas = 0
        for ch in clause:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                top_level_commas += 1
        if top_level_commas > 0:
            return "Comma-separated tables in FROM clause detected (implicit Cartesian join risk; use explicit JOIN ... ON)."

    # Check explicit JOINs missing ON / USING
    join_matches = list(re.finditer(r"\b(?:INNER|LEFT|RIGHT|FULL)?\s*(?:OUTER\s+)?JOIN\b", no_strings, re.IGNORECASE))
    if join_matches:
        on_using_count = len(re.findall(r"\b(?:ON|USING)\b", no_strings, re.IGNORECASE))
        if on_using_count < len(join_matches):
            return "JOIN clause missing an explicit ON/USING predicate (Cartesian product risk)."

    return None


def _has_multiple_statements(clean_sql: str) -> bool:
    no_strings = _mask_string_literals(clean_sql).strip()
    if no_strings.endswith(";"):
        no_strings = no_strings[:-1].strip()
    return ";" in no_strings


def _apply_row_limit(
    clean_sql: str,
    max_rows: int,
    default_limit: int,
    dialect: str = "sqlite",
) -> Tuple[str, int, Optional[str]]:
    """Enforce LIMIT (SQLite/Spark/ANSI) or TOP (T-SQL/Fabric SQL Endpoint)."""
    stripped = clean_sql.strip().rstrip(";").strip()
    warning: Optional[str] = None

    if dialect == "tsql":
        top_match = re.search(r"\bSELECT\s+(DISTINCT\s+)?TOP\s*\(?\s*(\d+)\s*\)?", stripped, re.IGNORECASE)
        if top_match:
            requested = int(top_match.group(2))
            if requested > max_rows:
                distinct_part = top_match.group(1) or ""
                rewritten = (
                    stripped[: top_match.start()]
                    + f"SELECT {distinct_part}TOP ({max_rows})"
                    + stripped[top_match.end() :]
                )
                return rewritten, max_rows, f"Requested TOP ({requested}) exceeded policy cap; clamped to {max_rows}."
            return stripped, requested, None

        # Convert trailing LIMIT N if caller wrote ANSI SQL for T-SQL
        lim_match = re.search(r"\bLIMIT\s+(\d+)\s*$", stripped, re.IGNORECASE)
        effective = default_limit
        base = stripped
        if lim_match:
            requested = int(lim_match.group(1))
            effective = min(requested, max_rows)
            if requested > max_rows:
                warning = f"Requested LIMIT {requested} exceeded policy cap; clamped to {max_rows}."
            base = stripped[: lim_match.start()].rstrip()
        else:
            warning = f"No row cap specified; enforced TOP ({effective})."

        rewritten = re.sub(
            r"\bSELECT\s+(DISTINCT\s+)?",
            lambda m: f"SELECT {m.group(1) or ''}TOP ({effective}) ",
            base,
            count=1,
            flags=re.IGNORECASE,
        )
        return rewritten, effective, warning

    # Default ANSI / SQLite / Spark dialect
    lim_match = re.search(r"\bLIMIT\s+(\d+)(\s+OFFSET\s+\d+)?\s*$", stripped, re.IGNORECASE)
    if lim_match:
        requested = int(lim_match.group(1))
        offset_part = lim_match.group(2) or ""
        if requested > max_rows:
            rewritten = stripped[: lim_match.start()] + f"LIMIT {max_rows}{offset_part}"
            return rewritten, max_rows, f"Requested LIMIT {requested} exceeded policy cap; clamped to {max_rows}."
        return stripped, requested, None

    rewritten = f"{stripped} LIMIT {default_limit}"
    return rewritten, default_limit, f"No LIMIT specified; appended LIMIT {default_limit}."


class SqlGuard:
    """Validates and rewrites SQL according to governance, cost, and PII policy."""

    def __init__(self, policy: PolicyConfig, catalog_tables: Sequence[TableAsset]) -> None:
        self.policy = policy
        self._table_lookup: Dict[str, TableAsset] = {}
        for t in catalog_tables:
            self._table_lookup[t.fq_name.lower()] = t
            self._table_lookup[t.name.lower()] = t

    def validate(self, sql: str, dialect: str = "sqlite") -> SqlCheckResult:
        sql_cfg = self.policy.sql_guard
        reasons: List[str] = []
        warnings: List[str] = []

        if not sql or not sql.strip():
            return SqlCheckResult(
                allowed=False,
                risk_level="HIGH",
                original_sql=sql,
                rewritten_sql="",
                reasons=["Empty SQL query is not permitted."],
            )

        clean_sql = strip_sql_comments_preserve_strings(sql).strip()
        if not clean_sql:
            return SqlCheckResult(
                allowed=False,
                risk_level="HIGH",
                original_sql=sql,
                rewritten_sql="",
                reasons=["Query contains only comments."],
            )

        if _has_multiple_statements(clean_sql):
            reasons.append("Multiple SQL statements (semicolon-separated) are strictly forbidden.")

        no_strings = _mask_string_literals(clean_sql)

        if sql_cfg.get("read_only", True):
            if not re.match(r"^\s*(?:SELECT|WITH)\b", no_strings, re.IGNORECASE):
                reasons.append("Only read-only SELECT / WITH queries are allowed.")

            if re.search(r"\bSELECT\b.+\bINTO\b", no_strings, re.IGNORECASE | re.DOTALL):
                reasons.append("SELECT ... INTO (table creation side effect) is blocked.")

            for kw in sql_cfg.get("blocked_keywords", []):
                if re.search(rf"\b{re.escape(kw)}\b", no_strings, re.IGNORECASE):
                    reasons.append(f"Blocked SQL operation keyword detected: {kw.upper()}.")

        if sql_cfg.get("block_cartesian_joins", True):
            cart_reason = detect_cartesian_join(clean_sql)
            if cart_reason:
                reasons.append(cart_reason)

        referenced = extract_referenced_tables(clean_sql)
        allowed_schemas = {s.lower() for s in sql_cfg.get("allowed_schemas", [])}
        blocked_tables = {t.lower() for t in sql_cfg.get("blocked_tables", [])}

        pii_columns_detected: List[str] = []
        has_select_star = bool(re.search(r"\bSELECT\s+(?:DISTINCT\s+)?(?:TOP\s*\(?\s*\d+\s*\)?\s+)?(?:\w+\.)?\*", no_strings, re.IGNORECASE))
        has_where = bool(re.search(r"\bWHERE\b", no_strings, re.IGNORECASE))
        has_aggregate = bool(re.search(r"\b(?:GROUP\s+BY|COUNT\s*\(|SUM\s*\(|AVG\s*\(|MIN\s*\(|MAX\s*\()", no_strings, re.IGNORECASE))

        max_star_rows = int(sql_cfg.get("block_select_star_above_rows", 50000))
        max_unfiltered_rows = int(sql_cfg.get("block_unfiltered_scan_above_rows", 500000))

        for ref in referenced:
            parts = ref.split(".")
            tbl_only = parts[-1]
            schema_only = parts[0] if len(parts) == 2 else None

            if ref in blocked_tables or tbl_only in blocked_tables:
                reasons.append(f"Access to restricted table '{ref}' is blocked by governance policy.")

            if schema_only and allowed_schemas and schema_only not in allowed_schemas:
                reasons.append(
                    f"Schema '{schema_only}' is outside allowed_schemas ({sorted(allowed_schemas)})."
                )

            asset = self._table_lookup.get(ref) or self._table_lookup.get(tbl_only)
            if asset:
                if asset.asset_type == "view" and asset.row_count >= int(
                    self.policy.finops.get("runaway_view_row_threshold", 50_000_000)
                ):
                    reasons.append(
                        f"View '{asset.fq_name}' is flagged as a runaway/Cartesian view ({asset.row_count:,} rows); direct agent queries are blocked until remediated."
                    )

                if has_select_star and asset.row_count > max_star_rows:
                    reasons.append(
                        f"SELECT * is blocked on '{asset.fq_name}' ({asset.row_count:,} rows > {max_star_rows:,} cap); explicitly project only needed columns."
                    )

                if not has_where and not has_aggregate and asset.row_count > max_unfiltered_rows:
                    reasons.append(
                        f"Unfiltered scan on large table '{asset.fq_name}' ({asset.row_count:,} rows > {max_unfiltered_rows:,} cap); add a WHERE filter or GROUP BY aggregation."
                    )

                for col in asset.columns:
                    if col.is_pii or self.policy.is_pii_column(col.name):
                        tag = f"{asset.fq_name}.{col.name}"
                        if tag not in pii_columns_detected:
                            pii_columns_detected.append(tag)

        max_rows = int(sql_cfg.get("max_rows", 250))
        default_limit = int(sql_cfg.get("default_limit", 100))
        rewritten_sql, effective_limit, lim_warning = _apply_row_limit(
            clean_sql, max_rows=max_rows, default_limit=default_limit, dialect=dialect
        )
        if lim_warning:
            warnings.append(lim_warning)

        if pii_columns_detected:
            pii_mode = self.policy.pii_protection.get("mode", "mask")
            if pii_mode == "block":
                reasons.append(
                    f"Query touches PII-classified columns ({', '.join(pii_columns_detected)}) and policy pii_protection.mode='block'."
                )
            else:
                warnings.append(
                    f"PII columns present on referenced tables ({len(pii_columns_detected)} columns); output masking will be enforced."
                )

        allowed = len(reasons) == 0
        if not allowed:
            if any("Blocked SQL operation" in r or "Multiple SQL" in r or "restricted table" in r or "runaway" in r for r in reasons):
                risk_level = "CRITICAL"
            else:
                risk_level = "HIGH"
        elif warnings:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return SqlCheckResult(
            allowed=allowed,
            risk_level=risk_level,
            original_sql=sql,
            rewritten_sql=rewritten_sql if allowed else "",
            referenced_tables=referenced,
            reasons=reasons,
            warnings=warnings,
            pii_columns_detected=pii_columns_detected,
            enforced_limit=effective_limit if allowed else None,
        )

    def mask_rows(
        self,
        columns: Sequence[str],
        rows: Sequence[Sequence[Any]],
        referenced_tables: Sequence[str] = (),
    ) -> Tuple[List[Dict[str, Any]], List[str]]:
        """Apply deterministic PII masking to query result rows."""
        placeholder = str(self.policy.pii_protection.get("mask_placeholder", "[REDACTED_PII]"))
        catalog_pii_cols = set()
        for ref in referenced_tables:
            asset = self._table_lookup.get(ref.lower()) or self._table_lookup.get(ref.split(".")[-1].lower())
            if asset:
                for c in asset.columns:
                    if c.is_pii:
                        catalog_pii_cols.add(c.name.lower())

        masked_cols: List[str] = []
        col_modes: List[Optional[str]] = []
        for col in columns:
            c_low = col.lower()
            if c_low in catalog_pii_cols or self.policy.is_pii_column(col):
                masked_cols.append(col)
                if self.policy.is_partial_mask_column(col):
                    col_modes.append("partial")
                else:
                    col_modes.append("full")
            else:
                col_modes.append(None)

        out_rows: List[Dict[str, Any]] = []
        for row in rows:
            rec: Dict[str, Any] = {}
            for col, val, mode in zip(columns, row, col_modes):
                if mode is None or val is None:
                    rec[col] = val
                elif mode == "partial":
                    rec[col] = _partial_mask_value(col, str(val), placeholder)
                else:
                    rec[col] = placeholder
            out_rows.append(rec)

        return out_rows, masked_cols


def _partial_mask_value(col_name: str, value: str, fallback: str) -> str:
    low = col_name.lower()
    if "email" in low and "@" in value:
        local, domain = value.split("@", 1)
        prefix = local[0] if local else "*"
        return f"{prefix}***@{domain}"
    if "phone" in low or "mobile" in low:
        digits = re.sub(r"\D", "", value)
        if len(digits) >= 4:
            return f"***-***-{digits[-4:]}"
        return fallback
    return fallback
