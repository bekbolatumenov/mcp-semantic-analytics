"""Defense-in-depth read-only SQL validator and allowlist enforcer."""

from __future__ import annotations

from dataclasses import dataclass
import re


class SqlGuardError(ValueError):
    """Raised when a SQL statement violates read-only or allowlist policies."""


@dataclass(frozen=True)
class ValidatedQuery:
    sql: str
    is_explain: bool
    referenced_tables: tuple[str, ...]


FORBIDDEN_KEYWORDS = {
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "REPLACE",
    "GRANT",
    "REVOKE",
    "COPY",
    "ATTACH",
    "DETACH",
    "EXPORT",
    "IMPORT",
    "PRAGMA",
    "CALL",
    "LOAD",
    "INSTALL",
    "INTO",
    "VACUUM",
    "SET",
    "RESET",
    "USE",
    "EXECUTE",
    "PREPARE",
}

FORBIDDEN_FUNCTIONS = {
    "READ_CSV",
    "READ_CSV_AUTO",
    "READ_PARQUET",
    "READ_JSON",
    "READ_JSON_AUTO",
    "READ_NDJSON",
    "READ_TEXT",
    "READ_BLOB",
    "GLOB",
    "HTTP_GET",
    "SQLITE_SCAN",
    "POSTGRES_SCAN",
    "DUCKDB_TABLES",
    "DUCKDB_COLUMNS",
    "DUCKDB_VIEWS",
    "DUCKDB_SETTINGS",
}

_IDENT_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.$")


def _strip_literals_and_comments(sql: str) -> str:
    """Return SQL with string literals replaced by `'_'` and comments stripped.

    Scans character-by-character so `--` or `/* */` inside strings are preserved safely
    and comments outside strings cannot disguise forbidden keywords or semicolons.
    """
    out: list[str] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]

        # Single-line comment --
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] not in ("\n", "\r"):
                i += 1
            out.append(" ")
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise SqlGuardError("Unterminated block comment in SQL")
            i = end + 2
            out.append(" ")
            continue

        # Single-quoted string literal ('...' with '' escapes)
        if ch == "'":
            i += 1
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise SqlGuardError("Unterminated string literal in SQL")
            out.append(" '_' ")
            continue

        # Double-quoted identifier ("...")
        if ch == '"':
            start = i
            i += 1
            closed = False
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise SqlGuardError("Unterminated quoted identifier in SQL")
            out.append(sql[start:i])
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _extract_cte_names(stripped_sql: str) -> set[str]:
    """Collect CTE names declared via `WITH [RECURSIVE] name AS (...)`."""
    cte_names: set[str] = set()
    for match in re.finditer(r"(?:\bWITH(?:\s+RECURSIVE)?|,)\s*([A-Za-z_][A-Za-z0-9_]*)\s+AS\s*\(", stripped_sql, flags=re.IGNORECASE):
        cte_names.add(match.group(1).lower())
    return cte_names


def _extract_table_refs(stripped_sql: str) -> list[str]:
    """Extract table references immediately following FROM or JOIN (excluding subqueries & CTEs)."""
    cte_names = _extract_cte_names(stripped_sql)
    refs: list[str] = []
    # Match FROM <table_name> or JOIN <table_name> when not starting a subquery "("
    for match in re.finditer(r"\b(?:FROM|JOIN)\s+(?!\()(\"[^\"]+\"(?:\.\"[^\"]+\")?|[A-Za-z_][A-Za-z0-9_$.]*)", stripped_sql, flags=re.IGNORECASE):
        raw_ref = match.group(1).replace('"', "").strip()
        # Skip trailing function calls like FROM range(10)
        after_idx = match.end()
        if after_idx < len(stripped_sql) and stripped_sql[after_idx:].lstrip().startswith("("):
            raise SqlGuardError(f"Table-valued function calls are forbidden in read-only queries: {raw_ref}")
        norm = raw_ref.lower()
        if norm in cte_names:
            continue
        refs.append(norm)
    return refs


def validate_sql(sql: str, allowed_tables: set[str] | frozenset[str]) -> ValidatedQuery:
    """Validate that `sql` is a single read-only query touching only `allowed_tables`."""
    if not sql or not sql.strip():
        raise SqlGuardError("SQL query cannot be empty")

    # Strip trailing semicolon ONLY if nothing follows it (after stripping comments/whitespace)
    raw_stripped_all = _strip_literals_and_comments(sql).strip()
    if raw_stripped_all.endswith(";"):
        # Trim the final semicolon cleanly from raw sql as well
        raw_trimmed = sql.rstrip()
        if raw_trimmed.endswith(";"):
            sql_clean = raw_trimmed[:-1].strip()
        else:
            sql_clean = sql.strip()
        stripped = _strip_literals_and_comments(sql_clean).strip()
    else:
        sql_clean = sql.strip()
        stripped = raw_stripped_all

    if not stripped:
        raise SqlGuardError("SQL query contains no executable statement")

    if ";" in stripped:
        raise SqlGuardError("Multiple SQL statements (semicolons) are not allowed")

    tokens_upper = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", stripped.upper())
    if not tokens_upper:
        raise SqlGuardError("Unable to parse SQL statement")

    first = tokens_upper[0]
    is_explain = False
    body_stripped = stripped

    if first == "EXPLAIN":
        is_explain = True
        # Strip leading EXPLAIN [ANALYZE] [(opts...)]
        m = re.match(r"^\s*EXPLAIN(?:\s+ANALYZE)?(?:\s*\([^)]*\))?\s+(.*)$", stripped, flags=re.IGNORECASE | re.DOTALL)
        if not m:
            raise SqlGuardError("Malformed EXPLAIN statement")
        body_stripped = m.group(1).strip()
        body_tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", body_stripped.upper())
        if not body_tokens or body_tokens[0] not in {"SELECT", "WITH"}:
            raise SqlGuardError("EXPLAIN is only permitted on SELECT or WITH statements")
    elif first not in {"SELECT", "WITH"}:
        raise SqlGuardError(f"Only SELECT, WITH, or EXPLAIN SELECT queries are permitted (got {first})")

    # Check forbidden DML/DDL/IO keywords across the body
    body_words = set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", body_stripped.upper()))
    bad_kw = sorted(body_words & FORBIDDEN_KEYWORDS)
    if bad_kw:
        raise SqlGuardError(f"Forbidden SQL keyword(s) detected: {', '.join(bad_kw)}")

    # Check forbidden DuckDB file/metadata scan functions
    func_calls = {m.group(1).upper() for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", stripped)}
    bad_fn = sorted(func_calls & FORBIDDEN_FUNCTIONS)
    if bad_fn:
        raise SqlGuardError(f"Forbidden function(s) detected: {', '.join(bad_fn)}")

    # Enforce strict table allowlist
    normalized_allow = {t.lower() for t in allowed_tables}
    referenced = _extract_table_refs(body_stripped)
    if not referenced:
        raise SqlGuardError("Query must explicitly reference at least one allowlisted table")

    disallowed = [t for t in referenced if t not in normalized_allow]
    if disallowed:
        raise SqlGuardError(f"Table(s) not in governed allowlist: {', '.join(disallowed)}")

    return ValidatedQuery(sql=sql_clean, is_explain=is_explain, referenced_tables=tuple(dict.fromkeys(referenced)))
