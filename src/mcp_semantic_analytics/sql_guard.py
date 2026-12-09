"""Defense-in-depth read-only SQL validator and allowlist enforcer."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import threading

import duckdb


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
    "PIVOT",
    "UNPIVOT",
    "SHOW",
    "DESCRIBE",
    "SUMMARIZE",
    "CHECKPOINT",
    "MACRO",
    "TABLE",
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


_CLAUSE_END_KEYWORDS = {
    "WHERE",
    "GROUP",
    "HAVING",
    "ORDER",
    "LIMIT",
    "OFFSET",
    "FETCH",
    "QUALIFY",
    "WINDOW",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "ON",
    "USING",
    "SET",
    "VALUES",
    "FOR",
    "RETURNING",
}

_JOIN_MODIFIERS = {
    "INNER",
    "LEFT",
    "RIGHT",
    "FULL",
    "CROSS",
    "NATURAL",
    "OUTER",
    "SEMI",
    "ANTI",
    "ASOF",
    "POSITIONAL",
    "JOIN",
}


def _tokenize_stripped_sql(stripped_sql: str) -> list[tuple[str, str]]:
    """Tokenize comment/string-stripped SQL into atomic tokens for FROM/JOIN scanning."""
    tokens: list[tuple[str, str]] = []
    n = len(stripped_sql)
    i = 0
    while i < n:
        ch = stripped_sql[i]
        if ch.isspace():
            i += 1
            continue
        if stripped_sql.startswith("'_' ", i) or (ch == "'" and stripped_sql[i : i + 3] == "'_'"):
            tokens.append(("LIT", "'_'"))
            i += 3
            continue
        if ch == "'":
            # Defensive catch in case any literal survived
            tokens.append(("LIT", "'_'"))
            i += 1
            continue
        if ch == '"':
            j = i + 1
            buf: list[str] = []
            while j < n:
                if stripped_sql[j] == '"':
                    if j + 1 < n and stripped_sql[j + 1] == '"':
                        buf.append('"')
                        j += 2
                        continue
                    j += 1
                    break
                buf.append(stripped_sql[j])
                j += 1
            tokens.append(("QIDENT", "".join(buf)))
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (stripped_sql[j].isalnum() or stripped_sql[j] in {"_", "$"}):
                j += 1
            tokens.append(("WORD", stripped_sql[i:j]))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (stripped_sql[j].isalnum() or stripped_sql[j] == "."):
                j += 1
            tokens.append(("NUM", stripped_sql[i:j]))
            i = j
            continue
        tokens.append(("PUNCT", ch))
        i += 1
    return tokens


def _read_table_ident(tokens: list[tuple[str, str]], idx: int) -> tuple[str, int] | None:
    """Parse an optionally schema-qualified table identifier (e.g. `marts.dim` or `\"marts\".\"dim\"`)."""
    if idx >= len(tokens):
        return None
    kind, val = tokens[idx]
    if kind not in {"WORD", "QIDENT"}:
        return None
    parts = [val]
    i = idx + 1
    while i + 1 < len(tokens) and tokens[i] == ("PUNCT", ".") and tokens[i + 1][0] in {"WORD", "QIDENT"}:
        parts.append(tokens[i + 1][1])
        i += 2
    return ".".join(parts), i


def _extract_table_refs(stripped_sql: str) -> list[str]:
    """Extract all table references from FROM, JOIN, and comma-join clauses across queries/subqueries."""
    cte_names = _extract_cte_names(stripped_sql)
    tokens = _tokenize_stripped_sql(stripped_sql)
    refs: list[str] = []
    # Stack frames track whether the current parenthesized scope can introduce FROM/JOIN clauses
    # and whether we are actively scanning a comma-separated FROM/JOIN table list.
    stack: list[dict[str, bool]] = [{"is_query": True, "in_from": False, "is_group": False}]

    def consume_table_item(idx: int) -> int:
        if idx < len(tokens) and tokens[idx][0] == "WORD" and tokens[idx][1].upper() == "LATERAL":
            idx += 1
        if idx >= len(tokens):
            raise SqlGuardError("Incomplete FROM/JOIN clause in SQL query")
        kind, val = tokens[idx]
        if kind == "LIT":
            raise SqlGuardError("String literals and direct file paths are forbidden in FROM/JOIN clauses")
        if (kind, val) == ("PUNCT", "("):
            # Subquery or parenthesized join: let main loop push query scope and continue after ')'
            return idx
        parsed = _read_table_ident(tokens, idx)
        if parsed is None:
            raise SqlGuardError(f"Unsupported table expression in FROM/JOIN clause near `{val}`")
        raw_name, next_idx = parsed
        if next_idx < len(tokens) and tokens[next_idx] == ("PUNCT", "("):
            raise SqlGuardError(f"Table-valued function calls are forbidden in read-only queries: {raw_name}")
        norm = raw_name.lower()
        if norm not in cte_names:
            refs.append(norm)
        # Advance past optional table alias (`AS alias` or `alias`) without eating clause/join keywords
        j = next_idx
        if j < len(tokens) and tokens[j][0] == "WORD" and tokens[j][1].upper() == "AS":
            j += 1
            if j < len(tokens) and tokens[j][0] in {"WORD", "QIDENT"}:
                j += 1
        elif j < len(tokens) and tokens[j][0] in {"WORD", "QIDENT"}:
            up = tokens[j][1].upper()
            if tokens[j][0] == "QIDENT" or (up not in _CLAUSE_END_KEYWORDS and up not in _JOIN_MODIFIERS):
                j += 1
        return j

    n = len(tokens)
    i = 0
    while i < n:
        tok = tokens[i]
        kind, val = tok
        top = stack[-1]

        if tok == ("PUNCT", "("):
            nxt = tokens[i + 1] if i + 1 < n else None
            nxt_up = nxt[1].upper() if nxt and nxt[0] == "WORD" else ""
            prev = tokens[i - 1] if i > 0 else None
            prev_up = prev[1].upper() if prev and prev[0] == "WORD" else ""
            starts_query = nxt_up in {"SELECT", "WITH", "VALUES", "FROM"}
            in_table_position = (
                top["is_query"]
                and top["in_from"]
                and (
                    prev_up in {"FROM", "JOIN", "LATERAL"}
                    or prev == ("PUNCT", ",")
                    or (prev == ("PUNCT", "(") and top["is_group"])
                )
            )
            if in_table_position and not starts_query:
                # Parenthesized join group, e.g. `FROM a, (b CROSS JOIN c)` or `FROM ((b JOIN c ON ...))`:
                # its first item is a table reference and must be checked like any other.
                stack.append({"is_query": True, "in_from": True, "is_group": True})
                i = consume_table_item(i + 1)
                continue
            is_subquery_scope = starts_query or nxt == ("PUNCT", "(") or in_table_position
            stack.append({"is_query": is_subquery_scope, "in_from": False, "is_group": False})
            i += 1
            continue

        if tok == ("PUNCT", ")"):
            if len(stack) > 1:
                stack.pop()
            # If returning to an active FROM clause after `(SELECT ...) [AS] alias`, handle optional alias
            top = stack[-1]
            if top["is_query"] and top["in_from"]:
                j = i + 1
                if j < n and tokens[j][0] == "WORD" and tokens[j][1].upper() == "AS":
                    j += 1
                    if j < n and tokens[j][0] in {"WORD", "QIDENT"}:
                        j += 1
                    i = j
                    continue
                if j < n and tokens[j][0] in {"WORD", "QIDENT"}:
                    up = tokens[j][1].upper()
                    if tokens[j][0] == "QIDENT" or (up not in _CLAUSE_END_KEYWORDS and up not in _JOIN_MODIFIERS):
                        i = j + 1
                        continue
            i += 1
            continue

        if top["is_query"] and kind == "WORD":
            up = val.upper()
            if up in {"FROM", "JOIN"}:
                top["in_from"] = True
                i = consume_table_item(i + 1)
                continue
            if top["in_from"] and up in _CLAUSE_END_KEYWORDS:
                top["in_from"] = False
                i += 1
                continue

        if top["is_query"] and top["in_from"] and tok == ("PUNCT", ","):
            i = consume_table_item(i + 1)
            continue

        i += 1

    return refs


_PARSER_LOCK = threading.Lock()
_PARSER_CON: duckdb.DuckDBPyConnection | None = None


def _parser_cursor() -> duckdb.DuckDBPyConnection:
    """Return a cursor on a private in-memory DuckDB used only to parse SQL (never to run it)."""
    global _PARSER_CON
    with _PARSER_LOCK:
        if _PARSER_CON is None:
            _PARSER_CON = duckdb.connect(":memory:", config={"enable_external_access": False})
        return _PARSER_CON.cursor()


def _collect_parsed_refs(node: object, visible_ctes: frozenset[str], refs: list[str]) -> None:
    """Walk DuckDB's serialized syntax tree and collect every base-table reference."""
    if isinstance(node, list):
        for item in node:
            _collect_parsed_refs(item, visible_ctes, refs)
        return
    if not isinstance(node, dict):
        return

    cte_map = node.get("cte_map")
    if isinstance(cte_map, dict) and cte_map.get("map"):
        visible_ctes = visible_ctes | {str(entry.get("key", "")).lower() for entry in cte_map["map"]}

    node_type = node.get("type")
    if node_type == "TABLE_FUNCTION":
        raise SqlGuardError("Table-valued function calls are forbidden in read-only queries")
    if node_type == "SHOW_REF":
        raise SqlGuardError("SHOW / DESCRIBE / SUMMARIZE sources are forbidden in read-only queries")
    if node_type == "BASE_TABLE":
        catalog = str(node.get("catalog_name") or "")
        schema = str(node.get("schema_name") or "")
        table = str(node.get("table_name") or "")
        is_cte_ref = not catalog and not schema and table.lower() in visible_ctes
        if not is_cte_ref:
            refs.append(".".join(part for part in (catalog, schema, table) if part).lower())

    for value in node.values():
        _collect_parsed_refs(value, visible_ctes, refs)


def _parse_table_refs(select_sql: str) -> list[str]:
    """Extract table references with DuckDB's own parser (parse only: nothing is bound or executed).

    The lexical scan above is a first line of defense; this is the authoritative one. Because the
    tree comes from the same grammar that will later run the query, every syntactic form of a table
    reference (`TABLE x`, parenthesized joins, dollar-quoted strings hiding a UNION, ...) is seen
    exactly as the engine sees it. Anything that is not a single parseable SELECT is rejected.
    """
    try:
        row = _parser_cursor().execute("SELECT json_serialize_sql(?::VARCHAR)", [select_sql]).fetchone()
        tree = json.loads(row[0])
    except (duckdb.Error, TypeError, ValueError) as exc:
        raise SqlGuardError(f"SQL could not be parsed for allowlist verification: {exc}") from exc

    if tree.get("error"):
        message = str(tree.get("error_message") or "unparseable statement").splitlines()[0]
        raise SqlGuardError(f"SQL rejected by parser (single SELECT statements only): {message}")

    statements = tree.get("statements") or []
    if len(statements) != 1:
        raise SqlGuardError("Exactly one SELECT statement is allowed")

    refs: list[str] = []
    _collect_parsed_refs(statements[0], frozenset(), refs)
    return refs


def _explain_target(sql_clean: str) -> str:
    """Return the statement that follows `EXPLAIN [ANALYZE]` in the original (unstripped) SQL."""
    m = re.match(r"^\s*EXPLAIN(?:\s+ANALYZE)?\s+(.*)$", sql_clean, flags=re.IGNORECASE | re.DOTALL)
    if not m:
        raise SqlGuardError("EXPLAIN must be written plainly as `EXPLAIN [ANALYZE] SELECT ...` (no leading comments or options)")
    return m.group(1)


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

    # Dollar-quoted strings (`$$...$$`, `$tag$...$tag$`) are lexed differently from '...' literals and
    # could hide SQL from the lexical checks below, so they are not accepted at all.
    if re.search(r"\$[A-Za-z_0-9]*\$", stripped):
        raise SqlGuardError("Dollar-quoted strings are not allowed")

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

    # Authoritative check: re-derive the table list from DuckDB's own syntax tree of the original SQL
    parsed_refs = _parse_table_refs(_explain_target(sql_clean) if is_explain else sql_clean)
    if not parsed_refs:
        raise SqlGuardError("Query must explicitly reference at least one allowlisted table")
    parsed_disallowed = [t for t in dict.fromkeys(parsed_refs) if t not in normalized_allow]
    if parsed_disallowed:
        raise SqlGuardError(f"Table(s) not in governed allowlist: {', '.join(parsed_disallowed)}")

    all_refs = tuple(dict.fromkeys([*referenced, *parsed_refs]))
    return ValidatedQuery(sql=sql_clean, is_explain=is_explain, referenced_tables=all_refs)
