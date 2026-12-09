# MCP Semantic Analytics & Governed Read-Only SQL Server

An open-source reference architecture for connecting LLM agents (**Claude Desktop**, **Claude Code**, **Codex**) to an analytics warehouse safely. Instead of granting agents raw database credentials or letting them invent inconsistent KPI formulas, this **MCP server** exposes YAML-versioned metric definitions alongside a defense-in-depth read-only SQL engine.

---

## Architecture

```mermaid
flowchart LR
    AGENT["LLM Agent\n(Claude / Codex)"] -->|"MCP Tool Calls"| SERVER["MCP Server (mcp v2)\n(6 Governed Tools)"]
    SERVER --> CATALOG["Semantic Catalog\ncontracts/metrics.yaml\ncontracts/tables.yaml"]
    SERVER --> GUARD["Defense-in-Depth SQL Guard\n- Strip strings & comments\n- Block DML/DDL/COPY/INTO\n- Block file-scan functions\n- Enforce table allowlist"]
    GUARD -->|"Validated SQL"| DB[("DuckDB\nread_only=True\nLIMIT <= 500")]
    SERVER -->|"Large Exports"| CSV["exports/*.csv\n+ SHA-256 Fingerprint"]
```

---

## Defense-in-Depth Security Model

1. **Lexical Sanitization:** Scans SQL character-by-character to isolate string literals and strip `--` / `/* */` comments before inspection, preventing comment-obfuscated DML/DDL or multi-statement (`;`) payloads.
2. **Read-Only Statement Enforcement:** Permits only single `SELECT`, `WITH`, or `EXPLAIN SELECT/WITH` queries; rejects `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `COPY`, `ATTACH`, `PRAGMA`, `PIVOT`, `SHOW`, `SELECT ... INTO`, and DuckDB file-scan functions (`read_csv`, `read_parquet`, `http_get`).
3. **Two-Layer Table Allowlist:** A lexical scan checks every table reference across `FROM`, `JOIN`, comma-separated joins (`FROM a, b`), parenthesized join groups, subqueries, and CTEs. The original SQL is then parsed with DuckDB's own parser (`json_serialize_sql` — parse only, nothing is bound or executed), and every base table in that syntax tree must be listed in `contracts/tables.yaml`. Quoted file paths (`FROM 'secret.csv'`), table-valued functions, the `TABLE x` shorthand, `SHOW` / `DESCRIBE` sources, and dollar-quoted strings are rejected.
4. **Driver-Level Lock & Row Caps:** Connects to DuckDB with `read_only=True` and `enable_external_access=False`, enforcing a hard 500-row cap (`LIMIT + 1` truncation detection) and streaming exports via `export_query_csv` with a SHA-256 fingerprint.

---

## Exposed MCP Tools

| Tool | Purpose |
|---|---|
| `list_metrics()` | Lists all governed KPIs with owners, source tables, and formulas |
| `get_metric_definition(metric_id)` | Returns grain, caveats, and verified SQL template for a KPI |
| `search_catalog(query)` | Keyword search across metrics, tags, and allowlisted tables |
| `describe_table(table_name)` | Returns column types, descriptions, and grain for allowlisted marts |
| `query_warehouse(sql, limit=100)` | Runs validated read-only SQL (capped at 500 rows) |
| `export_query_csv(sql, filename)` | Streams validated results to CSV with SHA-256 fingerprint |

---

## Quickstart

```bash
# 1. Install dependencies (Python 3.12)
uv sync --python 3.12

# 2. Build synthetic demo DuckDB warehouse
uv run python -X utf8 -m mcp_semantic_analytics.demo_db

# 3. Run security & integration test suite
uv run pytest -v

# 4. Start the MCP server (stdio transport)
uv run mcp-semantic-analytics
```

### Example MCP Client Config (Claude Desktop / Claude Code / Codex)

```json
{
  "mcpServers": {
    "servicehub-analytics": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/mcp-semantic-analytics",
        "run",
        "python",
        "-m",
        "mcp_semantic_analytics.server"
      ]
    }
  }
}
```

---

## Author

**Bekbolat Umenov** — Product & Monetization Analyst | SQL, dbt, Experimentation & AI Self-Serve
- Email: `bekbolat.umenov@gmail.com`
- LinkedIn: [linkedin.com/in/bekbolat-umenov](https://www.linkedin.com/in/bekbolat-umenov)
