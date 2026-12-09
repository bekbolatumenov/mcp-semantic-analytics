"""Read-only DuckDB query executor and governed CSV exporter."""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
from pathlib import Path
from typing import Any
import duckdb

from mcp_semantic_analytics.catalog import SemanticCatalog
from mcp_semantic_analytics.sql_guard import SqlGuardError, validate_sql


def _serialize_value(val: Any) -> Any:
    if isinstance(val, (dt.date, dt.datetime)):
        return val.isoformat()
    return val


class GovernedQueryExecutor:
    """Executes validated read-only SQL against a DuckDB warehouse."""

    MAX_LIMIT = 500
    DEFAULT_LIMIT = 100

    def __init__(self, db_path: Path, catalog: SemanticCatalog, exports_dir: Path) -> None:
        self.db_path = db_path
        self.catalog = catalog
        self.exports_dir = exports_dir

    def run_query(self, sql: str, limit: int = DEFAULT_LIMIT) -> dict[str, Any]:
        """Validate and execute a read-only SQL query with strict row limit enforcement."""
        validated = validate_sql(sql, self.catalog.allowed_tables)
        bounded_limit = max(1, min(int(limit), self.MAX_LIMIT))

        con = duckdb.connect(str(self.db_path), read_only=True, config={"enable_external_access": False})
        try:
            if validated.is_explain:
                cursor = con.execute(validated.sql)
                columns = [desc[0] for desc in cursor.description]
                raw_rows = cursor.fetchall()
                rows = [{col: _serialize_value(val) for col, val in zip(columns, r)} for r in raw_rows[:bounded_limit]]
                truncated = len(raw_rows) > bounded_limit
                return {
                    "columns": columns,
                    "rows": rows,
                    "row_count": len(rows),
                    "truncated": truncated,
                    "referenced_tables": list(validated.referenced_tables),
                }

            # Newlines keep a trailing `-- comment` in the user's SQL from swallowing the row-cap wrapper
            wrapped = f"SELECT * FROM (\n{validated.sql}\n) AS _governed_subquery LIMIT {bounded_limit + 1}"
            cursor = con.execute(wrapped)
            columns = [desc[0] for desc in cursor.description]
            raw_rows = cursor.fetchmany(bounded_limit + 1)
            truncated = len(raw_rows) > bounded_limit
            kept = raw_rows[:bounded_limit]
            rows = [{col: _serialize_value(val) for col, val in zip(columns, r)} for r in kept]
            result: dict[str, Any] = {
                "columns": columns,
                "rows": rows,
                "row_count": len(rows),
                "truncated": truncated,
                "referenced_tables": list(validated.referenced_tables),
            }
            if truncated:
                result["notice"] = (
                    f"Result truncated to {bounded_limit} rows (max {self.MAX_LIMIT}). "
                    "Add filters/aggregations or use export_query_csv for full dataset export."
                )
            return result
        finally:
            con.close()

    def export_csv(self, sql: str, filename: str | None = None) -> dict[str, Any]:
        """Validate SQL (excluding EXPLAIN) and stream results directly to CSV with SHA-256 fingerprint."""
        validated = validate_sql(sql, self.catalog.allowed_tables)
        if validated.is_explain:
            raise SqlGuardError("EXPLAIN statements cannot be exported to CSV")

        query_sha256 = hashlib.sha256(validated.sql.encode("utf-8")).hexdigest()
        safe_name = (
            Path(filename).name
            if filename and filename.strip()
            else f"export_{query_sha256[:12]}.csv"
        )
        if not safe_name.lower().endswith(".csv"):
            safe_name = f"{safe_name}.csv"

        self.exports_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.exports_dir / safe_name

        con = duckdb.connect(str(self.db_path), read_only=True, config={"enable_external_access": False})
        try:
            cursor = con.execute(validated.sql)
            columns = [desc[0] for desc in cursor.description]
            row_count = 0
            with out_path.open("w", encoding="utf-8", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(columns)
                while True:
                    batch = cursor.fetchmany(500)
                    if not batch:
                        break
                    for r in batch:
                        writer.writerow([_serialize_value(v) for v in r])
                        row_count += 1
            return {
                "status": "complete",
                "output_path": str(out_path),
                "row_count": row_count,
                "query_sha256": query_sha256,
                "referenced_tables": list(validated.referenced_tables),
            }
        finally:
            con.close()
