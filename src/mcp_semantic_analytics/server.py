"""MCPServer exposing governed semantic contracts and read-only SQL analytics."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from mcp.server.mcpserver import MCPServer

from mcp_semantic_analytics.catalog import SemanticCatalog
from mcp_semantic_analytics.demo_db import build_demo_warehouse
from mcp_semantic_analytics.executor import GovernedQueryExecutor

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONTRACTS_DIR = PROJECT_ROOT / "contracts"
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "demo_warehouse.duckdb"
DEFAULT_EXPORTS_DIR = PROJECT_ROOT / "exports"


def create_mcp_server(
    contracts_dir: Path = DEFAULT_CONTRACTS_DIR,
    db_path: Path = DEFAULT_DB_PATH,
    exports_dir: Path = DEFAULT_EXPORTS_DIR,
) -> tuple[MCPServer, dict[str, Any]]:
    """Build and configure the MCPServer alongside callable tool functions for testing."""
    if not db_path.exists():
        build_demo_warehouse(db_path)

    catalog = SemanticCatalog.from_dir(contracts_dir)
    executor = GovernedQueryExecutor(db_path=db_path, catalog=catalog, exports_dir=exports_dir)
    mcp = MCPServer("semantic-analytics")

    @mcp.tool()
    def list_metrics() -> list[dict[str, Any]]:
        """List all governed business metrics with their owner, source table, and formula."""
        return [
            {
                "metric_id": m.metric_id,
                "name": m.name,
                "owner": m.owner,
                "source_table": m.source_table,
                "formula": m.formula,
                "tags": m.tags,
            }
            for m in catalog.metrics.values()
        ]

    @mcp.tool()
    def get_metric_definition(metric_id: str) -> dict[str, Any]:
        """Return full metric definition, grain, caveats, and verified SQL example."""
        m = catalog.metrics.get(metric_id)
        if m is None:
            raise ValueError(f"Unknown metric_id '{metric_id}'. Available: {', '.join(sorted(catalog.metrics))}")
        return m.model_dump()

    @mcp.tool()
    def search_catalog(query: str) -> dict[str, list[dict[str, Any]]]:
        """Search governed metric definitions and allowlisted tables by keyword."""
        return catalog.search(query)

    @mcp.tool()
    def describe_table(table_name: str) -> dict[str, Any]:
        """Return schema, grain, and column documentation for an allowlisted mart table."""
        tbl = catalog.tables.get(table_name.lower())
        if tbl is None:
            raise ValueError(f"Table '{table_name}' is not in allowlist. Available: {', '.join(sorted(catalog.allowed_tables))}")
        return tbl.model_dump()

    @mcp.tool()
    def query_warehouse(sql: str, limit: int = 100) -> dict[str, Any]:
        """Execute a validated read-only SELECT/WITH/EXPLAIN SQL query against allowlisted tables."""
        return executor.run_query(sql=sql, limit=limit)

    @mcp.tool()
    def export_query_csv(sql: str, filename: str | None = None) -> dict[str, Any]:
        """Export full validated read-only query results to CSV with a SHA-256 query fingerprint."""
        return executor.export_csv(sql=sql, filename=filename)

    tool_registry = {
        "list_metrics": list_metrics,
        "get_metric_definition": get_metric_definition,
        "search_catalog": search_catalog,
        "describe_table": describe_table,
        "query_warehouse": query_warehouse,
        "export_query_csv": export_query_csv,
    }
    return mcp, tool_registry


def main() -> None:
    mcp, _ = create_mcp_server()
    mcp.run()


if __name__ == "__main__":
    main()
