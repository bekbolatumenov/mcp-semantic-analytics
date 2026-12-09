"""End-to-end tests for MCP server tools against synthetic DuckDB."""

from pathlib import Path
import csv
import pytest
from mcp_semantic_analytics.demo_db import build_demo_warehouse
from mcp_semantic_analytics.server import create_mcp_server
from mcp_semantic_analytics.sql_guard import SqlGuardError

CONTRACTS_DIR = Path(__file__).resolve().parents[1] / "contracts"


@pytest.fixture()
def mcp_tools(tmp_path: Path):
    db_path = tmp_path / "demo.duckdb"
    exports_dir = tmp_path / "exports"
    build_demo_warehouse(db_path)
    _, tools = create_mcp_server(contracts_dir=CONTRACTS_DIR, db_path=db_path, exports_dir=exports_dir)
    return tools


def test_metadata_tools(mcp_tools):
    metrics = mcp_tools["list_metrics"]()
    assert len(metrics) == 4
    defn = mcp_tools["get_metric_definition"]("arpu_90d_ltv")
    assert defn["source_table"] == "marts.fct_experiment_autorenewal"
    tbl = mcp_tools["describe_table"]("marts.mart_gmv_reconciliation")
    assert any(c["name"] == "clean_gmv_usd" for c in tbl["columns"])


def test_query_warehouse_executes_metric_example_and_truncates(mcp_tools):
    defn = mcp_tools["get_metric_definition"]("arpu_14d")
    res = mcp_tools["query_warehouse"](defn["example_sql"])
    assert res["row_count"] == 6
    assert res["truncated"] is False

    # Truncation + limit cap check
    trunc_res = mcp_tools["query_warehouse"]("SELECT specialist_id FROM marts.dim_specialists", limit=5)
    assert trunc_res["row_count"] == 5
    assert trunc_res["truncated"] is True
    assert "notice" in trunc_res


def test_query_warehouse_blocks_unlisted_table(mcp_tools, tmp_path: Path):
    with pytest.raises(SqlGuardError):
        mcp_tools["query_warehouse"]("SELECT * FROM raw.private_billing_keys")
    with pytest.raises(SqlGuardError):
        mcp_tools["query_warehouse"]("SELECT b.* FROM marts.dim_specialists a, raw.private_billing_keys b")
    with pytest.raises(SqlGuardError):
        mcp_tools["query_warehouse"]("SELECT b.* FROM marts.dim_specialists a, (TABLE raw.private_billing_keys) b")
    with pytest.raises(SqlGuardError):
        mcp_tools["query_warehouse"](
            "SELECT b.* FROM marts.dim_specialists a, (raw.private_billing_keys b CROSS JOIN (SELECT 1) c)"
        )
    secret_csv = tmp_path / "secret.csv"
    secret_csv.write_text("secret\n42\n", encoding="utf-8")
    with pytest.raises(SqlGuardError):
        mcp_tools["query_warehouse"](f"SELECT * FROM marts.dim_specialists, '{secret_csv.as_posix()}'")


def test_query_warehouse_keeps_row_cap_with_trailing_comment(mcp_tools):
    res = mcp_tools["query_warehouse"]("SELECT specialist_id FROM marts.dim_specialists -- trailing comment", limit=5)
    assert res["row_count"] == 5
    assert res["truncated"] is True


def test_query_warehouse_handles_extract_from(mcp_tools):
    res = mcp_tools["query_warehouse"](
        "SELECT EXTRACT(YEAR FROM signup_date) AS yr, COUNT(*) AS rows FROM marts.dim_specialists GROUP BY 1"
    )
    assert res["row_count"] >= 1


def test_export_query_csv_writes_file_with_sha256(mcp_tools):
    out = mcp_tools["export_query_csv"]("SELECT * FROM marts.mart_gmv_reconciliation ORDER BY order_month")
    assert out["status"] == "complete"
    assert out["row_count"] == 2
    assert len(out["query_sha256"]) == 64
    csv_path = Path(out["output_path"])
    assert csv_path.exists()
    with csv_path.open("r", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert len(rows) == 3  # header + 2 months
