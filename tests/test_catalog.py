"""Tests for YAML semantic contract loading and relevance search."""

from pathlib import Path
from mcp_semantic_analytics.catalog import SemanticCatalog

CONTRACTS_DIR = Path(__file__).resolve().parents[1] / "contracts"


def test_catalog_loads_all_contracts():
    cat = SemanticCatalog.from_dir(CONTRACTS_DIR)
    assert set(cat.metrics.keys()) == {"arpu_14d", "conversion_30d", "arpu_90d_ltv", "clean_gmv"}
    assert "marts.fct_experiment_pricing" in cat.allowed_tables
    assert "raw.private_billing_keys" not in cat.allowed_tables


def test_catalog_search_ranks_relevant_metrics():
    cat = SemanticCatalog.from_dir(CONTRACTS_DIR)
    res = cat.search("arpu pricing")
    metric_ids = [m["metric_id"] for m in res["metrics"]]
    assert metric_ids[0] == "arpu_14d"
    assert len(res["tables"]) >= 1
