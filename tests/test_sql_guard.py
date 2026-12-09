"""Security & guardrail tests for the defense-in-depth read-only SQL validator."""

import pytest
from mcp_semantic_analytics.sql_guard import SqlGuardError, validate_sql

ALLOWED = frozenset(
    {
        "marts.dim_specialists",
        "marts.fct_experiment_pricing",
        "marts.fct_experiment_autorenewal",
        "marts.mart_gmv_reconciliation",
    }
)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT variant, COUNT(*) FROM marts.fct_experiment_pricing GROUP BY variant",
        "SELECT * FROM marts.mart_gmv_reconciliation;",
        "WITH base AS (SELECT * FROM marts.fct_experiment_autorenewal) SELECT variant, AVG(revenue_90d_usd) FROM base GROUP BY 1",
        "SELECT a.specialist_id, b.variant FROM marts.dim_specialists a JOIN marts.fct_experiment_pricing b ON a.specialist_id = b.specialist_id",
        "EXPLAIN SELECT * FROM marts.fct_experiment_pricing WHERE variant = 'fix_a'",
        "SELECT * FROM marts.fct_experiment_pricing WHERE variant = 'drop_delete_insert'",
        "SELECT * FROM marts.fct_experiment_pricing -- comment with DROP TABLE inside\nWHERE converted_14d = 1",
        "SELECT variant, EXTRACT(DAY FROM CURRENT_DATE) AS d FROM marts.fct_experiment_pricing",
        "SELECT * FROM (SELECT specialist_id FROM marts.dim_specialists) sub JOIN marts.fct_experiment_pricing p ON sub.specialist_id = p.specialist_id",
    ],
)
def test_valid_read_only_queries_pass(sql: str):
    res = validate_sql(sql, ALLOWED)
    assert len(res.referenced_tables) >= 1


@pytest.mark.parametrize(
    "sql",
    [
        "",
        "   ",
        "DELETE FROM marts.fct_experiment_pricing",
        "INSERT INTO marts.dim_specialists VALUES (999, 't1', 'cat', '2026-01-01', true)",
        "UPDATE marts.fct_experiment_pricing SET revenue_14d_usd = 0",
        "DROP TABLE marts.fct_experiment_pricing",
        "CREATE TABLE marts.hack AS SELECT * FROM marts.dim_specialists",
        "SELECT * FROM marts.fct_experiment_pricing; DROP TABLE marts.dim_specialists",
        "/* stealth */ DELETE FROM marts.fct_experiment_pricing",
        "SELECT * INTO new_tbl FROM marts.fct_experiment_pricing",
        "EXPLAIN DELETE FROM marts.fct_experiment_pricing",
        "EXPLAIN ANALYZE SELECT * INTO leaked_tbl FROM marts.fct_experiment_pricing",
        "COPY (SELECT * FROM marts.dim_specialists) TO '/tmp/out.csv'",
        "ATTACH '/tmp/other.db' AS other_db",
        "PRAGMA table_info('marts.dim_specialists')",
        "SELECT * FROM read_csv('/etc/passwd')",
        "SELECT * FROM read_parquet('secret.parquet')",
        "SELECT * FROM raw.private_billing_keys",
        "SELECT * FROM marts.dim_specialists JOIN raw.private_billing_keys ON 1=1",
        "SELECT b.* FROM marts.dim_specialists a, raw.private_billing_keys b",
        "SELECT * FROM (SELECT * FROM marts.dim_specialists) a, raw.private_billing_keys b",
        "SELECT * FROM 'secret.csv'",
        "SELECT * FROM marts.dim_specialists, 'secret.csv'",
        "SELECT * FROM marts.dim_specialists JOIN 'secret.parquet' ON TRUE",
        "SELECT * FROM (SELECT * FROM raw.private_billing_keys) t",
        "SELECT * FROM marts.dim_specialists WHERE EXISTS (SELECT 1 FROM raw.private_billing_keys)",
        "PIVOT marts.dim_specialists ON segment",
        "SELECT 1",  # no allowlisted table referenced
        "SELECT * FROM marts.dim_specialists /* unterminated",
    ],
)
def test_malicious_or_non_allowlisted_queries_are_blocked(sql: str):
    with pytest.raises(SqlGuardError):
        validate_sql(sql, ALLOWED)
