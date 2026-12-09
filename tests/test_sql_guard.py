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
        "SELECT COUNT(*) FROM marts.dim_specialists a, marts.fct_experiment_pricing p WHERE a.specialist_id = p.specialist_id",
        "SELECT COUNT(*) FROM (marts.dim_specialists a JOIN marts.fct_experiment_pricing p ON a.specialist_id = p.specialist_id)",
        "SELECT COUNT(*) FROM marts.dim_specialists WHERE category IN ('TABLE raw.private_billing_keys', '$$', 'a, raw.x')",
        "EXPLAIN ANALYZE SELECT COUNT(*) FROM marts.dim_specialists",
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
        # `TABLE x` shorthand (a table reference without FROM/JOIN)
        "SELECT b.* FROM marts.dim_specialists a, (TABLE raw.private_billing_keys) b",
        "SELECT specialist_id, category FROM marts.dim_specialists UNION ALL TABLE raw.private_billing_keys",
        "SELECT (SELECT MAX(secret_label) FROM (TABLE raw.private_billing_keys)) FROM marts.dim_specialists",
        "SELECT * FROM marts.dim_specialists WHERE specialist_id IN (TABLE raw.private_billing_keys)",
        # Parenthesized join groups
        "SELECT b.* FROM marts.dim_specialists a, (raw.private_billing_keys b CROSS JOIN (SELECT 1) c)",
        "SELECT b.* FROM (raw.private_billing_keys b CROSS JOIN marts.dim_specialists a)",
        "SELECT * FROM marts.dim_specialists a, ((raw.private_billing_keys b CROSS JOIN marts.fct_experiment_pricing p))",
        # Dollar-quoted string hiding a UNION from the lexical scan
        "SELECT category FROM marts.dim_specialists WHERE category = $$'$$ UNION ALL SELECT secret_label FROM raw.private_billing_keys --'",
        # Subqueries outside FROM
        "SELECT * FROM marts.dim_specialists ORDER BY (SELECT MAX(key_id) FROM raw.private_billing_keys)",
        "SELECT ROW_NUMBER() OVER w FROM marts.dim_specialists WINDOW w AS (ORDER BY (SELECT MAX(key_id) FROM raw.private_billing_keys))",
        "SELECT * FROM marts.dim_specialists, (SHOW ALL TABLES)",
        "SELECT * FROM marts.dim_specialists, (DESCRIBE raw.private_billing_keys)",
        "SELECT * FROM dim_specialists",  # unqualified name is not on the schema-qualified allowlist
        "SELECT * FROM marts.dim_specialists WHERE (",  # does not parse
        "SELECT 1",  # no allowlisted table referenced
        "SELECT * FROM marts.dim_specialists /* unterminated",
    ],
)
def test_malicious_or_non_allowlisted_queries_are_blocked(sql: str):
    with pytest.raises(SqlGuardError):
        validate_sql(sql, ALLOWED)


def test_parser_layer_blocks_what_the_lexical_scan_misses(monkeypatch: pytest.MonkeyPatch):
    """The DuckDB-parser check must hold on its own, even if the lexical scan is blind."""
    from mcp_semantic_analytics import sql_guard

    monkeypatch.setattr(sql_guard, "_extract_table_refs", lambda _sql: ["marts.dim_specialists"])
    monkeypatch.setattr(sql_guard, "FORBIDDEN_KEYWORDS", set())
    for sql in (
        "SELECT b.* FROM marts.dim_specialists a, (TABLE raw.private_billing_keys) b",
        "SELECT b.* FROM marts.dim_specialists a, (raw.private_billing_keys b CROSS JOIN (SELECT 1) c)",
        "SELECT * FROM marts.dim_specialists, raw.private_billing_keys",
    ):
        with pytest.raises(SqlGuardError, match="not in governed allowlist"):
            validate_sql(sql, ALLOWED)
