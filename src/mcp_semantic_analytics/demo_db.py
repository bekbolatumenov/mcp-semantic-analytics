"""Build a compact deterministic synthetic DuckDB warehouse for local demo and CI."""

from __future__ import annotations

import datetime as dt
import random
from pathlib import Path
import duckdb

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "demo_warehouse.duckdb"


def build_demo_warehouse(db_path: Path = DEFAULT_DB_PATH) -> Path:
    """Create `data/demo_warehouse.duckdb` with allowlisted `marts.*` tables plus a restricted `raw.*` table."""
    rng = random.Random(42)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()

    con = duckdb.connect(str(db_path))
    try:
        con.execute("CREATE SCHEMA marts;")
        con.execute("CREATE SCHEMA raw;")

        # Restricted table intentionally excluded from contracts/tables.yaml allowlist
        con.execute("CREATE TABLE raw.private_billing_keys (key_id INTEGER, secret_label VARCHAR);")
        con.execute("INSERT INTO raw.private_billing_keys VALUES (1, 'internal_only_not_allowlisted');")

        # 1. marts.dim_specialists (600 rows)
        con.execute(
            """
            CREATE TABLE marts.dim_specialists (
                specialist_id BIGINT,
                city_tier VARCHAR,
                category VARCHAR,
                signup_date DATE,
                is_verified BOOLEAN
            );
            """
        )
        tiers = ["tier_1_metro", "tier_2_regional", "tier_3_local"]
        cats = ["home_repair", "cleaning", "tutoring", "beauty_wellness"]
        spec_rows = []
        base_dt = dt.date(2026, 1, 1)
        for sid in range(1, 601):
            spec_rows.append(
                (
                    sid,
                    rng.choices(tiers, weights=[0.5, 0.3, 0.2])[0],
                    rng.choice(cats),
                    base_dt + dt.timedelta(days=rng.randint(0, 120)),
                    rng.random() < 0.75,
                )
            )
        con.executemany("INSERT INTO marts.dim_specialists VALUES (?, ?, ?, ?, ?);", spec_rows)

        # 2. marts.fct_experiment_pricing (600 rows across 6 variants)
        con.execute(
            """
            CREATE TABLE marts.fct_experiment_pricing (
                specialist_id BIGINT,
                variant VARCHAR,
                city_tier VARCHAR,
                converted_14d INTEGER,
                revenue_14d_usd DOUBLE
            );
            """
        )
        pricing_cfg = {
            "dynamic_control": (0.06, 14.0),
            "fix_a": (0.12, 12.0),
            "fix_b": (0.10, 15.0),
            "fix_c": (0.08, 18.0),
            "fix_d": (0.065, 22.0),
            "fix_e": (0.055, 26.0),
        }
        arms = list(pricing_cfg.keys())
        pricing_rows = []
        for idx, (sid, tier, *_rest) in enumerate(spec_rows):
            arm = arms[idx % len(arms)]
            cr, price = pricing_cfg[arm]
            conv = 1 if rng.random() < cr else 0
            pricing_rows.append((sid, arm, tier, conv, float(price if conv else 0.0)))
        con.executemany("INSERT INTO marts.fct_experiment_pricing VALUES (?, ?, ?, ?, ?);", pricing_rows)

        # 3. marts.fct_experiment_autorenewal (600 rows)
        con.execute(
            """
            CREATE TABLE marts.fct_experiment_autorenewal (
                specialist_id BIGINT,
                variant VARCHAR,
                converted_30d INTEGER,
                revenue_30d_usd DOUBLE,
                revenue_90d_usd DOUBLE,
                recurring_revenue_90d_usd DOUBLE
            );
            """
        )
        ar_rows = []
        for idx, (sid, *_rest) in enumerate(spec_rows):
            arm = "autorenewal_on" if idx % 2 == 0 else "autorenewal_off"
            cr_prob = 0.24 if arm == "autorenewal_on" else 0.26
            ren_prob = 0.45 if arm == "autorenewal_on" else 0.15
            conv = 1 if rng.random() < cr_prob else 0
            r30 = 16.0 if conv else 0.0
            rec = 16.0 if (conv and rng.random() < ren_prob) else 0.0
            ar_rows.append((sid, arm, conv, r30, r30 + rec, rec if arm == "autorenewal_on" else 0.0))
        con.executemany("INSERT INTO marts.fct_experiment_autorenewal VALUES (?, ?, ?, ?, ?, ?);", ar_rows)

        # 4. marts.mart_gmv_reconciliation (2 months)
        con.execute(
            """
            CREATE TABLE marts.mart_gmv_reconciliation (
                order_month DATE,
                total_orders BIGINT,
                fraud_flagged_accounts BIGINT,
                reported_gmv_usd DOUBLE,
                fraud_flagged_gmv_usd DOUBLE,
                clean_gmv_usd DOUBLE,
                reported_mom_growth_pct DOUBLE,
                clean_mom_growth_pct DOUBLE
            );
            """
        )
        con.executemany(
            "INSERT INTO marts.mart_gmv_reconciliation VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
            [
                (dt.date(2026, 10, 1), 20000, 0, 1260000.0, 0.0, 1260000.0, None, None),
                (dt.date(2026, 11, 1), 21580, 35, 1625000.0, 330000.0, 1295000.0, 28.97, 2.78),
            ],
        )
        return db_path
    finally:
        con.close()


if __name__ == "__main__":
    out = build_demo_warehouse()
    print(f"Built demo DuckDB warehouse at {out}")
