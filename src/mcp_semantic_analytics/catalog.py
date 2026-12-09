"""Pydantic-validated loader and search for metric and table YAML contracts."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import yaml
from pydantic import BaseModel, Field


class MetricContract(BaseModel):
    metric_id: str
    name: str
    owner: str
    source_table: str
    grain: str
    formula: str
    description: str
    caveats: list[str] = Field(default_factory=list)
    example_sql: str
    tags: list[str] = Field(default_factory=list)


class ColumnContract(BaseModel):
    name: str
    type: str
    description: str


class TableContract(BaseModel):
    table_name: str
    grain: str
    description: str
    columns: list[ColumnContract]


class SemanticCatalog:
    """In-memory catalog of governed metrics and allowlisted warehouse tables."""

    def __init__(self, metrics: list[MetricContract], tables: list[TableContract]) -> None:
        self.metrics: dict[str, MetricContract] = {m.metric_id: m for m in metrics}
        self.tables: dict[str, TableContract] = {t.table_name.lower(): t for t in tables}

    @classmethod
    def from_dir(cls, contracts_dir: Path) -> SemanticCatalog:
        metrics_raw = yaml.safe_load((contracts_dir / "metrics.yaml").read_text(encoding="utf-8")) or {}
        tables_raw = yaml.safe_load((contracts_dir / "tables.yaml").read_text(encoding="utf-8")) or {}
        metrics = [MetricContract.model_validate(item) for item in metrics_raw.get("metrics", [])]
        tables = [TableContract.model_validate(item) for item in tables_raw.get("tables", [])]
        return cls(metrics=metrics, tables=tables)

    @property
    def allowed_tables(self) -> frozenset[str]:
        return frozenset(self.tables.keys())

    def search(self, query: str) -> dict[str, list[dict[str, Any]]]:
        """Relevance-scored keyword search across metric and table contracts."""
        q_terms = [t.lower() for t in query.split() if t.strip()]
        matched_metrics: list[tuple[int, dict[str, Any]]] = []
        matched_tables: list[tuple[int, dict[str, Any]]] = []

        for m in self.metrics.values():
            haystack = " ".join([m.metric_id, m.name, m.description, m.formula, *m.tags]).lower()
            score = sum(3 if term in m.metric_id.lower() or term in [t.lower() for t in m.tags] else 1 for term in q_terms if term in haystack)
            if score > 0 or not q_terms:
                matched_metrics.append((score, {"metric_id": m.metric_id, "name": m.name, "source_table": m.source_table, "tags": m.tags}))

        for t in self.tables.values():
            col_names = " ".join(c.name for c in t.columns)
            haystack = " ".join([t.table_name, t.description, t.grain, col_names]).lower()
            score = sum(2 if term in t.table_name.lower() else 1 for term in q_terms if term in haystack)
            if score > 0 or not q_terms:
                matched_tables.append((score, {"table_name": t.table_name, "grain": t.grain, "description": t.description}))

        matched_metrics.sort(key=lambda x: (-x[0], x[1]["metric_id"]))
        matched_tables.sort(key=lambda x: (-x[0], x[1]["table_name"]))
        return {
            "metrics": [m for _, m in matched_metrics],
            "tables": [t for _, t in matched_tables],
        }
