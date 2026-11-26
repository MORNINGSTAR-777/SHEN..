"""SHEN Dataset Reporting Utility.

Generates structured reports detailing ingested datasets, schema provenance,
class distributions, and mapping reports.
"""
from __future__ import annotations
from typing import Any
import json

from datasets.config import DATASET_CONFIGS
from datasets.loaders import load_dataset_csv
from datasets.schema_inspector import inspect_schema


def generate_all_datasets_report() -> dict[str, Any]:
    report = {
        "datasets_available": list(DATASET_CONFIGS.keys()),
        "details": {},
    }
    for key in DATASET_CONFIGS:
        try:
            df = load_dataset_csv(key, max_rows=500)
            schema_info = inspect_schema(df, key)
            report["details"][key] = schema_info
        except Exception as e:
            report["details"][key] = {"error": str(e)}

    return report
