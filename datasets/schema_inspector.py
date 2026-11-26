"""SHEN Schema Inspector.

Inspects raw dataset columns, identifies data types, checks missing values,
and reports column distributions before feature mapping.
"""
from __future__ import annotations
from typing import Any
import pandas as pd

from datasets.config import DATASET_CONFIGS


def inspect_schema(df: pd.DataFrame, dataset_key: str) -> dict[str, Any]:
    config = DATASET_CONFIGS.get(dataset_key, {})
    label_col = config.get("label_col", "label")
    type_col = config.get("type_col", "type")

    columns_info = {}
    for col in df.columns:
        columns_info[col] = {
            "dtype": str(df[col].dtype),
            "null_count": int(df[col].isnull().sum()),
            "unique_count": int(df[col].nunique()),
            "sample_values": [str(v) for v in df[col].dropna().iloc[:3].tolist()],
        }

    label_distribution = {}
    if label_col in df.columns:
        label_distribution = {str(k): int(v) for k, v in df[label_col].value_counts().items()}

    attack_distribution = {}
    if type_col in df.columns and type_col != label_col:
        attack_distribution = {str(k): int(v) for k, v in df[type_col].value_counts().items()}

    return {
        "dataset_key": dataset_key,
        "dataset_name": config.get("name", dataset_key),
        "total_records": len(df),
        "total_features": len(df.columns),
        "label_column": label_col,
        "label_distribution": label_distribution,
        "attack_distribution": attack_distribution,
        "columns": columns_info,
    }
