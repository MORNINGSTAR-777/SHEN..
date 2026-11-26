"""SHEN Label Mapper.

Maps source dataset labels to the canonical SHEN binary classification contract:
  0 = Normal (Benign traffic, standard workload activity)
  1 = Suspicious (Cyber attacks, unauthorized access, intrusion attempts)

Preserves original attack categories in metadata for fine-grained evaluation.
"""
from __future__ import annotations
from typing import Any
import pandas as pd


def map_labels(df: pd.DataFrame, dataset_key: str) -> tuple[pd.Series, pd.Series]:
    """Returns (binary_labels, original_attack_categories)."""
    if dataset_key == "ton_iot":
        # Label is 0 or 1, 'type' has specific category
        binary = df["label"].astype(int)
        categories = df.get("type", df["label"].astype(str)).astype(str)

    elif dataset_key == "cic_ids_2018":
        # 'Label' has 'Benign' or attack names
        raw_labels = df["Label"].astype(str)
        binary = (raw_labels.str.lower() != "benign").astype(int)
        categories = raw_labels

    elif dataset_key == "unsw_nb15":
        # 'label' is 0 or 1, 'attack_cat' has attack type
        binary = df["label"].astype(int)
        categories = df.get("attack_cat", df["label"].astype(str)).astype(str)

    else:
        # Default fallback
        if "label" in df.columns:
            binary = df["label"].astype(int)
            categories = df["label"].astype(str)
        else:
            binary = pd.Series([0] * len(df))
            categories = pd.Series(["unknown"] * len(df))

    return binary, categories
