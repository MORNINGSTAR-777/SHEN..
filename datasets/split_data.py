"""SHEN Data Splitting.

Splits dataset into train, validation, and held-out test partitions using
stratified sampling without data leakage.
"""
from __future__ import annotations
from typing import Any
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split


def split_features_labels(X: pd.DataFrame, y: pd.Series,
                          test_size: float = 0.2,
                          val_size: float = 0.1,
                          random_state: int = 42) -> dict[str, Any]:
    """Returns train, val, and test splits with strict separation."""
    # First split off held-out test
    X_temp, X_test, y_temp, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    # Next split remaining into train and val
    val_ratio = val_size / (1.0 - test_size)
    X_train, X_val, y_train, y_val = train_test_split(
        X_temp, y_temp, test_size=val_ratio, random_state=random_state, stratify=y_temp
    )

    return {
        "X_train": X_train.values.astype(np.float32),
        "y_train": y_train.values.astype(np.int64),
        "X_val": X_val.values.astype(np.float32),
        "y_val": y_val.values.astype(np.int64),
        "X_test": X_test.values.astype(np.float32),
        "y_test": y_test.values.astype(np.int64),
        "train_size": len(X_train),
        "val_size": len(X_val),
        "test_size": len(X_test),
    }
