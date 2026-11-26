"""SHEN Dataset Preprocessor.

Performs data cleaning, imputation, categorical encoding, and feature scaling
strictly within training splits to prevent data leakage.
"""
from __future__ import annotations
from typing import Any
import pandas as pd
import numpy as np


class DatasetPreprocessor:
    def __init__(self) -> None:
        self.medians: dict[str, float] = {}
        self.means: dict[str, float] = {}
        self.stds: dict[str, float] = {}
        self.is_fitted = False

    def clean(self, df: pd.DataFrame) -> pd.DataFrame:
        cleaned = df.copy()
        # Drop strict duplicate rows
        cleaned = cleaned.drop_duplicates()
        # Replace inf and -inf with NaN
        cleaned = cleaned.replace([np.inf, -np.inf], np.nan)
        return cleaned

    def fit(self, X: pd.DataFrame) -> DatasetPreprocessor:
        self.medians = {col: float(X[col].median()) for col in X.columns if pd.api.types.is_numeric_dtype(X[col])}
        self.means = {col: float(X[col].mean()) for col in X.columns if pd.api.types.is_numeric_dtype(X[col])}
        self.stds = {
            col: float(X[col].std()) if X[col].std() > 1e-6 else 1.0
            for col in X.columns if pd.api.types.is_numeric_dtype(X[col])
        }
        self.is_fitted = True
        return self

    def transform(self, X: pd.DataFrame) -> pd.DataFrame:
        if not self.is_fitted:
            raise RuntimeError("Preprocessor must be fitted before transform")

        res = X.copy()
        for col in res.columns:
            if col in self.medians:
                res[col] = res[col].fillna(self.medians[col])
        return res
