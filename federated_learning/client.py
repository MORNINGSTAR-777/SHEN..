"""SHEN Federated Learning Client.

Simulates an isolated cloud tenant (AWS, Azure, GCP).
Loads strictly tenant-local runtime datasets.
Executes local training and returns model parameters (weights) to coordinator.
Raw event data NEVER leaves this client boundary.
"""
from __future__ import annotations
from pathlib import Path
from typing import Any
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

import sys, os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from ml.features import FEATURE_COLUMNS
from ml.model import ThreatNeuralNet
from ml.model import ThreatNeuralNet


class TenantFLClient:
    def __init__(self, tenant_id: str, data_path: Path | str, seed: int = 42) -> None:
        self.tenant_id = tenant_id
        self.data_path = Path(data_path)
        self.model = ThreatNeuralNet(input_dim=len(FEATURE_COLUMNS), seed=seed)
        self._load_local_data()

    def _load_local_data(self) -> None:
        if not self.data_path.exists():
            raise FileNotFoundError(f"Tenant dataset not found at {self.data_path}")

        frame = pd.read_csv(self.data_path)
        missing = set(FEATURE_COLUMNS + ["label"]) - set(frame.columns)
        if missing:
            raise ValueError(f"Missing required columns in tenant CSV: {missing}")

        X = frame[FEATURE_COLUMNS].astype("float32").values
        y = frame["label"].astype("int64").values

        # Stratified train/val split inside the tenant boundary
        self.X_train, self.X_val, self.y_train, self.y_val = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        self.num_samples = len(self.X_train)

    def get_parameters(self) -> dict[str, np.ndarray]:
        """Return local model parameters to the coordinator."""
        return self.model.get_weights()

    def set_parameters(self, parameters: dict[str, np.ndarray]) -> None:
        """Update local model with aggregated global weights."""
        self.model.set_weights(parameters)

    def fit(self, epochs: int = 3, lr: float = 0.005, batch_size: int = 32) -> dict[str, Any]:
        """Perform local training on tenant-private data.

        Returns updated parameters, sample count, and training loss.
        """
        initial_eval = self.model.evaluate(self.X_val, self.y_val)
        losses = []
        for _ in range(epochs):
            loss = self.model.train_epoch(self.X_train, self.y_train, lr=lr, batch_size=batch_size)
            losses.append(loss)

        post_eval = self.model.evaluate(self.X_val, self.y_val)
        return {
            "tenant_id": self.tenant_id,
            "num_samples": self.num_samples,
            "parameters": self.get_parameters(),
            "train_loss": float(np.mean(losses)),
            "val_accuracy": post_eval["accuracy"],
            "val_f1": post_eval["f1"],
            "accuracy_delta": post_eval["accuracy"] - initial_eval["accuracy"],
        }

    def evaluate(self) -> dict[str, float]:
        """Evaluate local model on tenant validation set."""
        return self.model.evaluate(self.X_val, self.y_val)
