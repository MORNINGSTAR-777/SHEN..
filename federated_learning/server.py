"""SHEN Federated Learning Coordinator / Server.

Coordinates federated rounds, performs weighted FedAvg parameter aggregation,
evaluates global models against held-out validation sets, and persists global checkpoints.
Also supports Flower Federated Learning with WeightedFedAvg strategy.
"""
from __future__ import annotations
import os
import sys
from pathlib import Path
from typing import Any, List, Tuple
import json
import numpy as np
import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from ml.features import FEATURE_COLUMNS
from ml.model import ThreatNeuralNet
from ml.pytorch_wrapper import TorchModelWrapper
from database.db import record_federated_round

try:
    import flwr as fl
    HAS_FLOWER = True
except ImportError:
    HAS_FLOWER = False
    fl = None

GLOBAL_CHECKPOINT = Path(__file__).resolve().parent.parent / "ml" / "checkpoints" / "global_model.json"


class FederatedCoordinator:
    """Coordinator that aggregates tenant weights using weighted FedAvg."""

    def __init__(self, test_data_path: Path | str, checkpoint_path: Path | str, seed: int = 42) -> None:
        self.test_data_path = Path(test_data_path)
        self.checkpoint_path = Path(checkpoint_path)
        self.global_model = ThreatNeuralNet(input_dim=len(FEATURE_COLUMNS), seed=seed)
        self._load_held_out_test()

    def _load_held_out_test(self) -> None:
        if not self.test_data_path.exists():
            # If test dataset doesn't exist yet, generate temporary dummy
            self.X_test = np.random.randn(50, len(FEATURE_COLUMNS)).astype("float32")
            self.y_test = np.random.randint(0, 2, size=50).astype("int64")
            return

        frame = pd.read_csv(self.test_data_path)
        self.X_test = frame[FEATURE_COLUMNS].astype("float32").values
        self.y_test = frame["label"].astype("int64").values

    def get_global_parameters(self) -> dict[str, np.ndarray]:
        return self.global_model.get_weights()

    def aggregate_fedavg(self, client_updates: list[dict[str, Any]]) -> dict[str, np.ndarray]:
        """Implements standard weighted FedAvg: W_global = sum(n_k / N * W_k)."""
        if not client_updates:
            raise ValueError("No client updates provided for aggregation")

        total_samples = sum(u["num_samples"] for u in client_updates)
        first_weights = client_updates[0]["parameters"]
        aggregated_weights: dict[str, np.ndarray] = {
            k: np.zeros_like(v) for k, v in first_weights.items()
        }

        for update in client_updates:
            weight_ratio = update["num_samples"] / total_samples
            for k, param in update["parameters"].items():
                aggregated_weights[k] += weight_ratio * param

        self.global_model.set_weights(aggregated_weights)
        return aggregated_weights

    def evaluate_global(self) -> dict[str, float]:
        """Evaluate current global model on independent held-out multi-cloud test set."""
        return self.global_model.evaluate(self.X_test, self.y_test)

    def save_checkpoint(self) -> None:
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        self.global_model.save_checkpoint(self.checkpoint_path)

    def log_round(self, round_id: int, num_clients: int, metrics: dict[str, float], notes: str = "") -> None:
        record_federated_round(
            round_id=round_id,
            participating_clients=num_clients,
            global_loss=metrics["loss"],
            global_accuracy=metrics["accuracy"],
            global_f1=metrics["f1"],
            notes=notes,
        )


# --- Flower Integration ---
if HAS_FLOWER:
    def get_initial_parameters() -> fl.common.Parameters:
        wrapper = TorchModelWrapper()
        weights = wrapper.get_weights()
        keys = sorted(weights.keys())
        ndarrays = [weights[k] for k in keys]
        return fl.common.ndarrays_to_parameters(ndarrays)

    class WeightedFedAvg(fl.server.strategy.FedAvg):
        def aggregate_fit(
            self,
            server_round: int,
            results: List[fl.server.client_proxy.FitRes],
            failures: List[BaseException],
        ) -> Tuple[fl.common.Parameters, dict]:
            if not results:
                return None, {}
            total_examples = sum(res.num_examples for res in results)
            weighted_sum = None
            for res in results:
                weight = res.num_examples / total_examples
                ndarrays = fl.common.parameters_to_ndarrays(res.parameters)
                if weighted_sum is None:
                    weighted_sum = [weight * arr for arr in ndarrays]
                else:
                    weighted_sum = [ws + weight * arr for ws, arr in zip(weighted_sum, ndarrays)]
            aggregated_parameters = fl.common.ndarrays_to_parameters(weighted_sum)
            metrics = {"total_examples": total_examples}
            return aggregated_parameters, metrics
