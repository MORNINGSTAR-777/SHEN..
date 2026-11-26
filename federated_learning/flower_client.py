"""Flower client for SHEN federated learning.
Each client loads a tenant‑specific CSV, trains the PyTorch model locally, and
participates in weighted FedAvg rounds orchestrated by the server.
"""

from __future__ import annotations

import os
from pathlib import Path

import flwr as fl
import numpy as np

import sys, os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from client import TenantFLClient
from ml.pytorch_wrapper import TorchModelWrapper

# Determine tenant ID from environment (set by the launch script)
TENANT_ID = os.getenv("SHEN_TENANT_ID")
if TENANT_ID is None:
    raise RuntimeError("SHEN_TENANT_ID environment variable not set for Flower client")

# Map tenant IDs to data files (same as in demo)
DATA_MAP = {
    "T001": Path("../data/tenant_aws/events.csv"),
    "T002": Path("../data/tenant_azure/events.csv"),
    "T003": Path("../data/tenant_gcp/events.csv"),
}

data_path = (Path(__file__).parent.parent / DATA_MAP[TENANT_ID]).resolve()
client = TenantFLClient(tenant_id=TENANT_ID, data_path=data_path)

class ShenClient(fl.client.NumPyClient):
    def get_parameters(self) -> list[np.ndarray]:
        # Return parameters as list of ndarrays (Flower expects list)
        weights = client.get_parameters()
        # Preserve order
        keys = sorted(weights.keys())
        return [weights[k] for k in keys]

    def set_parameters(self, parameters: list[np.ndarray]) -> None:
        # Convert list back to dict
        keys = sorted(client.get_parameters().keys())
        param_dict = {k: arr for k, arr in zip(keys, parameters)}
        client.set_parameters(param_dict)

    def fit(self, parameters, config):
        # Server sends the global model
        self.set_parameters(parameters)
        # Train locally – epochs configurable via config
        epochs = int(config.get("local_epochs", 2))
        result = client.fit(epochs=epochs, lr=0.005, batch_size=32)
        new_params = self.get_parameters()
        return new_params, result["num_samples"], {}

    def evaluate(self, parameters, config):
        self.set_parameters(parameters)
        metrics = client.evaluate()
        return float(metrics["loss"]), len(client.X_val), {"accuracy": metrics["accuracy"], "f1": metrics["f1"]}

if __name__ == "__main__":
    # Connect to server at localhost:8080
    fl.client.start_numpy_client(server_address="localhost:8080", client=ShenClient())
