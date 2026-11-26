"""SHEN Federated Learning Simulator.

Executes end-to-end multi-round Federated Averaging across simulated AWS, Azure,
and GCP tenants. Evaluates convergence, benchmarks against a centralized baseline,
and logs metrics to the SHEN database.
"""
from __future__ import annotations
import argparse
from pathlib import Path
from typing import Any
import pandas as pd
from sklearn.model_selection import train_test_split

from ml.features import FEATURE_COLUMNS
from ml.model import ThreatNeuralNet
from federated_learning.client import TenantFLClient
from federated_learning.server import FederatedCoordinator

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
TEST_DATA = DATA_DIR / "processed" / "test_events.csv"
GLOBAL_CHECKPOINT = BASE_DIR / "ml" / "checkpoints" / "global_model.json"


def run_centralized_baseline(epochs: int = 15) -> dict[str, float]:
    """Train a centralized model on pooled data from all tenants as a benchmark."""
    print("\n--- Running Centralized Baseline (Pooled Datasets) ---")
    dfs = []
    for tid in ["tenant_aws", "tenant_azure", "tenant_gcp"]:
        p = DATA_DIR / tid / "events.csv"
        if p.exists():
            dfs.append(pd.read_csv(p))

    if not dfs:
        raise FileNotFoundError("Tenant datasets not found.")

    pooled = pd.concat(dfs, ignore_index=True)
    X = pooled[FEATURE_COLUMNS].astype("float32").values
    y = pooled["label"].astype("int64").values

    X_train, _, y_train, _ = train_test_split(X, y, test_size=0.1, random_state=42, stratify=y)

    model = ThreatNeuralNet(input_dim=len(FEATURE_COLUMNS), seed=42)
    for epoch in range(epochs):
        model.train_epoch(X_train, y_train, lr=0.005, batch_size=32)

    # Test on held-out test data
    test_df = pd.read_csv(TEST_DATA)
    X_test = test_df[FEATURE_COLUMNS].astype("float32").values
    y_test = test_df["label"].astype("int64").values

    metrics = model.evaluate(X_test, y_test)
    print(f"Centralized Benchmark -> Acc: {metrics['accuracy']:.4f}, F1: {metrics['f1']:.4f}, Loss: {metrics['loss']:.4f}")
    return metrics


def run_federated_simulation(rounds: int = 5, local_epochs: int = 3, lr: float = 0.005) -> dict[str, Any]:
    print(f"\n=======================================================")
    print(f" SHEN Federated Learning Simulation ({rounds} Rounds)")
    print(f" Multi-Cloud Tenants: AWS (T001), Azure (T002), GCP (T003)")
    print(f"=======================================================")

    coordinator = FederatedCoordinator(
        test_data_path=TEST_DATA,
        checkpoint_path=GLOBAL_CHECKPOINT,
    )

    clients = [
        TenantFLClient("T001", DATA_DIR / "tenant_aws" / "events.csv"),
        TenantFLClient("T002", DATA_DIR / "tenant_azure" / "events.csv"),
        TenantFLClient("T003", DATA_DIR / "tenant_gcp" / "events.csv"),
    ]

    history = []

    for round_idx in range(1, rounds + 1):
        global_params = coordinator.get_global_parameters()
        client_updates = []

        print(f"\n--- Round {round_idx}/{rounds} ---")
        for client in clients:
            # 1. Distribute global model to client
            client.set_parameters(global_params)
            # 2. Local training on private tenant data
            update = client.fit(epochs=local_epochs, lr=lr)
            client_updates.append(update)
            print(f"  [{client.tenant_id}] Samples: {update['num_samples']} | Loss: {update['train_loss']:.4f} | Val Acc: {update['val_accuracy']:.4f}")

        # 3. Federated Averaging aggregation
        coordinator.aggregate_fedavg(client_updates)

        # 4. Evaluate updated global model on held-out multi-cloud test set
        metrics = coordinator.evaluate_global()
        print(f"  >> Global Model Test Acc: {metrics['accuracy']:.4f} | F1: {metrics['f1']:.4f} | Loss: {metrics['loss']:.4f}")

        coordinator.log_round(
            round_id=round_idx,
            num_clients=len(clients),
            metrics=metrics,
            notes=f"FedAvg aggregation with {len(clients)} tenants",
        )

        history.append({
            "round": round_idx,
            "accuracy": metrics["accuracy"],
            "f1": metrics["f1"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "loss": metrics["loss"],
        })

    # Save final global model
    coordinator.save_checkpoint()
    print(f"\nSaved final global model checkpoint to: {GLOBAL_CHECKPOINT}")

    # Centralized comparison
    baseline_metrics = run_centralized_baseline()

    return {
        "rounds": history,
        "final_federated": history[-1],
        "centralized_baseline": baseline_metrics,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SHEN FL Simulation")
    parser.add_argument("--rounds", type=int, default=5, help="Number of FL rounds")
    parser.add_argument("--local-epochs", type=int, default=3, help="Epochs per client per round")
    args = parser.parse_args()

    run_federated_simulation(rounds=args.rounds, local_epochs=args.local_epochs)
