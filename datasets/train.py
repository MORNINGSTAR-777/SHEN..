"""SHEN Dataset-Driven Model Training.

Trains ThreatMLP on real cybersecurity research datasets (ToN-IoT, CSE-CIC-IDS2018, UNSW-NB15).
Saves versioned model checkpoints and full training metadata.
"""
from __future__ import annotations
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import numpy as np

from datasets.loaders import load_dataset_csv
from datasets.label_mapper import map_labels
from datasets.feature_mapper import map_dataset_to_canonical_features
from datasets.preprocess import DatasetPreprocessor
from datasets.split_data import split_features_labels
from ml.model import ThreatNeuralNet, ThreatMLP, HAS_TORCH
from ml.evaluation import compute_metrics

CHECKPOINTS_DIR = Path(__file__).resolve().parent.parent / "ml" / "checkpoints"


def train_on_dataset(dataset_key: str = "ton_iot",
                     epochs: int = 5,
                     lr: float = 0.005,
                     batch_size: int = 32,
                     save_checkpoint: bool = True) -> dict[str, Any]:
    """Train ThreatMLP on a specified cybersecurity dataset."""
    print(f"[*] Ingesting and mapping dataset: {dataset_key}...")
    df = load_dataset_csv(dataset_key)

    # 1. Map labels
    y_binary, y_categories = map_labels(df, dataset_key)

    # 2. Map canonical features
    X_canonical = map_dataset_to_canonical_features(df, dataset_key)

    # 3. Clean and scale
    preprocessor = DatasetPreprocessor()
    X_clean = preprocessor.clean(X_canonical)
    y_clean = y_binary.loc[X_clean.index]

    # 4. Stratified Split
    splits = split_features_labels(X_clean, y_clean, test_size=0.2, val_size=0.1)

    # 5. Initialize Model
    net = ThreatNeuralNet(input_dim=8, hidden1=64, hidden2=32, num_classes=2, seed=42)

    # 6. Training Loop
    epoch_losses = []
    for ep in range(epochs):
        loss = net.train_epoch(splits["X_train"], splits["y_train"], lr=lr, batch_size=batch_size)
        epoch_losses.append(loss)

    # 7. Evaluate on held-out test split
    test_probs = net.predict_proba(splits["X_test"])
    test_preds = np.argmax(test_probs, axis=1)
    metrics = compute_metrics(splits["y_test"], test_preds)

    checkpoint_path = None
    if save_checkpoint:
        CHECKPOINTS_DIR.mkdir(parents=True, exist_ok=True)
        version_tag = f"{dataset_key}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        checkpoint_path = CHECKPOINTS_DIR / f"{dataset_key}_model.json"

        checkpoint_data = {
            "model_name": f"ThreatMLP-{dataset_key.upper()}",
            "version": version_tag,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "dataset_source": dataset_key,
            "input_dim": 8,
            "hidden1": 64,
            "hidden2": 32,
            "num_classes": 2,
            "weights": {k: v.tolist() for k, v in net.get_weights().items()},
            "evaluation_metrics": metrics,
            "training_samples": splits["train_size"],
            "test_samples": splits["test_size"],
        }
        with open(checkpoint_path, "w", encoding="utf-8") as f:
            json.dump(checkpoint_data, f, indent=2)
        print(f"[+] Saved versioned checkpoint to: {checkpoint_path}")

    return {
        "dataset_key": dataset_key,
        "epochs": epochs,
        "final_loss": round(float(epoch_losses[-1]), 4),
        "test_metrics": metrics,
        "checkpoint_path": str(checkpoint_path) if checkpoint_path else None,
        "status": "success",
    }


if __name__ == "__main__":
    result = train_on_dataset("ton_iot", epochs=4)
    print("Training Complete:", result["test_metrics"])
