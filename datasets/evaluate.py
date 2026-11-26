"""SHEN Dataset Evaluation Suite.

Evaluates trained model checkpoints against candidate cybersecurity datasets or
cross-evaluates models across independent benchmarks (e.g., ToN-IoT vs UNSW-NB15).
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any
import numpy as np

from datasets.loaders import load_dataset_csv
from datasets.label_mapper import map_labels
from datasets.feature_mapper import map_dataset_to_canonical_features
from datasets.split_data import split_features_labels
from ml.model import ThreatNeuralNet
from ml.evaluation import compute_metrics

CHECKPOINTS_DIR = Path(__file__).resolve().parent.parent / "ml" / "checkpoints"


def evaluate_model_on_dataset(checkpoint_path: Path | str,
                             dataset_key: str = "unsw_nb15") -> dict[str, Any]:
    """Evaluate a saved model against a dataset."""
    cp_path = Path(checkpoint_path)
    if not cp_path.exists():
        raise FileNotFoundError(f"Model checkpoint not found at: {cp_path}")

    net = ThreatNeuralNet.load_checkpoint(cp_path)
    df = load_dataset_csv(dataset_key)

    y_binary, _ = map_labels(df, dataset_key)
    X_canonical = map_dataset_to_canonical_features(df, dataset_key)

    splits = split_features_labels(X_canonical, y_binary, test_size=0.3)

    probs = net.predict_proba(splits["X_test"])
    preds = np.argmax(probs, axis=1)

    metrics = compute_metrics(splits["y_test"], preds)
    return {
        "model_checkpoint": cp_path.name,
        "evaluation_dataset": dataset_key,
        "metrics": metrics,
        "status": "evaluated",
    }
