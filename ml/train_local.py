"""Train a local threat detection model from a tenant-specific CSV.

Supports both pure NumPy ThreatNeuralNet (default) and PyTorch ThreatMLP.
Produces classification reports, confusion matrices, and checkpoint files.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

from ml.features import FEATURE_COLUMNS
from ml.model import ThreatNeuralNet


def train_local(csv_path: str | Path, output_path: str | Path,
                epochs: int = 15, lr: float = 0.005, batch_size: int = 32) -> dict[str, float]:
    csv_file = Path(csv_path)
    if not csv_file.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_file}")

    frame = pd.read_csv(csv_file)
    missing = set(FEATURE_COLUMNS + ["label"]) - set(frame.columns)
    if missing:
        raise ValueError(f"CSV is missing required columns: {sorted(missing)}")

    X = frame[FEATURE_COLUMNS].astype("float32").values
    y = frame["label"].astype("int64").values

    if set(pd.unique(y)) - {0, 1}:
        raise ValueError("label must contain only 0 (normal) and 1 (suspicious)")
    if len(set(y)) < 2:
        raise ValueError("Training data must contain both classes")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = ThreatNeuralNet(input_dim=len(FEATURE_COLUMNS), seed=42)

    for epoch in range(epochs):
        loss = model.train_epoch(X_train, y_train, lr=lr, batch_size=batch_size)
        if (epoch + 1) % 5 == 0 or epoch == epochs - 1:
            eval_metrics = model.evaluate(X_train, y_train)
            print(f"Epoch {epoch + 1:02d}/{epochs} - Loss: {loss:.4f} - Train Acc: {eval_metrics['accuracy']:.4f}")

    # Evaluate on test set
    metrics = model.evaluate(X_test, y_test)
    preds = model.predict(X_test)

    print("\n--- Evaluation on Test Split ---")
    print(classification_report(y_test, preds, target_names=["Normal", "Suspicious"], zero_division=0))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, preds))

    out_file = Path(output_path)
    model.save_checkpoint(out_file)
    print(f"Saved model checkpoint to: {out_file}")

    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="SHEN Local Model Trainer")
    parser.add_argument("--csv", required=True, help="Path to tenant-local labeled CSV")
    parser.add_argument("--output", default="ml/checkpoints/local_model.json", help="Path to save model checkpoint")
    parser.add_argument("--epochs", type=int, default=15, help="Number of training epochs")
    parser.add_argument("--batch-size", type=int, default=32, help="Mini-batch size")
    parser.add_argument("--lr", type=float, default=0.005, help="Learning rate")
    args = parser.parse_args()

    train_local(args.csv, args.output, epochs=args.epochs, lr=args.lr, batch_size=args.batch_size)


if __name__ == "__main__":
    main()
