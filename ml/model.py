"""SHEN Shared Threat MLP Neural Network.

Implements the 8 -> 64 -> 32 -> 2 architecture for runtime threat detection.
Provides dual execution:
  1. Pure NumPy ThreatNeuralNet (zero-dependency, always works everywhere).
  2. PyTorch ThreatMLP (when PyTorch is available).
Both expose identical weight export/import protocols for Federated Averaging (FedAvg).
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Optional
import numpy as np

# Try importing torch if available
try:
    import torch
    from torch import nn
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False
    torch = None
    nn = None


class ThreatNeuralNet:
    """Zero-dependency NumPy neural network matching the SHEN MLP architecture:

    Input: 8 features
    Hidden 1: 64 units, ReLU, 20% Dropout (during training)
    Hidden 2: 32 units, ReLU
    Output: 2 logits (0: normal, 1: suspicious)
    """

    def __init__(self, input_dim: int = 8, hidden1: int = 64, hidden2: int = 32,
                 num_classes: int = 2, seed: int = 42) -> None:
        self.input_dim = input_dim
        self.hidden1 = hidden1
        self.hidden2 = hidden2
        self.num_classes = num_classes
        rng = np.random.default_rng(seed)

        # He / Kaiming normal initialization
        self.W1 = rng.normal(0, np.sqrt(2.0 / input_dim), (input_dim, hidden1)).astype(np.float32)
        self.b1 = np.zeros((1, hidden1), dtype=np.float32)

        self.W2 = rng.normal(0, np.sqrt(2.0 / hidden1), (hidden1, hidden2)).astype(np.float32)
        self.b2 = np.zeros((1, hidden2), dtype=np.float32)

        self.W3 = rng.normal(0, np.sqrt(2.0 / hidden2), (hidden2, num_classes)).astype(np.float32)
        self.b3 = np.zeros((1, num_classes), dtype=np.float32)

        # Adam optimizer state
        self._init_optimizer()

    def _init_optimizer(self) -> None:
        self.m = {k: np.zeros_like(v) for k, v in self.get_weights().items()}
        self.v = {k: np.zeros_like(v) for k, v in self.get_weights().items()}
        self.t = 0

    def get_weights(self) -> dict[str, np.ndarray]:
        """Export parameters as dictionary of arrays for FedAvg."""
        return {
            "W1": self.W1.copy(),
            "b1": self.b1.copy(),
            "W2": self.W2.copy(),
            "b2": self.b2.copy(),
            "W3": self.W3.copy(),
            "b3": self.b3.copy(),
        }

    def set_weights(self, weights: dict[str, np.ndarray]) -> None:
        """Load aggregated parameters from coordinator."""
        self.W1 = weights["W1"].astype(np.float32)
        self.b1 = weights["b1"].astype(np.float32)
        self.W2 = weights["W2"].astype(np.float32)
        self.b2 = weights["b2"].astype(np.float32)
        self.W3 = weights["W3"].astype(np.float32)
        self.b3 = weights["b3"].astype(np.float32)

    def forward(self, X: np.ndarray, training: bool = False, dropout_rate: float = 0.2) -> tuple[np.ndarray, dict[str, Any]]:
        """Forward pass with ReLU activations and inverted dropout."""
        z1 = np.dot(X, self.W1) + self.b1
        a1 = np.maximum(0, z1)

        mask1 = np.ones_like(a1)
        if training and dropout_rate > 0:
            mask1 = (np.random.rand(*a1.shape) >= dropout_rate) / (1.0 - dropout_rate)
            a1 = a1 * mask1

        z2 = np.dot(a1, self.W2) + self.b2
        a2 = np.maximum(0, z2)

        logits = np.dot(a2, self.W3) + self.b3

        cache = {
            "X": X, "z1": z1, "a1": a1, "mask1": mask1,
            "z2": z2, "a2": a2, "logits": logits
        }
        return logits, cache

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """Compute softmax probabilities."""
        X_arr = np.atleast_2d(np.asarray(X, dtype=np.float32))
        logits, _ = self.forward(X_arr, training=False)
        shift_logits = logits - np.max(logits, axis=1, keepdims=True)
        exp_logits = np.exp(shift_logits)
        return exp_logits / np.sum(exp_logits, axis=1, keepdims=True)

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict class labels (0=normal, 1=suspicious)."""
        probs = self.predict_proba(X)
        return np.argmax(probs, axis=1)

    def train_epoch(self, X: np.ndarray, y: np.ndarray, lr: float = 0.005,
                    batch_size: int = 32) -> float:
        """Train one epoch using mini-batch gradient descent with Adam optimizer."""
        num_samples = len(X)
        indices = np.random.permutation(num_samples)
        total_loss = 0.0
        num_batches = int(np.ceil(num_samples / batch_size))

        beta1 = 0.9
        beta2 = 0.999
        eps = 1e-8

        for b in range(num_batches):
            batch_idx = indices[b * batch_size : min((b + 1) * batch_size, num_samples)]
            X_b = X[batch_idx]
            y_b = y[batch_idx]
            n_b = len(X_b)

            logits, cache = self.forward(X_b, training=True)

            # Softmax cross entropy
            shift = logits - np.max(logits, axis=1, keepdims=True)
            probs = np.exp(shift) / np.sum(np.exp(shift), axis=1, keepdims=True)
            loss = -np.mean(np.log(probs[np.arange(n_b), y_b] + 1e-12))
            total_loss += loss

            # Backpropagation
            dlogits = probs.copy()
            dlogits[np.arange(n_b), y_b] -= 1.0
            dlogits /= n_b

            dW3 = np.dot(cache["a2"].T, dlogits)
            db3 = np.sum(dlogits, axis=0, keepdims=True)

            da2 = np.dot(dlogits, self.W3.T)
            dz2 = da2 * (cache["z2"] > 0)

            dW2 = np.dot(cache["a1"].T, dz2)
            db2 = np.sum(dz2, axis=0, keepdims=True)

            da1 = np.dot(dz2, self.W2.T) * cache["mask1"]
            dz1 = da1 * (cache["z1"] > 0)

            dW1 = np.dot(cache["X"].T, dz1)
            db1 = np.sum(dz1, axis=0, keepdims=True)

            grads = {"W1": dW1, "b1": db1, "W2": dW2, "b2": db2, "W3": dW3, "b3": db3}

            # Adam update
            self.t += 1
            for k in grads:
                self.m[k] = beta1 * self.m[k] + (1 - beta1) * grads[k]
                self.v[k] = beta2 * self.v[k] + (1 - beta2) * (grads[k] ** 2)
                m_hat = self.m[k] / (1.0 - beta1 ** self.t)
                v_hat = self.v[k] / (1.0 - beta2 ** self.t)
                delta = lr * m_hat / (np.sqrt(v_hat) + eps)

                if k == "W1": self.W1 -= delta
                elif k == "b1": self.b1 -= delta
                elif k == "W2": self.W2 -= delta
                elif k == "b2": self.b2 -= delta
                elif k == "W3": self.W3 -= delta
                elif k == "b3": self.b3 -= delta

        return float(total_loss / max(1, num_batches))

    def evaluate(self, X: np.ndarray, y: np.ndarray) -> dict[str, float]:
        """Compute evaluation metrics: loss, accuracy, precision, recall, F1."""
        probs = self.predict_proba(X)
        preds = np.argmax(probs, axis=1)
        loss = -np.mean(np.log(probs[np.arange(len(y)), y] + 1e-12))
        accuracy = float(np.mean(preds == y))

        tp = int(np.sum((preds == 1) & (y == 1)))
        fp = int(np.sum((preds == 1) & (y == 0)))
        fn = int(np.sum((preds == 0) & (y == 1)))
        tn = int(np.sum((preds == 0) & (y == 0)))

        precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

        return {
            "loss": float(loss),
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        }

    def save_checkpoint(self, path: Path | str, model_id: str = "global_model") -> None:
        """Save model weights and metadata to JSON (and persistent DB if available)."""
        target = Path(path)
        data = {
            "input_dim": self.input_dim,
            "hidden1": self.hidden1,
            "hidden2": self.hidden2,
            "num_classes": self.num_classes,
            "weights": {k: v.tolist() for k, v in self.get_weights().items()},
        }
        # Try persisting to database first for serverless durability
        try:
            from database.db import save_model_checkpoint
            save_model_checkpoint(model_id, data)
        except Exception:
            pass

        # Also write to filesystem if writable, otherwise fallback to /tmp
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "w", encoding="utf-8") as f:
                json.dump(data, f)
        except (OSError, PermissionError):
            try:
                import tempfile
                tmp_target = Path(tempfile.gettempdir()) / target.name
                with open(tmp_target, "w", encoding="utf-8") as f:
                    json.dump(data, f)
            except Exception:
                pass

    @classmethod
    def load_checkpoint(cls, path: Path | str, model_id: str = "global_model") -> ThreatNeuralNet:
        """Load model from saved JSON checkpoint or database."""
        data = None
        # Try loading from database first (for serverless persistence)
        try:
            from database.db import get_model_checkpoint
            data = get_model_checkpoint(model_id)
        except Exception:
            data = None

        if not data:
            p = Path(path)
            if not p.exists():
                import tempfile
                tmp_p = Path(tempfile.gettempdir()) / p.name
                if tmp_p.exists():
                    p = tmp_p
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)

        net = cls(
            input_dim=data["input_dim"],
            hidden1=data["hidden1"],
            hidden2=data["hidden2"],
            num_classes=data["num_classes"],
        )
        weights = {k: np.array(v, dtype=np.float32) for k, v in data["weights"].items()}
        net.set_weights(weights)
        return net


# Optional PyTorch definition when torch is installed
if HAS_TORCH:
    class ThreatMLP(nn.Module):
        def __init__(self, input_dim: int = 8, num_classes: int = 2) -> None:
            super().__init__()
            self.network = nn.Sequential(
                nn.Linear(input_dim, 64),
                nn.ReLU(),
                nn.Dropout(p=0.2),
                nn.Linear(64, 32),
                nn.ReLU(),
                nn.Linear(32, num_classes),
            )

        def forward(self, features: torch.Tensor) -> torch.Tensor:
            return self.network(features)
else:
    ThreatMLP = ThreatNeuralNet  # Alias to NumPy implementation if torch not available
