"""SHEN ML Model Evaluation and Benchmarking Suite.

Provides standardized evaluation metrics for ThreatMLP and baseline models:
- Accuracy, Precision, Recall, F1 Score
- Confusion Matrix (TP, FP, FN, TN)
- False Positive Rate (FPR), False Negative Rate (FNR)
- Per-class performance breakdown and sample metrics
"""
from __future__ import annotations
from typing import Any
import numpy as np


def compute_metrics(y_true: list[int] | np.ndarray,
                    y_pred: list[int] | np.ndarray,
                    y_prob: Optional[list[float] | np.ndarray] = None) -> dict[str, Any]:
    y_t = np.asarray(y_true, dtype=np.int64)
    y_p = np.asarray(y_pred, dtype=np.int64)

    if len(y_t) == 0:
        return {
            "accuracy": 0.0,
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "fpr": 0.0,
            "fnr": 0.0,
            "confusion_matrix": {"tp": 0, "fp": 0, "fn": 0, "tn": 0},
            "samples": 0,
            "class_distribution": {"normal": 0, "suspicious": 0},
        }

    tp = int(np.sum((y_p == 1) & (y_t == 1)))
    fp = int(np.sum((y_p == 1) & (y_t == 0)))
    fn = int(np.sum((y_p == 0) & (y_t == 1)))
    tn = int(np.sum((y_p == 0) & (y_t == 0)))

    total = len(y_t)
    accuracy = float((tp + tn) / total) if total > 0 else 0.0
    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    num_normal = int(np.sum(y_t == 0))
    num_suspicious = int(np.sum(y_t == 1))

    return {
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "samples": total,
        "class_distribution": {
            "normal": num_normal,
            "suspicious": num_suspicious,
            "suspicious_ratio": round(num_suspicious / max(1, total), 3),
        },
    }
