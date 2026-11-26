"""Utility wrapper to expose a PyTorch model with the same get/set weight API as the NumPy implementation.
Allows Flower to exchange model parameters as plain NumPy arrays.
"""
from __future__ import annotations
from typing import Any

try:
    import torch
    from .model import ThreatMLP
    HAS_TORCH = True
except ImportError:
    torch = None
    ThreatMLP = None
    HAS_TORCH = False


class TorchModelWrapper:
    """Wraps ThreatMLP so that get_weights returns a dict of NumPy arrays
    and set_weights accepts a dict of NumPy arrays.
    """

    def __init__(self) -> None:
        if not HAS_TORCH:
            raise ImportError("PyTorch is not installed. Use NumPy ThreatNeuralNet instead.")
        self.model = ThreatMLP()
        self.model.to(torch.device("cpu"))

    def get_weights(self) -> dict[str, Any]:
        return {k: v.detach().cpu().numpy() for k, v in self.model.state_dict().items()}

    def set_weights(self, weights: dict[str, Any]) -> None:
        state = {k: torch.tensor(v) for k, v in weights.items()}
        self.model.load_state_dict(state, strict=True)
