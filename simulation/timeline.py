"""SHEN Simulation Chronological Timeline."""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any


class SimulationTimeline:
    def __init__(self, max_items: int = 150) -> None:
        self.max_items = max_items
        self.milestones: list[dict[str, Any]] = []

    def record(self, milestone_type: str, title: str, description: str,
               tenant_id: str = "GLOBAL", severity: str = "info",
               metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        item = {
            "id": len(self.milestones) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "type": milestone_type,
            "title": title,
            "description": description,
            "tenant_id": tenant_id,
            "severity": severity,
            "metadata": metadata or {},
        }
        self.milestones.append(item)
        if len(self.milestones) > self.max_items:
            self.milestones = self.milestones[-self.max_items:]
        return item

    def get_all(self) -> list[dict[str, Any]]:
        return list(reversed(self.milestones))

    def clear(self) -> None:
        self.milestones.clear()


timeline = SimulationTimeline()
