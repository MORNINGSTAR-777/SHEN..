"""SHEN Scenario Engine.

Executes structured attack scenarios and coordinated multi-cloud campaigns.
"""
from __future__ import annotations
from typing import Any
import random

from simulation.event_generator import generate_event


class ScenarioEngine:
    def __init__(self) -> None:
        self.step_index = 0
        self.coordinated_signature = "process:shell:critical"

    def next_event(self, mode: str) -> dict[str, Any]:
        """Produce the next realistic event according to scenario progression."""
        self.step_index += 1

        if mode == "normal_operations":
            return generate_event(mode="normal_operations")

        # In attack simulation mode, periodically inject coordinated cross-cloud attacks
        if self.step_index % 6 == 3:
            # Trigger coordinated event on AWS
            return generate_event(
                mode="attack_simulation",
                tenant_override="T001",
                force_suspicious=True,
                coordinated_signature=self.coordinated_signature,
            )
        elif self.step_index % 6 == 4:
            # Trigger coordinated event on Azure with the SAME signature
            return generate_event(
                mode="attack_simulation",
                tenant_override="T002",
                force_suspicious=True,
                coordinated_signature=self.coordinated_signature,
            )
        elif self.step_index % 6 == 5:
            # Trigger coordinated event on GCP with the SAME signature
            return generate_event(
                mode="attack_simulation",
                tenant_override="T003",
                force_suspicious=True,
                coordinated_signature=self.coordinated_signature,
            )
        else:
            return generate_event(mode="attack_simulation")


scenario_engine = ScenarioEngine()
