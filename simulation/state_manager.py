"""SHEN Simulation State Manager."""
from __future__ import annotations
import threading
from datetime import datetime, timezone
from typing import Any, Optional


class SimulationStateManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.session_id: Optional[str] = None
        self.mode: str = "attack_simulation"
        self.status: str = "idle"  # idle, initializing, running, paused, stopping, completed, failed
        self.speed: float = 1.0     # 0.5, 1.0, 2.0, 4.0
        self.started_at: Optional[str] = None
        self.total_events: int = 0
        self.normal_events: int = 0
        self.suspicious_events: int = 0
        self.incidents_count: int = 0

    def start(self, session_id: str, mode: str, speed: float = 1.0) -> None:
        with self._lock:
            self.session_id = session_id
            self.mode = mode
            self.speed = speed
            self.status = "running"
            self.started_at = datetime.now(timezone.utc).isoformat()
            self.total_events = 0
            self.normal_events = 0
            self.suspicious_events = 0
            self.incidents_count = 0

    def pause(self) -> None:
        with self._lock:
            if self.status == "running":
                self.status = "paused"

    def resume(self) -> None:
        with self._lock:
            if self.status == "paused":
                self.status = "running"

    def stop(self) -> None:
        with self._lock:
            self.status = "completed"

    def reset(self) -> None:
        with self._lock:
            self.session_id = None
            self.status = "idle"
            self.total_events = 0
            self.normal_events = 0
            self.suspicious_events = 0
            self.incidents_count = 0

    def set_speed(self, speed: float) -> None:
        with self._lock:
            self.speed = max(0.25, min(4.0, speed))

    def record_event(self, is_suspicious: bool) -> None:
        with self._lock:
            self.total_events += 1
            if is_suspicious:
                self.suspicious_events += 1
            else:
                self.normal_events += 1

    def increment_incident(self) -> None:
        with self._lock:
            self.incidents_count += 1

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "session_id": self.session_id,
                "mode": self.mode,
                "status": self.status,
                "speed": self.speed,
                "started_at": self.started_at,
                "total_events": self.total_events,
                "normal_events": self.normal_events,
                "suspicious_events": self.suspicious_events,
                "incidents_count": self.incidents_count,
            }


state_manager = SimulationStateManager()
