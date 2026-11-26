"""SHEN Tenant Simulator.

Maintains runtime status and sensor telemetry for each of the three cloud environments:
- AWS (T001)
- Azure (T002)
- GCP (T003)
"""
from __future__ import annotations
from typing import Any
from datetime import datetime, timezone


class TenantSimulator:
    def __init__(self, tenant_id: str, name: str, namespace: str, cloud_profile: str) -> None:
        self.tenant_id = tenant_id
        self.name = name
        self.namespace = namespace
        self.cloud_profile = cloud_profile
        self.status = "active"
        self.requests_processed = 0
        self.normal_events = 0
        self.suspicious_events = 0
        self.sensor_status = "monitoring"
        self.detection_status = "ready"
        self.last_event_at: str | None = None

    def record_event(self, is_suspicious: bool) -> dict[str, Any]:
        self.requests_processed += 1
        now = datetime.now(timezone.utc).isoformat()
        self.last_event_at = now
        if is_suspicious:
            self.suspicious_events += 1
            self.detection_status = "threat_flagged"
            self.sensor_status = "alerting"
        else:
            self.normal_events += 1
            self.detection_status = "normal"
            self.sensor_status = "monitoring"

        return self.get_state()

    def get_state(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "tenant_name": self.name,
            "namespace": self.namespace,
            "cloud_profile": self.cloud_profile,
            "status": self.status,
            "requests_processed": self.requests_processed,
            "normal_events": self.normal_events,
            "suspicious_events": self.suspicious_events,
            "sensor_status": self.sensor_status,
            "detection_status": self.detection_status,
            "last_event_at": self.last_event_at,
        }

    def reset(self) -> None:
        self.requests_processed = 0
        self.normal_events = 0
        self.suspicious_events = 0
        self.sensor_status = "monitoring"
        self.detection_status = "ready"
        self.last_event_at = None
