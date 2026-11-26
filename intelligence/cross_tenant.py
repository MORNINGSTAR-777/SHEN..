"""SHEN Cross-Cloud Intelligence & Correlation Engine.

Correlates sanitized runtime threat signatures across independent simulated cloud
tenants (AWS, Azure, GCP) over sliding time windows. When an identical threat pattern
strikes multiple cloud boundaries within the correlation window, it creates or updates a
Coordinated Cross-Cloud Security Incident and escalates the contextual risk score.
"""
from __future__ import annotations
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from database.db import record_or_update_incident, record_incident, get_incidents


def build_specific_signature(event: dict[str, Any]) -> str:
    """Construct specific, meaningful correlation signature from rule, binary, and network targets."""
    rule = event.get("rule", "runtime_event")
    rule_token = re.sub(r'[^a-zA-Z0-9]+', '_', rule).strip('_').lower()[:24]

    output_fields = event.get("output_fields") or {}
    proc_name = str(output_fields.get("proc.name", event.get("process_category", "unknown"))).lower()
    proc_token = re.sub(r'[^a-zA-Z0-9]+', '_', proc_name).strip('_').lower()[:16]

    net_token = ""
    if event.get("network_indicator"):
        rport = str(output_fields.get("fd.rport", ""))
        rip = str(output_fields.get("fd.rip", ""))
        if rport:
            net_token = f"p{rport}"
        elif rip:
            net_token = "net"

    parts = [rule_token, proc_token]
    if net_token:
        parts.append(net_token)
    return ":".join(parts)


class CrossTenantIntelligenceCoordinator:
    def __init__(self, window_seconds: int = 300, minimum_tenants: int = 2) -> None:
        self.window_seconds = window_seconds
        self.minimum_tenants = minimum_tenants
        self.recent_events: list[dict[str, Any]] = []

    def ingest_event_metadata(self, event: dict[str, Any]) -> dict[str, Any] | None:
        """Ingest sanitized metadata of an event and test for cross-tenant correlation."""
        # Require relevant suspicious evidence before creating a threat incident
        is_suspicious = bool(event.get("is_suspicious", False))
        priority = str(event.get("priority", "info")).lower()
        is_high_risk = priority in ["critical", "high", "alert", "emergency"]
        if not (is_suspicious or is_high_risk):
            return None

        self.recent_events.append(event)
        if len(self.recent_events) > 300:
            self.recent_events = self.recent_events[-300:]

        signature = str(event.get("sanitized_signature") or build_specific_signature(event))
        matching_events = [e for e in self.recent_events if (e.get("sanitized_signature") or build_specific_signature(e)) == signature]

        tenants = {str(e.get("tenant_id")) for e in matching_events if e.get("tenant_id")}
        if len(tenants) < self.minimum_tenants:
            return None

        # Check time window
        timestamps = []
        for e in matching_events:
            try:
                ts = datetime.fromisoformat(str(e["timestamp"]).replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                timestamps.append(ts)
            except Exception:
                continue

        if len(timestamps) < self.minimum_tenants:
            return None

        delta = (max(timestamps) - min(timestamps)).total_seconds()
        if delta > self.window_seconds:
            return None

        # Coordinated incident detected / updated
        event_ids = [int(e["event_id"]) for e in matching_events if e.get("event_id") is not None]
        if not event_ids and event.get("event_id"):
            event_ids = [int(event["event_id"])]

        tenant_list = sorted(list(tenants))

        title = f"Coordinated Multi-Cloud Attack [{signature}] ({len(tenant_list)} Clouds, {len(event_ids)} Events)"
        desc = (
            f"Cross-tenant correlation observed: Specific attack signature '{signature}' "
            f"detected across multiple clouds ({', '.join(tenant_list)}) within {int(delta)} seconds."
        )

        incident_id, is_new = record_or_update_incident(
            title=title,
            description=desc,
            signature=signature,
            severity="critical" if len(tenant_list) >= 3 else "high",
            risk_score=92.5 if len(tenant_list) >= 3 else 85.0,
            tenant_ids=tenant_list,
            event_ids=event_ids,
            window_seconds=self.window_seconds,
        )

        return {
            "incident_id": incident_id,
            "signature": signature,
            "tenant_ids": tenant_list,
            "event_ids": event_ids,
            "time_delta_seconds": int(delta),
            "severity": "critical" if len(tenant_list) >= 3 else "high",
            "context_risk": 90.0 if len(tenant_list) >= 3 else 75.0,
            "is_new": is_new,
        }


# Maintain backward-compatible function
def find_repeated_signatures(events: list[dict[str, Any]], window_seconds: int = 300,
                             minimum_tenants: int = 2) -> list[dict[str, Any]]:
    coordinator = CrossTenantIntelligenceCoordinator(window_seconds, minimum_tenants)
    coordinator.recent_events = list(events)
    alerts = []
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        signature = str(event.get("sanitized_signature") or build_specific_signature(event))
        grouped[signature].append(event)

    for signature, group in grouped.items():
        tenants = {str(item.get("tenant_id", "")) for item in group}
        if len(tenants) >= minimum_tenants:
            alerts.append({
                "type": "cross_tenant_pattern",
                "signature": signature,
                "tenant_ids": sorted(tenants),
                "event_count": len(group),
            })
    return alerts


cross_tenant_coordinator = CrossTenantIntelligenceCoordinator()

