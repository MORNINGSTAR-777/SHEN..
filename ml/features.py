"""Fixed, shared feature contract for Project 170.

Do not fit a different categorical encoder or scaler independently per tenant.
Change this file only when you version and redistribute the feature schema.
"""
from __future__ import annotations
from typing import Any

FEATURE_COLUMNS = [
    "event_type_code",
    "process_category_code",
    "priority_code",
    "privilege_indicator",
    "network_indicator",
    "event_frequency",
    "hour_of_day",
    "file_access_indicator",
]

EVENT_TYPES = {"normal": 0, "process": 1, "file": 2, "network": 3, "privilege": 4, "unknown": 5}
PROCESS_TYPES = {"web": 0, "shell": 1, "package_manager": 2, "system": 3, "other": 4}
PRIORITIES = {"debug": 0, "informational": 1, "notice": 2, "warning": 3, "error": 4, "critical": 5, "alert": 6, "emergency": 7}


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def event_to_features(event: dict[str, Any]) -> list[float]:
    """Convert one normalized event to the fixed eight-feature vector.

    The mapping is an initial scaffold. Validate and refine it against the
    actual Falco payloads and your labeled dataset before reporting results.
    """
    event_type = str(event.get("event_type", "unknown")).lower()
    process = str(event.get("process_category", "other")).lower()
    priority = str(event.get("priority", "informational")).lower()
    timestamp_hour = _safe_int(event.get("hour_of_day", 0)) % 24
    return [
        float(EVENT_TYPES.get(event_type, EVENT_TYPES["unknown"])),
        float(PROCESS_TYPES.get(process, PROCESS_TYPES["other"])),
        float(PRIORITIES.get(priority, 1)),
        float(bool(event.get("privilege_indicator", False))),
        float(bool(event.get("network_indicator", False))),
        float(max(0, _safe_int(event.get("event_frequency", 1)))),
        float(timestamp_hour),
        float(bool(event.get("file_access_indicator", False))),
    ]
