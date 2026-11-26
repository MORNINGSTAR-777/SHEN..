"""SHEN Realistic Cloud Event Generator.

Generates realistic timestamped telemetry for simulated AWS, Azure, and GCP tenants.
Supports both Normal Operations (APIs, DB reads, routine tasks) and Security Attack
Simulations (privilege escalation, container breakout, data exfiltration, cryptomining).
Maintains separate ground-truth labels from model predictions.
"""
from __future__ import annotations
from datetime import datetime, timezone
import random
from typing import Any

TENANTS = [
    {"tenant_id": "T001", "name": "AWS Cloud", "namespace": "tenant-aws"},
    {"tenant_id": "T002", "name": "Azure Cloud", "namespace": "tenant-azure"},
    {"tenant_id": "T003", "name": "Google Cloud", "namespace": "tenant-gcp"},
]

# Normal events pool
BENIGN_TEMPLATES = [
    {
        "rule": "Customer API Gateway Request",
        "priority": "Informational",
        "process_category": "web",
        "event_type": "normal",
        "privilege_indicator": False,
        "network_indicator": True,
        "file_access_indicator": False,
        "frequency_range": (1, 5),
        "proc": "envoy-gateway",
        "output": "HTTP GET /api/v1/orders/status from authenticated client",
    },
    {
        "rule": "Database Microservice Query",
        "priority": "Notice",
        "process_category": "system",
        "event_type": "file",
        "privilege_indicator": False,
        "network_indicator": False,
        "file_access_indicator": True,
        "frequency_range": (2, 8),
        "proc": "postgres-worker",
        "output": "Query executed: SELECT user_id, email FROM app_users WHERE active=1",
    },
    {
        "rule": "Routine Container Healthcheck",
        "priority": "Debug",
        "process_category": "system",
        "event_type": "normal",
        "privilege_indicator": False,
        "network_indicator": False,
        "file_access_indicator": False,
        "frequency_range": (1, 3),
        "proc": "kubelet-prober",
        "output": "Kubelet liveness probe succeeded on port 8080",
    },
    {
        "rule": "Static Asset Cache Sync",
        "priority": "Informational",
        "process_category": "web",
        "event_type": "network",
        "privilege_indicator": False,
        "network_indicator": True,
        "file_access_indicator": False,
        "frequency_range": (1, 4),
        "proc": "nginx-ingress",
        "output": "CDN cache invalidation request processed successfully",
    },
    {
        "rule": "Application Telemetry Dispatch",
        "priority": "Informational",
        "process_category": "system",
        "event_type": "network",
        "privilege_indicator": False,
        "network_indicator": True,
        "file_access_indicator": False,
        "frequency_range": (3, 10),
        "proc": "otel-collector",
        "output": "Dispatched 24 metrics spans to observability collector",
    },
]

# Attack events pool
ATTACK_TEMPLATES = [
    {
        "rule": "Terminal shell in container",
        "priority": "Critical",
        "process_category": "shell",
        "event_type": "process",
        "privilege_indicator": True,
        "network_indicator": False,
        "file_access_indicator": False,
        "frequency_range": (12, 28),
        "proc": "bash",
        "output": "Interactive terminal bash spawned in container web-prod",
    },
    {
        "rule": "Read sensitive file untrusted",
        "priority": "Warning",
        "process_category": "system",
        "event_type": "file",
        "privilege_indicator": False,
        "network_indicator": False,
        "file_access_indicator": True,
        "frequency_range": (6, 16),
        "proc": "cat",
        "output": "Process 'cat' attempted reading credential file /etc/shadow",
    },
    {
        "rule": "High frequency anomalous execution",
        "priority": "Critical",
        "process_category": "other",
        "event_type": "process",
        "privilege_indicator": False,
        "network_indicator": True,
        "file_access_indicator": False,
        "frequency_range": (45, 90),
        "proc": "xmrig",
        "output": "Compute spike: unrecognized binary mining cryptocurrency to external pool",
    },
    {
        "rule": "Suspicious outbound connection to C2",
        "priority": "Critical",
        "process_category": "web",
        "event_type": "network",
        "privilege_indicator": False,
        "network_indicator": True,
        "file_access_indicator": False,
        "frequency_range": (20, 50),
        "proc": "curl",
        "output": "Outbound connection initiated to known malicious C2 IP: 198.51.100.42:4444",
    },
    {
        "rule": "Privilege escalation via setuid",
        "priority": "Alert",
        "process_category": "system",
        "event_type": "privilege",
        "privilege_indicator": True,
        "network_indicator": False,
        "file_access_indicator": False,
        "frequency_range": (8, 22),
        "proc": "sudo",
        "output": "User www-data invoked sudo without administrative token",
    },
]


def generate_event(mode: str = "attack_simulation",
                   tenant_override: str | None = None,
                   force_suspicious: bool | None = None,
                   coordinated_signature: str | None = None) -> dict[str, Any]:
    """Generate a single timestamped event with ground-truth labels."""
    # Choose tenant
    if tenant_override:
        tenant = next((t for t in TENANTS if t["tenant_id"] == tenant_override), random.choice(TENANTS))
    else:
        tenant = random.choice(TENANTS)

    # Determine if suspicious
    if force_suspicious is not None:
        is_attack = force_suspicious
    elif mode == "normal_operations":
        is_attack = random.random() < 0.05  # 5% rare anomalies in normal mode
    else:
        is_attack = random.random() < 0.45  # 45% attack density in simulation mode

    now = datetime.now(timezone.utc)
    hour = now.hour

    if is_attack:
        template = random.choice(ATTACK_TEMPLATES)
        ground_truth = 1
        # If coordinated attack requested, set matching signature
        if coordinated_signature:
            sig_parts = coordinated_signature.split(":")
            if len(sig_parts) == 3:
                template = dict(template)
                template["event_type"] = sig_parts[0]
                template["process_category"] = sig_parts[1]
                template["priority"] = sig_parts[2]
    else:
        template = random.choice(BENIGN_TEMPLATES)
        ground_truth = 0

    freq = random.randint(template["frequency_range"][0], template["frequency_range"][1])

    event_payload = {
        "namespace": tenant["namespace"],
        "tenant_id": tenant["tenant_id"],
        "time": now.isoformat(),
        "timestamp": now.isoformat(),
        "rule": template["rule"],
        "priority": template["priority"],
        "process_category": template["process_category"],
        "event_type": template["event_type"],
        "privilege_indicator": template["privilege_indicator"],
        "network_indicator": template["network_indicator"],
        "file_access_indicator": template["file_access_indicator"],
        "frequency": freq,
        "event_frequency": freq,
        "hour_of_day": hour,
        "output": f"[{tenant['tenant_id']}] {template['output']}",
        "output_fields": {
            "k8s.ns.name": tenant["namespace"],
            "proc.name": template["proc"],
        },
        "ground_truth": ground_truth,
    }

    return event_payload
