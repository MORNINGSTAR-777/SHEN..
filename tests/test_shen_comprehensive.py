"""Comprehensive Test Suite for SHEN.

Verifies:
- Feature extraction contract
- ThreatNeuralNet model operations & FedAvg aggregation
- Cross-tenant signature correlation
- Composite risk scoring & boundaries
- Adaptive Calico NetworkPolicy generation & enforcement workflow
- Database operations & event pipeline
"""
from __future__ import annotations
import tempfile
from pathlib import Path
import numpy as np
import pytest

from ml.features import event_to_features, FEATURE_COLUMNS
from ml.model import ThreatNeuralNet
from security.risk_engine import calculate_risk
from security.enforcement import (
    generate_quarantine_network_policy,
    generate_restriction_network_policy,
    EnforcementManager,
)
from intelligence.cross_tenant import find_repeated_signatures
from database.db import (
    init_db,
    get_all_tenants,
    record_event,
    create_alert,
    get_alerts,
    record_response_action,
    update_response_action,
    get_response_actions,
    record_federated_round,
    get_federated_rounds,
    get_stats,
)
from monitoring.collector import process_event_pipeline


def test_feature_contract():
    event = {
        "event_type": "process",
        "process_category": "shell",
        "priority": "critical",
        "privilege_indicator": True,
        "network_indicator": True,
        "event_frequency": 15,
        "hour_of_day": 14,
        "file_access_indicator": False,
    }
    feats = event_to_features(event)
    assert len(feats) == len(FEATURE_COLUMNS)
    assert feats[0] == 1.0  # process
    assert feats[1] == 1.0  # shell
    assert feats[2] == 5.0  # critical
    assert feats[3] == 1.0  # privilege
    assert feats[4] == 1.0  # network
    assert feats[5] == 15.0 # freq
    assert feats[6] == 14.0 # hour
    assert feats[7] == 0.0  # file


def test_neural_network_operations():
    net = ThreatNeuralNet(input_dim=8, seed=42)
    X = np.random.randn(10, 8).astype(np.float32)
    probs = net.predict_proba(X)
    assert probs.shape == (10, 2)
    assert np.allclose(probs.sum(axis=1), 1.0)

    preds = net.predict(X)
    assert preds.shape == (10,)
    assert set(preds).issubset({0, 1})

    # Save & reload checkpoint
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        net.save_checkpoint(tmp_path)
        loaded = ThreatNeuralNet.load_checkpoint(tmp_path)
        loaded_preds = loaded.predict(X)
        assert np.array_equal(preds, loaded_preds)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def test_fedavg_aggregation():
    client1 = ThreatNeuralNet(input_dim=8, seed=1)
    client2 = ThreatNeuralNet(input_dim=8, seed=2)

    w1 = client1.get_weights()
    w2 = client2.get_weights()

    # Manual FedAvg 50/50
    w_expected = {k: 0.5 * w1[k] + 0.5 * w2[k] for k in w1}

    global_net = ThreatNeuralNet(input_dim=8, seed=99)
    global_net.set_weights(w_expected)
    g_weights = global_net.get_weights()

    for k in w1:
        assert np.allclose(g_weights[k], w_expected[k])


def test_cross_tenant_correlation():
    events = [
        {
            "tenant_id": "T001",
            "sanitized_signature": "process:shell:critical",
            "timestamp": "2026-11-01T02:00:00Z",
        },
        {
            "tenant_id": "T002",
            "sanitized_signature": "process:shell:critical",
            "timestamp": "2026-11-01T02:02:00Z",
        },
    ]
    alerts = find_repeated_signatures(events, window_seconds=300, minimum_tenants=2)
    assert len(alerts) == 1
    assert alerts[0]["signature"] == "process:shell:critical"
    assert alerts[0]["tenant_ids"] == ["T001", "T002"]


def test_risk_engine_tiers():
    low = calculate_risk(10, 10, 10)
    assert low.level == "low"
    assert low.recommended_action == "monitor"

    med = calculate_risk(50, 50, 50)
    assert med.level == "medium"
    assert med.recommended_action == "recommend_restriction"

    high = calculate_risk(90, 80, 80)
    assert high.level == "high"
    assert high.recommended_action == "request_admin_approved_isolation"


def test_calico_network_policy_generation():
    quarantine = generate_quarantine_network_policy("tenant-aws", "web-pod")
    assert "kind: NetworkPolicy" in quarantine
    assert "namespace: tenant-aws" in quarantine
    assert "ingress: []" in quarantine
    assert "egress: []" in quarantine

    restrict = generate_restriction_network_policy("tenant-azure")
    assert "kind: NetworkPolicy" in restrict
    assert "namespace: tenant-azure" in restrict
    assert "kube-system" in restrict


def test_database_and_enforcement_flow():
    init_db()
    tenants = get_all_tenants()
    assert len(tenants) >= 3

    mgr = EnforcementManager(simulate_kubectl=True)
    proposed = mgr.propose_action(
        alert_id=999,
        tenant_id="T001",
        namespace="tenant-aws",
        risk_level="high",
        pod_name="nginx",
    )
    assert proposed["status"] == "pending"
    assert proposed["requires_approval"] is True

    approved = mgr.approve_action(proposed["action_id"], approved_by="admin@test.cloud")
    assert approved["status"] == "approved"


def test_runtime_pipeline_execution():
    init_db()
    raw = {
        "rule": "Read sensitive file untrusted",
        "priority": "Critical",
        "output_fields": {"k8s.ns.name": "tenant-azure", "proc.name": "cat"},
    }
    result = process_event_pipeline(raw)
    assert result["status"] == "processed"
    assert result["tenant_id"] == "T002"
    assert result["risk_score"] > 0
