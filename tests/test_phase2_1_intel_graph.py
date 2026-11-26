"""Unit and Integration Tests for SHEN Phase 2.1: Threat Intelligence & Attack Graph.

Tests verify:
1. MITRE ATT&CK catalogue structure and helper lookups.
2. ThreatIntelligenceEngine rule mappings, confidence, and unmapped handling.
3. AttackGraphEngine graph topology, nodes, edges, filtering, and attack paths.
4. Database persistence and query helpers for threat intelligence.
5. FastAPI REST API endpoints for threat intelligence and attack graph.
"""
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from database.db import (
    init_db,
    record_technique_mapping,
    get_technique_mappings,
    get_threat_intel_overview,
    get_incident_investigation_detail,
)
from intelligence.mitre_catalogue import (
    MITRE_ATTACK_CATALOGUE,
    get_catalogue_summary,
    get_technique_by_id,
)
from intelligence.threat_intelligence import threat_intel_engine
from intelligence.attack_graph import attack_graph_engine


@pytest.fixture(scope="module", autouse=True)
def setup_database():
    init_db()


def test_mitre_catalogue_loaded():
    """Verify curated ATT&CK catalogue is loaded with expected tactics and techniques."""
    summary = get_catalogue_summary()
    assert summary["total_techniques"] >= 15
    assert summary["total_tactics"] >= 8
    assert "T1496" in MITRE_ATTACK_CATALOGUE

    tech = get_technique_by_id("T1496")
    assert tech is not None
    assert tech["technique_name"] == "Resource Hijacking"
    assert tech["tactic"] == "Impact"


def test_threat_intel_mapping_cryptominer():
    """Verify cryptominer detection maps to T1496 with high confidence."""
    event = {
        "rule": "Cryptomining Pool Connection Detected",
        "priority": "critical",
        "process_category": "cryptomining",
        "event_type": "process",
        "privilege_indicator": False,
        "network_indicator": True,
        "output_fields": {"proc.name": "xmrig"},
    }
    mapping = threat_intel_engine.map_event_to_att_ck(event)
    assert mapping["is_mapped"] is True
    assert mapping["technique_id"] == "T1496"
    assert mapping["tactic"] == "Impact"
    assert mapping["confidence"] >= 0.85
    assert "miner" in mapping["rationale"].lower() or "cryptocurrency" in mapping["rationale"].lower()


def test_threat_intel_mapping_unmapped_benign():
    """Verify benign unknown event remains UNMAPPED without fabricated intelligence."""
    event = {
        "rule": "Benign Heartbeat Check",
        "priority": "informational",
        "process_category": "web_server",
        "event_type": "info",
        "privilege_indicator": False,
        "network_indicator": False,
        "output_fields": {"proc.name": "nginx"},
    }
    mapping = threat_intel_engine.map_event_to_att_ck(event)
    assert mapping["is_mapped"] is False
    assert mapping["technique_id"] == "UNMAPPED"
    assert mapping["confidence"] == 0.0


def test_attack_graph_ingestion():
    """Verify attack graph generates interconnected nodes and traceable edges."""
    event = {
        "event_id": 99991,
        "tenant_id": "T001",
        "rule": "Spawned Reverse Shell in Pod",
        "priority": "critical",
        "process_category": "shell_access",
        "event_type": "process",
        "namespace": "tenant-aws",
        "privilege_indicator": True,
        "network_indicator": True,
        "output_fields": {"proc.name": "bash", "k8s.pod.name": "frontend-web"},
        "ml_confidence": 92.5,
        "risk_score": 88.0,
        "timestamp": "2026-11-25T12:00:00Z",
    }
    intel_mapping = threat_intel_engine.map_event_to_att_ck(event)
    attack_graph_engine.ingest_runtime_event(event=event, intel_mapping=intel_mapping)

    graph = attack_graph_engine.get_graph(tenant="T001")
    assert graph["total_nodes"] >= 3
    assert graph["total_edges"] >= 2

    # Check for workload, process, and technique nodes
    node_types = {n["type"] for n in graph["nodes"]}
    assert "workload" in node_types
    assert "process" in node_types


def test_attack_graph_incident_path():
    """Verify cross-cloud attack path extraction for correlated incident."""
    event = {
        "event_id": 99992,
        "tenant_id": "T002",
        "rule": "Coordinated Port Scan Across Pods",
        "priority": "critical",
        "process_category": "reconnaissance",
        "event_type": "network",
        "namespace": "tenant-azure",
        "privilege_indicator": False,
        "network_indicator": True,
        "output_fields": {"proc.name": "nmap", "k8s.pod.name": "api-gateway"},
        "ml_confidence": 95.0,
        "risk_score": 90.0,
        "timestamp": "2026-11-25T12:05:00Z",
    }
    intel_mapping = threat_intel_engine.map_event_to_att_ck(event)
    incident_info = {
        "incident_id": 777,
        "signature": "PORT_SCAN_RECON",
        "tenant_ids": ["T001", "T002"],
        "severity": "critical",
        "context_risk": 90.0,
        "event_ids": [99991, 99992],
    }
    attack_graph_engine.ingest_runtime_event(
        event=event, intel_mapping=intel_mapping, incident_info=incident_info
    )

    path = attack_graph_engine.get_attack_path(777)
    assert path["incident_id"] == 777
    assert len(path["impacted_tenants"]) >= 1


def test_threat_intel_db_persistence():
    """Verify recording and querying technique mappings in SQLite database."""
    mapping_id = record_technique_mapping(
        event_id=99991,
        technique_id="T1059.004",
        technique_name="Unix Shell",
        tactic="Execution",
        confidence=0.92,
        rationale="Shell execution detected",
        evidence="proc.name=bash",
        tenant_id="T001",
    )
    assert mapping_id > 0

    mappings = get_technique_mappings(limit=10, tenant_id="T001")
    assert any(m["technique_id"] == "T1059.004" for m in mappings)

    overview = get_threat_intel_overview()
    assert overview["total_events_analyzed"] >= 0
    assert "mapped_events" in overview
    assert "unmapped_events" in overview


def test_api_threat_intel_routes():
    """Verify REST API endpoints respond correctly."""
    client = TestClient(app)

    # 1. Overview
    resp = client.get("/api/threat-intel/overview")
    assert resp.status_code == 200
    data = resp.json()
    assert "total_events_analyzed" in data
    assert "mapped_events" in data

    # 2. Catalogue
    resp = client.get("/api/threat-intel/catalogue")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["techniques"]) >= 15

    # 3. Mappings
    resp = client.get("/api/threat-intel/mappings?limit=5")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)

    # 4. Attack Graph
    resp = client.get("/api/attack-graph")
    assert resp.status_code == 200
    data = resp.json()
    assert "nodes" in data
    assert "edges" in data


def test_pipeline_evidence_persistence():
    """Verify that actual supporting evidence is persisted to SQLite via collector pipeline."""
    from monitoring.collector import process_event_pipeline
    import json

    event_payload = {
        "rule": "Cryptomining Pool Connection Detected",
        "priority": "critical",
        "output": "xmrig compute burst detected",
        "k8s.ns.name": "tenant-aws",
        "output_fields": {
            "proc.name": "xmrig",
            "k8s.pod.name": "crypto-pod-01",
            "user.name": "appuser",
        },
    }
    result = process_event_pipeline(event_payload)
    assert result["status"] == "processed"
    event_id = result["event_id"]
    assert event_id is not None and event_id > 0

    mappings = get_technique_mappings(limit=5, tenant_id="T001")
    event_mapping = next((m for m in mappings if m["event_id"] == event_id), None)
    assert event_mapping is not None
    assert event_mapping["evidence"] is not None and event_mapping["evidence"] != "{}"
    ev_json = json.loads(event_mapping["evidence"])
    assert "xmrig" in str(ev_json).lower()
    assert "process_name" in ev_json or "rule" in ev_json


def test_incident_event_ids_linked_and_deduplicated():
    """Verify incidents contain actual associated event records and append subsequent events."""
    from monitoring.collector import process_event_pipeline
    from database.db import get_incident_by_id

    # Event 1 on AWS
    ev1 = {
        "rule": "Spawned Reverse Shell in Pod",
        "priority": "critical",
        "output": "bash shell spawned in container",
        "namespace": "tenant-aws",
        "tenant_id": "T001",
        "privilege_indicator": True,
        "output_fields": {"proc.name": "bash", "k8s.pod.name": "auth-pod-1", "user.name": "root"},
    }
    res1 = process_event_pipeline(ev1)
    eid1 = res1["event_id"]
    assert eid1 is not None and eid1 > 0

    # Event 2 on Azure matching the same specific attack signature
    ev2 = {
        "rule": "Spawned Reverse Shell in Pod",
        "priority": "critical",
        "output": "bash shell spawned in container",
        "namespace": "tenant-azure",
        "tenant_id": "T002",
        "privilege_indicator": True,
        "output_fields": {"proc.name": "bash", "k8s.pod.name": "payment-pod-2", "user.name": "root"},
    }
    res2 = process_event_pipeline(ev2)
    eid2 = res2["event_id"]
    assert eid2 is not None and eid2 > 0

    # Cross-tenant incident should now be created/updated with BOTH event IDs
    inc_info = res2.get("incident_info")
    assert inc_info is not None, "Coordinated threat should have triggered an incident"
    assert "T001" in inc_info["tenant_ids"]
    assert "T002" in inc_info["tenant_ids"]
    assert eid1 in inc_info["event_ids"], f"Event #{eid1} must be in incident event_ids"
    assert eid2 in inc_info["event_ids"], f"Event #{eid2} must be in incident event_ids"

    # Verify persisted incident in database
    db_inc = get_incident_by_id(inc_info["incident_id"])
    assert db_inc is not None
    assert eid1 in db_inc["event_ids"]
    assert eid2 in db_inc["event_ids"]


def test_attack_graph_data_provenance_no_fake_endpoints():
    """Verify attack graph does not invent fake 198.51.100.42 endpoints or fake usernames."""
    from intelligence.attack_graph import AttackGraphEngine

    engine = AttackGraphEngine()
    event_no_net = {
        "event_id": 88881,
        "tenant_id": "T001",
        "rule": "Local Shell Execution",
        "priority": "high",
        "output_fields": {"proc.name": "bash", "k8s.pod.name": "worker-1"},
    }
    engine.ingest_runtime_event(event_no_net)
    node_ids = list(engine.nodes.keys())
    assert not any("198.51.100.42" in nid for nid in node_ids)
    assert not any("10.0.0.15" in nid for nid in node_ids)

    # Now with authentic network telemetry
    event_with_net = {
        "event_id": 88882,
        "tenant_id": "T001",
        "rule": "Outbound Malicious Flow",
        "priority": "critical",
        "network_indicator": True,
        "output_fields": {
            "proc.name": "curl",
            "k8s.pod.name": "worker-1",
            "fd.rip": "203.0.113.99",
            "fd.rport": 4444,
        },
    }
    engine.ingest_runtime_event(event_with_net)
    assert "net:203.0.113.99:4444" in engine.nodes


def test_attack_graph_rebuild_from_database():
    """Verify graph reconstruction after backend restart."""
    from intelligence.attack_graph import AttackGraphEngine

    fresh_engine = AttackGraphEngine()
    fresh_engine.rebuild_from_database()
    assert len(fresh_engine.nodes) >= 3

