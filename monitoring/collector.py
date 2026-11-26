"""SHEN Real-Time Runtime Event Collector & Threat Processor.

Receives Falco/Falcosidekick webhook events, resolves tenant identities,
extracts the standardized 8-feature vector, performs neural network inference,
correlates cross-tenant signatures, computes composite risk scores, and
proposes adaptive security policies.
"""
from __future__ import annotations
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
import numpy as np
from fastapi import FastAPI, HTTPException, Request

from ml.features import event_to_features
from ml.model import ThreatNeuralNet
from ml.explainability import explain_prediction
from security.risk_engine import calculate_risk
from security.enforcement import EnforcementManager
from intelligence.cross_tenant import (
    cross_tenant_coordinator,
    find_repeated_signatures,
    build_specific_signature,
)
from database.db import record_event, create_alert, record_technique_mapping
from intelligence.threat_intelligence import threat_intel_engine
from intelligence.attack_graph import attack_graph_engine

app = FastAPI(title="SHEN Threat Ingestion & Processing Pipeline", version="1.0.0")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_ROOT = Path(os.getenv("SHEN_DATA_DIR", BASE_DIR / "data"))
GLOBAL_CHECKPOINT = BASE_DIR / "ml" / "checkpoints" / "global_model.json"
TON_IOT_CHECKPOINT = BASE_DIR / "ml" / "checkpoints" / "ton_iot_model.json"

NAMESPACE_TO_TENANT = {
    "tenant-aws": ("T001", "tenant_aws"),
    "tenant-azure": ("T002", "tenant_azure"),
    "tenant-gcp": ("T003", "tenant_gcp"),
}

SEVERITY_SCORES = {
    "debug": 5.0,
    "informational": 15.0,
    "notice": 30.0,
    "warning": 55.0,
    "error": 75.0,
    "critical": 90.0,
    "alert": 95.0,
    "emergency": 100.0,
}

enforcement_mgr = EnforcementManager(simulate_kubectl=True)
_recent_events_window: list[dict[str, Any]] = []


def get_active_model() -> tuple[Optional[ThreatNeuralNet], str]:
    """Load the best available trained model checkpoint."""
    # Check for ToN-IoT trained model first, then global federated model
    for cp_path, name in [(GLOBAL_CHECKPOINT, "ThreatMLP-GlobalFedAvg"),
                          (TON_IOT_CHECKPOINT, "ThreatMLP-ToN-IoT")]:
        if cp_path.exists():
            try:
                return ThreatNeuralNet.load_checkpoint(cp_path), name
            except Exception:
                continue
    return None, "Heuristic-Baseline"


def normalize_falco_payload(payload: dict[str, Any]) -> dict[str, Any]:
    output_fields = payload.get("output_fields") or {}
    namespace = (
        payload.get("namespace")
        or payload.get("k8s.ns.name")
        or output_fields.get("k8s.ns.name")
        or output_fields.get("k8s.ns")
        or ("tenant-azure" if payload.get("tenant_id") == "T002" else ("tenant-gcp" if payload.get("tenant_id") == "T003" else "tenant-aws"))
    )
    timestamp = payload.get("time") or payload.get("timestamp") or datetime.now(timezone.utc).isoformat()
    rule = payload.get("rule") or payload.get("rule_name") or "Runtime Security Trigger"
    priority = str(payload.get("priority") or "informational").lower()

    # Determine event type & process category from rule & fields
    rule_lower = rule.lower()
    proc_name = str(output_fields.get("proc.name", "")).lower()

    if any(k in rule_lower or k in proc_name for k in ["shell", "bash", "sh", "terminal"]):
        event_type = "process"
        process_category = "shell"
        privilege = True
    elif any(k in rule_lower for k in ["file", "shadow", "read sensitive", "passwd", "credentials"]):
        event_type = "file"
        process_category = "system"
        privilege = False
    elif any(k in rule_lower for k in ["network", "outbound", "port", "connect", "c2", "api"]):
        event_type = "network"
        process_category = "web"
        privilege = False
    elif any(k in rule_lower for k in ["privilege", "setuid", "sudo", "root"]):
        event_type = "privilege"
        process_category = "system"
        privilege = True
    elif any(k in rule_lower for k in ["miner", "crypto", "burst", "xmrig"]):
        event_type = "process"
        process_category = "other"
        privilege = False
    else:
        event_type = "normal"
        process_category = "web"
        privilege = False

    tenant_id, folder_name = NAMESPACE_TO_TENANT.get(namespace, ("UNKNOWN", "tenant_aws"))
    if tenant_id == "UNKNOWN" and "tenant_id" in payload:
        tenant_id = payload["tenant_id"]

    return {
        "timestamp": str(timestamp),
        "namespace": namespace,
        "tenant_id": tenant_id if tenant_id != "UNKNOWN" else "T001",
        "folder_name": folder_name,
        "rule": rule,
        "priority": priority,
        "process_category": process_category,
        "event_type": event_type,
        "privilege_indicator": payload.get("privilege_indicator", privilege),
        "network_indicator": payload.get("network_indicator", event_type == "network"),
        "file_access_indicator": payload.get("file_access_indicator", event_type == "file"),
        "event_frequency": int(payload.get("frequency", payload.get("event_frequency", 1))),
        "hour_of_day": datetime.now(timezone.utc).hour,
        "output": str(payload.get("output") or ""),
        "output_fields": output_fields,
        "ground_truth": int(payload.get("ground_truth", 0)),
        "sanitized_signature": build_specific_signature(
            {
                "rule": rule,
                "process_category": process_category,
                "output_fields": output_fields,
                "network_indicator": payload.get("network_indicator", event_type == "network"),
            }
        ),
    }


def process_event_pipeline(raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Execute the full SHEN threat pipeline on one event."""
    global _recent_events_window

    event = normalize_falco_payload(raw_payload)
    tenant_id = event["tenant_id"]

    # 1. Save raw event to tenant's isolated data directory (optional local backup; safe on read-only serverless)
    try:
        dest = DATA_ROOT / event["folder_name"] / "raw_events.jsonl"
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception:
        pass

    # 2. Extract standardized 8-feature vector
    feat_vector = event_to_features(event)

    # 3. Neural Network Threat Classification
    model, model_name = get_active_model()
    if model:
        probs = model.predict_proba(np.array([feat_vector]))[0]
        normal_prob = float(probs[0] * 100.0)
        suspicious_prob = float(probs[1] * 100.0)
        is_suspicious = bool(suspicious_prob >= 50.0)
        ml_confidence = suspicious_prob if is_suspicious else normal_prob
    else:
        # Transparent rule fallback if model not loaded
        is_suspicious = event["event_type"] in ["process", "privilege", "file"] or event["privilege_indicator"]
        normal_prob = 15.0 if is_suspicious else 85.0
        suspicious_prob = 85.0 if is_suspicious else 15.0
        ml_confidence = suspicious_prob if is_suspicious else normal_prob

    # 4. Severity Score
    severity_score = SEVERITY_SCORES.get(event["priority"], 30.0)

    # 5. Persist Event to DB with detection outcome FIRST to obtain real event_id
    event_id = record_event(
        tenant_id=tenant_id,
        timestamp=event["timestamp"],
        rule=event["rule"],
        priority=event["priority"],
        process_category=event["process_category"],
        event_type=event["event_type"],
        raw_json=event,
        is_suspicious=is_suspicious,
        confidence=round(ml_confidence, 2),
        ground_truth=event.get("ground_truth", 0),
    )

    # Enrich event with generated event_id and detection outcomes
    event["event_id"] = event_id
    event["is_suspicious"] = is_suspicious
    event["ml_confidence"] = ml_confidence

    # 6. Cross-tenant correlation & context score (now includes real event_id)
    _recent_events_window.append(event)
    if len(_recent_events_window) > 200:
        _recent_events_window = _recent_events_window[-200:]

    correlation_alerts = find_repeated_signatures(_recent_events_window, window_seconds=300, minimum_tenants=2)
    has_correlation = any(c["signature"] == event["sanitized_signature"] for c in correlation_alerts)
    context_risk = 85.0 if has_correlation else (45.0 if event["privilege_indicator"] else 15.0)

    # Check incident coordinator with authentic event_id & suspicious status
    incident_info = cross_tenant_coordinator.ingest_event_metadata(event)
    if incident_info:
        has_correlation = True
        context_risk = incident_info.get("context_risk", 85.0)

    # 7. Composite Risk Calculation (0.5 * M + 0.3 * S + 0.2 * C)
    risk = calculate_risk(
        ml_confidence=suspicious_prob,
        event_severity=severity_score,
        context_risk=context_risk,
    )
    event["risk_score"] = risk.score

    # 8. Explainability
    explanation = explain_prediction(
        feature_vector=feat_vector,
        is_suspicious=is_suspicious,
        confidence=round(ml_confidence, 2),
    )

    # 9. Threat Intelligence & MITRE ATT&CK Mapping (storing authentic supporting_evidence)
    intel_mapping = threat_intel_engine.map_event_to_att_ck(event)
    evidence_val = intel_mapping.get("supporting_evidence") or intel_mapping.get("evidence") or {}
    try:
        record_technique_mapping(
            event_id=event_id,
            technique_id=intel_mapping["technique_id"],
            technique_name=intel_mapping["technique_name"],
            tactic=intel_mapping["tactic"],
            confidence=intel_mapping["confidence"],
            rationale=intel_mapping["rationale"],
            evidence=json.dumps(evidence_val, default=str),
            tenant_id=tenant_id,
        )
    except Exception:
        pass

    # 10. Attack Graph Ingestion (with traceable event_id and incident info)
    try:
        attack_graph_engine.ingest_runtime_event(
            event=event,
            intel_mapping=intel_mapping,
            incident_info=incident_info,
        )
    except Exception:
        pass

    alert_id = None
    enforcement = None

    # 11. Create Alert & Propose Adaptive Response if non-trivial risk
    if risk.score >= 30.0 or risk.level in ["medium", "high"]:
        alert_id = create_alert(
            tenant_id=tenant_id,
            event_type=event["event_type"],
            risk_score=risk.score,
            severity=risk.level,
            ml_confidence=round(suspicious_prob, 2),
            context_risk=round(context_risk, 2),
            details={
                "event_id": event_id,
                "rule": event["rule"],
                "namespace": event["namespace"],
                "sanitized_signature": event["sanitized_signature"],
                "correlated": has_correlation,
                "features": feat_vector,
                "model_name": model_name,
                "explanation": explanation,
                "threat_intel": intel_mapping,
            },
        )
        enforcement = enforcement_mgr.propose_action(
            alert_id=alert_id,
            tenant_id=tenant_id,
            namespace=event["namespace"],
            risk_level=risk.level,
            pod_name=event["output_fields"].get("proc.name"),
        )

    return {
        "status": "processed",
        "event_id": event_id,
        "tenant_id": tenant_id,
        "rule": event["rule"],
        "priority": event["priority"],
        "event_type": event["event_type"],
        "is_suspicious": is_suspicious,
        "predicted_class": "Suspicious" if is_suspicious else "Normal",
        "normal_probability": round(normal_prob, 2),
        "suspicious_probability": round(suspicious_prob, 2),
        "ml_confidence": round(ml_confidence, 2),
        "risk_score": risk.score,
        "risk_level": risk.level,
        "recommended_action": risk.recommended_action,
        "alert_id": alert_id,
        "enforcement": enforcement,
        "cross_tenant_correlated": has_correlation,
        "incident_info": incident_info,
        "features": feat_vector,
        "explanation": explanation,
        "model_name": model_name,
        "threat_intel": intel_mapping,
        "attack_graph_updated": True,
    }


@app.post("/falco")
async def receive_falco(request: Request) -> dict[str, Any]:
    """Ingest single Falcosidekick webhook event."""
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Expected valid JSON") from exc

    return process_event_pipeline(payload)
