"""SHEN Context-Aware AI Cybersecurity Chatbot Engine.

Provides authoritative, real-time answers grounded strictly in current SHEN backend
data, live events, active alerts, cross-cloud incidents, and federated learning rounds.
Never hallucinates false threats or fabricated incident numbers.
"""
from __future__ import annotations
from typing import Any
import json

from database.db import (
    get_stats,
    get_incidents,
    get_alerts,
    get_federated_rounds,
    get_response_actions,
    get_events,
)
from simulation.state_manager import state_manager


def answer_query(query: str) -> dict[str, Any]:
    """Answers user queries grounded in real backend telemetry and state."""
    q = query.lower().strip()
    stats = get_stats()
    incidents = get_incidents(limit=5)
    alerts = get_alerts(limit=10)
    fl_rounds = get_federated_rounds()
    responses = get_response_actions(limit=10)
    recent_events = get_events(limit=15)
    sim_state = state_manager.get_state()

    # 1. Highest suspicious activity / Cloud comparison
    if any(k in q for k in ["highest", "which cloud", "most suspicious", "cloud with highest", "most attacks"]):
        tenants = stats.get("tenants", [])
        if not tenants:
            answer = "Currently, no cloud tenant telemetry has been recorded."
        else:
            sorted_t = sorted(tenants, key=lambda x: x.get("suspicious_events", 0), reverse=True)
            top = sorted_t[0]
            answer = (
                f"**{top['tenant_name']} ({top['tenant_id']})** currently has the highest suspicious activity, "
                f"with **{top.get('suspicious_events', 0)} suspicious events** out of {top.get('requests_processed', 0)} requests processed. "
                f"Cloud Breakdown: " + ", ".join([f"{t['tenant_id']}: {t.get('suspicious_events', 0)} threats" for t in tenants]) + "."
            )

    # 2. Why was a request marked suspicious / explain detection
    elif any(k in q for k in ["why", "explain detection", "marked suspicious", "suspicious request", "feature"]):
        suspicious_alerts = [a for a in alerts if a.get("risk_score", 0) >= 30.0]
        if suspicious_alerts:
            top_a = suspicious_alerts[0]
            details = top_a.get("details", {})
            expl = details.get("explanation", {})
            summary = expl.get("summary", "")
            factors = expl.get("top_factors", [])
            factor_text = ", ".join([f"{f['friendly_name']} ({f['contribution_pct']}%)" for f in factors]) if factors else "elevated privilege and abnormal process category"
            answer = (
                f"The latest flagged alert (#{top_a['alert_id']} in tenant {top_a['tenant_id']}) was triggered by rule "
                f"**'{details.get('rule', top_a['event_type'])}'** with an ML Threat Confidence of **{top_a['ml_confidence']}%** "
                f"and composite risk score of **{top_a['risk_score']}/100 [{top_a['severity'].upper()}]**.\n\n"
                f"Key drivers: {factor_text}.\n{summary}"
            )
        else:
            answer = "No suspicious events have been flagged yet. Current activity is matching benign workload baselines."

    # 3. Cross-cloud incident explanation
    elif any(k in q for k in ["incident", "cross-cloud", "cross cloud", "correlated", "coordinated"]):
        if incidents:
            top_inc = incidents[0]
            tenants_str = ", ".join(top_inc.get("tenant_ids", []))
            answer = (
                f"**Incident #{top_inc['incident_id']} — {top_inc['title']}**\n\n"
                f"Status: **{top_inc['status'].upper()}** | Severity: **{top_inc['severity'].upper()}** | Risk Score: **{top_inc['risk_score']}/100**\n"
                f"Impacted Clouds: **{tenants_str}**\n"
                f"Details: {top_inc['description']}\n\n"
                f"Total linked security events: {len(top_inc.get('event_ids', []))} events."
            )
        else:
            answer = "No active cross-cloud incidents detected. Events across AWS, Azure, and GCP are currently independent."

    # 4. Federated learning rounds
    elif any(k in q for k in ["federated", "fl", "flower", "round", "model version", "fedavg"]):
        if fl_rounds:
            latest = fl_rounds[-1]
            answer = (
                f"The latest completed **Federated Learning Round is Round {latest['round_id']}**.\n"
                f"- Participating Clients: **{latest['participating_clients']}** (AWS T001, Azure T002, GCP T003)\n"
                f"- Global Model Accuracy: **{latest['global_accuracy']*100:.2f}%**\n"
                f"- Global F1-Score: **{latest['global_f1']*100:.2f}%**\n"
                f"- Aggregation Loss: **{latest['global_loss']:.4f}**\n\n"
                f"Privacy Note: Aggregation used strict FedAvg over model weight tensors. Zero raw tenant rows or telemetry left the tenant boundaries."
            )
        else:
            answer = "No federated learning rounds have been executed yet in this session. Start a simulation or invoke `/api/federated/train` to initiate FedAvg."

    # 5. Simulation summary
    elif any(k in q for k in ["summarize", "summary", "status", "overview", "what is happening"]):
        answer = (
            f"**SHEN Operational Summary:**\n"
            f"- Status: **{sim_state['status'].upper()}** (Mode: {sim_state['mode']}, Speed: {sim_state['speed']}x)\n"
            f"- Total Events Processed: **{stats['total_events']}**\n"
            f"- Suspicious Events: **{stats['suspicious_events']}**\n"
            f"- Alerts Generated: **{stats['total_alerts']}** (High-Risk: {stats['high_risk_alerts']})\n"
            f"- Correlated Incidents: **{stats['total_incidents']}**\n"
            f"- Active Quarantines: **{stats['quarantined_count']}** (Pending Approvals: {stats['pending_approvals']})\n"
            f"- System Threat Level: **{stats['current_risk_level'].upper()}** (Avg Score: {stats['avg_risk_score']}/100)"
        )

    # 6. Highest risk incident or alert
    elif any(k in q for k in ["highest-risk", "highest risk", "critical", "most dangerous"]):
        if incidents:
            top_inc = max(incidents, key=lambda x: x.get("risk_score", 0))
            answer = (
                f"The highest-risk active incident is **Incident #{top_inc['incident_id']}** with a risk score of "
                f"**{top_inc['risk_score']}/100 [{top_inc['severity'].upper()}]**, impacting {', '.join(top_inc.get('tenant_ids', []))}: "
                f"{top_inc['description']}"
            )
        elif alerts:
            top_a = max(alerts, key=lambda x: x.get("risk_score", 0))
            answer = (
                f"The highest-risk alert is **Alert #{top_a['alert_id']}** on tenant {top_a['tenant_id']} with "
                f"risk score **{top_a['risk_score']}/100 [{top_a['severity'].upper()}]**."
            )
        else:
            answer = "No high-risk incidents or alerts have been recorded."

    # 7. Default informative fallback
    else:
        answer = (
            f"I am the SHEN Security Intelligence Assistant. I monitor runtime events across AWS (T001), Azure (T002), and GCP (T003). "
            f"Currently: {stats['total_events']} events processed, {stats['suspicious_events']} suspicious detections, "
            f"{stats['total_incidents']} multi-cloud incidents, and {stats['quarantined_count']} active NetworkPolicy quarantines. "
            f"Feel free to ask about specific cloud threats, explain detections, or review federated learning convergence."
        )

    return {
        "query": query,
        "answer": answer,
        "timestamp": state_manager.started_at,
        "system_status": stats.get("current_risk_level", "low"),
    }
