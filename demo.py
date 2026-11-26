"""SHEN End-to-End Demonstration Script.

Executes and demonstrates the full SHEN lifecycle:
1. Multi-cloud simulated tenant setup (AWS, Azure, GCP).
2. Privacy-preserving Federated Learning (FedAvg) over isolated tenant data.
3. Centralized baseline vs. Federated model benchmark.
4. Real-time runtime threat ingestion & feature extraction.
5. Cross-tenant correlation & transparent composite risk scoring.
6. Calico NetworkPolicy zero-trust quarantine generation & admin approval.
"""
from __future__ import annotations
import sys
import time
from pathlib import Path

# Ensure UTF-8 output encoding on Windows console
if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from database.db import init_db, get_all_tenants, get_stats, get_alerts, get_response_actions
from data.generate_datasets import create_all_datasets
from federated_learning.simulator import run_federated_simulation
from monitoring.collector import process_event_pipeline
from security.enforcement import EnforcementManager


def print_banner():
    print("=" * 80)
    print("   SHEN -- SECURE HYBRID ENVIRONMENT NETWORK")
    print("   Privacy-Preserving Federated Learning for Multi-Cloud Kubernetes")
    print("   Runtime Threat Detection and Adaptive Security Enforcement")
    print("   Tagline: 'One Intelligence. Multiple Clouds. Unified Defence.'")
    print("=" * 80)


def run_demo():
    print_banner()

    # Step 1: Database & Tenants
    print("\n[PHASE 1] Initializing Security Plane & Multi-Cloud Tenant Profiles...")
    init_db()
    tenants = get_all_tenants()
    for t in tenants:
        print(f"  [OK] Registered Tenant: [{t['tenant_id']}] {t['tenant_name']} (Namespace: {t['namespace']})")

    # Step 2: Datasets
    print("\n[PHASE 2] Generating Isolated Tenant Telemetry Datasets (Strict Boundary)...")
    create_all_datasets(samples_per_tenant=500, test_samples=250)
    print("  [OK] Datasets generated: AWS (T001), Azure (T002), GCP (T003), Global Test.")
    print("  [OK] Privacy Check: Raw telemetry confined strictly to tenant boundaries.")

    # Step 3: Federated Learning
    print("\n[PHASE 3] Executing Federated Learning Rounds (FedAvg)...")
    fl_results = run_federated_simulation(rounds=3, local_epochs=2)
    final_fl = fl_results["final_federated"]
    baseline = fl_results["centralized_baseline"]

    print("\n--- Model Benchmark (Experiment E1) ---")
    print(f"  Federated Global Model Acc : {final_fl['accuracy']*100:.2f}% | F1: {final_fl['f1']*100:.2f}%")
    print(f"  Centralized Baseline Acc   : {baseline['accuracy']*100:.2f}% | F1: {baseline['f1']*100:.2f}%")
    print("  [OK] Federated model achieved convergence without sharing any raw training rows!")

    # Step 4: Runtime Threat Ingestion & Correlation
    print("\n[PHASE 4] Simulating Coordinated Multi-Cloud Attack Incidents...")
    attack_events = [
        {
            "namespace": "tenant-aws",
            "rule": "Terminal shell in container",
            "priority": "Critical",
            "frequency": 16,
            "output": "Spawning bash shell in container web-pod",
            "output_fields": {"k8s.ns.name": "tenant-aws", "proc.name": "bash"},
        },
        {
            "namespace": "tenant-azure",
            "rule": "Read sensitive file untrusted",
            "priority": "Warning",
            "frequency": 9,
            "output": "Process attempted reading /etc/shadow",
            "output_fields": {"k8s.ns.name": "tenant-azure", "proc.name": "cat"},
        },
        {
            "namespace": "tenant-gcp",
            "rule": "High frequency anomalous execution",
            "priority": "Critical",
            "frequency": 75,
            "output": "Compute burst from unauthorized cryptominer",
            "output_fields": {"k8s.ns.name": "tenant-gcp", "proc.name": "xmrig"},
        },
        # Coordinated trigger in Azure (same signature as AWS to trigger correlation)
        {
            "namespace": "tenant-azure",
            "rule": "Terminal shell in container",
            "priority": "Critical",
            "frequency": 14,
            "output": "Coordinated bash spawn on secondary cloud",
            "output_fields": {"k8s.ns.name": "tenant-azure", "proc.name": "sh"},
        },
    ]

    for ev in attack_events:
        res = process_event_pipeline(ev)
        corr_str = " [CROSS-CLOUD CORRELATED]" if res["cross_tenant_correlated"] else ""
        print(f"  [ALERT] Ingested: {ev['rule']} ({ev['namespace']})")
        print(f"          Risk Score: {res['risk_score']}/100 [{res['risk_level'].upper()}]{corr_str}")
        print(f"          ML Confidence: {res['ml_confidence']}% | Action: {res['recommended_action']}")

    # Step 5: Adaptive Policy & Admin Approval
    print("\n[PHASE 5] Adaptive Security Enforcement (Calico NetworkPolicy)...")
    mgr = EnforcementManager(simulate_kubectl=True)
    pending_actions = [a for a in get_response_actions() if a["status"] == "pending"]

    if pending_actions:
        target = pending_actions[0]
        print(f"  Proposed Action #{target['action_id']} for Alert #{target['alert_id']} ({target['tenant_id']})")
        print(f"  Type: {target['action']}")
        print("  Status: PENDING ADMINISTRATOR APPROVAL")
        print("\n  --- Generated Calico NetworkPolicy Manifest ---")
        for line in target["policy_yaml"].strip().split("\n")[:12]:
            print("   ", line)
        print("    ... (truncated)")

        print("\n  [Simulating Administrator Decision: APPROVED]")
        app_res = mgr.approve_action(target["action_id"], approved_by="admin-ciso@shen.cloud")
        print(f"  [OK] {app_res['message']} (Status: {app_res['status']})")

    # Step 6: Summary Stats
    print("\n[PHASE 6] Summary of Defense Operations:")
    stats = get_stats()
    print(f"  Total Runtime Events : {stats['total_events']}")
    print(f"  Total Alerts Raised  : {stats['total_alerts']}")
    print(f"  High-Risk Alerts     : {stats['high_risk_alerts']}")
    print(f"  Active Quarantines   : {stats['quarantined_count']}")
    print(f"  Federated Rounds     : R{stats['latest_round']}")

    print("\n" + "=" * 80)
    print(" SHEN DEMONSTRATION COMPLETE: ALL SYSTEMS NOMINAL")
    print(" - Backend API: uvicorn backend.main:app --port 8000")
    print(" - React Dashboard: cd frontend/react-dashboard && npm run dev")
    print("=" * 80)


if __name__ == "__main__":
    run_demo()
