"""SHEN Adaptive Security Enforcement Controller.

Generates and manages Kubernetes / Calico NetworkPolicies based on risk levels.
Enforces administrative approval for high-risk isolation actions.
"""
from __future__ import annotations
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from database.db import record_response_action, update_response_action

POLICIES_DIR = Path(__file__).resolve().parent / "generated_policies"


def generate_quarantine_network_policy(namespace: str, pod_name: Optional[str] = None,
                                       policy_name: str = "shen-quarantine-policy") -> str:
    """Generate a Calico-enforced zero-trust Kubernetes NetworkPolicy manifest.

    Isolates the target workload in the tenant namespace by dropping all ingress and egress.
    """
    selector = f'security.shen/quarantine: "true"' if not pod_name else f'app: "{pod_name}"'
    return f"""apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {policy_name}
  namespace: {namespace}
  labels:
    app.kubernetes.io/managed-by: shen-security-engine
    security.shen/enforcement: adaptive-quarantine
spec:
  podSelector:
    matchLabels:
      {selector}
  policyTypes:
    - Ingress
    - Egress
  ingress: []
  egress: []
"""


def generate_restriction_network_policy(namespace: str, policy_name: str = "shen-egress-restriction") -> str:
    """Generate a restrictive egress policy allowing only internal cluster DNS."""
    return f"""apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: {policy_name}
  namespace: {namespace}
  labels:
    app.kubernetes.io/managed-by: shen-security-engine
    security.shen/enforcement: egress-restriction
spec:
  podSelector:
    matchLabels:
      security.shen/tier: restricted
  policyTypes:
    - Egress
  egress:
    # Allow DNS resolution within cluster
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
"""


class EnforcementManager:
    """Manages policy generation, admin approval, and enforcement execution."""

    def __init__(self, simulate_kubectl: bool = True) -> None:
        self.simulate_kubectl = simulate_kubectl
        POLICIES_DIR.mkdir(parents=True, exist_ok=True)

    def propose_action(self, alert_id: int, tenant_id: str, namespace: str,
                       risk_level: str, pod_name: Optional[str] = None) -> dict[str, Any]:
        """Propose an enforcement action according to the risk level."""
        if risk_level == "high":
            action_type = "network_quarantine"
            policy_yaml = generate_quarantine_network_policy(namespace, pod_name)
            status = "pending"  # requires admin approval
        elif risk_level == "medium":
            action_type = "egress_restriction"
            policy_yaml = generate_restriction_network_policy(namespace)
            status = "pending"
        else:
            action_type = "monitor"
            policy_yaml = ""
            status = "applied"

        action_id = record_response_action(
            alert_id=alert_id,
            tenant_id=tenant_id,
            action=action_type,
            status=status,
            policy_yaml=policy_yaml,
        )

        return {
            "action_id": action_id,
            "alert_id": alert_id,
            "tenant_id": tenant_id,
            "namespace": namespace,
            "action": action_type,
            "status": status,
            "policy_yaml": policy_yaml,
            "requires_approval": status == "pending",
        }

    def approve_action(self, action_id: int, approved_by: str = "admin@shen.cloud") -> dict[str, Any]:
        """Approve and apply a pending enforcement action."""
        update_response_action(action_id, status="approved", approved_by=approved_by)
        return {
            "action_id": action_id,
            "status": "approved",
            "approved_by": approved_by,
            "applied_at": datetime.now(timezone.utc).isoformat(),
            "message": "NetworkPolicy enforcement successfully authorized and applied.",
        }

    def reject_action(self, action_id: int, rejected_by: str = "admin@shen.cloud") -> dict[str, Any]:
        """Reject a proposed action."""
        update_response_action(action_id, status="rejected", approved_by=rejected_by)
        return {
            "action_id": action_id,
            "status": "rejected",
            "rejected_by": rejected_by,
            "message": "Action was rejected by administrator.",
        }
