"""SHEN Cross-Cloud Attack Graph Engine.

Builds, filters, and analyzes graph relationships connecting multi-cloud tenants
(AWS T001, Azure T002, GCP T003), workloads, processes, identities, network endpoints,
runtime security events, correlated incidents, and MITRE ATT&CK techniques.
Every edge is backed by verifiable runtime evidence and transparent rationales.
Maintains database persistence and automatic reconstruction upon restart.
"""
from __future__ import annotations
from typing import Any, Optional
from datetime import datetime, timezone
import json

from database.db import save_graph_node, save_graph_edge, get_persisted_graph_elements, get_connection


class AttackGraphEngine:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}
        self._init_baseline_tenants()
        try:
            self.rebuild_from_database()
        except Exception:
            pass

    def _init_baseline_tenants(self) -> None:
        """Seed initial multi-cloud tenant anchor nodes."""
        self.upsert_node(
            node_id="tenant:T001",
            node_type="aws_tenant",
            label="AWS Environment (T001)",
            tenant_id="T001",
            properties={
                "cloud": "AWS",
                "namespace": "tenant-aws",
                "profile": "aws-simulated",
                "region": "us-east-1 (Simulated)",
            },
        )
        self.upsert_node(
            node_id="tenant:T002",
            node_type="azure_tenant",
            label="Azure Environment (T002)",
            tenant_id="T002",
            properties={
                "cloud": "Azure",
                "namespace": "tenant-azure",
                "profile": "azure-simulated",
                "region": "eastus (Simulated)",
            },
        )
        self.upsert_node(
            node_id="tenant:T003",
            node_type="gcp_tenant",
            label="Google Cloud (T003)",
            tenant_id="T003",
            properties={
                "cloud": "GCP",
                "namespace": "tenant-gcp",
                "profile": "gcp-simulated",
                "region": "us-central1 (Simulated)",
            },
        )

    def reset(self) -> None:
        """Clear all in-memory graph nodes and edges and re-seed baseline tenant anchors."""
        self.nodes.clear()
        self.edges.clear()
        self._init_baseline_tenants()

    def upsert_node(self, node_id: str, node_type: str, label: str,
                    tenant_id: Optional[str] = None,
                    properties: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        props = properties or {}
        if node_id in self.nodes:
            self.nodes[node_id]["updated_at"] = now
            if properties:
                self.nodes[node_id]["properties"].update(properties)
            if tenant_id:
                self.nodes[node_id]["tenant_id"] = tenant_id
        else:
            self.nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "label": label,
                "tenant_id": tenant_id,
                "properties": props,
                "created_at": now,
                "updated_at": now,
            }

        # Persist to SQLite
        try:
            save_graph_node(
                node_id=node_id,
                node_type=node_type,
                label=label,
                tenant_id=tenant_id,
                properties=self.nodes[node_id]["properties"],
            )
        except Exception:
            pass

        return self.nodes[node_id]

    def upsert_edge(self, source_id: str, target_id: str, relationship_type: str,
                    confidence: float = 1.0, rationale: str = "",
                    supporting_event_ids: Optional[list[int]] = None) -> dict[str, Any]:
        edge_id = f"{source_id}->{relationship_type}->{target_id}"
        now = datetime.now(timezone.utc).isoformat()
        e_ids = supporting_event_ids or []
        self.edges[edge_id] = {
            "id": edge_id,
            "source": source_id,
            "target": target_id,
            "relationship_type": relationship_type,
            "confidence": round(confidence, 2),
            "rationale": rationale,
            "supporting_event_ids": e_ids,
            "created_at": now,
        }

        # Persist to SQLite
        try:
            save_graph_edge(
                edge_id=edge_id,
                source_id=source_id,
                target_id=target_id,
                relationship_type=relationship_type,
                confidence=confidence,
                rationale=rationale,
                supporting_event_ids=e_ids,
            )
        except Exception:
            pass

        return self.edges[edge_id]

    def rebuild_from_database(self) -> None:
        """Reconstruct historical graph topology from database upon startup."""
        # 1. First load from persisted graph tables if populated
        nodes, edges = get_persisted_graph_elements()
        if nodes and len(nodes) > 3:
            for n in nodes:
                self.nodes[n["node_id"]] = {
                    "id": n["node_id"],
                    "type": n["node_type"],
                    "label": n["label"],
                    "tenant_id": n.get("tenant_id"),
                    "properties": n.get("properties") or {},
                    "created_at": n.get("updated_at"),
                    "updated_at": n.get("updated_at"),
                }
            for e in edges:
                self.edges[e["edge_id"]] = {
                    "id": e["edge_id"],
                    "source": e["source_id"],
                    "target": e["target_id"],
                    "relationship_type": e["relationship_type"],
                    "confidence": e.get("confidence", 1.0),
                    "rationale": e.get("rationale", ""),
                    "supporting_event_ids": e.get("supporting_event_ids") or [],
                    "created_at": e.get("updated_at"),
                }
            return

        # 2. Reconstruct from stored events and mappings
        try:
            with get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM events ORDER BY event_id ASC LIMIT 200")
                event_rows = [dict(r) for r in cursor.fetchall()]

                cursor.execute("SELECT * FROM event_technique_mappings")
                mapping_rows = [dict(r) for r in cursor.fetchall()]
                mappings_by_event = {m["event_id"]: m for m in mapping_rows}

                cursor.execute("SELECT * FROM incidents")
                inc_rows = [dict(r) for r in cursor.fetchall()]
                incidents_by_event: dict[int, dict[str, Any]] = {}
                for inc in inc_rows:
                    try:
                        raw_eids = inc["event_ids"]
                        eids = json.loads(raw_eids) if isinstance(raw_eids, str) and raw_eids.startswith("[") else []
                        for eid in eids:
                            incidents_by_event[eid] = inc
                    except Exception:
                        pass

                for ev_row in event_rows:
                    eid = ev_row["event_id"]
                    try:
                        raw_event = json.loads(ev_row["raw_json"]) if ev_row.get("raw_json") else dict(ev_row)
                    except Exception:
                        raw_event = dict(ev_row)

                    raw_event["event_id"] = eid
                    raw_event["is_suspicious"] = bool(ev_row.get("is_suspicious", False))
                    raw_event["confidence"] = ev_row.get("confidence", 0.0)
                    raw_event["tenant_id"] = ev_row.get("tenant_id", "T001")
                    raw_event["rule"] = ev_row.get("rule", "Runtime Event")
                    raw_event["priority"] = ev_row.get("priority", "info")

                    m = mappings_by_event.get(eid)
                    intel_map = None
                    if m:
                        intel_map = {
                            "is_mapped": m["technique_id"] != "UNMAPPED",
                            "technique_id": m["technique_id"],
                            "technique_name": m["technique_name"],
                            "tactic": m["tactic"],
                            "confidence": m["confidence"],
                            "rationale": m["rationale"],
                        }
                    inc = incidents_by_event.get(eid)
                    self.ingest_runtime_event(
                        event=raw_event,
                        intel_mapping=intel_map,
                        incident_info=inc,
                    )
        except Exception:
            pass

    def ingest_runtime_event(self, event: dict[str, Any], intel_mapping: Optional[dict[str, Any]] = None,
                             incident_info: Optional[dict[str, Any]] = None) -> None:
        """Ingest event into attack graph with genuine data provenance and evidence-based relationships."""
        event_id = event.get("event_id")
        if not event_id:
            return

        tenant_id = str(event.get("tenant_id", "T001"))
        tenant_node_id = f"tenant:{tenant_id}"
        output_fields = event.get("output_fields") or {}
        rule = event.get("rule", "Runtime Security Trigger")
        severity = str(event.get("priority", "info")).lower()
        is_suspicious = bool(event.get("is_suspicious", False))
        namespace = event.get("namespace", f"tenant-{tenant_id.lower()}")

        # 1. Workload node (Evidence-based: only use real pod name if present, else label as host workload)
        observed_pod = output_fields.get("k8s.pod.name") or output_fields.get("container.name") or event.get("pod_name")
        if observed_pod:
            pod_name = str(observed_pod).lower()
            workload_id = f"workload:{pod_name}:{tenant_id}"
            workload_label = f"Workload [{pod_name}]"
            workload_props = {
                "pod_name": pod_name,
                "namespace": namespace,
                "status": "monitored",
                "provenance": "telemetry",
            }
        else:
            pod_name = f"host-{tenant_id.lower()}"
            workload_id = f"workload:host:{tenant_id}"
            workload_label = f"Host Workload [{namespace}]"
            workload_props = {
                "pod_name": "Not observed (Host / Node level)",
                "namespace": namespace,
                "status": "monitored",
                "provenance": "uncontained_host",
            }

        self.upsert_node(
            node_id=workload_id,
            node_type="workload",
            label=workload_label,
            tenant_id=tenant_id,
            properties=workload_props,
        )
        self.upsert_edge(
            source_id=workload_id,
            target_id=tenant_node_id,
            relationship_type="BELONGS_TO",
            confidence=1.0,
            rationale=f"Workload operates inside boundary of {tenant_id} (namespace: '{namespace}').",
            supporting_event_ids=[event_id],
        )

        # 2. Process node (Evidence-based: extract observed binary)
        observed_proc = output_fields.get("proc.name") or event.get("process_name")
        proc_name = str(observed_proc or event.get("process_category", "unspecified")).lower()
        proc_node_id = f"proc:{proc_name}:{tenant_id}"
        self.upsert_node(
            node_id=proc_node_id,
            node_type="process",
            label=f"Process [{proc_name}]",
            tenant_id=tenant_id,
            properties={
                "binary": proc_name,
                "privilege": bool(event.get("privilege_indicator", False)),
                "provenance": "telemetry" if observed_proc else "category_inferred",
            },
        )
        self.upsert_edge(
            source_id=proc_node_id,
            target_id=workload_id,
            relationship_type="RUNS_ON",
            confidence=1.0,
            rationale=f"Binary '{proc_name}' executed within workload environment.",
            supporting_event_ids=[event_id],
        )

        # 3. Identity node (Evidence-based: never invent root/www-data if unobserved)
        observed_user = output_fields.get("user.name") or event.get("user") or output_fields.get("user.uid")
        if observed_user:
            identity = str(observed_user)
            identity_label = f"Identity [{identity}]"
            identity_prov = "observed"
        else:
            if event.get("privilege_indicator"):
                identity = "elevated_unspecified"
                identity_label = "Identity [Elevated / Privileged]"
                identity_prov = "inferred_privilege_flag"
            else:
                identity = "standard_unspecified"
                identity_label = "Identity [Not observed in event]"
                identity_prov = "unobserved"

        identity_node_id = f"identity:{identity}:{tenant_id}"
        self.upsert_node(
            node_id=identity_node_id,
            node_type="identity",
            label=identity_label,
            tenant_id=tenant_id,
            properties={
                "user": str(observed_user) if observed_user else "Not observed in telemetry",
                "elevated": bool(event.get("privilege_indicator", False)),
                "provenance": identity_prov,
            },
        )
        self.upsert_edge(
            source_id=proc_node_id,
            target_id=identity_node_id,
            relationship_type="EXECUTED_BY",
            confidence=0.95 if observed_user else 0.70,
            rationale=f"Process attributed to security identity '{identity}' (provenance: {identity_prov}).",
            supporting_event_ids=[event_id],
        )

        # 4. Network endpoint node (Evidence-based: ONLY create if actual network telemetry observed!)
        observed_rip = output_fields.get("fd.rip") or event.get("remote_ip") or output_fields.get("fd.name")
        observed_rport = output_fields.get("fd.rport") or event.get("remote_port")

        if observed_rip:
            endpoint_addr = f"{observed_rip}:{observed_rport}" if observed_rport else str(observed_rip)
            endpoint_id = f"net:{endpoint_addr}"
            self.upsert_node(
                node_id=endpoint_id,
                node_type="network_endpoint",
                label=f"Endpoint [{endpoint_addr}]",
                tenant_id=tenant_id,
                properties={
                    "address": str(observed_rip),
                    "port": observed_rport,
                    "external": is_suspicious,
                    "provenance": "telemetry",
                },
            )
            self.upsert_edge(
                source_id=workload_id,
                target_id=endpoint_id,
                relationship_type="COMMUNICATES_WITH",
                confidence=round(event.get("ml_confidence", 85.0) / 100.0, 2),
                rationale=f"Network flow observed from workload to remote endpoint '{endpoint_addr}'.",
                supporting_event_ids=[event_id],
            )
        elif event.get("network_indicator"):
            # Indicator active without explicit IP captured in log
            endpoint_id = f"net:egress_unspecified:{tenant_id}"
            self.upsert_node(
                node_id=endpoint_id,
                node_type="network_endpoint",
                label="Endpoint [Unspecified Flow]",
                tenant_id=tenant_id,
                properties={
                    "address": "Not observed in event output",
                    "external": is_suspicious,
                    "provenance": "unobserved",
                },
            )
            self.upsert_edge(
                source_id=workload_id,
                target_id=endpoint_id,
                relationship_type="COMMUNICATES_WITH",
                confidence=0.60,
                rationale="Network communication flag active, remote address not logged in event fields.",
                supporting_event_ids=[event_id],
            )

        # 5. Security Event node
        event_node_id = f"event:{event_id}"
        self.upsert_node(
            node_id=event_node_id,
            node_type="security_event",
            label=f"Event #{event_id} ({rule[:18]}...)",
            tenant_id=tenant_id,
            properties={
                "event_id": event_id,
                "rule": rule,
                "severity": severity,
                "is_suspicious": is_suspicious,
                "confidence": event.get("ml_confidence", event.get("confidence", 0.0)),
                "risk_score": event.get("risk_score", 0.0),
                "timestamp": event.get("timestamp"),
            },
        )
        self.upsert_edge(
            source_id=workload_id,
            target_id=event_node_id,
            relationship_type="GENERATED_EVENT",
            confidence=1.0,
            rationale=f"Workload generated security event #{event_id} trigger for rule '{rule}'.",
            supporting_event_ids=[event_id],
        )

        # 6. ATT&CK Technique node (if mapped)
        if intel_mapping and intel_mapping.get("is_mapped"):
            tech_id = intel_mapping["technique_id"]
            tech_node_id = f"technique:{tech_id}"
            self.upsert_node(
                node_id=tech_node_id,
                node_type="attack_technique",
                label=f"{tech_id}: {intel_mapping['technique_name']}",
                properties={
                    "technique_id": tech_id,
                    "name": intel_mapping["technique_name"],
                    "tactic": intel_mapping["tactic"],
                    "confidence": intel_mapping.get("confidence", 0.9),
                },
            )
            self.upsert_edge(
                source_id=event_node_id,
                target_id=tech_node_id,
                relationship_type="MAPS_TO",
                confidence=intel_mapping.get("confidence", 0.9),
                rationale=intel_mapping.get("rationale", "Observed evidence matches MITRE technique pattern."),
                supporting_event_ids=[event_id],
            )

        # 7. Incident node & Cross-Tenant relationships (if correlated)
        if incident_info and incident_info.get("incident_id"):
            inc_id = incident_info["incident_id"]
            inc_node_id = f"incident:{inc_id}"
            self.upsert_node(
                node_id=inc_node_id,
                node_type="incident",
                label=f"Incident #{inc_id} (Coordinated Attack)",
                properties={
                    "incident_id": inc_id,
                    "signature": incident_info.get("signature"),
                    "tenants": incident_info.get("tenant_ids", []),
                    "severity": incident_info.get("severity", "critical"),
                    "context_risk": incident_info.get("context_risk", 85.0),
                },
            )
            self.upsert_edge(
                source_id=event_node_id,
                target_id=inc_node_id,
                relationship_type="CORRELATED_INTO",
                confidence=0.95,
                rationale=f"Event #{event_id} matches coordinated attack signature '{incident_info.get('signature')}'.",
                supporting_event_ids=[event_id],
            )

            # Link incident to participating tenants
            for t_item in incident_info.get("tenant_ids", []):
                t_node = f"tenant:{t_item}"
                if t_node in self.nodes:
                    self.upsert_edge(
                        source_id=inc_node_id,
                        target_id=t_node,
                        relationship_type="IMPACTS_TENANT",
                        confidence=1.0,
                        rationale=f"Cross-cloud campaign actively impacts cloud boundary '{t_item}'.",
                        supporting_event_ids=incident_info.get("event_ids", [event_id]),
                    )

            # Link incident to technique if mapped
            if intel_mapping and intel_mapping.get("is_mapped"):
                tech_node_id = f"technique:{intel_mapping['technique_id']}"
                self.upsert_edge(
                    source_id=inc_node_id,
                    target_id=tech_node_id,
                    relationship_type="EXPLOITS_TECHNIQUE",
                    confidence=intel_mapping.get("confidence", 0.9),
                    rationale=f"Coordinated incident utilizes technique '{intel_mapping['technique_id']}'.",
                    supporting_event_ids=[event_id],
                )

    def get_graph(self, tenant: Optional[str] = None,
                  severity: Optional[str] = None,
                  category: Optional[str] = None,
                  incident_id: Optional[int] = None,
                  search: Optional[str] = None) -> dict[str, Any]:
        """Filters nodes and edges based on search criteria and returns graph topology."""
        matching_nodes: dict[str, dict[str, Any]] = {}

        # Filter nodes
        for nid, node in self.nodes.items():
            # Tenant filter
            if tenant and tenant != "all" and node.get("tenant_id") and node.get("tenant_id") != tenant:
                continue

            # Severity filter for events
            if severity and severity != "all" and node["type"] == "security_event":
                node_sev = node["properties"].get("severity", "").lower()
                if severity == "high" and node_sev not in ["high", "critical", "alert", "emergency"]:
                    continue
                elif severity == "medium" and node_sev not in ["medium", "warning", "error"]:
                    continue
                elif severity == "low" and node_sev not in ["low", "notice", "informational", "debug"]:
                    continue

            # Search filter
            if search:
                s = search.lower()
                label_match = s in node.get("label", "").lower()
                type_match = s in node.get("type", "").lower()
                tenant_match = s in str(node.get("tenant_id", "")).lower()
                if not (label_match or type_match or tenant_match):
                    continue

            matching_nodes[nid] = node

        # Incident-focused filter
        if incident_id is not None:
            inc_node_id = f"incident:{incident_id}"
            incident_connected_nodes = {inc_node_id}
            # Add all directly connected nodes
            for edge in self.edges.values():
                if edge["source"] == inc_node_id:
                    incident_connected_nodes.add(edge["target"])
                elif edge["target"] == inc_node_id:
                    incident_connected_nodes.add(edge["source"])

            # Also add workloads and tenants connected to those events
            for nid in list(incident_connected_nodes):
                for edge in self.edges.values():
                    if edge["target"] == nid:
                        incident_connected_nodes.add(edge["source"])
                    elif edge["source"] == nid:
                        incident_connected_nodes.add(edge["target"])

            matching_nodes = {nid: self.nodes[nid] for nid in incident_connected_nodes if nid in self.nodes}

        # Filter edges to only those connecting matching nodes
        matching_edges: list[dict[str, Any]] = []
        for edge in self.edges.values():
            if edge["source"] in matching_nodes and edge["target"] in matching_nodes:
                matching_edges.append(edge)

        return {
            "total_nodes": len(matching_nodes),
            "total_edges": len(matching_edges),
            "nodes": list(matching_nodes.values()),
            "edges": matching_edges,
        }

    def get_attack_path(self, incident_id: int) -> dict[str, Any]:
        """Extract a structured chronological attack sequence across AWS, Azure, and GCP."""
        inc_node_id = f"incident:{incident_id}"
        inc_node = self.nodes.get(inc_node_id)
        if not inc_node:
            return {"error": f"Incident #{incident_id} not found in attack graph."}

        # Gather supporting events
        event_nodes = []
        technique_nodes = []
        workload_nodes = []
        tenants = inc_node["properties"].get("tenants", [])

        for edge in self.edges.values():
            if edge["target"] == inc_node_id and edge["source"].startswith("event:"):
                ev = self.nodes.get(edge["source"])
                if ev:
                    event_nodes.append(ev)
            elif edge["source"] == inc_node_id and edge["target"].startswith("technique:"):
                tech = self.nodes.get(edge["target"])
                if tech:
                    technique_nodes.append(tech)

        # Sort events chronologically if timestamps available
        event_nodes.sort(key=lambda x: str(x["properties"].get("timestamp", "")))

        path_steps = []
        for idx, ev in enumerate(event_nodes):
            t_id = ev.get("tenant_id", "Unknown")
            rule = ev["properties"].get("rule", "Suspicious Execution")
            ts = ev["properties"].get("timestamp", "Recent")
            path_steps.append({
                "step": idx + 1,
                "tenant_id": t_id,
                "event_id": ev["properties"].get("event_id"),
                "rule": rule,
                "timestamp": ts,
                "description": f"Phase {idx + 1}: Detection on {t_id} — '{rule}' flagged with risk score {ev['properties'].get('risk_score')}/100.",
                "role": "Initial Trigger" if idx == 0 else "Cross-Tenant Coordinated Pivot",
            })

        return {
            "incident_id": incident_id,
            "title": inc_node.get("label", f"Incident #{incident_id}"),
            "signature": inc_node["properties"].get("signature"),
            "impacted_tenants": tenants,
            "severity": inc_node["properties"].get("severity", "critical"),
            "risk_score": inc_node["properties"].get("context_risk", 85.0),
            "attack_steps": path_steps,
            "associated_techniques": [t["properties"] for t in technique_nodes],
            "recommended_next_step": "Enforce adaptive Calico NetworkPolicy isolation across affected container workloads.",
        }


attack_graph_engine = AttackGraphEngine()
