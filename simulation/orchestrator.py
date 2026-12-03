"""SHEN Master Simulation Orchestrator.

Coordinates multi-cloud synthetic event generation, Falco pipeline threat detection,
neural network inference, cross-cloud incident correlation, scheduled federated
learning rounds, and WebSocket event broadcasting.
"""
from __future__ import annotations
import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Optional
import uuid

from simulation.state_manager import state_manager
from simulation.websocket_manager import ws_manager
from simulation.scenario_engine import scenario_engine
from simulation.timeline import timeline
from simulation.tenant_simulator import TenantSimulator
from monitoring.collector import process_event_pipeline, _recent_events_window
from intelligence.attack_graph import attack_graph_engine
from intelligence.cross_tenant import cross_tenant_coordinator
from database.db import (
    get_stats,
    save_simulation_session,
    reset_simulation_state,
    record_federated_round,
    get_federated_rounds,
    get_incidents,
    get_alerts,
)
from federated_learning.simulator import run_federated_simulation

logger = logging.getLogger("shen.orchestrator")


class SimulationOrchestrator:
    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None
        self.tenants = {
            "T001": TenantSimulator("T001", "AWS Cloud", "tenant-aws", "aws-simulated"),
            "T002": TenantSimulator("T002", "Azure Cloud", "tenant-azure", "azure-simulated"),
            "T003": TenantSimulator("T003", "Google Cloud", "tenant-gcp", "gcp-simulated"),
        }
        self.federated_interval = 12

    async def start(self, mode: str = "attack_simulation", speed: float = 1.0,
                    max_events: int = 30, federated_interval: int = 12) -> dict[str, Any]:
        """Start a new autonomous simulation session."""
        if self._task and not self._task.done():
            # Stop existing before restarting
            await self.stop()

        session_id = f"sim-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
        self.federated_interval = federated_interval
        state_manager.start(session_id, mode, speed)

        # Clear timeline and reset tenant live counters
        timeline.clear()
        for t in self.tenants.values():
            t.reset()
        reset_simulation_state()
        attack_graph_engine.reset()
        cross_tenant_coordinator.recent_events.clear()
        _recent_events_window.clear()

        timeline.record(
            milestone_type="simulation_start",
            title="Simulation Session Initialized",
            description=f"Mode: {mode.upper()} | Speed: {speed}x | Max Events: {max_events}",
            tenant_id="GLOBAL",
            severity="info",
        )

        await ws_manager.broadcast("simulation_started", {
            "session_id": session_id,
            "mode": mode,
            "speed": speed,
            "started_at": state_manager.started_at,
        })

        # Launch background loop
        self._task = asyncio.create_task(self._run_loop(max_events))
        return state_manager.get_state()

    async def pause(self) -> dict[str, Any]:
        state_manager.pause()
        timeline.record("simulation_pause", "Simulation Paused", "Event generation paused by user.", severity="warning")
        await ws_manager.broadcast("simulation_paused", state_manager.get_state())
        return state_manager.get_state()

    async def resume(self) -> dict[str, Any]:
        state_manager.resume()
        timeline.record("simulation_resume", "Simulation Resumed", "Event generation resumed.", severity="info")
        await ws_manager.broadcast("simulation_resumed", state_manager.get_state())
        return state_manager.get_state()

    async def stop(self) -> dict[str, Any]:
        state_manager.stop()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

        report = self.generate_report()
        save_simulation_session(
            session_id=state_manager.session_id or "sim-unknown",
            mode=state_manager.mode,
            status="completed",
            speed=state_manager.speed,
            total_events=state_manager.total_events,
            normal_events=state_manager.normal_events,
            suspicious_events=state_manager.suspicious_events,
            incidents_count=state_manager.incidents_count,
            final_report=report,
        )

        timeline.record("simulation_stop", "Simulation Concluded", "Final security report compiled.", severity="info")
        await ws_manager.broadcast("simulation_completed", {"state": state_manager.get_state(), "report": report})
        return state_manager.get_state()

    async def reset(self) -> dict[str, Any]:
        if self._task and not self._task.done():
            self._task.cancel()
        state_manager.reset()
        for t in self.tenants.values():
            t.reset()
        reset_simulation_state()
        attack_graph_engine.reset()
        cross_tenant_coordinator.recent_events.clear()
        _recent_events_window.clear()
        timeline.clear()
        await ws_manager.broadcast("simulation_reset", {})
        return state_manager.get_state()

    async def set_speed(self, speed: float) -> dict[str, Any]:
        state_manager.set_speed(speed)
        await ws_manager.broadcast("simulation_speed_changed", {"speed": state_manager.speed})
        return state_manager.get_state()

    async def _run_loop(self, max_events: int) -> None:
        """Continuous event generation loop."""
        try:
            while state_manager.status in ["running", "paused"] and state_manager.total_events < max_events:
                if state_manager.status == "paused":
                    await asyncio.sleep(0.5)
                    continue

                # 1. Generate next synthetic event
                event_payload = scenario_engine.next_event(state_manager.mode)
                tenant_id = event_payload.get("tenant_id", "T001")
                tenant = self.tenants.get(tenant_id)

                # Broadcast: request entering cloud
                await ws_manager.broadcast("cloud_request_generated", {
                    "tenant_id": tenant_id,
                    "event": event_payload,
                    "timestamp": event_payload["timestamp"],
                })

                # Base delay according to speed
                base_delay = 1.6 / max(0.25, state_manager.speed)
                await asyncio.sleep(base_delay * 0.4)

                # 2. Process through detection pipeline
                result = process_event_pipeline(event_payload)
                is_suspicious = result["is_suspicious"]

                # Update tenant state & state manager
                if tenant:
                    tenant.record_event(is_suspicious)
                state_manager.record_event(is_suspicious)

                # Broadcast: detection completed (updates AI Analysis & live log)
                await ws_manager.broadcast("detection_completed", {
                    "tenant_id": tenant_id,
                    "result": result,
                    "tenant_state": tenant.get_state() if tenant else {},
                    "stats": get_stats(),
                })

                # Broadcast: Threat Intelligence update
                if result.get("threat_intel"):
                    await ws_manager.broadcast("threat_intelligence_updated", {
                        "event_id": result.get("event_id"),
                        "tenant_id": tenant_id,
                        "threat_intel": result["threat_intel"],
                        "timestamp": result.get("timestamp"),
                        "rule": result.get("rule"),
                    })

                # Broadcast: Attack Graph topology update
                await ws_manager.broadcast("attack_graph_updated", {
                    "event_id": result.get("event_id"),
                    "tenant_id": tenant_id,
                    "total_nodes": len(attack_graph_engine.nodes),
                    "total_edges": len(attack_graph_engine.edges),
                })

                if is_suspicious:
                    timeline.record(
                        milestone_type="threat_detected",
                        title=f"Threat Detected [{result['rule']}]",
                        description=f"Risk: {result['risk_score']}/100 [{result['risk_level'].upper()}] on {tenant_id}",
                        tenant_id=tenant_id,
                        severity="error" if result["risk_level"] == "high" else "warning",
                        metadata=result,
                    )

                # 3. Handle Cross-Tenant Incident correlation
                if result.get("incident_info"):
                    inc_info = result["incident_info"]
                    state_manager.increment_incident()
                    timeline.record(
                        milestone_type="cross_cloud_incident",
                        title="Cross-Cloud Incident Correlated",
                        description=f"Signature '{inc_info['signature']}' matched across {', '.join(inc_info['tenant_ids'])}",
                        tenant_id="MULTI-CLOUD",
                        severity="critical",
                        metadata=inc_info,
                    )
                    await ws_manager.broadcast("incident_created", {
                        "incident": inc_info,
                        "incidents_count": state_manager.incidents_count,
                    })
                    await ws_manager.broadcast("incident_investigation_updated", {
                        "incident_id": inc_info.get("incident_id"),
                        "signature": inc_info.get("signature"),
                        "tenant_ids": inc_info.get("tenant_ids"),
                        "severity": inc_info.get("severity"),
                        "event_ids": inc_info.get("event_ids"),
                    })

                # 4. Check if time to trigger a Federated Learning Round
                if state_manager.total_events > 0 and state_manager.total_events % self.federated_interval == 0:
                    round_num = (state_manager.total_events // self.federated_interval)
                    timeline.record(
                        milestone_type="fl_round",
                        title=f"Federated Learning Round {round_num} Initiated",
                        description="Distributing global model, training on tenant-isolated telemetry, running FedAvg.",
                        tenant_id="GLOBAL",
                        severity="info",
                    )
                    await ws_manager.broadcast("federated_round_started", {"round_id": round_num})

                    # Run FedAvg round in thread pool so it doesn't block async loop
                    loop = asyncio.get_running_loop()
                    fl_res = await loop.run_in_executor(None, lambda: run_federated_simulation(rounds=1, local_epochs=1))

                    latest_fl = fl_res.get("final_federated", {})
                    await ws_manager.broadcast("federated_round_completed", {
                        "round_id": round_num,
                        "accuracy": latest_fl.get("accuracy", 0.88),
                        "f1": latest_fl.get("f1", 0.89),
                        "loss": latest_fl.get("loss", 0.25),
                    })

                # Sleep remainder of interval
                await asyncio.sleep(base_delay * 0.6)

            # Auto-complete when max_events reached
            if state_manager.status == "running":
                await self.stop()

        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.error(f"Error in simulation loop: {e}", exc_info=True)
            state_manager.status = "failed"
            await ws_manager.broadcast("simulation_failed", {"error": str(e)})

    def generate_report(self) -> dict[str, Any]:
        """Compile a comprehensive final security audit report."""
        stats = get_stats()
        alerts = get_alerts(limit=50)
        incidents = get_incidents(limit=10)
        fl_rounds = get_federated_rounds()

        # Cloud-wise breakdown
        cloud_breakdown = {}
        for tid, t in self.tenants.items():
            cloud_breakdown[tid] = {
                "name": t.name,
                "requests_processed": t.requests_processed,
                "normal_events": t.normal_events,
                "suspicious_events": t.suspicious_events,
                "threat_ratio": round(t.suspicious_events / max(1, t.requests_processed) * 100, 1),
            }

        return {
            "session_id": state_manager.session_id,
            "mode": state_manager.mode,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "duration_events": state_manager.total_events,
            "total_events": state_manager.total_events,
            "normal_events": state_manager.normal_events,
            "suspicious_events": state_manager.suspicious_events,
            "suspicious_percentage": round(state_manager.suspicious_events / max(1, state_manager.total_events) * 100, 1),
            "cloud_breakdown": cloud_breakdown,
            "total_incidents": len(incidents),
            "recent_incidents": incidents[:5],
            "total_alerts": len(alerts),
            "federated_rounds_completed": len(fl_rounds),
            "latest_model_accuracy": fl_rounds[-1]["global_accuracy"] if fl_rounds else 0.872,
            "overall_threat_level": stats.get("current_risk_level", "low").upper(),
            "recommendation": (
                "Multi-cloud threat quarantine policies should be verified and enforced. "
                "Coordinated signatures require cross-tenant network isolation."
            ),
        }


orchestrator = SimulationOrchestrator()
