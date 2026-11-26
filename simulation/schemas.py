"""SHEN Simulation Pydantic Schemas."""
from __future__ import annotations
from typing import Any, Optional
from pydantic import BaseModel, Field


class SimulationStartRequest(BaseModel):
    mode: str = Field(default="attack_simulation", description="'normal_operations' or 'attack_simulation'")
    speed: float = Field(default=1.0, ge=0.25, le=4.0, description="Simulation speed factor: 0.5x, 1x, 2x, 4x")
    max_events: int = Field(default=30, ge=5, le=500, description="Total events to generate before completing")
    federated_interval: int = Field(default=12, ge=5, le=50, description="Run FL round every N events")


class SimulationSpeedRequest(BaseModel):
    speed: float = Field(..., ge=0.25, le=4.0)


class SimulationStateResponse(BaseModel):
    session_id: Optional[str]
    mode: str
    status: str
    speed: float
    total_events: int
    normal_events: int
    suspicious_events: int
    incidents_count: int
    started_at: Optional[str]
    current_risk_level: str
    avg_risk_score: float
    latest_round: int
