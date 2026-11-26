"""Small harmless workload used to verify tenant deployment and health."""
from fastapi import FastAPI
from datetime import datetime, timezone

app = FastAPI(title="Project 170 Tenant Workload")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}


@app.get("/normal-activity")
def normal_activity() -> dict[str, str]:
    return {"activity": "normal", "message": "Tenant workload is operating normally"}
