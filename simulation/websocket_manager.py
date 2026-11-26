"""SHEN WebSocket Connection and Event Broadcasting Manager."""
from __future__ import annotations
import asyncio
import json
import logging
from typing import Any
from fastapi import WebSocket

logger = logging.getLogger("shen.websocket")


class WebSocketManager:
    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self.active_connections.append(websocket)
        logger.info(f"Client connected. Active clients: {len(self.active_connections)}")

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            if websocket in self.active_connections:
                self.active_connections.remove(websocket)
        logger.info(f"Client disconnected. Active clients: {len(self.active_connections)}")

    async def broadcast(self, event_type: str, data: dict[str, Any]) -> None:
        """Broadcast structured event to all active frontend connections."""
        message = json.dumps({"event_type": event_type, "data": data})
        dead_connections = []
        async with self._lock:
            for conn in self.active_connections:
                try:
                    await conn.send_text(message)
                except Exception:
                    dead_connections.append(conn)

            for dead in dead_connections:
                if dead in self.active_connections:
                    self.active_connections.remove(dead)


ws_manager = WebSocketManager()
