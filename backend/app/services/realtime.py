import asyncio
from typing import Any

class RealtimeHub:
    def __init__(self):
        self.clients = set()
        self.loop = None

    async def connect(self, websocket):
        await websocket.accept()
        self.clients.add(websocket)
        if self.loop is None:
            self.loop = asyncio.get_running_loop()

    def disconnect(self, websocket):
        self.clients.discard(websocket)

    async def broadcast(self, payload: dict[str, Any]):
        stale = []
        for ws in list(self.clients):
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.clients.discard(ws)

    def publish(self, payload: dict[str, Any]):
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(self.broadcast(payload), self.loop)

realtime_hub = RealtimeHub()
