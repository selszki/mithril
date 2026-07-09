"""
SSE (Server-Sent Events) real-time streaming for MITHRIL Platform.
Single-emitter multi-subscriber pattern: one publisher, many async generators.
"""
from __future__ import annotations
import asyncio
import json
from datetime import datetime
from typing import AsyncGenerator

from fastapi import APIRouter
from fastapi.responses import StreamingResponse


router = APIRouter(prefix="/alerts", tags=["alerts"])


class AlertSSEPublisher:
    """
    Single publisher, multi-subscriber SSE broker.
    All event types are sent over the same stream with a discriminator field.
    """

    def __init__(self):
        # Per-client queue channels
        self._queues: dict[int, asyncio.Queue[dict | None]] = {}
        self._next_id: int = 0
        self._lock = asyncio.Lock()

    # -------------------------------------------------------------------------
    # Client management
    # -------------------------------------------------------------------------
    async def subscribe(self) -> AsyncGenerator[dict, None]:
        """Subscribe to the SSE stream. Yields alert/incident/prediction dicts."""
        async with self._lock:
            qid = self._next_id
            self._next_id += 1
            queue: asyncio.Queue[dict | None] = asyncio.Queue(maxsize=50)
            self._queues[qid] = queue

        try:
            yield {"event": "connected", "data": json.dumps({"status": "streaming", "ts": datetime.utcnow().isoformat()})}
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item
        finally:
            async with self._lock:
                self._queues.pop(qid, None)

    # -------------------------------------------------------------------------
    # Publishing
    # -------------------------------------------------------------------------
    async def publish(self, event_type: str, payload: dict) -> int:
        """
        Publish an event to all connected subscribers.
        Returns number of clients that received the event.
        """
        event = {
            "event": event_type,
            "data": json.dumps({**payload, "_event": event_type, "_ts": datetime.utcnow().isoformat()})
        }

        delivered = 0
        async with self._lock:
            for qid, queue in list(self._queues.items()):
                try:
                    queue.put_nowait(event)
                    delivered += 1
                except asyncio.QueueFull:
                    pass  # slow client, drop event

        return delivered

    def publish_alert(self, alert: dict) -> None:
        """Fire-and-forget publish — works from sync or async context."""
        loop = asyncio.get_running_loop()
        loop.create_task(self.publish("alert", alert))

    def publish_incident(self, incident: dict) -> None:
        loop = asyncio.get_running_loop()
        loop.create_task(self.publish("incident", incident))

    def publish_prediction(self, prediction: dict) -> None:
        loop = asyncio.get_running_loop()
        loop.create_task(self.publish("prediction", prediction))

    def publish_stats_update(self, stats: dict) -> None:
        loop = asyncio.get_running_loop()
        loop.create_task(self.publish("stats_update", stats))

    # -------------------------------------------------------------------------
    # Stats
    # -------------------------------------------------------------------------
    @property
    def subscriber_count(self) -> int:
        return len(self._queues)


# Global singleton
_publisher: AlertSSEPublisher | None = None


def get_publisher() -> AlertSSEPublisher:
    global _publisher
    if _publisher is None:
        _publisher = AlertSSEPublisher()
    return _publisher


async def event_generator(request) -> AsyncGenerator[bytes, None]:
    """
    SSE generator. Yields text/event-stream formatted chunks.
    Back-pressure aware: slow clients are parked without blocking publisher.
    """
    publisher = get_publisher()

    async for event in publisher.subscribe():
        event_type = event["event"]
        data = event["data"]

        chunk = f"event: {event_type}\ndata: {data}\n\n"
        yield chunk.encode("utf-8")

        # Check if client disconnected
        if await request.is_disconnected():
            break


@router.get("/stream")
async def alert_stream(request):
    """
    SSE endpoint — streams alerts, incidents, and predictions in real-time.
    Clients should reconnect on disconnect.
    """
    return StreamingResponse(
        event_generator(request),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "X-Accel-Buffering": "no",  # disable nginx buffering
        }
    )