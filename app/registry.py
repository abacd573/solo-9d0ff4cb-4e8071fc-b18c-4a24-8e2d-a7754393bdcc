"""In-memory registry of per-interface views plus the background scheduler.

Reception lives in :mod:`app.listener`. This module owns all mutable state and
serializes access with one lock, so an HTTP reader never sees a half-applied
datagram and the scheduler never races a receiver.
"""

from __future__ import annotations

import collections
import threading
import time

from . import config, resolver, wire


class Registry:
    def __init__(self, settings: config.Settings, clock=time.monotonic):
        self.settings = settings
        self.clock = clock
        self._lock = threading.RLock()
        self._views: dict[str, resolver.InterfaceView] = {
            iface.id: resolver.InterfaceView(iface, clock) for iface in settings.interfaces
        }
        self._ifaces = {iface.id: iface for iface in settings.interfaces}
        self._events: collections.deque[dict] = collections.deque(
            maxlen=settings.event_log_size
        )
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._packets: collections.Counter[str] = collections.Counter()
        self._rejected: collections.Counter[str] = collections.Counter()
        self._last_packet: dict[str, float] = {}
        self._started_at = clock()
        self._last_state: dict[str, str] = {}

    # --------------------------- reception ------------------------------

    def ingest(self, iface_id: str, packet: bytes, source: tuple[str, int]) -> None:
        """Parse and store one UDP payload received on ``iface_id``."""
        iface = self._ifaces[iface_id]
        now = self.clock()
        with self._lock:
            self._packets[iface_id] += 1
            self._last_packet[iface_id] = now
            if not iface.permits_source(source[0]):
                self._rejected[iface_id] += 1
                self._record(
                    iface_id, {"at": now, "event": "source-rejected", "source": source[0]}
                )
                return
        try:
            message = wire.parse(packet)
        except wire.DnsFormatError as exc:
            with self._lock:
                self._rejected[iface_id] += 1
                self._record(
                    iface_id, {"at": now, "event": "malformed-datagram", "detail": str(exc)}
                )
            return
        if not message.is_response:
            with self._lock:
                self._record(iface_id, {"at": now, "event": "ignored-query"})
            return
        with self._lock:
            view = self._views[iface_id]
            changed = view.route(message, now)
            view.tick(now)
            self._drain(iface_id, view)
            self._after_change(iface_id, view, changed)

    def ingest_oversize(self, iface_id: str, source: tuple[str, int]) -> None:
        """Count and log a datagram too large for ``max_datagram_bytes``."""
        now = self.clock()
        with self._lock:
            self._packets[iface_id] += 1
            self._last_packet[iface_id] = now
            self._rejected[iface_id] += 1
            self._record(iface_id, {"at": now, "event": "oversize-datagram", "source": source[0]})

    def _after_change(self, iface_id: str, view: resolver.InterfaceView, changed: bool) -> None:
        if not changed:
            return
        state = view.state()
        if self._last_state.get(iface_id) == state:
            return
        self._last_state[iface_id] = state
        self._record(
            iface_id,
            {
                "at": self.clock(),
                "event": "state",
                "state": state,
                "endpoint": view.served.endpoint if view.served else None,
            },
        )

    # --------------------------- scheduler ------------------------------

    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                return
            self._thread = threading.Thread(
                target=self._run, name="discovery-scheduler", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=2.0)
        self._thread = None

    def _run(self) -> None:
        """Re-evaluate expiries even when no datagram arrives.

        Deadlines are delays computed from absolute times, so a slow lock does
        not accumulate drift; if a whole interval was missed the next wake-up
        happens immediately.
        """
        interval = self.settings.scheduler_interval
        next_tick = self.clock()
        while not self._stop.is_set():
            next_tick += interval
            with self._lock:
                now = self.clock()
                for iface_id, view in self._views.items():
                    view.tick(now)
                    self._drain(iface_id, view)
                    self._after_change(iface_id, view, True)
            delay = next_tick - self.clock()
            if delay > 0:
                self._stop.wait(delay)
            else:
                next_tick = self.clock()

    # ----------------------------- events -------------------------------

    def _drain(self, iface_id: str, view: resolver.InterfaceView) -> None:
        for event in view.drain_events():
            self._record(iface_id, event)

    def _record(self, iface_id: str, event: dict) -> None:
        stored = dict(event)
        stored["interface"] = iface_id
        self._events.append(stored)

    def events(self, limit: int = 50, iface_id: str | None = None) -> list[dict]:
        with self._lock:
            items = (
                self._events
                if iface_id is None
                else [event for event in self._events if event.get("interface") == iface_id]
            )
            if limit <= 0:
                return []
            return list(items)[-limit:]

    # ------------------------------ views -------------------------------

    def status(self, iface_id: str | None = None) -> dict:
        with self._lock:
            now = self.clock()
            if iface_id is not None and iface_id not in self._views:
                raise KeyError(iface_id)
            selected = (
                list(self._views.items())
                if iface_id is None
                else [(iface_id, self._views[iface_id])]
            )
            interfaces = []
            for key, view in selected:
                view.tick(now)
                payload = view.view(now)
                payload["traffic"] = {
                    "packets": self._packets.get(key, 0),
                    "rejected": self._rejected.get(key, 0),
                    "last_packet_at": _iso(self._last_packet.get(key)),
                }
                interfaces.append(payload)
            return {
                "uptime_seconds": round(now - self._started_at, 3),
                "interfaces": interfaces,
                "connectable": {
                    key: view.served.endpoint if view.served else None
                    for key, view in self._views.items()
                },
            }

    def interface_ids(self) -> list[str]:
        return [iface.id for iface in self.settings.interfaces]

    def records(self, iface_id: str) -> dict | None:
        with self._lock:
            view = self._views.get(iface_id)
            if view is None:
                return None
            now = self.clock()
            view.tick(now)
            return view.records(now)


def _iso(monotonic_value: float | None) -> str | None:
    """Render a monotonic instant as wall-clock UTC for human readers."""
    if monotonic_value is None:
        return None
    delta = monotonic_value - time.monotonic()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + delta)) + "Z"
