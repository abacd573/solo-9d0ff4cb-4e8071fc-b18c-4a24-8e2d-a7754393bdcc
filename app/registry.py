"""In-memory registry of per-interface views plus the background scheduler.

Reception lives in :mod:`app.listener`. This module owns all mutable state.

Locking is deliberately *per interface*: each view has its own lock, so a slow
or stuck datagram on one network cannot block status or event queries for
another network. The event log has its own lock and is only ever taken while
an interface lock is already held (one consistent lock order: interface, then
events); readers that only want events never wait for a view.
"""

from __future__ import annotations

import collections
import threading
import time

from . import config, resolver, wire


class _Interface:
    """One interface's view plus the lock that serializes it."""

    __slots__ = (
        "view",
        "lock",
        "packets",
        "rejected",
        "last_packet",
        "last_state",
        "snapshot",
    )

    def __init__(self, view: resolver.InterfaceView):
        self.view = view
        self.lock = threading.RLock()
        self.packets = 0
        self.rejected = 0
        self.last_packet: float | None = None
        self.last_state: str | None = None
        # Last fully computed status payload. Used only when a reader cannot
        # acquire the lock in time (a stalled resolver) so that a status query
        # still answers instead of hanging.
        self.snapshot: dict | None = None


class Registry:
    def __init__(self, settings: config.Settings, clock=time.monotonic):
        self.settings = settings
        self.clock = clock
        self._ifaces = {iface.id: iface for iface in settings.interfaces}
        self._slots: dict[str, _Interface] = {
            iface.id: _Interface(resolver.InterfaceView(iface, clock))
            for iface in settings.interfaces
        }
        self._events: collections.deque[dict] = collections.deque(
            maxlen=settings.event_log_size
        )
        self._events_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started_at = clock()
        self._views_visible = list(self._slots)  # stable order for /v1 responses
        # Upper bound on how long a status/records reader may wait for one
        # interface's view lock. Kept short: a stuck resolver must not delay
        # the HTTP answer for any interface.
        self._read_lock_timeout = 0.25

    # --------------------------- reception ------------------------------

    def ingest(
        self,
        iface_id: str,
        packet: bytes,
        source: tuple[str, int],
        received_at: float | None = None,
    ) -> None:
        """Parse and store one UDP payload received on ``iface_id``.

        ``received_at`` is the monotonic instant the receiver got the datagram;
        it — not the later processing time — starts each record's TTL and
        decides whether a renewal closed the gap before the old expiry.
        """
        iface = self._ifaces[iface_id]
        slot = self._slots[iface_id]
        now = self.clock() if received_at is None else float(received_at)
        with slot.lock:
            slot.packets += 1
            slot.last_packet = max(slot.last_packet or now, now)
            if not iface.permits_source(source[0]):
                slot.rejected += 1
                self._record(
                    iface_id, {"at": now, "event": "source-rejected", "source": source[0]}
                )
                return
        try:
            message = wire.parse(packet)
        except wire.DnsFormatError as exc:
            with slot.lock:
                slot.rejected += 1
                self._record(
                    iface_id, {"at": now, "event": "malformed-datagram", "detail": str(exc)}
                )
            return
        if not message.is_response:
            with slot.lock:
                self._record(iface_id, {"at": now, "event": "ignored-query"})
            return
        with slot.lock:
            # Store the records at their receipt time. ``route`` first advances
            # the view to that instant, so an announcement received before an
            # expiry renews without a lapse being logged, while one received
            # after it yields withdrawal-then-recovery in the event log.
            slot.view.route(message, now)
            # Then advance to the current time so this datagram can trigger the
            # transitions it makes due (takeover/recovery/expiry).
            self._tick(slot, max(now, self.clock()))

    def ingest_oversize(self, iface_id: str, source: tuple[str, int]) -> None:
        """Count and log a datagram too large for ``max_datagram_bytes``."""
        now = self.clock()
        slot = self._slots[iface_id]
        with slot.lock:
            slot.packets += 1
            slot.last_packet = now
            slot.rejected += 1
            self._record(iface_id, {"at": now, "event": "oversize-datagram", "source": source[0]})

    def _tick(self, slot: _Interface, now: float) -> None:
        """Advance one view and publish its lifecycle events. Caller holds the lock."""
        slot.view.tick(now)
        for event in slot.view.drain_events():
            self._record(id_of(slot), event)
        self._publish_state(slot, now)

    def _publish_state(self, slot: _Interface, now: float) -> None:
        # The state must be evaluated at the same instant as the tick; using
        # the wall clock here would report a state the tick did not produce.
        state = slot.view.state(now)
        if slot.last_state == state:
            return
        slot.last_state = state
        self._record(
            id_of(slot),
            {
                "at": now,
                "event": "state",
                "state": state,
                "endpoint": slot.view.served.endpoint if slot.view.served else None,
            },
        )

    # --------------------------- scheduler ------------------------------

    def start(self) -> None:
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

        Each interface is advanced under its *own* lock and with a fresh clock
        reading, so a stalled view never delays the others. Deadlines are
        absolute times, so a slow pass does not accumulate drift.
        """
        interval = self.settings.scheduler_interval
        next_tick = self.clock()
        while not self._stop.is_set():
            next_tick += interval
            for iface_id in self._views_visible:
                slot = self._slots[iface_id]
                if not slot.lock.acquire(blocking=False):
                    # This interface's resolver is busy (or stuck); the next
                    # pass will tick it. Never let it delay the other networks.
                    continue
                try:
                    self._tick(slot, self.clock())
                finally:
                    slot.lock.release()
            delay = next_tick - self.clock()
            if delay > 0:
                self._stop.wait(delay)
            else:
                next_tick = self.clock()

    # ----------------------------- events -------------------------------

    def _record(self, iface_id: str, event: dict) -> None:
        stored = dict(event)
        stored["interface"] = iface_id
        with self._events_lock:
            self._events.append(stored)

    def events(self, limit: int = 50, iface_id: str | None = None) -> list[dict]:
        # No interface lock is taken: event queries keep answering even while
        # one interface's resolver is busy or blocked.
        with self._events_lock:
            items = (
                list(self._events)
                if iface_id is None
                else [event for event in self._events if event.get("interface") == iface_id]
            )
            if limit <= 0:
                return []
            return items[-limit:]

    # ------------------------------ views -------------------------------

    def status(self, iface_id: str | None = None) -> dict:
        now = self.clock()
        if iface_id is not None and iface_id not in self._slots:
            raise KeyError(iface_id)
        ids = self._views_visible if iface_id is None else [iface_id]
        interfaces = []
        connectable = {}
        for key in ids:
            payload = self._status_one(key)
            interfaces.append(payload)
            connectable[key] = payload["endpoint"]
        return {
            "uptime_seconds": round(now - self._started_at, 3),
            "interfaces": interfaces,
            "connectable": connectable,
        }

    def _status_one(self, iface_id: str) -> dict:
        """Status for one interface without ever waiting on another one.

        The view lock is only held for the duration of a tick, but a resolver
        stalled on I/O would hold it for longer. A bounded wait then falls back
        to the last completed snapshot instead of blocking the reader (and,
        for /v1/interfaces, the other interfaces behind it).
        """
        slot = self._slots[iface_id]
        acquired = slot.lock.acquire(timeout=self._read_lock_timeout)
        if not acquired:
            return self._stale_status(slot)
        try:
            read_at = self.clock()
            self._tick(slot, read_at)
            payload = slot.view.view(read_at)
            payload["traffic"] = {
                "packets": slot.packets,
                "rejected": slot.rejected,
                "last_packet_at": _iso(slot.last_packet),
            }
            slot.snapshot = payload
            return payload
        finally:
            slot.lock.release()

    def _stale_status(self, slot: _Interface) -> dict:
        if slot.snapshot is not None:
            payload = dict(slot.snapshot)
            payload["stale"] = True
            return payload
        # Nothing has ever been computed for this interface.
        iface = slot.view.iface
        return {
            "id": iface.id,
            "name": iface.name,
            "service": iface.service,
            "listen": {
                "address": iface.bind_address,
                "port": iface.bind_port,
                "interface": iface.bind_interface,
            },
            "state": "unknown",
            "connectable": False,
            "ipv4": None,
            "port": None,
            "endpoint": None,
            "remaining": None,
            "hold_until": None,
            "pending": [],
            "traffic": {
                "packets": slot.packets,
                "rejected": slot.rejected,
                "last_packet_at": _iso(slot.last_packet),
            },
            "stale": True,
        }

    def interface_ids(self) -> list[str]:
        return [iface.id for iface in self.settings.interfaces]

    def records(self, iface_id: str) -> dict | None:
        slot = self._slots.get(iface_id)
        if slot is None:
            return None
        if not slot.lock.acquire(timeout=self._read_lock_timeout):
            return {"id": iface_id, "stale": True, "records": None}
        try:
            now = self.clock()
            self._tick(slot, now)
            return slot.view.records(now)
        finally:
            slot.lock.release()


# The slot does not carry its own id, but the view does.
def id_of(slot: _Interface) -> str:
    return slot.view.iface.id


def _iso(monotonic_value: float | None) -> str | None:
    """Render a monotonic instant as wall-clock UTC for human readers."""
    if monotonic_value is None:
        return None
    delta = monotonic_value - time.monotonic()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + delta)) + "Z"
