"""Interface-scoped DNS-SD endpoint resolution.

Behaviour implemented here (and exposed by the HTTP API):

1. PTR, SRV and A records arrive independently, in any order, possibly in
   separate DNS responses. Each record's TTL starts at the instant the service
   *received* the announcement (not when the datagram happened to be processed),
   so a renewal received before the old expiry keeps the record continuously
   live even if the worker is briefly delayed. Repeating the same value only
   extends its expiry forward, never shortens it.
2. An endpoint is complete when, on one interface, the PTR names an instance,
   the SRV for that instance gives a host and port, and the A for that host
   gives a usable IPv4 address. Records from two interfaces are never combined.
3. When the SRV starts pointing at a new host while the new endpoint is still
   incomplete, the old endpoint keeps being answered. It is withdrawn no later
   than the earliest *original* expiry among the old endpoint's own records:
   the deadline is frozen at the last moment the old set was resolvable, so a
   late re-announcement of the old PTR or A cannot extend it.
4. The instant the new endpoint is complete it takes over, even if the old one
   would still have been valid. The replaced identity and the records that made
   it up are retired at that point: an expiry of the new records yields "no
   endpoint" ("expired") and the old address is never served again. A fresh,
   complete announcement of a *different* identity can still be served.
5. A lapse (the served records expire with no replacement) withdraws the
   endpoint but does not retire the identity, so the same device coming back
   and re-announcing all three records is served again.

The view is a function of stored records and the current time. Mutation
happens in :meth:`InterfaceView.tick`; the registry calls it under a lock.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from . import wire


@dataclass(frozen=True)
class Resolved:
    instance: str
    host: str
    port: int
    address: str
    ptr_expiry: float
    srv_expiry: float
    a_expiry: float

    @property
    def identity(self) -> tuple[str, str, int, str]:
        return (self.instance, self.host, self.port, self.address)

    @property
    def endpoint(self) -> dict:
        return {
            "instance": self.instance,
            "host": self.host,
            "port": self.port,
            "address": self.address,
        }

    @property
    def first_expiry(self) -> float:
        return min(self.ptr_expiry, self.srv_expiry, self.a_expiry)


@dataclass
class _Record:
    value: object
    first_seen: float
    expires: float


@dataclass
class InterfaceView:
    """Records and the served answer for one interface (not thread-safe)."""

    iface: object
    clock: object = None  # type: ignore[assignment]

    ptr: dict[str, _Record] = field(default_factory=dict)
    srv: dict[str, _Record] = field(default_factory=dict)
    a: dict[str, _Record] = field(default_factory=dict)

    served: Resolved | None = None
    served_at: float | None = None
    # Last moment the previously served endpoint may still be answered while a
    # replacement is incomplete. Frozen when the old set stops resolving.
    hold_until: float | None = None
    # Identities withdrawn in this process; informational, for the event API.
    retired: set[tuple[str, str, int, str]] = field(default_factory=set)
    exhausted: bool = False
    events: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.clock is None:
            import time

            self.clock = time.monotonic
        self.service = self.iface.service.rstrip(".").lower()

    # ------------------------------ input --------------------------------

    def route(self, message: wire.Message, received_at: float | None = None) -> bool:
        """Consume one parsed DNS response. Returns True if it was ingested.

        The state machine is advanced to the *receipt* instant before the new
        records are stored. That ordering is what makes the event log honest:
        an announcement received before an old expiry renews the endpoint with
        no down/recovery record, while one received only after the expiry
        first records the withdrawal and then the recovery.
        """
        if not message.is_response or message.rcode != wire.RCODE_NOERROR:
            return False
        now = self._now(received_at)
        self.tick(now)
        changed = False
        # Glue first: mDNS commonly puts SRV/A in the additional section while
        # the answer carries the PTR, and one packet should resolve in one pass.
        for section in (message.additional, message.answers, message.authority):
            for record in section:
                if record.rclass != wire.CLASS_IN:
                    continue
                if record.rtype == wire.TYPE_PTR:
                    changed |= self._observe_ptr(record, now)
                elif record.rtype == wire.TYPE_SRV:
                    changed |= self._observe_srv(record, now)
                elif record.rtype == wire.TYPE_A:
                    changed |= self._observe_a(record, now)
        if changed and self.exhausted:
            # The device is announcing again but the set is not complete yet:
            # leave "expired" and probe for a complete set. (If it does
            # complete, the next tick records the recovery as a takeover; the
            # lapse itself was already logged by the tick above when the
            # announcement arrived after the old expiry.)
            self.exhausted = False
        return True

    def _observe_ptr(self, record: wire.Record, now: float) -> bool:
        if record.name.rstrip(".").lower() != self.service:
            return False
        target = str(record.data).rstrip(".").lower()
        if wire.instance_host(target, self.service) is None:
            return False
        return self._refresh(self.ptr, self.service, target, now, record.ttl)

    def _observe_srv(self, record: wire.Record, now: float) -> bool:
        instance = record.name.rstrip(".").lower()
        if wire.instance_host(instance, self.service) is None:
            return False
        srv = record.data
        if not isinstance(srv, wire.SrvData):
            return False
        target = srv.target.rstrip(".").lower()
        if target in ("", ".") or srv.port == 0:
            # RFC 2782: target "." means the service is not available; port 0
            # likewise cannot be connected to, so the SRV stops being usable.
            return self._drop(self.srv, instance)
        if not 0 < srv.port <= 65535:
            return False
        return self._refresh(self.srv, instance, (target, srv.port), now, record.ttl)

    def _observe_a(self, record: wire.Record, now: float) -> bool:
        owner = record.name.rstrip(".").lower()
        try:
            address = ipaddress.IPv4Address(str(record.data))
        except ValueError:
            return False
        if (
            address.is_unspecified
            or address.is_loopback
            or address.is_multicast
            or address.is_link_local
        ):
            # Never a diagnostic endpoint on the isolated inspection networks.
            return False
        if not (address.is_private or address.is_global):
            return False
        return self._refresh(self.a, owner, str(address), now, record.ttl)

    def _refresh(
        self, table: dict[str, _Record], name: str, value: object, now: float, ttl: object
    ) -> bool:
        try:
            lifetime = int(ttl)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return False
        expires = now + max(0, lifetime)
        current = table.get(name)
        if current is not None and current.value == value and current.expires > now:
            if expires > current.expires:
                current.expires = expires
                return True
            return False
        # A new value, or the same value after a lapse: a fresh lifetime starts.
        table[name] = _Record(value, now, expires)
        return True

    @staticmethod
    def _drop(table: dict[str, _Record], name: str) -> bool:
        return table.pop(name, None) is not None

    def _now(self, value: float | None) -> float:
        return self.clock() if value is None else float(value)

    # ----------------------------- lookup -------------------------------

    @staticmethod
    def _live(table: dict[str, _Record], name: str, now: float) -> _Record | None:
        record = table.get(name)
        if record is None or record.expires <= now:
            return None
        return record

    def ptr_instance(self, now: float) -> str | None:
        record = self._live(self.ptr, self.service, now)
        return str(record.value) if record is not None else None

    def resolve_instance(self, instance: str | None, now: float) -> Resolved | None:
        """Return the complete endpoint for ``instance`` if the PTR names it."""
        if instance is None:
            return None
        pointer = self._live(self.ptr, self.service, now)
        if pointer is None or pointer.value != instance:
            return None
        srv = self._live(self.srv, instance, now)
        if srv is None:
            return None
        host, port = srv.value
        address = self._live(self.a, host, now)
        if address is None:
            return None
        try:
            parsed = ipaddress.IPv4Address(str(address.value))
        except ValueError:
            return None
        resolved = Resolved(
            instance=instance,
            host=host,
            port=port,
            address=str(parsed),
            ptr_expiry=pointer.expires,
            srv_expiry=srv.expires,
            a_expiry=address.expires,
        )
        if resolved.identity in self.retired:
            # A retired endpoint stays retired for the life of the process, so
            # a still-announcing old device cannot flip the answer back after
            # the replacement has been served. Restarting clears the record.
            return None
        return resolved

    def missing(self, now: float) -> list[dict]:
        """Explain why the named instance is not complete right now."""
        pointer = self._live(self.ptr, self.service, now)
        if pointer is None:
            return [
                {"instance": None, "missing": ["ptr"], "detail": "no live PTR for " + self.service}
            ]
        instance = str(pointer.value)
        srv = self._live(self.srv, instance, now)
        if srv is None:
            return [{"instance": instance, "missing": ["srv"], "detail": "SRV absent or expired"}]
        host, port = srv.value
        missing = []
        if not (isinstance(port, int) and 0 < port <= 65535):
            missing.append("srv-port")
        if self._live(self.a, host, now) is None:
            missing.append("a")
        if not missing:
            return []
        return [
            {
                "instance": instance,
                "host": host,
                "missing": missing,
                "detail": "records present but not usable together",
            }
        ]

    # ---------------------------- decisions -----------------------------

    def tick(self, now: float | None = None) -> dict:
        """Advance the state machine to ``now`` and return the current answer.

        Every caller (scheduler, datagram arrival, and the status/records
        readers) goes through here, so a lapse is recorded exactly once even
        when the scheduler is late or blocked. The deadline is compared against
        ``now``, and the withdrawal event is queued in the same step that
        clears ``served``, so a reader can never see ``expired`` before the
        matching ``endpoint-withdrawn`` exists.
        """
        now = self._now(now)
        current = self.resolve_instance(self.ptr_instance(now), now)
        previous = self.served

        if current is not None:
            if previous is None or previous.identity != current.identity:
                self._take_over(current, now)
            else:
                self.served = current
                # While the set is continuously resolvable the cutoff tracks
                # its scheduled expiries. It freezes as soon as the set stops
                # resolving, so old-record refreshes cannot extend the window.
                self.hold_until = current.first_expiry
            self.exhausted = False
            return self.view(now)

        if previous is not None:
            if self.hold_until is not None and now < self.hold_until:
                return self.view(now)
            self._withdraw(now, "previously served endpoint reached its scheduled expiry")
            return self.view(now)

        return self.view(now)

    def _take_over(self, resolved: Resolved, now: float) -> None:
        previous = self.served
        if previous is not None and previous.identity != resolved.identity:
            # The replaced endpoint must never be served again in this process,
            # even if its (still live) records keep arriving. Deleting them also
            # means only a full, fresh three-record announcement can revive it.
            self.retired.add(previous.identity)
            self._remove_records(previous, keep=resolved)
            self.events.append(
                {"at": now, "event": "endpoint-replaced", "endpoint": previous.endpoint}
            )
        self.served = resolved
        self.served_at = now
        self.hold_until = resolved.first_expiry
        self.exhausted = False
        self.events.append(
            {"at": now, "event": "endpoint-took-over", "endpoint": resolved.endpoint}
        )

    def _withdraw(self, now: float, reason: str) -> None:
        """Stop answering because the served endpoint's records lapsed.

        This is a natural expiry, not a replacement: the identity is *not*
        retired, so a device that comes back and re-announces all three records
        (or is reached again after a restart) can be served again. What must
        never happen after a takeover is a fallback to the *replaced* endpoint,
        and that is handled by ``retired`` in :meth:`_take_over`.
        """
        endpoint = self.served.endpoint if self.served is not None else None
        self.served = None
        self.served_at = None
        self.hold_until = None
        self.exhausted = True
        self.events.append(
            {"at": now, "event": "endpoint-withdrawn", "endpoint": endpoint, "reason": reason}
        )

    def _remove_records(self, gone: Resolved, keep: Resolved | None) -> None:
        """Drop the records that identify a replaced endpoint.

        Records still needed by ``keep`` (the endpoint replacing it) are kept.
        The PTR is never dropped: it names the service's instance, not one
        host, and cannot complete an endpoint on its own.
        """
        srv = self.srv.get(gone.instance)
        if srv is not None and srv.value == (gone.host, gone.port):
            shared = (
                keep is not None
                and keep.instance == gone.instance
                and (keep.host, keep.port) == (gone.host, gone.port)
            )
            if not shared:
                del self.srv[gone.instance]
        address = self.a.get(gone.host)
        if address is not None and address.value == gone.address:
            shared = (
                keep is not None
                and keep.host == gone.host
                and keep.address == gone.address
            )
            if not shared:
                del self.a[gone.host]

    # ------------------------------ output ------------------------------

    def state(self, now: float | None = None) -> str:
        now = self._now(now)
        if self.served is not None:
            current = self.resolve_instance(self.ptr_instance(now), now)
            if current is not None and current.identity == self.served.identity:
                return "ready"
            return "holding-previous"
        if self.exhausted:
            return "expired"
        return "pending"

    def view(self, now: float | None = None) -> dict:
        now = self._now(now)
        state = self.state(now)
        remaining = None
        if self.served is not None:
            remaining = {
                "ptr_seconds": round(max(0.0, self.served.ptr_expiry - now), 3),
                "srv_seconds": round(max(0.0, self.served.srv_expiry - now), 3),
                "a_seconds": round(max(0.0, self.served.a_expiry - now), 3),
            }
        endpoint = self.served.endpoint if self.served is not None else None
        return {
            "id": self.iface.id,
            "name": self.iface.name,
            "service": self.service,
            "listen": {
                "address": self.iface.bind_address,
                "port": self.iface.bind_port,
                "interface": self.iface.bind_interface,
            },
            "state": state,
            "connectable": endpoint is not None,
            "ipv4": endpoint["address"] if endpoint else None,
            "port": endpoint["port"] if endpoint else None,
            "endpoint": endpoint,
            "remaining": remaining,
            "hold_until": (
                _iso(self.hold_until) if state == "holding-previous" and self.hold_until else None
            ),
            "pending": self.missing(now) if self.served is None else [],
        }

    def drain_events(self) -> list[dict]:
        events, self.events = self.events, []
        return events

    def records(self, now: float | None = None) -> dict:
        now = self._now(now)

        def rows(table: dict[str, _Record]) -> list[dict]:
            return [
                {
                    "name": name,
                    "value": list(rec.value) if isinstance(rec.value, tuple) else rec.value,
                    "ttl_seconds": round(max(0.0, rec.expires - now), 3),
                    "expires_at": _iso(rec.expires),
                    "expired": rec.expires <= now,
                }
                for name, rec in sorted(table.items())
            ]

        return {
            "id": self.iface.id,
            "records": {"ptr": rows(self.ptr), "srv": rows(self.srv), "a": rows(self.a)},
            "served": self.served.endpoint if self.served is not None else None,
            "state": self.state(now),
            "hold_until": _iso(self.hold_until) if self.hold_until else None,
            "retired": sorted(list(item) for item in self.retired),
        }


def _iso(monotonic_deadline: float) -> str:
    """Render a monotonic deadline as wall-clock UTC for human readers."""
    import time

    delta = monotonic_deadline - time.monotonic()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + delta)) + "Z"
