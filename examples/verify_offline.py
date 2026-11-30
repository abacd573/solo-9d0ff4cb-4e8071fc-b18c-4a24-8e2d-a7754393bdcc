"""Deterministic, socket-free verification of the resolver rules.

Uses a fake monotonic clock so the timing rules ("held until the earliest
original expiry", "no fallback after takeover") are checked exactly instead of
being inferred from wall-clock delays.
"""

from __future__ import annotations

import json
import sys

from app import config, resolver, wire

SERVICE = "_diag._tcp.local"


class Clock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_view(service: str = SERVICE):
    raw = {
        "interfaces": [
            {
                "id": "lan_a",
                "name": "test",
                "service": service,
                "listen": {
                    "address": "127.0.0.1",
                    "port": 15353,
                    "allowed_sources": ["127.0.0.1/32"],
                },
            }
        ]
    }
    iface = config.parse(raw).interfaces[0]
    clock = Clock()
    return resolver.InterfaceView(iface, clock), clock


def packet(records, *, response: bool = True) -> wire.Message:
    message = wire.Message(flags=wire.FLAG_QR if response else 0)
    for name, rtype, ttl, data in records:
        message.answers.append(wire.Record(name, rtype, wire.CLASS_IN, ttl, data))
    return message


def ptr(instance: str, ttl: int):
    return (SERVICE, wire.TYPE_PTR, ttl, instance)


def srv(instance: str, host: str, port: int, ttl: int):
    return (instance, wire.TYPE_SRV, ttl, wire.SrvData(0, 0, port, host))


def a(host: str, address: str, ttl: int):
    return (host, wire.TYPE_A, ttl, address)


class Checks:
    def __init__(self) -> None:
        self.failed = 0
        self.total = 0

    def expect(self, name: str, condition: bool, detail: str = "") -> None:
        self.total += 1
        mark = "ok  " if condition else "FAIL"
        print(f"{mark} {name}" + ("" if condition else f": {detail}"))
        if not condition:
            self.failed += 1


def test_independent_arrival(checks: Checks) -> None:
    print("\n# PTR, SRV and A arrive separately and must all be present")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([ptr(instance, 30)]), clock())
    view.tick(clock())
    checks.expect("PTR only -> incomplete", view.state() == "pending", view.state())
    checks.expect(
        "pending explains the missing SRV",
        view.missing(clock())[0]["missing"] == ["srv"],
        json.dumps(view.missing(clock())),
    )
    view.route(packet([srv(instance, host, 1883, 30)]), clock())
    view.tick(clock())
    checks.expect(
        "PTR + SRV -> still incomplete, missing A",
        view.missing(clock())[0]["missing"] == ["a"],
        json.dumps(view.missing(clock())),
    )
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    view.tick(clock())
    checks.expect("all three -> complete", view.state() == "ready", view.state())


def test_partial_records_do_not_count(checks: Checks) -> None:
    print("\n# Records for an unrelated name do not complete the endpoint")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([ptr(instance, 30)]), clock())
    view.route(packet([srv("other." + SERVICE, host, 1883, 30)]), clock())
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    view.tick(clock())
    checks.expect(
        "SRV for another instance does not complete dev1",
        view.state() == "pending",
        view.state(),
    )
    view.route(packet([srv(instance, host, 1883, 30)]), clock())
    view.tick(clock())
    checks.expect("matching SRV completes it", view.state() == "ready", view.state())


def test_hold_and_cutoff(checks: Checks) -> None:
    print("\n# Old endpoint held until its own earliest original expiry")
    view, clock = make_view()
    instance, host, new_host = "dev1." + SERVICE, "dev1.local", "dev2.local"
    view.route(packet([ptr(instance, 20)]), clock())
    view.route(packet([srv(instance, host, 1883, 20)]), clock())
    view.route(packet([a(host, "10.1.0.2", 20)]), clock())
    view.tick(clock())
    checks.expect("old endpoint ready at t=0", view.state() == "ready", view.state())
    clock.advance(5)
    # The SRV moves to the new host; the new endpoint has no A yet.
    view.route(packet([srv(instance, new_host, 1883, 60)]), clock())
    view.tick(clock())
    checks.expect(
        "old endpoint still served while the move is incomplete",
        view.state() == "holding-previous" and view.served.address == "10.1.0.2",
        view.state(),
    )
    cutoff = view.hold_until
    checks.expect("hold deadline is the old records' original expiry", cutoff == 1020.0, str(cutoff))
    clock.advance(10)
    # Re-announcing the old A must not extend the frozen deadline.
    view.route(packet([a(host, "10.1.0.2", 60)]), clock())
    view.tick(clock())
    checks.expect("late old-A refresh does not extend hold_until", view.hold_until == cutoff, str(view.hold_until))
    checks.expect(
        "old endpoint is still served at t=15",
        view.state() == "holding-previous" and view.served.address == "10.1.0.2",
        view.state(),
    )
    clock.advance(5)  # t=20: original expiry reached, new endpoint still missing A
    view.tick(clock())
    checks.expect(
        "held endpoint withdrawn at the original expiry",
        view.state() == "expired" and view.served is None,
        view.state(),
    )


def test_takeover_no_fallback(checks: Checks) -> None:
    print("\n# Takeover is immediate; afterwards there is no fallback")
    view, clock = make_view()
    instance, host, new_host = "dev1." + SERVICE, "dev1.local", "dev2.local"
    view.route(packet([ptr(instance, 60)]), clock())
    view.route(packet([srv(instance, host, 1883, 60)]), clock())
    view.route(packet([a(host, "10.1.0.2", 60)]), clock())
    view.tick(clock())
    clock.advance(5)
    view.route(packet([srv(instance, new_host, 1883, 10)]), clock())
    view.route(packet([a(new_host, "10.1.0.3", 10)]), clock())
    view.tick(clock())
    checks.expect(
        "new endpoint takes over as soon as it is complete",
        view.state() == "ready" and view.served.address == "10.1.0.3",
        view.state(),
    )
    checks.expect("new endpoint's port is used", view.served.port == 1883, str(view.served))
    clock.advance(11)  # new A/SRV (10 s) expired, old PTR/A (60 s) still live
    view.tick(clock())
    checks.expect(
        "after the new records expire there is no endpoint",
        view.state() == "expired" and view.served is None,
        f"{view.state()} {view.served}",
    )
    view.route(packet([a(host, "10.1.0.2", 60)]), clock())
    view.tick(clock())
    checks.expect(
        "the old endpoint does not come back from a stale refresh",
        view.served is None,
        str(view.view()["endpoint"]),
    )


def test_srv_first_then_ptr(checks: Checks) -> None:
    print("\n# SRV may move before PTR; completeness still needs the matching PTR")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([srv(instance, host, 1883, 30)]), clock())
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    view.tick(clock())
    checks.expect(
        "SRV+A without PTR stay incomplete",
        view.state() == "pending" and view.missing(clock())[0]["missing"] == ["ptr"],
        json.dumps(view.missing(clock())),
    )
    view.route(packet([ptr(instance, 30)]), clock())
    view.tick(clock())
    checks.expect("PTR completes the endpoint", view.state() == "ready", view.state())


def test_same_name_on_two_interfaces(checks: Checks) -> None:
    print("\n# Two interfaces with identical names never share records")
    raw = {
        "interfaces": [
            {
                "id": "lan_a",
                "name": "a",
                "service": SERVICE,
                "listen": {"address": "127.0.0.1", "port": 15353, "allowed_sources": ["127.0.0.1/32"]},
            },
            {
                "id": "lan_b",
                "name": "b",
                "service": SERVICE,
                "listen": {"address": "127.0.0.2", "port": 15354, "allowed_sources": ["127.0.0.2/32"]},
            },
        ]
    }
    settings = config.parse(raw)
    clock = Clock()
    views = {iface.id: resolver.InterfaceView(iface, clock) for iface in settings.interfaces}
    instance = "diag-01." + SERVICE
    views["lan_a"].route(packet([ptr(instance, 30)]), clock())
    views["lan_a"].route(packet([srv(instance, "diag-01.local", 1883, 30)]), clock())
    views["lan_a"].route(packet([a("diag-01.local", "10.10.0.21", 30)]), clock())
    views["lan_b"].route(packet([ptr(instance, 30)]), clock())
    views["lan_b"].route(packet([srv(instance, "diag-01.local", 1883, 30)]), clock())
    views["lan_b"].route(packet([a("diag-01.local", "10.20.0.21", 30)]), clock())
    for view in views.values():
        view.tick(clock())
    checks.expect("A resolves to its own address", views["lan_a"].served.address == "10.10.0.21")
    checks.expect("B resolves to its own address", views["lan_b"].served.address == "10.20.0.21")
    checks.expect(
        "views are independent objects",
        views["lan_a"].served.identity != views["lan_b"].served.identity,
    )


def test_source_filter(checks: Checks) -> None:
    print("\n# Source addresses outside an interface's CIDR are rejected")
    iface = config.parse(
        {
            "interfaces": [
                {
                    "id": "lan_a",
                    "name": "a",
                    "service": SERVICE,
                    "listen": {
                        "address": "127.0.0.1",
                        "port": 15353,
                        "allowed_sources": ["127.0.0.1/32"],
                    },
                }
            ]
        }
    ).interfaces[0]
    checks.expect("sender inside the CIDR is accepted", iface.permits_source("127.0.0.1"))
    checks.expect("sender outside the CIDR is rejected", not iface.permits_source("127.0.0.2"))
    checks.expect("garbage source is rejected", not iface.permits_source("not-an-ip"))


def test_ttl_rules(checks: Checks) -> None:
    print("\n# TTL handling")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    first = view.a[host].expires
    clock.advance(10)
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    checks.expect("a repeat of the same value extends the expiry", view.a[host].expires > first)
    extended = view.a[host].expires
    view.route(packet([a(host, "10.1.0.2", 5)]), clock())
    checks.expect("a shorter repeat does not shorten it", view.a[host].expires == extended)
    view.route(packet([a(host, "10.1.0.9", 30)]), clock())
    checks.expect(
        "a different value replaces the record",
        view.a[host].value == "10.1.0.9",
        view.a[host].value,
    )


def test_bad_input(checks: Checks) -> None:
    print("\n# Malformed input is ignored, not fatal")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([ptr(instance, 30)]), clock())
    view.route(packet([srv(instance, host, 1883, 30)]), clock())
    view.route(packet([a(host, "0.0.0.0", 30)]), clock())
    view.tick(clock())
    checks.expect("unspecified A record is rejected", view.missing(clock())[0]["missing"] == ["a"])
    view.route(packet([a(host, "not-an-ip", 30)]), clock())
    checks.expect("unparsable A value is rejected", host not in view.a or view.a[host].value != "not-an-ip")
    view.route(packet([ptr(instance, 30)], response=False), clock())
    view.tick(clock())
    checks.expect("a query (QR clear) is not ingested as an answer", view.state() == "pending", view.state())
    view.route(packet([srv(instance, host, 0, 30)]), clock())
    checks.expect(
        "SRV with port 0 is rejected and leaves the endpoint incomplete",
        view.state() == "pending" and instance not in view.srv,
        f"{view.state()} {view.srv.get(instance)}",
    )
    view.route(packet([srv(instance, ".", 1883, 30)]), clock())
    checks.expect(
        "SRV target '.' drops the SRV (RFC 2782)",
        instance not in view.srv,
        str(view.srv.get(instance)),
    )


def test_wire(checks: Checks) -> None:
    print("\n# DNS wire codec")
    built = wire.build_records_response(
        [
            wire.Record(SERVICE, wire.TYPE_PTR, wire.CLASS_IN, 120, "dev1." + SERVICE),
            wire.Record("dev1." + SERVICE, wire.TYPE_SRV, wire.CLASS_IN, 120, wire.SrvData(0, 0, 1883, "dev1.local")),
            wire.Record("dev1.local", wire.TYPE_A, wire.CLASS_IN, 120, "10.1.0.2"),
        ]
    )
    parsed = wire.parse(built)
    checks.expect("PTR round-trips", parsed.answers[0].data == "dev1." + SERVICE)
    checks.expect("SRV round-trips", parsed.answers[1].data == wire.SrvData(0, 0, 1883, "dev1.local"))
    checks.expect("A round-trips", parsed.answers[2].data == "10.1.0.2")
    compressed = wire.build_ptr_response(SERVICE, "dev1." + SERVICE, 5)
    checks.expect("compressed names parse", wire.parse(compressed).answers[0].name == SERVICE)
    try:
        wire.parse(b"\x00" * 5)
    except wire.DnsFormatError:
        checks.expect("short packet raises DnsFormatError", True)
    else:
        checks.expect("short packet raises DnsFormatError", False)
    loop = bytearray(b"\x00" * 12)
    loop[0:2] = b"\x00\x01"
    loop[2:4] = b"\x80\x00"
    loop[4:6] = b"\x00\x00"
    loop[6:8] = b"\x00\x01"  # one answer
    loop[12:] = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\x0a\x00\x00\x01"
    try:
        wire.parse(bytes(loop))
    except wire.DnsFormatError:
        checks.expect("compression-pointer loop is rejected", True)
    else:
        checks.expect("compression-pointer loop is rejected", False)


def test_config(checks: Checks) -> None:
    print("\n# Configuration validation")
    good = {
        "api": {"host": "127.0.0.1", "port": 8678},
        "interfaces": [
            {
                "id": "lan_a",
                "name": "a",
                "service": SERVICE,
                "listen": {"address": "127.0.0.1", "port": 15353, "allowed_sources": ["127.0.0.1/32"]},
            }
        ],
    }
    settings = config.parse(good)
    checks.expect("valid config parses", settings.api_port == 8678)
    cases = {
        "empty interfaces": {**good, "interfaces": []},
        "missing allowed_sources": {
            **good,
            "interfaces": [
                {
                    "id": "lan_a",
                    "name": "a",
                    "service": SERVICE,
                    "listen": {"address": "127.0.0.1", "port": 15353},
                }
            ],
        },
        "duplicate bind": {
            **good,
            "interfaces": [
                good["interfaces"][0],
                {**good["interfaces"][0], "id": "lan_b"},
            ],
        },
        "bad service name": {
            **good,
            "interfaces": [{**good["interfaces"][0], "service": "diag"}],
        },
        "unknown key": {**good, "surprise": 1},
        "api collides with udp": {**good, "api": {"host": "127.0.0.1", "port": 15353}},
    }
    for name, document in cases.items():
        try:
            config.parse(document)
        except config.ConfigError:
            checks.expect(f"rejects {name}", True)
        else:
            checks.expect(f"rejects {name}", False)


def _registry_pair(clock):
    raw = {
        "interfaces": [
            {
                "id": "lan_a",
                "name": "a",
                "service": SERVICE,
                "listen": {
                    "address": "127.0.0.1",
                    "port": 15353,
                    "allowed_sources": ["127.0.0.1/32"],
                },
            },
            {
                "id": "lan_b",
                "name": "b",
                "service": SERVICE,
                "listen": {
                    "address": "127.0.0.1",
                    "port": 15354,
                    "allowed_sources": ["127.0.0.1/32"],
                },
            },
        ]
    }
    return config.parse(raw)


def _bundle(instance: str, host: str, address: str, ttl: int) -> bytes:
    return wire.build_records_response(
        [
            wire.Record(SERVICE, wire.TYPE_PTR, wire.CLASS_IN, ttl, instance + "." + SERVICE),
            wire.Record(
                instance + "." + SERVICE,
                wire.TYPE_SRV,
                wire.CLASS_IN,
                ttl,
                wire.SrvData(0, 0, 1883, host),
            ),
            wire.Record(host, wire.TYPE_A, wire.CLASS_IN, ttl, address),
        ]
    )


def _event_kinds(registry, iface_id: str) -> list[str]:
    return [e["event"] for e in registry.events(200, iface_id)]


def test_lapse_event_on_read(checks: Checks) -> None:
    print("\n# A lapse is recorded even when only a status query observes it")
    class Clock:
        now = 1000.0

        def __call__(self) -> float:
            return self.now

    from app import registry as reg_mod

    clock = Clock()
    registry = reg_mod.Registry(_registry_pair(clock), clock=clock)
    registry.ingest("lan_a", _bundle("dev1", "dev1.local", "10.1.0.2", 5), ("127.0.0.1", 1))
    registry.ingest("lan_b", _bundle("dev1", "dev1.local", "10.2.0.2", 5), ("127.0.0.1", 1))
    clock.now = 1006.0
    status = registry.status("lan_a")["interfaces"][0]
    checker_events = _event_kinds(registry, "lan_a")
    checks.expect("status query after the TTL reports expired", status["state"] == "expired", status["state"])
    checks.expect(
        "the withdrawal event exists right after that status query",
        "endpoint-withdrawn" in checker_events,
        json.dumps(checker_events),
    )
    checks.expect(
        "the withdrawal is recorded once, not once per query",
        checker_events.count("endpoint-withdrawn") == 1,
        json.dumps(checker_events),
    )
    registry.status("lan_a")
    registry.status("lan_a")
    checks.expect(
        "repeated status queries do not duplicate it",
        _event_kinds(registry, "lan_a").count("endpoint-withdrawn") == 1,
        json.dumps(_event_kinds(registry, "lan_a")),
    )
    checks.expect(
        "the other interface's expiry is recorded independently",
        _event_kinds(registry, "lan_b").count("endpoint-withdrawn") == 0,
        json.dumps(_event_kinds(registry, "lan_b")),
    )


def test_recovery_ordering(checks: Checks) -> None:
    print("\n# Withdrawal always precedes recovery; renewals crossing expiry do not count as a lapse")
    from app import registry as reg_mod

    class Clock:
        now = 1000.0

        def __call__(self) -> float:
            return self.now

    bundle = lambda ttl=5: _bundle("dev1", "dev1.local", "10.1.0.2", ttl)

    # A renewal received before the old expiry but processed after it: the
    # service received the announcement in time, so there is no withdrawal.
    clock = Clock()
    registry = reg_mod.Registry(_registry_pair(clock), clock=clock)
    registry.ingest("lan_a", bundle(), ("127.0.0.1", 1))
    clock.now = 1006.0
    registry.ingest("lan_a", bundle(), ("127.0.0.1", 1), received_at=1004.9)
    kinds = _event_kinds(registry, "lan_a")
    checks.expect(
        "a renewal received before the expiry keeps the endpoint continuous",
        registry.status("lan_a")["interfaces"][0]["state"] == "ready"
        and "endpoint-withdrawn" not in kinds,
        json.dumps(kinds),
    )

    # Continuous renewals whose receipt is always before the previous expiry,
    # but whose processing happens afterwards, must never look like a dropout.
    clock = Clock()
    registry = reg_mod.Registry(_registry_pair(clock), clock=clock)
    registry.ingest("lan_a", bundle(), ("127.0.0.1", 1))
    for _ in range(5):
        clock.now += 4
        registry.ingest("lan_a", bundle(), ("127.0.0.1", 1), received_at=clock.now - 0.5)
        registry.status("lan_a")
    checks.expect(
        "three live records renewed across the original deadline stay ready",
        "endpoint-withdrawn" not in _event_kinds(registry, "lan_a"),
        json.dumps(_event_kinds(registry, "lan_a")),
    )

    # The recovery announcement is only received after the old expiry, and no
    # query or scheduler tick happens in between: the log must still be
    # withdrawal-then-recovery.
    clock = Clock()
    registry = reg_mod.Registry(_registry_pair(clock), clock=clock)
    registry.ingest("lan_a", bundle(), ("127.0.0.1", 1))
    clock.now = 1006.0
    registry.ingest("lan_a", _bundle("dev1", "dev1.local", "10.1.0.9", 5), ("127.0.0.1", 1))
    events = [e for e in registry.events(200, "lan_a") if e["event"].startswith("endpoint-")]
    checks.expect(
        "a late recovery still records withdrawal before recovery",
        [e["event"] for e in events] == ["endpoint-took-over", "endpoint-withdrawn", "endpoint-took-over"],
        json.dumps([e["event"] for e in events]),
    )
    checks.expect(
        "the withdrawal precedes the recovery in time",
        events[1]["at"] <= events[2]["at"],
        json.dumps(events),
    )


def test_partial_recovery_after_lapse(checks: Checks) -> None:
    print("\n# A recovery that completes after the expiry logs withdrawal, then recovery")
    from app import registry as reg_mod

    class Clock:
        now = 1000.0

        def __call__(self) -> float:
            return self.now

    clock = Clock()
    registry = reg_mod.Registry(_registry_pair(clock), clock=clock)
    registry.ingest("lan_a", _bundle("dev1", "dev1.local", "10.1.0.2", 5), ("127.0.0.1", 1))
    clock.now = 1006.0
    # Expiry passed; only the PTR has arrived so far.
    registry.ingest(
        "lan_a", wire.build_ptr_response(SERVICE, "dev1." + SERVICE, 5), ("127.0.0.1", 1)
    )
    kinds = _event_kinds(registry, "lan_a")
    checks.expect(
        "the lapse is recorded while the set is still incomplete",
        "endpoint-withdrawn" in kinds,
        json.dumps(kinds),
    )
    clock.now = 1007.0
    registry.ingest(
        "lan_a",
        wire.build_srv_response("dev1." + SERVICE, "dev1.local", 1883, 5),
        ("127.0.0.1", 1),
    )
    clock.now = 1008.0
    registry.ingest(
        "lan_a", wire.build_a_response("dev1.local", "10.1.0.2", 5), ("127.0.0.1", 1)
    )
    complete = [e["event"] for e in registry.events(200, "lan_a") if e["event"].startswith("endpoint-")]
    checks.expect(
        "withdrawal appears exactly once before the final recovery",
        complete == ["endpoint-took-over", "endpoint-withdrawn", "endpoint-took-over"],
        json.dumps(complete),
    )
    checks.expect(
        "the endpoint is ready after all three records",
        registry.status("lan_a")["interfaces"][0]["state"] == "ready",
        registry.status("lan_a")["interfaces"][0]["state"],
    )


def test_one_stuck_interface(checks: Checks) -> None:
    print("\n# One interface's stuck resolver does not block reads of the other")
    import threading

    from app import registry as reg_mod

    class Clock:
        now = 1000.0

        def __call__(self) -> float:
            return self.now

    clock = Clock()
    registry = reg_mod.Registry(_registry_pair(clock), clock=clock)
    registry.ingest("lan_a", _bundle("dev1", "dev1.local", "10.1.0.2", 30), ("127.0.0.1", 1))
    registry.ingest("lan_b", _bundle("dev1", "dev1.local", "10.2.0.2", 30), ("127.0.0.1", 1))

    slot_a = registry._slots["lan_a"]
    held = threading.Event()
    release = threading.Event()

    def hang() -> None:
        with slot_a.lock:  # simulate a resolver stuck on a slow datagram
            held.set()
            release.wait(10)

    thread = threading.Thread(target=hang, daemon=True)
    thread.start()
    held.wait(2)
    try:
        import time as _time

        started = _time.monotonic()
        status_b = registry.status("lan_b")["interfaces"][0]
        events_b = registry.events(10, "lan_b")
        elapsed = _time.monotonic() - started
        checks.expect(
            "the other interface's status answers normally",
            status_b["state"] == "ready" and status_b["endpoint"]["address"] == "10.2.0.2",
            json.dumps(status_b),
        )
        checks.expect(
            "the other interface's events answer normally",
            events_b and all(e["interface"] == "lan_b" for e in events_b),
            json.dumps(events_b),
        )
        checks.expect(
            "querying the stuck interface does not hang: it answers from a snapshot",
            registry.status("lan_a")["interfaces"][0].get("stale") is True,
            json.dumps(registry.status("lan_a")["interfaces"][0]),
        )
        checks.expect("the cross-interface queries were fast", elapsed < 1.0, f"{elapsed:.2f}s")
    finally:
        release.set()
        thread.join(timeout=5)

    checks.expect(
        "after the stuck lock is released the interface answers fresh again",
        registry.status("lan_a")["interfaces"][0].get("stale") is None,
        json.dumps(registry.status("lan_a")["interfaces"][0]),
    )


def main() -> int:
    checks = Checks()
    test_independent_arrival(checks)
    test_partial_records_do_not_count(checks)
    test_hold_and_cutoff(checks)
    test_takeover_no_fallback(checks)
    test_srv_first_then_ptr(checks)
    test_same_name_on_two_interfaces(checks)
    test_source_filter(checks)
    test_ttl_rules(checks)
    test_bad_input(checks)
    test_wire(checks)
    test_config(checks)
    test_lapse_event_on_read(checks)
    test_recovery_ordering(checks)
    test_partial_recovery_after_lapse(checks)
    test_one_stuck_interface(checks)
    print(f"\n{checks.total - checks.failed}/{checks.total} checks passed")
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
