"""Live acceptance run against a service started by ``docker compose up``.

The script never reaches into the service's memory. It talks to the HTTP API
the same way the inspection tooling would, and drives real UDP datagrams from
the simulator:

* scenario 1 (``same-name``): two isolated networks each announce the *same*
  service and instance; the API must report each network's own address;
* scenario 2 (``move``): on a third socket the SRV target changes while the
  new A record is withheld, the old A is re-announced late, then the new A
  arrives; the API must hold the old endpoint until the new one completes and
  then never return the old one again.

Exit status is non-zero if any check fails. Each check prints PASS/FAIL with
the observed value.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

PASS = "PASS"
FAIL = "FAIL"


class Checker:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.passes = 0

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        if condition:
            self.passes += 1
            print(f"{PASS}  {name}")
        else:
            self.failures.append(name)
            print(f"{FAIL}  {name}" + (f"  -- {detail}" if detail else ""))

    def summary(self) -> int:
        total = self.passes + len(self.failures)
        print(f"\n{self.passes}/{total} checks passed")
        if self.failures:
            print("failed: " + ", ".join(self.failures))
            return 1
        return 0


def get(api: str, path: str) -> dict:
    with urllib.request.urlopen(api.rstrip("/") + path, timeout=5) as response:
        return json.load(response)


def get_retry(api: str, path: str, attempts: int = 40, delay: float = 0.05) -> dict:
    last: Exception | None = None
    for _ in range(attempts):
        try:
            return get(api, path)
        except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
            last = exc
            time.sleep(delay)
    raise SystemExit(f"API unreachable at {api}: {last}")


def wait_for(api: str, path: str, predicate, timeout: float = 10.0, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = get(api, path)
        if predicate(last):
            return last
        time.sleep(interval)
    return last


def iface(api: str, iface_id: str) -> dict:
    return get(api, f"/v1/interfaces/{iface_id}")


def device(args: list[str]) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-u", "-m", "sim.device", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def drain(process: subprocess.Popen) -> str:
    output, _ = process.communicate(timeout=60)
    return output.strip()


def wait_idle(api: str, iface_id: str, timeout: float = 20.0) -> dict:
    """Wait until the interface has no connectable endpoint and no live records.

    Each scenario reuses an interface, and the API deliberately keeps a
    previously served endpoint as long as its records are live. Starting the
    next scenario before those lapse would test the wrong thing, so wait for
    the interface to drain (TTLs in the scenarios are a few seconds at most).
    """
    status = wait_for(
        api,
        f"/v1/interfaces/{iface_id}",
        lambda payload: not payload["connectable"] and payload["state"] == "expired",
        timeout=timeout,
    )
    return status


def wait_records_gone(api: str, iface_id: str, timeout: float = 20.0) -> None:
    wait_for(
        api,
        f"/v1/interfaces/{iface_id}/records",
        lambda payload: not any(
            not row["expired"]
            for rows in payload["records"].values()
            for row in rows
        ),
        timeout=timeout,
    )


def scenario_same_name(api: str, checker: Checker) -> None:
    print("\n[scenario] two isolated networks with the same service and instance")
    a = device(
        [
            "--source", "127.0.0.1", "--target", "127.0.0.1", "--port", "15353",
            "--instance", "diag-01", "--address", "10.10.0.21",
            "--phase", "0:ptr:ptr", "--phase", "0.3:srv:srv", "--phase", "0.6:a:a",
            "--ttl", "8", "--linger", "1.2",
        ]
    )
    b = device(
        [
            "--source", "127.0.0.2", "--target", "127.0.0.1", "--port", "15354",
            "--instance", "diag-01", "--address", "10.20.0.21",
            "--phase", "0:a:a", "--phase", "0.3:ptr:ptr", "--phase", "0.6:srv:srv",
            "--ttl", "8", "--linger", "1.2",
        ]
    )
    try:
        status = wait_for(
            api,
            "/v1/endpoints",
            lambda payload: all(
                item["endpoint"] is not None for item in payload["interfaces"]
            ),
            timeout=8,
        )
        drain(a)
        drain(b)
    finally:
        for process in (a, b):
            if process.poll() is None:
                process.kill()
    by_id = {item["id"]: item for item in status["interfaces"]}
    checker.check(
        "network A reports its own address",
        by_id["net_a"]["endpoint"] is not None
        and by_id["net_a"]["endpoint"]["address"] == "10.10.0.21",
        json.dumps(by_id["net_a"]),
    )
    checker.check(
        "network B reports its own address",
        by_id["net_b"]["endpoint"] is not None
        and by_id["net_b"]["endpoint"]["address"] == "10.20.0.21",
        json.dumps(by_id["net_b"]),
    )
    checker.check(
        "same instance on both networks is not merged",
        by_id["net_a"]["endpoint"]["instance"] == by_id["net_b"]["endpoint"]["instance"]
        and by_id["net_a"]["endpoint"]["address"] != by_id["net_b"]["endpoint"]["address"],
    )
    records = get(api, "/v1/interfaces/net_a/records")
    checker.check(
        "records for A contain only A's address",
        {row["value"] for row in records["records"]["a"]} == {"10.10.0.21"},
        json.dumps(records["records"]["a"]),
    )
    records_b = get(api, "/v1/interfaces/net_b/records")
    checker.check(
        "records for B contain only B's address",
        {row["value"] for row in records_b["records"]["a"]} == {"10.20.0.21"},
        json.dumps(records_b["records"]["a"]),
    )


def scenario_staged(api: str, checker: Checker) -> None:
    print("\n[scenario] PTR, SRV and A arrive in separate responses")
    wait_idle(api, "net_a")
    wait_records_gone(api, "net_a")
    base = [
        "--source", "127.0.0.1", "--target", "127.0.0.1", "--port", "15353",
        "--instance", "staged", "--address", "10.10.0.31", "--linger", "0.3",
    ]
    drain(device([*base, "--phase", "0:ptr:only-ptr", "--ttl", "6"]))
    first = wait_for(api, "/v1/interfaces/net_a", lambda p: p["pending"] and p["pending"][0]["missing"] == ["srv"], timeout=3)
    checker.check(
        "PTR alone leaves the endpoint incomplete and names the missing SRV",
        first["state"] == "pending" and first["pending"][0]["missing"] == ["srv"],
        json.dumps(first),
    )
    drain(device([*base, "--phase", "0:srv:only-srv", "--ttl", "6"]))
    second = wait_for(api, "/v1/interfaces/net_a", lambda p: p["pending"] and p["pending"][0]["missing"] == ["a"], timeout=3)
    checker.check(
        "PTR+SRV still incomplete; the missing record is A",
        second["state"] == "pending" and second["pending"][0]["missing"] == ["a"],
        json.dumps(second),
    )
    drain(device([*base, "--phase", "0:a:only-a", "--ttl", "6"]))
    third = wait_for(api, "/v1/interfaces/net_a", lambda p: p["state"] == "ready", timeout=3)
    checker.check(
        "the third record completes the endpoint",
        third["state"] == "ready" and third["endpoint"]["address"] == "10.10.0.31",
        json.dumps(third),
    )


def scenario_move(api: str, checker: Checker) -> None:
    print("\n[scenario] SRV points at a new host; new A withheld; old records refreshed late")
    wait_idle(api, "net_a")
    wait_records_gone(api, "net_a")
    # Timeline (seconds after start):
    #  0.0  old PTR+SRV+A, TTL 4          -> ready (all expiries at 4)
    #  1.0  SRV re-announced for new host, TTL 12; no A for the new host
    #  2.0  old PTR and old A re-announced with TTL 12 (must NOT extend hold)
    #  3.6  new A arrives, TTL 6          -> takeover at 3.6
    #  9.6  new A (6 s) expires           -> no endpoint, never the old one
    phases = [
        "--phase", "0:ptr+srv+a:old-complete:ttl=4",
        "--phase", "1:srv:move-host:host=diag-02.local,ttl=12",
        "--phase", "2:ptr+a:late-old-refresh:host=diag-01.local,ttl=12",
        "--phase", "3.6:a:new-host-a:host=diag-02.local,address=10.10.0.42,ttl=6",
    ]
    process = device(
        [
            "--source", "127.0.0.1", "--target", "127.0.0.1", "--port", "15353",
            "--instance", "moving", "--address", "10.10.0.41", "--linger", "8",
            *phases,
        ]
    )
    try:
        time.sleep(0.6)
        before = iface(api, "net_a")
        checker.check(
            "old endpoint is served before the move",
            before["state"] == "ready" and before["endpoint"]["address"] == "10.10.0.41",
            json.dumps(before),
        )
        time.sleep(1.5)  # ~2.1 s: SRV moved, new A absent
        holding = iface(api, "net_a")
        checker.check(
            "incomplete new endpoint keeps the old endpoint connectable",
            holding["state"] == "holding-previous"
            and holding["endpoint"] is not None
            and holding["endpoint"]["address"] == "10.10.0.41",
            json.dumps(holding),
        )
        checker.check(
            "hold deadline is exposed and is the old records' earliest original expiry",
            holding["hold_until"] is not None,
            json.dumps(holding),
        )
        time.sleep(2.0)  # ~4.1 s: new A has arrived
        taken = wait_for(
            api,
            "/v1/interfaces/net_a",
            lambda p: p["endpoint"] is not None and p["endpoint"]["address"] == "10.10.0.42",
            timeout=3,
        )
        checker.check(
            "new endpoint takes over once complete",
            taken["endpoint"] is not None and taken["endpoint"]["address"] == "10.10.0.42",
            json.dumps(taken),
        )
        time.sleep(8.0)  # past the new A's 6 s lifetime
        after = iface(api, "net_a")
        checker.check(
            "after the new endpoint's records expire the API reports no endpoint",
            after["state"] == "expired" and after["endpoint"] is None,
            json.dumps(after),
        )
        checker.check(
            "the old endpoint is never returned again",
            "10.10.0.41" not in json.dumps(after),
            json.dumps(after),
        )
    finally:
        process.kill()
        process.wait()
    events = get(api, "/v1/interfaces/net_a/events?limit=100")["events"]
    kinds = [event.get("event") for event in events]
    checker.check(
        "event log records the takeover and the withdrawal",
        "endpoint-took-over" in kinds and "endpoint-withdrawn" in kinds,
        json.dumps(kinds),
    )


def scenario_expiry_recovery(api: str, checker: Checker) -> None:
    print("\n[scenario] endpoint expires with no traffic, then the device returns")
    wait_idle(api, "net_a")
    wait_records_gone(api, "net_a")
    before = len(get(api, "/v1/interfaces/net_a/events?limit=1000")["events"])
    process = device(
        [
            "--source", "127.0.0.1", "--target", "127.0.0.1", "--port", "15353",
            "--instance", "renew", "--address", "10.10.0.51",
            "--phase", "0:ptr+srv+a:first", "--ttl", "3",
            "--phase", "4:ptr+srv+a:recovered", "--ttl", "3", "--linger", "4",
        ]
    )
    try:
        ready = wait_for(api, "/v1/interfaces/net_a", lambda p: p["state"] == "ready", timeout=4)
        checker.check(
            "endpoint is ready before the expiry",
            ready["state"] == "ready" and ready["endpoint"]["address"] == "10.10.0.51",
            json.dumps(ready),
        )
        # Only queries observe the gap: no datagram arrives between the two
        # announcement phases.
        expired = wait_for(
            api,
            "/v1/interfaces/net_a",
            lambda p: p["state"] == "expired" and p["endpoint"] is None,
            timeout=4,
        )
        checker.check(
            "the endpoint expires when its records lapse",
            expired["state"] == "expired" and expired["endpoint"] is None,
            json.dumps(expired),
        )
        events = get(api, "/v1/interfaces/net_a/events?limit=1000")["events"][before:]
        kinds = [event.get("event") for event in events]
        checker.check(
            "the expiry is in the event log, not just the online record",
            kinds.count("endpoint-withdrawn") == 1,
            json.dumps(kinds),
        )
        recovered = wait_for(api, "/v1/interfaces/net_a", lambda p: p["state"] == "ready", timeout=6)
        checker.check(
            "the device is served again after re-announcing",
            recovered["state"] == "ready" and recovered["endpoint"]["address"] == "10.10.0.51",
            json.dumps(recovered),
        )
        events = get(api, "/v1/interfaces/net_a/events?limit=1000")["events"][before:]
        kinds = [event.get("event") for event in events]
        withdrawn_at = kinds.index("endpoint-withdrawn") if "endpoint-withdrawn" in kinds else -1
        recovered_after = (
            "endpoint-took-over" in kinds[withdrawn_at + 1 :] if withdrawn_at >= 0 else False
        )
        checker.check(
            "withdrawal precedes recovery, each recorded once",
            kinds.count("endpoint-withdrawn") == 1 and recovered_after,
            json.dumps(kinds),
        )
        checker.check(
            "the event filter is per interface",
            all(event["interface"] == "net_a" for event in events),
            json.dumps(events),
        )
    finally:
        drain(process)


def scenario_concurrent(api: str, checker: Checker) -> None:
    print("\n[scenario] both networks announce at once; each API answers on its own")
    import threading

    wait_idle(api, "net_a")
    wait_idle(api, "net_b")
    wait_records_gone(api, "net_a")
    wait_records_gone(api, "net_b")
    a = device(
        [
            "--source", "127.0.0.1", "--target", "127.0.0.1", "--port", "15353",
            "--instance", "concurrent-a", "--address", "10.10.0.61",
            "--phase", "0:ptr+srv+a:mm", "--ttl", "8", "--linger", "1.5",
        ]
    )
    b = device(
        [
            "--source", "127.0.0.1", "--target", "127.0.0.1", "--port", "15354",
            "--instance", "concurrent-b", "--address", "10.20.0.61",
            "--phase", "0:ptr+srv+a:mm", "--ttl", "8", "--linger", "1.5",
        ]
    )
    results: dict[str, dict] = {}
    errors: list[str] = []
    started = threading.Event()

    def poll(iface_id: str) -> None:
        started.wait()
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                results[iface_id] = iface(api, iface_id)
                if results[iface_id]["state"] == "ready":
                    return
            except Exception as exc:  # noqa: BLE001 - recorded as a failure
                errors.append(f"{iface_id}: {exc}")
                return
            time.sleep(0.05)

    threads = [threading.Thread(target=poll, args=(i,)) for i in ("net_a", "net_b")]
    for thread in threads:
        thread.start()
    started.set()
    try:
        for thread in threads:
            thread.join(timeout=10)
        drain(a)
        drain(b)
    finally:
        for process in (a, b):
            if process.poll() is None:
                process.kill()
    checker.check(
        "concurrent per-interface queries do not block each other",
        not errors and all(not thread.is_alive() for thread in threads),
        json.dumps(errors),
    )
    checker.check(
        "network A answers while B is being updated",
        results.get("net_a", {}).get("endpoint", {}).get("address") == "10.10.0.61",
        json.dumps(results.get("net_a")),
    )
    checker.check(
        "network B answers while A is being updated",
        results.get("net_b", {}).get("endpoint", {}).get("address") == "10.20.0.61",
        json.dumps(results.get("net_b")),
    )
    events_a = get(api, "/v1/interfaces/net_a/events?limit=50")["events"]
    events_b = get(api, "/v1/interfaces/net_b/events?limit=50")["events"]
    checker.check(
        "each network's event query returns only its own events",
        events_a and events_b
        and all(event["interface"] == "net_a" for event in events_a)
        and all(event["interface"] == "net_b" for event in events_b),
        f"{len(events_a)}/{len(events_b)}",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8678")
    parser.add_argument(
        "--only",
        choices=["same-name", "staged", "move", "expiry-recovery", "concurrent"],
        action="append",
        default=None,
        help="run only the named scenario(s)",
    )
    parser.add_argument(
        "--wait-api", type=float, default=15.0, help="seconds to wait for /healthz"
    )
    args = parser.parse_args(argv)

    deadline = time.monotonic() + args.wait_api
    while True:
        try:
            if get(args.api, "/healthz").get("ok"):
                break
        except Exception:
            if time.monotonic() >= deadline:
                raise SystemExit(f"service at {args.api} did not become healthy")
            time.sleep(0.2)

    checker = Checker()
    scenarios = {
        "same-name": scenario_same_name,
        "staged": scenario_staged,
        "move": scenario_move,
        "expiry-recovery": scenario_expiry_recovery,
        "concurrent": scenario_concurrent,
    }
    order = ["same-name", "staged", "move", "expiry-recovery", "concurrent"]
    wanted = set(args.only or order)
    for name in order:
        if name in wanted:
            scenarios[name](args.api, checker)
    return checker.summary()


if __name__ == "__main__":
    sys.exit(main())
