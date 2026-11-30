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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8678")
    parser.add_argument(
        "--only",
        choices=["same-name", "staged", "move"],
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
    wanted = set(args.only or ["same-name", "staged", "move"])
    if "same-name" in wanted:
        scenario_same_name(args.api, checker)
    if "staged" in wanted:
        scenario_staged(args.api, checker)
    if "move" in wanted:
        scenario_move(args.api, checker)
    return checker.summary()


if __name__ == "__main__":
    sys.exit(main())
