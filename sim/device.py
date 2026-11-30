"""Simulated diagnostic device that announces DNS-SD records on one network.

Runs as a one-shot script with a sequence of timed phases so the verifier can
sample the API between them. Every PTR, SRV and A record is sent in its own
datagram unless a phase explicitly says to bundle them.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time

from app import wire


class Emitter:
    def __init__(self, source: str, target: tuple[str, int]):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((source, 0))
        self.target = target

    def close(self) -> None:
        self.sock.close()

    def send(self, payloads: list[bytes]) -> None:
        for payload in payloads:
            self.sock.sendto(payload, self.target)


def note(**fields) -> None:
    record = {"t": round(time.time(), 3)}
    record.update(fields)
    print(json.dumps(record, sort_keys=True), flush=True)


def announce(
    emitter: Emitter,
    *,
    service: str,
    instance: str,
    host: str,
    port: int,
    address: str,
    ttl: int,
    kinds: tuple[str, ...],
) -> None:
    packets = []
    if "ptr" in kinds:
        packets.append(wire.build_ptr_response(service, instance, ttl))
    if "srv" in kinds:
        packets.append(wire.build_srv_response(instance, host, port, ttl))
    if "a" in kinds:
        packets.append(wire.build_a_response(host, address, ttl))
    emitter.send(packets)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="local IPv4 to send from")
    parser.add_argument("--target", required=True, help="receiver IPv4")
    parser.add_argument("--port", type=int, required=True, help="receiver UDP port")
    parser.add_argument("--service", default="_diag._tcp.local")
    parser.add_argument("--instance", required=True, help="instance label, e.g. diag-01")
    parser.add_argument("--host", help="SRV target host (default: <instance>.local)")
    parser.add_argument("--address", required=True, help="A record IPv4")
    parser.add_argument("--service-port", type=int, default=1883)
    parser.add_argument(
        "--phase",
        action="append",
        default=[],
        metavar="SPEC",
        help="delay:kinds:label[:key=value,...]; repeatable. kinds is a subset of "
        "ptr,srv,a joined by '+'. Per-phase overrides: host, address, port, ttl, "
        "instance. Example: 2:srv:move:host=new.local",
    )
    parser.add_argument("--ttl", type=int, default=5)
    parser.add_argument("--linger", type=float, default=0.0)
    parser.add_argument("--wait", action="store_true", help="stay alive after the phases")
    parser.add_argument("--bundle", action="store_true", help="send all kinds in one datagram")
    args = parser.parse_args(argv)

    default_host = args.host or args.instance + ".local"
    emitter = Emitter(args.source, (args.target, args.port))
    started = time.monotonic()
    try:
        plan = []
        for spec in args.phase:
            pieces = spec.split(":", 3)
            if len(pieces) < 2:
                raise SystemExit(f"bad --phase {spec!r}")
            delay_s, kinds_s = pieces[0], pieces[1]
            label = pieces[2] if len(pieces) > 2 else ""
            overrides = {}
            if len(pieces) == 4 and pieces[3]:
                for pair in pieces[3].split(","):
                    key, _, value = pair.partition("=")
                    key = key.strip()
                    if key not in {"host", "address", "port", "ttl", "instance"}:
                        raise SystemExit(f"bad phase override key {key!r}")
                    overrides[key] = value.strip()
            kinds = tuple(sorted(k for k in kinds_s.split("+") if k))
            unknown = set(kinds) - {"ptr", "srv", "a"}
            if unknown:
                raise SystemExit(f"unknown record kinds in --phase: {sorted(unknown)}")
            if not kinds:
                raise SystemExit("--phase needs at least one record kind")
            plan.append((float(delay_s), kinds, label, overrides))
        if not plan:
            plan = [(0.0, ("ptr", "srv", "a"), "default", {})]
        plan.sort(key=lambda item: item[0])
        for delay, kinds, label, overrides in plan:
            wait = started + delay - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            instance_label = overrides.get("instance", args.instance)
            host = overrides.get("host", default_host)
            address = overrides.get("address", args.address)
            port = int(overrides.get("port", args.service_port))
            ttl = int(overrides.get("ttl", args.ttl))
            instance = instance_label + "." + args.service
            if args.bundle:
                records = []
                if "ptr" in kinds:
                    records.append(
                        wire.Record(args.service, wire.TYPE_PTR, wire.CLASS_IN, ttl, instance)
                    )
                if "srv" in kinds:
                    records.append(
                        wire.Record(
                            instance,
                            wire.TYPE_SRV,
                            wire.CLASS_IN,
                            ttl,
                            wire.SrvData(0, 0, port, host),
                        )
                    )
                if "a" in kinds:
                    records.append(wire.Record(host, wire.TYPE_A, wire.CLASS_IN, ttl, address))
                emitter.send([wire.build_records_response(records)])
            else:
                announce(
                    emitter,
                    service=args.service,
                    instance=instance,
                    host=host,
                    port=port,
                    address=address,
                    ttl=ttl,
                    kinds=kinds,
                )
            note(
                event="sent",
                phase=label,
                kinds=list(kinds),
                ttl=ttl,
                instance=instance,
                host=host,
                address=address,
            )
        if args.wait:
            time.sleep(86400)
        elif args.linger:
            time.sleep(args.linger)
    finally:
        emitter.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
