# Diagnostic analyser endpoint discovery

When the analyser ("诊断仪") is replaced, the inspection machine ("巡检机")
must know, **per network port**, which `IPv4:port` is currently safe to connect
to. This service listens to DNS-SD responses on one UDP socket per simulated
isolated network, correlates PTR / SRV / A records that may arrive
independently, and exposes the result through a read-only HTTP API.

- Pure Python standard library (3.10+); no third-party packages.
- One process, one UDP socket per interface, one lock per interface.
- Read-only: it never crafts or sends DNS queries/answers to the devices.

## What it guarantees

1. **Per interface only.** An endpoint is built from records received on a
   single interface. Two interfaces may carry the *same* service and instance
   name; their records are never merged. The receiver also checks each
   datagram's source address against the interface's `allowed_sources` CIDR
   before storing anything, and each socket binds its own address (optionally
   `SO_BINDTODEVICE` on a named NIC).
2. **All three records required.** PTR (service → instance), SRV (instance →
   host:port) and A (host → IPv4) must be present and live *together* before a
   port is reported connectable. PTR-only, PTR+SRV and SRV+A-only states are
   reported as incomplete, with the missing record named.
3. **Independent arrival.** Each record's TTL starts at the instant the
   service *received* the announcement (tracked in the receiver, not at the
   time the datagram happened to be processed). Repeated identical
   announcements only extend that expiry forward. A different value for the
   same record name replaces it immediately.
4. **Safe SRV change.** When the SRV starts pointing at a new host while the
   new endpoint is incomplete, the old endpoint keeps being answered. The
   deadline is the earliest *original* expiry among the old endpoint's own
   records, frozen at the moment the old set stopped resolving, so a late
   re-announcement of the old PTR/A cannot extend the fallback window. The API
   exposes it as `hold_until`.
5. **Takeover is final (no rollback).** As soon as the new endpoint has all
   three records it replaces the old one, even if the old one would still have
   been valid. The replaced identity is retired for the life of the process and
   its SRV/A records are dropped, so a later expiry of the new records yields
   `expired` / no endpoint and never the old address, even if the old device
   keeps announcing. Only a restart clears the retirement list.
6. **Withdrawal and recovery are always logged, in order, exactly once.** A
   lapse is recorded when the state machine first advances past the served
   records' deadline — whether the scheduler, a datagram, or a plain status
   query got there first. A re-announcement received *before* that deadline
   renews the endpoint with no dropout; a complete set that only appears after
   it produces `endpoint-withdrawn` followed by `endpoint-took-over`, even if
   no query or background tick happened in between.
7. **Per-interface isolation extends to queries.** Locks, scheduler ticks and
   event-log writes are per interface; a resolution stalled on one port never
   delays status or event reads for another. A status read that cannot get a
   busy interface's lock within a short timeout answers from that interface's
   last snapshot, marked `"stale": true`.

## State names

| `state`            | meaning                                                                 |
|--------------------|-------------------------------------------------------------------------|
| `pending`          | no complete endpoint has been served yet for the current announcement |
| `ready`            | all three records live and agreeing; `endpoint` is connectable           |
| `holding-previous` | SRV/PTR moved; new endpoint incomplete; old endpoint still returned      |
| `expired`          | the served endpoint's records lapsed; nothing is returned               |

## API

| Method & path                    | Purpose                                              |
|----------------------------------|------------------------------------------------------|
| `GET /healthz`                   | liveness                                             |
| `GET /v1/interfaces`             | per-interface state, endpoint, remaining TTLs, traffic |
| `GET /v1/interfaces/{id}`        | one interface                                        |
| `GET /v1/interfaces/{id}/records`| raw PTR/SRV/A tables with TTLs and expiry times      |
| `GET /v1/interfaces/{id}/events?limit=N` | lifecycle events for one interface          |
| `GET /v1/endpoints`              | compact `{interface_id: endpoint or null}` map       |
| `GET /v1/events?limit=N`         | global event log                                     |

Everything is a `GET`; other methods return `405`. Unknown interfaces and paths
return `404`, bad query values `400`. A status/records read that times out on a
busy interface's lock carries `"stale": true` and the last computed values.
Example:

```console
$ curl -s http://127.0.0.1:8678/v1/endpoints | jq .
{
  "connectable": {
    "net_a": {"instance": "diag-01._diag._tcp.local", "host": "diag-01.local",
               "port": 1883, "address": "10.10.0.21"},
    "net_b": {"instance": "diag-01._diag._tcp.local", "host": "diag-01.local",
               "port": 1883, "address": "10.20.0.21"}
  },
  "interfaces": [ ... ]
}
```

## Configuration

`config/discovery.json` (override with `--config` or `$DISCOVERY_CONFIG`). Every
interface needs a unique `id`, the DNS-SD `service` to follow, and a `listen`
block. `listen.address`/`port` is the UDP socket for that network; `interface`
optionally binds the socket to a NIC (useful on a real machine with one NIC per
network); `allowed_sources` is mandatory and must be a non-empty CIDR list —
an unrestricted receiver cannot keep two networks apart. Startup fails loudly
on unknown keys, duplicate binds, invalid names or overlaps.

The bundled file simulates two isolated networks as two loopback sockets:

```
net_a  udp 127.0.0.1:15353   allowed_sources 127.0.0.0/8
net_b  udp 127.0.0.1:15354   allowed_sources 127.0.0.0/8
```

On a real inspection machine each entry would instead carry its own address,
e.g. `192.0.2.10` / `198.51.100.10`, with the matching `/24` in
`allowed_sources`.

## Run

Local (no Docker required):

```console
$ make demo        # starts the service, runs all live checks, stops it
$ make test        # deterministic offline rule checks with a fake clock
```

Docker Compose (host networking, Linux):

```console
$ docker compose up --build -d
$ curl -s http://127.0.0.1:8678/healthz
$ python3 sim/device.py --source 127.0.0.1 --target 127.0.0.1 --port 15353 \
      --instance diag-01 --address 10.10.0.21 \
      --phase 0:ptr:ptr --phase 0.3:srv:srv --phase 0.6:a:a --ttl 8 --linger 3
$ curl -s http://127.0.0.1:8678/v1/interfaces/net_a | jq '{state,endpoint}'
$ python3 examples/check_live.py     # full acceptance run against the container
$ docker compose down
```

`examples/check_live.py` runs five scenarios: two networks sharing a name,
staged PTR/SRV/A arrival, an SRV move with a withheld new A, an expiry with no
traffic followed by the device's return, and both networks queried
concurrently. `--only <name>` runs one of them.

### What the event log looks like around an expiry

```console
$ curl -s 'http://127.0.0.1:8678/v1/interfaces/net_a/events?limit=20' | jq -c '.events[] | {event,state,endpoint}'
{"event":"endpoint-took-over","state":null,"endpoint":{"instance":"renew._diag._tcp.local",...}}
{"event":"state","state":"ready","endpoint":{...}}
{"event":"endpoint-withdrawn","state":null,"endpoint":{"instance":"renew._diag._tcp.local",...}}
{"event":"state","state":"expired","endpoint":null}
{"event":"endpoint-took-over","state":null,"endpoint":{"instance":"renew._diag._tcp.local",...}}
{"event":"state","state":"ready","endpoint":{...}}
```

The `endpoint-withdrawn` above exists even if the only thing that observed the
expiry was the status query itself, and a renewal received before the deadline
does not produce it at all. A complete recovery that only finishes after the
deadline always shows the withdrawal first.

The compose file uses `network_mode: host`. The two UDP sockets bind
`127.0.0.1:15353` and `127.0.0.1:15354`, standing in for two NICs on an
inspection machine; with Docker's default bridge those ports would be
published onto one container IP and the per-network source filtering (the very
thing being demonstrated) would be lost. On a real machine the service would
instead run with one veth/interface per network and the config would name those
addresses.

## Layout

```
app/wire.py        DNS codec (parse + build for the simulator)
app/config.py      strict config loading
app/resolver.py    per-interface record store and state machine
app/registry.py    per-interface state + locks, source filtering, scheduler, event log
app/listener.py    one UDP receiver per interface
app/api.py         read-only HTTP API
app/__main__.py    process wiring and signals
sim/device.py      simulator: timed PTR/SRV/A announcements
examples/verify_offline.py  fake-clock rule checks
examples/check_live.py      live UDP + HTTP acceptance checks
examples/run_demo.py        start service, run checks, stop
```
