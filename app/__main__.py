"""Process entry point: UDP receivers + scheduler + HTTP API."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading

from . import __version__, api, config, listener, registry

log = logging.getLogger("discovery")


def build(settings: config.Settings) -> tuple[registry.Registry, list[listener.Receiver]]:
    state = registry.Registry(settings)
    receivers = listener.open_all(state)
    return state, receivers


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="discovery", description=__doc__)
    parser.add_argument("--config", help="path to discovery JSON (default: config/discovery.json)")
    parser.add_argument("--check-config", action="store_true", help="validate and exit")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=os.environ.get("DISCOVERY_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        settings = config.load(args.config)
    except config.ConfigError as exc:
        log.error("configuration error: %s", exc)
        return 2
    if args.check_config:
        import json

        print(json.dumps(settings.to_dict(), indent=2, sort_keys=True))
        return 0

    try:
        state, receivers = build(settings)
    except OSError as exc:
        log.error("cannot open UDP receivers: %s", exc)
        return 1
    for receiver in receivers:
        receiver.start()
    state.start()

    try:
        server = api.serve(state, settings.api_host, settings.api_port)
    except OSError as exc:
        log.error("cannot open API socket %s:%s: %s", settings.api_host, settings.api_port, exc)
        for receiver in receivers:
            receiver.stop()
        state.stop()
        return 1

    stop = threading.Event()

    def _shutdown(signum, _frame):
        log.info("received signal %s, shutting down", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    thread = threading.Thread(target=server.serve_forever, name="discovery-api", daemon=True)
    thread.start()
    for iface in settings.interfaces:
        log.info(
            "listening for %s on %s:%s (source filter: %s)",
            iface.service,
            iface.bind_interface or iface.bind_address,
            iface.bind_port,
            ",".join(str(n) for n in iface.allowed_sources),
        )
    log.info("API on http://%s:%s/", settings.api_host, settings.api_port)

    stop.wait()
    server.shutdown()
    server.server_close()
    for receiver in receivers:
        receiver.stop()
    state.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
