"""Strict configuration loading for the discovery service.

The service refuses to start on an ambiguous configuration: a missing
interface, a duplicate UDP bind, an unparsable service name or a bad source
filter all raise :class:`ConfigError`. Guessing in a failover path is worse
than refusing to run.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass

_DNS_LABEL = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
_INTERFACE_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


class ConfigError(ValueError):
    """Configuration cannot be used unambiguously."""


def _dns_name(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}: DNS name must be a non-empty string")
    name = value.strip().rstrip(".")
    if not name:
        raise ConfigError(f"{where}: DNS name is empty")
    if len(name) > 253:
        raise ConfigError(f"{where}: DNS name is longer than 253 characters")
    for label in name.split("."):
        if not _DNS_LABEL.match(label):
            raise ConfigError(f"{where}: invalid DNS label {label!r}")
    return name.lower()


def _service_name(value: object, where: str) -> str:
    name = _dns_name(value, where)
    labels = name.split(".")
    if len(labels) < 3 or not labels[0].startswith("_") or not labels[1].startswith("_"):
        raise ConfigError(f"{where}: expected a DNS-SD service name such as '_diag._tcp.local'")
    return name


def _ipv4(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected an IPv4 address string")
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError as exc:
        raise ConfigError(f"{where}: {value!r} is not an IPv4 address") from exc


def _network_list(value: object, where: str) -> tuple[ipaddress.IPv4Network, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigError(
            f"{where}: expected a non-empty list of IPv4 CIDRs; an unrestricted "
            "receiver cannot keep two networks apart"
        )
    networks = []
    for item in value:
        if not isinstance(item, str):
            raise ConfigError(f"{where}: entries must be strings")
        try:
            network = ipaddress.IPv4Network(item, strict=False)
        except ValueError as exc:
            raise ConfigError(f"{where}: {item!r} is not an IPv4 CIDR") from exc
        networks.append(network)
    return tuple(networks)


@dataclass(frozen=True)
class InterfaceConfig:
    """One inspection-machine interface and the DNS-SD service to follow."""

    id: str
    name: str
    service: str
    bind_address: str
    bind_port: int
    bind_interface: str | None
    allowed_sources: tuple[ipaddress.IPv4Network, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not _INTERFACE_ID.match(self.id):
            raise ConfigError(f"interface id {self.id!r} must match {_INTERFACE_ID.pattern}")
        if not isinstance(self.name, str) or not self.name.strip():
            raise ConfigError(f"interface {self.id}: name is required")
        object.__setattr__(
            self, "service", _service_name(self.service, f"interface {self.id}.service")
        )
        object.__setattr__(
            self, "bind_address", _ipv4(self.bind_address, f"interface {self.id}.listen.address")
        )
        if isinstance(self.bind_port, bool) or not isinstance(self.bind_port, int):
            raise ConfigError(f"interface {self.id}: listen.port must be an integer")
        if not 1 <= self.bind_port <= 65535:
            raise ConfigError(f"interface {self.id}: listen.port outside 1..65535")
        if self.bind_interface is not None and not re.fullmatch(
            r"[A-Za-z0-9_.:-]{1,32}", self.bind_interface
        ):
            raise ConfigError(f"interface {self.id}: invalid network interface name")

    def permits_source(self, source: str) -> bool:
        try:
            address = ipaddress.IPv4Address(source)
        except ValueError:
            return False
        return any(address in network for network in self.allowed_sources)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "service": self.service,
            "listen": {
                "address": self.bind_address,
                "port": self.bind_port,
                "interface": self.bind_interface,
                "allowed_sources": [str(n) for n in self.allowed_sources],
            },
        }


@dataclass(frozen=True)
class Settings:
    interfaces: tuple[InterfaceConfig, ...]
    api_host: str
    api_port: int
    scheduler_interval: float
    max_datagram_bytes: int
    event_log_size: int

    def __post_init__(self) -> None:
        if not self.interfaces:
            raise ConfigError("at least one interface is required")
        ids = [i.id for i in self.interfaces]
        if len(ids) != len(set(ids)):
            raise ConfigError("interface ids must be unique")
        binds = [(i.bind_address, i.bind_port) for i in self.interfaces]
        if len(binds) != len(set(binds)):
            raise ConfigError("two interfaces share the same UDP address and port")
        _ipv4(self.api_host, "api.host")
        if isinstance(self.api_port, bool) or not isinstance(self.api_port, int):
            raise ConfigError("api.port must be an integer")
        if not 1 <= self.api_port <= 65535:
            raise ConfigError("api.port outside 1..65535")
        for iface in self.interfaces:
            if (self.api_host, self.api_port) == (iface.bind_address, iface.bind_port):
                raise ConfigError("api.port collides with a UDP listen port")
        if not 0.005 <= self.scheduler_interval <= 10:
            raise ConfigError("scheduler_interval_seconds must be in 0.005..10")
        if not 512 <= self.max_datagram_bytes <= 9000:
            raise ConfigError("max_datagram_bytes must be in 512..9000")
        if not 8 <= self.event_log_size <= 10000:
            raise ConfigError("event_log_size must be in 8..10000")

    def to_dict(self) -> dict:
        return {
            "api": {"host": self.api_host, "port": self.api_port},
            "scheduler_interval_seconds": self.scheduler_interval,
            "max_datagram_bytes": self.max_datagram_bytes,
            "event_log_size": self.event_log_size,
            "interfaces": [i.to_dict() for i in self.interfaces],
        }


_TOP_LEVEL = {
    "api",
    "scheduler_interval_seconds",
    "max_datagram_bytes",
    "event_log_size",
    "interfaces",
}
_INTERFACE = {"id", "name", "service", "listen"}
_LISTEN = {"address", "port", "interface", "allowed_sources"}


def _require_object(value: object, where: str) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a JSON object")
    return value


def _reject_unknown(value: dict, allowed: set[str], where: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown keys: {', '.join(unknown)}")


def parse(raw: object) -> Settings:
    """Validate an already-decoded configuration document."""
    raw = _require_object(raw, "configuration")
    _reject_unknown(raw, _TOP_LEVEL, "configuration")

    api = _require_object(raw.get("api", {}), "api")
    _reject_unknown(api, {"host", "port"}, "api")
    api_host = api.get("host", "127.0.0.1")
    api_port = api.get("port", 8678)
    if not isinstance(api_port, int) or isinstance(api_port, bool):
        raise ConfigError("api.port must be an integer")

    interfaces_raw = raw.get("interfaces")
    if not isinstance(interfaces_raw, list) or not interfaces_raw:
        raise ConfigError("interfaces must be a non-empty list")
    interfaces = []
    for index, item in enumerate(interfaces_raw):
        where = f"interfaces[{index}]"
        item = _require_object(item, where)
        _reject_unknown(item, _INTERFACE, where)
        listen = _require_object(item.get("listen"), f"{where}.listen")
        _reject_unknown(listen, _LISTEN, f"{where}.listen")
        for key in ("id", "name", "service"):
            if key not in item:
                raise ConfigError(f"{where}: missing {key!r}")
        if "address" not in listen or "port" not in listen:
            raise ConfigError(f"{where}.listen: address and port are required")
        bind_interface = listen.get("interface")
        if bind_interface is not None and not isinstance(bind_interface, str):
            raise ConfigError(f"{where}.listen.interface must be a string or null")
        interfaces.append(
            InterfaceConfig(
                id=item["id"],
                name=item["name"],
                service=item["service"],
                bind_address=listen["address"],
                bind_port=listen["port"],
                bind_interface=bind_interface,
                allowed_sources=_network_list(
                    listen.get("allowed_sources"), f"{where}.listen.allowed_sources"
                ),
            )
        )

    interval = raw.get("scheduler_interval_seconds", 0.02)
    if not isinstance(interval, (int, float)) or isinstance(interval, bool):
        raise ConfigError("scheduler_interval_seconds must be a number")
    max_datagram = raw.get("max_datagram_bytes", 2048)
    if not isinstance(max_datagram, int) or isinstance(max_datagram, bool):
        raise ConfigError("max_datagram_bytes must be an integer")
    event_log_size = raw.get("event_log_size", 256)
    if not isinstance(event_log_size, int) or isinstance(event_log_size, bool):
        raise ConfigError("event_log_size must be an integer")

    return Settings(
        interfaces=tuple(interfaces),
        api_host=_ipv4(api_host, "api.host"),
        api_port=api_port,
        scheduler_interval=float(interval),
        max_datagram_bytes=max_datagram,
        event_log_size=event_log_size,
    )


def load(path: str | None = None) -> Settings:
    """Load JSON from ``$DISCOVERY_CONFIG`` or ``config/discovery.json``."""
    if path is None:
        path = os.environ.get("DISCOVERY_CONFIG") or default_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from exc
    try:
        return parse(raw)
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def default_path() -> str:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "config", "discovery.json")
