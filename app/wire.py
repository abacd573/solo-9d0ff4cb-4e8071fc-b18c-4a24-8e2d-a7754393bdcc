"""Minimal, strict DNS-SD wire codec.

Only what the discovery service needs is implemented: parsing responses with
PTR/SRV/A (other types are carried as opaque bytes and ignored by the
resolver), compression-pointer following with loop protection, and building
response packets for the local simulator.

Parsing is all-or-nothing per packet: a truncated name, an out-of-range
compression pointer, a loop or a record whose data overruns its length aborts
the datagram (``DnsFormatError``) and the registry counts it as malformed. This
is deliberate — a partially decoded packet cannot be trusted, and the device
will re-announce on the next mDNS cycle.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

TYPE_A = 1
TYPE_PTR = 12
TYPE_SRV = 33
TYPE_ANY = 255
CLASS_IN = 1

RCODE_NOERROR = 0
FLAG_QR = 0x8000
FLAG_AA = 0x0400


class DnsFormatError(ValueError):
    """The packet as a whole cannot be parsed."""


class _Reader:
    def __init__(self, packet: bytes):
        if len(packet) < 12:
            raise DnsFormatError("packet shorter than a DNS header")
        self.packet = packet
        self.offset = 12

    def u8(self) -> int:
        if self.offset + 1 > len(self.packet):
            raise DnsFormatError("truncated packet")
        value = self.packet[self.offset]
        self.offset += 1
        return value

    def u16(self) -> int:
        if self.offset + 2 > len(self.packet):
            raise DnsFormatError("truncated packet")
        value = struct.unpack_from("!H", self.packet, self.offset)[0]
        self.offset += 2
        return value

    def u32(self) -> int:
        if self.offset + 4 > len(self.packet):
            raise DnsFormatError("truncated packet")
        value = struct.unpack_from("!I", self.packet, self.offset)[0]
        self.offset += 4
        return value

    def take(self, count: int) -> bytes:
        if count < 0 or self.offset + count > len(self.packet):
            raise DnsFormatError("truncated packet")
        value = self.packet[self.offset : self.offset + count]
        self.offset += count
        return value

    def name(self) -> str:
        labels: list[str] = []
        offset = self.offset
        consumed_end: int | None = None
        jumps = 0
        total = 0
        while True:
            if offset >= len(self.packet):
                raise DnsFormatError("name runs past packet end")
            length = self.packet[offset]
            if length & 0xC0 == 0xC0:
                if offset + 1 >= len(self.packet):
                    raise DnsFormatError("truncated compression pointer")
                pointer = ((length & 0x3F) << 8) | self.packet[offset + 1]
                if consumed_end is None:
                    consumed_end = offset + 2
                if pointer >= len(self.packet):
                    raise DnsFormatError("compression pointer outside packet")
                jumps += 1
                if jumps > 64:
                    raise DnsFormatError("compression pointer loop")
                offset = pointer
                continue
            if length & 0xC0:
                raise DnsFormatError("unsupported DNS label type")
            offset += 1
            if length == 0:
                total += 1
                break
            if offset + length > len(self.packet):
                raise DnsFormatError("label runs past packet end")
            label = self.packet[offset : offset + length]
            offset += length
            total += length + 1
            if total > 255:
                raise DnsFormatError("DNS name longer than 255 octets")
            try:
                labels.append(label.decode("ascii"))
            except UnicodeDecodeError as exc:
                raise DnsFormatError("non-ASCII DNS label") from exc
        self.offset = consumed_end if consumed_end is not None else offset
        return ".".join(labels)


@dataclass(frozen=True)
class Question:
    name: str
    qtype: int
    qclass: int = CLASS_IN


@dataclass(frozen=True)
class Record:
    name: str
    rtype: int
    rclass: int
    ttl: int
    data: object


@dataclass
class Message:
    ident: int = 0
    flags: int = 0
    questions: list[Question] = field(default_factory=list)
    answers: list[Record] = field(default_factory=list)
    authority: list[Record] = field(default_factory=list)
    additional: list[Record] = field(default_factory=list)

    @property
    def rcode(self) -> int:
        return self.flags & 0x000F

    @property
    def is_response(self) -> bool:
        return bool(self.flags & FLAG_QR)

    @property
    def is_truncated(self) -> bool:
        return bool(self.flags & 0x0200)


@dataclass(frozen=True)
class SrvData:
    priority: int
    weight: int
    port: int
    target: str


def parse(packet: bytes) -> Message:
    reader = _Reader(packet)
    ident, flags, qd, an, ns, ar = struct.unpack_from("!6H", packet, 0)
    message = Message(ident=ident, flags=flags)
    for _ in range(qd):
        name = reader.name()
        qtype = reader.u16()
        qclass = reader.u16()
        message.questions.append(Question(name, qtype, qclass))
    for section, count in (
        (message.answers, an),
        (message.authority, ns),
        (message.additional, ar),
    ):
        for _ in range(count):
            section.append(_record(reader))
    return message


def _record(reader: _Reader) -> Record:
    name = reader.name()
    rtype = reader.u16()
    rclass = reader.u16()
    ttl = reader.u32()
    rdlength = reader.u16()
    start = reader.offset
    end = start + rdlength
    if end > len(reader.packet):
        raise DnsFormatError("record data runs past packet end")
    if rtype == TYPE_A and rdlength == 4:
        raw = reader.take(4)
        try:
            data: object = str(ipaddress.IPv4Address(raw))
        except ValueError as exc:  # pragma: no cover - IPv4Address accepts any 4 bytes
            raise DnsFormatError("invalid A record") from exc
    elif rtype == TYPE_SRV and rdlength >= 7:
        priority = reader.u16()
        weight = reader.u16()
        port = reader.u16()
        target = reader.name()
        if reader.offset > end:
            raise DnsFormatError("SRV target runs past its record")
        data = SrvData(priority, weight, port, target)
    elif rtype == TYPE_PTR:
        data = reader.name()
        if reader.offset > end:
            raise DnsFormatError("PTR target runs past its record")
    else:
        if rdlength == 0:
            raise DnsFormatError("zero-length record data")
        data = bytes(reader.take(rdlength))
    reader.offset = end  # ignore trailing bytes inside a record
    return Record(name, rtype, rclass & 0x7FFF, ttl, data)


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("ascii")
        if len(raw) > 63:
            raise DnsFormatError(f"label {label!r} too long")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    if len(out) > 255:
        raise DnsFormatError("name too long")
    return bytes(out)


def build_query(questions: list[Question], ident: int = 0, flags: int = 0) -> bytes:
    header = struct.pack("!6H", ident, flags, len(questions), 0, 0, 0)
    body = bytearray()
    for question in questions:
        body.extend(_encode_name(question.name))
        body.extend(struct.pack("!HH", question.qtype, question.qclass))
    return header + bytes(body)


def build_ptr_response(service: str, instance: str, ttl: int, ident: int = 0) -> bytes:
    return _response([Record(service, TYPE_PTR, CLASS_IN, ttl, instance)])


def build_srv_response(instance: str, host: str, port: int, ttl: int, ident: int = 0) -> bytes:
    return _response([Record(instance, TYPE_SRV, CLASS_IN, ttl, SrvData(0, 0, port, host))])


def build_a_response(host: str, address: str, ttl: int, ident: int = 0) -> bytes:
    return _response(
        [Record(host, TYPE_A, CLASS_IN, ttl, ipaddress.IPv4Address(address))]
    )


def build_records_response(records: list[Record], ident: int = 0) -> bytes:
    return _response(records)


def _response(records: list[Record], ident: int = 0) -> bytes:
    header = struct.pack("!6H", ident, FLAG_QR | FLAG_AA, 0, len(records), 0, 0)
    body = bytearray()
    for record in records:
        body.extend(_encode_name(record.name))
        body.extend(struct.pack("!HHIH", record.rtype, record.rclass, record.ttl, 0))
        start = len(body)
        if record.rtype == TYPE_A:
            body.extend(ipaddress.IPv4Address(record.data).packed)
        elif record.rtype == TYPE_SRV:
            srv = record.data
            body.extend(struct.pack("!HHH", srv.priority, srv.weight, srv.port))
            body.extend(_encode_name(srv.target))
        elif record.rtype == TYPE_PTR:
            body.extend(_encode_name(record.data))
        else:
            body.extend(record.data)
        rdata_len = len(body) - start
        struct.pack_into("!H", body, start - 2, rdata_len)
    return header + bytes(body)


def instance_host(instance: str, service: str) -> str | None:
    """Return the host part of ``host.service`` or ``None`` if the names do not fit."""
    suffix = "." + service.rstrip(".")
    if not instance.endswith(suffix) or len(instance) == len(suffix):
        return None
    return instance[: -len(suffix)]
