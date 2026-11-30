"""UDP receivers for the simulated isolated networks.

Each configured interface gets its own socket. When ``listen.interface`` names
a real NIC, a wildcard socket bound to that device is used so that all of the
device's addresses are accepted in one receiver; otherwise the socket binds the
configured address directly. Either way every datagram's *source address* is
checked against that interface's allow-list before its records are stored, so
two sockets cannot contaminate each other's view.
"""

from __future__ import annotations

import errno
import socket
import threading

from . import config


class Receiver:
    def __init__(self, iface: config.InterfaceConfig, registry, on_error=None):
        self.iface = iface
        self.registry = registry
        self.on_error = on_error
        self.socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.recv_errors = 0

    def open(self) -> None:
        if self.socket is not None:
            return
        family = socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # A large receive buffer avoids dropping bursts of separate PTR/SRV/A
        # responses while the Python scheduler is between reads.
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        except OSError:
            pass
        if self.iface.bind_interface:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self._device())
        try:
            sock.bind((self.iface.bind_address, self.iface.bind_port))
        except OSError:
            sock.close()
            raise
        sock.settimeout(0.5)
        self.socket = sock

    def _device(self) -> bytes:
        name = self.iface.bind_interface
        assert name is not None
        return name.encode("ascii", "strict")

    def start(self) -> None:
        self.open()
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run, name=f"discovery-rx-{self.iface.id}", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self.socket is not None:
            # Closing the socket unblocks a pending recvfrom immediately.
            try:
                self.socket.close()
            except OSError:
                pass
            self.socket = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _run(self) -> None:
        sock = self.socket
        while not self._stop.is_set() and sock is not None:
            try:
                payload, source = sock.recvfrom(self.registry.settings.max_datagram_bytes + 1)
                received_at = self.registry.clock()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set() or exc.errno in (errno.EBADF, errno.ENOTSOCK):
                    break
                self.recv_errors += 1
                if self.on_error is not None:
                    self.on_error(self.iface.id, exc)
                continue
            if len(payload) > self.registry.settings.max_datagram_bytes:
                self.recv_errors += 1
                self.registry.ingest_oversize(self.iface.id, (source[0], source[1]))
                continue
            self.registry.ingest(
                self.iface.id,
                payload,
                (source[0], source[1]),
                received_at=received_at,
            )


def open_all(registry) -> list[Receiver]:
    receivers: list[Receiver] = []
    try:
        for iface in registry.settings.interfaces:
            receiver = Receiver(iface, registry)
            receiver.open()
            receivers.append(receiver)
    except OSError:
        for receiver in receivers:
            receiver.stop()
        raise
    return receivers
