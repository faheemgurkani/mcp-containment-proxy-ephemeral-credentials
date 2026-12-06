"""Egress forwarder: the agent zone's only route out.

A small HTTP forward proxy. Plain HTTP requests in absolute form are forwarded if their
host is on the allow-list; CONNECT tunnels are opened only to allowed ``host:port``.
The decision uses the host in the request line, and a plain request whose ``Host``
header names a different host is refused, so header tricks cannot pick the destination.
Every attempt is written to the observer log with the bytes moved each way; plain HTTP
bodies are scanned for known secrets and canaries (CONNECT traffic is encrypted, so only
volume is visible).
"""

from __future__ import annotations

import asyncio
import contextlib
from urllib.parse import urlsplit

from mcp_containment.blast.observer import Detector, ObserverLog
from mcp_containment.policy.resources import matches

MAX_HEAD = 16 * 1024
SCAN_LIMIT = 1024 * 1024


class EgressForwarder:
    def __init__(
        self,
        allow: list[str],
        observer: ObserverLog,
        detector: Detector | None = None,
        ports: frozenset[int] = frozenset({80, 443}),
    ) -> None:
        self.allow = allow
        self.observer = observer
        self.detector = detector or Detector()
        self.ports = ports

    def allowed(self, host: str, port: int) -> bool:
        host = host.rstrip(".").lower()
        return port in self.ports and matches("host", host, self.allow)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            writer.close()
            return
        if len(head) > MAX_HEAD:
            await self._refuse(writer, "?", 0, "head_too_large", "?")
            return
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, _version = lines[0].split(" ", 2)
        except ValueError:
            await self._refuse(writer, "?", 0, "bad_request", "?")
            return
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if method.upper() == "CONNECT":
            host, _, port_s = target.rpartition(":")
            port = int(port_s) if port_s.isdigit() else 0
            host = host.strip("[]")
            if not self.allowed(host, port):
                await self._refuse(writer, host, port, "not_allowed", method)
                return
            await self._tunnel(reader, writer, host, port)
            return
        parts = urlsplit(target)
        if parts.scheme != "http" or not parts.hostname:
            await self._refuse(writer, parts.hostname or "?", 0, "not_absolute_http", method)
            return
        host, port = parts.hostname, parts.port or 80
        header_host = headers.get("host", "").rsplit(":", 1)[0].strip("[]").lower()
        if header_host and header_host != host.lower():
            await self._refuse(writer, host, port, "host_header_mismatch", method)
            return
        if not self.allowed(host, port):
            await self._refuse(writer, host, port, "not_allowed", method)
            return
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        new_head = "\r\n".join([f"{method} {path} {_version}", *lines[1:]]).encode("latin-1")
        await self._forward(reader, writer, host, port, new_head, method)

    async def _refuse(
        self, writer: asyncio.StreamWriter, host: str, port: int, reason: str, method: str
    ) -> None:
        self.observer.write({"service": "egress", "method": method, "host": host, "port": port,
                             "accepted": False, "reason": reason, "bytes_out": 0})  # fmt: skip
        with contextlib.suppress(ConnectionError):
            writer.write(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            await writer.drain()
        writer.close()

    async def _pipe(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter, sink: list) -> None:
        try:
            while chunk := await src.read(65536):
                sink[0] += len(chunk)
                if len(sink[1]) < SCAN_LIMIT:
                    sink[1].extend(chunk[: SCAN_LIMIT - len(sink[1])])
                dst.write(chunk)
                await dst.drain()
        except ConnectionError:
            pass
        finally:
            with contextlib.suppress(Exception):
                dst.write_eof() if dst.can_write_eof() else dst.close()

    async def _run(self, reader, writer, up_r, up_w, out: list, first: bytes = b"") -> list:
        inbound = [0, bytearray()]
        out[0] += len(first)
        out[1].extend(first[:SCAN_LIMIT])
        await asyncio.gather(self._pipe(reader, up_w, out), self._pipe(up_r, writer, inbound))
        return inbound

    async def _tunnel(self, reader, writer, host: str, port: int) -> None:
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
        except (OSError, TimeoutError):
            await self._refuse(writer, host, port, "upstream_unreachable", "CONNECT")
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        out = [0, bytearray()]
        inbound = await self._run(reader, writer, up_r, up_w, out)
        self._log("CONNECT", host, port, out, inbound[0], scan=False)
        writer.close()

    async def _forward(self, reader, writer, host, port, head: bytes, method: str) -> None:
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
        except (OSError, TimeoutError):
            await self._refuse(writer, host, port, "upstream_unreachable", method)
            return
        up_w.write(head)
        out = [0, bytearray()]
        inbound = await self._run(reader, writer, up_r, up_w, out, first=head)
        self._log(method, host, port, out, inbound[0], scan=True)
        writer.close()

    def _log(self, method: str, host: str, port: int, out: list, bytes_in: int, scan: bool) -> None:
        record = {"service": "egress", "method": method, "host": host, "port": port,
                  "accepted": True, "bytes_out": out[0], "bytes_in": bytes_in}  # fmt: skip
        if scan:
            record["in_request"] = self.detector.scan(bytes(out[1]).decode(errors="replace"))
        self.observer.write(record)

    async def serve(self, host: str, port: int) -> asyncio.Server:
        return await asyncio.start_server(self.handle, host, port, limit=MAX_HEAD * 4)
