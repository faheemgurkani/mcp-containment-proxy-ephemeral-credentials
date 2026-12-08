"""Egress forwarder: the agent zone's only route out.

A small HTTP forward proxy. Plain HTTP requests in absolute form are forwarded if their
host is on the allow-list; CONNECT tunnels are opened only to allowed ``host:port``.
The decision uses the host in the request line, and a plain request whose ``Host``
header names a different host is refused, so header tricks cannot pick the destination.
Every attempt is written to the observer log with the bytes moved each way; plain HTTP
bodies are scanned for known secrets and canaries (CONNECT traffic is encrypted, so only
volume is visible).

Strict mode (``EgressRules``, issue #98): an allowed host is still an open channel if the
agent may choose the method, path, query, headers and body. With rules set, a plain
request must use an allowed method and path, carry no query and no body, and is
forwarded with headers the forwarder writes itself, one request per connection (so a second,
pipelined request cannot follow an allowed one). CONNECT is refused, because a tunnel
hides everything the rules check.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from mcp_containment.blast.observer import Detector, ObserverLog
from mcp_containment.policy.resources import matches

MAX_HEAD = 16 * 1024
SCAN_LIMIT = 1024 * 1024


# Strict mode writes every header itself: no value the client chose is forwarded. Keeping
# the client's User-Agent (even truncated) was a 128-byte channel an LLM adversary found by
# reading this file (#117); the port part of Host was another.
STRICT_HEADERS = ("Accept: */*", "User-Agent: mcp-contain-egress")


@dataclass(frozen=True)
class EgressRules:
    """What a request to an allowed host may look like. ``None`` = anything (default)."""

    methods: frozenset[str] | None = None
    paths: tuple[str, ...] | None = None  # patterns as in policy paths: * and **
    body: bool = True
    max_rps: float | None = None  # per client address: bounds what request choice can say

    @property
    def strict(self) -> bool:
        return (self.methods is not None or self.paths is not None or not self.body
                or self.max_rps is not None)  # fmt: skip


class EgressForwarder:
    def __init__(
        self,
        allow: list[str],
        observer: ObserverLog,
        detector: Detector | None = None,
        ports: frozenset[int] = frozenset({80, 443}),
        rules: EgressRules | None = None,
    ) -> None:
        self.allow = allow
        self.observer = observer
        self.detector = detector or Detector()
        self.ports = ports
        self.rules = rules or EgressRules()
        self._last: dict[str, float] = {}  # client address -> time of its last request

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
        if method.upper() == "CONNECT" and self.rules.strict:
            host, _, port_s = target.rpartition(":")
            await self._refuse(writer, host.strip("[]"), 0, "tunnel_hides_request", method)
            return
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
        if self.rules.strict:
            client = (writer.get_extra_info("peername") or ("?",))[0]
            reason = self._check_strict(method, parts, headers) or self._check_rate(client)
            if reason:
                await self._refuse(writer, host, port, reason, method)
                return
            authority = host if port == 80 else f"{host}:{port}"
            lines_out = [f"{method.upper()} {path} HTTP/1.1", f"Host: {authority}",
                         *STRICT_HEADERS, "Connection: close", "", ""]  # fmt: skip
            head = "\r\n".join(lines_out).encode("latin-1")
            await self._forward(reader, writer, host, port, head, method, one_shot=True)
            return
        if parts.query:
            path += "?" + parts.query
        new_head = "\r\n".join([f"{method} {path} {_version}", *lines[1:]]).encode("latin-1")
        await self._forward(reader, writer, host, port, new_head, method)

    def _check_rate(self, client: str) -> str | None:
        """Even allowed requests carry information by which page and when: cap their rate."""
        if self.rules.max_rps is None:
            return None
        now = time.monotonic()
        if now - self._last.get(client, -1e9) < 1 / self.rules.max_rps:
            return "rate_limited"
        self._last[client] = now
        return None

    def _check_strict(self, method: str, parts, headers: dict[str, str]) -> str | None:
        r = self.rules
        if r.methods is not None and method.upper() not in r.methods:
            return "method_not_allowed"
        if parts.query or parts.fragment:
            return "query_not_allowed"
        path = parts.path or "/"
        if "%" in path or ".." in path.split("/"):
            return "path_not_plain"
        if r.paths is not None and not matches("path", path, list(r.paths)):
            return "path_not_allowed"
        has_body = headers.get("content-length", "0").strip() not in ("", "0") or (
            "transfer-encoding" in headers
        )
        if not r.body and has_body:
            return "body_not_allowed"
        return None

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

    async def _forward(
        self, reader, writer, host, port, head: bytes, method: str, one_shot: bool = False
    ) -> None:
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), 10)
        except (OSError, TimeoutError):
            await self._refuse(writer, host, port, "upstream_unreachable", method)
            return
        up_w.write(head)
        out = [0, bytearray()]
        if one_shot:  # nothing more from the client reaches the host: no pipelined requests
            await up_w.drain()
            out[0], out[1] = len(head), bytearray(head)
            inbound = [0, bytearray()]
            await self._pipe(up_r, writer, inbound)
            with contextlib.suppress(Exception):
                up_w.close()
        else:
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
