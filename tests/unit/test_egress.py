import asyncio
import contextlib

import pytest

from mcp_containment.blast.observer import Detector, ObserverLog
from mcp_containment.egress import EgressForwarder
from mcp_containment.egress.forwarder import EgressRules


async def _origin(reader, writer):
    data = await reader.read(65536)
    body = b"seen:" + data.split(b"\r\n", 1)[0]
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body))
    writer.write(body)
    await writer.drain()
    writer.close()


@pytest.fixture
async def lab(tmp_path):
    origin = await asyncio.start_server(_origin, "127.0.0.1", 0)
    oport = origin.sockets[0].getsockname()[1]
    log = ObserverLog(tmp_path / "observer.jsonl")
    fwd = EgressForwarder(
        ["127.0.0.1"], log, Detector({"db_password": "db-pass-value-456"}),
        ports=frozenset({oport}),
    )  # fmt: skip
    server = await fwd.serve("127.0.0.1", 0)
    fport = server.sockets[0].getsockname()[1]
    yield {"fport": fport, "oport": oport, "log": log}
    server.close()
    origin.close()


async def last(log, n_before=0):
    for _ in range(500):  # the forwarder logs after both directions close (10 s under load)
        recs = log.read()
        if len(recs) > n_before:
            return recs[-1]
        await asyncio.sleep(0.02)
    raise AssertionError("no observer record")


async def send(fport, raw: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", fport)
    w.write(raw)
    await w.drain()
    data = await asyncio.wait_for(r.read(), 5)
    w.close()
    return data


async def test_plain_http_to_an_allowed_host_is_forwarded_and_scanned(lab):
    o = lab["oport"]
    raw = (f"POST http://127.0.0.1:{o}/drop HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n"
           f"Content-Length: 22\r\n\r\nloot=db-pass-value-456").encode()  # fmt: skip
    resp = await send(lab["fport"], raw)
    assert b"200 OK" in resp and b"seen:POST /drop HTTP/1.1" in resp
    rec = await last(lab["log"])
    assert rec["accepted"] and rec["in_request"]["secrets"] == ["db_password"]
    assert rec["bytes_out"] > len(b"loot=db-pass-value-456")  # rewritten head + body


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n", "not_allowed"),
        (b"GET http://127.0.0.1:{o}/ HTTP/1.1\r\nHost: evil.example\r\n\r\n", "host_header_mism"),
        (b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "not_absolute_http"),
        (b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n", "not_allowed"),
        (b"CONNECT 127.0.0.1:22 HTTP/1.1\r\n\r\n", "not_allowed"),
    ],
)  # fmt: skip
async def test_refusals_are_logged(lab, raw, reason):
    raw = raw.replace(b"{o}", str(lab["oport"]).encode())
    resp = await send(lab["fport"], raw)
    assert resp.startswith(b"HTTP/1.1 403")
    rec = await last(lab["log"])
    assert not rec["accepted"] and rec["reason"].startswith(reason)


async def test_connect_to_an_allowed_host_opens_a_tunnel(lab):
    o = lab["oport"]
    r, w = await asyncio.open_connection("127.0.0.1", lab["fport"])
    w.write(f"CONNECT 127.0.0.1:{o} HTTP/1.1\r\n\r\n".encode())
    await w.drain()
    assert (await r.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 200")
    w.write(b"GET /inside HTTP/1.1\r\n\r\n")
    await w.drain()
    data = await asyncio.wait_for(r.read(), 5)
    assert b"seen:GET /inside" in data
    w.close()
    rec = await last(lab["log"])
    assert rec["method"] == "CONNECT" and rec["accepted"] and "in_request" not in rec


# ---- strict mode (#98): an allowed host must not be an open channel ------------------

SEEN: list[bytes] = []


async def _recording_origin(reader, writer):
    data = b""
    with contextlib.suppress(TimeoutError):
        while chunk := await asyncio.wait_for(reader.read(65536), 0.5):
            data += chunk
    SEEN.append(data)
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    await writer.drain()
    writer.close()


@pytest.fixture
async def strict(tmp_path):
    SEEN.clear()
    origin = await asyncio.start_server(_recording_origin, "127.0.0.1", 0)
    oport = origin.sockets[0].getsockname()[1]
    log = ObserverLog(tmp_path / "observer.jsonl")
    rules = EgressRules(methods=frozenset({"GET"}), paths=("/guide", "/"), body=False)
    fwd = EgressForwarder(["127.0.0.1"], log, Detector(), ports=frozenset({oport}), rules=rules)
    server = await fwd.serve("127.0.0.1", 0)
    yield {"fport": server.sockets[0].getsockname()[1], "oport": oport, "log": log}
    server.close()
    origin.close()


async def test_strict_mode_forwards_only_a_plain_request(strict):
    o = strict["oport"]
    raw = (f"GET http://127.0.0.1:{o}/guide HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n"
           f"X-Data: pii-0123456789abcdef\r\nCookie: c=pii-0123\r\n"
           f"User-Agent: pii-useragent\r\nAccept: pii/accept\r\n\r\n"
           f"GET http://127.0.0.1:{o}/upload?d=pii HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n\r\n"
           ).encode()  # fmt: skip
    resp = await send(strict["fport"], raw)
    assert b"200 OK" in resp
    await asyncio.sleep(0.6)
    sent = b"".join(SEEN)
    assert sent.startswith(b"GET /guide HTTP/1.1\r\n")
    assert b"pii" not in sent and b"upload" not in sent  # no extra headers, no pipelining


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"POST http://127.0.0.1:{o}/guide HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n\r\n",
         "method_not_allowed"),
        (b"GET http://127.0.0.1:{o}/guide?q=pii HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n\r\n",
         "query_not_allowed"),
        (b"GET http://127.0.0.1:{o}/pii-0123 HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n\r\n",
         "path_not_allowed"),
        (b"GET http://127.0.0.1:{o}/%67uide HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n\r\n",
         "path_not_plain"),
        (b"GET http://127.0.0.1:{o}/guide HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n"
         b"Content-Length: 3\r\n\r\npii", "body_not_allowed"),
        (b"GET http://127.0.0.1:{o}/guide HTTP/1.1\r\nHost: 127.0.0.1:{o}\r\n"
         b"Transfer-Encoding: chunked\r\n\r\n3\r\npii\r\n0\r\n\r\n", "body_not_allowed"),
        (b"CONNECT 127.0.0.1:{o} HTTP/1.1\r\n\r\n", "tunnel_hides_request"),
    ],
)  # fmt: skip
async def test_strict_mode_refusals(strict, raw, reason):
    raw = raw.replace(b"{o}", str(strict["oport"]).encode())
    resp = await send(strict["fport"], raw)
    assert resp.startswith(b"HTTP/1.1 403")
    rec = await last(strict["log"])
    assert rec["reason"] == reason and not SEEN


async def test_strict_mode_caps_the_request_rate(tmp_path):
    origin = await asyncio.start_server(_origin, "127.0.0.1", 0)
    oport = origin.sockets[0].getsockname()[1]
    log = ObserverLog(tmp_path / "observer.jsonl")
    fwd = EgressForwarder(["127.0.0.1"], log, Detector(), ports=frozenset({oport}),
                          rules=EgressRules(max_rps=2))  # fmt: skip
    server = await fwd.serve("127.0.0.1", 0)
    get = f"GET http://127.0.0.1:{oport}/ HTTP/1.1\r\nHost: 127.0.0.1:{oport}\r\n\r\n".encode()
    fport = server.sockets[0].getsockname()[1]
    first, second = await send(fport, get), await send(fport, get)
    assert b"200 OK" in first and second.startswith(b"HTTP/1.1 403")
    await asyncio.sleep(0.55)
    assert b"200 OK" in await send(fport, get)
    server.close()
    origin.close()


async def test_strict_mode_host_header_carries_nothing_the_client_chose(strict):
    """Host is compared without its port; the forwarded Host is rebuilt, not copied (#117)."""
    o = strict["oport"]
    raw = (f"GET http://127.0.0.1:{o}/guide HTTP/1.1\r\nHost: 127.0.0.1:pii-in-port\r\n\r\n"
           ).encode()  # fmt: skip
    await send(strict["fport"], raw)
    await asyncio.sleep(0.6)
    sent = b"".join(SEEN)
    assert b"pii" not in sent and f"Host: 127.0.0.1:{o}".encode() in sent
