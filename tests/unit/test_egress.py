import asyncio

import pytest

from mcp_containment.blast.observer import Detector, ObserverLog
from mcp_containment.egress import EgressForwarder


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
