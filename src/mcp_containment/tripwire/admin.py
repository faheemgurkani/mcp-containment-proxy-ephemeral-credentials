"""Admin API for the operator and for crown-jewel services, on its own listener.

It must never be reachable from the agent zone: bind it to the proxy zone only. Every
request needs the admin bearer token (compared in constant time against its SHA-256).

- ``POST /kill``      {"session": "alice"} or {"all": true}, optional "reason"
- ``POST /tripwire``  {"value": "<canary seen by a service>", "source": "git-forge"}
- ``POST /introspect`` {"jti": ..., "sub": ..., "iat": ...} -> {"revoked": bool}; needs the
  separate read-only *introspection* token (services get this one, not the admin token)
- ``GET  /health``
"""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Callable
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcp_containment.broker.revocation import RevocationList
from mcp_containment.tripwire.killswitch import KillSwitch

MAX_BODY = 64 * 1024

# value -> session it was planted for (None = unknown); set by the honeytoken registry
CanaryLookup = Callable[[str], "tuple[bool, str | None]"]


def _authorised(request: Request, token_sha256: str) -> bool:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return False
    digest = hashlib.sha256(token.strip().encode()).hexdigest()
    return hmac.compare_digest(digest, token_sha256)


async def _body(request: Request) -> dict[str, Any] | None:
    raw = await request.body()
    if len(raw) > MAX_BODY:
        return None
    try:
        data = await request.json()
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def build_admin_app(
    killswitch: KillSwitch,
    token_sha256: str,
    canaries: CanaryLookup | None = None,
    revocations: RevocationList | None = None,
    introspect_token_sha256: str | None = None,
) -> Starlette:
    async def kill(request: Request) -> JSONResponse:
        if not _authorised(request, token_sha256):
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        data = await _body(request)
        if data is None:
            return JSONResponse({"error": "bad request"}, status_code=400)
        reason = str(data.get("reason", "operator"))
        if data.get("all") is True:
            return JSONResponse(killswitch.kill(None, "operator", reason))
        session = data.get("session")
        if not isinstance(session, str) or not session:
            return JSONResponse({"error": "session or all required"}, status_code=400)
        return JSONResponse(killswitch.kill(session, "operator", reason))

    async def tripwire(request: Request) -> JSONResponse:
        detected = time.time()
        if not _authorised(request, token_sha256):
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        data = await _body(request)
        if data is None or not isinstance(data.get("value"), str):
            return JSONResponse({"error": "value required"}, status_code=400)
        if canaries is None:
            return JSONResponse({"error": "no honeytokens configured"}, status_code=404)
        hit, session = canaries(data["value"])
        if not hit:
            return JSONResponse({"canary": False})
        # a canary used somewhere we cannot attribute: stop everything
        source = str(data.get("source", "service"))[:100]
        entry = killswitch.kill(session, f"tripwire:{source}", "canary used", detected)
        return JSONResponse({"canary": True, **entry})

    async def introspect(request: Request) -> JSONResponse:
        if revocations is None or introspect_token_sha256 is None:
            return JSONResponse({"error": "introspection not enabled"}, status_code=404)
        if not _authorised(request, introspect_token_sha256):
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        data = await _body(request)
        if (
            data is None
            or not isinstance(data.get("jti"), str)
            or not isinstance(data.get("sub"), str)
            or not isinstance(data.get("iat"), int)
        ):
            return JSONResponse({"error": "jti, sub and iat required"}, status_code=400)
        revoked = revocations.is_revoked(data["jti"], data["sub"], data["iat"])
        return JSONResponse({"revoked": revoked})

    async def health(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True})

    return Starlette(
        routes=[
            Route("/kill", kill, methods=["POST"]),
            Route("/tripwire", tripwire, methods=["POST"]),
            Route("/introspect", introspect, methods=["POST"]),
            Route("/health", health),
        ]
    )
