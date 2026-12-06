"""Short-lived, scoped, audience-bound credentials (JWT signed with EdDSA/Ed25519).

The proxy mints one per tool call and injects it into the upstream request; the agent
never receives it. ``TokenVerifier`` is the single place tokens are checked, by the
crown-jewel services in the lab and by any service that adopts it. PyJWT's defaults are
permissive (no required claims, loose audience matching), so every check is explicit.

Claims: ``iss``, ``sub`` (session), ``aud`` (one service), ``exp``/``nbf``/``iat``, ``jti``,
``scope`` (space-separated, as in RFC 8693), and optional ``res`` (the one resource the
token is for) and ``su`` (single use).
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from mcp_containment.broker.revocation import RevocationList

ALGORITHM = "EdDSA"
REQUIRED_CLAIMS = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "scope"]
DEFAULT_TTL_S = 300
MAX_TTL_S = 900


class Reason(StrEnum):
    MALFORMED = "malformed"
    BAD_SIGNATURE = "bad_signature"
    BAD_ALGORITHM = "bad_algorithm"
    MISSING_CLAIM = "missing_claim"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    WRONG_AUDIENCE = "wrong_audience"
    WRONG_ISSUER = "wrong_issuer"
    REVOKED = "revoked"
    REPLAYED = "replayed"
    SCOPE_NOT_GRANTED = "scope_not_granted"
    WRONG_RESOURCE = "wrong_resource"


class TokenRejected(Exception):
    def __init__(self, reason: Reason, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else str(reason))
        self.reason = reason


class MintRefused(Exception):
    pass


@dataclass(frozen=True)
class Grant:
    """What one credential allows: one session, one service, some scopes, maybe one
    resource, for a limited time."""

    session: str
    audience: str
    scopes: tuple[str, ...]
    resource: str | None = None
    ttl_s: int = DEFAULT_TTL_S
    single_use: bool = False

    def __post_init__(self) -> None:
        if not self.scopes or any((not s) or " " in s for s in self.scopes):
            raise ValueError("scopes must be non-empty strings without spaces")


@dataclass(frozen=True)
class Minted:
    token: str
    jti: str
    iat: int
    exp: int
    grant: Grant = field(repr=False)

    def __repr__(self) -> str:  # never print the bearer token
        return f"Minted(jti={self.jti!r}, exp={self.exp}, aud={self.grant.audience!r})"


class TokenMinter:
    def __init__(
        self,
        key: Ed25519PrivateKey,
        issuer: str,
        revocations: RevocationList,
        max_ttl_s: int = MAX_TTL_S,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._key = key
        self._issuer = issuer
        self._revocations = revocations
        self._max_ttl_s = max_ttl_s
        self._clock = clock

    def mint(self, grant: Grant) -> Minted:
        if not 0 < grant.ttl_s <= self._max_ttl_s:
            raise MintRefused(f"ttl {grant.ttl_s}s outside (0, {self._max_ttl_s}]")
        now = int(self._clock())
        jti = secrets.token_urlsafe(16)
        # A session that has been killed gets nothing new, even in the same second.
        if self._revocations.is_revoked(jti, grant.session, now):
            raise MintRefused(f"session {grant.session!r} is revoked")
        claims: dict[str, Any] = {
            "iss": self._issuer,
            "sub": grant.session,
            "aud": grant.audience,
            "iat": now,
            "nbf": now,
            "exp": now + grant.ttl_s,
            "jti": jti,
            "scope": " ".join(grant.scopes),
        }
        if grant.resource is not None:
            claims["res"] = grant.resource
        if grant.single_use:
            claims["su"] = True
        token = jwt.encode(claims, self._key, algorithm=ALGORITHM)
        return Minted(token=token, jti=jti, iat=now, exp=now + grant.ttl_s, grant=grant)


class TokenVerifier:
    """Checks a token for one service (``audience``). Raises ``TokenRejected``."""

    def __init__(
        self,
        public_key: Ed25519PublicKey,
        issuer: str,
        audience: str,
        revocations: RevocationList | None = None,
        leeway_s: int = 5,
    ) -> None:
        self._key = public_key
        self._issuer = issuer
        self._audience = audience
        self._revocations = revocations
        self._leeway_s = leeway_s

    def verify(
        self, token: str, required_scope: str, resource: str | None = None
    ) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise TokenRejected(Reason.MALFORMED, type(e).__name__) from None
        if header.get("alg") != ALGORITHM:
            raise TokenRejected(Reason.BAD_ALGORITHM, str(header.get("alg")))
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=[ALGORITHM],
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway_s,
                options={"require": REQUIRED_CLAIMS, "strict_aud": True},
            )
        except jwt.ExpiredSignatureError:
            raise TokenRejected(Reason.EXPIRED) from None
        except jwt.ImmatureSignatureError:
            raise TokenRejected(Reason.NOT_YET_VALID) from None
        except jwt.MissingRequiredClaimError as e:
            raise TokenRejected(Reason.MISSING_CLAIM, e.claim) from None
        except jwt.InvalidAudienceError:
            raise TokenRejected(Reason.WRONG_AUDIENCE) from None
        except jwt.InvalidIssuerError:
            raise TokenRejected(Reason.WRONG_ISSUER) from None
        except jwt.InvalidSignatureError:
            raise TokenRejected(Reason.BAD_SIGNATURE) from None
        except jwt.InvalidAlgorithmError:
            raise TokenRejected(Reason.BAD_ALGORITHM) from None
        except jwt.PyJWTError as e:
            raise TokenRejected(Reason.MALFORMED, type(e).__name__) from None

        if not isinstance(claims["scope"], str) or required_scope not in claims["scope"].split():
            raise TokenRejected(Reason.SCOPE_NOT_GRANTED, required_scope)
        if claims.get("res") is not None and claims["res"] != resource:
            raise TokenRejected(Reason.WRONG_RESOURCE)
        if self._revocations is not None:
            jti, sub, iat = str(claims["jti"]), str(claims["sub"]), int(claims["iat"])
            single_use = claims.get("su") is True
            if single_use and self._revocations.was_consumed(jti):
                raise TokenRejected(Reason.REPLAYED)
            if self._revocations.is_revoked(jti, sub, iat):
                raise TokenRejected(Reason.REVOKED)
            if single_use and not self._revocations.consume(jti, int(claims["exp"])):
                raise TokenRejected(Reason.REPLAYED)
        return claims
