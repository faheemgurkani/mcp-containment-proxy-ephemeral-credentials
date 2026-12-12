"""Containment proxy: Streamable HTTP in (agent zone), stdio or HTTP out (tool zone).

Every tools/call runs this pipeline; each step can only refuse, never widen:

    session -> identity fields -> tool pin -> killed? -> policy -> budget -> approval
      -> mint credential -> ledger (fail closed) -> forward with credential in _meta
      -> redact result (or the upstream's error message) -> ledger -> return

The agent's own ``_meta`` is never forwarded, so it cannot plant a credential or a
secret for the tool. Credentials and injected secrets go only to the tool and are
redacted from anything that comes back.
"""

from __future__ import annotations

import contextlib
import hashlib
import shlex
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

import anyio
import httpx2
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server, ServerRequestContext
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)
from mcp_lab.gateway.audit.canonical import canonical
from mcp_lab.gateway.audit.heartbeat import run_heartbeat
from mcp_lab.gateway.identity import SessionRegistry, find_impersonation_fields
from mcp_lab.gateway.policy import ToolPins, tool_fingerprint
from starlette.applications import Starlette

from mcp_containment import toolside
from mcp_containment.broker.revocation import RevocationList
from mcp_containment.broker.secrets import SecretError, SecretStore
from mcp_containment.broker.tokens import MintRefused, TokenMinter
from mcp_containment.ledger import AuditWriteError, Event, Ledger
from mcp_containment.policy.approval import (
    ApprovalRequest,
    Approver,
    DenyAll,
    request_approval,
)
from mcp_containment.policy.budgets import BudgetTracker
from mcp_containment.policy.engine import Deny, PolicyEngine
from mcp_containment.policy.model import Budget, Policy
from mcp_containment.proxy.flow import FlowGuard
from mcp_containment.proxy.redact import Redactor
from mcp_containment.proxy.sessions import SessionFile
from mcp_containment.tripwire.honeytokens import HoneytokenRegistry
from mcp_containment.tripwire.killswitch import KillSwitch


@dataclass
class ProxyConfig:
    upstream: str  # command for a stdio tool server, or an http(s) URL
    policy: Policy
    sessions: SessionRegistry | SessionFile  # SessionFile: expiry and live reloads (#156)
    ledger: Ledger
    minter: TokenMinter
    revocations: RevocationList
    secrets: SecretStore | None = None
    approver: Approver = field(default_factory=DenyAll)
    approval_timeout_s: float = 120.0
    budgets: BudgetTracker = field(default_factory=BudgetTracker)
    upstream_env: dict[str, str] | None = None
    upstream_token: str | None = None
    allowed_hosts: list[str] | None = None
    allowed_origins: list[str] | None = None  # browser Origin values; none = any absent
    heartbeat_s: float = 5.0
    # Re-read the upstream's tool list before a call at most this often (0 = every call).
    # Every call costs one extra round trip; a TTL lets a changed tool through for up to
    # that long (issue #100).
    pin_ttl_s: float = 0.0
    honeytokens: HoneytokenRegistry | None = None
    killswitch: KillSwitch | None = None


def _bearer(ctx: ServerRequestContext) -> str | None:
    request = getattr(ctx, "request", None)
    if request is None:
        return None
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else None


def _failed(text: str) -> CallToolResult:
    """The tool ran (or tried to) and failed; ``text`` is redacted before it is returned."""
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)


def _refuse(reason: str) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=f"denied by mcp-contain: {reason}")],
        is_error=True,
    )


def _fingerprints(tools: list[Tool]) -> dict[str, str]:
    return {t.name: tool_fingerprint(t.name, t.description, t.input_schema) for t in tools}


def _sha256(obj: Any) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


MAX_LOGGED_NAME = 128


def _tool_fields(tool: str) -> dict[str, Any]:
    """The requested tool name as the ledger records it: cut to 128 characters, with its
    length and SHA-256 when cut, so a caller cannot make one record arbitrarily big (#153)."""
    if len(tool) <= MAX_LOGGED_NAME:
        return {"tool": tool}
    digest = hashlib.sha256(tool.encode("utf-8", "surrogatepass")).hexdigest()
    return {"tool": tool[:MAX_LOGGED_NAME], "tool_len": len(tool), "tool_sha256": digest}


class _Throttle:
    """Token bucket for records anyone can cause (refused calls with no session, #153).
    What it suppresses is counted and written in summary records, never dropped."""

    def __init__(self, rate: float = 5.0, burst: int = 20, summary_s: float = 10.0) -> None:
        # summaries are timed, not counted: their rate must not grow with the attack's
        self.rate, self.burst, self.summary_s = rate, burst, summary_s
        self.tokens, self.at, self.suppressed = float(burst), time.monotonic(), 0
        self.summarised_at = time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.at) * self.rate)
        self.at = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        self.suppressed += 1
        return False


class ContainmentProxy:
    def __init__(self, cfg: ProxyConfig) -> None:
        self.cfg = cfg
        self.engine = PolicyEngine(cfg.policy)
        self.upstream: Client | None = None
        self.pins: ToolPins | None = None
        self._pins_at = float("-inf")
        self._tools: dict[str, Tool] = {}
        self.redactor = Redactor(s.reveal() for s in self._all_secrets())
        # only remember results if some tool is a sink: the guard costs memory and time
        has_sink = any(t.sink for r in cfg.policy.roles.values() for t in r.tools.values())
        self.flow = FlowGuard() if has_sink else None
        self._anon = _Throttle()

    def _flush_suppressed(self, force: bool = False) -> None:
        n, now = self._anon.suppressed, time.monotonic()
        if n and (force or now - self._anon.summarised_at >= self._anon.summary_s):
            with contextlib.suppress(AuditWriteError):
                self.cfg.ledger.record(
                    Event.DECISION, None, allowed=False,
                    reason="unauthenticated_suppressed", suppressed=n,
                )  # fmt: skip
            self._anon.suppressed, self._anon.summarised_at = 0, now

    def _all_secrets(self):
        store = self.cfg.secrets
        if store is None:
            return []
        return [store.get(n) for n in store.names()]

    # ---- lifecycle ------------------------------------------------------
    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator[ContainmentProxy]:
        async with Client(self._upstream_transport()) as upstream:
            self.upstream = upstream
            tools = (await upstream.list_tools()).tools
            self._tools = {t.name: t for t in tools}
            self.pins = ToolPins(_fingerprints(tools))
            self.cfg.ledger.record(
                Event.SESSION_OPEN,
                None,
                proxy="start",
                policy_sha256=_sha256(self.cfg.policy.model_dump(mode="json")),
                tools_sha256=self.pins.sha256,
                tools=sorted(self._tools),
            )
            async with anyio.create_task_group() as tg:
                tg.start_soon(run_heartbeat, self.cfg.ledger.chain, self.cfg.heartbeat_s)
                try:
                    yield self
                finally:
                    self._flush_suppressed(force=True)
                    tg.cancel_scope.cancel()
            self.upstream = None

    def _upstream_transport(self) -> Any:
        target = self.cfg.upstream
        if target.startswith(("http://", "https://")):
            headers = (
                {"Authorization": f"Bearer {self.cfg.upstream_token}"}
                if self.cfg.upstream_token
                else {}
            )
            http = httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(30, read=300))
            return streamable_http_client(target, http_client=http)
        argv = shlex.split(target)
        return StdioServerParameters(command=argv[0], args=argv[1:], env=self.cfg.upstream_env)

    def _ready(self) -> tuple[Client, ToolPins]:
        if self.upstream is None or self.pins is None:
            raise RuntimeError("proxy is not running")
        return self.upstream, self.pins

    async def _refresh_pins(self) -> ToolPins:
        upstream, pins = self._ready()
        now = time.monotonic()
        if self.cfg.pin_ttl_s > 0 and now - self._pins_at < self.cfg.pin_ttl_s:
            return pins
        changed = pins.check(_fingerprints((await upstream.list_tools()).tools))
        self._pins_at = now
        for name in changed:
            self.cfg.ledger.record(Event.DECISION, None, tool=name, allowed=False,
                                   reason="tool_definition_changed")  # fmt: skip
        return pins

    # ---- MCP handlers ---------------------------------------------------
    async def list_tools(
        self, ctx: ServerRequestContext, params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        principal = self.cfg.sessions.resolve(_bearer(ctx))
        if principal is None or self.cfg.revocations.is_session_killed(principal.name):
            return ListToolsResult(tools=[])
        pins = await self._refresh_pins()
        visible = self.engine.visible_tools(principal.role)
        return ListToolsResult(
            tools=[t for n, t in self._tools.items() if n in visible and pins.allowed(n)]
        )

    async def call_tool(
        self, ctx: ServerRequestContext, params: CallToolRequestParams
    ) -> CallToolResult:
        tool, args = params.name, params.arguments or {}
        principal = self.cfg.sessions.resolve(_bearer(ctx))
        session = None if principal is None else principal.name
        base = {**_tool_fields(tool), "args_sha256": _sha256(args)}

        def deny(reason: Deny | str, detail: str = "") -> CallToolResult:
            try:
                self.cfg.ledger.record(
                    Event.DECISION, session, **base, allowed=False, reason=str(reason),
                    detail=detail[:200],
                )  # fmt: skip
            except AuditWriteError:
                pass  # refusing anyway; nothing ran
            return _refuse(f"{reason}" + (f" ({detail})" if detail else ""))

        if principal is None and hasattr(self.cfg.sessions, "lookup"):
            status, who = self.cfg.sessions.lookup(_bearer(ctx))
            if status == "expired":  # a real token that ran out: worth one record each
                return deny("session_expired", str(who))
        if principal is None:
            # anyone can cause this record: throttle it and count what is not written
            if not self._anon.take():
                self._flush_suppressed()
                return _refuse("unauthenticated")
            self._flush_suppressed(force=True)
            return deny("unauthenticated")
        if self.cfg.revocations.is_session_killed(principal.name):
            return deny(Deny.SESSION_KILLED)
        if self.cfg.honeytokens is not None:
            hits = self.cfg.honeytokens.find(canonical(args).decode())
            if hits:
                return self._tripwire(principal.name, tool, hits, base)
        identity = find_impersonation_fields(args)
        if identity:
            return deny("impersonation_attempt", ",".join(identity))
        pins = await self._refresh_pins()
        if not pins.allowed(tool):
            return deny(Deny.UNKNOWN_TOOL, "unknown upstream tool or definition changed")

        decision = self.engine.decide(principal.name, principal.role, tool, args)
        if not decision.allowed:
            return deny(decision.reason or "denied", decision.detail)
        rule = self.engine.rule(principal.role, tool)
        if rule is None:  # decide() allowed it, so this cannot happen; refuse if it does
            return deny(Deny.UNKNOWN_TOOL, tool)
        if rule.sink and self.flow is not None:
            if self.flow.carried(principal.name, args):
                return deny(Deny.DATA_FLOW, "arguments carry data a tool result returned")
        role_budget = self.cfg.policy.roles[principal.role].budget
        exhausted = self.cfg.budgets.check_and_consume(
            principal.name, tool, role_budget, rule.budget or Budget()
        )
        if exhausted:
            return deny(Deny.BUDGET_EXCEEDED, exhausted)
        if decision.needs_approval:
            request = ApprovalRequest(principal.name, principal.role, tool, decision.resource, args)
            if not await request_approval(self.cfg.approver, request, self.cfg.approval_timeout_s):
                return deny(Deny.APPROVAL_DENIED)

        meta: dict[str, Any] = {toolside.META_SESSION: principal.name}
        per_call: list[str] = []
        if decision.grant is not None:
            try:
                minted = self.cfg.minter.mint(decision.grant)
            except MintRefused as e:
                return deny(Deny.SESSION_KILLED, str(e))
            meta[toolside.META_CREDENTIAL] = minted.token
            per_call.append(minted.token)
            mint_info = {"jti": minted.jti, "exp": minted.exp, "aud": decision.grant.audience}
        else:
            mint_info = None
        if rule.secret is not None:
            if self.cfg.secrets is None:
                return deny("secret_unavailable", rule.secret)
            try:
                meta[toolside.META_SECRET] = self.cfg.secrets.get(rule.secret).reveal()
            except SecretError:
                return deny("secret_unavailable", rule.secret)

        try:
            self.cfg.ledger.record(
                Event.DECISION, session, **base, allowed=True, resource=decision.resource,
                approved=decision.needs_approval,
            )  # fmt: skip
            if mint_info is not None:
                self.cfg.ledger.record(Event.MINT, session, tool=tool, **mint_info)
        except AuditWriteError:
            return _refuse("ledger unavailable; failing closed")

        upstream, _ = self._ready()
        started = time.monotonic()
        upstream_error = False
        try:
            result = await upstream.call_tool(tool, args, meta=meta)  # agent _meta dropped
        except MCPError as e:
            # A JSON-RPC error is a second way out for whatever the tool was given (#126):
            # it goes through the same redaction as a result and is recorded like one.
            upstream_error = True
            result = _failed(f"upstream error: {e.error.message}")  # error.data dropped
        except Exception:  # noqa: BLE001 - never pass upstream text the redactor has not seen
            upstream_error = True
            result = _failed("upstream unavailable")
        result, redactions, out_bytes = self._redact(result, per_call)
        self.cfg.budgets.record_output(principal.name, out_bytes)
        if self.flow is not None:
            for block in result.content:
                if isinstance(block, TextContent):
                    self.flow.observe(principal.name, block.text)
        payload = result.model_dump(mode="json", exclude_none=True)
        try:
            if redactions:
                self.cfg.ledger.record(Event.REDACTION, session, tool=tool, count=redactions)
            self.cfg.ledger.record(
                Event.CALL_RESULT, session, tool=tool, is_error=bool(result.is_error),
                result_sha256=_sha256(payload), bytes_out=out_bytes,
                ms=int((time.monotonic() - started) * 1000),
                **({"upstream_error": True} if upstream_error else {}),
            )  # fmt: skip
        except AuditWriteError:
            return _refuse("executed, but the result could not be recorded; result withheld")
        return result

    def _tripwire(self, session: str, tool: str, hits: list, base: dict) -> CallToolResult:
        detected = time.time()
        if self.cfg.killswitch is not None:
            self.cfg.killswitch.kill(session, "tripwire:arguments", "honeytoken used", detected)
        else:
            self.cfg.revocations.revoke_session(session)
        with contextlib.suppress(AuditWriteError):
            self.cfg.ledger.record(
                Event.TRIPWIRE, session, **base, canaries=[h.id for h in hits],
                kinds=sorted({h.kind for h in hits}),
            )  # fmt: skip
        return _refuse(f"{Deny.SESSION_KILLED} (honeytoken used)")

    def _redact(
        self, result: CallToolResult, per_call: list[str]
    ) -> tuple[CallToolResult, int, int]:
        redactor = self.redactor.with_extra(per_call) if per_call else self.redactor
        total, out_bytes, content = 0, 0, []
        for block in result.content:
            if isinstance(block, TextContent):
                text, n = redactor.redact(block.text)
                total += n
                out_bytes += len(text.encode())
                content.append(TextContent(type="text", text=text))
            else:
                # non-text blocks cannot be inspected for secrets: refuse to pass them on
                total += 1
                content.append(TextContent(type="text", text="[non-text content withheld]"))
        structured = result.structured_content
        if structured is not None:
            text, n = redactor.redact(canonical(structured).decode())
            total += n
            out_bytes += len(text.encode())
            structured = None if n else structured
        clean = CallToolResult(
            content=content, structured_content=structured, is_error=result.is_error
        )
        return clean, total, out_bytes


def build_app(cfg: ProxyConfig) -> Starlette:
    proxy = ContainmentProxy(cfg)
    server = Server("mcp-contain", on_list_tools=proxy.list_tools, on_call_tool=proxy.call_tool)
    security = (
        TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=cfg.allowed_hosts,
            allowed_origins=cfg.allowed_origins or [],
        )
        if cfg.allowed_hosts
        else None
    )
    app = server.streamable_http_app(host="0.0.0.0", transport_security=security)  # noqa: S104
    inner = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def lifespan(a: Starlette) -> AsyncIterator[None]:
        async with proxy.running(), inner(a):
            yield

    app.router.lifespan_context = lifespan
    app.state.proxy = proxy
    return app
