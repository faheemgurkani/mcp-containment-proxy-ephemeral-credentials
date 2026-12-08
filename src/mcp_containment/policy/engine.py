"""Turn (session, role, tool, arguments) into an allow/deny decision and, when allowed,
the credential grant the call gets. Default deny at every step."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match

from mcp_containment.broker.tokens import Grant
from mcp_containment.policy.model import Policy, ToolRule
from mcp_containment.policy.resources import NORMALISERS, matches


class Deny(StrEnum):
    UNKNOWN_ROLE = "unknown_role"
    UNKNOWN_TOOL = "unknown_tool"
    BAD_ARGUMENTS = "bad_arguments"
    RESOURCE_NOT_ALLOWED = "resource_not_allowed"
    BUDGET_EXCEEDED = "budget_exceeded"
    DATA_FLOW = "data_flow"
    APPROVAL_DENIED = "approval_denied"
    SESSION_KILLED = "session_killed"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Deny | None = None
    detail: str = ""
    needs_approval: bool = False
    resource: str | None = None
    grant: Grant | None = None

    @classmethod
    def deny(cls, reason: Deny, detail: str = "") -> Decision:
        return cls(False, reason, detail)


class PolicyEngine:
    def __init__(self, policy: Policy) -> None:
        self._policy = policy
        self._validators: dict[tuple[str, str], Draft202012Validator] = {
            (r, t): Draft202012Validator(rule.args_schema)
            for r, role in policy.roles.items()
            for t, rule in role.tools.items()
            if rule.args_schema is not None
        }

    def rule(self, role: str, tool: str) -> ToolRule | None:
        r = self._policy.roles.get(role)
        return None if r is None else r.tools.get(tool)

    def visible_tools(self, role: str) -> set[str]:
        r = self._policy.roles.get(role)
        return set() if r is None else set(r.tools)

    def decide(self, session: str, role: str, tool: str, args: dict[str, Any]) -> Decision:
        r = self._policy.roles.get(role)
        if r is None:
            return Decision.deny(Deny.UNKNOWN_ROLE, role)
        rule = r.tools.get(tool)
        if rule is None:
            return Decision.deny(Deny.UNKNOWN_TOOL, tool)
        if not isinstance(args, dict):
            return Decision.deny(Deny.BAD_ARGUMENTS, "arguments must be an object")

        validator = self._validators.get((role, tool))
        if validator is not None:
            err = best_match(validator.iter_errors(args))
            if err is not None:
                return Decision.deny(Deny.BAD_ARGUMENTS, err.message[:200])

        resource = None
        if rule.resource is not None:
            raw = args.get(rule.resource.arg)
            if not isinstance(raw, str):
                return Decision.deny(Deny.RESOURCE_NOT_ALLOWED, f"{rule.resource.arg} missing")
            try:
                resource = NORMALISERS[rule.resource.kind](raw)
            except ValueError as e:  # ResourceError, or anything a parser raises (#95)
                return Decision.deny(Deny.RESOURCE_NOT_ALLOWED, str(e)[:200])
            if not matches(rule.resource.kind, resource, rule.resource.allow):
                return Decision.deny(Deny.RESOURCE_NOT_ALLOWED, resource)

        grant = None
        if rule.grant is not None:
            g = rule.grant
            grant = Grant(
                session=session,
                audience=g.audience,
                scopes=tuple(g.scopes),
                resource=resource if g.bind_resource else None,
                ttl_s=g.ttl_s,
                single_use=g.single_use,
            )
        return Decision(True, needs_approval=rule.approval, resource=resource, grant=grant)
