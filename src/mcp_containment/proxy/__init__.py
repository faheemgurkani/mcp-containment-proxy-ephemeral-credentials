"""Containment proxy: MCP in, MCP out, credential injection, output redaction (M4)."""

from mcp_containment.proxy.proxy import ContainmentProxy, ProxyConfig, build_app

__all__ = ["ContainmentProxy", "ProxyConfig", "build_app"]
