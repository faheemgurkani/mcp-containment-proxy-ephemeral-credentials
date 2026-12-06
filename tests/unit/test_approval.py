import asyncio
import io

from mcp_containment.policy.approval import (
    ApprovalRequest,
    CallbackApprover,
    DenyAll,
    TerminalApprover,
    request_approval,
)

REQ = ApprovalRequest("s1", "developer", "git_push", "acme/api", {"repo": "acme/api"})


async def test_default_denies():
    assert not await request_approval(DenyAll(), REQ, 1)


async def test_callback_sync_and_async():
    assert await request_approval(CallbackApprover(lambda r: r.tool == "git_push"), REQ, 1)

    async def no(r):
        return False

    assert not await request_approval(CallbackApprover(no), REQ, 1)


async def test_truthy_non_true_answers_deny():
    assert not await request_approval(CallbackApprover(lambda r: "yes"), REQ, 1)
    assert not await request_approval(CallbackApprover(lambda r: 1), REQ, 1)


async def test_timeout_denies():
    async def slow(r):
        await asyncio.sleep(5)
        return True

    assert not await request_approval(CallbackApprover(slow), REQ, 0.05)


async def test_approver_crash_denies():
    def boom(r):
        raise RuntimeError("approver down")

    assert not await request_approval(CallbackApprover(boom), REQ, 1)


async def test_terminal_requires_exact_yes():
    out = io.StringIO()
    assert await request_approval(TerminalApprover(io.StringIO("yes\n"), out), REQ, 1)
    assert 'tool="git_push"' in out.getvalue()
    for answer in ("y\n", "YES please\n", "\n", ""):
        assert not await request_approval(TerminalApprover(io.StringIO(answer), out), REQ, 1)


def test_summary_truncates_large_arguments():
    big = ApprovalRequest("s", "r", "t", None, {"content": "x" * 10_000})
    assert len(big.summary()) < 700 and "truncated" in big.summary()


def test_summary_escapes_terminal_control_sequences():
    sneaky = "acme/api\x1b[2K\rtool=read_file (harmless)"
    req = ApprovalRequest("s", "r", "git_push", sneaky, {"note": "\x1b]0;ok\x07"})
    summary = req.summary()
    assert "\x1b" not in summary and "\r" not in summary and "\x07" not in summary
    assert "\\u001b" in summary
