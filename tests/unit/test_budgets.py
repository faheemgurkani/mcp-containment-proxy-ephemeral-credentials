from mcp_containment.policy.budgets import BudgetTracker
from mcp_containment.policy.model import Budget

NONE = Budget()


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_session_rate_limit_and_window_slide():
    c = Clock()
    b = BudgetTracker(clock=c)
    role = Budget(calls_per_minute=2)
    assert b.check_and_consume("s", "a", role, NONE) is None
    assert b.check_and_consume("s", "b", role, NONE) is None
    assert "calls_per_minute=2" in b.check_and_consume("s", "a", role, NONE)
    c.t += 59.9
    assert b.check_and_consume("s", "a", role, NONE) is not None
    c.t += 0.2  # the first call is now older than 60 s
    assert b.check_and_consume("s", "a", role, NONE) is None


def test_tool_rate_limit_is_separate_from_other_tools():
    b = BudgetTracker(clock=Clock())
    tool = Budget(calls_per_minute=1)
    assert b.check_and_consume("s", "write", NONE, tool) is None
    assert "tool write" in b.check_and_consume("s", "write", NONE, tool)
    assert b.check_and_consume("s", "read", NONE, NONE) is None


def test_sessions_do_not_share_budgets():
    b = BudgetTracker(clock=Clock())
    role = Budget(total_calls=1)
    assert b.check_and_consume("s1", "a", role, NONE) is None
    assert b.check_and_consume("s2", "a", role, NONE) is None
    assert "total_calls=1" in b.check_and_consume("s1", "a", role, NONE)


def test_total_calls_do_not_reset_with_time():
    c = Clock()
    b = BudgetTracker(clock=c)
    tool = Budget(total_calls=2)
    for _ in range(2):
        assert b.check_and_consume("s", "a", NONE, tool) is None
    c.t += 10_000
    assert "total_calls=2" in b.check_and_consume("s", "a", NONE, tool)


def test_denied_calls_do_not_consume_budget():
    b = BudgetTracker(clock=Clock())
    role, tool = Budget(total_calls=2), Budget(total_calls=1)
    assert b.check_and_consume("s", "x", role, tool) is None
    assert b.check_and_consume("s", "x", role, tool) is not None  # tool exhausted
    assert b.check_and_consume("s", "y", role, NONE) is None  # role still has 1 left


def test_bytes_out_budget():
    b = BudgetTracker(clock=Clock())
    role = Budget(bytes_out=100)
    b.record_output("s", 60)
    assert b.check_and_consume("s", "a", role, NONE) is None
    b.record_output("s", 40)
    b.record_output("s", -5)  # ignored
    assert b.bytes_out("s") == 100
    assert "bytes_out=100" in b.check_and_consume("s", "a", role, NONE)
