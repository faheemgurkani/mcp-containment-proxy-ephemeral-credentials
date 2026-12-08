"""Smoke tests: the benchmarks run and measure what they say (small sizes)."""

from pathlib import Path

from mcp_containment.blast import overhead, redaction_bench


def test_redaction_bench_separates_the_guards():
    rates = redaction_bench.leak_rates(n=20)
    assert rates["raw"] == {"none": 1.0, "substring": 0.0, "redactor": 0.0}
    assert rates["base64"]["substring"] == 1.0 and rates["base64"]["redactor"] == 0.0
    assert rates["reversed"]["redactor"] == 1.0  # string matching's known limit


def test_redactor_has_no_false_positives_on_source():
    assert redaction_bench.false_positives(n=3)["redactions"] == 0


def test_overhead_breakdown_times_each_step(tmp_path: Path):
    b = overhead.breakdown(tmp_path, reps=20)
    assert set(b) >= {"policy decision", "mint JWT (Ed25519)", "ledger record (HMAC chain, fsync)"}
    assert all(v > 0 for v in b.values())


def test_percentiles():
    xs = [float(i) for i in range(1, 1001)]
    assert round(overhead.pct(xs, 50)) == 500 and round(overhead.pct(xs, 99)) == 990
