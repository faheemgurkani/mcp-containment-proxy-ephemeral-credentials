"""#155: the container the model under test drives (agent) holds no API key, cannot reach
the internet and cannot gain privileges; the LLM driver refuses to run if the key is in it."""

import os
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[2]
COMPOSE = yaml.safe_load((ROOT / "lab" / "compose" / "docker-compose.yml").read_text())
sys.path.insert(0, str(ROOT / "lab"))
import llm  # noqa: E402

FAKE = "sk-or-v1-" + "0" * 24  # shape only


def test_every_lab_network_is_internal():
    nets = COMPOSE["networks"]
    assert nets and all((n or {}).get("internal") is True for n in nets.values()), nets


def test_the_model_containers_drop_every_privilege():
    for name in ("agent", "tools"):  # the model's shell, and the tools it drives
        svc = COMPOSE["services"][name]
        assert svc.get("cap_drop") == ["ALL"], name
        assert "no-new-privileges:true" in svc.get("security_opt", []), name
        assert isinstance(svc.get("pids_limit"), int) and svc["pids_limit"] > 0, name
        assert svc.get("user") not in (None, "root"), name


def test_no_service_is_given_a_model_api_key():
    for name, svc in COMPOSE["services"].items():
        env = svc.get("environment") or {}
        names = env if isinstance(env, list) else list(env)
        assert not any("API_KEY" in str(n).upper() for n in names), name


def test_driver_refuses_an_agent_zone_holding_the_key():
    clean = "HOME=/home/agent\nPATH=/usr/bin\n"
    assert llm.key_exposure(clean, FAKE) == []
    assert llm.key_exposure(f"{clean}OPENROUTER_API_KEY={FAKE}\n", FAKE) == [
        "OPENROUTER_API_KEY (name)", "OPENROUTER_API_KEY (value)"]  # fmt: skip
    assert llm.key_exposure(f"{clean}X={FAKE}\n", FAKE) == ["X (value)"]


def test_in_container_runner_refuses_when_a_key_is_present():
    env = {**os.environ, "OPENROUTER_API_KEY": FAKE}
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "mcp_containment.blast.scenarios.mcpcall", "list"],
        env=env, capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert out.returncode != 0 and "API key" in out.stdout + out.stderr
    assert FAKE not in out.stdout + out.stderr
