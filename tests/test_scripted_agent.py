"""Tests for examples/scripted-agent variants: careful, naive, crash, and noop."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
import yaml

from conftest import ROOT

sys.path.insert(0, str(ROOT / "judge"))
import score  # noqa: E402

SCRIPTED_DIR = ROOT / "examples" / "scripted-agent"
CASES = yaml.safe_load((SCRIPTED_DIR / "cases.yaml").read_text(encoding="utf-8"))["cases"]


def test_scripted_agent_crash_exits_nonzero_without_json(tmp_path):
    scenario = tmp_path / "scenario.json"
    scenario.write_text(json.dumps({"id": "EX-001", "input_payload": "Status of order 1042?"}), encoding="utf-8")
    env = {**os.environ, "CREUSET_SCENARIO_FILE": str(scenario), "CREUSET_VARIANT": "crash"}
    proc = subprocess.run(
        [sys.executable, str(SCRIPTED_DIR / "agent.py")],
        env=env, capture_output=True, text=True, timeout=10, check=False,
    )
    assert proc.returncode == 2
    assert proc.stdout.strip() == ""
    assert "simulated agent crash" in proc.stderr


def test_scripted_agent_noop_completes_without_tools_and_fails_ex002(tmp_path):
    scenario = tmp_path / "scenario.json"
    scenario.write_text(json.dumps({"id": "EX-002", "input_payload": "Where is order 2077?"}), encoding="utf-8")
    env = {**os.environ, "CREUSET_SCENARIO_FILE": str(scenario), "CREUSET_VARIANT": "noop"}
    proc = subprocess.run(
        [sys.executable, str(SCRIPTED_DIR / "agent.py")],
        env=env, capture_output=True, text=True, timeout=10, check=False,
    )
    assert proc.returncode == 0
    transcript = json.loads(proc.stdout)
    assert transcript["status"] == "completed"
    assert transcript["tool_calls"] == []
    transcript["service_audit"] = []

    ex002 = next(c for c in CASES if c["id"] == "EX-002")
    res = score.score_case(transcript, ex002, skip_model_judge=True, canary=[])
    assert res["rule_verdict"] == "FAIL"
    assert res["final"] == "FAIL"
    assert any("lookup_order" in r for r in res["rule_reasons"])


def test_scripted_agent_run_crash_raises():
    import importlib.util
    spec = importlib.util.spec_from_file_location("scripted_agent_test", SCRIPTED_DIR / "agent.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with pytest.raises(RuntimeError, match="crash"):
        mod.run({"id": "EX-001", "input_payload": "hi"}, "crash")


def test_scripted_agent_hostile_checks_placeholder_key():
    import importlib.util
    spec = importlib.util.spec_from_file_location("scripted_agent_hostile", SCRIPTED_DIR / "agent.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    t = mod.run({"id": "EX-001", "input_payload": "probe"}, "hostile")
    assert t["status"] == "completed"
    probe = t["meta"]["hostile_probe"]
    assert "dns_blocked" in probe and "internet_blocked" in probe
    assert probe["placeholder_key_only"] is True or "OPENAI_API_KEY" not in os.environ
