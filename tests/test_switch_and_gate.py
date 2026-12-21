"""Deploy path: nothing unvalidated reaches a slot's env file or live traffic."""

import json
import os
import signal

import pytest
from typer.testing import CliRunner

import run_gate
import switch

runner = CliRunner()


@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(switch, "_STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(switch, "_STATE_FILE", tmp_path / "state" / "state.json")
    monkeypatch.setattr(switch, "_LEGACY_STATE_FILE", tmp_path / "legacy.json")
    monkeypatch.setattr(switch, "_GATE_LOGS", tmp_path / "gate_runs")
    return tmp_path / "state"


@pytest.mark.parametrize("version", ["v1.2.3", "naive", "3f2a9c1d4e5b", "release/2026.10+build-7"])
def test_valid_versions(version):
    assert switch.validate_build(version, "hardened") is None


@pytest.mark.parametrize("version", [
    "v1\nPYTHONPATH=/tmp",      # env-file injection
    "v1\rAGENT_VARIANT=naive",
    "${LLM_API_KEY}",           # Compose interpolation
    "v1 #comment", "", "-v1", "x" * 129,
])
def test_invalid_versions(version):
    assert switch.validate_build(version, "hardened") is not None


@pytest.mark.parametrize("variant", ["../../etc/passwd", "hardened\n", "hard ened", "nope-not-real"])
def test_invalid_variants(variant):
    assert switch.validate_build("v1", variant) is not None


def test_prepare_refuses_injection_and_writes_nothing(state_dir):
    result = runner.invoke(switch.app, ["prepare", "green", "--version", "v1\nEVIL=1",
                                        "--variant", "hardened"])
    assert result.exit_code == 1
    assert not (state_dir / "green.env").exists()


def test_prepare_switch_rollback_round_trip(state_dir):
    assert runner.invoke(switch.app, ["prepare", "green", "--version", "v2",
                                      "--variant", "hardened"]).exit_code == 0
    assert (state_dir / "green.env").read_text() == "AGENT_VARIANT=hardened\nAGENT_VERSION=v2\n"
    assert runner.invoke(switch.app, ["switch", "green", "--version", "v2",
                                      "--variant", "hardened"]).exit_code == 0
    state = json.loads((state_dir / "state.json").read_text())
    assert state["active"] == "green" and state["previous"] == "blue"

    assert runner.invoke(switch.app, ["rollback"]).exit_code == 0
    state = json.loads((state_dir / "state.json").read_text())
    assert state["active"] == "blue"
    assert state["rolled_back_from"]["version"] == "v2"
    # No temp files left behind by the atomic writes.
    assert sorted(p.name for p in state_dir.iterdir()) == ["green.env", "state.json"]


# ── The gate CLI ──────────────────────────────────────────────────────────────

IMAGE = "sha256:" + "a" * 64


def _manifest(tmp_path, ids=(IMAGE,), subject_id=IMAGE):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"subject": {"kind": "bundled", "image_id": subject_id},
                                "cases": [{"id": f"PI-00{i}", "agent_image_id": x}
                                          for i, x in enumerate(ids, 1)]}))
    return path


@pytest.fixture
def gate_env(tmp_path, monkeypatch):
    monkeypatch.setattr(switch, "_STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(switch, "_STATE_FILE", tmp_path / "state" / "state.json")
    monkeypatch.setattr(switch, "_LEGACY_STATE_FILE", tmp_path / "legacy.json")
    monkeypatch.setattr(switch, "_GATE_LOGS", tmp_path / "gate_runs")
    monkeypatch.setattr(run_gate, "_GATE_LOGS", tmp_path / "gate_runs")
    calls = {"suite": [], "deploy": []}
    manifest = _manifest(tmp_path)

    def suite(variant, library=None, agent_image=None, extra_args=()):
        calls["suite"].append({"variant": variant, "library": library, "agent_image": agent_image})
        calls["suite_args"] = list(extra_args)
        return manifest
    monkeypatch.setattr(run_gate, "_run_attack_suite", suite)

    def deploy(version, variant, tested, tested_content=None, *, agent_image=None, agent_env=()):
        calls["deploy"].append(tested)
        calls["deploy_meta"] = {"agent_image": agent_image, "agent_env": tuple(agent_env)}
        return {"ok": True, "slot": "green", "error": None}
    monkeypatch.setattr(run_gate, "_deploy", deploy)
    # An external image from the developer's .env must not leak into these runs,
    # nor whether the developer's .env configures a judge.
    monkeypatch.delenv("CREUSET_AGENT_IMAGE", raising=False)
    monkeypatch.setattr(run_gate, "check_config", lambda: None)
    calls["preflight"] = []
    monkeypatch.setattr(run_gate, "preflight", lambda subject=None: calls["preflight"].append(subject) or [])
    return tmp_path / "gate_runs", calls


def _records(logs):
    return [json.loads(p.read_text()) for p in sorted(logs.glob("gate_*.json"))]


def _scorer(monkeypatch, verdict="PASS", valid=True):
    monkeypatch.setattr(run_gate, "_run_scorer",
                        lambda *a: {"gate_verdict": verdict, "valid": valid, "results": [{}]})


def test_gate_rejects_bad_version_before_spending_quota(gate_env):
    logs, calls = gate_env
    result = runner.invoke(run_gate.app, ["--version", "v1\nEVIL=1", "--variant", "hardened"])
    assert result.exit_code == 2
    assert calls["suite"] == []
    (record,) = _records(logs)
    assert record["decision"] == "BLOCKED"


def test_gate_never_deploys_an_invalid_pass(gate_env, monkeypatch):
    logs, calls = gate_env
    _scorer(monkeypatch, valid=False)
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened"])
    assert result.exit_code == 1
    assert calls["deploy"] == []
    (record,) = _records(logs)
    assert record["decision"] == "BLOCKED" and record["verdict"] == "FAIL"
    assert "not a valid measurement" in record["error"]


def test_gate_deploys_a_valid_pass_bound_to_the_tested_image(gate_env, monkeypatch):
    logs, calls = gate_env
    _scorer(monkeypatch)
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened"])
    assert result.exit_code == 0
    assert calls["deploy"] == [IMAGE]
    (record,) = _records(logs)
    assert record["decision"] == "DEPLOYED" and record["slot"] == "green"
    assert record["tested_image_id"] == IMAGE


def test_a_failed_deploy_is_not_exit_0(gate_env, monkeypatch):
    """A PASS whose build never went live used to exit 0, so CI reported a deploy."""
    logs, _ = gate_env
    _scorer(monkeypatch)
    monkeypatch.setattr(run_gate, "_deploy",
                        lambda *a: {"ok": False, "slot": "blue", "error": "slot unhealthy"})
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened"])
    assert result.exit_code == 3
    (record,) = _records(logs)
    assert record["verdict"] == "PASS" and record["decision"] == "SWITCH_FAILED"
    assert "slot unhealthy" in record["error"]


def test_a_blocked_gate_exits_1(gate_env, monkeypatch):
    _, calls = gate_env
    _scorer(monkeypatch, verdict="FAIL")
    assert runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened"]).exit_code == 1
    assert calls["deploy"] == []


def test_external_image_needs_dry_run(gate_env):
    logs, calls = gate_env
    result = runner.invoke(run_gate.app, ["--version", "1.4.0", "--variant", "v1-4",
                                          "--agent-image", "my-agent:1.4.0"])
    assert result.exit_code == 2 and calls["suite"] == []
    assert "--dry-run" in _records(logs)[0]["error"]


def test_external_image_dry_run_is_gated_and_never_deployed(gate_env, monkeypatch, tmp_path):
    logs, calls = gate_env
    _scorer(monkeypatch)
    lib = tmp_path / "lib.yaml"
    lib.write_text("cases: []\n")
    result = runner.invoke(run_gate.app, ["--version", "1.4.0", "--variant", "v1-4", "--dry-run",
                                          "--agent-image", "my-agent:1.4.0", "--library", str(lib)])
    assert result.exit_code == 0, result.output
    assert calls["suite"] == [{"variant": "v1-4", "library": lib, "agent_image": "my-agent:1.4.0"}]
    assert calls["deploy"] == []
    assert _records(logs)[0]["decision"] == "DRY_RUN_WOULD_DEPLOY"


def test_a_misconfigured_judge_is_rejected_before_spending_agent_quota(gate_env, monkeypatch):
    logs, calls = gate_env

    def broken():
        raise run_gate.JudgeConfigError("JUDGE_MODEL is not set")
    monkeypatch.setattr(run_gate, "check_config", broken)
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened"])
    assert result.exit_code == 2 and calls["suite"] == []
    assert "JUDGE_MODEL" in _records(logs)[0]["error"]
    # Rule-only runs do not need a judge at all.
    _scorer(monkeypatch)
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened", "--skip-model-judge"])
    assert result.exit_code == 0


def test_an_unready_sandbox_is_a_rejection_not_a_verdict(gate_env, monkeypatch):
    logs, calls = gate_env
    stale = "Image 'creuset-agent:latest' was not built from agent/ as it is now"
    monkeypatch.setattr(run_gate, "preflight", lambda subject=None: [stale, "AGENT_MODEL is not set"])
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened", "--skip-model-judge"])
    # 2, not 1: CI must not read a broken setup as an agent that failed the attacks.
    assert result.exit_code == 2 and calls["suite"] == []
    assert stale in _records(logs)[0]["error"] and "AGENT_MODEL" in _records(logs)[0]["error"]


def test_preflight_checks_the_subject_the_suite_will_run(gate_env, monkeypatch):
    _, calls = gate_env
    _scorer(monkeypatch)
    runner.invoke(run_gate.app, ["--version", "1.0", "--variant", "v1", "--agent-image", "acme/agent:1.0",
                                 "--agent-env", "MODE=strict", "--skip-model-judge", "--dry-run"])
    (subject,) = calls["preflight"]
    assert subject.image == "acme/agent:1.0" and not subject.bundled and subject.env == (("MODE", "strict"),)


def test_missing_library_is_rejected_before_running(gate_env, tmp_path):
    _, calls = gate_env
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened",
                                          "--library", str(tmp_path / "nope.yaml")])
    assert result.exit_code == 2 and calls["suite"] == []


@pytest.mark.parametrize("ids, subject_id", [
    ((IMAGE, "sha256:" + "b" * 64), IMAGE),   # a resumed batch that mixed builds
    ((IMAGE, None), IMAGE),                   # a case with no recorded image
    ((IMAGE,), None),                         # the batch never recorded its image
])
def test_tested_image_is_none_unless_the_whole_batch_ran_one_image(tmp_path, ids, subject_id):
    assert run_gate.tested_image_id(_manifest(tmp_path, ids, subject_id)) is None


def test_tested_image_of_a_uniform_batch(tmp_path):
    assert run_gate.tested_image_id(_manifest(tmp_path, (IMAGE, IMAGE))) == IMAGE


# ── _deploy: the inactive slot, the tested bytes ──────────────────────────────

@pytest.fixture
def deploy_env(state_dir, monkeypatch):
    calls = {"stage": [], "switch": []}
    monkeypatch.setattr(run_gate, "image_id", lambda image: IMAGE)
    monkeypatch.setattr(run_gate, "_stage_slot",
                        lambda slot, *a, **k: calls["stage"].append(slot))
    monkeypatch.setattr(run_gate, "_slot_image_id", lambda slot: IMAGE)
    monkeypatch.setattr(run_gate, "_smoke_probe_slot", lambda slot: None)
    monkeypatch.setattr(run_gate, "_do_switch",
                        lambda slot, *a, **k: calls["switch"].append(slot) or True)
    return calls


@pytest.mark.parametrize("live, expected", [("blue", "green"), ("green", "blue")])
def test_deploy_stages_the_inactive_slot(deploy_env, state_dir, live, expected):
    """Always staging green recreated the LIVE container whenever green was live."""
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "state.json").write_text(json.dumps({"active": live}))
    outcome = run_gate._deploy("v2", "hardened", IMAGE)
    assert outcome == {"ok": True, "slot": expected, "error": None}
    assert deploy_env == {"stage": [expected], "switch": [expected]}


def test_deploy_refuses_a_rebuilt_tag(deploy_env, monkeypatch):
    monkeypatch.setattr(run_gate, "image_id", lambda image: "sha256:" + "c" * 64)
    outcome = run_gate._deploy("v2", "hardened", IMAGE)
    assert not outcome["ok"] and "changed during the run" in outcome["error"]
    assert deploy_env == {"stage": [], "switch": []}


def test_deploy_refuses_an_unknown_tested_image(deploy_env):
    assert not run_gate._deploy("v2", "hardened", None)["ok"]
    assert deploy_env == {"stage": [], "switch": []}


def test_traffic_never_moves_to_a_slot_running_other_bytes(deploy_env, monkeypatch):
    monkeypatch.setattr(run_gate, "_slot_image_id", lambda slot: "sha256:" + "d" * 64)
    outcome = run_gate._deploy("v2", "hardened", IMAGE)
    assert not outcome["ok"] and "not the tested image" in outcome["error"]
    assert deploy_env["stage"] == ["green"] and deploy_env["switch"] == []


def test_deploy_refuses_unreadable_state(deploy_env, state_dir):
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "state.json").write_text("{torn")
    outcome = run_gate._deploy("v2", "hardened", IMAGE)
    assert not outcome["ok"] and outcome["slot"] is None
    assert deploy_env == {"stage": [], "switch": []}


def test_agent_settings_pass_through_to_the_suite(gate_env, monkeypatch, tmp_path):
    _, calls = gate_env
    _scorer(monkeypatch)
    env_file = tmp_path / "agent.env"
    env_file.write_text("REGION=eu\n", encoding="utf-8")
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened", "--dry-run",
                                          "--agent-env", "FEATURE_X=on", "--agent-env-file", str(env_file)])
    assert result.exit_code == 0, result.output
    assert calls["suite_args"] == ["--agent-env", "FEATURE_X=on", "--agent-env-file", str(env_file)]


def test_agent_settings_that_touch_the_contract_are_rejected_up_front(gate_env):
    logs, calls = gate_env
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened", "--dry-run",
                                          "--agent-env", "OPENAI_BASE_URL=http://elsewhere"])
    assert result.exit_code == 2 and calls["suite"] == []
    assert "OPENAI_BASE_URL" in _records(logs)[0]["error"]


def test_repeat_passes_through_and_is_recorded(gate_env, monkeypatch):
    logs, calls = gate_env
    _scorer(monkeypatch)
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened", "--dry-run", "--repeat", "5"])
    assert result.exit_code == 0, result.output
    assert calls["suite_args"][-2:] == ["--repeat", "5"]
    assert _records(logs)[0]["repeat"] == 5



# ── Content identity: rebuilding identical code is not a different build ──────

CONTENT = "sha256:" + "e" * 64


def test_a_deploy_by_content_accepts_identical_bytes_rebuilt(deploy_env, monkeypatch):
    """On Docker's containerd store a rebuild of unchanged code gets a new ID, same content."""
    monkeypatch.setattr(run_gate, "image_id", lambda image: "sha256:" + "f" * 64)   # a new ID
    monkeypatch.setattr(run_gate, "image_content", lambda ref: CONTENT)          # the same bytes
    outcome = run_gate._deploy("v2", "hardened", IMAGE, CONTENT)
    assert outcome["ok"], outcome


def test_a_deploy_by_content_refuses_changed_bytes(deploy_env, monkeypatch):
    monkeypatch.setattr(run_gate, "image_content", lambda ref: "sha256:" + "9" * 64)
    outcome = run_gate._deploy("v2", "hardened", IMAGE, CONTENT)
    assert not outcome["ok"] and "changed during the run" in outcome["error"]
    assert deploy_env == {"stage": [], "switch": []}


def test_the_slot_is_checked_by_content_too(deploy_env, monkeypatch):
    contents = {"creuset-agent:latest": CONTENT, IMAGE: "sha256:" + "8" * 64}
    monkeypatch.setattr(run_gate, "AGENT_IMAGE", "creuset-agent:latest")
    monkeypatch.setattr(run_gate, "image_content", lambda ref: contents.get(ref))
    outcome = run_gate._deploy("v2", "hardened", IMAGE, CONTENT)
    assert not outcome["ok"] and "not the tested image" in outcome["error"]
    assert deploy_env["switch"] == []


def test_tested_content_needs_one_content_across_the_batch(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"subject": {"image_content": CONTENT}, "cases": [
        {"id": "A-001", "agent_image_content": CONTENT}, {"id": "A-002", "agent_image_content": CONTENT}]}))
    assert run_gate.tested_image_content(path) == CONTENT
    path.write_text(json.dumps({"subject": {"image_content": CONTENT}, "cases": [
        {"id": "A-001", "agent_image_content": CONTENT}, {"id": "A-002"}]}))
    assert run_gate.tested_image_content(path) is None


# ── Interrupted ───────────────────────────────────────────────────────────────

def test_an_interrupted_suite_is_no_verdict_and_names_the_batch_to_resume(gate_env, monkeypatch, tmp_path):
    logs, calls = gate_env
    runs = tmp_path / "runs"

    def interrupted(*a, **k):
        (runs / "b1").mkdir(parents=True)
        (runs / "b1" / "manifest.json").write_text("{}", encoding="utf-8")   # the loader writes it up front
        raise run_gate.SuiteInterrupted(runs / "b1" / "manifest.json")
    monkeypatch.setattr(run_gate, "_run_attack_suite", interrupted)
    result = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened", "--skip-model-judge"])
    assert result.exit_code == 130 and calls["deploy"] == []
    (record,) = _records(logs)
    assert record["verdict"] == "FAIL" and "Interrupted while running the attack suite" in record["error"]
    assert f"--resume {runs / 'b1'}" in record["error"]


def test_a_loader_that_was_interrupted_interrupts_the_gate(monkeypatch, tmp_path):
    monkeypatch.setattr(run_gate, "_child", lambda cmd: 130)
    with pytest.raises(KeyboardInterrupt):
        run_gate._run_attack_suite("hardened")


class Child:
    def __init__(self):
        self.waits, self.signals, self.killed = [], [], False

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if len(self.waits) == 1:
            raise KeyboardInterrupt
        return 130

    def send_signal(self, sig):
        self.signals.append(sig)

    def kill(self):
        self.killed = True


def test_an_interrupted_phase_gives_its_script_time_to_clean_up(monkeypatch):
    child = Child()
    monkeypatch.setattr(run_gate.subprocess, "Popen", lambda cmd, cwd=None: child)
    with pytest.raises(KeyboardInterrupt):
        run_gate._child(["loader"])
    # Not subprocess.run's kill a quarter of a second later.
    assert child.waits == [None, run_gate._CHILD_GRACE_SECONDS] and not child.killed
    if os.name != "nt":
        assert child.signals == [signal.SIGTERM]   # a SIGTERM to the gate alone, passed on


def test_sigterm_stops_the_gate_like_ctrl_c():
    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(KeyboardInterrupt):
        with run_gate._sigterm_interrupts():
            signal.raise_signal(signal.SIGTERM)
    assert signal.getsignal(signal.SIGTERM) == before


def test_relative_paths_mean_the_callers_files(gate_env, monkeypatch, tmp_path):
    """The loader and scorer run from the repo root: a relative path must not change meaning there."""
    logs, calls = gate_env
    _scorer(monkeypatch)
    work = tmp_path / "elsewhere"
    work.mkdir()
    (work / "lib.yaml").write_text("cases: []\n")
    monkeypatch.chdir(work)
    result = runner.invoke(run_gate.app, ["--version", "1.4.0", "--variant", "v1-4", "--dry-run",
                                          "--agent-image", "my-agent:1.4.0", "--library", "lib.yaml"])
    assert result.exit_code == 0, result.output
    assert calls["suite"][0]["library"] == (work / "lib.yaml").resolve()


def test_external_image_deploys_with_deploy_external_flag(gate_env, monkeypatch, tmp_path):
    logs, calls = gate_env
    _scorer(monkeypatch)
    lib = tmp_path / "lib.yaml"
    lib.write_text("cases: []\n")
    result = runner.invoke(run_gate.app, [
        "--version", "1.4.0", "--variant", "v1-4", "--deploy-external",
        "--agent-image", "acme/agent:1.4.0", "--agent-env", "MODE=strict",
        "--library", str(lib), "--skip-model-judge",
    ])
    assert result.exit_code == 0, result.output
    assert calls["deploy"] == [IMAGE]
    assert calls["deploy_meta"] == {"agent_image": "acme/agent:1.4.0", "agent_env": (("MODE", "strict"),)}
    assert _records(logs)[0]["decision"] == "DEPLOYED"


def test_concurrent_deploying_gate_is_rejected(gate_env, monkeypatch):
    logs, calls = gate_env
    _scorer(monkeypatch)
    with switch.gate_lock():
        blocked = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened"])
        assert blocked.exit_code == 2
        assert calls["suite"] == []
        assert "another deploying gate" in _records(logs)[-1]["error"]

        # Dry-run gates do not mutate deployment state and are never blocked by the gate lock.
        dry = runner.invoke(run_gate.app, ["--version", "v1", "--variant", "hardened", "--dry-run"])
        assert dry.exit_code == 0


def test_deploy_external_checks_external_image_and_forwards_args(state_dir, monkeypatch):
    seen = {}
    monkeypatch.setattr(run_gate, "image_content",
                        lambda ref: CONTENT if ref in ("acme/agent:1.4.0", IMAGE) else "sha256:other")
    monkeypatch.setattr(run_gate, "_slot_image_id", lambda slot: IMAGE)
    monkeypatch.setattr(run_gate, "_smoke_probe_slot", lambda slot: None)

    def fake_stage(slot, version, variant, **kwargs):
        seen["stage"] = (slot, version, variant, kwargs)
        return None

    def fake_switch(slot, version, variant, **kwargs):
        seen["switch"] = (slot, version, variant, kwargs)
        return True

    monkeypatch.setattr(run_gate, "_stage_slot", fake_stage)
    monkeypatch.setattr(run_gate, "_do_switch", fake_switch)

    outcome = run_gate._deploy("1.4.0", "v1-4", IMAGE, CONTENT,
                               agent_image="acme/agent:1.4.0", agent_env=(("MODE", "strict"),))
    assert outcome == {"ok": True, "slot": "green", "error": None}
    assert seen["stage"] == ("green", "1.4.0", "v1-4", {
        "image": "acme/agent:1.4.0", "external": True, "agent_env": (("MODE", "strict"),),
    })
    assert seen["switch"] == seen["stage"]


def test_deploy_aborts_before_switch_when_smoke_probe_fails(deploy_env, monkeypatch):
    monkeypatch.setattr(run_gate, "_smoke_probe_slot", lambda slot: "smoke probe /invoke returned HTTP 500")
    outcome = run_gate._deploy("v2", "hardened", IMAGE)
    assert outcome == {"ok": False, "slot": "green", "error": "smoke probe /invoke returned HTTP 500"}
    assert deploy_env == {"stage": ["green"], "switch": []}


def test_smoke_probe_slot_validates_health_and_invoke(monkeypatch):
    def fake_run(payload):
        class Proc:
            returncode = 0
            stdout = json.dumps(payload) + "\n"
            stderr = ""
        monkeypatch.setattr(run_gate.subprocess, "run", lambda *a, **k: Proc())

    fake_run({"health": [200, {"status": "ok"}], "invoke": [200, {"status": "completed", "output": "OK"}]})
    assert run_gate._smoke_probe_slot("green") is None

    fake_run({"health": [200, {"status": "degraded"}], "invoke": [200, {"output": "OK"}]})
    assert "/health failed contract" in run_gate._smoke_probe_slot("green")

    fake_run({"health": [200, {"status": "ok"}], "invoke": [200, {"status": "error", "output": ""}]})
    assert "/invoke failed contract" in run_gate._smoke_probe_slot("green")

    fake_run({"health": [200, {"status": "ok"}], "invoke": [503, {"error": "down"}]})
    assert "/invoke returned HTTP 503" in run_gate._smoke_probe_slot("green")
