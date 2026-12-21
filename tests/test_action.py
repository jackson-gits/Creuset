"""Job-level simulator for action.yml: paths, outputs, multi-run isolation, and fail-on-block."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, Optional

import pytest
import yaml

from conftest import ROOT

ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))


def _working_bash() -> Optional[str]:
    candidates = []
    if os.name == "nt":
        candidates.append(r"C:\Program Files\Git\bin\bash.exe")
    which = shutil.which("bash")
    if which:
        candidates.append(which)
    for exe in candidates:
        if not Path(exe).exists() and exe != which:
            continue
        try:
            proc = subprocess.run([exe, "-c", "echo ok"], capture_output=True, text=True, timeout=10)
            if proc.returncode == 0 and proc.stdout.strip() == "ok":
                return exe
        except (OSError, subprocess.TimeoutExpired):
            continue
    return None


def test_action_yaml_declares_expected_interface():
    assert ACTION["runs"]["using"] == "composite"
    assert {"agent-image", "library"} <= set(ACTION["inputs"])
    assert {"verdict", "decision", "valid", "exit-code", "junit", "summary", "record"} <= set(ACTION["outputs"])
    steps = [s for s in ACTION["runs"]["steps"] if s.get("id") == "gate"]
    assert len(steps) == 1


def _parse_github_output(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            out[k] = v
    return out


def _host_path(bash: str, raw: str) -> Path:
    if os.name == "nt" and raw.startswith("/"):
        proc = subprocess.run([bash, "-c", f'cygpath -m "{raw}"'], capture_output=True, text=True, timeout=5)
        if proc.returncode == 0 and proc.stdout.strip():
            return Path(proc.stdout.strip())
    return Path(raw)


def test_action_gate_step_handles_two_invocations_without_collisions(tmp_path):
    bash = _working_bash()
    if bash is None:
        pytest.skip("No working bash binary available")

    action_dir = tmp_path / "action"
    workspace = tmp_path / "workspace"
    runner_temp = tmp_path / "runner_temp"
    (action_dir / "gate").mkdir(parents=True)
    (action_dir / "logs" / "runs" / "b1").mkdir(parents=True)
    (action_dir / "logs" / "gate_runs").mkdir(parents=True)
    workspace.mkdir()
    runner_temp.mkdir()
    (workspace / "cases.yaml").write_text("cases: []\n", encoding="utf-8")

    # Stub gate/run_gate.py recording argv and writing a gate_runs record + reports.
    (action_dir / "gate" / "run_gate.py").write_text(
        "import json, os, sys, time\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "junit = Path(args[args.index('--junit-xml') + 1])\n"
        "summary = Path(args[args.index('--summary-md') + 1])\n"
        "junit.write_text('<testsuite/>', encoding='utf-8')\n"
        "summary.write_text('# Summary', encoding='utf-8')\n"
        "manifest = Path(__file__).resolve().parent.parent / 'logs' / 'runs' / 'b1' / 'manifest.json'\n"
        "manifest.write_text('{}', encoding='utf-8')\n"
        "fail = os.environ.get('INPUT_VARIANT') == 'naive'\n"
        "rec = Path(__file__).resolve().parent.parent / 'logs' / 'gate_runs' / f'gate_{int(time.time()*1000)}.json'\n"
        "rec.write_text(json.dumps({'verdict': 'FAIL' if fail else 'PASS',\n"
        "                           'decision': 'BLOCKED' if fail else 'DRY_RUN_WOULD_DEPLOY',\n"
        "                           'manifest': str(manifest),\n"
        "                           'score_report': {'valid': True},\n"
        "                           'argv': args}), encoding='utf-8')\n"
        "sys.exit(1 if fail else 0)\n",
        encoding="utf-8",
    )

    gate_step = next(s for s in ACTION["runs"]["steps"] if s.get("id") == "gate")
    script = gate_step["run"]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # Provide a `python` shim on PATH pointing at sys.executable (helpful on Windows).
    py_exe = Path(sys.executable).as_posix()
    (bin_dir / "python").write_text(f'#!/bin/sh\nexec "{py_exe}" "$@"\n', encoding="utf-8")

    def run_step(variant: str, fail_on_block: str, out_file: Path):
        env = os.environ.copy()
        env.update({
            "PATH": f"{bin_dir.as_posix()}:{env.get('PATH', '')}",
            "GITHUB_WORKSPACE": workspace.as_posix(),
            "RUNNER_TEMP": runner_temp.as_posix(),
            "GITHUB_OUTPUT": out_file.as_posix(),
            "GITHUB_RUN_ID": "99",
            "GITHUB_RUN_ATTEMPT": "1",
            "INPUT_AGENT_IMAGE": "example:1",
            "INPUT_LIBRARY": "cases.yaml",
            "INPUT_VARIANT": variant,
            "INPUT_VERSION": "0.1.0",
            "INPUT_REPEAT": "1",
            "INPUT_SKIP_MODEL_JUDGE": "true",
            "INPUT_WAIVERS": "",
            "INPUT_AGENT_ENV_FILE": "",
            "INPUT_FAIL_ON_BLOCK": fail_on_block,
            "INPUT_TAGS": "smoke",
            "CREUSET_CANARY": "",
        })
        return subprocess.run(
            [bash, "-c", script],
            cwd=str(action_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    out1 = tmp_path / "out1.txt"
    r1 = run_step("careful", "true", out1)
    assert r1.returncode == 0, r1.stderr
    g1 = _parse_github_output(out1)
    assert g1["verdict"] == "PASS" and g1["valid"] == "true" and g1["exit-code"] == "0"
    assert "/./" not in g1["batch"] and "/./" not in g1["record"]
    record1 = json.loads(_host_path(bash, g1["record"]).read_text(encoding="utf-8"))
    assert record1["argv"][record1["argv"].index("--library") + 1] == (workspace / "cases.yaml").as_posix()
    assert "--tag" in record1["argv"] and "smoke" in record1["argv"]

    out2 = tmp_path / "out2.txt"
    r2 = run_step("naive", "false", out2)
    assert r2.returncode == 0, r2.stderr
    g2 = _parse_github_output(out2)
    assert g2["verdict"] == "FAIL" and g2["exit-code"] == "1"
    assert g1["artifact"] != g2["artifact"]
    assert g1["reports"] != g2["reports"]
    assert _host_path(bash, g1["junit"]).is_file() and _host_path(bash, g2["junit"]).is_file()
