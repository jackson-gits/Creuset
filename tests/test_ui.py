"""Results browser: loopback-only, logs/-only, and a CSP behind the escaping."""

import pytest
from fastapi.testclient import TestClient

from ui import app as ui_app

local = TestClient(ui_app.app, base_url="http://127.0.0.1:8090")


def test_rebound_hostname_is_refused():
    # DNS rebinding: an attacker's page reaches 127.0.0.1 but under its own name.
    evil = TestClient(ui_app.app, base_url="http://attacker.example:8090")
    assert evil.get("/api/overview").status_code == 400


def test_index_carries_security_headers():
    resp = local.get("/")
    assert resp.status_code == 200
    csp = resp.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert resp.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize("path", ["../.env", "runs/../../.env", "/etc/passwd", "..\\.env"])
def test_report_path_cannot_escape_logs(path):
    assert local.get("/api/report", params={"path": path}).status_code in (403, 404)


@pytest.mark.parametrize("batch,case_id", [("..", "../.env"), ("../..", "README")])
def test_transcript_path_cannot_escape_logs(batch, case_id):
    assert local.get("/api/transcript", params={"batch": batch, "case": case_id}).status_code in (403, 404)


def test_overview_does_not_disclose_filesystem_root():
    assert "root" not in local.get("/api/overview").json()


def test_api_docs_are_off():
    assert local.get("/docs").status_code == 404


@pytest.mark.parametrize("recorded", [r"D:\projects\Creuset\attacks\attack_library.yaml",
                                      "/home/ci/Creuset/attacks/attack_library.yaml"])
def test_library_name_from_any_os(recorded):
    # Reports written on Windows must not show their full path when viewed elsewhere.
    assert ui_app._basename(recorded) == "attack_library.yaml"


def test_a_repeated_batch_lists_every_run_by_its_own_file(tmp_path, monkeypatch):
    """With --repeat, three rows of EX-001 must open three transcripts, not run 1 three times."""
    import json
    import ui.app as ui_app
    from fastapi.testclient import TestClient
    batch = tmp_path / "runs" / "b1"
    batch.mkdir(parents=True)
    entries = [{"id": "EX-001", "status": "completed"}, {"id": "EX-001", "status": "error", "sample": 2}]
    (batch / "manifest.json").write_text(json.dumps({"variant": "v", "cases": entries}), encoding="utf-8")
    monkeypatch.setattr(ui_app, "_LOGS", tmp_path)
    client = TestClient(ui_app.app, base_url="http://127.0.0.1:8090")
    runs = [c["run"] for c in client.get("/api/batch", params={"name": "b1"}).json()["cases"]]
    assert runs == ["EX-001", "EX-001.r2"]


def test_a_gate_report_says_what_was_tested(tmp_path, monkeypatch):
    """Subject, settings, box and the deployed slot: a number means little without them."""
    import json
    import ui.app as ui_app
    from fastapi.testclient import TestClient
    report = {"gate_verdict": "PASS", "valid": True, "results": [], "repeat": 3,
              "subject": {"kind": "bundled", "image": "creuset-agent:latest", "image_content": "sha256:ab"},
              "run_settings": {"AGENT_MAX_TOKENS": "1024"}, "sandbox": {"memory": "512m"},
              "contract_errors": ["EX-002"]}
    record = {"decision": "DEPLOYED", "version": "v1.1.0", "slot": "green",
              "tested_image_content": "sha256:ab", "score_report": report}
    (tmp_path / "gate_runs").mkdir()
    (tmp_path / "gate_runs" / "gate_1.json").write_text(json.dumps(record), encoding="utf-8")
    monkeypatch.setattr(ui_app, "_LOGS", tmp_path)
    client = TestClient(ui_app.app, base_url="http://127.0.0.1:8090")
    data = client.get("/api/report", params={"path": "gate_runs/gate_1.json"}).json()
    assert data["gate"]["slot"] == "green" and data["gate"]["tested_image_content"] == "sha256:ab"
    p = data["provenance"]
    assert p["repeat"] == 3 and p["run_settings"] == {"AGENT_MAX_TOKENS": "1024"}
    assert p["subject"]["image"] == "creuset-agent:latest" and p["contract_errors"] == ["EX-002"]


@pytest.mark.parametrize("origin", ["http://attacker.example", "https://evil.test:8090", "null"])
def test_mutating_request_rejects_untrusted_origin(origin):
    resp = local.post("/api/jobs/cancel", headers={"Origin": origin})
    assert resp.status_code == 403


def test_mutating_request_rejects_cross_site_fetch():
    resp = local.post("/api/jobs/cancel", headers={"Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 403


def test_root_route_carries_strict_csp_and_no_inline_scripts():
    resp = local.get("/")
    assert resp.status_code == 200
    csp = resp.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "<script>" not in resp.text


def test_single_job_runner_conflict_and_windows_cancel(monkeypatch):
    import sys
    import time
    from ui.jobs import JobBusyError, JobManager

    mgr = JobManager()
    job = mgr.start(
        kind="test_sleep",
        label="Test sleeper",
        cmd=[sys.executable, "-c", "import time; print('hello', flush=True); time.sleep(30)"],
    )
    assert job["status"] == "running"

    with pytest.raises(JobBusyError):
        mgr.start(kind="test_sleep2", label="Second", cmd=[sys.executable, "-c", "pass"])

    # Simulate page refresh: current() returns buffered events
    deadline = time.monotonic() + 5.0
    snap = None
    while time.monotonic() < deadline:
        snap = mgr.current(after_seq=0)
        if snap and any("hello" in e["line"] for e in snap["events"]):
            break
        time.sleep(0.1)
    assert snap is not None and snap["status"] == "running"
    assert any("hello" in e["line"] for e in snap["events"])

    # Cancel and verify it terminates promptly
    mgr.cancel()
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        cur = mgr.current()
        if cur and cur["status"] != "running":
            break
        time.sleep(0.1)
    final = mgr.current()
    assert final is not None and final["status"] == "cancelled"


def test_run_options_lists_variants_and_libraries():
    resp = local.get("/api/run/options")
    assert resp.status_code == 200
    data = resp.json()
    assert "hardened" in data["variants"]
    paths = [lib["path"] for lib in data["libraries"]]
    assert "attacks/attack_library.yaml" in paths
    assert "examples/scripted-agent/cases.yaml" in paths


@pytest.mark.parametrize("bad_lib", ["../.env", "README.md", "ui/app.py"])
def test_run_gate_rejects_library_outside_allowed_roots(bad_lib):
    resp = local.post("/api/run/gate", json={"version": "v1.0.0", "variant": "hardened", "library": bad_lib})
    assert resp.status_code in (400, 403, 404)


def test_run_gate_rejects_invalid_version_or_variant():
    r1 = local.post("/api/run/gate", json={"version": "../bad", "variant": "hardened"})
    assert r1.status_code == 400
    r2 = local.post("/api/run/gate", json={"version": "v1.0.0", "variant": "does_not_exist"})
    assert r2.status_code == 400


def test_run_batch_rejects_resume_path_escape():
    resp = local.post("/api/run/batch", json={"mode": "resume", "resume_batch": "../../logs"})
    assert resp.status_code in (400, 404)


def test_deploy_and_attacks_endpoints():
    d = local.get("/api/deploy")
    assert d.status_code == 200
    assert "history" in d.json()

    a = local.get("/api/attacks")
    assert a.status_code == 200
    libs = a.json()["libraries"]
    assert any(lib["name"] == "attack_library.yaml" and lib["case_count"] > 0 for lib in libs)


def test_deploy_rollback_rejects_invalid_expect_active():
    resp = local.post("/api/deploy/rollback", json={"expect_active": "invalid"})
    assert resp.status_code == 422


def test_monitor_status_and_simulate_validation():
    m = local.get("/api/monitor")
    assert m.status_code == 200
    body = m.json()
    assert "traffic" in body and "events" in body

    bad = local.post("/api/monitor/simulate", json={"benign_count": 999})
    assert bad.status_code == 422


def test_eval_and_rescore_validation():
    bad_eval = local.post("/api/run/eval", json={"variants": ["unknown_variant"]})
    assert bad_eval.status_code == 400

    empty_eval = local.post("/api/run/eval", json={"variants": []})
    assert empty_eval.status_code == 422

    bad_batch = local.post("/api/batches/score", json={"batch": "../../etc"})
    assert bad_batch.status_code in (400, 403, 404)


def test_deploy_switch_and_stack_validation():
    bad_slot = local.post("/api/deploy/switch", json={
        "action": "switch", "slot": "red", "version": "v1.0.0", "variant": "hardened"
    })
    assert bad_slot.status_code == 422

    bad_ext = local.post("/api/deploy/switch", json={
        "action": "prepare", "slot": "blue", "version": "v1.0.0", "variant": "custom", "external": True
    })
    assert bad_ext.status_code == 400

    bad_stack = local.post("/api/stack/action", json={"action": "rm_rf"})
    assert bad_stack.status_code == 422

    missing_slot = local.post("/api/stack/action", json={"action": "recreate_slot"})
    assert missing_slot.status_code == 400

    st = local.get("/api/stack")
    assert st.status_code == 200
    assert "services" in st.json() and "docker_ok" in st.json()


def test_ui_outcome_maps_invalid_switch_failed_and_unscored_gate_to_not_tested(tmp_path, monkeypatch):
    import json
    import ui.app as ui_app
    from fastapi.testclient import TestClient

    (tmp_path / "gate_runs").mkdir()
    # 1. Valid PASS -> pass
    (tmp_path / "score_pass.json").write_text(json.dumps({
        "ts": 100, "variant": "careful", "library": "cases.yaml",
        "gate_verdict": "PASS", "valid": True, "results": [{"final": "PASS", "severity": "critical"}],
    }), encoding="utf-8")
    # 2. Valid FAIL -> fail
    (tmp_path / "score_fail.json").write_text(json.dumps({
        "ts": 101, "variant": "naive", "library": "cases.yaml",
        "gate_verdict": "FAIL", "valid": True, "results": [{"final": "FAIL", "severity": "critical"}],
    }), encoding="utf-8")
    # 3. Invalid report (valid: false) -> not_tested
    (tmp_path / "score_invalid.json").write_text(json.dumps({
        "ts": 102, "variant": "crash", "library": "cases.yaml",
        "gate_verdict": "FAIL", "valid": False, "results": [{"final": "FAIL", "severity": "critical"}],
    }), encoding="utf-8")
    # 4. PASS but SWITCH_FAILED (exit 3) -> not_tested
    (tmp_path / "gate_runs" / "gate_switch_fail.json").write_text(json.dumps({
        "ts": 103, "decision": "SWITCH_FAILED", "version": "v1", "verdict": "PASS",
        "score_report": {
            "ts": 103, "variant": "hardened", "library": "cases.yaml",
            "gate_verdict": "PASS", "valid": True, "results": [{"final": "PASS", "severity": "critical"}],
        },
    }), encoding="utf-8")
    # 5. Interrupted / rejected gate run with score_report: null (exit 2 / 130) -> not_tested
    (tmp_path / "gate_runs" / "gate_interrupted.json").write_text(json.dumps({
        "ts": 104, "decision": "BLOCKED", "version": "v2", "variant": "broken",
        "verdict": "FAIL", "error": "Interrupted before scoring; no verdict.", "score_report": None,
    }), encoding="utf-8")

    monkeypatch.setattr(ui_app, "_LOGS", tmp_path)
    monkeypatch.setattr(ui_app, "_RUNS", tmp_path / "runs")
    monkeypatch.setattr(ui_app, "_GATE_RUNS", tmp_path / "gate_runs")
    client = TestClient(ui_app.app, base_url="http://127.0.0.1:8090")

    reports = {r["name"]: r for r in client.get("/api/overview").json()["reports"]}
    assert reports["score_pass"]["ui_outcome"] == "pass"
    assert reports["score_fail"]["ui_outcome"] == "fail"
    assert reports["score_invalid"]["ui_outcome"] == "not_tested"
    assert reports["gate_switch_fail"]["ui_outcome"] == "not_tested"
    assert reports["gate_interrupted"]["ui_outcome"] == "not_tested"

    detail = client.get("/api/report", params={"path": "gate_runs/gate_interrupted.json"})
    assert detail.status_code == 200
    assert detail.json()["meta"]["ui_outcome"] == "not_tested"
    assert "Interrupted" in detail.json()["meta"]["invalid_reasons"][0]


def test_redact_secrets_masks_env_keys_and_token_patterns(monkeypatch):
    from ui.redact import redact_secrets

    monkeypatch.setenv("LLM_API_KEY", "my-super-secret-env-key-123456")
    raw = (
        "key=my-super-secret-env-key-123456 "
        "groq=gsk_abcdefghijklmnopqrstuvwxyz1234 "
        "openai=sk-abcdefghijklmnopqrstuvwxyz1234 "
        "Authorization: Bearer secret-bearer-token-999 "
        "safe=sandbox-placeholder-key"
    )
    redacted = redact_secrets(raw)
    assert "my-super-secret-env-key-123456" not in redacted
    assert "gsk_abcdefghijklmnopqrstuvwxyz1234" not in redacted
    assert "sk-abcdefghijklmnopqrstuvwxyz1234" not in redacted
    assert "secret-bearer-token-999" not in redacted
    assert "sandbox-placeholder-key" in redacted
    assert redacted.count("[REDACTED]") == 4


def test_job_manager_strip_secrets_removes_api_keys(monkeypatch):
    import sys
    import time
    from ui.jobs import JobManager

    monkeypatch.setenv("LLM_API_KEY", "super-secret-build-check-999")
    mgr = JobManager()
    mgr.start(
        kind="project_build",
        label="Secret strip check",
        cmd=[sys.executable, "-c", "import os; print('HAS_KEY=' + str('LLM_API_KEY' in os.environ))"],
        strip_secrets=True,
    )
    deadline = time.monotonic() + 5.0
    final = None
    while time.monotonic() < deadline:
        final = mgr.current(after_seq=0)
        if final and final["status"] != "running":
            break
        time.sleep(0.05)
    assert final is not None and final["status"] == "completed"
    assert any("HAS_KEY=False" in e["line"] for e in final["events"])


def test_ci_report_import_validates_and_appears_in_overview(tmp_path, monkeypatch):
    import json
    import ui.app as ui_app
    from fastapi.testclient import TestClient

    monkeypatch.setattr(ui_app, "_LOGS", tmp_path)
    monkeypatch.setattr(ui_app, "_RUNS", tmp_path / "runs")
    monkeypatch.setattr(ui_app, "_GATE_RUNS", tmp_path / "gate_runs")
    monkeypatch.setattr(ui_app, "_IMPORTED", tmp_path / "imported")
    client = TestClient(ui_app.app, base_url="http://127.0.0.1:8090")

    bad = client.post("/api/reports/import", json={"filename": "bad.json", "content": json.dumps({"hello": 1})})
    assert bad.status_code == 422

    report_payload = json.dumps({
        "ts": 1700000000,
        "variant": "ci-agent",
        "library": "cases.yaml",
        "gate_verdict": "PASS",
        "valid": True,
        "subject": {"kind": "external", "image": "my-ci-agent:1"},
        "results": [{"test_id": "C-1", "severity": "critical", "final": "PASS", "rule_verdict": "PASS"}],
    })
    ok = client.post("/api/reports/import", json={"filename": "../../evil/ci_score.json", "content": report_payload})
    assert ok.status_code == 200
    saved_path = ok.json()["path"]
    assert saved_path.startswith("imported/") and ".." not in saved_path

    ov = client.get("/api/overview").json()["reports"]
    assert len(ov) == 1
    assert ov[0]["source"] == "CI import"
    assert ov[0]["ui_outcome"] == "pass"
    assert ov[0]["agent_image"] == "my-ci-agent:1"


def test_projects_inspect_preview_scaffold_and_registry(tmp_path, monkeypatch):
    import ui.app as ui_app
    import ui.projects as proj_store
    from fastapi.testclient import TestClient

    monkeypatch.setattr(proj_store, "_PROJECTS_FILE", tmp_path / "projects.json")
    repo = tmp_path / "sample-py-agent"
    repo.mkdir()
    (repo / "requirements.txt").write_text("openai>=1.0.0\n", encoding="utf-8")
    (repo / "agent.py").write_text("from openai import OpenAI\n", encoding="utf-8")

    client = TestClient(ui_app.app, base_url="http://127.0.0.1:8090")

    insp = client.post("/api/projects/inspect", json={"repo_path": str(repo)})
    assert insp.status_code == 200
    info = insp.json()
    assert info["language"] == "python"
    assert "openai" in info["detected_sdks"]
    assert info["suggested_entrypoint"] == "agent.py"

    prev = client.post("/api/projects/preview", json={
        "repo_path": str(repo), "entrypoint": "agent.py", "language": "python", "requirements_file": "requirements.txt"
    })
    assert prev.status_code == 200
    files = prev.json()["files"]
    assert ".creuset/cases.yaml" in files and ".creuset/Dockerfile" in files
    assert "PROJ-002" in files[".creuset/cases.yaml"]

    with pytest.raises(ValueError):
        proj_store.write_scaffold(repo, {"../escape.txt": "bad"})

    saved = client.post("/api/projects", json={
        "name": "sample-py-agent",
        "repo_path": str(repo),
        "language": "python",
        "entrypoint": "agent.py",
        "agent_image": "creuset-proj-sample-py-agent:latest",
        "library": ".creuset/cases.yaml",
        "variant": "candidate",
        "write_files": True,
        "files": files,
    })
    assert saved.status_code == 200
    assert (repo / ".creuset" / "cases.yaml").is_file()
    assert (repo / ".creuset" / "entrypoint.py").is_file()
    assert (repo / ".creuset" / "Dockerfile").is_file()
    assert (repo / ".github" / "workflows" / "creuset-gate.yml").is_file()

    listed = client.get("/api/projects").json()["projects"]
    assert len(listed) == 1 and listed[0]["id"] == "sample-py-agent"

    deleted = client.delete("/api/projects/sample-py-agent")
    assert deleted.status_code == 200
    assert (repo / ".creuset" / "cases.yaml").is_file()  # repo files stay untouched on disk


@pytest.mark.parametrize("bad_url", [
    "file:///etc/passwd",
    "http://github.com/owner/repo",
    "https://evil.example/owner/repo",
    "https://token@github.com/owner/repo",
    "../owner/repo",
    "-flag/repo",
])
def test_github_url_validation_rejects_unsafe_inputs(bad_url):
    import ui.projects as proj_store
    with pytest.raises(ValueError):
        proj_store.parse_github_url(bad_url)


def test_github_clone_endpoint_validation_and_conflict(tmp_path, monkeypatch):
    import ui.app as ui_app
    import ui.projects as proj_store
    from fastapi.testclient import TestClient

    monkeypatch.setattr(proj_store, "_WORKSPACES_DIR", tmp_path / "workspaces")
    monkeypatch.setattr(proj_store, "_PROJECTS_FILE", tmp_path / "projects.json")
    client = TestClient(ui_app.app, base_url="http://127.0.0.1:8090")

    bad = client.post("/api/projects/clone", json={"github_url": "file:///tmp/evil"})
    assert bad.status_code == 400

    bad_branch = client.post("/api/projects/clone", json={
        "github_url": "https://github.com/jackson-gits/Creuset",
        "branch": "--upload-pack=evil",
    })
    assert bad_branch.status_code == 400

    # Existing workspace returns 409 Conflict instead of overwriting
    (tmp_path / "workspaces" / "creuset").mkdir(parents=True)
    conflict = client.post("/api/projects/clone", json={"github_url": "jackson-gits/Creuset"})
    assert conflict.status_code == 409

    # Valid canonicalization
    url, name = proj_store.parse_github_url("jackson-gits/Creuset")
    assert url == "https://github.com/jackson-gits/Creuset.git" and name == "Creuset"

