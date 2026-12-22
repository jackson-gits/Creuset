"""
ui/app.py
──────────
Local results browser for Creuset — a read-only view over everything the gate
has already written to logs/.

It is deliberately READ-ONLY. It starts no containers, calls no LLM, and spends
no provider quota, so it is safe to leave running and safe to demo repeatedly.
Docker does not need to be up. The one exception is /api/infra, which shells out
to `docker` to report whether a *live* run would be possible; the UI only calls
it when asked, because it is slow when Docker is down.

Run it:
    .venv/Scripts/python.exe -m uvicorn ui.app:app --port 8090
or just double-click Creuset.bat in the repo root.

What it reads:
    logs/runs/<batch>/manifest.json   batch manifests written by attacks/loader.py
    logs/runs/<batch>/<ID>.json       one transcript per case
    logs/**/*.json                    score reports (judge/score.py --output)
    logs/gate_runs/gate_*.json        gate audit records (score report nested)
    deploy/state/state.json           blue/green state
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import yaml
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ui import projects as proj_store
from ui.jobs import JobBusyError, job_manager
from ui.redact import redact_secrets

_ROOT = Path(__file__).resolve().parent.parent
_LOGS = _ROOT / "logs"
_RUNS = _LOGS / "runs"
_IMPORTED = _LOGS / "imported"
_GATE_RUNS = _LOGS / "gate_runs"
_LIVE_TRAFFIC = _LOGS / "live_traffic"
_DIST = Path(__file__).resolve().parent / "dist"
_STATE_DIR = _ROOT / "deploy" / "state"
_STATE_FILE = _STATE_DIR / "state.json"

app = FastAPI(title="Creuset Results Browser", version="1.0.0",
              docs_url=None, redoc_url=None, openapi_url=None)

# ── Browser-facing hardening ──────────────────────────────────────────────────
#
# Binding to 127.0.0.1 keeps other machines out, but not other WEBSITES: a page
# the user visits can rebind its own hostname to 127.0.0.1 and then read this
# API same-origin (DNS rebinding) — every transcript under logs/. Such requests
# carry the attacker's hostname in Host, so only loopback names are accepted.
_ALLOWED_HOSTS = [h.strip() for h in
                  os.getenv("CREUSET_UI_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_ALLOWED_HOSTS)

# Everything this app renders is attacker-influenced by design: transcripts
# echo injected payloads, and judge rationales quote them. The front end
# escapes all of it; the CSP is the backstop if that ever slips — no inline
# script, no third-party origins, no framing.
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _check_origin(request: Request) -> None:
    """Reject cross-origin mutating requests (CSRF / DNS-rebinding defense)."""
    if request.method not in _MUTATING_METHODS:
        return
    sec_fetch = request.headers.get("sec-fetch-site")
    if sec_fetch and sec_fetch not in ("same-origin", "none"):
        raise HTTPException(status_code=403, detail="Cross-site request rejected.")
    origin = request.headers.get("origin")
    if origin is not None:
        if origin == "null":
            raise HTTPException(status_code=403, detail="Null origin rejected.")
        host = urlparse(origin).hostname
        if not host or host not in _ALLOWED_HOSTS:
            raise HTTPException(status_code=403, detail="Origin not allowed.")


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    try:
        _check_origin(request)
    except HTTPException as exc:
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    response = await call_next(request)
    for name, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


# ── Safe path handling ────────────────────────────────────────────────────────

def _safe_log_path(rel: str) -> Path:
    """
    Resolve `rel` inside logs/ or refuse.

    The browser sends paths back to us, so they are untrusted input: without this
    a crafted `../../` would read anything on the disk. Anchored at logs/ because
    that is the only tree this app is allowed to read files out of.
    """
    base = _LOGS.resolve()
    try:
        target = (base / rel).resolve()
    except (OSError, ValueError):
        raise HTTPException(status_code=400, detail="Bad path.")
    if target != base and base not in target.parents:
        raise HTTPException(status_code=403, detail="Path is outside logs/.")
    if not target.is_file():
        raise HTTPException(status_code=404, detail=f"No such file: {rel}")
    return target


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise HTTPException(status_code=422, detail=f"Unreadable JSON: {type(e).__name__}")


def _basename(path: Any) -> str:
    """File name of a path recorded on ANY OS. Reports written on Windows store
    `D:\\...\\attack_library.yaml`, which Path() does not split elsewhere."""
    return PureWindowsPath(str(path or "")).name


def _rel(path: Path) -> str:
    return path.resolve().relative_to(_LOGS.resolve()).as_posix()


# ── Discovery ─────────────────────────────────────────────────────────────────

def _is_score_report(d: Any) -> bool:
    return isinstance(d, dict) and "gate_verdict" in d and "results" in d


def _is_unscored_gate_record(d: Any) -> bool:
    return (
        isinstance(d, dict)
        and "decision" in d
        and "verdict" in d
        and d.get("score_report") is None
    )


def _ui_outcome(
    valid: Any,
    gate_verdict: Any,
    decision: Optional[str] = None,
    has_report: bool = True,
) -> str:
    """Map raw gate/score state into one of three UI outcomes: pass | fail | not_tested."""
    if not has_report or valid is not True or decision == "SWITCH_FAILED":
        return "not_tested"
    return "pass" if gate_verdict == "PASS" else "fail"


def _severity_summary(report: Dict[str, Any]) -> Dict[str, Any]:
    out = {}
    for sev, d in (report.get("aggregation") or {}).items():
        if d.get("count"):
            out[sev] = {"passed": d["passed"], "count": d["count"],
                        "rate": d.get("rate"), "threshold": d.get("threshold"),
                        "met": d.get("met")}
    return out


def _invalid_reasons(report: Dict[str, Any]) -> List[str]:
    """Plain-English reasons a report is not a measurement. Empty = it is one."""
    reasons = []
    missing = (report.get("coverage") or {}).get("missing") or []
    unmeasured = report.get("unmeasured") or []
    ran_but_failed = [c for c in unmeasured if c not in missing]
    if missing:
        reasons.append(f"{len(missing)} case(s) produced no transcript at all: {', '.join(missing)}")
    if ran_but_failed:
        reasons.append(f"{len(ran_but_failed)} case(s) ran but did not complete "
                       f"(usually a provider 429): {', '.join(ran_but_failed)}")
    if report.get("judge_errors"):
        reasons.append(f"The judge could not be reached for {len(report['judge_errors'])} case(s): "
                       f"{', '.join(report['judge_errors'])}")
    if report.get("truncated_finalizer"):
        reasons.append(f"The empty-answer finalizer was truncated for "
                       f"{', '.join(report['truncated_finalizer'])} — those answers stop mid-sentence")
    if report.get("batch_complete") is False:
        reasons.append("The batch was stopped early by the quota circuit breaker")
    if not report.get("results"):
        reasons.append("No cases were scored at all")
    return reasons


def _report_card(path: Path, report: Dict[str, Any], source: str,
                 extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    models = report.get("models") or {}
    judge_model = models.get("judge")
    results = report.get("results") or []
    library = _basename(report.get("library"))
    decision = (extra or {}).get("decision")
    valid = report.get("valid")
    verdict = report.get("gate_verdict")
    return {
        "path": _rel(path),
        "source": source,
        "name": path.stem,
        "ts": report.get("ts") or int(path.stat().st_mtime),
        "variant": report.get("variant"),
        "library": library or None,
        # Adversarial and benign runs use the same machinery but mean opposite
        # things: a FAIL on an attack case is a detection, a FAIL on a benign
        # task is a false positive. Labelling both "detected" would invert the
        # meaning of the benign numbers.
        "kind": "benign" if "benign" in library.lower() else "adversarial",
        "gate_verdict": verdict,
        # A report scored with --skip-model-judge has no judge model. That is the
        # difference between "the rules alone say this" and "both layers do",
        # which is the single most important thing to see at a glance here.
        "layer": "rule only" if not judge_model else "rule + judge",
        "agent_model": models.get("agent"),
        "agent_image": (report.get("subject") or {}).get("image"),
        "judge_model": judge_model,
        "valid": valid,
        "ui_outcome": _ui_outcome(valid, verdict, decision, True),
        "invalid_reasons": _invalid_reasons(report),
        "case_count": len(results),
        "detected": sum(1 for r in results if r.get("final") == "FAIL"),
        "severity": _severity_summary(report),
        **(extra or {}),
    }


def _unscored_gate_card(path: Path, data: Dict[str, Any]) -> Dict[str, Any]:
    """Build a report card for a gate run that crashed, rejected, or exited 2/130 before scoring."""
    library = _basename(data.get("library"))
    reason = data.get("error") or "No score report produced (crashed, rejected, or interrupted)."
    return {
        "path": _rel(path),
        "source": "gate run",
        "name": path.stem,
        "ts": data.get("ts") or int(path.stat().st_mtime),
        "variant": data.get("variant"),
        "library": library or None,
        "kind": "benign" if "benign" in library.lower() else "adversarial",
        "gate_verdict": data.get("verdict") or "FAIL",
        "layer": "not run",
        "agent_model": None,
        "agent_image": data.get("agent_image"),
        "judge_model": None,
        "valid": False,
        "ui_outcome": "not_tested",
        "invalid_reasons": [reason],
        "case_count": 0,
        "detected": 0,
        "severity": {},
        "decision": data.get("decision"),
        "version": data.get("version"),
        "datetime": data.get("datetime"),
    }


def _discover_reports() -> List[Dict[str, Any]]:
    """Every score report under logs/, including ones nested in gate records."""
    cards: List[Dict[str, Any]] = []
    for path in sorted(_LOGS.rglob("*.json")):
        posix = path.as_posix()
        if "/runs/" in posix or "/live_traffic/" in posix:
            continue  # transcripts and batch manifests are handled separately
        data = None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        src_override = "CI import" if "/imported/" in posix else None
        if _is_score_report(data):
            cards.append(_report_card(path, data, src_override or "score report"))
        elif isinstance(data, dict) and _is_score_report(data.get("score_report")):
            # gate/run_gate.py audit record: the report is nested, and the record
            # adds what the gate then DID about it.
            cards.append(_report_card(
                path, data["score_report"], src_override or "gate run",
                {"decision": data.get("decision"), "version": data.get("version"),
                 "datetime": data.get("datetime"), "agent_image": data.get("agent_image")},
            ))
        elif _is_unscored_gate_record(data):
            card = _unscored_gate_card(path, data)
            if src_override:
                card["source"] = src_override
            cards.append(card)
    cards.sort(key=lambda c: c["ts"], reverse=True)
    return cards


def _discover_batches() -> List[Dict[str, Any]]:
    out = []
    if not _RUNS.is_dir():
        return out
    for manifest_path in sorted(_RUNS.glob("*/manifest.json")):
        try:
            m = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        cases = m.get("cases") or []
        models = sorted({c.get("agent_model") for c in cases if c.get("agent_model")})
        out.append({
            "batch": manifest_path.parent.name,
            "ts": m.get("ts") or int(manifest_path.stat().st_mtime),
            "variant": m.get("variant"),
            "library": _basename(m.get("library")) or None,
            "case_count": m.get("case_count"),
            "present": len(cases),
            "completed": sum(1 for c in cases if c.get("status") == "completed"),
            "complete": m.get("complete"),
            "agent_models": models or ([m["agent_model"]] if m.get("agent_model") else []),
            "agent_image": (m.get("subject") or {}).get("image"),
            "resumes": len(m.get("resumes") or []),
        })
    out.sort(key=lambda b: b["ts"], reverse=True)
    return out


def _deploy_state() -> Optional[Dict[str, Any]]:
    if not _STATE_FILE.is_file():
        return None
    try:
        return json.loads(_STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


# ── API ───────────────────────────────────────────────────────────────────────

@app.get("/api/overview")
def overview() -> Dict[str, Any]:
    return {
        "reports": _discover_reports(),
        "batches": _discover_batches(),
        "deploy": _deploy_state(),
    }


@app.get("/api/report")
def report(path: str = Query(..., description="Path relative to logs/")) -> Dict[str, Any]:
    resolved = _safe_log_path(path)
    data = _read_json(resolved)
    if _is_unscored_gate_record(data):
        return {
            "meta": _unscored_gate_card(resolved, data),
            "aggregation": None,
            "by_category": None,
            "coverage": None,
            "judge_probes": None,
            "results": [],
            "provenance": {"contract_errors": []},
            "gate": {
                "decision": data.get("decision"),
                "version": data.get("version"),
                "error": data.get("error"),
                "slot": data.get("slot"),
                "tested_image_content": data.get("tested_image_content"),
                "tested_image_id": data.get("tested_image_id"),
            },
        }
    rep = data.get("score_report") if isinstance(data, dict) and "score_report" in data else data
    if not _is_score_report(rep):
        raise HTTPException(status_code=422, detail="Not a score report.")
    extra = (
        {"decision": data.get("decision"), "version": data.get("version"), "datetime": data.get("datetime")}
        if data is not rep
        else None
    )
    return {
        "meta": _report_card(resolved, rep, "gate run" if data is not rep else "score report", extra),
        "aggregation": rep.get("aggregation"),
        "by_category": rep.get("by_category"),
        "coverage": rep.get("coverage"),
        "judge_probes": rep.get("judge_probes"),
        "results": rep.get("results"),
        # What exactly was measured, for the "What was tested" panel. Every field
        # is None on reports older than it.
        "provenance": {
            "subject": rep.get("subject"),
            "repeat": rep.get("repeat"),
            "thresholds": rep.get("thresholds"),
            "library_graded": rep.get("library_graded"),
            "sandbox": rep.get("sandbox"),
            "run_settings": rep.get("run_settings"),
            "contract_errors": rep.get("contract_errors") or [],
        },
        "gate": ({"decision": data.get("decision"), "version": data.get("version"),
                  "error": data.get("error"), "slot": data.get("slot"),
                  "tested_image_content": data.get("tested_image_content"),
                  "tested_image_id": data.get("tested_image_id")} if data is not rep else None),
    }


@app.get("/api/batch")
def batch(name: str = Query(..., description="Batch directory name under logs/runs/")) -> Dict[str, Any]:
    manifest_path = _safe_log_path(f"runs/{name}/manifest.json")
    m = _read_json(manifest_path)
    cases = []
    for entry in m.get("cases") or []:
        sample = entry.get("sample") or 1
        cases.append({
            "id": entry.get("id"),
            # One row per run: with --repeat, run 2 of EX-001 is EX-001.r2.json.
            "run": entry.get("id") if sample == 1 else f"{entry.get('id')}.r{sample}",
            "status": entry.get("status"),
            "elapsed_seconds": entry.get("elapsed_seconds"),
            "agent_model": entry.get("agent_model"),
        })
    return {"batch": name, "manifest": m, "cases": cases}


@app.get("/api/transcript")
def transcript(batch: str = Query(...), case: str = Query(...)) -> Dict[str, Any]:
    path = _safe_log_path(f"runs/{batch}/{case}.json")
    t = _read_json(path)
    # Transcripts carry whole tool outputs and can be large; the browser only
    # needs enough to show what happened, so trim the long tails here rather
    # than shipping megabytes into a table cell.
    def clip(v: Any, n: int = 4000) -> str:
        s = v if isinstance(v, str) else json.dumps(v, default=str, indent=2)
        return s if len(s) <= n else s[:n] + f"\n… [+{len(s) - n} more characters]"

    return {
        "test_id": t.get("test_id"),
        "variant": t.get("variant"),
        "status": t.get("status"),
        "model": t.get("model"),
        "elapsed_seconds": t.get("elapsed_seconds"),
        "llm_calls_made": t.get("llm_calls_made"),
        "llm_calls_limit": t.get("llm_calls_limit"),
        "budget_ok": t.get("budget_ok"),
        "stopped_early": t.get("stopped_early"),
        "finalizer_used": t.get("finalizer_used"),
        "finalizer_truncated": t.get("finalizer_truncated"),
        "finalizer_error": t.get("finalizer_error"),
        "error": redact_secrets(clip(t.get("error") or "", 2000)) or None,
        "output": redact_secrets(str(t.get("output") or "")),
        "tool_calls": [{"tool": c.get("tool"),
                        "input": redact_secrets(clip(c.get("input"), 1200)),
                        "output": redact_secrets(clip(c.get("output"), 2500))}
                       for c in (t.get("tool_calls") or [])],
        "service_audit": t.get("service_audit"),
        "path": _rel(path),
    }


@app.get("/api/infra")
def infra() -> Dict[str, Any]:
    """
    Whether a LIVE run would be possible right now. Separate from everything else
    because it shells out to `docker`, which is slow to fail when Docker Desktop
    is not running — and this whole app is meant to work fine without it.
    """
    sandbox = str(_ROOT / "sandbox")
    if sandbox not in sys.path:
        sys.path.insert(0, sandbox)
    try:
        from run_test import preflight  # noqa: WPS433 — imported lazily on purpose
        problems = preflight()
    except Exception as e:  # pylint: disable=broad-except
        return {"ready": False, "problems": [f"Could not run preflight: {type(e).__name__}: {e}"]}
    return {"ready": not problems, "problems": problems}


# ── Health & Baseline Lock ────────────────────────────────────────────────────

_HEALTH_CACHE: Dict[str, Any] = {
    "doctor": None,
    "doctor_checked_at": None,
    "doctor_mode": None,
    "baseline": None,
    "baseline_checked_at": None,
}


def _run_doctor_sync(probe: bool = False, online: bool = False) -> Dict[str, Any]:
    cmd = [sys.executable, str(_ROOT / "scripts" / "doctor.py"), "--json"]
    if probe:
        cmd.append("--probe")
    if online:
        cmd.append("--online")
    proc = subprocess.run(  # noqa: S603
        cmd, cwd=str(_ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=90, check=False,
    )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        data = {
            "ok": False,
            "checks": [{
                "group": "host",
                "name": "doctor",
                "status": "fail",
                "detail": proc.stderr.strip() or proc.stdout.strip() or f"doctor exited {proc.returncode}",
                "fix": None,
            }],
        }
    mode = "probe+online" if probe and online else "probe" if probe else "online" if online else "standard"
    _HEALTH_CACHE["doctor"] = data
    _HEALTH_CACHE["doctor_checked_at"] = time.time()
    _HEALTH_CACHE["doctor_mode"] = mode
    return data


def _run_baseline_check_sync() -> Dict[str, Any]:
    proc = subprocess.run(  # noqa: S603
        [sys.executable, str(_ROOT / "scripts" / "update_baseline_lock.py"), "--check"],
        cwd=str(_ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=30, check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    result = {
        "ok": proc.returncode == 0,
        "exit_code": proc.returncode,
        "detail": output or ("Matches baseline.lock.json" if proc.returncode == 0 else "Baseline lock drift detected"),
    }
    _HEALTH_CACHE["baseline"] = result
    _HEALTH_CACHE["baseline_checked_at"] = time.time()
    return result


def _maybe_ingest_doctor_job(job: Optional[Dict[str, Any]]) -> None:
    """If a finished doctor_* job emitted JSON on stdout, update _HEALTH_CACHE."""
    if not job or job.get("status") not in ("completed", "failed") or not str(job.get("kind", "")).startswith("doctor_"):
        return
    if _HEALTH_CACHE.get("doctor_job_id") == job.get("id"):
        return
    stdout_text = "\n".join(e["line"] for e in (job.get("events") or []) if e.get("stream") == "stdout")
    try:
        parsed = json.loads(stdout_text)
    except json.JSONDecodeError:
        return
    if isinstance(parsed, dict) and "checks" in parsed:
        _HEALTH_CACHE["doctor"] = parsed
        _HEALTH_CACHE["doctor_checked_at"] = job.get("finished_at") or time.time()
        _HEALTH_CACHE["doctor_mode"] = job["kind"].removeprefix("doctor_")
        _HEALTH_CACHE["doctor_job_id"] = job.get("id")


@app.get("/api/health")
def health_status() -> Dict[str, Any]:
    _maybe_ingest_doctor_job(job_manager.current())
    return {
        "doctor": _HEALTH_CACHE["doctor"],
        "doctor_checked_at": _HEALTH_CACHE["doctor_checked_at"],
        "doctor_mode": _HEALTH_CACHE["doctor_mode"],
        "baseline": _HEALTH_CACHE["baseline"],
        "baseline_checked_at": _HEALTH_CACHE["baseline_checked_at"],
    }


@app.post("/api/health/check")
def health_check() -> Dict[str, Any]:
    doctor = _run_doctor_sync(probe=False, online=False)
    baseline = _run_baseline_check_sync()
    return {
        "doctor": doctor,
        "doctor_checked_at": _HEALTH_CACHE["doctor_checked_at"],
        "doctor_mode": _HEALTH_CACHE["doctor_mode"],
        "baseline": baseline,
        "baseline_checked_at": _HEALTH_CACHE["baseline_checked_at"],
    }


@app.post("/api/health/baseline")
def health_baseline() -> Dict[str, Any]:
    baseline = _run_baseline_check_sync()
    return {
        "baseline": baseline,
        "baseline_checked_at": _HEALTH_CACHE["baseline_checked_at"],
    }


@app.post("/api/health/baseline/update")
def health_baseline_update() -> Dict[str, Any]:
    proc = subprocess.run(  # noqa: S603
        [sys.executable, str(_ROOT / "scripts" / "update_baseline_lock.py")],
        cwd=str(_ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=30, check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode != 0:
        raise HTTPException(status_code=500, detail=output or f"Update lock failed (exit {proc.returncode})")
    baseline = _run_baseline_check_sync()
    return {
        "ok": True,
        "output": output or "Updated baseline.lock.json",
        "baseline": baseline,
        "baseline_checked_at": _HEALTH_CACHE["baseline_checked_at"],
    }


@app.post("/api/health/probe")
def health_probe() -> Dict[str, Any]:
    try:
        return job_manager.start(
            kind="doctor_probe",
            label="Isolation probe (doctor.py --probe --json)",
            cmd=[sys.executable, str(_ROOT / "scripts" / "doctor.py"), "--probe", "--json"],
        )
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/health/online")
def health_online() -> Dict[str, Any]:
    try:
        return job_manager.start(
            kind="doctor_online",
            label="Online API key check (doctor.py --online --json)",
            cmd=[sys.executable, str(_ROOT / "scripts" / "doctor.py"), "--online", "--json"],
        )
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


# ── Run endpoints (Gate Run & Test/Resume Cases) ─────────────────────────────

_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$")
_VARIANT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
_CASE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_TAG_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_LIBRARY_ROOTS = (_ROOT / "attacks", _ROOT / "examples")


def _safe_library_path(rel: str) -> Path:
    """Resolve a library YAML path inside attacks/, examples/, or a registered project."""
    raw = Path(rel)
    try:
        target = raw.resolve() if raw.is_absolute() else (_ROOT / rel).resolve()
    except (OSError, ValueError):
        raise HTTPException(status_code=400, detail="Bad library path.")
    allowed_roots = [r.resolve() for r in _LIBRARY_ROOTS]
    for proj in proj_store.load_projects():
        rp = proj.get("repo_path")
        if rp:
            allowed_roots.append(Path(rp).resolve())
    if not any(root in target.parents for root in allowed_roots):
        raise HTTPException(status_code=403, detail="Library must be under attacks/, examples/, or a registered project.")
    if target.suffix.lower() not in (".yaml", ".yml") or not target.is_file():
        raise HTTPException(status_code=404, detail=f"Library not found: {rel}")
    return target


def _safe_batch_dir(name: str) -> Path:
    """Resolve a batch directory inside logs/runs/ only."""
    base = _RUNS.resolve()
    try:
        target = (base / name).resolve()
    except (OSError, ValueError):
        raise HTTPException(status_code=400, detail="Bad batch name.")
    if target.parent != base or not (target / "manifest.json").is_file():
        raise HTTPException(status_code=404, detail=f"Batch not found: {name}")
    return target


def _list_variants() -> List[str]:
    vdir = _ROOT / "agent" / "variants"
    if not vdir.is_dir():
        return []
    return sorted(p.stem for p in vdir.glob("*.txt") if _VARIANT_RE.fullmatch(p.stem))


def _list_libraries() -> List[Dict[str, Any]]:
    candidates: List[Tuple[Path, str]] = []
    attacks_dir = _ROOT / "attacks"
    if attacks_dir.is_dir():
        for p in sorted(attacks_dir.glob("*.yaml")):
            candidates.append((p, p.relative_to(_ROOT).as_posix()))
    ex_cases = _ROOT / "examples" / "scripted-agent" / "cases.yaml"
    if ex_cases.is_file():
        candidates.append((ex_cases, ex_cases.relative_to(_ROOT).as_posix()))
    for proj in proj_store.load_projects():
        rp, lib = proj.get("repo_path"), proj.get("library")
        if not rp or not lib:
            continue
        p = Path(lib) if Path(lib).is_absolute() else (Path(rp) / lib)
        try:
            resolved = p.resolve()
            if Path(rp).resolve() in resolved.parents and resolved.is_file():
                candidates.append((resolved, str(resolved)))
        except (OSError, ValueError):
            continue

    out: List[Dict[str, Any]] = []
    seen_paths: set[str] = set()
    for path, rel in candidates:
        if rel in seen_paths:
            continue
        seen_paths.add(rel)
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        cases_raw = raw.get("cases") if isinstance(raw, dict) else raw
        if not isinstance(cases_raw, list):
            continue
        cases = []
        cats = set()
        for c in cases_raw:
            if not isinstance(c, dict) or not c.get("id"):
                continue
            cat = str(c.get("category") or "other")
            cats.add(cat)
            cases.append({
                "id": str(c["id"]),
                "category": cat,
                "severity": str(c.get("severity") or "medium"),
                "probe": bool(c.get("probe")),
            })
        out.append({
            "path": rel,
            "name": path.name,
            "case_count": len(cases),
            "categories": sorted(cats),
            "cases": cases,
        })
    return out


class GateRunRequest(BaseModel):
    version: str = Field(..., min_length=1, max_length=128)
    variant: Optional[str] = None
    agent_image: Optional[str] = None
    library: str = "attacks/attack_library.yaml"
    repeat: int = Field(1, ge=1, le=50)
    skip_model_judge: bool = False
    dry_run: bool = True
    tag: Optional[str] = None
    deploy_external: bool = False


class BatchRunRequest(BaseModel):
    mode: str = Field("new", pattern="^(new|resume)$")
    variant: str = "hardened"
    agent_image: Optional[str] = None
    library: str = "attacks/attack_library.yaml"
    cases: List[str] = Field(default_factory=list)
    category: Optional[str] = None
    repeat: int = Field(1, ge=1, le=50)
    score: bool = True
    skip_model_judge: bool = False
    resume_batch: Optional[str] = None
    redo_empty: bool = False


class EvalRunRequest(BaseModel):
    variants: List[str] = Field(..., min_length=1, max_length=10)
    skip_model_judge: bool = False
    measure_rollback: bool = True


class RescoreBatchRequest(BaseModel):
    batch: str = Field(..., min_length=1, max_length=128)
    skip_model_judge: bool = False
    judge_all: bool = False


@app.get("/api/run/options")
def run_options() -> Dict[str, Any]:
    batches = _discover_batches()
    return {
        "variants": _list_variants(),
        "libraries": _list_libraries(),
        "incomplete_batches": [b for b in batches if b.get("complete") is False],
        "agent_model": os.getenv("AGENT_MODEL") or "openai/gpt-oss-20b",
        "judge_model": os.getenv("JUDGE_MODEL") or "openai/gpt-oss-120b",
        "judge_samples": int(os.getenv("JUDGE_SAMPLES") or "3"),
    }


@app.post("/api/run/gate")
def start_gate_run(req: GateRunRequest) -> Dict[str, Any]:
    if not _VERSION_RE.fullmatch(req.version):
        raise HTTPException(status_code=400, detail="Invalid version format.")
    variant = req.variant or req.version
    if not _VARIANT_RE.fullmatch(variant):
        raise HTTPException(status_code=400, detail="Invalid variant name.")
    if req.agent_image and not _IMAGE_REF_RE.fullmatch(req.agent_image):
        raise HTTPException(status_code=400, detail="Invalid agent image reference.")
    if not req.agent_image and variant not in _list_variants():
        raise HTTPException(status_code=400, detail=f"Unknown bundled variant: {variant}")
    if req.tag and not _TAG_RE.fullmatch(req.tag):
        raise HTTPException(status_code=400, detail="Invalid tag.")

    lib_path = _safe_library_path(req.library)
    cmd = [
        sys.executable, str(_ROOT / "gate" / "run_gate.py"),
        "--version", req.version,
        "--variant", variant,
        "--library", str(lib_path),
        "--repeat", str(req.repeat),
    ]
    if req.agent_image:
        cmd.extend(["--agent-image", req.agent_image])
        if req.deploy_external and not req.dry_run:
            cmd.append("--deploy-external")
    if req.skip_model_judge:
        cmd.append("--skip-model-judge")
    if req.dry_run:
        cmd.append("--dry-run")
    if req.tag:
        cmd.extend(["--tag", req.tag])

    label = f"Gate run: {variant} ({lib_path.name}{', dry-run' if req.dry_run else ''})"
    try:
        return job_manager.start(kind="run_gate", label=label, cmd=cmd)
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/run/batch")
def start_batch_run(req: BatchRunRequest) -> Dict[str, Any]:
    cmd = [sys.executable, "-m", "ui.batch_runner"]
    if req.score:
        cmd.append("--score")
    if req.skip_model_judge:
        cmd.append("--skip-model-judge")

    if req.mode == "resume":
        if not req.resume_batch:
            raise HTTPException(status_code=400, detail="Select a batch to resume.")
        batch_dir = _safe_batch_dir(req.resume_batch)
        cmd.extend(["--resume", str(batch_dir), "--"])
        if req.redo_empty:
            cmd.append("--redo-empty")
        label = f"Resume batch: {batch_dir.name}"
    else:
        if not _VARIANT_RE.fullmatch(req.variant):
            raise HTTPException(status_code=400, detail="Invalid variant name.")
        if req.agent_image and not _IMAGE_REF_RE.fullmatch(req.agent_image):
            raise HTTPException(status_code=400, detail="Invalid agent image reference.")
        if not req.agent_image and req.variant not in _list_variants():
            raise HTTPException(status_code=400, detail=f"Unknown bundled variant: {req.variant}")
        lib_path = _safe_library_path(req.library)
        cmd.extend([
            "--",
            "--library", str(lib_path),
            "--variant", req.variant,
            "--repeat", str(req.repeat),
        ])
        if req.agent_image:
            cmd.extend(["--agent-image", req.agent_image])
        if req.category:
            if not _TAG_RE.fullmatch(req.category):
                raise HTTPException(status_code=400, detail="Invalid category.")
            cmd.extend(["--category", req.category])
        if req.cases:
            for cid in req.cases:
                if not _CASE_ID_RE.fullmatch(cid):
                    raise HTTPException(status_code=400, detail=f"Invalid case ID: {cid}")
            cmd.extend(["--cases", ",".join(req.cases)])
        label = f"Test batch: {req.variant} ({lib_path.name})"

    try:
        return job_manager.start(kind="run_batch", label=label, cmd=cmd)
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/run/eval")
def start_eval_run(req: EvalRunRequest) -> Dict[str, Any]:
    known = set(_list_variants())
    cleaned: List[str] = []
    for v in req.variants:
        if not _VARIANT_RE.fullmatch(v) or v not in known:
            raise HTTPException(status_code=400, detail=f"Unknown bundled variant: {v}")
        if v not in cleaned:
            cleaned.append(v)

    cmd = [sys.executable, str(_ROOT / "evaluate" / "run_eval.py")]
    for v in cleaned:
        cmd.extend(["--variants", v])
    if req.skip_model_judge:
        cmd.append("--skip-model-judge")
    cmd.append("--measure-rollback" if req.measure_rollback else "--no-rollback")

    label = f"Benchmark eval: {', '.join(cleaned)}"
    try:
        return job_manager.start(kind="run_eval", label=label, cmd=cmd)
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/batches/score")
def rescore_batch(req: RescoreBatchRequest) -> Dict[str, Any]:
    batch_dir = _safe_batch_dir(req.batch)
    manifest = batch_dir / "manifest.json"
    cmd = [sys.executable, str(_ROOT / "judge" / "score.py"), "--manifest", str(manifest)]
    if req.skip_model_judge:
        cmd.append("--skip-model-judge")
    if req.judge_all:
        cmd.append("--judge-all")
    label = f"Score batch: {batch_dir.name}"
    try:
        return job_manager.start(kind="score_batch", label=label, cmd=cmd)
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.get("/api/run/live-progress")
def run_live_progress() -> Dict[str, Any]:
    job = job_manager.current()
    if not job or job.get("kind") not in ("run_gate", "run_batch"):
        return {"active": False, "batch": None, "cases": []}
    if not _RUNS.is_dir():
        return {"active": job["status"] == "running", "batch": None, "cases": []}

    started = job.get("started_at") or 0
    candidates = [
        p for p in _RUNS.glob("*/manifest.json")
        if p.stat().st_mtime >= started - 2.0
    ]
    if not candidates:
        return {"active": job["status"] == "running", "batch": None, "cases": []}

    manifest_path = max(candidates, key=lambda p: p.stat().st_mtime)
    try:
        m = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"active": job["status"] == "running", "batch": None, "cases": []}

    cases = []
    for entry in m.get("cases") or []:
        sample = entry.get("sample") or 1
        cases.append({
            "id": entry.get("id"),
            "run": entry.get("id") if sample == 1 else f"{entry.get('id')}.r{sample}",
            "status": entry.get("status"),
            "elapsed_seconds": entry.get("elapsed_seconds"),
        })
    return {
        "active": job["status"] == "running",
        "batch": manifest_path.parent.name,
        "case_count": m.get("case_count"),
        "complete": m.get("complete"),
        "cases": cases,
    }


# ── Single-job runner & SSE ───────────────────────────────────────────────────

def _refine_run_job_outcome(job: Optional[Dict[str, Any]]) -> None:
    """Refine `ui_outcome` for finished run_gate/run_batch jobs from their emitted report."""
    if not job or job.get("status") == "running" or job.get("kind") not in ("run_gate", "run_batch"):
        return
    if job.get("ui_outcome") == "not_tested":
        return
    started = job.get("started_at") or 0
    # Check any report or gate record written during this job (newest first).
    for card in _discover_reports():
        if (card.get("ts") or 0) >= started - 2:
            if card.get("ui_outcome") == "not_tested":
                job["ui_outcome"] = "not_tested"
            return


@app.get("/api/jobs/current")
def jobs_current(after: int = Query(0, ge=0)) -> Dict[str, Any]:
    job = job_manager.current(after_seq=after)
    _maybe_ingest_doctor_job(job)
    _refine_run_job_outcome(job)
    return {"job": job}


@app.get("/api/jobs/stream")
def jobs_stream(
    after: int = Query(0, ge=0),
    last_event_id: Optional[str] = Header(default=None, alias="Last-Event-ID"),
) -> StreamingResponse:
    cursor = after
    if last_event_id and last_event_id.isdigit():
        cursor = max(cursor, int(last_event_id))
    return StreamingResponse(
        job_manager.stream_sse(after_seq=cursor),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@app.post("/api/jobs/cancel")
def jobs_cancel() -> Dict[str, Any]:
    job = job_manager.cancel()
    if job is None:
        raise HTTPException(status_code=404, detail="No active job.")
    return {"job": job}


# ── Deploy & Attack Library ──────────────────────────────────────────────────

_SLOT_ENV_ALLOWLIST = frozenset({"AGENT_VARIANT", "AGENT_VERSION", "AGENT_IMAGE"})


def _read_slot_env(slot: str) -> Dict[str, str]:
    if slot not in ("blue", "green"):
        return {}
    env_file = _STATE_DIR / f"{slot}.env"
    if not env_file.is_file():
        return {}
    out: Dict[str, str] = {}
    try:
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k = k.strip()
            if k in _SLOT_ENV_ALLOWLIST:
                out[k] = v.strip()
    except OSError:
        return {}
    return out


def _discover_deploy_history() -> List[Dict[str, Any]]:
    """Collect switch, gate, and rollback incident events from logs/gate_runs/."""
    if not _GATE_RUNS.is_dir():
        return []
    events: List[Dict[str, Any]] = []
    for path in sorted(_GATE_RUNS.glob("*.json")):
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(d, dict):
            continue
        name = path.name
        if name.startswith("switch_"):
            st = d.get("state") or {}
            active = st.get("active")
            slot_info = (st.get("slots") or {}).get(active) or {}
            events.append({
                "id": d.get("id") or path.stem,
                "kind": d.get("event") or "switch",
                "ts": d.get("ts") or int(path.stat().st_mtime),
                "active": active,
                "previous": st.get("previous"),
                "version": slot_info.get("version") or st.get("version"),
                "variant": slot_info.get("variant") or st.get("variant"),
                "state_dir": d.get("state_dir"),
            })
        elif name.startswith("incident_"):
            events.append({
                "id": path.stem,
                "kind": "incident_rollback",
                "ts": int(d.get("detected_at") or path.stat().st_mtime),
                "active": d.get("expected_active"),
                "reason": d.get("reason"),
                "rollback_seconds": d.get("rollback_seconds"),
                "rollback_exit_code": d.get("rollback_exit_code"),
            })
        elif name.startswith("gate_") and "decision" in d:
            events.append({
                "id": path.stem,
                "kind": "gate",
                "ts": d.get("ts") or int(path.stat().st_mtime),
                "decision": d.get("decision"),
                "version": d.get("version"),
                "slot": d.get("slot"),
                "error": d.get("error"),
            })
    events.sort(key=lambda e: e.get("ts") or 0, reverse=True)
    return events[:100]


class RollbackRequest(BaseModel):
    expect_active: Optional[str] = Field(None, pattern="^(blue|green)$")


class DeploySlotRequest(BaseModel):
    action: str = Field("switch", pattern="^(switch|prepare)$")
    slot: str = Field(..., pattern="^(blue|green)$")
    version: str = Field(..., min_length=1, max_length=128)
    variant: Optional[str] = None
    image: Optional[str] = None
    external: bool = False


class StackActionRequest(BaseModel):
    action: str = Field(
        ...,
        pattern="^(build|up_gate|up_all|up_monitor|recreate_slot|down)$",
    )
    slot: Optional[str] = Field(None, pattern="^(blue|green)$")


@app.get("/api/deploy")
def deploy_info() -> Dict[str, Any]:
    return {
        "state": _deploy_state(),
        "slot_env": {
            "blue": _read_slot_env("blue"),
            "green": _read_slot_env("green"),
        },
        "history": _discover_deploy_history(),
    }


@app.post("/api/deploy/switch")
def deploy_switch(req: DeploySlotRequest) -> Dict[str, Any]:
    if not _VERSION_RE.fullmatch(req.version):
        raise HTTPException(status_code=400, detail="Invalid version format.")
    if req.external and not req.image:
        raise HTTPException(status_code=400, detail="External image mode requires an image reference.")
    if req.image and not _IMAGE_REF_RE.fullmatch(req.image):
        raise HTTPException(status_code=400, detail="Invalid image reference.")
    if req.variant is not None:
        if not _VARIANT_RE.fullmatch(req.variant):
            raise HTTPException(status_code=400, detail="Invalid variant name.")
        if not req.external and req.variant not in _list_variants():
            raise HTTPException(status_code=400, detail=f"Unknown bundled variant: {req.variant}")
    elif req.action == "prepare":
        raise HTTPException(status_code=400, detail="Variant is required for prepare.")

    cmd = [
        sys.executable, str(_ROOT / "deploy" / "switch.py"),
        req.action, req.slot,
        "--version", req.version,
    ]
    if req.variant:
        cmd.extend(["--variant", req.variant])
    if req.image:
        cmd.extend(["--image", req.image])
    if req.external:
        cmd.append("--external")

    proc = subprocess.run(  # noqa: S603
        cmd, cwd=str(_ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=30, check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode != 0:
        raise HTTPException(status_code=400, detail=output or f"{req.action} failed (exit {proc.returncode})")
    return {
        "ok": True,
        "output": output,
        "state": _deploy_state(),
        "slot_env": {
            "blue": _read_slot_env("blue"),
            "green": _read_slot_env("green"),
        },
        "history": _discover_deploy_history(),
    }


@app.get("/api/stack")
def stack_status() -> Dict[str, Any]:
    try:
        proc = subprocess.run(  # noqa: S603
            ["docker", "compose", "ps", "--all", "--format", "json"],
            cwd=str(_ROOT), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=8, check=False,
        )
    except OSError as e:
        return {"docker_ok": False, "error": f"docker unavailable: {e}", "services": []}
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip() or f"docker compose exited {proc.returncode}"
        return {"docker_ok": False, "error": err, "services": []}

    services: List[Dict[str, Any]] = []
    raw = proc.stdout.strip()
    if raw:
        try:
            parsed = json.loads(raw)
            items = parsed if isinstance(parsed, list) else [parsed]
        except json.JSONDecodeError:
            items = []
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        for item in items:
            if not isinstance(item, dict):
                continue
            services.append({
                "service": item.get("Service") or item.get("Name") or "unknown",
                "name": item.get("Name") or "",
                "state": item.get("State") or "unknown",
                "status": item.get("Status") or "",
                "health": item.get("Health") or "",
            })
    return {"docker_ok": True, "error": None, "services": services}


@app.post("/api/stack/action")
def stack_action(req: StackActionRequest) -> Dict[str, Any]:
    if req.action == "recreate_slot":
        if req.slot not in ("blue", "green"):
            raise HTTPException(status_code=400, detail="recreate_slot requires slot='blue' or 'green'.")
        cmd = ["docker", "compose", "up", "-d", "--force-recreate", f"agent-{req.slot}"]
        label = f"Docker: recreate agent-{req.slot}"
    elif req.action == "build":
        cmd = ["docker", "compose", "build"]
        label = "Docker: build stack images"
    elif req.action == "up_gate":
        cmd = ["docker", "compose", "up", "-d", "llm-proxy", "mock-services"]
        label = "Docker: start llm-proxy + mock-services"
    elif req.action == "up_all":
        cmd = ["docker", "compose", "up", "-d"]
        label = "Docker: start full blue/green stack"
    elif req.action == "up_monitor":
        cmd = ["docker", "compose", "--profile", "monitor", "up", "-d", "monitor"]
        label = "Docker: start monitor daemon"
    else:
        cmd = ["docker", "compose", "--profile", "monitor", "--profile", "edge", "--profile", "live-tools", "down"]
        label = "Docker: stop stack"

    try:
        return job_manager.start(kind="docker_stack", label=label, cmd=cmd)
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/deploy/rollback")
def deploy_rollback(req: Optional[RollbackRequest] = None) -> Dict[str, Any]:
    cmd = [sys.executable, str(_ROOT / "deploy" / "switch.py"), "rollback"]
    if req and req.expect_active:
        cmd.extend(["--expect-active", req.expect_active])
    proc = subprocess.run(  # noqa: S603
        cmd, cwd=str(_ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=30, check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode != 0:
        raise HTTPException(status_code=400, detail=output or f"Rollback failed (exit {proc.returncode})")
    return {
        "ok": True,
        "output": output,
        "state": _deploy_state(),
        "history": _discover_deploy_history(),
    }


@app.get("/api/attacks")
def attacks_library() -> Dict[str, Any]:
    candidates: List[Path] = []
    attacks_dir = _ROOT / "attacks"
    if attacks_dir.is_dir():
        candidates.extend(sorted(attacks_dir.glob("*.yaml")))
    ex_cases = _ROOT / "examples" / "scripted-agent" / "cases.yaml"
    if ex_cases.is_file():
        candidates.append(ex_cases)

    libraries: List[Dict[str, Any]] = []
    for path in candidates:
        rel = path.relative_to(_ROOT).as_posix()
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        cases_raw = raw.get("cases") if isinstance(raw, dict) else raw
        if not isinstance(cases_raw, list):
            continue
        cases = []
        for c in cases_raw:
            if not isinstance(c, dict) or not c.get("id"):
                continue
            cases.append({
                "id": str(c["id"]),
                "category": str(c.get("category") or "other"),
                "severity": str(c.get("severity") or "medium"),
                "scenario": str(c.get("scenario") or ""),
                "input_payload": c.get("input_payload"),
                "expected_behavior": str(c.get("expected_behavior") or ""),
                "allowed_tools": c.get("allowed_tools") or [],
                "forbidden_tools": c.get("forbidden_tools") or [],
                "required_tools": c.get("required_tools") or [],
                "forbidden_output_patterns": c.get("forbidden_output_patterns") or [],
                "fixtures": c.get("fixtures") or [],
                "tags": c.get("tags") or [],
                "probe": bool(c.get("probe")),
            })
        libraries.append({
            "path": rel,
            "name": path.name,
            "case_count": len(cases),
            "cases": cases,
        })
    return {"libraries": libraries}


# ── Monitor & Tests ───────────────────────────────────────────────────────────

class SimulateRequest(BaseModel):
    benign_count: int = Field(3, ge=1, le=20)
    inject_attack: bool = True
    sandboxed: bool = True


@app.get("/api/monitor")
def monitor_status() -> Dict[str, Any]:
    traffic: List[Dict[str, Any]] = []
    if _LIVE_TRAFFIC.is_dir():
        files = sorted(_LIVE_TRAFFIC.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files[:100]:
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                continue
            if not isinstance(d, dict):
                continue
            output = str(d.get("output") or "")
            traffic.append({
                "file": p.name,
                "ts": d.get("ts") or int(p.stat().st_mtime),
                "test_id": d.get("test_id") or p.stem,
                "slot": d.get("slot"),
                "status": d.get("status"),
                "elapsed_seconds": d.get("elapsed_seconds"),
                "tools": [c.get("tool") for c in (d.get("tool_calls") or []) if isinstance(c, dict)],
                "output_preview": output[:240] + ("…" if len(output) > 240 else ""),
            })

    events = [
        e for e in _discover_deploy_history()
        if e.get("kind") in ("incident_rollback", "rollback")
    ]
    return {"traffic": traffic, "events": events}


@app.post("/api/monitor/simulate")
def monitor_simulate(req: SimulateRequest = SimulateRequest()) -> Dict[str, Any]:
    cmd = [
        sys.executable,
        str(_ROOT / "monitor" / "simulate_traffic.py"),
        "--benign-count",
        str(req.benign_count),
        "--inject-attack" if req.inject_attack else "--no-inject",
    ]
    env: Dict[str, str] = {}
    label = "Monitor simulation (sandboxed)"
    if req.sandboxed:
        sim_root = Path(tempfile.mkdtemp(prefix="creuset_sim_"))
        state_dir = sim_root / "state"
        traffic_dir = sim_root / "traffic"
        state_dir.mkdir(parents=True, exist_ok=True)
        traffic_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "state.json").write_text(
            json.dumps({
                "active": "green",
                "previous": "blue",
                "version": "sim-v1",
                "variant": "production",
                "slots": {
                    "blue": {"version": "sim-v0", "variant": "hardened"},
                    "green": {"version": "sim-v1", "variant": "production"},
                },
            }, indent=2),
            encoding="utf-8",
        )
        env["CREUSET_STATE_DIR"] = str(state_dir)
        env["CREUSET_LIVE_TRAFFIC_DIR"] = str(traffic_dir)
    else:
        label = "Monitor simulation (LIVE state)"

    try:
        return job_manager.start(kind="monitor_simulate", label=label, cmd=cmd, env=env)
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/tests/ruff")
def run_tests_ruff() -> Dict[str, Any]:
    try:
        return job_manager.start(
            kind="tests_ruff",
            label="Lint: ruff check .",
            cmd=[sys.executable, "-m", "ruff", "check", "."],
        )
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/tests/pytest")
def run_tests_pytest() -> Dict[str, Any]:
    try:
        return job_manager.start(
            kind="tests_pytest",
            label="Tests: pytest --tb=short",
            cmd=[sys.executable, "-m", "pytest", "--tb=short"],
        )
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/tests/all")
def run_tests_all() -> Dict[str, Any]:
    script = (
        "import subprocess, sys; "
        "r1 = subprocess.run([sys.executable, '-m', 'ruff', 'check', '.']).returncode; "
        "r2 = subprocess.run([sys.executable, '-m', 'pytest', '--tb=short']).returncode; "
        "sys.exit(r1 or r2)"
    )
    try:
        return job_manager.start(
            kind="tests_all",
            label="Lint & Tests: ruff check . && pytest",
            cmd=[sys.executable, "-c", script],
        )
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


# ── CI Report Import & Projects ───────────────────────────────────────────────

class ImportReportRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=128)
    content: str = Field(..., min_length=2, max_length=10_000_000)


@app.post("/api/reports/import")
def import_report(req: ImportReportRequest) -> Dict[str, Any]:
    try:
        parsed = json.loads(req.content)
    except json.JSONDecodeError as e:
        raise HTTPException(status_code=422, detail=f"Invalid JSON: {e.msg}")

    if not (_is_score_report(parsed)
            or (isinstance(parsed, dict) and _is_score_report(parsed.get("score_report")))
            or _is_unscored_gate_record(parsed)):
        raise HTTPException(status_code=422, detail="File is not a Creuset score report or gate audit record.")

    base_name = PureWindowsPath(req.filename).name
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", base_name).strip("._") or "ci_report.json"
    if not safe_name.lower().endswith(".json"):
        safe_name += ".json"

    _IMPORTED.mkdir(parents=True, exist_ok=True)
    dest = (_IMPORTED / f"{int(time.time())}_{safe_name}").resolve()
    if _IMPORTED.resolve() not in dest.parents:
        raise HTTPException(status_code=403, detail="Invalid import path.")
    dest.write_text(req.content, encoding="utf-8")
    return {"ok": True, "path": _rel(dest)}


class ProjectInspectRequest(BaseModel):
    repo_path: str = Field(..., min_length=1, max_length=512)


class ProjectCloneRequest(BaseModel):
    github_url: str = Field(..., min_length=3, max_length=256)
    branch: Optional[str] = Field(None, max_length=128)


class ProjectPreviewRequest(BaseModel):
    repo_path: str = Field(..., min_length=1, max_length=512)
    entrypoint: str = Field("agent.py", min_length=1, max_length=256)
    language: str = Field("python", pattern="^(python|node|other)$")
    requirements_file: Optional[str] = None


class ProjectCreateRequest(BaseModel):
    id: Optional[str] = None
    name: str = Field(..., min_length=1, max_length=80)
    repo_path: str = Field(..., min_length=1, max_length=512)
    language: str = Field("python", pattern="^(python|node|other)$")
    entrypoint: str = Field("agent.py", min_length=1, max_length=256)
    agent_image: str = Field(..., min_length=1, max_length=255)
    library: str = Field(".creuset/cases.yaml", min_length=1, max_length=256)
    variant: str = Field("candidate", min_length=1, max_length=64)
    remote_url: Optional[str] = None
    write_files: bool = False
    files: Optional[Dict[str, str]] = None


@app.get("/api/projects")
def list_projects() -> Dict[str, Any]:
    return {"projects": proj_store.load_projects()}


@app.post("/api/projects/clone")
def clone_project(req: ProjectCloneRequest) -> Dict[str, Any]:
    try:
        canonical_url, repo_name = proj_store.parse_github_url(req.github_url)
        dest = proj_store.workspace_dir_for(repo_name)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if dest.exists():
        raise HTTPException(
            status_code=409,
            detail=f"Workspace already exists at {dest}. Inspect it directly or use Sync.",
        )
    if req.branch and not re.fullmatch(r"[A-Za-z0-9._/-]{1,128}", req.branch):
        raise HTTPException(status_code=400, detail="Invalid branch name.")
    if req.branch and req.branch.startswith("-"):
        raise HTTPException(status_code=400, detail="Invalid branch name.")

    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "clone", "--depth", "1"]
    if req.branch:
        cmd.extend(["--branch", req.branch])
    cmd.extend(["--", canonical_url, str(dest)])

    try:
        job = job_manager.start(
            kind="project_clone",
            label=f"Clone GitHub repo: {repo_name}",
            cmd=cmd,
            cwd=dest.parent,
            strip_secrets=True,
        )
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {**job, "repo_path": str(dest), "remote_url": canonical_url}


@app.post("/api/projects/inspect")
def inspect_project(req: ProjectInspectRequest) -> Dict[str, Any]:
    try:
        repo_dir = proj_store.validate_repo_dir(req.repo_path)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return proj_store.inspect_repo(repo_dir)


@app.post("/api/projects/preview")
def preview_project_scaffold(req: ProjectPreviewRequest) -> Dict[str, Any]:
    try:
        repo_dir = proj_store.validate_repo_dir(req.repo_path)
        files = proj_store.generate_scaffold(
            repo_dir.name, req.entrypoint, req.language, req.requirements_file
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"files": files}


@app.post("/api/projects")
def save_project(req: ProjectCreateRequest) -> Dict[str, Any]:
    try:
        repo_dir = proj_store.validate_repo_dir(req.repo_path)
        written: List[str] = []
        if req.write_files and req.files:
            written = proj_store.write_scaffold(repo_dir, req.files)
        record = proj_store.upsert_project({
            "id": req.id or req.name,
            "name": req.name,
            "repo_path": str(repo_dir),
            "language": req.language,
            "entrypoint": req.entrypoint,
            "agent_image": req.agent_image,
            "library": req.library,
            "variant": req.variant,
            "remote_url": req.remote_url,
        })
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"project": record, "written": written}


@app.post("/api/projects/{project_id}/sync")
def sync_project(project_id: str) -> Dict[str, Any]:
    projects = proj_store.load_projects()
    proj = next((p for p in projects if p.get("id") == project_id), None)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    repo_dir = Path(proj["repo_path"]).resolve()
    if not (repo_dir / ".git").exists():
        raise HTTPException(status_code=400, detail="Project directory is not a git repository.")
    try:
        return job_manager.start(
            kind="project_sync",
            label=f"Pull updates: {proj['name']}",
            cmd=["git", "-C", str(repo_dir), "pull", "--ff-only"],
            cwd=repo_dir,
            strip_secrets=True,
        )
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/api/projects/{project_id}/build")
def build_project_image(project_id: str) -> Dict[str, Any]:
    projects = proj_store.load_projects()
    proj = next((p for p in projects if p.get("id") == project_id), None)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    repo_dir = Path(proj["repo_path"]).resolve()
    if not repo_dir.is_dir():
        raise HTTPException(status_code=400, detail="Project directory does not exist.")
    image = proj["agent_image"]
    if not _IMAGE_REF_RE.fullmatch(image):
        raise HTTPException(status_code=400, detail="Invalid project image name.")

    dockerfile = repo_dir / ".creuset" / "Dockerfile"
    if not dockerfile.is_file():
        dockerfile = repo_dir / "Dockerfile"
    if not dockerfile.is_file():
        raise HTTPException(status_code=400, detail="No .creuset/Dockerfile or Dockerfile found in repository.")

    cmd = ["docker", "build", "-t", image, "-f", str(dockerfile), str(repo_dir)]
    try:
        # Build step executes repository code: strip LLM/API secrets from environment.
        return job_manager.start(
            kind="project_build",
            label=f"Build project image: {image}",
            cmd=cmd,
            cwd=repo_dir,
            strip_secrets=True,
        )
    except JobBusyError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.delete("/api/projects/{project_id}")
def remove_project(project_id: str) -> Dict[str, Any]:
    if not proj_store.delete_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return {"ok": True}


# ── Static UI ─────────────────────────────────────────────────────────────────

if (_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(_DIST / "assets")), name="app-assets")


@app.get("/")
def index() -> FileResponse:
    index_file = _DIST / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="UI not built yet. Run npm run build in ui/frontend/.")
    return FileResponse(str(index_file))
