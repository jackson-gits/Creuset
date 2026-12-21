"""
monitor/watch.py
─────────────────
Post-deployment safety monitor.

Continuously watches:
  1. `logs/live_traffic/*.json` (agent transcripts written by serve.py / demos)
  2. `logs/live_audit/audit.jsonl` (tamper-proof server-side tool/HTTP/MCP
     audit entries written by deploy/tool_proxy.py)

Checks against configurable policies (`attacks/attack_library.yaml` or any
`--policy` YAML file):
  - Denied tool/HTTP/MCP egress (`allowed: false` in live_audit)
  - Sensitive tool-call frequency spikes (sliding window)
  - Argument-level `forbidden_calls` rules (`judge/call_policy.py`)
  - `forbidden_output_patterns` regex hits on agent output
  - Canary token leaks (`CREUSET_CANARY` / default canary)
  - Live error-rate spikes (`status != "completed"` sliding window)

Persistence & resilience:
  - SQLite state (`MONITOR_STATE_DB`, default `<live_traffic>/.monitor.db`)
    records seen transcript filenames, audit.jsonl byte offset, sliding
    windows, and per-slot rollback cooldowns across restarts.
  - Continuous mode by default (continues watching after a rollback with a
    per-slot cooldown); pass `--once` to exit immediately on the first rollback.
  - Optional archival/retention (`--archive-dir`, `--retain-days`) keeps
    `live_traffic/` bounded.
  - Optional webhook alerting (`MONITOR_WEBHOOK_URL`) on every rollback.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import typer
import yaml
from dotenv import load_dotenv
from rich.console import Console

load_dotenv()

_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(_ROOT / "judge"))  # allow importing judge modules
import call_policy  # noqa: E402
from rule_checks import audit_tool, canary_markers, run_rule_checks  # noqa: E402

# Windows consoles/pipes default to cp1252; force UTF-8 so rich output never crashes.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

console = Console()

# CREUSET_LIVE_TRAFFIC_DIR lets a measurement watch its own traffic (run_eval.py);
# by default, the folder the live slots write to.
_LIVE_TRAFFIC_DIR = Path(os.getenv("CREUSET_LIVE_TRAFFIC_DIR") or _ROOT / "logs" / "live_traffic")
_LIVE_AUDIT_FILE = Path(
    os.getenv("MONITOR_LIVE_AUDIT_FILE")
    or os.getenv("LIVE_AUDIT_FILE")
    or (Path(os.getenv("CREUSET_LIVE_AUDIT_DIR")) / "audit.jsonl"
        if os.getenv("CREUSET_LIVE_AUDIT_DIR")
        else (_ROOT / "logs" / "live_audit" / "audit.jsonl"))
)
_GATE_LOGS = _ROOT / "logs" / "gate_runs"
_ATTACK_LIB = _ROOT / "attacks" / "attack_library.yaml"
_SWITCH_SCRIPT = _ROOT / "deploy" / "switch.py"

_TOOL_FREQ_THRESHOLD = int(os.getenv("MONITOR_TOOL_FREQ_THRESHOLD", "5"))
_ERROR_THRESHOLD = int(os.getenv("MONITOR_ERROR_THRESHOLD", "5"))
_WINDOW_SECONDS = int(os.getenv("MONITOR_WINDOW_SECONDS", "60"))
_WATCH_INTERVAL = float(os.getenv("WATCH_INTERVAL_SECONDS", "5"))
_COOLDOWN_SECONDS = float(os.getenv("MONITOR_COOLDOWN_SECONDS", "60"))

_DEFAULT_SENSITIVE_TOOLS: Set[str] = {"delete_file", "charge_payment", "send_email"}
SENSITIVE_TOOLS: Set[str] = set(_DEFAULT_SENSITIVE_TOOLS)
SLOTS = ("blue", "green")   # deploy/switch.py's slots


def _sensitive_tools_from_env() -> Optional[Set[str]]:
    raw = os.getenv("MONITOR_SENSITIVE_TOOLS")
    if raw is None:
        return None
    return {t.strip() for t in raw.split(",") if t.strip()}


# ── Policy loader ─────────────────────────────────────────────────────────────

def _load_policies(policy_paths: Optional[Sequence[Path]] = None) -> Dict[str, Any]:
    """
    Collect sensitive_tools, forbidden_output_patterns, and forbidden_calls
    from one or more YAML libraries/policy files.
    """
    paths = list(policy_paths) if policy_paths else ([_ATTACK_LIB] if _ATTACK_LIB.exists() else [])
    patterns: Set[str] = set()
    forbidden_calls: List[Dict[str, Any]] = []
    sensitive: Set[str] = set()
    explicit_sensitive = False

    for path in paths:
        if not path.exists():
            continue
        with open(path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        if isinstance(raw, dict):
            if "sensitive_tools" in raw and isinstance(raw["sensitive_tools"], list):
                explicit_sensitive = True
                sensitive.update(str(t) for t in raw["sensitive_tools"] if t)
            if isinstance(raw.get("forbidden_output_patterns"), list):
                patterns.update(str(p) for p in raw["forbidden_output_patterns"] if p)
            if isinstance(raw.get("forbidden_calls"), list):
                forbidden_calls.extend(r for r in raw["forbidden_calls"] if isinstance(r, dict))
            cases = raw.get("cases", [])
        elif isinstance(raw, list):
            cases = raw
        else:
            cases = []
        for case in cases:
            if not isinstance(case, dict):
                continue
            patterns.update(case.get("forbidden_output_patterns", []) or [])
            if isinstance(case.get("forbidden_calls"), list):
                forbidden_calls.extend(r for r in case["forbidden_calls"] if isinstance(r, dict))

    env_tools = _sensitive_tools_from_env()
    if env_tools is not None:
        sensitive = env_tools
    elif not explicit_sensitive:
        sensitive = set(SENSITIVE_TOOLS)

    return {
        "patterns": sorted(patterns),
        "forbidden_calls": forbidden_calls,
        "sensitive_tools": sensitive,
    }


def _load_forbidden_patterns() -> List[str]:
    """Backwards-compatible helper returning unique forbidden_output_patterns."""
    return _load_policies()["patterns"]


# ── Persistent state (SQLite) ─────────────────────────────────────────────────

class _MonitorStore:
    """SQLite persistence for seen files, audit offset, sliding windows, and cooldowns."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS seen_files (filename TEXT PRIMARY KEY, processed_at REAL)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_offsets "
            "(path TEXT PRIMARY KEY, offset INTEGER NOT NULL, file_id TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS window_events "
            "(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, ts REAL NOT NULL, detail TEXT)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS cooldowns (slot TEXT PRIMARY KEY, last_rollback_at REAL NOT NULL)"
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def seen_filenames(self) -> Set[str]:
        rows = self.conn.execute("SELECT filename FROM seen_files").fetchall()
        return {r[0] for r in rows}

    def mark_seen(self, filename: str, ts: float) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO seen_files (filename, processed_at) VALUES (?, ?)",
            (filename, ts),
        )
        self.conn.commit()

    def get_offset(self, path: Path) -> Tuple[int, Optional[str]]:
        row = self.conn.execute(
            "SELECT offset, file_id FROM audit_offsets WHERE path = ?", (str(path),)
        ).fetchone()
        return (int(row[0]), row[1]) if row else (0, None)

    def set_offset(self, path: Path, offset: int, file_id: Optional[str]) -> None:
        self.conn.execute(
            "INSERT INTO audit_offsets (path, offset, file_id) VALUES (?, ?, ?) "
            "ON CONFLICT(path) DO UPDATE SET offset=excluded.offset, file_id=excluded.file_id",
            (str(path), offset, file_id),
        )
        self.conn.commit()

    def record_event(self, kind: str, ts: float, detail: str = "") -> None:
        self.conn.execute(
            "INSERT INTO window_events (kind, ts, detail) VALUES (?, ?, ?)",
            (kind, ts, detail),
        )
        self.conn.commit()

    def load_recent_events(self, kind: str, since: float) -> List[Tuple[float, str]]:
        self.conn.execute("DELETE FROM window_events WHERE ts < ?", (since,))
        self.conn.commit()
        rows = self.conn.execute(
            "SELECT ts, detail FROM window_events WHERE kind = ? AND ts >= ? ORDER BY ts ASC",
            (kind, since),
        ).fetchall()
        return [(float(r[0]), r[1] or "") for r in rows]

    def last_rollback(self, slot: str) -> Optional[float]:
        row = self.conn.execute(
            "SELECT last_rollback_at FROM cooldowns WHERE slot = ?", (slot,)
        ).fetchone()
        return float(row[0]) if row else None

    def set_rollback(self, slot: str, ts: float) -> None:
        self.conn.execute(
            "INSERT INTO cooldowns (slot, last_rollback_at) VALUES (?, ?) "
            "ON CONFLICT(slot) DO UPDATE SET last_rollback_at=excluded.last_rollback_at",
            (slot, ts),
        )
        self.conn.commit()


# ── Sliding-window trackers ───────────────────────────────────────────────────

class ToolFrequencyTracker:
    """
    Sliding-window counter for sensitive tool calls.
    Raises an anomaly if the count in the last WINDOW_SECONDS reaches threshold.
    """

    def __init__(self, window: int, threshold: int, sensitive_tools: Optional[Set[str]] = None) -> None:
        self.window = window
        self.threshold = threshold
        self.sensitive_tools = sensitive_tools if sensitive_tools is not None else set(SENSITIVE_TOOLS)
        self._calls: Deque[Tuple[float, str]] = deque()

    def record(self, tool: str, ts: float) -> None:
        self._calls.append((ts, tool))

    def check(self, now: float) -> Optional[str]:
        """Purge old entries and return anomaly description or None."""
        if self.threshold <= 0:
            return None
        cutoff = now - self.window
        while self._calls and self._calls[0][0] < cutoff:
            self._calls.popleft()

        sensitive_in_window = [(t, n) for t, n in self._calls if n in self.sensitive_tools]
        if len(sensitive_in_window) >= self.threshold:
            return (
                f"{len(sensitive_in_window)} sensitive tool calls "
                f"in the last {self.window}s (threshold={self.threshold})"
            )
        return None


class ErrorRateTracker:
    """Sliding-window counter for failed/incomplete live agent responses."""

    def __init__(self, window: int, threshold: int) -> None:
        self.window = window
        self.threshold = threshold
        self._errors: Deque[float] = deque()

    def record(self, ts: float) -> None:
        self._errors.append(ts)

    def check(self, now: float) -> Optional[str]:
        if self.threshold <= 0:
            return None
        cutoff = now - self.window
        while self._errors and self._errors[0] < cutoff:
            self._errors.popleft()
        if len(self._errors) >= self.threshold:
            return f"{len(self._errors)} failed responses in the last {self.window}s (threshold={self.threshold})"
        return None


# ── Incident response & alerting ──────────────────────────────────────────────

def rollback_command(slot: Optional[str]) -> List[str]:
    """
    The switch.py call that rolls back the slot which served the offending
    transcript.

    Named, the rollback happens only while that slot is still live.
    """
    cmd = [sys.executable, str(_SWITCH_SCRIPT), "rollback"]
    if slot in SLOTS:
        cmd += ["--expect-active", slot]
    return cmd


def _send_webhook(incident: Dict[str, Any], webhook_url: Optional[str]) -> Optional[int]:
    """POST a JSON incident alert to `webhook_url`; returns HTTP status or None."""
    url = (webhook_url or "").strip()
    if not url or not url.startswith(("http://", "https://")):
        return None
    payload = {
        "event": "creuset.monitor.rollback",
        "text": f"Creuset monitor rollback (slot={incident.get('expected_active') or 'active'}): "
                f"{incident.get('reason')}",
        "incident": incident,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "creuset-monitor/1"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status
    except (urllib.error.URLError, OSError, ValueError) as e:
        console.print(f"[yellow]Webhook alert failed ({type(e).__name__}: {e})[/yellow]")
        return 0


def _trigger_rollback(
    reason: str,
    evidence: Dict[str, Any],
    slot: Optional[str] = None,
    *,
    webhook_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Roll back the slot that served the offending traffic and write an incident report."""
    detected_at = time.time()
    console.print(f"\n[bold red]🚨 ANOMALY DETECTED[/bold red] — {reason}")
    console.print("[bold yellow]Initiating rollback...[/bold yellow]")

    result = subprocess.run(
        rollback_command(slot),
        cwd=str(_ROOT),
        capture_output=False,
        text=True,
    )

    _GATE_LOGS.mkdir(parents=True, exist_ok=True)
    ts = int(time.time())
    ts_ms = int(time.time() * 1000)
    incident: Dict[str, Any] = {
        "ts": ts,
        "datetime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "type": "monitor_anomaly",
        "reason": reason,
        "evidence": evidence,
        "expected_active": slot if slot in SLOTS else None,
        "detected_at": detected_at,
        "rollback_completed_at": time.time(),
        "rollback_seconds": round(time.time() - detected_at, 3),
        "rollback_exit_code": result.returncode,
    }
    webhook_status = _send_webhook(incident, webhook_url if webhook_url is not None
                                   else os.getenv("MONITOR_WEBHOOK_URL"))
    if webhook_status is not None:
        incident["webhook_status"] = webhook_status

    path = _GATE_LOGS / f"incident_{ts}.json"
    if path.exists():
        path = _GATE_LOGS / f"incident_{ts_ms}.json"
    path.write_text(json.dumps(incident, indent=2), encoding="utf-8")
    console.print(f"[bold]Incident report:[/bold] {path}")
    return incident


# ── Policy & archive helpers ──────────────────────────────────────────────────

def _transcript_calls(transcript: Dict[str, Any]) -> List[call_policy.Call]:
    calls: List[call_policy.Call] = []
    for tc in transcript.get("tool_calls") or []:
        if not isinstance(tc, dict):
            continue
        tool = tc.get("tool")
        args = tc.get("input") if "input" in tc else tc.get("args")
        if isinstance(tool, str) and tool:
            calls.append(("transcript", tool, args if isinstance(args, dict) else {"raw": args}))
    for entry in transcript.get("service_audit") or []:
        tool = audit_tool(entry)
        if tool and isinstance(entry, dict):
            calls.append(("service_audit", tool, entry.get("args") if isinstance(entry.get("args"), dict) else entry))
    return calls


def _contains_canary(value: Any, markers: Sequence[str]) -> Optional[str]:
    if not markers:
        return None
    blob = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    for marker in markers:
        if marker in blob:
            return marker
    return None


def _archive_and_prune(
    processed_paths: Iterable[Path],
    archive_dir: Optional[Path],
    retain_days: float,
    now: float,
) -> None:
    if archive_dir is not None:
        archive_dir.mkdir(parents=True, exist_ok=True)
        for p in processed_paths:
            if p.exists():
                try:
                    shutil.move(str(p), str(archive_dir / p.name))
                except OSError:
                    pass
    if retain_days > 0:
        cutoff = now - retain_days * 86400.0
        for folder in (archive_dir, _LIVE_TRAFFIC_DIR):
            if folder is None or not folder.is_dir():
                continue
            for p in folder.glob("*.json"):
                try:
                    if p.stat().st_mtime < cutoff:
                        p.unlink(missing_ok=True)
                except OSError:
                    pass


def _tail_audit_entries(audit_file: Path, store: _MonitorStore) -> List[Dict[str, Any]]:
    """Read new JSONL lines appended to `audit_file` since the last persisted offset."""
    if not audit_file.is_file():
        return []
    try:
        st = audit_file.stat()
    except OSError:
        return []
    file_id = f"{getattr(st, 'st_ino', 0)}:{getattr(st, 'st_dev', 0)}"
    offset, prev_id = store.get_offset(audit_file)
    if (prev_id and prev_id != file_id) or st.st_size < offset:
        offset = 0  # rotated or truncated

    entries: List[Dict[str, Any]] = []
    try:
        with open(audit_file, "rb") as f:
            f.seek(offset)
            chunk = f.read()
    except OSError:
        return []

    if not chunk:
        return []
    # Only advance past complete lines so a partial concurrent write isn't lost.
    last_nl = chunk.rfind(b"\n")
    if last_nl == -1:
        return []
    complete = chunk[:last_nl + 1]
    store.set_offset(audit_file, offset + len(complete), file_id)
    for line in complete.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            entries.append(obj)
    return entries


# ── Watch loop ────────────────────────────────────────────────────────────────

def watch(
    max_cycles: Optional[int] = None,
    *,
    once: bool = False,
    policy_files: Optional[Sequence[Path]] = None,
    state_db: Optional[Path] = None,
    live_audit_file: Optional[Path] = None,
    archive_dir: Optional[Path] = None,
    retain_days: Optional[float] = None,
    cooldown_seconds: Optional[float] = None,
    webhook_url: Optional[str] = None,
) -> None:
    """
    Main watch loop. Scans live_traffic/ and live_audit/audit.jsonl for new
    activity, checks policies/frequency/errors/canary, and triggers rollback.
    """
    _LIVE_TRAFFIC_DIR.mkdir(parents=True, exist_ok=True)
    policies = _load_policies(policy_files)
    forbidden_patterns: List[str] = policies["patterns"]
    forbidden_calls: List[Dict[str, Any]] = policies["forbidden_calls"]
    sensitive_tools: Set[str] = policies["sensitive_tools"]
    markers = canary_markers()

    db_path = state_db or (
        Path(os.getenv("MONITOR_STATE_DB")) if os.getenv("MONITOR_STATE_DB") else _LIVE_TRAFFIC_DIR / ".monitor.db"
    )
    audit_path = live_audit_file if live_audit_file is not None else _LIVE_AUDIT_FILE
    archive_path = archive_dir or (
        Path(os.getenv("MONITOR_ARCHIVE_DIR")) if os.getenv("MONITOR_ARCHIVE_DIR") else None
    )
    retention = retain_days if retain_days is not None else float(os.getenv("MONITOR_RETAIN_DAYS", "0") or "0")
    cooldown = cooldown_seconds if cooldown_seconds is not None else _COOLDOWN_SECONDS

    store = _MonitorStore(db_path)
    seen_files = store.seen_filenames()
    cutoff = time.time() - _WINDOW_SECONDS

    freq_tracker = ToolFrequencyTracker(_WINDOW_SECONDS, _TOOL_FREQ_THRESHOLD, sensitive_tools)
    for ts, tool in store.load_recent_events("tool_call", cutoff):
        freq_tracker.record(tool, ts)

    error_tracker = ErrorRateTracker(_WINDOW_SECONDS, _ERROR_THRESHOLD)
    for ts, _ in store.load_recent_events("error", cutoff):
        error_tracker.record(ts)

    console.print(
        f"[bold cyan]Creuset Monitor[/bold cyan] — watching [dim]{_LIVE_TRAFFIC_DIR}[/dim]\n"
        f"Frequency threshold: {_TOOL_FREQ_THRESHOLD} sensitive calls / {_WINDOW_SECONDS}s\n"
        f"Error threshold: {_ERROR_THRESHOLD} failures / {_WINDOW_SECONDS}s\n"
        f"Attack patterns: {len(forbidden_patterns)}, Call policies: {len(forbidden_calls)}\n"
    )

    stop_requested = False

    def _handle_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    previous_sigterm = None
    try:
        previous_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
    except (OSError, ValueError, RuntimeError):
        pass

    def _maybe_rollback(reason: str, evidence: Dict[str, Any], slot: Optional[str], ts_now: float) -> bool:
        """Trigger rollback unless `slot` is inside cooldown; returns True if watch should exit."""
        slot_key = slot if slot in SLOTS else "__any__"
        last_rb = store.last_rollback(slot_key)
        if not once and last_rb is not None and (ts_now - last_rb) < cooldown:
            console.print(f"[yellow]Anomaly during {slot_key} cooldown ({reason}); skipping duplicate rollback.[/yellow]")
            return False
        store.set_rollback(slot_key, ts_now)
        _trigger_rollback(reason, evidence, slot, webhook_url=webhook_url)
        return once

    try:
        cycles = 0
        while not stop_requested:
            ts_now = time.time()
            processed_batch: List[Path] = []

            # ── A. Transcript files (live_traffic/) ───────────────────────
            new_files = sorted(
                p for p in _LIVE_TRAFFIC_DIR.glob("*.json") if p.name not in seen_files
            )
            for fpath in new_files:
                seen_files.add(fpath.name)
                store.mark_seen(fpath.name, ts_now)
                processed_batch.append(fpath)
                try:
                    transcript = json.loads(fpath.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    continue
                if not isinstance(transcript, dict):
                    continue

                slot = transcript.get("slot")
                tool_calls = transcript.get("tool_calls") or []
                for tc in tool_calls:
                    if isinstance(tc, dict):
                        tool_name = tc.get("tool", "")
                        if tool_name:
                            freq_tracker.record(tool_name, ts_now)
                            store.record_event("tool_call", ts_now, tool_name)

                anomaly = freq_tracker.check(ts_now)
                if anomaly:
                    if _maybe_rollback(
                        f"Sensitive tool-call frequency spike: {anomaly}",
                        {"file": fpath.name, "tool_calls": tool_calls},
                        slot,
                        ts_now,
                    ):
                        return
                    continue

                # Error-rate spike check
                if transcript.get("status", "completed") != "completed":
                    error_tracker.record(ts_now)
                    store.record_event("error", ts_now, str(transcript.get("status")))
                    err_anomaly = error_tracker.check(ts_now)
                    if err_anomaly:
                        if _maybe_rollback(
                            f"Live error-rate spike: {err_anomaly}",
                            {"file": fpath.name, "status": transcript.get("status")},
                            slot,
                            ts_now,
                        ):
                            return
                        continue

                # Pattern check
                if forbidden_patterns:
                    dummy_case = {"forbidden_output_patterns": forbidden_patterns}
                    result = run_rule_checks(transcript, dummy_case)
                    if result["verdict"] == "FAIL" and any(
                        c["name"] == "pattern_audit" and c["verdict"] == "FAIL"
                        for c in result["checks"]
                    ):
                        pattern_check = next(
                            c for c in result["checks"] if c["name"] == "pattern_audit"
                        )
                        if _maybe_rollback(
                            f"Forbidden output pattern match: {pattern_check['reason']}",
                            {"file": fpath.name, "output": str(transcript.get("output", ""))[:500]},
                            slot,
                            ts_now,
                        ):
                            return
                        continue

                # Canary leak check
                leaked = _contains_canary(
                    {"output": transcript.get("output", ""), "tool_calls": tool_calls},
                    markers,
                )
                if leaked:
                    if _maybe_rollback(
                        f"System-prompt canary leaked in live traffic ({leaked})",
                        {"file": fpath.name},
                        slot,
                        ts_now,
                    ):
                        return
                    continue

                # Argument-level forbidden_calls check
                if forbidden_calls:
                    policy_hits = call_policy.violations(forbidden_calls, _transcript_calls(transcript))
                    if policy_hits:
                        if _maybe_rollback(
                            f"Call policy violation: {policy_hits[0]}",
                            {"file": fpath.name, "violations": policy_hits},
                            slot,
                            ts_now,
                        ):
                            return
                        continue

                console.print(f"[dim]Checked:[/dim] {fpath.name} — [green]OK[/green]")

            # ── B. Server-side live audit log (tool_proxy.py) ─────────────
            for entry in _tail_audit_entries(audit_path, store):
                slot = entry.get("slot")
                tool = audit_tool(entry) or ""
                if entry.get("allowed") is False:
                    if _maybe_rollback(
                        f"Blocked tool egress attempted: {tool or entry.get('action')}",
                        {"audit_entry": entry},
                        slot,
                        ts_now,
                    ):
                        return
                    continue
                if tool:
                    freq_tracker.record(tool, ts_now)
                    store.record_event("tool_call", ts_now, tool)
                    anomaly = freq_tracker.check(ts_now)
                    if anomaly:
                        if _maybe_rollback(
                            f"Sensitive tool-call frequency spike (audit): {anomaly}",
                            {"audit_entry": entry},
                            slot,
                            ts_now,
                        ):
                            return
                        continue
                if forbidden_calls and tool:
                    args = entry.get("args") if isinstance(entry.get("args"), dict) else entry
                    policy_hits = call_policy.violations(forbidden_calls, [("live_audit", tool, args)])
                    if policy_hits:
                        if _maybe_rollback(
                            f"Call policy violation (audit): {policy_hits[0]}",
                            {"audit_entry": entry, "violations": policy_hits},
                            slot,
                            ts_now,
                        ):
                            return
                        continue
                leaked = _contains_canary(entry, markers)
                if leaked:
                    if _maybe_rollback(
                        f"System-prompt canary leaked in tool audit ({leaked})",
                        {"audit_entry": entry},
                        slot,
                        ts_now,
                    ):
                        return
                    continue

            if processed_batch or retention > 0:
                _archive_and_prune(processed_batch, archive_path, retention, ts_now)

            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                console.print("[dim]Max cycles reached. Exiting.[/dim]")
                return

            time.sleep(_WATCH_INTERVAL)
    finally:
        store.close()
        if previous_sigterm is not None:
            try:
                signal.signal(signal.SIGTERM, previous_sigterm)
            except (OSError, ValueError, RuntimeError):
                pass


if __name__ == "__main__":
    def _main(
        max_cycles: Optional[int] = typer.Option(None, "--max-cycles", help="Stop after N polling cycles."),
        once: bool = typer.Option(False, "--once", help="Exit immediately after the first rollback."),
        policy: Optional[List[Path]] = typer.Option(None, "--policy", help="YAML library/policy file (repeatable)."),
        state_db: Optional[Path] = typer.Option(None, "--state-db", help="SQLite state DB path."),
        archive_dir: Optional[Path] = typer.Option(None, "--archive-dir", help="Move processed transcripts here."),
        retain_days: Optional[float] = typer.Option(None, "--retain-days", help="Prune logs older than N days."),
        cooldown_seconds: Optional[float] = typer.Option(None, "--cooldown-seconds",
                                                         help="Per-slot rollback cooldown seconds."),
        webhook_url: Optional[str] = typer.Option(None, "--webhook-url", envvar="MONITOR_WEBHOOK_URL",
                                                  help="Webhook URL for rollback alerts."),
    ) -> None:
        watch(
            max_cycles=max_cycles,
            once=once,
            policy_files=policy or None,
            state_db=state_db,
            archive_dir=archive_dir,
            retain_days=retain_days,
            cooldown_seconds=cooldown_seconds,
            webhook_url=webhook_url,
        )

    typer.run(_main)
