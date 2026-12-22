"""
ui/jobs.py
──────────
Single-job subprocess runner with SSE log streaming and Windows-safe cleanup.

Only one background job runs at a time. Output lines are buffered in memory so
a browser refresh reconnects to the running (or most recently finished) job
without losing state or output.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, Iterator, List, Optional

from ui.redact import redact_secrets

_ROOT = Path(__file__).resolve().parent.parent
_MAX_EVENTS = 2000


def _cleanup_sandbox_containers() -> int:
    """Force-remove any leftover creuset test containers/volumes."""
    sandbox_dir = str(_ROOT / "sandbox")
    if sandbox_dir not in sys.path:
        sys.path.insert(0, sandbox_dir)
    try:
        from run_test import remove_containers  # noqa: WPS433
        return remove_containers()
    except Exception:  # pylint: disable=broad-except
        return 0


@dataclass
class JobEvent:
    seq: int
    ts: float
    stream: str  # "stdout" | "stderr" | "system"
    line: str

    def to_dict(self) -> Dict[str, Any]:
        return {"seq": self.seq, "ts": self.ts, "stream": self.stream, "line": self.line}


@dataclass
class JobRecord:
    id: str
    kind: str
    label: str
    cmd: List[str]
    status: str = "running"  # "running" | "completed" | "failed" | "cancelled"
    started_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None
    exit_code: Optional[int] = None
    cancel_requested: bool = False
    containers_cleaned: Optional[int] = None
    events: Deque[JobEvent] = field(default_factory=lambda: deque(maxlen=_MAX_EVENTS))
    _next_seq: int = 1
    _proc: Optional[subprocess.Popen[str]] = None
    _cond: threading.Condition = field(default_factory=threading.Condition)

    def append_event(self, stream: str, line: str) -> JobEvent:
        clean_line = redact_secrets(line)
        with self._cond:
            ev = JobEvent(seq=self._next_seq, ts=time.time(), stream=stream, line=clean_line)
            self._next_seq += 1
            self.events.append(ev)
            self._cond.notify_all()
            return ev

    def summary(self, after_seq: int = 0) -> Dict[str, Any]:
        with self._cond:
            events = [e.to_dict() for e in self.events if e.seq > after_seq]
            ui_outcome: Optional[str] = None
            if self.kind in ("run_gate", "run_batch") and self.status != "running":
                if self.status == "completed" and self.exit_code == 0:
                    ui_outcome = "pass"
                elif self.status == "cancelled" or self.exit_code in (2, 3, 130, -1, None):
                    ui_outcome = "not_tested"
                else:
                    ui_outcome = "fail"
            return {
                "id": self.id,
                "kind": self.kind,
                "label": self.label,
                "status": self.status,
                "ui_outcome": ui_outcome,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "exit_code": self.exit_code,
                "cancel_requested": self.cancel_requested,
                "containers_cleaned": self.containers_cleaned,
                "last_seq": self._next_seq - 1,
                "events": events,
            }


class JobBusyError(RuntimeError):
    """Raised when attempting to start a job while another is already running."""


class JobManager:
    """Manages at most one active subprocess job and streams its output via SSE."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._current: Optional[JobRecord] = None

    def current(self, after_seq: int = 0) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._current
        return job.summary(after_seq=after_seq) if job else None

    def is_running(self) -> bool:
        with self._lock:
            return self._current is not None and self._current.status == "running"

    def start(self, kind: str, label: str, cmd: List[str],
              cwd: Path = _ROOT, env: Optional[Dict[str, str]] = None,
              strip_secrets: bool = False) -> Dict[str, Any]:
        with self._lock:
            if self._current is not None and self._current.status == "running":
                raise JobBusyError(f"Another job is already running: {self._current.label}")
            job = JobRecord(id=uuid.uuid4().hex[:12], kind=kind, label=label, cmd=cmd)
            self._current = job

        merged_env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", **(env or {})}
        if strip_secrets:
            for key in ("LLM_API_KEY", "JUDGE_API_KEY", "ROUTER_API_KEY",
                        "MONITOR_WEBHOOK_URL", "GITHUB_TOKEN", "GH_TOKEN"):
                merged_env.pop(key, None)
        kwargs: Dict[str, Any] = {
            "cwd": str(cwd),
            "env": merged_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "bufsize": 1,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True

        job.append_event("system", f"Started: {label}")
        try:
            proc = subprocess.Popen(cmd, **kwargs)  # noqa: S603
        except OSError as e:
            job.append_event("stderr", f"Failed to launch process: {e}")
            with job._cond:
                job.status = "failed"
                job.exit_code = -1
                job.finished_at = time.time()
                job._cond.notify_all()
            return job.summary()

        job._proc = proc
        threading.Thread(target=self._watch_job, args=(job, proc), daemon=True).start()
        return job.summary()

    def _watch_job(self, job: JobRecord, proc: subprocess.Popen[str]) -> None:
        def _pump(pipe: Any, stream_name: str) -> None:
            if pipe is None:
                return
            try:
                for raw in iter(pipe.readline, ""):
                    job.append_event(stream_name, raw.rstrip("\r\n"))
            finally:
                pipe.close()

        t_out = threading.Thread(target=_pump, args=(proc.stdout, "stdout"), daemon=True)
        t_err = threading.Thread(target=_pump, args=(proc.stderr, "stderr"), daemon=True)
        t_out.start()
        t_err.start()

        rc = proc.wait()
        t_out.join(timeout=5)
        t_err.join(timeout=5)

        cleaned: Optional[int] = None
        if job.cancel_requested:
            cleaned = _cleanup_sandbox_containers()
            if cleaned:
                job.append_event("system", f"Cleaned up {cleaned} sandbox container(s).")

        with job._cond:
            job.exit_code = rc
            job.finished_at = time.time()
            job.containers_cleaned = cleaned
            if job.cancel_requested:
                job.status = "cancelled"
            elif rc == 0:
                job.status = "completed"
            else:
                job.status = "failed"
            job._cond.notify_all()

        job.append_event("system", f"Finished with status={job.status} (exit={rc})")

    def cancel(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._current
        if job is None:
            return None
        if job.status != "running" or job._proc is None:
            return job.summary()

        job.cancel_requested = True
        job.append_event("system", "Cancellation requested; stopping process...")
        proc = job._proc

        def _terminate_tree() -> None:
            try:
                if proc.poll() is None:
                    if os.name == "nt":
                        try:
                            os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
                        except OSError:
                            pass
                    else:
                        try:
                            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                        except OSError:
                            proc.terminate()

                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.15)

                if proc.poll() is None:
                    job.append_event("system", "Process did not exit gracefully; force-killing tree...")
                    if os.name == "nt":
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                            capture_output=True,
                            timeout=15,
                            check=False,
                        )
                    else:
                        try:
                            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                        except OSError:
                            proc.kill()
            finally:
                cleaned = _cleanup_sandbox_containers()
                if cleaned:
                    job.append_event("system", f"Force-removed {cleaned} container(s).")

        threading.Thread(target=_terminate_tree, daemon=True).start()
        return job.summary()

    def stream_sse(self, after_seq: int = 0) -> Iterator[str]:
        with self._lock:
            job = self._current
        if job is None:
            yield 'event: done\ndata: {"status": "idle"}\n\n'
            return

        cursor = after_seq
        while True:
            with job._cond:
                pending = [e for e in job.events if e.seq > cursor]
                status = job.status
                if not pending and status == "running":
                    job._cond.wait(timeout=15.0)
                    pending = [e for e in job.events if e.seq > cursor]
                    status = job.status

            if pending:
                import json
                for ev in pending:
                    cursor = ev.seq
                    payload = json.dumps(ev.to_dict())
                    yield f"id: {ev.seq}\nevent: log\ndata: {payload}\n\n"
            elif status == "running":
                # Keepalive comment so proxies/browsers don't time out the SSE stream
                yield ": keepalive\n\n"

            if status != "running":
                import json
                # Flush any final events appended right as status flipped
                with job._cond:
                    tail = [e for e in job.events if e.seq > cursor]
                for ev in tail:
                    cursor = ev.seq
                    yield f"id: {ev.seq}\nevent: log\ndata: {json.dumps(ev.to_dict())}\n\n"
                yield f"event: done\ndata: {json.dumps(job.summary(after_seq=cursor))}\n\n"
                return


job_manager = JobManager()
