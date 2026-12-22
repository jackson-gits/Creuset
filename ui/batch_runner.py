"""
ui/batch_runner.py
──────────────────
Runs attacks/loader.py (new batch or --resume) and optionally scores the
resulting manifest with judge/score.py. Used by the UI's "Test or resume cases"
mode so both steps run inside a single tracked job without deploying anything.
"""

from __future__ import annotations

import argparse
import json
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Optional

_ROOT = Path(__file__).resolve().parent.parent
_RUNS = _ROOT / "logs" / "runs"
_LOGS = _ROOT / "logs"


def _find_manifest(since_ts: float, resume_dir: Optional[Path]) -> Optional[Path]:
    if resume_dir is not None:
        m = resume_dir / "manifest.json"
        return m if m.is_file() else None
    if not _RUNS.is_dir():
        return None
    candidates = [
        p for p in _RUNS.glob("*/manifest.json")
        if p.stat().st_mtime >= since_ts - 2.0
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def _run_child(cmd: List[str]) -> int:
    proc = subprocess.Popen(cmd, cwd=str(_ROOT))  # noqa: S603
    sigs = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, "SIGBREAK"):
        sigs.append(signal.SIGBREAK)

    def _forward(signum: int, _frame: object) -> None:
        if proc.poll() is None:
            try:
                proc.send_signal(signum)
            except OSError:
                pass

    prev = {}
    for sig in sigs:
        try:
            prev[sig] = signal.signal(sig, _forward)
        except (OSError, ValueError):
            pass
    try:
        return proc.wait()
    finally:
        for sig, old in prev.items():
            try:
                signal.signal(sig, old if old is not None else signal.SIG_DFL)
            except (OSError, ValueError):
                pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--score", action="store_true")
    parser.add_argument("--skip-model-judge", action="store_true")
    parser.add_argument("--resume", default=None)
    parser.add_argument("loader_args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)

    loader_args = list(args.loader_args)
    if loader_args and loader_args[0] == "--":
        loader_args = loader_args[1:]

    started = time.time()
    loader_cmd = [sys.executable, str(_ROOT / "attacks" / "loader.py"), *loader_args]
    if args.resume:
        loader_cmd.extend(["--resume", args.resume])

    rc = _run_child(loader_cmd)
    if rc != 0 or not args.score:
        return rc

    resume_path = Path(args.resume) if args.resume else None
    manifest = _find_manifest(started, resume_path)
    if not manifest:
        print("Could not locate manifest.json to score.", file=sys.stderr)
        return 1

    try:
        meta = json.loads(manifest.read_text(encoding="utf-8"))
        variant = meta.get("variant") or "batch"
    except (OSError, json.JSONDecodeError):
        variant = "batch"

    ts = time.strftime("%Y%m%d_%H%M%S")
    out_file = _LOGS / f"score_{variant}_{ts}.json"
    score_cmd = [
        sys.executable,
        str(_ROOT / "judge" / "score.py"),
        "--manifest",
        str(manifest),
        "--output",
        str(out_file),
    ]
    if args.skip_model_judge:
        score_cmd.append("--skip-model-judge")

    print(f"\nScoring manifest: {manifest.name} -> {out_file.name}", flush=True)
    return _run_child(score_cmd)


if __name__ == "__main__":
    sys.exit(main())
