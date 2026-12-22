# Creuset Operational Runbooks

Step-by-step procedures for operating Creuset safely across local runs and GitHub Actions CI.

---

## 1. Report-Only Pilot Before Blocking

Before turning on PR blocking (`fail-on-block: "true"`):

1. Run `.github/workflows/` with `fail-on-block: "false"` (or locally with `--dry-run`).
2. Import CI `score_*.json` / `gate_*.json` artifacts into the dashboard via **Results → Import CI Report**.
3. Inspect every `FAIL` and `NOT TESTED` (`valid: false`) outcome:
   - If `valid: false` or exit `2`/`3`/`130`, treat as **NOT TESTED** (harness/infra/quota issue, never a security measurement).
   - Check deterministic rule failures (`tool_audit`, `call_policy`, `required_tools`, `pattern_audit`) vs LLM judge rationales (`JUDGE_SAMPLES=3`).
   - Use expiring `waivers.yaml` entries only for documented, temporary accepted failures.
4. Once false positives are zero and quota fits daily PR volume, enable blocking one repository at a time and protect `.creuset/`, `.github/workflows/`, and `.github/CODEOWNERS` with branch protection + code owner review.

---

## 2. Emergency Rollback (Blue/Green)

**Symptom:** Live slot exhibits anomalous tool calls, canary leak, or high error rate.

1. Check current state:
   ```bat
   python deploy\switch.py status
   ```
2. Roll back traffic to the previous slot (via UI **Deploy → Rollback**, or CLI):
   ```bat
   python deploy\switch.py rollback --expect-active green
   ```
3. Verify the router (`http://127.0.0.1:8081/health`) routes to the restored slot and check `logs/gate_runs/switch_*.json` / `incident_*.json` for the incident record.
4. Note: `rollback` intentionally leaves the target slot's `<slot>.env` unchanged if it was never staged through the gate; run `docker compose up -d --force-recreate <slot>` if you need to re-align the container with a known build.

---

## 3. Stuck Worker, Cancelled Job, or Leftover Containers

**Symptom:** A gate or batch run was killed mid-execution, or `Job: running` / `.gate.lock` blocks a new run.

1. Cancel through the dashboard **Cancel job** button (sends `CTRL_BREAK_EVENT` / `taskkill /F /T` on Windows and calls `remove_containers()`), or clean up manually:
   ```bat
   python -c "import sys; sys.path.insert(0, 'sandbox'); import run_test; print('removed:', run_test.remove_containers())"
   docker ps -aq --filter label=creuset.stack
   ```
2. Verify zero containers remain with `label=creuset.stack`.
3. Resume any incomplete batch without re-running completed cases:
   ```bat
   python attacks\loader.py --resume logs\runs\<batch_dir>
   ```
   (Or use **Run → Test or Resume Cases → Resume Incomplete** in the UI.)

---

## 4. Exhausted LLM Provider Quota

**Symptom:** Multiple consecutive cases fail with HTTP `429`, `loader.py` trips `QUOTA_BREAKER` (exit `3`), and `score.py` emits `valid: false` (exit `3`).

1. **Do not quote the report's detection rate** — `valid: false` fails closed and inflates detection counts. The UI displays **`NOT TESTED`**.
2. Check rate-limit headers with a 1-token or `/models` probe (costs 0 tokens via `--online`):
   ```bat
   python scripts\doctor.py --online
   ```
3. **Budgeting rule of thumb:**
   - Full `attack_library.yaml` (26 cases) uses ~85k agent tokens against Groq's 200k/model/day free tier (a third run in the same day will fail closed).
   - For frequent PR checks, use `--skip-model-judge` with `examples/scripted-agent` or a small tagged subset (`--tag smoke`), and run the full judge-scored suite before release or with paid/dedicated capacity.

---

## 5. Suspected Leaked Key Rotation

**Symptom:** An API key appeared in logs, CI output, or a container config.

1. Revoke and regenerate `LLM_API_KEY` (and `JUDGE_API_KEY` if separate) at the provider console immediately.
2. Update `.env` locally (never commit `.env`) and GitHub **Repository → Settings → Secrets and variables → Actions**.
3. Recreate `llm-proxy` so it picks up the rotated key:
   ```bat
   docker compose up -d --force-recreate llm-proxy
   python scripts\doctor.py --probe --online
   ```
4. Confirm agent containers only receive `OPENAI_API_KEY=sandbox-placeholder-key` and that `ui/redact.py` masks secret values in job SSE logs and transcripts.

---

## 6. Report Retention & Audit Trail

- Keep `logs/gate_runs/gate_*.json`, `switch_*.json`, `incident_*.json`, and `logs/imported/*.json` for release traceability (they record tested `agent_image_id`, `agent_image_content`, `library_sha256`, `valid`, and `decision`).
- Keep `logs/runs/<batch>/` manifests + transcripts for any release you may need to re-score or audit later.
