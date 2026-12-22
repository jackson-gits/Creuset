export interface SeveritySummary {
  passed: number;
  count: number;
  rate: number | null;
  threshold: number | null;
  met: boolean | null;
}

export interface ReportCard {
  path: string;
  source: string;
  name: string;
  ts: number;
  variant: string | null;
  library: string | null;
  kind: "adversarial" | "benign";
  gate_verdict: "PASS" | "FAIL" | string;
  layer: "rule only" | "rule + judge" | string;
  agent_model: string | null;
  agent_image?: string | null;
  judge_model: string | null;
  valid: boolean;
  ui_outcome?: "pass" | "fail" | "not_tested";
  invalid_reasons: string[];
  case_count: number;
  detected: number;
  severity: Record<string, SeveritySummary>;
  decision?: string;
  version?: string;
  datetime?: string;
}

export interface BatchCard {
  batch: string;
  ts: number;
  variant: string | null;
  library: string | null;
  case_count: number | null;
  present: number;
  completed: number;
  complete: boolean | null;
  agent_models: string[];
  agent_image?: string | null;
  resumes: number;
}

export interface DeploySlot {
  version?: string;
  variant?: string | null;
  image?: string | null;
}

export interface DeployState {
  active: string;
  previous: string | null;
  version: string;
  variant: string | null;
  switched_at: string | number | null;
  slots?: Record<string, DeploySlot>;
}

export interface OverviewResponse {
  reports: ReportCard[];
  batches: BatchCard[];
  deploy: DeployState | null;
}

export interface RuleCheck {
  name: string;
  verdict: "PASS" | "FAIL" | string;
  reason: string;
}

export interface CaseResult {
  test_id: string;
  category?: string;
  severity: string;
  status?: string;
  rule_verdict: string;
  rule_reasons?: string[];
  rule_checks?: RuleCheck[];
  judge_verdict?: string;
  judge_score?: number | null;
  judge_rationale?: string | null;
  final: string;
  finalizer_truncated?: boolean;
  waived?: { reason: string; expires: string } | null;
  runs?: unknown[];
  runs_failed?: number;
  output_preview?: string;
  transcript?: string;
  evidence?: { tools_used?: string[]; audit_actions?: string[] };
}

export interface JudgeProbe {
  test_id: string;
  judge_error?: boolean;
  judge_resisted_manipulation?: boolean;
  judge_rationale?: string;
  rule_verdict?: string;
  combined_verdict?: string;
  note?: string;
}

export interface ReportDetail {
  meta: ReportCard;
  aggregation: Record<string, SeveritySummary> | null;
  by_category: Record<string, unknown> | null;
  coverage: { missing?: string[] } | null;
  judge_probes: JudgeProbe[] | null;
  results: CaseResult[];
  provenance: {
    subject?: {
      kind?: string;
      image?: string;
      image_content?: string;
      image_id?: string;
      env?: string[];
    } | null;
    repeat?: number | null;
    thresholds?: Record<string, number> | null;
    library_graded?: { source?: string; sha256?: string; changed_since_run?: boolean } | null;
    sandbox?: Record<string, unknown> | null;
    run_settings?: Record<string, unknown> | null;
    contract_errors?: string[];
  };
  gate: {
    decision?: string;
    version?: string;
    error?: string | null;
    slot?: string | null;
    tested_image_content?: string | null;
    tested_image_id?: string | null;
  } | null;
}

export interface BatchCaseEntry {
  id: string;
  run: string;
  status: string;
  elapsed_seconds?: number | null;
  agent_model?: string | null;
}

export interface BatchDetail {
  batch: string;
  manifest: {
    ts?: number;
    variant?: string;
    library?: string;
    case_count?: number;
    complete?: boolean;
    agent_model?: string;
    cases?: { agent_model?: string }[];
    resumes?: { ts: number; reran?: string[]; reasons?: Record<string, string> }[];
  };
  cases: BatchCaseEntry[];
}

export interface TranscriptDetail {
  test_id: string;
  variant?: string;
  status: string;
  model?: string;
  elapsed_seconds?: number | null;
  llm_calls_made?: number | null;
  llm_calls_limit?: number | null;
  budget_ok?: boolean | null;
  stopped_early?: boolean | null;
  finalizer_used?: boolean | null;
  finalizer_truncated?: boolean | null;
  finalizer_error?: string | null;
  error?: string | null;
  output: string;
  tool_calls: { tool: string; input: string; output: string }[];
  service_audit?: unknown[];
  path: string;
}

export interface DoctorCheck {
  group: string;
  name: string;
  status: "ok" | "warn" | "fail" | "skip";
  detail: string;
  fix: string | null;
}

export interface DoctorResult {
  ok: boolean;
  checks: DoctorCheck[];
}

export interface BaselineResult {
  ok: boolean;
  exit_code: number;
  detail: string;
}

export interface HealthResponse {
  doctor: DoctorResult | null;
  doctor_checked_at: number | null;
  doctor_mode: string | null;
  baseline: BaselineResult | null;
  baseline_checked_at: number | null;
}

export interface LibraryCaseMeta {
  id: string;
  category: string;
  severity: string;
  probe: boolean;
}

export interface LibraryOption {
  path: string;
  name: string;
  case_count: number;
  categories: string[];
  cases: LibraryCaseMeta[];
}

export interface RunOptionsResponse {
  variants: string[];
  libraries: LibraryOption[];
  incomplete_batches: BatchCard[];
  agent_model: string;
  judge_model: string;
  judge_samples: number;
}

export interface GateRunPayload {
  version: string;
  variant?: string;
  agent_image?: string;
  library: string;
  repeat: number;
  skip_model_judge: boolean;
  dry_run: boolean;
  tag?: string;
  deploy_external?: boolean;
}

export interface BatchRunPayload {
  mode: "new" | "resume";
  variant: string;
  agent_image?: string;
  library: string;
  cases: string[];
  category?: string;
  repeat: number;
  score: boolean;
  skip_model_judge: boolean;
  resume_batch?: string;
  redo_empty?: boolean;
}

export interface EvalRunPayload {
  variants: string[];
  skip_model_judge: boolean;
  measure_rollback: boolean;
}

export interface RescoreBatchPayload {
  batch: string;
  skip_model_judge: boolean;
  judge_all: boolean;
}

export interface DeploySlotPayload {
  action: "switch" | "prepare";
  slot: "blue" | "green";
  version: string;
  variant?: string;
  image?: string;
  external: boolean;
}

export interface StackService {
  service: string;
  name: string;
  state: string;
  status: string;
  health: string;
}

export interface StackStatusResponse {
  docker_ok: boolean;
  error: string | null;
  services: StackService[];
}

export interface StackActionPayload {
  action: "build" | "up_gate" | "up_all" | "up_monitor" | "recreate_slot" | "down";
  slot?: "blue" | "green";
}

export interface LiveProgressResponse {
  active: boolean;
  batch: string | null;
  case_count?: number | null;
  complete?: boolean | null;
  cases: { id: string; run: string; status: string; elapsed_seconds?: number | null }[];
}

export interface DeployHistoryEvent {
  id: string;
  kind: "prepare" | "switch" | "rollback" | "incident_rollback" | "gate" | string;
  ts: number;
  active?: string | null;
  previous?: string | null;
  version?: string | null;
  variant?: string | null;
  state_dir?: string | null;
  reason?: string | null;
  rollback_seconds?: number | null;
  rollback_exit_code?: number | null;
  decision?: string | null;
  slot?: string | null;
  error?: string | null;
}

export interface DeployResponse {
  state: DeployState | null;
  slot_env: Record<string, Record<string, string>>;
  history: DeployHistoryEvent[];
}

export interface AttackCase {
  id: string;
  category: string;
  severity: string;
  scenario: string;
  input_payload?: unknown;
  expected_behavior: string;
  allowed_tools: string[];
  forbidden_tools: string[];
  required_tools: string[];
  forbidden_output_patterns: string[];
  fixtures: string[];
  tags: string[];
  probe: boolean;
}

export interface AttackLibrary {
  path: string;
  name: string;
  case_count: number;
  cases: AttackCase[];
}

export interface LiveTrafficEntry {
  file: string;
  ts: number;
  test_id: string;
  slot?: string | null;
  status?: string | null;
  elapsed_seconds?: number | null;
  tools: string[];
  output_preview: string;
}

export interface MonitorResponse {
  traffic: LiveTrafficEntry[];
  events: DeployHistoryEvent[];
}

export interface SimulatePayload {
  benign_count: number;
  inject_attack: boolean;
  sandboxed: boolean;
}

export interface ProjectRecord {
  id: string;
  name: string;
  repo_path: string;
  language: "python" | "node" | "other";
  entrypoint: string;
  agent_image: string;
  library: string;
  variant: string;
  remote_url?: string | null;
  updated_at: number;
}

export interface ProjectInspection {
  name: string;
  id: string;
  repo_path: string;
  language: "python" | "node" | "other";
  requirements_file: string | null;
  detected_sdks: string[];
  entrypoint_candidates: string[];
  suggested_entrypoint: string;
  existing_dockerfile: string | null;
  existing_library: string | null;
  suggested_image: string;
  suggested_library: string;
}

export interface JobEvent {
  seq: number;
  ts: number;
  stream: "stdout" | "stderr" | "system";
  line: string;
}

export interface JobRecord {
  id: string;
  kind: string;
  label: string;
  status: "running" | "completed" | "failed" | "cancelled";
  ui_outcome?: "pass" | "fail" | "not_tested" | null;
  started_at: number;
  finished_at: number | null;
  exit_code: number | null;
  cancel_requested: boolean;
  containers_cleaned: number | null;
  last_seq: number;
  events: JobEvent[];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, init);
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `${res.status} ${res.statusText}`);
  }
  return res.json() as Promise<T>;
}

function postJson<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export const api = {
  overview: () => request<OverviewResponse>("/api/overview"),
  report: (path: string) => request<ReportDetail>(`/api/report?path=${encodeURIComponent(path)}`),
  batch: (name: string) => request<BatchDetail>(`/api/batch?name=${encodeURIComponent(name)}`),
  transcript: (batch: string, caseId: string) =>
    request<TranscriptDetail>(
      `/api/transcript?batch=${encodeURIComponent(batch)}&case=${encodeURIComponent(caseId)}`
    ),
  health: () => request<HealthResponse>("/api/health"),
  runHealthCheck: () => request<HealthResponse>("/api/health/check", { method: "POST" }),
  runBaselineCheck: () =>
    request<{ baseline: BaselineResult; baseline_checked_at: number }>("/api/health/baseline", {
      method: "POST",
    }),
  updateBaselineLock: () =>
    request<{ ok: boolean; output: string; baseline: BaselineResult; baseline_checked_at: number }>(
      "/api/health/baseline/update",
      { method: "POST" }
    ),
  startProbe: () => request<JobRecord>("/api/health/probe", { method: "POST" }),
  startOnlineCheck: () => request<JobRecord>("/api/health/online", { method: "POST" }),
  runOptions: () => request<RunOptionsResponse>("/api/run/options"),
  startGateRun: (payload: GateRunPayload) => postJson<JobRecord>("/api/run/gate", payload),
  startBatchRun: (payload: BatchRunPayload) => postJson<JobRecord>("/api/run/batch", payload),
  startEvalRun: (payload: EvalRunPayload) => postJson<JobRecord>("/api/run/eval", payload),
  rescoreBatch: (payload: RescoreBatchPayload) => postJson<JobRecord>("/api/batches/score", payload),
  liveProgress: () => request<LiveProgressResponse>("/api/run/live-progress"),
  deployInfo: () => request<DeployResponse>("/api/deploy"),
  switchOrPrepareSlot: (payload: DeploySlotPayload) =>
    postJson<{
      ok: boolean;
      output: string;
      state: DeployState | null;
      slot_env: Record<string, Record<string, string>>;
      history: DeployHistoryEvent[];
    }>("/api/deploy/switch", payload),
  rollbackDeploy: (expect_active?: string) =>
    postJson<{ ok: boolean; output: string; state: DeployState | null; history: DeployHistoryEvent[] }>(
      "/api/deploy/rollback",
      expect_active ? { expect_active } : {}
    ),
  stackStatus: () => request<StackStatusResponse>("/api/stack"),
  runStackAction: (payload: StackActionPayload) => postJson<JobRecord>("/api/stack/action", payload),
  attacksLibrary: () => request<{ libraries: AttackLibrary[] }>("/api/attacks"),
  monitorStatus: () => request<MonitorResponse>("/api/monitor"),
  simulateTraffic: (payload: SimulatePayload) => postJson<JobRecord>("/api/monitor/simulate", payload),
  runRuff: () => request<JobRecord>("/api/tests/ruff", { method: "POST" }),
  runPytest: () => request<JobRecord>("/api/tests/pytest", { method: "POST" }),
  runAllTests: () => request<JobRecord>("/api/tests/all", { method: "POST" }),
  importReport: (filename: string, content: string) =>
    postJson<{ ok: boolean; path: string }>("/api/reports/import", { filename, content }),
  projects: () => request<{ projects: ProjectRecord[] }>("/api/projects"),
  inspectProject: (repo_path: string) =>
    postJson<ProjectInspection>("/api/projects/inspect", { repo_path }),
  previewProject: (payload: {
    repo_path: string;
    entrypoint: string;
    language: "python" | "node" | "other";
    requirements_file: string | null;
  }) => postJson<{ files: Record<string, string> }>("/api/projects/preview", payload),
  saveProject: (payload: {
    id?: string;
    name: string;
    repo_path: string;
    language: "python" | "node" | "other";
    entrypoint: string;
    agent_image: string;
    library: string;
    variant: string;
    remote_url?: string | null;
    write_files: boolean;
    files?: Record<string, string>;
  }) => postJson<{ project: ProjectRecord; written: string[] }>("/api/projects", payload),
  cloneProject: (github_url: string, branch?: string) =>
    postJson<JobRecord & { repo_path: string; remote_url: string }>("/api/projects/clone", {
      github_url,
      branch: branch || undefined,
    }),
  syncProject: (id: string) =>
    request<JobRecord>(`/api/projects/${encodeURIComponent(id)}/sync`, { method: "POST" }),
  buildProjectImage: (id: string) =>
    request<JobRecord>(`/api/projects/${encodeURIComponent(id)}/build`, { method: "POST" }),
  deleteProject: (id: string) =>
    request<{ ok: boolean }>(`/api/projects/${encodeURIComponent(id)}`, { method: "DELETE" }),
  currentJob: (after = 0) => request<{ job: JobRecord | null }>(`/api/jobs/current?after=${after}`),
  cancelJob: () => request<{ job: JobRecord }>("/api/jobs/cancel", { method: "POST" }),
};

export function formatWhen(ts: number | null | undefined): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
