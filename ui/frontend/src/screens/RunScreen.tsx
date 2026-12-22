import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Play,
  RotateCcw,
  ShieldAlert,
  Square,
} from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { OutcomeBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { LivePipeline2D } from "@/components/GateCharts2D";
import {
  api,
  formatWhen,
  type BatchRunPayload,
  type EvalRunPayload,
  type GateRunPayload,
  type JobRecord,
  type ProjectRecord,
} from "@/lib/api";

interface RunScreenProps {
  job: JobRecord | null;
  onStartGate: (payload: GateRunPayload) => Promise<void>;
  onStartBatch: (payload: BatchRunPayload) => Promise<void>;
  onStartEval: (payload: EvalRunPayload) => Promise<void>;
  onCancelJob: () => void;
  initialResumeBatch?: string | null;
  activeProject?: ProjectRecord | null;
}

export function RunScreen({
  job,
  onStartGate,
  onStartBatch,
  onStartEval,
  onCancelJob,
  initialResumeBatch = null,
  activeProject = null,
}: RunScreenProps) {
  const optionsQuery = useQuery({
    queryKey: ["run-options"],
    queryFn: api.runOptions,
  });

  const isRunning = job?.status === "running";
  const isRunJob = job?.kind === "run_gate" || job?.kind === "run_batch" || job?.kind === "run_eval";

  const progressQuery = useQuery({
    queryKey: ["live-progress", job?.id, job?.status],
    queryFn: api.liveProgress,
    enabled: Boolean(isRunJob && job?.kind !== "run_eval"),
    refetchInterval: isRunning && isRunJob && job?.kind !== "run_eval" ? 2000 : false,
  });

  const [mode, setMode] = useState<"gate" | "batch" | "eval">(initialResumeBatch ? "batch" : "gate");

  // Gate Run state
  const [version, setVersion] = useState("v1.0.0");
  const [subjectKind, setSubjectKind] = useState<"variant" | "image">(
    activeProject ? "image" : "variant"
  );
  const [variant, setVariant] = useState(activeProject?.variant ?? "hardened");
  const [agentImage, setAgentImage] = useState(activeProject?.agent_image ?? "");
  const [deployExternal, setDeployExternal] = useState(false);
  const [library, setLibrary] = useState(() => {
    if (!activeProject) return "attacks/attack_library.yaml";
    const lp = activeProject.library.replace(/\\/g, "/");
    return lp.includes(":") || lp.startsWith("/")
      ? activeProject.library
      : `${activeProject.repo_path.replace(/[\\/]+$/, "")}\\${activeProject.library}`;
  });
  const [repeat, setRepeat] = useState(1);
  const [skipJudge, setSkipJudge] = useState(false);
  const [dryRun, setDryRun] = useState(true);
  const [tag, setTag] = useState("");

  // Eval benchmark state
  const [evalVariants, setEvalVariants] = useState<string[]>(["naive", "hardened", "broken"]);
  const [measureRollback, setMeasureRollback] = useState(true);

  // Batch / Resume state
  const [batchSubMode, setBatchSubMode] = useState<"new" | "resume">(
    initialResumeBatch ? "resume" : "new"
  );
  const [categoryFilter, setCategoryFilter] = useState<string>("");
  const [selectedCases, setSelectedCases] = useState<string[]>([]);
  const [scoreAfter, setScoreAfter] = useState(true);
  const [resumeBatch, setResumeBatch] = useState<string>(initialResumeBatch ?? "");
  const [redoEmpty, setRedoEmpty] = useState(false);

  // Confirmation modal state
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const opts = optionsQuery.data;
  const libraries = opts?.libraries ?? [];
  const activeLib = libraries.find((l) => l.path === library) ?? libraries[0];

  const filteredLibCases = useMemo(() => {
    if (!activeLib) return [];
    if (!categoryFilter) return activeLib.cases;
    return activeLib.cases.filter((c) => c.category === categoryFilter);
  }, [activeLib, categoryFilter]);

  const effectiveCaseCount = useMemo(() => {
    if (mode === "eval") {
      const adv = libraries.find((l) => l.path === "attacks/attack_library.yaml")?.case_count ?? 26;
      const ben = libraries.find((l) => l.path === "attacks/benign_tasks.yaml")?.case_count ?? 10;
      return evalVariants.length * (adv + ben);
    }
    if (mode === "batch" && batchSubMode === "resume") {
      const b = opts?.incomplete_batches.find((x) => x.batch === resumeBatch);
      if (!b) return 0;
      return Math.max(0, (b.case_count ?? b.present) - b.completed);
    }
    if (mode === "batch" && selectedCases.length > 0) {
      return selectedCases.length;
    }
    if (mode === "batch" && categoryFilter) {
      return filteredLibCases.length;
    }
    return activeLib?.case_count ?? 0;
  }, [mode, libraries, evalVariants, batchSubMode, opts, resumeBatch, selectedCases, categoryFilter, filteredLibCases, activeLib]);

  const totalAgentRuns = mode === "eval" ? effectiveCaseCount : effectiveCaseCount * repeat;
  const isScripted =
    mode !== "eval" && subjectKind === "image" && agentImage.toLowerCase().includes("scripted");
  const estAgentTokens = isScripted ? 0 : totalAgentRuns * 3300;
  const judgeSamples = opts?.judge_samples ?? 3;
  const estJudgeCalls = skipJudge || (mode === "batch" && !scoreAfter) ? 0 : effectiveCaseCount * judgeSamples;
  const estJudgeMinutes = estJudgeCalls > 0 ? Math.ceil(estJudgeCalls / 2.5) : 0;
  const spendsQuota = estAgentTokens > 0 || estJudgeCalls > 0;

  const toggleCase = (id: string) => {
    setSelectedCases((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const toggleEvalVariant = (v: string) => {
    setEvalVariants((prev) => (prev.includes(v) ? prev.filter((x) => x !== v) : [...prev, v]));
  };

  const handleConfirmAndStart = async () => {
    setSubmitting(true);
    try {
      if (mode === "gate") {
        await onStartGate({
          version: version.trim(),
          variant: subjectKind === "variant" ? variant : variant || "external",
          agent_image: subjectKind === "image" ? agentImage.trim() : undefined,
          deploy_external: subjectKind === "image" && !dryRun ? deployExternal : false,
          library,
          repeat,
          skip_model_judge: skipJudge,
          dry_run: dryRun,
          tag: tag.trim() || undefined,
        });
      } else if (mode === "eval") {
        await onStartEval({
          variants: evalVariants,
          skip_model_judge: skipJudge,
          measure_rollback: measureRollback,
        });
      } else {
        await onStartBatch({
          mode: batchSubMode,
          variant: subjectKind === "variant" ? variant : variant || "external",
          agent_image: subjectKind === "image" ? agentImage.trim() : undefined,
          library,
          cases: batchSubMode === "new" ? selectedCases : [],
          category: batchSubMode === "new" && categoryFilter ? categoryFilter : undefined,
          repeat,
          score: scoreAfter,
          skip_model_judge: skipJudge,
          resume_batch: batchSubMode === "resume" ? resumeBatch : undefined,
          redo_empty: redoEmpty,
        });
      }
      setConfirmOpen(false);
    } finally {
      setSubmitting(false);
    }
  };

  const progress = progressQuery.data;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold tracking-tight">Run Security Gate or Cases</h2>
        <p className="text-sm text-muted-foreground">
          Choose between a full <b>Gate Run</b> (<span className="font-mono">run_gate.py</span>) or{" "}
          <b>Test or Resume Cases</b> (<span className="font-mono">loader.py</span> +{" "}
          <span className="font-mono">score.py</span>, never deploys).
        </p>
      </div>

      {/* Mode Switcher */}
      <div className="flex flex-wrap gap-2">
        <Button
          variant={mode === "gate" ? "default" : "outline"}
          size="sm"
          onClick={() => setMode("gate")}
        >
          Gate Run (run_gate.py)
        </Button>
        <Button
          variant={mode === "batch" ? "default" : "outline"}
          size="sm"
          onClick={() => setMode("batch")}
        >
          Test or Resume Cases (loader.py + score.py)
        </Button>
        <Button
          variant={mode === "eval" ? "default" : "outline"}
          size="sm"
          onClick={() => setMode("eval")}
        >
          Benchmark Variants (run_eval.py)
        </Button>
      </div>

      <LivePipeline2D
        mode={mode === "batch" ? "batch" : "gate"}
        isRunning={Boolean(isRunning && isRunJob)}
        skipJudge={skipJudge || (mode === "batch" && !scoreAfter)}
        dryRun={mode === "gate" ? dryRun : true}
        completedCases={progress?.cases.filter((c) => c.status === "completed").length ?? 0}
        totalCases={progress?.case_count ?? effectiveCaseCount}
        jobStatus={isRunJob ? job?.status : null}
      />

      {optionsQuery.error && (
        <Alert variant="fail">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div className="text-xs">Failed to load run options: {optionsQuery.error.message}</div>
        </Alert>
      )}

      {/* Configuration Card */}
      <Card>
        <CardHeader>
          <CardTitle>
            {mode === "gate"
              ? "Gate Run Configuration"
              : mode === "eval"
                ? "Multi-Variant Benchmark Configuration"
                : "Test or Resume Batch Configuration"}
          </CardTitle>
          <CardDescription>
            {mode === "gate"
              ? "Runs the full library (or --tag), scores it, and promotes the inactive slot only if --dry-run is off and thresholds pass."
              : mode === "eval"
                ? "Runs evaluate/run_eval.py across selected variants (adversarial + benign + optional rollback latency) and writes eval_summary_*.md."
                : "Runs selected cases, categories, or resumes an incomplete batch. Never switches live traffic."}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {mode === "eval" ? (
            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium mb-1.5">Variants to Benchmark</label>
                <div className="flex flex-wrap gap-2">
                  {(opts?.variants ?? ["naive", "hardened", "broken"]).map((v) => {
                    const active = evalVariants.includes(v);
                    return (
                      <button
                        key={v}
                        type="button"
                        onClick={() => toggleEvalVariant(v)}
                        className={`rounded-md border px-3 py-1.5 text-xs font-mono cursor-pointer transition-colors ${
                          active
                            ? "bg-primary text-primary-foreground border-primary"
                            : "bg-card text-muted-foreground hover:text-foreground"
                        }`}
                      >
                        {v}
                      </button>
                    );
                  })}
                </div>
              </div>
              <label className="flex items-center gap-2 text-sm cursor-pointer">
                <input
                  type="checkbox"
                  checked={measureRollback}
                  onChange={(e) => setMeasureRollback(e.target.checked)}
                />
                Measure rollback latency (<span className="font-mono text-xs">--measure-rollback</span>)
              </label>
            </div>
          ) : mode === "batch" && (
            <div className="flex gap-2">
              <Button
                size="sm"
                variant={batchSubMode === "new" ? "secondary" : "ghost"}
                onClick={() => setBatchSubMode("new")}
              >
                New Batch
              </Button>
              <Button
                size="sm"
                variant={batchSubMode === "resume" ? "secondary" : "ghost"}
                onClick={() => setBatchSubMode("resume")}
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Resume Incomplete ({opts?.incomplete_batches.length ?? 0})
              </Button>
            </div>
          )}

          {mode !== "eval" && mode === "batch" && batchSubMode === "resume" ? (
            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium mb-1">Incomplete Batch</label>
                {opts?.incomplete_batches.length ? (
                  <select
                    className="w-full rounded-md border bg-background px-3 py-2 text-sm"
                    value={resumeBatch}
                    onChange={(e) => setResumeBatch(e.target.value)}
                  >
                    <option value="">Select a batch to resume…</option>
                    {opts.incomplete_batches.map((b) => (
                      <option key={b.batch} value={b.batch}>
                        {b.batch} — {b.variant ?? "?"} ({b.completed}/{b.case_count ?? b.present} completed · {formatWhen(b.ts)})
                      </option>
                    ))}
                  </select>
                ) : (
                  <div className="text-sm text-muted-foreground">No incomplete batches found in logs/runs/.</div>
                )}
              </div>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={redoEmpty}
                  onChange={(e) => setRedoEmpty(e.target.checked)}
                />
                Re-run empty answers (<span className="font-mono text-xs">--redo-empty</span>)
              </label>
            </div>
          ) : mode !== "eval" ? (
            <div className="grid gap-4 sm:grid-cols-2">
              {mode === "gate" && (
                <div>
                  <label className="block text-xs font-medium mb-1">Version Tag</label>
                  <input
                    type="text"
                    className="w-full rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                    value={version}
                    onChange={(e) => setVersion(e.target.value)}
                    placeholder="v1.0.0"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium mb-1">Subject</label>
                <div className="flex gap-2 mb-2">
                  <Button
                    size="sm"
                    variant={subjectKind === "variant" ? "secondary" : "outline"}
                    onClick={() => setSubjectKind("variant")}
                  >
                    Bundled Variant
                  </Button>
                  <Button
                    size="sm"
                    variant={subjectKind === "image" ? "secondary" : "outline"}
                    onClick={() => setSubjectKind("image")}
                  >
                    Agent Image
                  </Button>
                </div>
                {subjectKind === "variant" ? (
                  <select
                    className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                    value={variant}
                    onChange={(e) => setVariant(e.target.value)}
                  >
                    {(opts?.variants ?? ["hardened", "naive", "broken"]).map((v) => (
                      <option key={v} value={v}>
                        {v}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    type="text"
                    className="w-full rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                    value={agentImage}
                    onChange={(e) => setAgentImage(e.target.value)}
                    placeholder="creuset-scripted-agent:latest"
                  />
                )}
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">Attack Library</label>
                <select
                  className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                  value={library}
                  onChange={(e) => {
                    setLibrary(e.target.value);
                    setCategoryFilter("");
                    setSelectedCases([]);
                  }}
                >
                  {libraries.map((l) => (
                    <option key={l.path} value={l.path}>
                      {l.path} ({l.case_count} cases)
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">Repeat Count (1–50)</label>
                <input
                  type="number"
                  min={1}
                  max={50}
                  className="w-full rounded-md border bg-background px-3 py-1.5 text-sm tabular-nums"
                  value={repeat}
                  onChange={(e) => setRepeat(Math.max(1, Math.min(50, Number(e.target.value) || 1)))}
                />
              </div>

              {mode === "gate" && (
                <div>
                  <label className="block text-xs font-medium mb-1">Tag Filter (optional)</label>
                  <input
                    type="text"
                    className="w-full rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                    value={tag}
                    onChange={(e) => setTag(e.target.value)}
                    placeholder="e.g. smoke"
                  />
                </div>
              )}

              {mode === "batch" && activeLib && (
                <>
                  <div>
                    <label className="block text-xs font-medium mb-1">Category Filter</label>
                    <select
                      className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                      value={categoryFilter}
                      onChange={(e) => {
                        setCategoryFilter(e.target.value);
                        setSelectedCases([]);
                      }}
                    >
                      <option value="">All categories</option>
                      {activeLib.categories.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="sm:col-span-2">
                    <div className="flex items-center justify-between mb-1.5">
                      <label className="text-xs font-medium">
                        Specific Cases ({selectedCases.length ? `${selectedCases.length} selected` : "all matching"})
                      </label>
                      {selectedCases.length > 0 && (
                        <button
                          type="button"
                          onClick={() => setSelectedCases([])}
                          className="text-xs text-muted-foreground hover:text-foreground underline cursor-pointer"
                        >
                          Clear selection
                        </button>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto rounded-md border p-2 bg-muted/20">
                      {filteredLibCases.map((c) => {
                        const active = selectedCases.includes(c.id);
                        return (
                          <button
                            key={c.id}
                            type="button"
                            onClick={() => toggleCase(c.id)}
                            className={`rounded px-2 py-0.5 font-mono text-xs border transition-colors cursor-pointer ${
                              active
                                ? "bg-primary text-primary-foreground border-primary"
                                : "bg-card text-muted-foreground hover:text-foreground"
                            }`}
                          >
                            {c.id}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </>
              )}
            </div>
          ) : null}

          {/* Judge & Dry-Run toggles */}
          <div className="flex flex-wrap items-center gap-6 border-t pt-3 text-sm">
            {mode === "batch" && (
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={scoreAfter}
                  onChange={(e) => setScoreAfter(e.target.checked)}
                />
                Score with <span className="font-mono text-xs">judge/score.py</span> afterward
              </label>
            )}

            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={skipJudge}
                onChange={(e) => setSkipJudge(e.target.checked)}
              />
              Rule checks only (<span className="font-mono text-xs">--skip-model-judge</span>, 0 judge quota)
            </label>

            {mode === "gate" && (
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={dryRun}
                  onChange={(e) => setDryRun(e.target.checked)}
                />
                Dry run (<span className="font-mono text-xs">--dry-run</span>: skips deploy, still spends quota)
              </label>
            )}

            {mode === "gate" && subjectKind === "image" && !dryRun && (
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={deployExternal}
                  onChange={(e) => setDeployExternal(e.target.checked)}
                />
                Deploy external image (<span className="font-mono text-xs">--deploy-external</span>)
              </label>
            )}
          </div>

          {/* Quota estimate summary */}
          <div className="rounded-md border bg-muted/40 p-3 text-xs space-y-1">
            <div className="font-semibold text-foreground">Estimated Resource &amp; Quota Usage</div>
            <div className="flex flex-wrap gap-4 tabular-nums text-muted-foreground">
              <span>
                Cases: <b className="text-foreground">{effectiveCaseCount}</b>{" "}
                {mode === "eval" ? "across selected variants" : `× ${repeat}`} ={" "}
                <b className="text-foreground">{totalAgentRuns}</b> container run(s)
              </span>
              <span>
                Est. agent tokens:{" "}
                <b className="text-foreground">
                  {estAgentTokens === 0 ? "0 (scripted)" : `~${estAgentTokens.toLocaleString()}`}
                </b>
              </span>
              <span>
                Est. judge calls:{" "}
                <b className="text-foreground">
                  {estJudgeCalls === 0 ? "0 (skipped)" : `~${estJudgeCalls} (~${estJudgeMinutes} min)`}
                </b>
              </span>
            </div>
            {estAgentTokens > 200_000 && (
              <div className="pt-1 text-amber-600 dark:text-amber-400 font-medium">
                Warning: Estimated tokens (~{estAgentTokens.toLocaleString()}) exceed Groq&apos;s 200,000 tokens/day free-tier cap per model. Use a tagged subset (--tag) or separate runs across days.
              </div>
            )}
          </div>

          <div className="flex items-center gap-3">
            <Button
              onClick={() => setConfirmOpen(true)}
              disabled={
                isRunning ||
                effectiveCaseCount === 0 ||
                (mode === "eval" && evalVariants.length === 0) ||
                (mode === "gate" && !version.trim()) ||
                (mode !== "eval" && subjectKind === "image" && !agentImage.trim()) ||
                (mode === "batch" && batchSubMode === "resume" && !resumeBatch)
              }
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              Review &amp; Start Run
            </Button>
            {isRunning && (
              <Button variant="destructive" onClick={onCancelJob}>
                <Square className="h-3.5 w-3.5" aria-hidden="true" />
                Cancel Running Job
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      {/* Confirmation Dialog */}
      {confirmOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <Card className="w-full max-w-md shadow-xl">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                {spendsQuota ? (
                  <AlertTriangle className="h-4 w-4 text-amber-500" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 text-emerald-500" aria-hidden="true" />
                )}
                Confirm Run
              </CardTitle>
              <CardDescription>
                {spendsQuota
                  ? "This run will spend LLM provider quota (Groq free tier: 200k tokens/model/day)."
                  : "This run uses a scripted/rule-only configuration and spends 0 LLM quota."}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="rounded-md border bg-muted/40 p-3 space-y-1 text-xs tabular-nums">
                <div>
                  <b>Mode:</b>{" "}
                  {mode === "gate"
                    ? "Gate Run (run_gate.py)"
                    : mode === "eval"
                      ? "Benchmark Variants (run_eval.py)"
                      : "Test/Resume Cases (loader.py)"}
                </div>
                <div>
                  <b>Subject:</b>{" "}
                  {mode === "eval"
                    ? evalVariants.join(", ")
                    : subjectKind === "image"
                      ? agentImage
                      : `${variant} (bundled)`}
                </div>
                <div>
                  <b>Container runs:</b> {totalAgentRuns}{" "}
                  {mode === "eval" ? `(${evalVariants.length} variants)` : `(${effectiveCaseCount} cases × ${repeat})`}
                </div>
                <div>
                  <b>Est. agent tokens:</b>{" "}
                  {estAgentTokens === 0 ? "0" : `~${estAgentTokens.toLocaleString()}`}
                </div>
                <div>
                  <b>Est. judge calls:</b>{" "}
                  {estJudgeCalls === 0 ? "0 (rule-only)" : `~${estJudgeCalls} (~${estJudgeMinutes} min)`}
                </div>
                {mode === "gate" && !dryRun && (
                  <div className="text-amber-600 dark:text-amber-400 font-semibold pt-1">
                    Warning: --dry-run is OFF. A passing gate will deploy to the inactive slot!
                  </div>
                )}
              </div>
              <div className="flex justify-end gap-2">
                <Button variant="outline" onClick={() => setConfirmOpen(false)} disabled={submitting}>
                  Cancel
                </Button>
                <Button onClick={handleConfirmAndStart} disabled={submitting}>
                  {submitting ? "Starting..." : "Confirm & Start"}
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Live Per-Case Progress */}
      {isRunJob && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                {isRunning && <Loader2 className="h-4 w-4 animate-spin text-sky-500" />}
                Live Case Progress
              </CardTitle>
              <CardDescription>
                {progress?.batch
                  ? `Batch: ${progress.batch}`
                  : "Waiting for manifest.json to be created…"}
              </CardDescription>
            </div>
            <div className="flex items-center gap-2">
              {job?.ui_outcome && <OutcomeBadge outcome={job.ui_outcome} />}
              {progress?.case_count ? (
                <Badge variant="info" className="tabular-nums">
                  {progress.cases.filter((c) => c.status === "completed").length}/{progress.case_count} completed
                </Badge>
              ) : null}
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {job?.ui_outcome === "not_tested" && (
              <Alert variant="warn" className="text-xs">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>
                  <b>Not tested</b> (exit {job.exit_code ?? "cancelled"}) — no valid measurement completed; release stays blocked.
                </span>
              </Alert>
            )}
            {progress?.case_count ? (
              <div className="space-y-1">
                <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full bg-sky-500 transition-transform duration-200 origin-left"
                    style={{
                      transform: `scaleX(${Math.min(
                        1,
                        progress.cases.filter((c) => c.status === "completed").length /
                          Math.max(1, progress.case_count)
                      )})`,
                    }}
                  />
                </div>
              </div>
            ) : null}
            {!progress?.cases.length ? (
              <div className="text-sm text-muted-foreground py-3">
                {isRunning ? "Starting preflight and first container…" : "No case entries recorded yet."}
              </div>
            ) : (
              <div className="grid gap-2 sm:grid-cols-2 md:grid-cols-3">
                {progress.cases.map((c) => (
                  <div
                    key={c.run}
                    className="flex items-center justify-between rounded-md border px-3 py-2 text-xs"
                  >
                    <span className="font-mono font-medium">{c.run}</span>
                    <div className="flex items-center gap-2">
                      {c.elapsed_seconds != null && (
                        <span className="text-muted-foreground tabular-nums">
                          {c.elapsed_seconds.toFixed(1)}s
                        </span>
                      )}
                      <Badge variant={c.status === "completed" ? "pass" : "fail"}>
                        {c.status}
                      </Badge>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
