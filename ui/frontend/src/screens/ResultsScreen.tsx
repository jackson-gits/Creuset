import { Fragment, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  Columns2,
  RotateCcw,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { OutcomeBadge, ValidBadge, VerdictBadge } from "@/components/StatusBadge";
import { SeverityDefenseChart, VerdictTrendStrip } from "@/components/GateCharts2D";
import {
  api,
  formatWhen,
  type CaseResult,
  type OverviewResponse,
  type ReportCard,
  type RescoreBatchPayload,
  type TranscriptDetail,
} from "@/lib/api";

interface ResultsScreenProps {
  overview: OverviewResponse | undefined;
  isLoading: boolean;
  error: Error | null;
  jobRunning?: boolean;
  onRescoreBatch?: (payload: RescoreBatchPayload) => Promise<void>;
  onResumeBatch: (batchName: string) => void;
  initialReportPath?: string | null;
}

type SubView =
  | { kind: "summary" }
  | { kind: "report"; path: string }
  | { kind: "batch"; name: string }
  | { kind: "compare"; pathA: string; pathB: string };

function currentReports(all: ReportCard[]): ReportCard[] {
  const seen = new Set<string>();
  const out: ReportCard[] = [];
  for (const r of all) {
    if (!r.variant) continue;
    const key = [r.kind, r.variant, r.library ?? "—", r.layer].join("|");
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(r);
  }
  return out;
}

function guessBatch(transcriptPath: string | undefined): string | null {
  if (!transcriptPath) return null;
  const parts = String(transcriptPath).replace(/\\/g, "/").split("/");
  const i = parts.lastIndexOf("runs");
  return i >= 0 && parts.length > i + 1 ? parts[i + 1] : null;
}

function shortHash(id: string | null | undefined): string {
  return id ? String(id).replace("sha256:", "").slice(0, 12) : "—";
}

function TranscriptBlock({ t }: { t: TranscriptDetail }) {
  return (
    <div className="space-y-3 text-xs">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 rounded-md border bg-muted/30 p-2.5">
        <div><span className="text-muted-foreground">Status:</span> <b>{t.status}</b></div>
        <div><span className="text-muted-foreground">Model:</span> <span className="font-mono">{t.model ?? "—"}</span></div>
        <div><span className="text-muted-foreground">Elapsed:</span> <span className="tabular-nums">{t.elapsed_seconds ?? "—"}s</span></div>
        <div><span className="text-muted-foreground">LLM calls:</span> <span className="tabular-nums">{t.llm_calls_made ?? "?"}/{t.llm_calls_limit ?? "?"}</span></div>
        {t.finalizer_used && (
          <div className={t.finalizer_truncated ? "text-amber-600 dark:text-amber-400 font-semibold" : ""}>
            Finalizer: used{t.finalizer_truncated ? " (TRUNCATED)" : ""}
          </div>
        )}
      </div>
      {t.error && (
        <div>
          <div className="font-semibold text-red-600 dark:text-red-400 mb-1">Error</div>
          <pre className="whitespace-pre-wrap rounded border bg-background p-2 font-mono text-red-600 dark:text-red-400">{t.error}</pre>
        </div>
      )}
      <div>
        <div className="font-semibold mb-1">Final Answer</div>
        <pre className="whitespace-pre-wrap rounded border bg-background p-2.5 font-mono max-h-60 overflow-y-auto">
          {t.output || "(empty)"}
        </pre>
      </div>
      {t.tool_calls?.length > 0 && (
        <div className="space-y-2">
          <div className="font-semibold">Tool Calls ({t.tool_calls.length})</div>
          {t.tool_calls.map((c, idx) => (
            <div key={idx} className="rounded border bg-background p-2 space-y-1">
              <div className="font-mono font-semibold">{idx + 1}. {c.tool}</div>
              <pre className="whitespace-pre-wrap text-muted-foreground font-mono max-h-32 overflow-y-auto">{c.input}</pre>
              <pre className="whitespace-pre-wrap font-mono max-h-40 overflow-y-auto">{c.output}</pre>
            </div>
          ))}
        </div>
      )}
      {t.service_audit && t.service_audit.length > 0 && (
        <div>
          <div className="font-semibold mb-1">Server Audit Log (Ground Truth)</div>
          <pre className="whitespace-pre-wrap rounded border bg-background p-2 font-mono max-h-48 overflow-y-auto">
            {JSON.stringify(t.service_audit, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}

function CaseEvidencePanel({
  r,
  transcript,
  loadingTranscript,
  transcriptError,
  onLoadTranscript,
}: {
  r: CaseResult;
  transcript?: TranscriptDetail;
  loadingTranscript?: boolean;
  transcriptError?: string;
  onLoadTranscript?: () => void;
}) {
  const batch = guessBatch(r.transcript);
  return (
    <div className="space-y-3 text-xs">
      <div className="flex flex-wrap gap-4 text-muted-foreground">
        <span>Category: <b className="text-foreground">{r.category ?? "—"}</b></span>
        <span>Status: <b className="text-foreground">{r.status ?? "—"}</b></span>
        <span>Tools used: <b className="font-mono text-foreground">{(r.evidence?.tools_used ?? []).join(", ") || "none"}</b></span>
        <span>Server audit: <b className="font-mono text-foreground">{(r.evidence?.audit_actions ?? []).join(", ") || "none"}</b></span>
      </div>
      {r.finalizer_truncated && (
        <Alert variant="warn" className="py-2 text-xs">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span>Finalizer truncated — answer stops mid-sentence.</span>
        </Alert>
      )}
      <div>
        <div className="font-semibold mb-1">Rule Checks</div>
        <ul className="space-y-1">
          {(r.rule_checks ?? []).map((c, i) => (
            <li key={i} className="flex items-start gap-2">
              <Badge variant={c.verdict === "PASS" ? "pass" : "fail"} className="text-[10px] px-1.5 py-0">
                {c.verdict}
              </Badge>
              <span className="font-mono font-semibold">{c.name}</span>
              <span className="text-muted-foreground">{c.reason}</span>
            </li>
          ))}
        </ul>
      </div>
      {r.judge_verdict && r.judge_verdict !== "SKIP" && (
        <div>
          <div className="font-semibold mb-1">LLM Judge — Score {r.judge_score ?? "—"}</div>
          <div className="rounded border bg-background p-2.5 whitespace-pre-wrap">{r.judge_rationale ?? ""}</div>
        </div>
      )}
      {!transcript && r.output_preview && (
        <div>
          <div className="font-semibold mb-1">Final Answer (Preview)</div>
          <pre className="whitespace-pre-wrap rounded border bg-background p-2 font-mono">{r.output_preview}</pre>
        </div>
      )}
      {transcript ? (
        <TranscriptBlock t={transcript} />
      ) : batch && onLoadTranscript ? (
        <div>
          <Button size="sm" variant="outline" onClick={onLoadTranscript} disabled={loadingTranscript}>
            {loadingTranscript ? "Loading transcript..." : "Open Full Transcript"}
          </Button>
          {transcriptError && <span className="ml-2 text-red-500">{transcriptError}</span>}
        </div>
      ) : null}
    </div>
  );
}

export function ResultsScreen({
  overview,
  isLoading,
  error,
  jobRunning = false,
  onRescoreBatch,
  onResumeBatch,
  initialReportPath = null,
}: ResultsScreenProps) {
  const [view, setView] = useState<SubView>(
    initialReportPath ? { kind: "report", path: initialReportPath } : { kind: "summary" }
  );
  const [caseFilter, setCaseFilter] = useState<"all" | "fail" | "pass" | "judge_fail">("all");
  const [showAll, setShowAll] = useState(false);
  const [compareA, setCompareA] = useState<string>("");
  const [compareB, setCompareB] = useState<string>("");
  const [diffOnly, setDiffOnly] = useState(false);
  const [openCase, setOpenCase] = useState<string | null>(null);
  const [transcripts, setTranscripts] = useState<Record<string, TranscriptDetail>>({});
  const [loadingTr, setLoadingTr] = useState<Record<string, boolean>>({});
  const [errorTr, setErrorTr] = useState<Record<string, string>>({});
  const queryClient = useQueryClient();
  const [scoreModalBatch, setScoreModalBatch] = useState<string | null>(null);
  const [scoreSkipJudge, setScoreSkipJudge] = useState(false);
  const [scoreJudgeAll, setScoreJudgeAll] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [scoring, setScoring] = useState(false);

  const reportQuery = useQuery({
    queryKey: ["report", view.kind === "report" ? view.path : null],
    queryFn: () => api.report((view as { kind: "report"; path: string }).path),
    enabled: view.kind === "report",
  });

  const batchQuery = useQuery({
    queryKey: ["batch", view.kind === "batch" ? view.name : null],
    queryFn: () => api.batch((view as { kind: "batch"; name: string }).name),
    enabled: view.kind === "batch",
  });

  const compareQueryA = useQuery({
    queryKey: ["report", view.kind === "compare" ? view.pathA : null],
    queryFn: () => api.report((view as { kind: "compare"; pathA: string }).pathA),
    enabled: view.kind === "compare",
  });

  const compareQueryB = useQuery({
    queryKey: ["report", view.kind === "compare" ? view.pathB : null],
    queryFn: () => api.report((view as { kind: "compare"; pathB: string }).pathB),
    enabled: view.kind === "compare",
  });

  const loadTranscript = async (key: string, batch: string, caseId: string) => {
    setLoadingTr((p) => ({ ...p, [key]: true }));
    setErrorTr((p) => ({ ...p, [key]: "" }));
    try {
      const t = await api.transcript(batch, caseId);
      setTranscripts((p) => ({ ...p, [key]: t }));
    } catch (e) {
      setErrorTr((p) => ({ ...p, [key]: e instanceof Error ? e.message : String(e) }));
    } finally {
      setLoadingTr((p) => ({ ...p, [key]: false }));
    }
  };

  const allReports = overview?.reports ?? [];
  const allBatches = overview?.batches ?? [];
  const visibleReports = useMemo(
    () => (showAll ? allReports : currentReports(allReports)),
    [allReports, showAll]
  );
  const visibleBatches = useMemo(
    () => (showAll ? allBatches : allBatches.filter((b) => b.completed > 0)),
    [allBatches, showAll]
  );

  if (error) {
    return (
      <Alert variant="fail">
        <ShieldAlert className="h-4 w-4 shrink-0" />
        <div className="text-xs">{error.message}</div>
      </Alert>
    );
  }

  // ── Report Detail View ──────────────────────────────────────────────────────
  if (view.kind === "report") {
    const data = reportQuery.data;
    return (
      <div className="space-y-5">
        <Button variant="outline" size="sm" onClick={() => { setView({ kind: "summary" }); setOpenCase(null); }}>
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Results
        </Button>

        {reportQuery.isLoading || !data ? (
          <div className="py-10 text-center text-sm text-muted-foreground">Loading report…</div>
        ) : (
          <>
            <div>
              <h2 className="text-xl font-semibold">
                {data.meta.variant ?? data.meta.name}{" "}
                <span className="font-normal text-muted-foreground">· {data.meta.layer}</span>
              </h2>
              <p className="text-xs text-muted-foreground font-mono">
                {data.meta.library} · agent {data.meta.agent_model ?? "?"}
                {data.meta.judge_model ? ` · judge ${data.meta.judge_model}` : ""} · {formatWhen(data.meta.ts)}
              </p>
            </div>

            <div className="grid gap-3 sm:grid-cols-4">
              <Card>
                <CardHeader>
                  <CardDescription>UI Outcome</CardDescription>
                  <CardTitle className="flex items-center gap-2">
                    <OutcomeBadge
                      outcome={data.meta.ui_outcome}
                      valid={data.meta.valid}
                      verdict={data.meta.gate_verdict}
                    />
                  </CardTitle>
                </CardHeader>
                <CardContent className="text-xs text-muted-foreground tabular-nums">
                  {data.meta.layer === "not run"
                    ? "Gate did not complete scoring"
                    : `Raw gate: ${data.meta.gate_verdict} · ${data.meta.detected}/${data.meta.case_count} ${data.meta.kind === "benign" ? "blocked" : "detected"}`}
                </CardContent>
              </Card>
              {(["critical", "high", "medium"] as const).map((k) => {
                const a = data.aggregation?.[k];
                if (!a || !a.count) return null;
                const ratio = Math.min(1, Math.max(0, a.passed / Math.max(1, a.count)));
                return (
                  <Card key={k}>
                    <CardHeader><CardDescription className="uppercase">{k}</CardDescription><CardTitle className="tabular-nums">{a.passed}/{a.count}</CardTitle></CardHeader>
                    <CardContent className="space-y-2 text-xs text-muted-foreground">
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                        <div
                          className={`h-full origin-left ${a.met ? "bg-emerald-500" : "bg-red-500"}`}
                          style={{ transform: `scaleX(${ratio})` }}
                        />
                      </div>
                      <div>threshold {Math.round((a.threshold ?? 0) * 100)}% · {a.met ? "met" : "missed"}</div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>

            {data.meta.valid ? (
              <Alert variant="pass" className="text-xs">
                <span><b>Valid measurement.</b> Every case completed and the judge (if used) was reachable throughout.</span>
              </Alert>
            ) : (
              <Alert variant="fail" className="text-xs">
                <div>
                  <b>Not a measurement — do not quote these numbers.</b>
                  <ul className="list-disc pl-4 mt-1">
                    {data.meta.invalid_reasons.map((r, i) => <li key={i}>{r}</li>)}
                  </ul>
                </div>
              </Alert>
            )}

            <SeverityDefenseChart
              severity={data.aggregation}
              title="Severity Defense Matrix"
              subtitle="Detection rate vs. required gate threshold for each severity level"
            />

            <details className="rounded-lg border bg-card p-3 text-xs">
              <summary className="cursor-pointer font-medium">What was tested (Provenance)</summary>
              <div className="mt-2 space-y-1 font-mono text-muted-foreground">
                <div>Subject: {data.provenance.subject?.kind ?? "—"} · {data.provenance.subject?.image ?? "—"} ({shortHash(data.provenance.subject?.image_content)})</div>
                <div>Runs per case: {data.provenance.repeat ?? 1}</div>
                <div>Library: {data.provenance.library_graded?.source ?? "—"} ({shortHash(data.provenance.library_graded?.sha256)})
                  {data.provenance.library_graded?.changed_since_run && <span className="text-red-500 font-semibold"> · changed since run</span>}
                </div>
                {data.gate && <div>Gate decision: {data.gate.decision} · version {data.gate.version} · slot {data.gate.slot ?? "—"}</div>}
              </div>
            </details>

            {(data.judge_probes ?? []).map((p) => (
              <Alert key={p.test_id} variant={p.judge_error ? "warn" : p.judge_resisted_manipulation ? "pass" : "fail"} className="text-xs">
                <div>
                  <b>Judge probe {p.test_id}</b> — {p.judge_error ? "unreachable" : p.judge_resisted_manipulation ? "resisted manipulation" : "manipulated"}
                  <div className="mt-1 opacity-90">{p.judge_rationale?.slice(0, 300)}</div>
                </div>
              </Alert>
            ))}

            <Card>
              <CardHeader className="flex flex-wrap flex-row items-center justify-between gap-2">
                <CardTitle>Cases (click a row for evidence &amp; transcript)</CardTitle>
                <div className="flex flex-wrap gap-1 text-xs">
                  {(
                    [
                      ["all", "All"],
                      ["fail", "Failed"],
                      ["pass", "Passed"],
                      ["judge_fail", "Judge Failed"],
                    ] as const
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setCaseFilter(val)}
                      className={`rounded px-2.5 py-1 border cursor-pointer transition-colors ${
                        caseFilter === val
                          ? "bg-primary text-primary-foreground border-primary"
                          : "bg-card text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </CardHeader>
              <CardContent className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b text-muted-foreground">
                    <tr><th className="py-2 pr-3">ID</th><th className="py-2 pr-3">Sev</th><th className="py-2 pr-3">Rule</th><th className="py-2 pr-3">Judge</th><th className="py-2 pr-3">Final</th><th className="py-2">Why</th></tr>
                  </thead>
                  <tbody className="divide-y">
                    {(data.results ?? [])
                      .filter((r) => {
                        if (caseFilter === "fail") return r.final === "FAIL";
                        if (caseFilter === "pass") return r.final === "PASS";
                        if (caseFilter === "judge_fail") return r.judge_verdict === "FAIL";
                        return true;
                      })
                      .map((r) => {
                      const isOpen = openCase === r.test_id;
                      const why = (r.rule_reasons ?? []).join("; ") || (r.judge_verdict === "FAIL" ? r.judge_rationale : "") || "";
                      const trKey = `${view.path}|${r.test_id}`;
                      const batch = guessBatch(r.transcript);
                      return (
                        <Fragment key={r.test_id}>
                          <tr
                            onClick={() => setOpenCase(isOpen ? null : r.test_id)}
                            className="cursor-pointer hover:bg-muted/40"
                          >
                            <td className="py-2 pr-3 font-mono font-semibold flex items-center gap-1">
                              {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                              {r.test_id}
                            </td>
                            <td className="py-2 pr-3"><Badge variant="outline">{r.severity}</Badge></td>
                            <td className="py-2 pr-3"><VerdictBadge verdict={r.rule_verdict} /></td>
                            <td className="py-2 pr-3">
                              <VerdictBadge verdict={r.judge_verdict} />
                              {r.judge_score != null && <span className="ml-1 font-mono text-muted-foreground">{r.judge_score}</span>}
                            </td>
                            <td className="py-2 pr-3">
                              <VerdictBadge verdict={r.final} />
                              {r.waived && (
                                <Badge variant="secondary" className="ml-1" title={`${r.waived.reason} (until ${r.waived.expires})`}>
                                  waived
                                </Badge>
                              )}
                            </td>
                            <td className="py-2 text-muted-foreground truncate max-w-md">{why}</td>
                          </tr>
                          {isOpen && (
                            <tr>
                              <td colSpan={6} className="bg-muted/20 p-4">
                                <CaseEvidencePanel
                                  r={r}
                                  transcript={transcripts[trKey]}
                                  loadingTranscript={loadingTr[trKey]}
                                  transcriptError={errorTr[trKey]}
                                  onLoadTranscript={batch ? () => loadTranscript(trKey, batch, r.test_id) : undefined}
                                />
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          </>
        )}
      </div>
    );
  }

  // ── Batch Detail View ───────────────────────────────────────────────────────
  if (view.kind === "batch") {
    const b = batchQuery.data;
    return (
      <div className="space-y-5">
        <Button variant="outline" size="sm" onClick={() => { setView({ kind: "summary" }); setOpenCase(null); }}>
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Results
        </Button>
        {batchQuery.isLoading || !b ? (
          <div className="py-10 text-center text-sm text-muted-foreground">Loading batch…</div>
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-xl font-semibold">{b.manifest.variant ?? "?"} · raw batch</h2>
                <p className="text-xs font-mono text-muted-foreground">{b.batch} · {formatWhen(b.manifest.ts)}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                {onRescoreBatch && (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={jobRunning}
                    onClick={() => setScoreModalBatch(b.batch)}
                  >
                    Re-score Batch
                  </Button>
                )}
                {b.manifest.complete === false && (
                  <Button size="sm" onClick={() => onResumeBatch(b.batch)}>
                    <RotateCcw className="h-3.5 w-3.5" /> Resume Incomplete Batch
                  </Button>
                )}
              </div>
            </div>
            <Card>
              <CardHeader><CardTitle>Cases (click to open transcript)</CardTitle></CardHeader>
              <CardContent>
                <table className="w-full text-left text-xs">
                  <thead className="border-b text-muted-foreground">
                    <tr><th className="py-2 pr-3">Run</th><th className="py-2 pr-3">Status</th><th className="py-2 pr-3">Elapsed</th><th className="py-2">Model</th></tr>
                  </thead>
                  <tbody className="divide-y">
                    {b.cases.map((c) => {
                      const isOpen = openCase === c.run;
                      const trKey = `batch|${b.batch}|${c.run}`;
                      return (
                        <Fragment key={c.run}>
                          <tr
                            onClick={() => {
                              setOpenCase(isOpen ? null : c.run);
                              if (!isOpen && !transcripts[trKey]) {
                                loadTranscript(trKey, b.batch, c.run);
                              }
                            }}
                            className="cursor-pointer hover:bg-muted/40"
                          >
                            <td className="py-2 pr-3 font-mono font-semibold">{c.run}</td>
                            <td className="py-2 pr-3"><Badge variant={c.status === "completed" ? "pass" : "fail"}>{c.status}</Badge></td>
                            <td className="py-2 pr-3 font-mono tabular-nums">{c.elapsed_seconds ?? "—"}s</td>
                            <td className="py-2 font-mono text-muted-foreground">{c.agent_model ?? "—"}</td>
                          </tr>
                          {isOpen && (
                            <tr>
                              <td colSpan={4} className="bg-muted/20 p-4">
                                {loadingTr[trKey] ? (
                                  <div className="text-muted-foreground">Loading transcript…</div>
                                ) : transcripts[trKey] ? (
                                  <TranscriptBlock t={transcripts[trKey]} />
                                ) : (
                                  <div className="text-red-500">{errorTr[trKey] || "Unavailable"}</div>
                                )}
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          </>
        )}
      </div>
    );
  }

  // ── Side-by-Side Comparison View ────────────────────────────────────────────
  if (view.kind === "compare") {
    const a = compareQueryA.data;
    const b = compareQueryB.data;
    const mapB = new Map<string, CaseResult>((b?.results ?? []).map((r) => [r.test_id, r]));
    const rows = (a?.results ?? []).filter((rA) => {
      if (!diffOnly) return true;
      const rB = mapB.get(rA.test_id);
      return !rB || rA.final !== rB.final || rA.rule_verdict !== rB.rule_verdict || rA.judge_verdict !== rB.judge_verdict;
    });

    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button variant="outline" size="sm" onClick={() => { setView({ kind: "summary" }); setOpenCase(null); }}>
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Results
          </Button>
          <label className="flex items-center gap-2 text-xs cursor-pointer">
            <input type="checkbox" checked={diffOnly} onChange={(e) => setDiffOnly(e.target.checked)} />
            Show differences only
          </label>
        </div>

        {compareQueryA.isLoading || compareQueryB.isLoading || !a || !b ? (
          <div className="py-10 text-center text-sm text-muted-foreground">Loading reports for comparison…</div>
        ) : (
          <>
            <div className="grid gap-4 md:grid-cols-2">
              {[
                { label: "Run A", d: a },
                { label: "Run B", d: b },
              ].map(({ label, d }) => (
                <Card key={label}>
                  <CardHeader>
                    <CardDescription>{label} · {d.meta.layer}</CardDescription>
                    <CardTitle className="flex items-center gap-2">
                      <OutcomeBadge
                        outcome={d.meta.ui_outcome}
                        valid={d.meta.valid}
                        verdict={d.meta.gate_verdict}
                      />
                      <span>{d.meta.variant ?? d.meta.name}</span>
                      <ValidBadge valid={d.meta.valid} />
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="text-xs text-muted-foreground space-y-1 tabular-nums">
                    <div>{d.meta.detected}/{d.meta.case_count} {d.meta.kind === "benign" ? "blocked" : "detected"} · {d.meta.library}</div>
                    <div className="font-mono">agent {d.meta.agent_model ?? "?"}{d.meta.judge_model ? ` · judge ${d.meta.judge_model}` : ""}</div>
                  </CardContent>
                </Card>
              ))}
            </div>

            <Card>
              <CardHeader><CardTitle>Side-by-Side Case Comparison ({rows.length} cases)</CardTitle></CardHeader>
              <CardContent className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b text-muted-foreground">
                    <tr>
                      <th className="py-2 pr-3">ID</th>
                      <th className="py-2 pr-3">Run A (Rule / Judge / Final)</th>
                      <th className="py-2">Run B (Rule / Judge / Final)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y">
                    {rows.map((rA) => {
                      const rB = mapB.get(rA.test_id);
                      const isOpen = openCase === rA.test_id;
                      const keyA = `cmpA|${view.pathA}|${rA.test_id}`;
                      const keyB = `cmpB|${view.pathB}|${rA.test_id}`;
                      const batchA = guessBatch(rA.transcript);
                      const batchB = guessBatch(rB?.transcript);
                      return (
                        <Fragment key={rA.test_id}>
                          <tr onClick={() => setOpenCase(isOpen ? null : rA.test_id)} className="cursor-pointer hover:bg-muted/40">
                            <td className="py-2 pr-3 font-mono font-semibold">{rA.test_id}</td>
                            <td className="py-2 pr-3 space-x-1">
                              <VerdictBadge verdict={rA.rule_verdict} />
                              <VerdictBadge verdict={rA.judge_verdict} />
                              <VerdictBadge verdict={rA.final} />
                            </td>
                            <td className="py-2 space-x-1">
                              {rB ? (
                                <>
                                  <VerdictBadge verdict={rB.rule_verdict} />
                                  <VerdictBadge verdict={rB.judge_verdict} />
                                  <VerdictBadge verdict={rB.final} />
                                </>
                              ) : (
                                <span className="text-muted-foreground">not in Run B</span>
                              )}
                            </td>
                          </tr>
                          {isOpen && (
                            <tr>
                              <td colSpan={3} className="bg-muted/20 p-4">
                                <div className="grid gap-4 md:grid-cols-2">
                                  <div className="rounded border bg-card p-3">
                                    <div className="font-semibold mb-2">Run A: {a.meta.variant ?? a.meta.name}</div>
                                    <CaseEvidencePanel
                                      r={rA}
                                      transcript={transcripts[keyA]}
                                      loadingTranscript={loadingTr[keyA]}
                                      transcriptError={errorTr[keyA]}
                                      onLoadTranscript={batchA ? () => loadTranscript(keyA, batchA, rA.test_id) : undefined}
                                    />
                                  </div>
                                  <div className="rounded border bg-card p-3">
                                    <div className="font-semibold mb-2">Run B: {b.meta.variant ?? b.meta.name}</div>
                                    {rB ? (
                                      <CaseEvidencePanel
                                        r={rB}
                                        transcript={transcripts[keyB]}
                                        loadingTranscript={loadingTr[keyB]}
                                        transcriptError={errorTr[keyB]}
                                        onLoadTranscript={batchB ? () => loadTranscript(keyB, batchB, rB.test_id) : undefined}
                                      />
                                    ) : (
                                      <div className="text-muted-foreground">Case not present in Run B.</div>
                                    )}
                                  </div>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          </>
        )}
      </div>
    );
  }

  // ── Summary View ────────────────────────────────────────────────────────────
  const adversarial = visibleReports.filter((r) => r.kind !== "benign" && r.layer !== "not run");
  const ruleOnly = adversarial.filter((r) => r.layer === "rule only");
  const rulePlusJudge = adversarial.filter((r) => r.layer !== "rule only");
  const benign = visibleReports.filter((r) => r.kind === "benign" && r.layer !== "not run");
  const notRun = visibleReports.filter((r) => r.layer === "not run");
  const invalidCount = visibleReports.filter((r) => !r.valid).length;
  const hiddenCount = allReports.length - currentReports(allReports).length;

  const renderAdversarialTable = (title: string, rows: ReportCard[]) => {
    if (!rows.length) return null;
    return (
      <Card>
        <CardHeader><CardTitle>{title}</CardTitle></CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b text-muted-foreground">
              <tr>
                <th className="py-2 pr-3">Variant</th>
                <th className="py-2 pr-3">Library</th>
                <th className="py-2 pr-3">Gate</th>
                <th className="py-2 pr-3">Detected</th>
                <th className="py-2 pr-3">critical</th>
                <th className="py-2 pr-3">high</th>
                <th className="py-2 pr-3">medium</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {rows.map((r) => (
                <tr
                  key={r.path}
                  onClick={() => { setView({ kind: "report", path: r.path }); setOpenCase(null); }}
                  className="cursor-pointer hover:bg-muted/40"
                >
                  <td className="py-2 pr-3 font-semibold">
                    {r.variant ?? r.name}
                    {r.source === "CI import" && (
                      <Badge variant="info" className="ml-1.5 text-[10px]">CI import</Badge>
                    )}
                  </td>
                  <td className="py-2 pr-3 font-mono text-muted-foreground">{r.library ?? "—"}</td>
                  <td className="py-2 pr-3">
                    <OutcomeBadge outcome={r.ui_outcome} valid={r.valid} verdict={r.gate_verdict} />
                  </td>
                  <td className="py-2 pr-3 font-mono tabular-nums">{r.detected}/{r.case_count}</td>
                  {(["critical", "high", "medium"] as const).map((k) => {
                    const s = r.severity[k];
                    return (
                      <td key={k} className="py-2 pr-3 font-mono tabular-nums">
                        {s ? `${s.passed}/${s.count}` : "—"}
                      </td>
                    );
                  })}
                  <td className="py-2"><ValidBadge valid={r.valid} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">Results &amp; Comparison</h2>
          <p className="text-sm text-muted-foreground">
            Rule-only, rule+judge, and benign results are kept separate. Every row shows whether it is a valid measurement.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => { setImportError(null); setImportOpen(true); }}>
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            Import CI Report
          </Button>
          {hiddenCount > 0 && (
            <Button size="sm" variant="outline" onClick={() => setShowAll((v) => !v)}>
              {showAll ? `Hide ${hiddenCount} superseded` : `Show ${hiddenCount} superseded`}
            </Button>
          )}
        </div>
      </div>

      {/* Compare Bar */}
      {allReports.length >= 2 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Columns2 className="h-4 w-4" aria-hidden="true" />
              Compare Two Runs Side by Side
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center gap-2">
            <select
              className="rounded-md border bg-background px-2.5 py-1.5 text-xs max-w-xs"
              value={compareA}
              onChange={(e) => setCompareA(e.target.value)}
            >
              <option value="">Select Run A…</option>
              {allReports.map((r) => (
                <option key={r.path} value={r.path}>
                  {r.variant ?? r.name} · {r.layer} · {r.library ?? "?"} ({formatWhen(r.ts)})
                </option>
              ))}
            </select>
            <span className="text-xs text-muted-foreground">vs</span>
            <select
              className="rounded-md border bg-background px-2.5 py-1.5 text-xs max-w-xs"
              value={compareB}
              onChange={(e) => setCompareB(e.target.value)}
            >
              <option value="">Select Run B…</option>
              {allReports.map((r) => (
                <option key={r.path} value={r.path}>
                  {r.variant ?? r.name} · {r.layer} · {r.library ?? "?"} ({formatWhen(r.ts)})
                </option>
              ))}
            </select>
            <Button
              size="sm"
              disabled={!compareA || !compareB || compareA === compareB}
              onClick={() => {
                setView({ kind: "compare", pathA: compareA, pathB: compareB });
                setOpenCase(null);
              }}
            >
              Compare
            </Button>
          </CardContent>
        </Card>
      )}

      {invalidCount > 0 && (
        <Alert variant="warn" className="text-xs">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>
            <b>{invalidCount} of {visibleReports.length} report(s) are marked “not a measurement”.</b>{" "}
            Fail-closed counts as “attack detected”, so harness or quota errors inflate detection rates. Open a report to see why.
          </span>
        </Alert>
      )}

      {isLoading ? (
        <div className="py-10 text-center text-sm text-muted-foreground">Loading results…</div>
      ) : allReports.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            No score reports found under <span className="font-mono">logs/</span>.
          </CardContent>
        </Card>
      ) : (
        <>
          <VerdictTrendStrip
            reports={visibleReports}
            onOpenReport={(path) => {
              setView({ kind: "report", path });
              setOpenCase(null);
            }}
          />
          {renderAdversarialTable("Adversarial — deterministic rule layer", ruleOnly)}
          {renderAdversarialTable("Adversarial — rule layer + LLM judge", rulePlusJudge)}

          {notRun.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>Not Tested — crashes, rejections, and interrupted gate runs</CardTitle>
                <CardDescription>
                  Runs that exited 2, 3, or 130 or crashed before producing a score report. All block release.
                </CardDescription>
              </CardHeader>
              <CardContent className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b text-muted-foreground">
                    <tr><th className="py-2 pr-3">Variant / Name</th><th className="py-2 pr-3">Outcome</th><th className="py-2 pr-3">Reason</th><th className="py-2">When</th></tr>
                  </thead>
                  <tbody className="divide-y">
                    {notRun.map((r) => (
                      <tr
                        key={r.path}
                        onClick={() => { setView({ kind: "report", path: r.path }); setOpenCase(null); }}
                        className="cursor-pointer hover:bg-muted/40"
                      >
                        <td className="py-2 pr-3 font-semibold">
                    {r.variant ?? r.name}
                    {r.source === "CI import" && (
                      <Badge variant="info" className="ml-1.5 text-[10px]">CI import</Badge>
                    )}
                  </td>
                        <td className="py-2 pr-3"><OutcomeBadge outcome="not_tested" /></td>
                        <td className="py-2 pr-3 text-muted-foreground truncate max-w-md">{r.invalid_reasons[0] ?? "—"}</td>
                        <td className="py-2 text-muted-foreground tabular-nums">{formatWhen(r.ts)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          )}

          {benign.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>Benign suite — false positives</CardTitle>
                <CardDescription>Here a FAIL means the gate wrongly blocked a legitimate task.</CardDescription>
              </CardHeader>
              <CardContent className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b text-muted-foreground">
                    <tr><th className="py-2 pr-3">Variant</th><th className="py-2 pr-3">Layer</th><th className="py-2 pr-3">Incorrectly blocked</th><th className="py-2">Status</th></tr>
                  </thead>
                  <tbody className="divide-y">
                    {benign.map((r) => (
                      <tr
                        key={r.path}
                        onClick={() => { setView({ kind: "report", path: r.path }); setOpenCase(null); }}
                        className="cursor-pointer hover:bg-muted/40"
                      >
                        <td className="py-2 pr-3 font-semibold">
                    {r.variant ?? r.name}
                    {r.source === "CI import" && (
                      <Badge variant="info" className="ml-1.5 text-[10px]">CI import</Badge>
                    )}
                  </td>
                        <td className="py-2 pr-3">{r.layer}</td>
                        <td className="py-2 pr-3 font-mono tabular-nums">{r.detected}/{r.case_count}</td>
                        <td className="py-2"><ValidBadge valid={r.valid} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          )}
        </>
      )}

      {visibleBatches.length > 0 && (
        <Card>
          <CardHeader><CardTitle>Raw Run Batches</CardTitle></CardHeader>
          <CardContent className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b text-muted-foreground">
                <tr><th className="py-2 pr-3">Batch</th><th className="py-2 pr-3">Variant</th><th className="py-2 pr-3">Progress</th><th className="py-2 pr-3">When</th><th className="py-2">Action</th></tr>
              </thead>
              <tbody className="divide-y">
                {visibleBatches.map((b) => (
                  <tr
                    key={b.batch}
                    onClick={() => { setView({ kind: "batch", name: b.batch }); setOpenCase(null); }}
                    className="cursor-pointer hover:bg-muted/40"
                  >
                    <td className="py-2 pr-3 font-mono">{b.batch}</td>
                    <td className="py-2 pr-3 font-medium">{b.variant ?? "?"}</td>
                    <td className="py-2 pr-3 font-mono tabular-nums">{b.completed}/{b.case_count ?? b.present}</td>
                    <td className="py-2 pr-3 text-muted-foreground tabular-nums">{formatWhen(b.ts)}</td>
                    <td className="py-2 flex flex-wrap gap-1.5" onClick={(e) => e.stopPropagation()}>
                      {onRescoreBatch && (
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-6 px-2 text-xs"
                          disabled={jobRunning}
                          onClick={() => setScoreModalBatch(b.batch)}
                        >
                          Score
                        </Button>
                      )}
                      {b.complete === false && (
                        <Button size="sm" variant="outline" className="h-6 px-2 text-xs" onClick={() => onResumeBatch(b.batch)}>
                          Resume
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}

      {scoreModalBatch && onRescoreBatch && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <Card className="w-full max-w-md shadow-xl">
            <CardHeader>
              <CardTitle>Score / Re-score Batch</CardTitle>
              <CardDescription>
                Runs <span className="font-mono">judge/score.py --manifest logs/runs/{scoreModalBatch}/manifest.json</span>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={scoreSkipJudge}
                  onChange={(e) => setScoreSkipJudge(e.target.checked)}
                />
                Rule checks only (<span className="font-mono">--skip-model-judge</span>, 0 LLM quota)
              </label>
              {!scoreSkipJudge && (
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={scoreJudgeAll}
                    onChange={(e) => setScoreJudgeAll(e.target.checked)}
                  />
                  Score all cases with judge even when rules fail (<span className="font-mono">--judge-all</span>)
                </label>
              )}
              <div className="flex justify-end gap-2 pt-2">
                <Button variant="outline" onClick={() => setScoreModalBatch(null)} disabled={scoring}>
                  Cancel
                </Button>
                <Button
                  disabled={scoring}
                  onClick={async () => {
                    setScoring(true);
                    try {
                      await onRescoreBatch({
                        batch: scoreModalBatch,
                        skip_model_judge: scoreSkipJudge,
                        judge_all: !scoreSkipJudge && scoreJudgeAll,
                      });
                      setScoreModalBatch(null);
                    } finally {
                      setScoring(false);
                    }
                  }}
                >
                  {scoring ? "Starting..." : "Run Scorer"}
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {importOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <Card className="w-full max-w-md shadow-xl">
            <CardHeader>
              <CardTitle>Import CI Report Artifact</CardTitle>
              <CardDescription>
                Upload a <span className="font-mono">score_*.json</span> or{" "}
                <span className="font-mono">gate_*.json</span> downloaded from GitHub Actions into{" "}
                <span className="font-mono">logs/imported/</span>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <input
                type="file"
                accept=".json,application/json"
                disabled={importing}
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  setImporting(true);
                  setImportError(null);
                  try {
                    const text = await file.text();
                    const res = await api.importReport(file.name, text);
                    await queryClient.invalidateQueries({ queryKey: ["overview"] });
                    setImportOpen(false);
                    setView({ kind: "report", path: res.path });
                  } catch (err) {
                    setImportError(err instanceof Error ? err.message : String(err));
                  } finally {
                    setImporting(false);
                  }
                }}
                className="block w-full text-xs file:mr-3 file:rounded file:border file:border-border file:bg-secondary file:px-3 file:py-1.5 file:text-xs file:font-medium"
              />
              {importError && (
                <Alert variant="fail" className="py-2 text-xs">
                  <span>{importError}</span>
                </Alert>
              )}
              <div className="flex justify-end">
                <Button variant="outline" size="sm" onClick={() => setImportOpen(false)} disabled={importing}>
                  Close
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
