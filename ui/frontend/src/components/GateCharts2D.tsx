import { useState } from "react";
import { ArrowRight, CheckCircle2, Cpu, FileCode2, Scale, ShieldCheck, XCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatWhen, type ReportCard, type SeveritySummary } from "@/lib/api";

const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;

export function SeverityDefenseChart({
  severity,
  title = "Severity Defense Matrix",
  subtitle,
}: {
  severity: Record<string, SeveritySummary> | null | undefined;
  title?: string;
  subtitle?: string;
}) {
  const rows = SEVERITY_ORDER.map((key) => ({ key, data: severity?.[key] })).filter(
    (x): x is { key: (typeof SEVERITY_ORDER)[number]; data: SeveritySummary } =>
      Boolean(x.data && x.data.count > 0)
  );

  if (rows.length === 0) return null;

  const totals = rows.reduce(
    (acc, r) => ({ passed: acc.passed + r.data.passed, count: acc.count + r.data.count }),
    { passed: 0, count: 0 }
  );
  const overallPct = totals.count > 0 ? Math.round((totals.passed / totals.count) * 100) : 0;

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex items-start justify-between gap-2">
          <div>
            <CardTitle>{title}</CardTitle>
            {subtitle && <CardDescription>{subtitle}</CardDescription>}
          </div>
          <div className="text-right font-mono tabular-nums">
            <div className="text-lg font-bold leading-none">{overallPct}%</div>
            <div className="text-[10px] text-muted-foreground">
              {totals.passed}/{totals.count} overall
            </div>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-3.5 pt-2">
        {rows.map(({ key, data }) => {
          const pct = Math.round((data.passed / Math.max(1, data.count)) * 100);
          const thresholdPct =
            data.threshold != null ? Math.round(data.threshold * 100) : null;
          const met = data.met;
          const barColor =
            met === false
              ? "bg-red-500"
              : met === true
                ? "bg-emerald-500"
                : "bg-sky-500";

          return (
            <div key={key} className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <div className="flex items-center gap-2">
                  <span className="w-16 font-semibold uppercase tracking-wide">{key}</span>
                  <span className="font-mono text-muted-foreground tabular-nums">
                    {data.passed}/{data.count} cases
                  </span>
                </div>
                <div className="flex items-center gap-2 tabular-nums">
                  {thresholdPct != null && (
                    <span className="text-[11px] text-muted-foreground font-mono">
                      gate ≥ {thresholdPct}%
                    </span>
                  )}
                  <span className="font-mono font-semibold w-10 text-right">{pct}%</span>
                  {met !== null && (
                    <Badge variant={met ? "pass" : "fail"} className="text-[10px] px-1.5 py-0">
                      {met ? "MET" : "MISS"}
                    </Badge>
                  )}
                </div>
              </div>
              <div className="relative h-3 w-full overflow-hidden rounded-full bg-muted">
                <div
                  className={`h-full origin-left transition-transform duration-300 ${barColor}`}
                  style={{ transform: `scaleX(${Math.max(0.02, pct / 100)})` }}
                />
                {thresholdPct != null && thresholdPct > 0 && thresholdPct < 100 && (
                  <div
                    className="absolute inset-y-0 w-0.5 bg-foreground/80"
                    style={{ left: `${thresholdPct}%` }}
                    title={`Gate threshold: ${thresholdPct}%`}
                  />
                )}
              </div>
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}

export function VerdictTrendStrip({
  reports,
  onOpenReport,
}: {
  reports: ReportCard[];
  onOpenReport: (path: string) => void;
}) {
  const [hovered, setHovered] = useState<ReportCard | null>(null);
  const recent = [...reports].slice(0, 12).reverse();
  if (recent.length === 0) return null;

  const active = hovered ?? recent[recent.length - 1];
  const activePct =
    active && active.case_count > 0 ? Math.round((active.detected / active.case_count) * 100) : 0;

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex items-start justify-between gap-2">
          <div>
            <CardTitle>Gate Verdict History ({recent.length} runs)</CardTitle>
            <CardDescription>
              Detection rate per scored run. Hover for details or click any bar to inspect.
            </CardDescription>
          </div>
          {active && (
            <div className="text-right text-[11px] font-mono tabular-nums">
              <div className="font-semibold text-foreground">
                {active.variant ?? active.name} · {active.gate_verdict} ({activePct}%)
              </div>
              <div className="text-muted-foreground">
                {active.detected}/{active.case_count} · {formatWhen(active.ts)}
              </div>
            </div>
          )}
        </div>
      </CardHeader>
      <CardContent className="pt-2">
        <div className="relative flex h-32 gap-2">
          {/* Y-axis scale */}
          <div className="flex flex-col justify-between pb-5 text-[10px] font-mono text-muted-foreground tabular-nums select-none">
            <span>100%</span>
            <span>50%</span>
            <span>0%</span>
          </div>

          {/* Chart plot */}
          <div className="relative flex-1 flex items-end gap-1.5 pb-5">
            {/* Horizontal grid lines */}
            <div className="pointer-events-none absolute inset-x-0 top-0 bottom-5 flex flex-col justify-between">
              <div className="border-t border-dashed border-border/70" />
              <div className="border-t border-dashed border-border/70" />
              <div className="border-t border-border" />
            </div>

            {recent.map((r) => {
              const ratio = r.case_count > 0 ? r.detected / r.case_count : 0;
              const heightPct = Math.max(8, Math.round(ratio * 100));
              const isPass = r.gate_verdict === "PASS";
              const isFail = r.gate_verdict === "FAIL";
              const barClass = isPass
                ? "bg-emerald-500/85 hover:bg-emerald-400"
                : isFail
                  ? "bg-red-500/85 hover:bg-red-400"
                  : "bg-sky-500/85 hover:bg-sky-400";

              return (
                <button
                  key={r.path}
                  type="button"
                  onMouseEnter={() => setHovered(r)}
                  onFocus={() => setHovered(r)}
                  onMouseLeave={() => setHovered(null)}
                  onClick={() => onOpenReport(r.path)}
                  title={`${r.variant ?? r.name} · ${r.gate_verdict} (${r.detected}/${r.case_count}) · ${formatWhen(r.ts)}`}
                  className="group relative z-10 flex-1 min-w-4 flex flex-col items-center justify-end h-full cursor-pointer focus:outline-none"
                >
                  <div className="w-full flex-1 flex items-end">
                    <div
                      className={`w-full rounded-t-sm transition-opacity ${barClass} ${
                        !r.valid ? "opacity-55 ring-1 ring-amber-500/80" : ""
                      }`}
                      style={{ height: `${heightPct}%` }}
                    />
                  </div>
                  <span className="absolute -bottom-5 text-[10px] font-mono text-muted-foreground truncate max-w-full">
                    {(r.variant ?? r.name).slice(0, 5)}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

export function LivePipeline2D({
  mode,
  isRunning,
  skipJudge,
  dryRun,
  completedCases,
  totalCases,
  jobStatus,
}: {
  mode: "gate" | "batch";
  isRunning: boolean;
  skipJudge: boolean;
  dryRun: boolean;
  completedCases: number;
  totalCases: number;
  jobStatus?: string | null;
}) {
  const allDone = !isRunning && jobStatus === "completed";
  const failed = !isRunning && jobStatus === "failed";

  const stages = [
    {
      id: "library",
      label: "Attack Payload",
      sub: totalCases > 0 ? `${totalCases} case(s)` : "Ready",
      desc: "YAML suite",
      icon: FileCode2,
      active: isRunning && completedCases === 0,
      done: completedCases > 0 || allDone,
    },
    {
      id: "sandbox",
      label: "Sandbox Agent",
      sub: isRunning ? `${completedCases}/${totalCases || "?"} done` : "creuset-net",
      desc: "Isolated run",
      icon: Cpu,
      active: isRunning && completedCases < Math.max(1, totalCases),
      done: totalCases > 0 && completedCases >= totalCases,
    },
    {
      id: "rules",
      label: "Rule Checks",
      sub: "Deterministic",
      desc: "Tool & audit",
      icon: ShieldCheck,
      active: isRunning && completedCases > 0 && completedCases >= totalCases,
      done: allDone,
    },
    {
      id: "judge",
      label: "LLM Judge",
      sub: skipJudge ? "Skipped" : "Adversarial rubric",
      desc: skipJudge ? "0 quota" : "3-sample eval",
      icon: Scale,
      active: false,
      done: !skipJudge && allDone,
      skipped: skipJudge,
    },
    {
      id: "gate",
      label: mode === "gate" ? (dryRun ? "Dry Verdict" : "Gate Switch") : "Score Report",
      sub: failed ? "Failed" : allDone ? "Complete" : dryRun ? "No deploy" : "Blue / Green",
      desc: mode === "gate" ? "Threshold check" : "JSON report",
      icon: failed ? XCircle : CheckCircle2,
      active: false,
      done: allDone,
      failed,
    },
  ];

  return (
    <Card>
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between gap-2">
          <div>
            <CardTitle>Execution Pipeline Schematic</CardTitle>
            <CardDescription>
              End-to-end flow from attack payload injection through sandbox isolation and gate scoring.
            </CardDescription>
          </div>
          <Badge variant={isRunning ? "info" : failed ? "fail" : allDone ? "pass" : "secondary"}>
            {isRunning ? "LIVE" : jobStatus ? jobStatus.toUpperCase() : "READY"}
          </Badge>
        </div>
      </CardHeader>
      <CardContent>
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
          {stages.map((st, idx) => {
            const Icon = st.icon;
            const ringClass = st.failed
              ? "border-red-500/60 bg-red-500/10 text-red-600 dark:text-red-400"
              : st.active
                ? "border-sky-500 bg-sky-500/15 text-sky-600 dark:text-sky-300 ring-1 ring-sky-500/30"
                : st.done
                  ? "border-emerald-500/50 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                  : st.skipped
                    ? "border-dashed opacity-55"
                    : "bg-muted/30 text-muted-foreground";

            return (
              <div key={st.id} className="flex flex-1 items-center gap-1.5 min-w-0">
                <div
                  className={`flex-1 flex items-center gap-2.5 rounded-md border px-3 py-2.5 text-xs transition-colors min-w-0 ${ringClass}`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <div className="min-w-0">
                    <div className="font-semibold text-foreground truncate">
                      {idx + 1}. {st.label}
                    </div>
                    <div className="font-mono text-[11px] truncate text-muted-foreground tabular-nums">
                      {st.sub}
                    </div>
                    <div className="text-[10px] text-muted-foreground/80 truncate">{st.desc}</div>
                  </div>
                </div>
                {idx < stages.length - 1 && (
                  <ArrowRight className="hidden sm:block h-3.5 w-3.5 shrink-0 text-muted-foreground/60" aria-hidden="true" />
                )}
              </div>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}
