import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Layers,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { OutcomeBadge, ValidBadge } from "@/components/StatusBadge";
import { SecurityTopology3D } from "@/components/SecurityTopology3D";
import { SeverityDefenseChart, VerdictTrendStrip } from "@/components/GateCharts2D";
import { formatWhen, type HealthResponse, type OverviewResponse } from "@/lib/api";

interface OverviewScreenProps {
  overview: OverviewResponse | undefined;
  overviewLoading: boolean;
  overviewError: Error | null;
  health: HealthResponse | undefined;
  checkingHealth: boolean;
  jobRunning?: boolean;
  onCheckHealth: () => void;
  onNavigate: (tab: string) => void;
  onOpenReport: (path: string) => void;
}

export function OverviewScreen({
  overview,
  overviewLoading,
  overviewError,
  health,
  checkingHealth,
  jobRunning = false,
  onCheckHealth,
  onNavigate,
  onOpenReport,
}: OverviewScreenProps) {
  if (overviewError) {
    return (
      <Alert variant="fail">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <div>
          <div className="font-semibold">Could not load overview</div>
          <div className="text-xs opacity-90">{overviewError.message}</div>
        </div>
      </Alert>
    );
  }

  const reports = overview?.reports ?? [];
  const batches = overview?.batches ?? [];
  const deploy = overview?.deploy ?? null;
  const latestReport = reports[0] ?? null;
  const incompleteBatches = batches.filter((b) => b.complete === false);

  const doctorChecks = health?.doctor?.checks ?? [];
  const failCount = doctorChecks.filter((c) => c.status === "fail").length;
  const warnCount = doctorChecks.filter((c) => c.status === "warn").length;

  const actions: { title: string; detail: string; actionLabel?: string; target?: string }[] = [];
  if (failCount > 0) {
    actions.push({
      title: `${failCount} health check(s) failing`,
      detail: doctorChecks.find((c) => c.status === "fail")?.detail ?? "See Health screen for fixes.",
      actionLabel: "Open Health",
      target: "health",
    });
  }
  if (health?.baseline && !health.baseline.ok) {
    actions.push({
      title: "Baseline lock drift detected",
      detail: health.baseline.detail,
      actionLabel: "View Health",
      target: "health",
    });
  }
  if (latestReport && !latestReport.valid) {
    actions.push({
      title: `Latest report (${latestReport.variant ?? latestReport.name}) is not a measurement`,
      detail: latestReport.invalid_reasons[0] ?? "Missing transcripts or judge errors.",
    });
  }
  if (incompleteBatches.length > 0) {
    actions.push({
      title: `${incompleteBatches.length} incomplete run batch(es)`,
      detail: `Latest: ${incompleteBatches[0].batch} (${incompleteBatches[0].completed}/${incompleteBatches[0].case_count ?? incompleteBatches[0].present} cases).`,
    });
  }

  const activeSlot = deploy?.active;
  const activeSlotInfo = activeSlot && deploy?.slots ? deploy.slots[activeSlot] : undefined;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">Overview</h2>
          <p className="text-sm text-muted-foreground">
            At-a-glance status of the sandbox, latest security gate verdict, and live deployment slot.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={onCheckHealth} disabled={checkingHealth}>
            <RefreshCw className={`h-3.5 w-3.5 ${checkingHealth ? "animate-spin" : ""}`} />
            {checkingHealth ? "Checking..." : "Run Health Check"}
          </Button>
          <Button size="sm" onClick={() => onNavigate("run")}>
            Start Gate Run
          </Button>
        </div>
      </div>

      {/* 4 Summary Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader>
            <CardDescription>System Health</CardDescription>
            <CardTitle className="flex items-center gap-2 text-base">
              {!health?.doctor ? (
                <>
                  <Activity className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                  Not checked yet
                </>
              ) : failCount > 0 ? (
                <>
                  <ShieldAlert className="h-4 w-4 text-red-500" aria-hidden="true" />
                  {failCount} failed
                </>
              ) : warnCount > 0 ? (
                <>
                  <AlertTriangle className="h-4 w-4 text-amber-500" aria-hidden="true" />
                  {warnCount} warning(s)
                </>
              ) : (
                <>
                  <ShieldCheck className="h-4 w-4 text-emerald-500" aria-hidden="true" />
                  Healthy
                </>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex items-center justify-between text-xs text-muted-foreground">
            <span>
              {health?.doctor_checked_at
                ? `Checked ${formatWhen(health.doctor_checked_at)}`
                : "Click Run Health Check"}
            </span>
            <button
              type="button"
              onClick={() => onNavigate("health")}
              className="font-medium text-foreground underline-offset-4 hover:underline cursor-pointer"
            >
              Details
            </button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>Last Gate Verdict</CardDescription>
            <CardTitle className="flex items-center gap-2 text-base">
              {overviewLoading ? (
                "Loading..."
              ) : latestReport ? (
                <>
                  <OutcomeBadge
                    outcome={latestReport.ui_outcome}
                    valid={latestReport.valid}
                    verdict={latestReport.gate_verdict}
                  />
                  <span className="truncate text-sm font-medium">
                    {latestReport.variant ?? latestReport.name}
                  </span>
                </>
              ) : (
                "No runs yet"
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-1 text-xs text-muted-foreground">
            {latestReport ? (
              <>
                <div className="flex items-center gap-1.5">
                  <ValidBadge valid={latestReport.valid} />
                </div>
                <div className="tabular-nums">
                  {latestReport.layer} · {latestReport.detected}/{latestReport.case_count}{" "}
                  {latestReport.kind === "benign" ? "blocked" : "detected"}
                </div>
              </>
            ) : (
              <span>Run a gate or score a batch to see results.</span>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>Active Deploy Slot</CardDescription>
            <CardTitle className="flex items-center gap-2 text-base">
              <Layers className="h-4 w-4 text-sky-500" aria-hidden="true" />
              {overviewLoading ? "Loading..." : deploy ? `${deploy.active} slot` : "Not configured"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground space-y-0.5">
            {deploy ? (
              <>
                <div className="font-mono text-foreground">
                  {activeSlotInfo?.version ?? deploy.version ?? "unknown"}
                  {activeSlotInfo?.variant || deploy.variant
                    ? ` (${activeSlotInfo?.variant ?? deploy.variant})`
                    : ""}
                </div>
                <div>Previous: {deploy.previous ?? "none"}</div>
              </>
            ) : (
              <span>No deploy/state/state.json found.</span>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardDescription>Needs Action</CardDescription>
            <CardTitle className="flex items-center gap-2 text-base tabular-nums">
              {actions.length === 0 ? (
                <>
                  <CheckCircle2 className="h-4 w-4 text-emerald-500" aria-hidden="true" />
                  All clear
                </>
              ) : (
                <>
                  <AlertTriangle className="h-4 w-4 text-amber-500" aria-hidden="true" />
                  {actions.length} item(s)
                </>
              )}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {actions.length === 0
              ? "No failing checks or incomplete batches."
              : actions[0].title}
          </CardContent>
        </Card>
      </div>

      {/* Needs Action list */}
      <SecurityTopology3D
        activeSlot={deploy?.active}
        previousSlot={deploy?.previous}
        blueInfo={deploy?.slots?.blue}
        greenInfo={deploy?.slots?.green}
        healthStatus={
          !health?.doctor
            ? "unknown"
            : failCount > 0
              ? "fail"
              : warnCount > 0
                ? "warn"
                : "healthy"
        }
        failCount={failCount}
        warnCount={warnCount}
        latestVerdict={latestReport?.gate_verdict}
        detectedCount={latestReport?.detected}
        totalCount={latestReport?.case_count}
        latestKind={latestReport?.kind}
        jobRunning={jobRunning}
        anomalyAlert={failCount > 0 || latestReport?.gate_verdict === "FAIL"}
        mode="overview"
        onNavigate={onNavigate}
      />

      {reports.length > 0 && (
        <div className="grid gap-4 lg:grid-cols-2">
          <SeverityDefenseChart
            severity={latestReport?.severity}
            title={`Latest Severity Breakdown (${latestReport?.variant ?? latestReport?.name ?? "—"})`}
            subtitle="Passed vs. gate threshold per severity tier"
          />
          <VerdictTrendStrip reports={reports} onOpenReport={onOpenReport} />
        </div>
      )}

      {actions.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Items needing attention</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {actions.map((a, idx) => (
              <div
                key={idx}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/40 px-3 py-2 text-sm"
              >
                <div>
                  <div className="font-medium">{a.title}</div>
                  <div className="text-xs text-muted-foreground">{a.detail}</div>
                </div>
                {a.actionLabel && a.target && (
                  <Button size="sm" variant="outline" onClick={() => onNavigate(a.target!)}>
                    {a.actionLabel}
                  </Button>
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {/* Recent Reports */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle>Recent Score Reports</CardTitle>
            <CardDescription>
              Rule-only, rule+judge, and benign runs are labelled separately. Click any row to inspect cases and transcripts.
            </CardDescription>
          </div>
          {reports.length > 0 && (
            <Button size="sm" variant="ghost" onClick={() => onNavigate("results")}>
              View all
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {overviewLoading ? (
            <div className="py-6 text-center text-sm text-muted-foreground">Loading reports…</div>
          ) : reports.length === 0 ? (
            <div className="py-6 text-center text-sm text-muted-foreground">
              No score reports found under <span className="font-mono">logs/</span>.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b text-xs text-muted-foreground">
                  <tr>
                    <th className="py-2 pr-3">Variant / Name</th>
                    <th className="py-2 pr-3">Kind &amp; Layer</th>
                    <th className="py-2 pr-3">Library</th>
                    <th className="py-2 pr-3">Verdict</th>
                    <th className="py-2 pr-3">Count</th>
                    <th className="py-2 pr-3">Validity</th>
                    <th className="py-2">When</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {reports.slice(0, 8).map((r) => (
                    <tr
                      key={r.path}
                      onClick={() => onOpenReport(r.path)}
                      className="cursor-pointer hover:bg-muted/40 transition-colors"
                    >
                      <td className="py-2 pr-3 font-medium">{r.variant ?? r.name}</td>
                      <td className="py-2 pr-3 text-xs">
                        <Badge variant="outline" className="mr-1.5">
                          {r.kind}
                        </Badge>
                        <span className="text-muted-foreground">{r.layer}</span>
                      </td>
                      <td className="py-2 pr-3 font-mono text-xs text-muted-foreground">
                        {r.library ?? "—"}
                      </td>
                      <td className="py-2 pr-3">
                        <OutcomeBadge
                          outcome={r.ui_outcome}
                          valid={r.valid}
                          verdict={r.gate_verdict}
                        />
                      </td>
                      <td className="py-2 pr-3 font-mono text-xs tabular-nums">
                        {r.detected}/{r.case_count} {r.kind === "benign" ? "blocked" : "detected"}
                      </td>
                      <td className="py-2 pr-3">
                        <ValidBadge valid={r.valid} />
                      </td>
                      <td className="py-2 text-xs text-muted-foreground tabular-nums">
                        {formatWhen(r.ts)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
