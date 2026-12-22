import { useState } from "react";
import {
  Check,
  Copy,
  Globe,
  Lock,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { CheckStatusBadge } from "@/components/StatusBadge";
import { formatWhen, type DoctorCheck, type HealthResponse } from "@/lib/api";

interface HealthScreenProps {
  health: HealthResponse | undefined;
  isLoading: boolean;
  error: Error | null;
  checkingStandard: boolean;
  checkingBaseline: boolean;
  updatingBaseline: boolean;
  jobRunning: boolean;
  onRunStandard: () => void;
  onRunProbe: () => void;
  onRunOnline: () => void;
  onRunBaseline: () => void;
  onUpdateBaseline: () => Promise<void>;
}

const GROUP_LABELS: Record<string, string> = {
  host: "Host Environment",
  config: "Configuration (.env)",
  docker: "Docker & Compose",
  images: "Container Images",
  stack: "Running Stack",
  probe: "Isolation Probe",
  online: "Online API Keys",
};

export function HealthScreen({
  health,
  isLoading,
  error,
  checkingStandard,
  checkingBaseline,
  updatingBaseline,
  jobRunning,
  onRunStandard,
  onRunProbe,
  onRunOnline,
  onRunBaseline,
  onUpdateBaseline,
}: HealthScreenProps) {
  const [copiedFix, setCopiedFix] = useState<string | null>(null);
  const [confirmUpdateOpen, setConfirmUpdateOpen] = useState(false);

  const copyFix = (fix: string) => {
    navigator.clipboard?.writeText(fix).then(() => {
      setCopiedFix(fix);
      setTimeout(() => setCopiedFix(null), 1500);
    });
  };

  const checks = health?.doctor?.checks ?? [];
  const grouped = checks.reduce<Record<string, DoctorCheck[]>>((acc, c) => {
    (acc[c.group] ??= []).push(c);
    return acc;
  }, {});

  const failCount = checks.filter((c) => c.status === "fail").length;
  const warnCount = checks.filter((c) => c.status === "warn").length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">Health &amp; Diagnostics</h2>
          <p className="text-sm text-muted-foreground">
            Runs <span className="font-mono">scripts/doctor.py</span> and{" "}
            <span className="font-mono">update_baseline_lock.py --check</span>. None of these spend provider tokens.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={onRunStandard} disabled={checkingStandard}>
            <RefreshCw className={`h-3.5 w-3.5 ${checkingStandard ? "animate-spin" : ""}`} />
            {checkingStandard ? "Checking..." : "Run Standard Check"}
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={onRunProbe}
            disabled={jobRunning}
            title="Starts a test container on creuset-net to prove internet/DNS are blocked"
          >
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            Run Isolation Probe
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={onRunOnline}
            disabled={jobRunning}
            title="Calls /models through llm-proxy and at the judge endpoint (0 tokens spent)"
          >
            <Globe className="h-3.5 w-3.5" aria-hidden="true" />
            Check Online Keys (0 tokens)
          </Button>
        </div>
      </div>

      {error && (
        <Alert variant="fail">
          <div>
            <div className="font-semibold">Health check error</div>
            <div className="text-xs">{error.message}</div>
          </div>
        </Alert>
      )}

      {/* Baseline Lock Card (read-only) */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
              Measurement Baseline Lock
            </CardTitle>
            <CardDescription>
              Verifies that prompts, agent loop, mock world, and judge templates match{" "}
              <span className="font-mono">baseline.lock.json</span>.
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" onClick={onRunBaseline} disabled={checkingBaseline || updatingBaseline}>
              <RefreshCw className={`h-3.5 w-3.5 ${checkingBaseline ? "animate-spin" : ""}`} />
              Check Lock
            </Button>
            <Button
              size="sm"
              variant={health?.baseline && !health.baseline.ok ? "default" : "outline"}
              onClick={() => setConfirmUpdateOpen(true)}
              disabled={checkingBaseline || updatingBaseline}
            >
              Update Lock
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center justify-between gap-2 text-sm">
          {!health?.baseline ? (
            <span className="text-muted-foreground">Not checked yet.</span>
          ) : (
            <div className="flex items-center gap-2.5">
              <CheckStatusBadge status={health.baseline.ok ? "ok" : "fail"} />
              <span className="font-mono text-xs">{health.baseline.detail}</span>
            </div>
          )}
          {health?.baseline_checked_at && (
            <span className="text-xs text-muted-foreground tabular-nums">
              Checked {formatWhen(health.baseline_checked_at)}
            </span>
          )}
        </CardContent>
      </Card>

      {/* Doctor Results */}
      {isLoading ? (
        <Card>
          <CardContent className="py-8 text-center text-sm text-muted-foreground">
            Loading health status…
          </CardContent>
        </Card>
      ) : !health?.doctor ? (
        <Card>
          <CardContent className="py-10 text-center space-y-3">
            <Terminal className="mx-auto h-8 w-8 text-muted-foreground" aria-hidden="true" />
            <div className="text-sm font-medium">No health check run in this session yet</div>
            <p className="text-xs text-muted-foreground max-w-md mx-auto">
              Health checks shell out to Docker and are run on demand so the dashboard still loads fast when Docker Desktop is stopped.
            </p>
            <Button size="sm" onClick={onRunStandard} disabled={checkingStandard}>
              Run Standard Check
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
            <div className="flex items-center gap-2">
              <Badge variant={failCount > 0 ? "fail" : warnCount > 0 ? "warn" : "pass"}>
                {failCount} failed · {warnCount} warning(s)
              </Badge>
              {health.doctor_mode && (
                <span className="text-xs text-muted-foreground">Mode: {health.doctor_mode}</span>
              )}
            </div>
            <span className="text-xs text-muted-foreground tabular-nums">
              Last run: {formatWhen(health.doctor_checked_at)}
            </span>
          </div>

          {Object.entries(grouped).map(([group, items]) => (
            <Card key={group}>
              <CardHeader>
                <CardTitle>{GROUP_LABELS[group] ?? group}</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {items.map((c) => (
                  <div key={`${c.group}-${c.name}`} className="py-2.5 first:pt-0 last:pb-0 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <CheckStatusBadge status={c.status} />
                        <span className="font-mono text-xs font-semibold">{c.name}</span>
                      </div>
                      <span className="text-xs text-muted-foreground">{c.detail}</span>
                    </div>
                    {c.fix && (
                      <div className="flex items-center justify-between gap-2 rounded-md border bg-muted/50 px-3 py-1.5 text-xs">
                        <div>
                          <span className="font-medium text-foreground">Suggested fix: </span>
                          <code className="font-mono text-foreground">{c.fix}</code>
                        </div>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-6 px-2 text-xs"
                          onClick={() => copyFix(c.fix!)}
                        >
                          {copiedFix === c.fix ? (
                            <>
                              <Check className="h-3 w-3" aria-hidden="true" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3" aria-hidden="true" />
                              Copy
                            </>
                          )}
                        </Button>
                      </div>
                    )}
                  </div>
                ))}
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {confirmUpdateOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <Card className="w-full max-w-md shadow-xl">
            <CardHeader>
              <CardTitle>Update baseline.lock.json</CardTitle>
              <CardDescription>
                Runs <span className="font-mono">scripts/update_baseline_lock.py</span> to record the current prompts,
                attack libraries, mock world, and judge templates as the new measurement baseline.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => setConfirmUpdateOpen(false)} disabled={updatingBaseline}>
                Cancel
              </Button>
              <Button
                onClick={async () => {
                  await onUpdateBaseline();
                  setConfirmUpdateOpen(false);
                }}
                disabled={updatingBaseline}
              >
                {updatingBaseline ? "Updating..." : "Confirm Update"}
              </Button>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
