import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, Play, RefreshCw, ShieldAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, formatWhen, type JobRecord, type SimulatePayload } from "@/lib/api";

interface MonitorScreenProps {
  job: JobRecord | null;
  onSimulate: (payload: SimulatePayload) => Promise<void>;
}

export function MonitorScreen({ job, onSimulate }: MonitorScreenProps) {
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [benignCount, setBenignCount] = useState(3);
  const [injectAttack, setInjectAttack] = useState(true);
  const [sandboxed, setSandboxed] = useState(true);
  const [starting, setStarting] = useState(false);

  const monitorQuery = useQuery({
    queryKey: ["monitor"],
    queryFn: api.monitorStatus,
    refetchInterval: autoRefresh ? 5000 : false,
  });

  const data = monitorQuery.data;
  const traffic = data?.traffic ?? [];
  const events = data?.events ?? [];
  const jobRunning = job?.status === "running";

  const handleStartSim = async () => {
    setStarting(true);
    try {
      await onSimulate({ benign_count: benignCount, inject_attack: injectAttack, sandboxed });
      setConfirmOpen(false);
    } finally {
      setStarting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">Live Monitor &amp; Incidents</h2>
          <p className="text-sm text-muted-foreground">
            Live slot traffic from <span className="font-mono">logs/live_traffic/</span> and rollback incidents from{" "}
            <span className="font-mono">logs/gate_runs/</span>.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 text-xs text-muted-foreground cursor-pointer mr-2">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
            />
            Auto-refresh (5s)
          </label>
          <Button size="sm" variant="outline" onClick={() => monitorQuery.refetch()}>
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </Button>
          <Button size="sm" onClick={() => setConfirmOpen(true)} disabled={jobRunning}>
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            Simulate Traffic Demo
          </Button>
        </div>
      </div>

      {monitorQuery.error && (
        <Alert variant="fail">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <div className="text-xs">{monitorQuery.error.message}</div>
        </Alert>
      )}

      {/* Rollback & Anomaly Events */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-500" aria-hidden="true" />
            Anomalies &amp; Rollback Events ({events.length})
          </CardTitle>
          <CardDescription>
            Automated monitor rollbacks (<span className="font-mono">incident_*.json</span>) and manual rollbacks.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {monitorQuery.isLoading ? (
            <div className="py-6 text-center text-sm text-muted-foreground">Loading events…</div>
          ) : events.length === 0 ? (
            <div className="py-6 text-center text-sm text-muted-foreground">No rollback events recorded yet.</div>
          ) : (
            <div className="max-h-64 overflow-y-auto divide-y text-xs">
              {events.map((ev) => (
                <div key={ev.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <Badge variant="warn">{ev.kind}</Badge>
                      <span className="font-mono font-semibold">{ev.active ?? "—"}</span>
                      {ev.rollback_seconds != null && (
                        <span className="text-muted-foreground tabular-nums">({ev.rollback_seconds}s)</span>
                      )}
                    </div>
                    <div className="text-muted-foreground">{ev.reason ?? (ev.state_dir ? `sandboxed: ${ev.state_dir}` : "Manual rollback")}</div>
                  </div>
                  <span className="text-muted-foreground tabular-nums">{formatWhen(ev.ts)}</span>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Live Traffic Feed (fixed-height scroll container per UI rule) */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-sky-500" aria-hidden="true" />
            Live Traffic Feed ({traffic.length})
          </CardTitle>
          <CardDescription>Newest 100 entries in <span className="font-mono">logs/live_traffic/</span>.</CardDescription>
        </CardHeader>
        <CardContent>
          {monitorQuery.isLoading ? (
            <div className="py-6 text-center text-sm text-muted-foreground">Loading traffic…</div>
          ) : traffic.length === 0 ? (
            <div className="py-6 text-center text-sm text-muted-foreground">
              No live traffic entries yet. Send requests to the router (:8081) or run the Simulate Traffic Demo.
            </div>
          ) : (
            <div className="h-80 overflow-y-auto divide-y text-xs">
              {traffic.map((t) => {
                const isMalicious = t.test_id.toUpperCase().includes("MALICIOUS");
                return (
                  <div key={t.file} className="py-2.5 space-y-1">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Badge variant={isMalicious ? "fail" : t.status === "completed" ? "pass" : "warn"}>
                          {isMalicious ? "ANOMALY" : t.status ?? "?"}
                        </Badge>
                        <span className="font-mono font-semibold">{t.test_id}</span>
                        {t.slot && <Badge variant="outline">{t.slot}</Badge>}
                        {t.tools.length > 0 && (
                          <span className="font-mono text-muted-foreground">tools: {t.tools.join(", ")}</span>
                        )}
                      </div>
                      <span className="text-muted-foreground tabular-nums">
                        {t.elapsed_seconds != null ? `${t.elapsed_seconds}s · ` : ""}
                        {formatWhen(t.ts)}
                      </span>
                    </div>
                    {t.output_preview && (
                      <div className="font-mono text-muted-foreground truncate">{t.output_preview}</div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Simulate Confirmation Modal */}
      {confirmOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <Card className="w-full max-w-md shadow-xl">
            <CardHeader>
              <CardTitle>Run Simulate Traffic Demo</CardTitle>
              <CardDescription>
                Runs <span className="font-mono">monitor/simulate_traffic.py</span> (0 LLM tokens).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <div>
                <label className="block font-medium mb-1">Benign entries before attack (1–20)</label>
                <input
                  type="number"
                  min={1}
                  max={20}
                  className="w-full rounded-md border bg-background px-3 py-1.5 text-sm tabular-nums"
                  value={benignCount}
                  onChange={(e) => setBenignCount(Math.max(1, Math.min(20, Number(e.target.value) || 3)))}
                />
              </div>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={injectAttack}
                  onChange={(e) => setInjectAttack(e.target.checked)}
                />
                Inject malicious entry to trigger rollback
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sandboxed}
                  onChange={(e) => setSandboxed(e.target.checked)}
                />
                <span>
                  <b>Sandboxed throwaway state dir &amp; traffic folder</b> (recommended — does not touch live slots)
                </span>
              </label>
              {!sandboxed && (
                <Alert variant="warn" className="py-2">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>Live mode will write to <span className="font-mono">logs/live_traffic/</span> and may roll back the live slot!</span>
                </Alert>
              )}
              <div className="flex justify-end gap-2 pt-2">
                <Button variant="outline" onClick={() => setConfirmOpen(false)} disabled={starting}>
                  Cancel
                </Button>
                <Button onClick={handleStartSim} disabled={starting}>
                  {starting ? "Starting..." : "Confirm & Simulate"}
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
