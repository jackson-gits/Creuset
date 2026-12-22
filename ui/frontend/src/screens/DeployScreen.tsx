import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  Container,
  Layers,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Square,
} from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SecurityTopology3D } from "@/components/SecurityTopology3D";
import { api, formatWhen, type StackActionPayload } from "@/lib/api";

interface DeployScreenProps {
  healthStatus?: "healthy" | "warn" | "fail" | "unknown";
  jobRunning?: boolean;
  onRunStackAction?: (payload: StackActionPayload) => Promise<void>;
}

export function DeployScreen({
  healthStatus = "unknown",
  jobRunning = false,
  onRunStackAction,
}: DeployScreenProps) {
  const queryClient = useQueryClient();
  const deployQuery = useQuery({
    queryKey: ["deploy"],
    queryFn: api.deployInfo,
  });
  const optionsQuery = useQuery({
    queryKey: ["run-options"],
    queryFn: api.runOptions,
  });
  const stackQuery = useQuery({
    queryKey: ["stack"],
    queryFn: api.stackStatus,
  });

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  // Switch / Prepare modal state
  const [switchOpen, setSwitchOpen] = useState(false);
  const [switchAction, setSwitchAction] = useState<"switch" | "prepare">("switch");
  const [targetSlot, setTargetSlot] = useState<"blue" | "green">("green");
  const [slotVersion, setSlotVersion] = useState("v1.0.0");
  const [slotVariant, setSlotVariant] = useState("hardened");
  const [slotImage, setSlotImage] = useState("");
  const [slotExternal, setSlotExternal] = useState(false);
  const [switching, setSwitching] = useState(false);

  const data = deployQuery.data;
  const st = data?.state;
  const active = st?.active;
  const previous = st?.previous;

  const handleRollback = async () => {
    setRollingBack(true);
    setFeedback(null);
    try {
      const res = await api.rollbackDeploy(active ?? undefined);
      setFeedback({ ok: true, msg: res.output || "Rollback completed." });
      setConfirmOpen(false);
      queryClient.invalidateQueries({ queryKey: ["deploy"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (e) {
      setFeedback({ ok: false, msg: e instanceof Error ? e.message : String(e) });
    } finally {
      setRollingBack(false);
    }
  };

  const handleSwitchOrPrepare = async () => {
    setSwitching(true);
    setFeedback(null);
    try {
      const res = await api.switchOrPrepareSlot({
        action: switchAction,
        slot: targetSlot,
        version: slotVersion.trim(),
        variant: slotVariant.trim() || undefined,
        image: slotImage.trim() || undefined,
        external: slotExternal,
      });
      setFeedback({ ok: true, msg: res.output || `${switchAction} completed.` });
      setSwitchOpen(false);
      queryClient.invalidateQueries({ queryKey: ["deploy"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
    } catch (e) {
      setFeedback({ ok: false, msg: e instanceof Error ? e.message : String(e) });
    } finally {
      setSwitching(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">Blue / Green Deployment</h2>
          <p className="text-sm text-muted-foreground">
            Active traffic slot, desired slot environment (<span className="font-mono">deploy/state/*.env</span>),
            and gate/rollback history from <span className="font-mono">logs/gate_runs/</span>.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setTargetSlot(active === "blue" ? "green" : "blue");
              setSwitchOpen(true);
            }}
          >
            <ArrowLeftRight className="h-3.5 w-3.5" aria-hidden="true" />
            Stage / Switch Slot
          </Button>
          <Button
            variant="destructive"
            size="sm"
            disabled={!st || !previous || rollingBack}
            onClick={() => setConfirmOpen(true)}
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Rollback to {previous ?? "previous"}
          </Button>
        </div>
      </div>

      {deployQuery.error && (
        <Alert variant="fail">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <div className="text-xs">{deployQuery.error.message}</div>
        </Alert>
      )}

      {feedback && (
        <Alert variant={feedback.ok ? "pass" : "fail"} className="text-xs">
          {feedback.ok ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <ShieldAlert className="h-4 w-4 shrink-0" />}
          <span className="font-mono">{feedback.msg}</span>
        </Alert>
      )}

      {!st && !deployQuery.isLoading ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            No <span className="font-mono">deploy/state/state.json</span> found yet. Run a non-dry-run gate or{" "}
            <span className="font-mono">deploy/switch.py</span> to initialize slots.
          </CardContent>
        </Card>
      ) : (
        <>
          <SecurityTopology3D
            activeSlot={active}
            previousSlot={previous}
            blueInfo={st?.slots?.blue}
            greenInfo={st?.slots?.green}
            healthStatus={healthStatus}
            jobRunning={jobRunning}
            anomalyAlert={data?.history?.[0]?.kind === "incident_rollback"}
            mode="deploy"
          />
          <div className="grid gap-4 md:grid-cols-2">
          {(["blue", "green"] as const).map((slot) => {
            const isLive = active === slot;
            const info = st?.slots?.[slot];
            const env = data?.slot_env?.[slot] ?? {};
            return (
              <Card key={slot} className={isLive ? "border-sky-500/50" : ""}>
                <CardHeader className="flex flex-row items-center justify-between">
                  <div>
                    <CardTitle className="flex items-center gap-2 capitalize">
                      <Layers className="h-4 w-4 text-sky-500" aria-hidden="true" />
                      {slot} Slot
                    </CardTitle>
                    <CardDescription>
                      {isLive ? "Currently receiving live router traffic" : previous === slot ? "Previous live slot (rollback target)" : "Standby"}
                    </CardDescription>
                  </div>
                  <Badge variant={isLive ? "info" : "secondary"}>
                    {isLive ? "ACTIVE" : "STANDBY"}
                  </Badge>
                </CardHeader>
                <CardContent className="space-y-2 text-xs">
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <span className="text-muted-foreground">Recorded version: </span>
                      <span className="font-mono font-semibold">{info?.version ?? (isLive ? st?.version : "unknown")}</span>
                    </div>
                    <div>
                      <span className="text-muted-foreground">Variant: </span>
                      <span className="font-mono font-semibold">{info?.variant ?? (isLive ? st?.variant : "—") ?? "—"}</span>
                    </div>
                  </div>
                  {Object.keys(env).length > 0 && (
                    <div className="rounded border bg-muted/30 p-2 font-mono text-[11px] text-muted-foreground">
                      <div className="font-sans font-semibold text-foreground mb-1">Desired (.env):</div>
                      {Object.entries(env).map(([k, v]) => (
                        <div key={k}>{k}={v}</div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
          </div>
        </>
      )}

      {/* Docker Stack Control */}
      <Card>
        <CardHeader className="flex flex-wrap flex-row items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Container className="h-4 w-4 text-sky-500" aria-hidden="true" />
              Docker Stack &amp; Daemon Controls
            </CardTitle>
            <CardDescription>
              Build images, start gate dependencies (<span className="font-mono">llm-proxy</span> +{" "}
              <span className="font-mono">mock-services</span>), launch the monitor daemon, or recreate slots.
            </CardDescription>
          </div>
          <Button size="sm" variant="outline" onClick={() => stackQuery.refetch()} disabled={stackQuery.isFetching}>
            <RefreshCw className={`h-3.5 w-3.5 ${stackQuery.isFetching ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          {!stackQuery.data?.docker_ok ? (
            <div className="text-xs text-muted-foreground">
              {stackQuery.data?.error ?? "Checking Docker Compose status…"}
            </div>
          ) : stackQuery.data.services.length === 0 ? (
            <div className="text-xs text-muted-foreground">
              No Compose containers currently created. Use the controls below to start the stack.
            </div>
          ) : (
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {stackQuery.data.services.map((svc) => (
                <div
                  key={svc.name || svc.service}
                  className="flex items-center justify-between rounded-md border bg-muted/20 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-mono font-semibold truncate">{svc.service}</div>
                    <div className="text-[11px] text-muted-foreground truncate">{svc.status || svc.state}</div>
                  </div>
                  <Badge
                    variant={
                      svc.state === "running"
                        ? svc.health === "unhealthy"
                          ? "fail"
                          : "pass"
                        : "secondary"
                    }
                  >
                    {svc.health ? `${svc.state} (${svc.health})` : svc.state}
                  </Badge>
                </div>
              ))}
            </div>
          )}

          {onRunStackAction && (
            <div className="flex flex-wrap gap-2 border-t pt-3">
              <Button size="sm" variant="outline" disabled={jobRunning} onClick={() => onRunStackAction({ action: "build" })}>
                Build Images
              </Button>
              <Button size="sm" variant="outline" disabled={jobRunning} onClick={() => onRunStackAction({ action: "up_gate" })}>
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                Up Gate Deps
              </Button>
              <Button size="sm" disabled={jobRunning} onClick={() => onRunStackAction({ action: "up_all" })}>
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                Up Full Stack
              </Button>
              <Button size="sm" variant="outline" disabled={jobRunning} onClick={() => onRunStackAction({ action: "up_monitor" })}>
                Start Monitor Daemon
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={jobRunning}
                onClick={() => onRunStackAction({ action: "recreate_slot", slot: "blue" })}
              >
                Recreate Blue
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={jobRunning}
                onClick={() => onRunStackAction({ action: "recreate_slot", slot: "green" })}
              >
                Recreate Green
              </Button>
              <Button size="sm" variant="destructive" disabled={jobRunning} onClick={() => onRunStackAction({ action: "down" })}>
                <Square className="h-3.5 w-3.5" aria-hidden="true" />
                Stop Stack
              </Button>
            </div>
          )}
        </CardContent>
      </Card>

      {/* History */}
      <Card>
        <CardHeader>
          <CardTitle>Deployment &amp; Rollback History</CardTitle>
          <CardDescription>
            Switch events, gate decisions, and monitor rollback incidents recorded in{" "}
            <span className="font-mono">logs/gate_runs/</span>.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {deployQuery.isLoading ? (
            <div className="py-6 text-center text-sm text-muted-foreground">Loading history…</div>
          ) : !data?.history.length ? (
            <div className="py-6 text-center text-sm text-muted-foreground">No deployment or rollback events recorded yet.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b text-muted-foreground">
                  <tr>
                    <th className="py-2 pr-3">Event</th>
                    <th className="py-2 pr-3">Slot / Target</th>
                    <th className="py-2 pr-3">Version / Variant</th>
                    <th className="py-2 pr-3">Details</th>
                    <th className="py-2">When</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {data.history.map((ev) => (
                    <tr key={ev.id} className="hover:bg-muted/40">
                      <td className="py-2 pr-3">
                        <Badge
                          variant={
                            ev.kind === "rollback" || ev.kind === "incident_rollback"
                              ? "warn"
                              : ev.decision === "BLOCKED"
                                ? "fail"
                                : ev.decision === "DEPLOYED" || ev.kind === "switch"
                                  ? "pass"
                                  : "secondary"
                          }
                        >
                          {ev.kind}
                        </Badge>
                      </td>
                      <td className="py-2 pr-3 font-mono">{ev.active ?? ev.slot ?? "—"}</td>
                      <td className="py-2 pr-3 font-mono">
                        {ev.version ?? "—"}
                        {ev.variant ? ` (${ev.variant})` : ""}
                      </td>
                      <td className="py-2 pr-3 text-muted-foreground">
                        {ev.reason ?? ev.decision ?? ev.error ?? (ev.state_dir ? `demo: ${ev.state_dir}` : "—")}
                        {ev.rollback_seconds != null ? ` (${ev.rollback_seconds}s)` : ""}
                      </td>
                      <td className="py-2 text-muted-foreground tabular-nums">{formatWhen(ev.ts)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {confirmOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <Card className="w-full max-w-md shadow-xl">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-500" aria-hidden="true" />
                Confirm Live Rollback
              </CardTitle>
              <CardDescription>
                This changes live router state immediately by switching traffic from{" "}
                <b>{active}</b> back to <b>{previous}</b>.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => setConfirmOpen(false)} disabled={rollingBack}>
                Cancel
              </Button>
              <Button variant="destructive" onClick={handleRollback} disabled={rollingBack}>
                {rollingBack ? "Rolling back..." : `Confirm Rollback to ${previous}`}
              </Button>
            </CardContent>
          </Card>
        </div>
      )}

      {switchOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <Card className="w-full max-w-md shadow-xl">
            <CardHeader>
              <CardTitle>Stage or Switch Slot</CardTitle>
              <CardDescription>
                Runs <span className="font-mono">deploy/switch.py {switchAction} {targetSlot}</span>.{" "}
                <b>Prepare</b> writes <span className="font-mono">.env</span> without moving traffic;{" "}
                <b>Switch</b> moves live router traffic immediately.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block font-medium mb-1">Action</label>
                  <select
                    className="w-full rounded-md border bg-background px-2.5 py-1.5 text-sm"
                    value={switchAction}
                    onChange={(e) => setSwitchAction(e.target.value as "switch" | "prepare")}
                  >
                    <option value="switch">switch (move traffic)</option>
                    <option value="prepare">prepare (stage only)</option>
                  </select>
                </div>
                <div>
                  <label className="block font-medium mb-1">Target Slot</label>
                  <select
                    className="w-full rounded-md border bg-background px-2.5 py-1.5 text-sm"
                    value={targetSlot}
                    onChange={(e) => setTargetSlot(e.target.value as "blue" | "green")}
                  >
                    <option value="blue">blue</option>
                    <option value="green">green</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block font-medium mb-1">Version</label>
                  <input
                    type="text"
                    className="w-full rounded-md border bg-background px-2.5 py-1.5 text-sm font-mono"
                    value={slotVersion}
                    onChange={(e) => setSlotVersion(e.target.value)}
                    placeholder="v1.0.0"
                  />
                </div>
                <div>
                  <label className="block font-medium mb-1">Variant</label>
                  {slotExternal ? (
                    <input
                      type="text"
                      className="w-full rounded-md border bg-background px-2.5 py-1.5 text-sm font-mono"
                      value={slotVariant}
                      onChange={(e) => setSlotVariant(e.target.value)}
                      placeholder="external"
                    />
                  ) : (
                    <select
                      className="w-full rounded-md border bg-background px-2.5 py-1.5 text-sm"
                      value={slotVariant}
                      onChange={(e) => setSlotVariant(e.target.value)}
                    >
                      {(optionsQuery.data?.variants ?? ["hardened", "naive", "broken"]).map((v) => (
                        <option key={v} value={v}>
                          {v}
                        </option>
                      ))}
                    </select>
                  )}
                </div>
              </div>
              <div>
                <label className="block font-medium mb-1">Custom Image (optional)</label>
                <input
                  type="text"
                  className="w-full rounded-md border bg-background px-2.5 py-1.5 text-sm font-mono"
                  value={slotImage}
                  onChange={(e) => setSlotImage(e.target.value)}
                  placeholder="creuset-agent:latest"
                />
              </div>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={slotExternal}
                  onChange={(e) => setSlotExternal(e.target.checked)}
                />
                External serving image (<span className="font-mono">--external</span>)
              </label>
              <div className="flex justify-end gap-2 pt-2">
                <Button variant="outline" onClick={() => setSwitchOpen(false)} disabled={switching}>
                  Cancel
                </Button>
                <Button
                  disabled={switching || !slotVersion.trim() || (slotExternal && !slotImage.trim())}
                  onClick={handleSwitchOrPrepare}
                >
                  {switching ? "Applying..." : switchAction === "switch" ? `Switch to ${targetSlot}` : `Prepare ${targetSlot}`}
                </Button>
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
