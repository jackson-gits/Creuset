import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  BookOpen,
  FileBarChart2,
  FlaskConical,
  FolderGit2,
  LayoutDashboard,
  Loader2,
  Menu,
  Moon,
  Play,
  RefreshCw,
  Rocket,
  Shield,
  Sun,
  Terminal,
  X,
  type LucideIcon,
} from "lucide-react";
import { JobDrawer } from "@/components/JobDrawer";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  api,
  type BatchRunPayload,
  type EvalRunPayload,
  type GateRunPayload,
  type JobEvent,
  type JobRecord,
  type OverviewResponse,
  type ProjectRecord,
  type RescoreBatchPayload,
  type SimulatePayload,
  type StackActionPayload,
} from "@/lib/api";
import { AttacksScreen } from "@/screens/AttacksScreen";
import { DeployScreen } from "@/screens/DeployScreen";
import { HealthScreen } from "@/screens/HealthScreen";
import { MonitorScreen } from "@/screens/MonitorScreen";
import { OverviewScreen } from "@/screens/OverviewScreen";
import { ProjectsScreen } from "@/screens/ProjectsScreen";
import { ResultsScreen } from "@/screens/ResultsScreen";
import { RunScreen } from "@/screens/RunScreen";
import { TestsScreen } from "@/screens/TestsScreen";

const NAV_GROUPS: readonly {
  title: string;
  items: readonly { id: string; label: string; icon: LucideIcon }[];
}[] = [
  {
    title: "Posture & Monitoring",
    items: [
      { id: "overview", label: "Overview", icon: LayoutDashboard },
      { id: "health", label: "Health", icon: Activity },
      { id: "monitor", label: "Monitor", icon: Shield },
    ],
  },
  {
    title: "Security Gate",
    items: [
      { id: "projects", label: "Projects", icon: FolderGit2 },
      { id: "run", label: "Run", icon: Play },
      { id: "results", label: "Results", icon: FileBarChart2 },
      { id: "attacks", label: "Attack Library", icon: BookOpen },
    ],
  },
  {
    title: "Operations",
    items: [
      { id: "deploy", label: "Deploy", icon: Rocket },
      { id: "tests", label: "Tests", icon: FlaskConical },
    ],
  },
];

export function App() {
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<string>("overview");
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try {
      return localStorage.getItem("creuset-theme") === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });

  // Live job + SSE state (reconnects automatically on page refresh)
  const [job, setJob] = useState<JobRecord | null>(null);
  const [events, setEvents] = useState<JobEvent[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [checkingStandard, setCheckingStandard] = useState(false);
  const [checkingBaseline, setCheckingBaseline] = useState(false);
  const [updatingBaseline, setUpdatingBaseline] = useState(false);
  const [jobError, setJobError] = useState<string | null>(null);
  const [resumeBatchTarget, setResumeBatchTarget] = useState<string | null>(null);
  const [reportTarget, setReportTarget] = useState<string | null>(null);
  const [activeProjectId, setActiveProjectId] = useState<string | null>(null);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const eventSourceRef = useRef<EventSource | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    try {
      localStorage.setItem("creuset-theme", theme);
    } catch {
      /* ignore */
    }
  }, [theme]);

  const overviewQuery = useQuery({
    queryKey: ["overview"],
    queryFn: api.overview,
  });

  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: api.health,
  });

  const projectsQuery = useQuery({
    queryKey: ["projects"],
    queryFn: api.projects,
  });

  const projects = projectsQuery.data?.projects ?? [];
  const activeProject: ProjectRecord | null =
    projects.find((p) => p.id === activeProjectId) ?? null;

  const scopedOverview: OverviewResponse | undefined = overviewQuery.data
    ? activeProject
      ? {
          ...overviewQuery.data,
          reports: overviewQuery.data.reports.filter(
            (r) =>
              r.agent_image === activeProject.agent_image ||
              (r.library && activeProject.library.replace(/\\/g, "/").endsWith(r.library))
          ),
          batches: overviewQuery.data.batches.filter(
            (b) =>
              b.agent_image === activeProject.agent_image ||
              (b.library && activeProject.library.replace(/\\/g, "/").endsWith(b.library))
          ),
        }
      : overviewQuery.data
    : undefined;

  const connectStream = (afterSeq: number) => {
    eventSourceRef.current?.close();
    const es = new EventSource(`/api/jobs/stream?after=${afterSeq}`);
    eventSourceRef.current = es;

    es.addEventListener("log", (e) => {
      const ev = JSON.parse((e as MessageEvent).data) as JobEvent;
      setEvents((prev) => (prev.some((x) => x.seq === ev.seq) ? prev : [...prev, ev]));
    });

    es.addEventListener("done", (e) => {
      const doneData = JSON.parse((e as MessageEvent).data) as Partial<JobRecord>;
      setJob((prev) => (prev ? { ...prev, ...doneData } : null));
      setCancelling(false);
      es.close();
      eventSourceRef.current = null;
      api.currentJob(0).then(({ job: refined }) => {
        if (refined) setJob(refined);
      }).catch(() => {});
      queryClient.invalidateQueries({ queryKey: ["health"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
      queryClient.invalidateQueries({ queryKey: ["run-options"] });
      queryClient.invalidateQueries({ queryKey: ["live-progress"] });
      queryClient.invalidateQueries({ queryKey: ["monitor"] });
      queryClient.invalidateQueries({ queryKey: ["deploy"] });
      queryClient.invalidateQueries({ queryKey: ["stack"] });
      queryClient.invalidateQueries({ queryKey: ["projects"] });
    });

    es.onerror = () => {
      es.close();
      eventSourceRef.current = null;
    };
  };

  // On mount (including page refresh), restore any running or recent job
  useEffect(() => {
    let active = true;
    api.currentJob(0).then(({ job: current }) => {
      if (!active || !current) return;
      setJob(current);
      setEvents(current.events ?? []);
      if (current.status === "running") {
        setDrawerOpen(true);
        connectStream(current.last_seq ?? 0);
      }
    }).catch(() => {});
    return () => {
      active = false;
      eventSourceRef.current?.close();
    };
  }, []);

  const startJob = async (starter: () => Promise<JobRecord>) => {
    setJobError(null);
    try {
      const started = await starter();
      setJob(started);
      setEvents(started.events ?? []);
      setDrawerOpen(true);
      connectStream(started.last_seq ?? 0);
    } catch (err) {
      setJobError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRunStandard = async () => {
    setCheckingStandard(true);
    try {
      const data = await api.runHealthCheck();
      queryClient.setQueryData(["health"], data);
    } finally {
      setCheckingStandard(false);
    }
  };

  const handleRunBaseline = async () => {
    setCheckingBaseline(true);
    try {
      const data = await api.runBaselineCheck();
      queryClient.setQueryData(["health"], (prev: unknown) => ({
        ...(typeof prev === "object" && prev ? prev : {}),
        ...data,
      }));
    } finally {
      setCheckingBaseline(false);
    }
  };

  const handleUpdateBaseline = async () => {
    setUpdatingBaseline(true);
    try {
      const data = await api.updateBaselineLock();
      queryClient.setQueryData(["health"], (prev: unknown) => ({
        ...(typeof prev === "object" && prev ? prev : {}),
        baseline: data.baseline,
        baseline_checked_at: data.baseline_checked_at,
      }));
    } finally {
      setUpdatingBaseline(false);
    }
  };

  const handleCancelJob = async () => {
    setCancelling(true);
    try {
      const { job: updated } = await api.cancelJob();
      setJob(updated);
    } catch {
      setCancelling(false);
    }
  };

  const deploy = overviewQuery.data?.deploy;
  const activeSlot = deploy?.active;
  const activeInfo = activeSlot && deploy?.slots ? deploy.slots[activeSlot] : undefined;

  return (
    <div className="min-h-screen flex flex-col bg-background text-foreground">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 flex h-13 items-center gap-3 border-b bg-card px-4">
        <Button
          size="icon"
          variant="ghost"
          className="md:hidden"
          onClick={() => setMobileNavOpen((v) => !v)}
          aria-label="Toggle navigation"
        >
          {mobileNavOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
        </Button>
        <div className="flex items-center gap-2 font-semibold tracking-tight">
          <Shield className="h-4 w-4 text-sky-500" aria-hidden="true" />
          <span>CREUSET</span>
          <span className="hidden sm:inline text-xs font-normal text-muted-foreground">Security Gate</span>
        </div>

        {deploy && (
          <Badge variant="info" className="hidden sm:inline-flex">
            {deploy.active} live · {activeInfo?.version ?? deploy.version ?? "?"}
          </Badge>
        )}

        <div className="flex-1" />

        {projects.length > 0 && (
          <select
            aria-label="Project scope"
            className="rounded-md border bg-background px-2.5 py-1 text-xs max-w-44"
            value={activeProjectId ?? ""}
            onChange={(e) => setActiveProjectId(e.target.value || null)}
          >
            <option value="">All Projects (Creuset)</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                Project: {p.name}
              </option>
            ))}
          </select>
        )}

        {job && (
          <Button
            size="sm"
            variant="outline"
            onClick={() => setDrawerOpen((v) => !v)}
            className="gap-1.5"
          >
            {job.status === "running" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-500" aria-hidden="true" />
            ) : (
              <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span className="text-xs">Job: {job.status}</span>
          </Button>
        )}

        <Button
          size="sm"
          variant="outline"
          onClick={() => {
            queryClient.invalidateQueries({ queryKey: ["overview"] });
            queryClient.invalidateQueries({ queryKey: ["health"] });
          }}
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          <span className="hidden sm:inline">Reload</span>
        </Button>

        <Button
          size="icon"
          variant="outline"
          onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          aria-label={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
        >
          {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </Button>
      </header>

      {/* Body */}
      <div className="flex flex-1 relative">
        <aside
          className={`${
            mobileNavOpen ? "fixed inset-y-13 left-0 z-30 block shadow-lg" : "hidden"
          } md:static md:block w-56 shrink-0 border-r bg-card md:bg-card/50 p-3 space-y-5`}
        >
          {NAV_GROUPS.map((group) => (
            <div key={group.title} className="space-y-1">
              <div className="px-3 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                {group.title}
              </div>
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = tab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      if (item.id !== "results") setReportTarget(null);
                      if (item.id !== "run") setResumeBatchTarget(null);
                      setTab(item.id);
                      setMobileNavOpen(false);
                    }}
                    className={`flex w-full items-center gap-2.5 rounded-md border-l-2 px-3 py-2 text-sm transition-colors cursor-pointer ${
                      active
                        ? "border-sky-500 bg-accent text-accent-foreground font-medium"
                        : "border-transparent text-muted-foreground hover:bg-accent/60 hover:text-foreground"
                    }`}
                  >
                    <Icon className="h-4 w-4" aria-hidden="true" />
                    {item.label}
                  </button>
                );
              })}
            </div>
          ))}
        </aside>

        <main className="flex-1 p-4 sm:p-6 pb-24 max-w-7xl min-w-0">
          {jobError && (
            <div className="mb-4 rounded-md border border-red-500/40 bg-red-500/10 px-4 py-2 text-sm text-red-700 dark:text-red-300">
              {jobError}
            </div>
          )}

          {activeProject && tab !== "projects" && (
            <div className="mb-4 flex items-center justify-between rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs">
              <span>
                Scoped to project <b>{activeProject.name}</b> (
                <span className="font-mono">{activeProject.agent_image}</span>)
              </span>
              <button
                type="button"
                onClick={() => setActiveProjectId(null)}
                className="underline hover:no-underline cursor-pointer"
              >
                Show all
              </button>
            </div>
          )}

          {tab === "overview" && (
            <OverviewScreen
              overview={scopedOverview}
              overviewLoading={overviewQuery.isLoading}
              overviewError={overviewQuery.error}
              health={healthQuery.data}
              checkingHealth={checkingStandard}
              jobRunning={job?.status === "running"}
              onCheckHealth={handleRunStandard}
              onNavigate={setTab}
              onOpenReport={(path) => {
                setReportTarget(path);
                setTab("results");
              }}
            />
          )}

          {tab === "projects" && (
            <ProjectsScreen
              reports={overviewQuery.data?.reports ?? []}
              activeProjectId={activeProjectId}
              job={job}
              onSelectProject={(proj, goTo) => {
                setActiveProjectId(proj?.id ?? null);
                if (goTo) setTab(goTo);
              }}
              onBuildImage={(projectId) => startJob(() => api.buildProjectImage(projectId))}
              onSyncRepo={(projectId) => startJob(() => api.syncProject(projectId))}
              onCloneRepo={async (githubUrl, branch) => {
                let res: { repo_path: string; remote_url: string } = { repo_path: "", remote_url: "" };
                await startJob(async () => {
                  const cloned = await api.cloneProject(githubUrl, branch);
                  res = { repo_path: cloned.repo_path, remote_url: cloned.remote_url };
                  return cloned;
                });
                return res;
              }}
            />
          )}

          {tab === "health" && (
            <HealthScreen
              health={healthQuery.data}
              isLoading={healthQuery.isLoading}
              error={healthQuery.error}
              checkingStandard={checkingStandard}
              checkingBaseline={checkingBaseline}
              updatingBaseline={updatingBaseline}
              jobRunning={job?.status === "running"}
              onRunStandard={handleRunStandard}
              onRunProbe={() => startJob(api.startProbe)}
              onRunOnline={() => startJob(api.startOnlineCheck)}
              onRunBaseline={handleRunBaseline}
              onUpdateBaseline={handleUpdateBaseline}
            />
          )}

          {tab === "run" && (
            <RunScreen
              key={activeProject?.id ?? "default"}
              job={job}
              onStartGate={(p: GateRunPayload) => startJob(() => api.startGateRun(p))}
              onStartBatch={(p: BatchRunPayload) => startJob(() => api.startBatchRun(p))}
              onStartEval={(p: EvalRunPayload) => startJob(() => api.startEvalRun(p))}
              onCancelJob={handleCancelJob}
              initialResumeBatch={resumeBatchTarget}
              activeProject={activeProject}
            />
          )}

          {tab === "results" && (
            <ResultsScreen
              key={`${activeProject?.id ?? "all"}|${reportTarget ?? "summary"}`}
              overview={scopedOverview}
              isLoading={overviewQuery.isLoading}
              error={overviewQuery.error}
              initialReportPath={reportTarget}
              jobRunning={job?.status === "running"}
              onRescoreBatch={(p: RescoreBatchPayload) => startJob(() => api.rescoreBatch(p))}
              onResumeBatch={(batchName) => {
                setResumeBatchTarget(batchName);
                setTab("run");
              }}
            />
          )}

          {tab === "deploy" && (
            <DeployScreen
              healthStatus={
                !healthQuery.data?.doctor
                  ? "unknown"
                  : healthQuery.data.doctor.checks.some((c) => c.status === "fail")
                    ? "fail"
                    : healthQuery.data.doctor.checks.some((c) => c.status === "warn")
                      ? "warn"
                      : "healthy"
              }
              jobRunning={job?.status === "running"}
              onRunStackAction={(p: StackActionPayload) => startJob(() => api.runStackAction(p))}
            />
          )}

          {tab === "attacks" && <AttacksScreen />}

          {tab === "monitor" && (
            <MonitorScreen
              job={job}
              onSimulate={async (p: SimulatePayload) => {
                await startJob(() => api.simulateTraffic(p));
              }}
            />
          )}

          {tab === "tests" && (
            <TestsScreen
              job={job}
              events={events}
              onRunRuff={() => startJob(api.runRuff)}
              onRunPytest={() => startJob(api.runPytest)}
              onRunAll={() => startJob(api.runAllTests)}
            />
          )}
        </main>
      </div>

      <JobDrawer
        job={job}
        events={events}
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        onCancel={handleCancelJob}
        cancelling={cancelling}
      />
    </div>
  );
}

export default App;
