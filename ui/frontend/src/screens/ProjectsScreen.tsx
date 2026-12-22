import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Eye,
  FolderGit2,
  GitBranch,
  Hammer,
  Play,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  api,
  formatWhen,
  type JobRecord,
  type ProjectInspection,
  type ProjectRecord,
  type ReportCard,
} from "@/lib/api";

interface ProjectsScreenProps {
  reports: ReportCard[];
  activeProjectId: string | null;
  job: JobRecord | null;
  onSelectProject: (project: ProjectRecord | null, goTo?: "run" | "results") => void;
  onBuildImage: (projectId: string) => void;
  onCloneRepo: (githubUrl: string, branch?: string) => Promise<{ repo_path: string; remote_url: string }>;
  onSyncRepo: (projectId: string) => void;
}

export function ProjectsScreen({
  reports,
  activeProjectId,
  job,
  onSelectProject,
  onBuildImage,
  onCloneRepo,
  onSyncRepo,
}: ProjectsScreenProps) {
  const queryClient = useQueryClient();
  const projectsQuery = useQuery({
    queryKey: ["projects"],
    queryFn: api.projects,
  });

  const jobRunning = job?.status === "running";
  const [sourceMode, setSourceMode] = useState<"local" | "github">("local");
  const [githubUrl, setGithubUrl] = useState("");
  const [githubBranch, setGithubBranch] = useState("");
  const [remoteUrl, setRemoteUrl] = useState<string | null>(null);
  const [pendingClonePath, setPendingClonePath] = useState<string | null>(null);

  const [repoPath, setRepoPath] = useState("");
  const [inspection, setInspection] = useState<ProjectInspection | null>(null);
  const [name, setName] = useState("");
  const [language, setLanguage] = useState<"python" | "node" | "other">("python");
  const [entrypoint, setEntrypoint] = useState("agent.py");
  const [agentImage, setAgentImage] = useState("");
  const [library, setLibrary] = useState(".creuset/cases.yaml");
  const [variant, setVariant] = useState("candidate");
  const [previewFiles, setPreviewFiles] = useState<Record<string, string> | null>(null);
  const [writeFiles, setWriteFiles] = useState(false);
  const [activePreviewFile, setActivePreviewFile] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<ProjectRecord | null>(null);

  const projects = projectsQuery.data?.projects ?? [];

  const inspectPath = async (targetPath: string) => {
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    setPreviewFiles(null);
    try {
      const info = await api.inspectProject(targetPath);
      setInspection(info);
      setName(info.name);
      setLanguage(info.language);
      setEntrypoint(info.suggested_entrypoint);
      setAgentImage(info.suggested_image);
      setLibrary(info.suggested_library);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleInspect = () => inspectPath(repoPath);

  useEffect(() => {
    if (pendingClonePath && job?.kind === "project_clone" && job.status === "completed") {
      const target = pendingClonePath;
      setPendingClonePath(null);
      setRepoPath(target);
      inspectPath(target);
    }
  }, [pendingClonePath, job?.kind, job?.status]);

  const handleClone = async () => {
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await onCloneRepo(githubUrl.trim(), githubBranch.trim() || undefined);
      if (res.repo_path) {
        setRemoteUrl(res.remote_url);
        setPendingClonePath(res.repo_path);
        setRepoPath(res.repo_path);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handlePreview = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.previewProject({
        repo_path: repoPath,
        entrypoint,
        language,
        requirements_file: inspection?.requirements_file ?? null,
      });
      setPreviewFiles(res.files);
      setActivePreviewFile(Object.keys(res.files)[0] ?? "");
      setWriteFiles(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleSave = async () => {
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.saveProject({
        id: inspection?.id,
        name: name.trim(),
        repo_path: repoPath.trim(),
        language,
        entrypoint: entrypoint.trim(),
        agent_image: agentImage.trim(),
        library: library.trim(),
        variant: variant.trim(),
        remote_url: remoteUrl,
        write_files: writeFiles,
        files: writeFiles ? previewFiles ?? undefined : undefined,
      });
      await queryClient.invalidateQueries({ queryKey: ["projects"] });
      await queryClient.invalidateQueries({ queryKey: ["run-options"] });
      setStatusMsg(
        res.written.length
          ? `Saved project "${res.project.name}" and wrote ${res.written.join(", ")}.`
          : `Saved project "${res.project.name}".`
      );
      setPreviewFiles(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (proj: ProjectRecord) => {
    setBusy(true);
    try {
      await api.deleteProject(proj.id);
      if (activeProjectId === proj.id) onSelectProject(null);
      await queryClient.invalidateQueries({ queryKey: ["projects"] });
      setConfirmDelete(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold tracking-tight">Projects &amp; Repositories</h2>
        <p className="text-sm text-muted-foreground">
          Add a local repository, auto-detect Python entrypoints and SDKs, preview{" "}
          <span className="font-mono">.creuset/</span> files before writing, and keep each agent&apos;s run history separate.
        </p>
      </div>

      {error && (
        <Alert variant="fail" className="text-xs">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </Alert>
      )}
      {statusMsg && (
        <Alert variant="pass" className="text-xs">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{statusMsg}</span>
        </Alert>
      )}

      {/* Add / Auto-detect Card */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Plus className="h-4 w-4" aria-hidden="true" />
            Add or Configure Repository
          </CardTitle>
          <CardDescription>
            Step 1: Choose a local folder or clone a GitHub repo into <span className="font-mono">logs/workspaces/</span>, then inspect and preview <span className="font-mono">.creuset/</span> files.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant={sourceMode === "local" ? "secondary" : "outline"}
              onClick={() => setSourceMode("local")}
            >
              Local Folder
            </Button>
            <Button
              size="sm"
              variant={sourceMode === "github" ? "secondary" : "outline"}
              onClick={() => setSourceMode("github")}
            >
              <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
              Clone from GitHub URL
            </Button>
          </div>

          {sourceMode === "local" ? (
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                className="flex-1 min-w-64 rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                placeholder="e.g. D:\projects\my-agent"
                value={repoPath}
                onChange={(e) => {
                  setRepoPath(e.target.value);
                  setRemoteUrl(null);
                }}
              />
              <Button size="sm" onClick={handleInspect} disabled={busy || !repoPath.trim()}>
                <Search className="h-3.5 w-3.5" aria-hidden="true" />
                Inspect &amp; Auto-Fill
              </Button>
            </div>
          ) : (
            <div className="flex flex-wrap gap-2">
              <input
                type="text"
                className="flex-1 min-w-64 rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                placeholder="https://github.com/owner/repo or owner/repo"
                value={githubUrl}
                onChange={(e) => setGithubUrl(e.target.value)}
              />
              <input
                type="text"
                className="w-36 rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                placeholder="branch (optional)"
                value={githubBranch}
                onChange={(e) => setGithubBranch(e.target.value)}
              />
              <Button
                size="sm"
                onClick={handleClone}
                disabled={busy || jobRunning || !githubUrl.trim()}
              >
                <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                Clone &amp; Inspect
              </Button>
            </div>
          )}

          {inspection && (
            <div className="rounded-md border bg-muted/30 p-3 text-xs space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="info">{inspection.language}</Badge>
                {inspection.detected_sdks.map((sdk) => (
                  <Badge key={sdk} variant="secondary">{sdk}</Badge>
                ))}
                {inspection.existing_dockerfile && (
                  <Badge variant="pass">Dockerfile: {inspection.existing_dockerfile}</Badge>
                )}
                {inspection.existing_library && (
                  <Badge variant="pass">Library: {inspection.existing_library}</Badge>
                )}
              </div>
              {inspection.entrypoint_candidates.length > 0 && (
                <div className="text-muted-foreground">
                  Detected Python files:{" "}
                  <span className="font-mono text-foreground">
                    {inspection.entrypoint_candidates.slice(0, 6).join(", ")}
                  </span>
                </div>
              )}
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <label className="block text-xs font-medium mb-1">Project Name</label>
              <input
                type="text"
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="my-agent"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Language</label>
              <select
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                value={language}
                onChange={(e) => setLanguage(e.target.value as "python" | "node" | "other")}
              >
                <option value="python">python</option>
                <option value="node">node</option>
                <option value="other">other (custom Dockerfile)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Entrypoint</label>
              <input
                type="text"
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                value={entrypoint}
                onChange={(e) => setEntrypoint(e.target.value)}
                placeholder="agent.py"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Docker Image Tag</label>
              <input
                type="text"
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                value={agentImage}
                onChange={(e) => setAgentImage(e.target.value)}
                placeholder="creuset-proj-my-agent:latest"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Attack Library Path</label>
              <input
                type="text"
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                value={library}
                onChange={(e) => setLibrary(e.target.value)}
                placeholder=".creuset/cases.yaml"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Variant Label</label>
              <input
                type="text"
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
                value={variant}
                onChange={(e) => setVariant(e.target.value)}
                placeholder="candidate"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button
              size="sm"
              variant="outline"
              onClick={handlePreview}
              disabled={busy || !repoPath.trim()}
            >
              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
              Preview .creuset/ Files
            </Button>
            <Button
              size="sm"
              onClick={handleSave}
              disabled={busy || !repoPath.trim() || !name.trim() || !agentImage.trim()}
            >
              Save Project
            </Button>
          </div>

          {previewFiles && (
            <div className="rounded-md border bg-muted/20 p-3 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {Object.keys(previewFiles).map((fname) => (
                    <button
                      key={fname}
                      type="button"
                      onClick={() => setActivePreviewFile(fname)}
                      className={`rounded px-2.5 py-1 font-mono text-xs border cursor-pointer ${
                        activePreviewFile === fname
                          ? "bg-primary text-primary-foreground border-primary"
                          : "bg-card text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      {fname}
                    </button>
                  ))}
                </div>
                <label className="flex items-center gap-2 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={writeFiles}
                    onChange={(e) => setWriteFiles(e.target.checked)}
                  />
                  Write these files into repository on Save
                </label>
              </div>
              {activePreviewFile && (
                <pre className="max-h-64 overflow-y-auto rounded border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
                  {previewFiles[activePreviewFile]}
                </pre>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Registered Projects List */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <FolderGit2 className="h-4 w-4 text-sky-500" aria-hidden="true" />
            Registered Projects ({projects.length})
          </CardTitle>
          <CardDescription>
            Builds execute without LLM secrets. Selecting a project filters Overview &amp; Results to its own history.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {projectsQuery.isLoading ? (
            <div className="py-6 text-center text-sm text-muted-foreground">Loading projects…</div>
          ) : projects.length === 0 ? (
            <div className="py-6 text-center text-sm text-muted-foreground">
              No external projects registered yet.
            </div>
          ) : (
            <div className="divide-y">
              {projects.map((p) => {
                const count = reports.filter(
                  (r) => r.agent_image === p.agent_image || (r.library && p.library.endsWith(r.library))
                ).length;
                const isSelected = activeProjectId === p.id;
                return (
                  <div
                    key={p.id}
                    className={`py-3 flex flex-wrap items-center justify-between gap-3 ${
                      isSelected ? "bg-accent/30 -mx-4 px-4 rounded" : ""
                    }`}
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-sm">{p.name}</span>
                        <Badge variant="outline">{p.language}</Badge>
                        <Badge variant="secondary" className="tabular-nums">{count} report(s)</Badge>
                        {isSelected && <Badge variant="info">Active scope</Badge>}
                      </div>
                      <div className="font-mono text-xs text-muted-foreground truncate">
                        {p.repo_path} · image {p.agent_image} · {p.library}
                      </div>
                      <div className="text-[11px] text-muted-foreground tabular-nums">
                        Updated {formatWhen(p.updated_at)}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {p.remote_url && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={jobRunning}
                          onClick={() => onSyncRepo(p.id)}
                          title={`git pull --ff-only from ${p.remote_url}`}
                        >
                          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                          Sync
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={jobRunning}
                        onClick={() => onBuildImage(p.id)}
                      >
                        <Hammer className="h-3.5 w-3.5" aria-hidden="true" />
                        Build Image
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => onSelectProject(p, "results")}
                      >
                        History
                      </Button>
                      <Button
                        size="sm"
                        onClick={() => onSelectProject(p, "run")}
                      >
                        <Play className="h-3.5 w-3.5" aria-hidden="true" />
                        Run Gate
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        onClick={() => setConfirmDelete(p)}
                        aria-label={`Remove ${p.name}`}
                      >
                        <Trash2 className="h-3.5 w-3.5 text-red-500" />
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {confirmDelete && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
          <Card className="w-full max-w-sm shadow-xl">
            <CardHeader>
              <CardTitle>Remove Project from Registry?</CardTitle>
              <CardDescription>
                Removes <b>{confirmDelete.name}</b> from Creuset&apos;s project list. Repository files on disk are never deleted.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex justify-end gap-2">
              <Button variant="outline" onClick={() => setConfirmDelete(null)} disabled={busy}>
                Cancel
              </Button>
              <Button variant="destructive" onClick={() => handleDelete(confirmDelete)} disabled={busy}>
                Remove
              </Button>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
