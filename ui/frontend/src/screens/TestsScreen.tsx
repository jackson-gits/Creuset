import { CheckCircle2, FlaskConical, Loader2, Play, XCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type JobEvent, type JobRecord } from "@/lib/api";

interface TestsScreenProps {
  job: JobRecord | null;
  events: JobEvent[];
  onRunRuff: () => void;
  onRunPytest: () => void;
  onRunAll: () => void;
}

export function TestsScreen({ job, events, onRunRuff, onRunPytest, onRunAll }: TestsScreenProps) {
  const isTestJob = job?.kind?.startsWith("tests_");
  const isRunning = job?.status === "running";

  const lines = isTestJob ? events.map((e) => e.line) : [];
  const summaryLine = [...lines]
    .reverse()
    .find((l) => /\b\d+\s+(passed|failed|error)/i.test(l) || /All checks passed!/i.test(l));

  const failedLines = lines.filter(
    (l) => l.startsWith("FAILED ") || l.startsWith("ERROR ") || /^.+:\d+:\d+:\s+[A-Z]\d+/.test(l)
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold tracking-tight">Tests &amp; Linting</h2>
          <p className="text-sm text-muted-foreground">
            Run <span className="font-mono">ruff check .</span> and <span className="font-mono">pytest</span> (no Docker, no API key, no quota).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onClick={onRunRuff} disabled={isRunning}>
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            Run Ruff
          </Button>
          <Button size="sm" variant="outline" onClick={onRunPytest} disabled={isRunning}>
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            Run Pytest
          </Button>
          <Button size="sm" onClick={onRunAll} disabled={isRunning}>
            <FlaskConical className="h-3.5 w-3.5" aria-hidden="true" />
            Run All (Ruff + Pytest)
          </Button>
        </div>
      </div>

      {!isTestJob ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            Click <b>Run Ruff</b>, <b>Run Pytest</b>, or <b>Run All</b> to verify the codebase.
          </CardContent>
        </Card>
      ) : (
        <>
          <Card>
            <CardHeader className="flex flex-row items-center justify-between">
              <div>
                <CardTitle className="flex items-center gap-2">
                  {job?.status === "running" && <Loader2 className="h-4 w-4 animate-spin text-sky-500" />}
                  {job?.status === "completed" && <CheckCircle2 className="h-4 w-4 text-emerald-500" />}
                  {job?.status === "failed" && <XCircle className="h-4 w-4 text-red-500" />}
                  {job?.label}
                </CardTitle>
                <CardDescription>
                  {summaryLine ?? (job?.status === "running" ? "Running checks..." : `Exit code ${job?.exit_code ?? "?"}`)}
                </CardDescription>
              </div>
              <Badge
                variant={
                  job?.status === "completed"
                    ? "pass"
                    : job?.status === "failed"
                      ? "fail"
                      : job?.status === "cancelled"
                        ? "warn"
                        : "info"
                }
              >
                {job?.status}
              </Badge>
            </CardHeader>
          </Card>

          {failedLines.length > 0 && (
            <Card className="border-red-500/40">
              <CardHeader>
                <CardTitle className="text-red-600 dark:text-red-400">
                  Failures Detected ({failedLines.length})
                </CardTitle>
              </CardHeader>
              <CardContent>
                <pre className="whitespace-pre-wrap rounded border bg-background p-3 font-mono text-xs text-red-600 dark:text-red-400 max-h-60 overflow-y-auto">
                  {failedLines.join("\n")}
                </pre>
              </CardContent>
            </Card>
          )}

          <Card>
            <CardHeader><CardTitle>Output Log</CardTitle></CardHeader>
            <CardContent>
              <pre className="h-80 overflow-y-auto whitespace-pre-wrap rounded border bg-background p-3 font-mono text-xs leading-relaxed">
                {lines.join("\n") || "Waiting for output…"}
              </pre>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
