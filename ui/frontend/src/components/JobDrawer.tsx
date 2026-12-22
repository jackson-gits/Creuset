import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Check, CheckCircle2, Copy, Loader2, Square, X, XCircle } from "lucide-react";
import { OutcomeBadge } from "@/components/StatusBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { type JobEvent, type JobRecord } from "@/lib/api";

interface JobDrawerProps {
  job: JobRecord | null;
  events: JobEvent[];
  open: boolean;
  onClose: () => void;
  onCancel: () => void;
  cancelling: boolean;
}

export function JobDrawer({ job, events, open, onClose, onCancel, cancelling }: JobDrawerProps) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (open && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [open, events.length]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open || !job) return null;

  const isRunning = job.status === "running";

  const copyLogs = () => {
    const text = events.map((e) => e.line).join("\n");
    navigator.clipboard?.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <div className="fixed inset-x-0 bottom-0 z-40 border-t bg-card shadow-lg">
      <div className="mx-auto flex max-w-6xl items-center justify-between border-b px-4 py-2.5">
        <div className="flex items-center gap-2.5">
          {isRunning && (
            <Badge variant="info">
              <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
              Running
            </Badge>
          )}
          {job.status === "completed" && (
            <Badge variant="pass">
              <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
              Completed
            </Badge>
          )}
          {job.status === "failed" && (
            <Badge variant="fail">
              <XCircle className="h-3 w-3" aria-hidden="true" />
              Failed (exit {job.exit_code ?? "?"})
            </Badge>
          )}
          {job.status === "cancelled" && (
            <Badge variant="warn">
              <AlertTriangle className="h-3 w-3" aria-hidden="true" />
              Cancelled
            </Badge>
          )}
          {job.ui_outcome && <OutcomeBadge outcome={job.ui_outcome} />}
          <span className="text-sm font-medium">{job.label}</span>
          {job.containers_cleaned !== null && job.containers_cleaned > 0 && (
            <span className="text-xs text-muted-foreground tabular-nums">
              ({job.containers_cleaned} container(s) cleaned)
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="ghost" onClick={copyLogs} disabled={events.length === 0}>
            {copied ? <Check className="h-3.5 w-3.5" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
            {copied ? "Copied" : "Copy log"}
          </Button>
          {isRunning && (
            <Button
              size="sm"
              variant="destructive"
              disabled={cancelling || job.cancel_requested}
              onClick={onCancel}
            >
              <Square className="h-3.5 w-3.5" aria-hidden="true" />
              {job.cancel_requested || cancelling ? "Cancelling..." : "Cancel job"}
            </Button>
          )}
          <Button size="icon" variant="ghost" onClick={onClose} aria-label="Close job log">
            <X className="h-4 w-4" />
          </Button>
        </div>
      </div>

      <div
        ref={scrollRef}
        className="mx-auto h-56 max-w-6xl overflow-y-auto bg-background/60 p-3 font-mono text-xs leading-relaxed"
      >
        {events.length === 0 ? (
          <div className="text-muted-foreground">Waiting for output…</div>
        ) : (
          events.map((ev) => (
            <div
              key={ev.seq}
              className={
                ev.stream === "stderr"
                  ? "text-red-600 dark:text-red-400"
                  : ev.stream === "system"
                    ? "text-sky-700 dark:text-sky-300"
                    : "text-foreground"
              }
            >
              {ev.line || "\u00A0"}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
