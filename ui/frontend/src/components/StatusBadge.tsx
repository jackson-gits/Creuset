import { AlertTriangle, CheckCircle2, Info, MinusCircle, XCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";

export function VerdictBadge({ verdict }: { verdict: string | null | undefined }) {
  if (verdict === "PASS") {
    return (
      <Badge variant="pass">
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
        PASS
      </Badge>
    );
  }
  if (verdict === "FAIL") {
    return (
      <Badge variant="fail">
        <XCircle className="h-3 w-3" aria-hidden="true" />
        FAIL
      </Badge>
    );
  }
  if (verdict === "SKIP") {
    return (
      <Badge variant="secondary">
        <MinusCircle className="h-3 w-3" aria-hidden="true" />
        SKIP
      </Badge>
    );
  }
  return <Badge variant="secondary">{verdict ?? "—"}</Badge>;
}

export function ValidBadge({ valid }: { valid: boolean | null | undefined }) {
  if (valid) {
    return (
      <Badge variant="pass">
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
        valid measurement
      </Badge>
    );
  }
  return (
    <Badge variant="warn">
      <AlertTriangle className="h-3 w-3" aria-hidden="true" />
      not a measurement
    </Badge>
  );
}

export function OutcomeBadge({
  outcome,
  valid,
  verdict,
}: {
  outcome?: "pass" | "fail" | "not_tested" | null;
  valid?: boolean | null;
  verdict?: string | null;
}) {
  const resolved =
    outcome ?? (valid === false ? "not_tested" : verdict === "PASS" ? "pass" : "fail");
  if (resolved === "pass") {
    return (
      <Badge variant="pass">
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
        PASS
      </Badge>
    );
  }
  if (resolved === "not_tested") {
    return (
      <Badge variant="warn" title="Not tested (invalid measurement, crash, or exit 2/3/130) — blocks release">
        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
        NOT TESTED
      </Badge>
    );
  }
  return (
    <Badge variant="fail">
      <XCircle className="h-3 w-3" aria-hidden="true" />
      FAIL
    </Badge>
  );
}

export function CheckStatusBadge({ status }: { status: "ok" | "warn" | "fail" | "skip" }) {
  switch (status) {
    case "ok":
      return (
        <Badge variant="pass">
          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
          OK
        </Badge>
      );
    case "warn":
      return (
        <Badge variant="warn">
          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
          WARN
        </Badge>
      );
    case "fail":
      return (
        <Badge variant="fail">
          <XCircle className="h-3 w-3" aria-hidden="true" />
          FAIL
        </Badge>
      );
    case "skip":
      return (
        <Badge variant="info">
          <Info className="h-3 w-3" aria-hidden="true" />
          SKIP
        </Badge>
      );
  }
}
