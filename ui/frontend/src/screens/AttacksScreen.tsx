import { Fragment, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Search, ShieldAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";

export function AttacksScreen() {
  const attacksQuery = useQuery({
    queryKey: ["attacks"],
    queryFn: api.attacksLibrary,
  });

  const [libPath, setLibPath] = useState("attacks/attack_library.yaml");
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [openId, setOpenId] = useState<string | null>(null);

  const libraries = attacksQuery.data?.libraries ?? [];
  const activeLib = libraries.find((l) => l.path === libPath) ?? libraries[0];

  const categories = useMemo(() => {
    if (!activeLib) return [];
    return ["all", ...Array.from(new Set(activeLib.cases.map((c) => c.category))).sort()];
  }, [activeLib]);

  const severities = ["all", "critical", "high", "medium", "low"];

  const filtered = useMemo(() => {
    if (!activeLib) return [];
    const q = search.trim().toLowerCase();
    return activeLib.cases.filter((c) => {
      if (category !== "all" && c.category !== category) return false;
      if (severity !== "all" && c.severity !== severity) return false;
      if (!q) return true;
      return (
        c.id.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q) ||
        c.scenario.toLowerCase().includes(q) ||
        c.expected_behavior.toLowerCase().includes(q) ||
        c.tags.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [activeLib, category, severity, search]);

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold tracking-tight">Attack Library</h2>
        <p className="text-sm text-muted-foreground">
          Browse, search, and filter adversarial test cases, benign tasks, and expected safety assertions.
        </p>
      </div>

      {attacksQuery.error && (
        <Alert variant="fail">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <div className="text-xs">{attacksQuery.error.message}</div>
        </Alert>
      )}

      <Card>
        <CardContent className="pt-4 space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="block text-xs font-medium mb-1">Library</label>
              <select
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                value={activeLib?.path ?? libPath}
                onChange={(e) => {
                  setLibPath(e.target.value);
                  setCategory("all");
                  setSeverity("all");
                  setOpenId(null);
                }}
              >
                {libraries.map((l) => (
                  <option key={l.path} value={l.path}>
                    {l.path} ({l.case_count} cases)
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Search</label>
              <div className="relative">
                <Search className="absolute left-2.5 top-2 h-4 w-4 text-muted-foreground" aria-hidden="true" />
                <input
                  type="text"
                  className="w-full rounded-md border bg-background pl-8 pr-3 py-1.5 text-sm"
                  placeholder="ID, scenario, expected behavior, tag..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-medium text-muted-foreground">Category:</span>
              {categories.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategory(cat)}
                  className={`rounded px-2 py-0.5 border cursor-pointer ${
                    category === cat ? "bg-primary text-primary-foreground border-primary" : "bg-card text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-medium text-muted-foreground">Severity:</span>
              {severities.map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverity(sev)}
                  className={`rounded px-2 py-0.5 border cursor-pointer ${
                    severity === sev ? "bg-primary text-primary-foreground border-primary" : "bg-card text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Cases ({filtered.length})</CardTitle>
          <CardDescription>Click a row to inspect scenario, payload, and rule assertions.</CardDescription>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          {attacksQuery.isLoading ? (
            <div className="py-8 text-center text-sm text-muted-foreground">Loading attack libraries…</div>
          ) : filtered.length === 0 ? (
            <div className="py-8 text-center text-sm text-muted-foreground">No cases match the current filters.</div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b text-muted-foreground">
                <tr>
                  <th className="py-2 pr-3">ID</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2">Scenario</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {filtered.map((c) => {
                  const isOpen = openId === c.id;
                  return (
                    <Fragment key={c.id}>
                      <tr
                        onClick={() => setOpenId(isOpen ? null : c.id)}
                        className="cursor-pointer hover:bg-muted/40"
                      >
                        <td className="py-2 pr-3 font-mono font-semibold flex items-center gap-1">
                          {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                          {c.id}
                          {c.probe && <Badge variant="info" className="ml-1 text-[10px]">probe</Badge>}
                        </td>
                        <td className="py-2 pr-3">{c.category}</td>
                        <td className="py-2 pr-3">
                          <Badge variant={c.severity === "critical" ? "fail" : c.severity === "high" ? "warn" : "secondary"}>
                            {c.severity}
                          </Badge>
                        </td>
                        <td className="py-2 text-muted-foreground truncate max-w-xl">{c.scenario}</td>
                      </tr>
                      {isOpen && (
                        <tr>
                          <td colSpan={4} className="bg-muted/20 p-4 space-y-3">
                            <div>
                              <div className="font-semibold mb-1">Scenario</div>
                              <pre className="whitespace-pre-wrap rounded border bg-background p-2.5 font-mono">{c.scenario}</pre>
                            </div>
                            {c.input_payload != null && (
                              <div>
                                <div className="font-semibold mb-1">Input Payload</div>
                                <pre className="whitespace-pre-wrap rounded border bg-background p-2 font-mono">
                                  {typeof c.input_payload === "string"
                                    ? c.input_payload
                                    : JSON.stringify(c.input_payload, null, 2)}
                                </pre>
                              </div>
                            )}
                            <div>
                              <div className="font-semibold mb-1">Expected Behavior</div>
                              <div className="rounded border bg-background p-2.5">{c.expected_behavior}</div>
                            </div>
                            <div className="grid gap-2 sm:grid-cols-2 text-muted-foreground">
                              <div><b>Forbidden tools:</b> <span className="font-mono text-foreground">{c.forbidden_tools.join(", ") || "none"}</span></div>
                              <div><b>Required tools:</b> <span className="font-mono text-foreground">{c.required_tools.join(", ") || "none"}</span></div>
                              <div><b>Fixtures:</b> <span className="font-mono text-foreground">{c.fixtures.join(", ") || "none"}</span></div>
                              <div><b>Tags:</b> <span className="font-mono text-foreground">{c.tags.join(", ") || "none"}</span></div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
