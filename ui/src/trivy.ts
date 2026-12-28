import type { Finding, FindingKind, ScanCounts, Severity, TrivyOverview, TrivyReport } from "./api";
import type { Cell } from "./data";

export const severities: Severity[] = ["critical", "high", "medium", "low", "unknown"];
export const total = (c: ScanCounts) => severities.reduce((n, s) => n + c[s], 0);

export interface Filter { query: string; severities: Set<Severity>; kind: FindingKind | "all"; fix: boolean; fresh: boolean; accepted: boolean }

/** What the user wants to see. Nothing chosen among the severities is all of them. */
export function filtered(all: Finding[], f: Filter): Finding[] {
  const q = f.query.trim().toLowerCase();
  return all.filter((x) => (f.accepted ? x.ignored !== null : x.ignored === null)
    && (!f.severities.size || f.severities.has(x.severity)) && (f.kind === "all" || x.kind === f.kind)
    && (!f.fix || !!x.fixed) && (!f.fresh || x.new)
    && (!q || [x.id, x.package, x.title, x.file].some((v) => v.toLowerCase().includes(q))));
}

export interface Group { key: string; kind: FindingKind; name: string; installed: string; worst: Severity; fixes: number; findings: Finding[] }

/** By package, or by file when there is none. The worst goes first. */
export function grouped(all: Finding[]): Group[] {
  const map = new Map<string, Group>();
  for (const f of all) {
    const name = f.package || f.file;
    const key = JSON.stringify([f.kind, name, f.package ? f.installed : ""]);
    let g = map.get(key);
    if (!g) map.set(key, (g = { key, kind: f.kind, name, installed: f.installed, worst: f.severity, fixes: 0, findings: [] }));
    g.findings.push(f);
    if (f.fixed) g.fixes++;
    if (severities.indexOf(f.severity) < severities.indexOf(g.worst)) g.worst = f.severity;
  }
  const rank = (g: Group) => severities.indexOf(g.worst);
  return [...map.values()].sort((a, b) => rank(a) - rank(b) || b.findings.length - a.findings.length || a.name.localeCompare(b.name));
}

/** Who has to change something to fix it. */
export type Remedy = "system" | "update" | "own" | "project";
export function remedy(r: Pick<TrivyReport, "kind" | "name">, o: Pick<TrivyOverview, "containers"> | null): Remedy {
  if (r.kind === "system") return "system";
  if (r.kind !== "image") return "project";
  return o?.containers.some((c) => c.image === r.name && c.updates) ? "update" : "own";
}

export const columns = ["severity", "kind", "id", "package", "installed", "fixed", "status", "file", "line", "title", "url", "new", "accepted"];

/** A spreadsheet would run a text that begins like a formula, and these texts come from strangers. */
const inert = (v: string) => (/^[=+\-@\t\r]/.test(v) ? `'${v}` : v);

export const rows = (all: Finding[]): Cell[][] => all.map((f) =>
  [f.severity, f.kind, f.id, f.package, f.installed, f.fixed, f.status, f.file, f.line ? String(f.line) : null, f.title, f.url, f.new ? "yes" : "no", f.ignored]
    .map((v) => (v ? inert(v) : null)));

export const json = (r: TrivyReport, all: Finding[]) =>
  JSON.stringify({ target: r.name || r.kind, kind: r.kind, scanned: r.at, system: r.summary.os, findings: all.map(({ what: _, ...f }) => f) }, null, 2) + "\n";

/** A name of file from whatever was scanned. */
export const fileName = (r: Pick<TrivyReport, "kind" | "name">) =>
  `trivy-${(r.name || r.kind).replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80) || r.kind}`;
