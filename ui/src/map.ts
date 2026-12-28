/** The map of a server as a drawing: which column and row each thing takes, and what is lit with it. */
import type { MapChecked, MapFinding, MapLevel, MapNode, ServerMap } from "./api";

export const ROW = 46;
export const HIGH = 38;
export const COLUMNS = 5;
const columns: Record<MapNode["kind"], number> = { domain: 0, site: 1, port: 2, app: 3, folder: 3, database: 4 };
export const column = (n: MapNode) => columns[n.kind];

type Edges = Pick<ServerMap, "edges">["edges"];
export interface Spot { node: MapNode; col: number; y: number }

/** From left to right, each thing as near as it can be to what leads to it, so that few lines cross. */
export function layout(nodes: MapNode[], edges: Edges): { spots: Map<string, Spot>; height: number } {
  const by = new Map(nodes.map((n) => [n.id, n]));
  const ahead = edges.filter((e) => by.has(e.from) && by.has(e.to) && column(by.get(e.from)!) < column(by.get(e.to)!));
  // The domains of one site go together.
  const domains: MapNode[] = [];
  const taken = new Set<string>();
  const take = (n: MapNode) => { if (!taken.has(n.id)) { taken.add(n.id); domains.push(n); } };
  for (const s of nodes.filter((n) => n.kind === "site")) for (const e of ahead) if (e.to === s.id) take(by.get(e.from)!);
  nodes.filter((n) => n.kind === "domain").forEach(take);

  const spots = new Map<string, Spot>();
  let height = 0;
  for (let col = 0; col < COLUMNS; col++) {
    const here = (col ? nodes.filter((n) => column(n) === col) : domains).map((node, i) => {
      const from = ahead.filter((e) => e.to === node.id).map((e) => spots.get(e.from)!.y);
      return { node, i, want: col === 0 ? i * ROW : from.length ? from.reduce((a, b) => a + b, 0) / from.length : Infinity };
    });
    here.sort((a, b) => (a.want === b.want ? a.i - b.i : a.want - b.want));
    let free = 0;
    for (const { node, want } of here) {
      // What nothing leads to goes below everything else.
      const y = Math.max(free, want === Infinity ? 0 : want);
      spots.set(node.id, { node, col, y });
      free = y + ROW;
      height = Math.max(height, free);
    }
  }
  return { spots, height };
}

/** Everything that leads to these things and everything that they lead to. */
export function path(edges: Edges, from: Iterable<string>): Set<string> {
  const all = new Set(from);
  const walk = (a: "from" | "to", b: "from" | "to") => {
    const seen = new Set(from);
    const left = [...seen];
    for (let id = left.pop(); id !== undefined; id = left.pop())
      for (const e of edges) if (e[a] === id && !seen.has(e[b])) { seen.add(e[b]); left.push(e[b]); all.add(e[b]); }
  };
  walk("from", "to");
  walk("to", "from");
  return all;
}

const order: MapLevel[] = ["bad", "warn", "info"];
/** The findings of the map with the ones that came later, each with the screen where it is solved. */
export function join(map: ServerMap, checked: MapChecked | null): MapFinding[] {
  const known = new Set(map.findings.filter((f) => f.level === "bad").flatMap((f) => f.nodes));
  const later = (checked?.findings ?? [])
    // A site whose program is stopped does not answer either: that is one problem, not two.
    .filter((f) => !f.id.startsWith("answer:") || !f.nodes.some((n) => known.has(n)))
    .map((f) => ({ ...f, link: f.link ?? map.nodes.find((n) => n.id === f.nodes[0])?.link ?? null }));
  return [...map.findings, ...later].sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
}

/** The worst that was found about each thing. */
export function levels(findings: MapFinding[]): Map<string, MapLevel> {
  const all = new Map<string, MapLevel>();
  for (const f of findings) for (const n of f.nodes) if (!all.has(n) || order.indexOf(f.level) < order.indexOf(all.get(n)!)) all.set(n, f.level);
  return all;
}

/** What is shown: the things that match, with their whole path. */
export function narrow(map: ServerMap, findings: MapFinding[], query: string, problems: boolean): MapNode[] {
  const words = query.trim().toLowerCase();
  let nodes = map.nodes;
  const keep = (ids: string[]) => { const lit = path(map.edges, ids); nodes = nodes.filter((n) => lit.has(n.id)); };
  if (problems) keep(findings.flatMap((f) => f.nodes));
  if (words) keep(nodes.filter((n) => [n.label, n.about, ...n.facts.map((f) => f[1])].some((x) => x.toLowerCase().includes(words))).map((n) => n.id));
  return nodes;
}
