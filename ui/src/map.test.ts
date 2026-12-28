import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import type { MapFinding, MapNode, ServerMap } from "./api.ts";
import { column, join, layout, levels, narrow, path, ROW } from "./map.ts";

const node = (id: string, kind: MapNode["kind"], label = id): MapNode => ({ id, kind, label, about: "", on: true, facts: [], link: null });
const edge = (from: string, to: string) => ({ from, to, sure: "seen" as const, why: { text: "", args: [] } });
const finding = (id: string, level: MapFinding["level"], nodes: string[]): MapFinding => ({ id, level, nodes, what: { text: "", args: [] }, why: { text: "", args: [] }, link: null });

function shop(): ServerMap {
  return {
    nodes: [node("d1", "domain", "shop.dev"), node("d2", "domain", "www.shop.dev"), node("d3", "domain", "blog.dev"), node("s1", "site"), node("s2", "site"), node("p1", "port"), node("p2", "port"),
      node("lost", "port"), node("a1", "app"), node("a2", "app"), node("a3", "app"), node("db", "database")],
    edges: [edge("d1", "s1"), edge("d2", "s1"), edge("d3", "s2"), edge("s1", "p1"), edge("s2", "p2"), edge("p1", "a1"), edge("p2", "a2"), edge("lost", "a3"), edge("a1", "db"), edge("a2", "db")],
    findings: [finding("site:s2:x", "bad", ["s2", "p2"]), finding("orphan", "info", ["lost"])], notes: [], asks: [],
  };
}

test("lights the way before and after, and not what shares its end", () => {
  assert.deepEqual([...path(shop().edges, ["p1"])].sort(), ["a1", "d1", "d2", "db", "p1", "s1"]);
  // From a database, everything that needs it.
  assert.deepEqual([...path(shop().edges, ["db"])].sort(), ["a1", "a2", "d1", "d2", "d3", "db", "p1", "p2", "s1", "s2"]);
  const loop = [edge("a", "b"), edge("b", "a")];
  assert.deepEqual([...path(loop, ["a"])].sort(), ["a", "b"]);
});

test("nothing lands on top of anything, even with many sites", () => {
  const nodes: MapNode[] = [], edges = [];
  for (let i = 0; i < 40; i++) {
    nodes.push(node(`d${i}`, "domain"), node(`w${i}`, "domain"), node(`s${i}`, "site"), node(`p${i}`, "port"), node(`a${i % 7}x${i}`, "app"));
    edges.push(edge(`d${i}`, `s${i}`), edge(`w${i}`, `s${i}`), edge(`s${i}`, `p${i}`), edge(`p${i}`, `a${i % 7}x${i}`), edge(`a${i % 7}x${i}`, "db"));
  }
  nodes.push(node("db", "database"), node("alone", "database"));
  const { spots, height } = layout(nodes, edges);
  assert.equal(spots.size, nodes.length);
  for (let c = 0; c < 5; c++) {
    const ys = [...spots.values()].filter((s) => s.col === c).map((s) => s.y).sort((a, b) => a - b);
    assert.ok(ys.every((y, i) => !i || y - ys[i - 1] >= ROW), `column ${c}`);
    assert.ok(ys.every((y) => y >= 0 && y + ROW <= height));
  }
  assert.ok(Math.abs(spots.get("s3")!.y - (spots.get("d3")!.y + spots.get("w3")!.y) / 2) < 1);
  assert.ok([...spots.values()].every((s) => s.col === column(s.node)));
});

test("a line to something that is hidden is not needed", () => {
  const m = shop();
  assert.equal(layout(m.nodes.filter((n) => n.id !== "s1"), m.edges).spots.size, m.nodes.length - 1);
  assert.deepEqual(layout([], m.edges), { spots: new Map(), height: 0 });
});

test("shows only what matches or fails, with its whole path", () => {
  const m = shop();
  const ids = (q: string, problems = false) => narrow(m, m.findings, q, problems).map((n) => n.id);
  assert.deepEqual(ids(" WWW.shop "), ["d2", "s1", "p1", "a1", "db"]);
  assert.deepEqual(ids("", true), ["d3", "s2", "p2", "lost", "a2", "a3", "db"]);
  assert.deepEqual(ids("blog", true), ["d3", "s2", "p2", "a2", "db"]);
  assert.deepEqual(ids("nothing"), []);
  assert.equal(ids("").length, m.nodes.length);
});

test("what is learned later joins without telling the same problem twice", () => {
  const m = shop();
  m.nodes[3].link = { kind: "site", path: "/a", at: null };
  const checked = { findings: [finding("answer:s1", "bad", ["s1"]), finding("answer:s2", "bad", ["s2"]), finding("dns:d3", "warn", ["d3"])], answers: [], notes: [] };
  const all = join(m, checked);
  assert.deepEqual(all.map((f) => f.id), ["site:s2:x", "answer:s1", "dns:d3", "orphan"]);
  assert.equal(all[1].link?.kind, "site");
  assert.equal(levels(all).get("s1"), "bad");
  assert.equal(levels([finding("a", "info", ["x"]), finding("b", "bad", ["x"]), finding("c", "warn", ["x"])]).get("x"), "bad");
  assert.equal(join(m, null).length, 2);
});

test("every sentence of the engine about the map has its translation", () => {
  const folder = new URL("../../crates/core/src/map/", import.meta.url);
  const words = readFileSync(new URL("./i18n.ts", import.meta.url), "utf8").split("const en")[0];
  const code = readdirSync(folder).filter((f) => f.endsWith(".rs") && f !== "tests.rs").map((f) => readFileSync(new URL(f, folder), "utf8").split("#[cfg(test)]\nmod tests {")[0]).join("\n");
  const said = [...code.matchAll(/\bsay\(\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  const facts = [...code.matchAll(/\bfacts\.(?:push|insert)\((?:0, )?\("([^"]+)"/g)].map((m) => m[1]);
  assert.ok(said.length > 50 && facts.length > 10, `${said.length} ${facts.length}`);
  assert.deepEqual([...said, ...facts, "Docker publishes this port", "It is listening now"].filter((s) => !words.includes(`"${s}":`)), []);
});
