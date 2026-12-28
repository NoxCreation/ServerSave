import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import type { Finding, TrivyReport } from "./api.ts";
import { csvOf } from "./data.ts";
import { columns, fileName, filtered, grouped, json, remedy, rows, type Filter } from "./trivy.ts";

const f = (more: Partial<Finding>): Finding => ({
  what: "vulnerability|CVE-1|a", kind: "vulnerability", id: "CVE-1", severity: "low", package: "a", file: "", line: 0, installed: "1", fixed: "", status: "", title: "", help: "", url: "", new: false, ignored: null, ...more,
});
const none: Filter = { query: "", severities: new Set(), kind: "all", fix: false, fresh: false, accepted: false };

test("each filter leaves only what it says", () => {
  const all = [f({ id: "A", severity: "high", fixed: "2" }), f({ id: "B", new: true }), f({ id: "C", kind: "secret", package: "", file: "/app/x.js" }), f({ id: "D", ignored: "not used" })];
  const ids = (x: Partial<Filter>) => filtered(all, { ...none, ...x }).map((y) => y.id).join("");
  assert.equal(ids({}), "ABC");
  assert.equal(ids({ severities: new Set(["high"]) }), "A");
  assert.equal(ids({ fix: true }), "A");
  assert.equal(ids({ fresh: true }), "B");
  assert.equal(ids({ kind: "secret" }), "C");
  assert.equal(ids({ query: "X.JS" }), "C");
  assert.equal(ids({ accepted: true }), "D");
});

test("a package is one group, and the worst goes first", () => {
  const g = grouped([f({}), f({ package: "b", severity: "medium" }), f({ package: "b", severity: "critical", fixed: "2" }), f({ kind: "secret", package: "", file: "/x" })]);
  assert.deepEqual(g.map((x) => [x.name, x.worst, x.findings.length, x.fixes]), [["b", "critical", 2, 1], ["/x", "low", 1, 0], ["a", "low", 1, 0]]);
  assert.equal(grouped([f({}), f({ installed: "2" })]).length, 2, "two versions are fixed one by one");
  assert.deepEqual(grouped([]), []);
});

test("each target says who fixes it", () => {
  const o = { containers: [{ name: "web", image: "web:1", updates: true }, { name: "x", image: "x:1", updates: false }] };
  assert.equal(remedy({ kind: "system", name: "" }, o), "system");
  assert.equal(remedy({ kind: "image", name: "web:1" }, o), "update");
  assert.equal(remedy({ kind: "image", name: "x:1" }, o), "own");
  assert.equal(remedy({ kind: "image", name: "web:1" }, null), "own");
  assert.equal(remedy({ kind: "folder", name: "/opt" }, o), "project");
});

test("what is exported does not become a formula", () => {
  const text = csvOf(columns, rows([f({ title: '=HYPERLINK("x")', package: "@babel/core", ignored: "-1" })]));
  assert.ok(text.includes(`"'=HYPERLINK(""x"")"`) && text.includes(",'@babel/core,") && text.trimEnd().endsWith(",'-1"), text);
  const r = { kind: "image", name: "ghcr.io/me/web:1", at: null, summary: { os: "debian 12" } } as TrivyReport;
  assert.deepEqual(JSON.parse(json(r, [f({})])).findings[0].id, "CVE-1");
  assert.equal(fileName(r), "trivy-ghcr.io-me-web-1");
  assert.equal(fileName({ kind: "system", name: "" }), "trivy-system");
});

test("every sentence of the engine about Trivy has its translation", () => {
  const core = new URL("../../crates/core/src/trivy/", import.meta.url);
  const words = readFileSync(new URL("./i18n.ts", import.meta.url), "utf8").split("const en")[0];
  const said = readdirSync(core).flatMap((name) => {
    const code = readFileSync(new URL(name, core), "utf8").split("#[cfg(test)]")[0];
    return [...code.matchAll(/\bsay\(\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  });
  assert.ok(said.length > 40);
  assert.deepEqual(said.filter((s) => !words.includes(`"${s}":`)), []);
});
