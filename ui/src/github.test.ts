import assert from "node:assert/strict";
import { test } from "node:test";
import type { Repository } from "./api.ts";
import { byDay, fileKind, find, labelColor, lasted, limited, opened, chosen, inner, lines, onlyPublic, outcome, target } from "./github.ts";

const repo = (full_name: string, isPrivate: boolean, stargazers_count = 0) => ({ full_name, private: isPrivate, stargazers_count }) as Repository;

test("the list is filtered and sorted without changing the original", () => {
  const all = [repo("ana/web", true, 1), repo("org/api", false, 9), repo("ana/Blog", false, 3)];
  const names = (...a: [Parameters<typeof chosen>[1], string, Parameters<typeof chosen>[3]]) => chosen(all, ...a).map((r) => r.full_name);
  assert.deepEqual(names("all", "", "pushed"), ["ana/web", "org/api", "ana/Blog"]);
  assert.deepEqual(names("private", "", "pushed"), ["ana/web"]);
  assert.deepEqual(names("public", "ana", "pushed"), ["ana/Blog"]);
  assert.deepEqual(names("all", "", "name"), ["ana/Blog", "ana/web", "org/api"]);
  assert.deepEqual(names("all", "", "stars"), ["org/api", "ana/Blog", "ana/web"]);
  assert.equal(all[0].full_name, "ana/web");
});

test("a token that only reaches public repositories is recognised", () => {
  const o = (scopes: string[] | null, count: number | null, ...repositories: Repository[]) => onlyPublic({ access: { scopes, expires: null, private: count }, repositories });
  assert.equal(o(["public_repo", "gist"], 4, repo("a/b", false)), "scope");
  assert.equal(o(["repo"], 0), null);
  assert.equal(o(null, null, repo("a/b", false)), "choice");
  assert.equal(o(null, 3, repo("a/b", false)), "choice");
  assert.equal(o(null, 0, repo("a/b", false)), null);
  assert.equal(o(null, null, repo("a/b", true)), null);
});

test("the links of a text stay in the repository or go to a real address", () => {
  assert.deepEqual(target("docs/a%20b.md#top", "guide"), { path: "guide/docs/a b.md" });
  assert.deepEqual(target("../LICENSE", "guide"), { path: "LICENSE" });
  assert.deepEqual(target("/src", "guide"), { path: "src" });
  assert.deepEqual(target("https://x.test/a", ""), { url: "https://x.test/a" });
  for (const bad of ["javascript:alert(1)", "data:text/html,x", "file:///c:/x", "//evil.test/x", "../../x", "#top"]) assert.equal(target(bad, ""), null, bad);
});

test("a change is shown up to a limit", () => {
  assert.deepEqual(lines("@@ -1 +1 @@\n-a\n+b\n c", 3), { shown: [["at", "@@ -1 +1 @@"], ["del", "-a"], ["add", "+b"]], left: 1 });
});

test("the state of a run and the addresses that GitHub cannot reach", () => {
  assert.equal(outcome("in_progress", null)[0], "run");
  assert.equal(outcome("completed", "success")[0], "ok");
  assert.equal(outcome("completed", "timed_out")[0], "bad");
  for (const h of ["localhost", "10.0.0.2", "172.20.1.1", "192.168.1.5", "100.100.1.1", "fd00::1", "vps.local", "myvps"]) assert.ok(inner(h), h);
  for (const h of ["203.0.113.10", "172.32.0.1", "100.128.0.1", "vps.example.com", "2001:db8::1"]) assert.ok(!inner(h), h);
});

test("a file is found by its name before its folder", () => {
  const all = ["src/app/page.tsx", "docs/page.md", "app/main.ts", "src/pages/home.tsx", "README.md"];
  assert.deepEqual(find(all, "page"), ["docs/page.md", "src/app/page.tsx", "src/pages/home.tsx"]);
  assert.deepEqual(find(all, "readme.MD"), ["README.md"]);
  assert.deepEqual(find(all, "apmain"), ["app/main.ts"]);
  assert.deepEqual([find(all, " "), find(all, "zzz")], [[], []]);
  assert.equal(find(Array.from({ length: 99 }, (_, i) => `a${i}`), "a").length, 30);
});

test("each file has its kind", () => {
  assert.deepEqual(["a/b.ts", "Dockerfile", ".gitignore", "x/LICENSE", "logo.svg", "a.bin", "package.json", "a.b/c"].map(fileKind), ["code", "settings", "settings", "text", "image", "other", "settings", "other"]);
});

test("a few at a time, and none after an error", async () => {
  let [now, top] = [0, 0];
  const done: number[] = [];
  await limited([1, 2, 3, 4, 5, 6, 7], 3, async (x) => { top = Math.max(top, ++now); await new Promise((r) => setTimeout(r, 2)); now--; done.push(x); return true; });
  assert.deepEqual([top, done.length], [3, 7]);
  let asked = 0;
  await limited([1, 2, 3, 4, 5], 1, async (x) => { asked++; if (x === 2) throw new Error("limit"); return true; });
  assert.equal(asked, 2);
});

test("days, counters, colours and times", () => {
  const days = byDay(["2026-01-02T10:00:00", "2026-01-02T09:00:00", "2026-01-01T10:00:00", ""], (x) => x, "es");
  assert.deepEqual(days.map(([d, x]) => [d, x.length]), [["2 de enero de 2026", 2], ["1 de enero de 2026", 1], ["", 1]]);
  assert.deepEqual([opened(5, 2), opened(1, 3), opened(300, 100)], [{ issues: 3, pulls: "2" }, { issues: 0, pulls: "3" }, { issues: 200, pulls: "99+" }]);
  assert.deepEqual([labelColor("D73A4A"), labelColor("red;x:url(a)"), labelColor(undefined)], ["#D73A4A", "var(--faint)", "var(--faint)"]);
  assert.deepEqual([lasted("2026-01-01T00:00:00Z", "2026-01-01T00:02:05Z"), lasted("2026-01-01T00:00:00Z", "2026-01-01T01:02:05Z"), lasted("2026-01-01T00:00:09Z", "2026-01-01T00:00:00Z"), lasted(null, null)], ["2 min 5 s", "1 h 2 min", "", ""]);
});
