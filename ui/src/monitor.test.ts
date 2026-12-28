import assert from "node:assert/strict";
import { test } from "node:test";
import type { MonitorFacts, MonitorSample } from "./api.ts";
import { ceiling, cell, flatten, forget, History, live, notices, Ring, steady, take, ticks } from "./monitor.ts";

const T = Date.UTC(2026, 11, 26, 10, 0, 0);
const title = (k: string) => k;
const plain = { comma: false, at: "ms", time: "time" };

test("a list keeps its order until it is sorted again", () => {
  const box = (id: string, cpu: number) => ({ id, cpu });
  const byCpu = (a: { cpu: number }, b: { cpu: number }) => b.cpu - a.cpu;
  const first = steady([box("a", 1), box("b", 9)], null, byCpu).map((x) => x.id);
  assert.deepEqual(first, ["b", "a"]);
  assert.deepEqual(steady([box("d", 60), box("c", 50), box("a", 99), box("b", 0)], first, byCpu).map((x) => x.id), ["b", "a", "d", "c"]);
  assert.deepEqual(steady([box("a", 1)], first, byCpu).map((x) => x.id), ["a"]);
});

function sample(at: number, more: Partial<MonitorSample> = {}): MonitorSample {
  return {
    at, took_ms: 10, since: 1, uptime: 100,
    cpu: { total: 10, user: 5, system: 5, iowait: 0, steal: 0, cores: [10, null], load: [1, 2, 3], pressure: null, switches: null },
    memory: { total: 1000, used: 400, available: 600, cache: 100, dirty: 0, swap_total: 0, swap_used: 0, swap_in: 0, swap_out: 0, pressure: null, killed: 0 },
    disk: { reads: 1, writes: 2, read_bytes: 3, write_bytes: 4, wait_ms: null, busy: 0, pressure: null, devices: [] },
    net: { rx: 1, tx: 2, ports: [], established: 3, closing: 0, accepted: 0, repeated: 0 },
    containers: [], running: 0, processes: { total: 1, threads: 1, running: 1, blocked: 0, zombie: 0, by_cpu: [], by_memory: [] },
    nginx: null, files_open: 1, files_max: 2, tracked: null, tracked_max: null, own: 1, missing: {}, ...more,
  };
}
const box = (name: string, more = {}) => ({
  id: "f".repeat(64), name, image: "x", project: "", cpu: 5, cpu_limit: null, memory: 95, memory_limit: 100, limited: true, rx: 1, tx: 1, read: null, write: null, pids: 1, killed: 0,
  state: "running", health: "", status: "", started: "", exit_code: null, restarts: 0, at_least: false, missing: {}, ...more,
});

test("the ring keeps the last rows and forgets the columns that left", () => {
  const r = new Ring(3);
  r.add(1, { a: 1, gone: 7 });
  for (let i = 2; i <= 3; i++) r.add(i, { a: i, b: null });
  assert.deepEqual([r.first, r.value("a", 0), r.value("gone", 0), r.value("gone", 1), r.value("nothing", 1)], [0, 1, 7, null, null]);
  r.add(4, { a: 4 });
  assert.deepEqual([r.first, r.time(3), r.value("a", 1), r.value("a", 3)], [1, 4, 2, 4]);
  assert.deepEqual(r.keys(), ["a"]);
});

test("a minute shows each sample, and what was not read is a gap", () => {
  const h = new History();
  for (const s of [0, 1, 2, 10, 11]) h.add(T + s * 1000, { cpu: s, mem: s === 1 ? null : 5 });
  h.add(T + 11000, { cpu: 99 });
  const w = h.window(T + 11000, 60);
  assert.deepEqual(w.pick("cpu"), [0, 1, 2, 10, 11]);
  assert.deepEqual(w.pick("mem"), [5, null, 5, 5, 5]);
  assert.deepEqual(w.cut, [false, false, false, true, false]);
  assert.deepEqual([w.from, w.to], [T - 49000, T + 11000]);
  // A sample that covers all that time is a slow server, not a gap.
  h.add(T + 20000, { cpu: 1, since: 9 });
  assert.equal(h.window(T + 20000, 60).cut.at(-1), false);
});

test("longer periods are averages, and a day uses minutes", () => {
  const h = new History();
  for (let s = 0; s < 7200; s++) h.add(T + s * 1000, { cpu: s % 2 ? 100 : 0 });
  const end = T + 7199 * 1000;
  const quarter = h.window(end, 900);
  assert.ok(quarter.at.length <= 181 && quarter.at.length >= 180, String(quarter.at.length));
  assert.ok(quarter.pick("cpu").slice(1, -1).every((v) => v! >= 40 && v! <= 60));
  assert.equal(h.window(end, 3600).cut.some(Boolean), false);
  assert.equal(h.fine.total - h.fine.first, 3600);
  const day = h.window(end, 86400);
  assert.equal(h.coarse.total, 119, "the minute in progress is not kept yet");
  assert.deepEqual(day.at.length, 24);
  assert.equal(day.at.at(-1), end, "but it is shown");
  assert.ok(day.pick("cpu").every((v) => v === 50) && !day.cut.some(Boolean));
  // An hour away is a gap in the day too.
  for (let s = 0; s < 120; s++) h.add(end + 3600_000 + s * 1000, { cpu: 50 });
  assert.equal(h.window(end + 3720_000, 86400).cut.filter(Boolean).length, 1);
});

test("the spreadsheet has the visible range, and no text is a formula", () => {
  const h = new History();
  h.add(T, { "box:=cmd|x:cpu": 1.23456, cpu: 1 });
  h.add(T + 1000, { cpu: 2.5 });
  h.add(T + 120_000, { cpu: 3 });
  const lines = h.csv(T + 1000, 60, title, plain).split("\r\n");
  assert.equal(lines.length, 4);
  assert.equal(lines[0], "\ufefftime,ms,cpu,since,box:=cmd|x:cpu");
  assert.match(lines[1], new RegExp(`^2026-12-2\\d \\d\\d:\\d\\d:00,${T},1,1,1\\.235$`));
  assert.match(lines[2], /,2\.5,1,$/);
  assert.match(h.csv(T + 1000, 60, title, { ...plain, comma: true }).split("\r\n")[2], /;2,5;1;$/);
  assert.equal(h.csv(T + 120_000, 86400, title, plain).split("\r\n").length, 4, "two minutes: one kept and one in progress");
  assert.deepEqual(["=1+1", "@x", "-2", "+3", "a,b", 'a"b', "ok"].map((s) => cell(s, ",")), ["'=1+1", "'@x", "'-2", "'+3", '"a,b"', '"a""b"', "ok"]);
});

test("a sample becomes numbers, without inventing any", () => {
  const facts = { mounts: [{ path: "/", percent: 43 }] } as unknown as MonitorFacts;
  const v = flatten(sample(T, { containers: [box("web"), box("ffffffffffff"), box("old", { state: "exited" })] }), facts);
  assert.deepEqual([v.mem, v.swap, v.disk, v["core:0"], v["core:1"], v.requests], [40, 0, 43, 10, null, undefined]);
  assert.deepEqual(Object.keys(v).filter((k) => k.startsWith("box:") && k.endsWith(":cpu")), ["box:web:cpu"]);
  assert.equal(flatten(sample(T, { memory: { ...sample(T).memory, total: null } }), null).mem, null);
});

test("notices", () => {
  const facts = {
    mounts: [{ path: "/", percent: 96, inodes: 10 }], certificates: [{ name: "a", days: -1 }, { name: "b", days: 14 }, { name: "c", days: 15 }],
    services: [{ name: "nginx", state: "failed" }], upkeep: { failed_units: ["nginx.service", "x.service"], reboot: true }, attempts: { failed: 100 },
  } as unknown as MonitorFacts;
  const s = sample(T, { containers: [box("web", { health: "unhealthy" }), box("db", { memory: 1, state: "restarting", restarts: 9 }), box("q", { memory: 1, restarts: 3 })] });
  const got = notices(s, facts, (k) => (k === "cpu" ? 90 : k === "steal" ? null : 1));
  assert.equal(got.filter((n) => n.bad).length, 5);
  assert.equal(got.length, 13 - 1);
  assert.deepEqual(got.find((n) => n.text.startsWith("The disk"))!.args, ["/", 96]);
  assert.deepEqual(notices(null, null, () => null), []);
});

test("scales and times are round", () => {
  assert.deepEqual([0, 0.03, 3, 7, 41, 100, 1001].map((v) => ceiling(v)), [1, 0.04, 4, 8, 50, 100, 2000]);
  assert.deepEqual([1024, 1500, 700 * 1024].map((v) => ceiling(v, 1024)), [1024, 2048, 800 * 1024]);
  const t = ticks(T - 57_000, T + 3000, 60);
  assert.deepEqual(t.map((x) => (x - T) / 1000), [-45, -30, -15, 0]);
  assert.ok(ticks(T - 86_400_000, T, 86400).every((x) => new Date(x).getMinutes() === 0 && new Date(x).getHours() % 6 === 0));
});

test("a cut keeps the history, says when it tries again and does not repeat errors", () => {
  forget();
  const nginx = (text: string, old: boolean) => ({ requests: 0, classes: [0, 0, 0, 0, 0] as [number, number, number, number, number], source: "host" as const, errors: [{ text, old }], error_rate: 0 });
  take("s", { type: "up" });
  take("s", { type: "sample", sample: sample(T, { nginx: nginx("before", true) }) });
  take("s", { type: "sample", sample: sample(T + 1000, { nginx: nginx("new", false) }) });
  take("s", { type: "down", code: "network", detail: "lost", retry_in: 5 }, T + 2000);
  assert.deepEqual([live("s").link, live("s").down!.until], ["down", T + 7000]);
  take("s", { type: "up" });
  take("s", { type: "sample", sample: sample(T + 9000, { nginx: nginx("before", true) }) });
  const x = live("s");
  assert.deepEqual([x.link, x.down, x.history.fine.total], ["on", null, 3]);
  assert.deepEqual(x.errors.map((e) => e.text), ["before", "new"]);
  take("s", { type: "down", code: "auth", detail: "no", retry_in: null });
  assert.equal(live("s").down!.until, null);
  assert.equal(live("other").history.fine.total, 0);
});
