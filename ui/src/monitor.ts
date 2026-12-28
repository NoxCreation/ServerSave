/** History of the monitor and everything that is computed from it. No interface here, so it is tested alone. */
import type { MonitorContainer, MonitorEvent, MonitorFacts, MonitorSample } from "./api";

export type Values = Record<string, number | null | undefined>;
/** Seconds that the charts show. */
export type Span = 60 | 900 | 3600 | 86400;

const HOUR = 3600, DAY = 1440;
/** Width of each point of a chart, in seconds. Zero means every sample. */
export const steps: Record<Span, number> = { 60: 0, 900: 5, 3600: 15, 86400: 300 };

/** The last `size` rows, by column. What is missing is NaN. */
export class Ring {
  readonly size: number;
  /** Rows ever added; the row `n` lives in `n % size`. */
  total = 0;
  private at: Float64Array;
  private cols = new Map<string, { data: Float32Array; last: number }>();
  constructor(size: number) {
    this.size = size;
    this.at = new Float64Array(size);
  }
  get first() { return Math.max(0, this.total - this.size); }
  time(row: number) { return this.at[row % this.size]; }
  value(key: string, row: number): number | null {
    const v = this.cols.get(key)?.data[row % this.size];
    return v === undefined || Number.isNaN(v) ? null : v;
  }
  keys() { return [...this.cols.keys()]; }
  add(at: number, values: Values) {
    const row = this.total++, slot = row % this.size;
    this.at[slot] = at;
    for (const [key, v] of Object.entries(values)) {
      if (v == null || !Number.isFinite(v)) continue;
      let col = this.cols.get(key);
      if (!col) this.cols.set(key, (col = { data: new Float32Array(this.size).fill(NaN), last: row }));
      col.data[slot] = v;
      col.last = row;
    }
    for (const [key, col] of this.cols) {
      if (col.last === row) continue;
      col.data[slot] = NaN;
      // A container that is gone leaves when its last value does.
      if (row - col.last >= this.size) this.cols.delete(key);
    }
  }
}

/** Points ready to draw. `cut[i]` means that nothing was read just before the point `i`. */
export interface Window { from: number; to: number; at: number[]; cut: boolean[]; pick: (key: string) => (number | null)[] }

/** `since` is how many seconds each row covers, which tells a slow server from a gap. */
const SINCE = "since";
const GAP = 2500;

export class History {
  fine = new Ring(HOUR);
  coarse = new Ring(DAY);
  private minute = { key: -1, from: 0, at: 0, sum: new Map<string, [number, number]>() };

  add(at: number, values: Values) {
    if (this.fine.total && at <= this.fine.time(this.fine.total - 1)) return;
    const since = values[SINCE] ?? 1;
    this.fine.add(at, { ...values, [SINCE]: since });
    const m = this.minute, key = Math.floor(at / 60000);
    if (key !== m.key) {
      this.flush();
      this.minute = { key, from: at - since * 1000, at, sum: new Map() };
    }
    this.minute.at = at;
    for (const [k, v] of Object.entries(values)) {
      if (v == null || !Number.isFinite(v) || k === SINCE) continue;
      const s = this.minute.sum.get(k);
      if (s) { s[0] += v; s[1]++; } else this.minute.sum.set(k, [v, 1]);
    }
  }
  private averages(): Values {
    const m = this.minute;
    return { ...Object.fromEntries([...m.sum].map(([k, [sum, n]]) => [k, sum / n])), [SINCE]: (m.at - m.from) / 1000 };
  }
  private flush() {
    if (this.minute.sum.size) this.coarse.add(this.minute.at, this.averages());
  }

  /** The rows of a period, oldest first. */
  private rows(end: number, span: Span) {
    const ring = span > HOUR ? this.coarse : this.fine;
    const from = end - span * 1000;
    const rows: number[] = [];
    for (let r = ring.first; r < ring.total; r++) if (ring.time(r) >= from && ring.time(r) <= end) rows.push(r);
    // The minute in progress is not in the ring yet.
    const now = ring === this.coarse && this.minute.sum.size && this.minute.at >= from && this.minute.at <= end ? this.averages() : null;
    const total = ring.total;
    if (now) rows.push(total);
    return {
      from, rows, keys: [...new Set([...ring.keys(), ...Object.keys(now ?? {})])],
      time: (r: number) => (now && r === total ? this.minute.at : ring.time(r)),
      value: (key: string, r: number) => (now && r === total ? now[key] ?? null : ring.value(key, r)),
    };
  }

  window(end: number, span: Span): Window {
    const { from, rows, time, value } = this.rows(end, span);
    const step = steps[span] * 1000;
    const groups: number[][] = [];
    let last = -1;
    for (const r of rows) {
      const slot = step ? Math.floor(time(r) / step) : r;
      if (slot === last) groups[groups.length - 1].push(r); else groups.push([r]);
      last = slot;
    }
    const at = groups.map((g) => time(g[g.length - 1]));
    return {
      from, to: end, at,
      cut: groups.map((g, i) => i > 0 && time(g[0]) - (value(SINCE, g[0]) ?? 1) * 1000 - at[i - 1] > GAP),
      pick: (key) => groups.map((g) => {
        let sum = 0, n = 0;
        for (const r of g) { const v = value(key, r); if (v !== null) { sum += v; n++; } }
        return n ? sum / n : null;
      }),
    };
  }

  /** Every measure of a period as it was kept, for a spreadsheet. */
  csv(end: number, span: Span, title: (key: string) => string, o: { comma: boolean; at: string; time: string }): string {
    const { rows, keys, time, value } = this.rows(end, span);
    const used = keys.filter((k) => rows.some((r) => value(k, r) !== null)).sort(byKind);
    const sep = o.comma ? ";" : ",";
    const text = (v: number | null) => {
      const s = v === null ? "" : String(Math.round(v * 1000) / 1000);
      return o.comma ? s.replace(".", ",") : s;
    };
    const lines = [[o.time, o.at, ...used.map(title)].map((c) => cell(c, sep)).join(sep)];
    for (const r of rows) lines.push([stamp(time(r)), String(time(r)), ...used.map((k) => text(value(k, r)))].join(sep));
    // Without the mark, Excel reads the accents wrong.
    return "\ufeff" + lines.join("\r\n") + "\r\n";
  }
}

/** The general measures first, and then those of each container, disk or interface. */
const byKind = (a: string, b: string) => Number(a.includes(":")) - Number(b.includes(":")) || (a.includes(":") ? a.localeCompare(b, "en", { numeric: true }) : 0);

/** A text that a spreadsheet never takes for a formula. */
export function cell(s: string, sep: string): string {
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return safe.includes(sep) || /["\r\n]/.test(safe) ? `"${safe.replaceAll('"', '""')}"` : safe;
}
function stamp(at: number): string {
  const d = new Date(at), two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

const share = (part?: number | null, of?: number | null) => (part == null || !of ? null : (part / of) * 100);
export const memoryShare = (c: MonitorContainer) => share(c.memory, c.memory_limit);
export const mainMount = (f: MonitorFacts | null) => f?.mounts?.find((m) => m.path === "/") ?? f?.mounts?.[0];

/** What the history keeps of a sample. The names of containers go after a colon. */
export function flatten(s: MonitorSample, f: MonitorFacts | null): Values {
  const v: Values = {
    since: s.since, took: s.took_ms,
    cpu: s.cpu.total, user: s.cpu.user, system: s.cpu.system, iowait: s.cpu.iowait, steal: s.cpu.steal,
    load1: s.cpu.load?.[0], load5: s.cpu.load?.[1], load15: s.cpu.load?.[2],
    mem: share(s.memory.used, s.memory.total), mem_used: s.memory.used, mem_available: s.memory.available, mem_cache: s.memory.cache,
    // A server without swap uses none of it.
    swap: s.memory.swap_total === 0 ? 0 : share(s.memory.swap_used, s.memory.swap_total), swap_used: s.memory.swap_used, swap_in: s.memory.swap_in, swap_out: s.memory.swap_out,
    disk: mainMount(f)?.percent, read: s.disk.read_bytes, write: s.disk.write_bytes, reads: s.disk.reads, writes: s.disk.writes, wait: s.disk.wait_ms, busy: s.disk.busy,
    rx: s.net.rx, tx: s.net.tx, tcp: s.net.established, closing: s.net.closing, accepted: s.net.accepted, repeated: s.net.repeated,
    press_cpu: s.cpu.pressure, press_mem: s.memory.pressure, press_io: s.disk.pressure,
    requests: s.nginx?.requests, ok2: s.nginx?.classes[0], ok3: s.nginx?.classes[1], bad4: s.nginx?.classes[2], bad5: s.nginx?.classes[3], other: s.nginx?.classes[4], errors: s.nginx?.error_rate,
    running: s.running, processes: s.processes.total, threads: s.processes.threads, files: s.files_open, own: s.own,
  };
  s.cpu.cores.forEach((c, i) => { v[`core:${i}`] = c; });
  for (const p of s.net.ports) {
    if (p.main) { v.rx_packets = (v.rx_packets ?? 0) + (p.rx_packets ?? 0); v.tx_packets = (v.tx_packets ?? 0) + (p.tx_packets ?? 0); }
    v[`net:${p.name}:rx`] = p.rx; v[`net:${p.name}:tx`] = p.tx;
  }
  for (const d of s.disk.devices) { v[`dev:${d.name}:read`] = d.read_bytes; v[`dev:${d.name}:write`] = d.write_bytes; v[`dev:${d.name}:wait`] = d.wait_ms; }
  for (const m of f?.mounts ?? []) { v[`mount:${m.path}`] = m.percent; }
  for (const c of s.containers ?? []) {
    // For a moment docker has not said its name yet.
    if (c.state !== "running" || (c.id.startsWith(c.name) && !s.missing.docker)) continue;
    const k = `box:${c.name}`;
    v[`${k}:cpu`] = c.cpu; v[`${k}:mem`] = c.memory; v[`${k}:rx`] = c.rx; v[`${k}:tx`] = c.tx; v[`${k}:read`] = c.read; v[`${k}:write`] = c.write;
  }
  return v;
}

export type Notice = { bad: boolean; text: string; args: (string | number)[] };

/** What deserves a look now. The texts are translated by the screen. */
export function notices(s: MonitorSample | null, f: MonitorFacts | null, recent: (key: string) => number | null): Notice[] {
  const all: Notice[] = [];
  const say = (bad: boolean, text: string, ...args: (string | number)[]) => all.push({ bad, text, args });
  const over = (v: number | null | undefined, warn: number, bad: number, text: string, ...args: (string | number)[]) => {
    if (v != null && v >= warn) say(v >= bad, text, ...args, Math.round(v));
  };
  // Averages of the last minute: a peak of a second is not a problem.
  over(recent("cpu"), 85, 95, "The processor has been at {0} % for a minute");
  over(recent("steal"), 10, 25, "Other customers of the provider take {0} % of the processor");
  over(recent("iowait"), 25, 50, "The processor waits for the disk {0} % of the time");
  over(recent("mem"), 88, 95, "Memory is at {0} %");
  over(recent("swap"), 60, 90, "Swap is at {0} %");
  for (const m of f?.mounts ?? []) {
    over(m.percent, 85, 95, "The disk {0} is at {1} %", m.path);
    over(m.inodes, 85, 95, "{0} has used {1} % of the files it can hold", m.path);
  }
  if (s) {
    over(s.tracked && s.tracked_max ? (s.tracked / s.tracked_max) * 100 : null, 80, 95, "The table of connections of the firewall is at {0} %");
    for (const c of s.containers ?? []) {
      if (c.health === "unhealthy") say(true, "The container {0} says it is not healthy", c.name);
      if (c.state === "restarting") say(true, "The container {0} keeps restarting", c.name);
      else if ((c.restarts ?? 0) >= 3) say(false, "The container {0} restarted {1} times in the last hour", c.name, c.restarts!);
      if (c.limited) over(memoryShare(c), 90, 98, "The container {0} is at {1} % of its memory limit", c.name);
    }
  }
  for (const c of f?.certificates ?? []) {
    if (c.days < 0) say(true, "The certificate of {0} has expired", c.name);
    else if (c.days < 15) say(c.days < 5, "The certificate of {0} expires in {1} days", c.name, c.days);
  }
  for (const x of f?.services ?? []) if (x.state === "failed") say(true, "The service {0} has failed", x.name);
  const known = new Set(f?.services?.map((x) => `${x.name}.service`));
  for (const u of f?.upkeep?.failed_units ?? []) if (!known.has(u)) say(false, "The service {0} has failed", u);
  if (f?.upkeep?.reboot) say(false, "The server asks for a restart to finish an update");
  over(f?.attempts?.failed, 100, 1000, "{0} failed attempts to sign in by SSH in the last hour");
  return all.sort((a, b) => Number(b.bad) - Number(a.bad));
}

/** The order of a list that changes at each reading: `old` stays and the new ones go last, unless it is time to `sort` again. */
export function steady<T extends { id: string }>(list: T[], old: string[] | null, compare: (a: T, b: T) => number): T[] {
  if (!old) return [...list].sort(compare);
  const place = new Map(old.map((id, i) => [id, i]));
  return [...list].sort((a, b) => (place.get(a.id) ?? old.length) - (place.get(b.id) ?? old.length) || compare(a, b));
}

/** A round number above `v`, so the scale does not move at each reading. */
export function ceiling(v: number, base = 1000): number {
  if (!(v > 0)) return 1;
  const unit = base ** Math.floor(Math.log(v) / Math.log(base) + 1e-9);
  const n = v / unit, ten = 10 ** Math.floor(Math.log10(n) + 1e-9);
  return [1, 2, 4, 5, 8, 10].find((k) => k * ten >= n - 1e-9)! * ten * unit;
}

/** Times of the axis: round ones, in the local time. */
export function ticks(from: number, to: number, span: Span, most = 5): number[] {
  const every = [10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 21600, 43200].find((s) => span / s <= most)! * 1000;
  const zone = new Date(to).getTimezoneOffset() * 60000;
  const out: number[] = [];
  for (let t = Math.ceil((from - zone) / every) * every + zone; t <= to; t += every) out.push(t);
  return out;
}

export interface NginxError { at: number; text: string; old: boolean }
export type Link = "off" | "connecting" | "on" | "down";
export interface Live {
  history: History; sample: MonitorSample | null; facts: MonitorFacts | null; errors: NginxError[];
  link: Link; down: { code: string; detail: string; until: number | null } | null;
}

const empty = (): Live => ({ history: new History(), sample: null, facts: null, errors: [], link: "off", down: null });
const servers = new Map<string, Live>();
const listeners = new Set<() => void>();
let shown = 0, timer: ReturnType<typeof setTimeout> | undefined;

/** Samples that arrive together are drawn once: the screen changes once a second at most. */
function tell(now: boolean) {
  const wait = shown + 900 - Date.now();
  if (now || wait <= 0) {
    clearTimeout(timer);
    timer = undefined;
    shown = Date.now();
    listeners.forEach((l) => l());
  } else timer ??= setTimeout(() => tell(true), wait);
}
export const subscribe = (l: () => void) => (listeners.add(l), () => void listeners.delete(l));
export function live(server: string): Live {
  let x = servers.get(server);
  if (!x) servers.set(server, (x = empty()));
  return x;
}
export function put(server: string, patch: Partial<Live>, now = true) {
  servers.set(server, { ...live(server), ...patch });
  tell(now);
}

export function take(server: string, e: MonitorEvent, now = Date.now()) {
  const x = live(server);
  if (e.type === "up") return put(server, { link: "connecting", down: null });
  if (e.type === "down") return put(server, { link: "down", down: { code: e.code, detail: e.detail, until: e.retry_in === null ? null : now + e.retry_in * 1000 } });
  if (e.type === "facts") return put(server, { facts: e.facts }, false);
  const s = e.sample;
  x.history.add(s.at, flatten(s, x.facts));
  // After coming back, the end of the log arrives again.
  const fresh = (s.nginx?.errors ?? []).filter((n) => !n.old || !x.errors.length).map((n) => ({ ...n, at: s.at }));
  put(server, { sample: s, link: "on", down: null, errors: fresh.length ? [...x.errors, ...fresh].slice(-5) : x.errors }, x.link !== "on");
}
/** Tests start from nothing. */
export const forget = () => servers.clear();
