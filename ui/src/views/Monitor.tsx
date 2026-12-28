import { getCurrentWindow } from "@tauri-apps/api/window";
import { save } from "@tauri-apps/plugin-dialog";
import { Activity, Container, Download, Pause, Play } from "lucide-react";
import { Fragment, useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { api, type MonitorContainer, type MonitorFacts, type MonitorProcess, type MonitorReason, type MonitorSample } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Empty, Loading, matches, Seg, Switch } from "../components";
import { bytes, dateTime, locale, number, plural, relative, t } from "../i18n";
import { live, mainMount, memoryShare, type NginxError, notices, put, type Span, steady, steps, subscribe, take, type Window } from "../monitor";
import { go, reload, toast, useApp, useUi, type Route } from "../state";
import { TimeChart, type Line } from "../timechart";
import { Toolbar } from "../toolbar";

type R = Extract<Route, { view: "monitor" }>;

const reasons: Record<string, string> = {
  no_file: "This server does not offer it", reset: "The counter started again. It comes back by itself", forbidden: "The user of this server is not allowed to read it", none: "It is not installed",
  unsupported: "This server does not have the program that tells it", no_log: "There is no log to read", failed: "The server could not say it", skipped: "Too much was written at once to count it",
  host_network: "It uses the network of the server itself", no_group: "The server does not say how much it uses",
};
const states: Record<string, [string, string]> = {
  running: ["ok", "Running"], exited: ["", "Stopped"], created: ["", "Stopped"], paused: ["warn", "Paused"], restarting: ["bad", "Restarting"], dead: ["bad", "Dead"],
};
const units: Record<string, [string, string]> = {
  active: ["ok", "Active"], activating: ["run", "Starting"], reloading: ["run", "Starting"], deactivating: ["warn", "Stopping"], failed: ["bad", "Failed"], inactive: ["", "Stopped"],
};
/** Titles of the columns of the spreadsheet. */
const columns: Record<string, string> = {
  since: "Seconds covered", took: "Length of the reading (ms)", cpu: "CPU (%)", user: "CPU of programs (%)", system: "CPU of the system (%)", iowait: "CPU waiting for disk (%)", steal: "CPU taken by others (%)",
  load1: "Load, 1 min", load5: "Load, 5 min", load15: "Load, 15 min", mem: "Memory (%)", mem_used: "Memory used (bytes)", mem_available: "Memory available (bytes)", mem_cache: "Memory in cache (bytes)",
  swap: "Swap (%)", swap_used: "Swap used (bytes)", swap_in: "Swap in (bytes/s)", swap_out: "Swap out (bytes/s)", disk: "Disk (%)", read: "Disk read (bytes/s)", write: "Disk write (bytes/s)",
  reads: "Disk reads/s", writes: "Disk writes/s", wait: "Disk wait (ms)", busy: "Disk busy (%)", rx: "Received (bytes/s)", tx: "Sent (bytes/s)", rx_packets: "Packets received/s", tx_packets: "Packets sent/s",
  tcp: "TCP connections", closing: "TCP connections closing", accepted: "New TCP connections/s", repeated: "TCP segments sent again/s",
  press_cpu: "Waiting for CPU (%)", press_mem: "Waiting for memory (%)", press_io: "Waiting for disk (%)", requests: "nginx requests/s", ok2: "nginx 2xx/s", ok3: "nginx 3xx/s", bad4: "nginx 4xx/s", bad5: "nginx 5xx/s", other: "nginx, other answers/s",
  errors: "nginx errors/s", running: "Active containers", processes: "Processes", threads: "Threads", files: "Open files", own: "CPU of this reading (% of a core)",
};
const title = (key: string) => {
  const [kind, ...rest] = key.split(":");
  if (!rest.length) return t(columns[key] ?? key);
  // A container or a path can have a colon too, but the measure is always the last part.
  const what = rest.length > 1 ? rest.pop()! : "", name = rest.join(":");
  const measure: Record<string, string> = { cpu: "CPU (% of a core)", mem: "Memory used (bytes)", rx: "Received (bytes/s)", tx: "Sent (bytes/s)", read: "Disk read (bytes/s)", write: "Disk write (bytes/s)", wait: "Disk wait (ms)" };
  return kind === "core" ? t("Core {0} (%)", Number(name) + 1) : kind === "mount" ? `${name}: ${t("Disk (%)")}` : `${name}: ${t(measure[what] ?? what)}`;
};

const some = (n: number | null | undefined, show: (n: number) => string) => (n == null ? "–" : show(n));
const pct = (n: number) => `${n.toLocaleString(locale, { maximumFractionDigits: n < 10 ? 1 : 0 })} %`;
const speed = (n: number) => t("{0}/s", bytes(n));
const few = (n: number) => n.toLocaleString(locale, { maximumFractionDigits: n < 10 ? 2 : n < 100 ? 1 : 0 });
const ms = (n: number) => `${few(n)} ms`;
const lasted = (s: number) => {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? t("{0} d {1} h", d, h) : h ? t("{0} h {1} min", h, m) : `${m} min`;
};
const because = (r?: MonitorReason) => (r ? `${t(reasons[r.code] ?? r.code)}${r.detail ? `: ${r.detail}` : ""}` : undefined);

const KEEP = "monitor.keep";
const SPAN = "monitor.span";
const spans: [Span, string][] = [[60, "1 min"], [900, "15 min"], [3600, "1 h"], [86400, "24 h"]];

/** Whether somebody is looking. A short absence, as a dialog to save a file, does not count. */
function useLooking(): boolean {
  const [on, setOn] = useState(true);
  useEffect(() => {
    let focus = true, wait: ReturnType<typeof setTimeout> | undefined;
    const check = () => {
      clearTimeout(wait);
      wait = undefined;
      if (focus && !document.hidden) setOn(true); else wait = setTimeout(() => setOn(false), 3000);
    };
    const win = getCurrentWindow();
    void win.isFocused().then((f) => { focus = f; check(); });
    const off = win.onFocusChanged(({ payload }) => { focus = payload; check(); });
    document.addEventListener("visibilitychange", check);
    return () => { clearTimeout(wait); document.removeEventListener("visibilitychange", check); void off.then((f) => f()); };
  }, []);
  return on;
}

/** Reads the server while `on`. What it gives stays in the store, so coming back does not lose it. */
function useReading(id: string, on: boolean) {
  const { reload } = useUi();
  useEffect(() => {
    if (!on) return;
    let alive = true, reading: string | null = null;
    put(id, { link: "connecting", down: null });
    api.monitorStart(id, (e) => { if (alive) take(id, e); }).then((r) => {
      reading = r;
      if (!alive) void api.monitorStop(r);
    }, (e) => { if (alive) take(id, { type: "down", code: e?.code ?? "remote", detail: e?.detail ?? String(e), retry_in: null }); });
    return () => {
      alive = false;
      if (reading) void api.monitorStop(reading);
      put(id, { link: "off", down: null });
    };
  }, [id, on, reload]);
}

function Countdown({ until }: { until: number }) {
  const [, tick] = useState(0);
  useEffect(() => { const x = setInterval(() => tick((n) => n + 1), 1000); return () => clearInterval(x); }, []);
  const left = Math.max(0, Math.ceil((until - Date.now()) / 1000));
  return <>{left ? t("Trying again in {0} s. What was read stays here.", left) : t("Trying again now. What was read stays here.")}</>;
}

function Card({ label, value, note, part, bad, why }: { label: string; value: ReactNode; note?: ReactNode; part?: number | null; bad?: boolean; why?: string }) {
  return (
    <div className="moncard" title={why}>
      <span>{label}</span><b>{value}</b>
      <div className="usage" style={{ visibility: part == null ? "hidden" : undefined }}><i className={bad ? "full" : ""} style={{ width: `${Math.min(100, part ?? 0)}%` }} /></div>
      <small>{why ?? note}</small>
    </div>
  );
}

function Cards({ s, f }: { s: MonitorSample | null; f: MonitorFacts | null }) {
  const m = s?.memory, disk = mainMount(f);
  const memory = m?.total && m.used != null ? (m.used / m.total) * 100 : null;
  const swap = m?.swap_total ? ((m.swap_used ?? 0) / m.swap_total) * 100 : null;
  const boxes = s?.containers;
  const ill = boxes?.filter((c) => c.health === "unhealthy" || c.state === "restarting" || c.state === "dead").length ?? 0;
  const of = (a: number | null | undefined, b: number | null | undefined) => (a != null && b ? t("{0} of {1}", bytes(a), bytes(b)) : undefined);
  return (
    <div className="moncards">
      <Card label="CPU" value={some(s?.cpu.total, pct)} part={s?.cpu.total} bad={(s?.cpu.total ?? 0) >= 90} note={s?.cpu.load && t("Load {0}", few(s.cpu.load[0]))} why={because(s?.missing.stat)} />
      <Card label={t("Memory")} value={some(memory, pct)} part={memory} bad={(memory ?? 0) >= 90} note={of(m?.used, m?.total)} why={because(s?.missing.mem)} />
      <Card label={t("Swap")} value={m?.swap_total === 0 ? t("No swap") : some(swap, pct)} part={swap} bad={(swap ?? 0) >= 80} note={of(m?.swap_used, m?.swap_total)} />
      <Card label={t("Disk")} value={some(disk?.percent, pct)} part={disk?.percent} bad={(disk?.percent ?? 0) >= 90} note={disk && of(disk.used, disk.total)} why={because(f?.missing.mounts)} />
      <Card label={t("Network")} value={<><span className="way" title={t("Received")}>↓ {some(s?.net.rx, speed)}</span><span className="way" title={t("Sent")}>↑ {some(s?.net.tx, speed)}</span></>}
        note={s && s.net.established != null && plural(s.net.established, "1 connection", "{0} connections")} why={because(s?.missing.dev)} />
      <Card label={t("Active containers")} value={some(s?.running, number)} why={boxes === null ? because(s?.missing.docker) : undefined}
        note={boxes && (ill ? <span className="low">{plural(ill, "1 with problems", "{0} with problems")}</span> : t("of {0}", boxes.length))} />
    </div>
  );
}

function Charts({ data, span, s }: { data: Window; span: Span; s: MonitorSample | null }) {
  const cores = s?.cpu.cores.length ?? 0;
  const why = (field: string) => because(s?.missing[field]);
  // Out of eight nobody tells the colours apart.
  const each: Line[] = Array.from({ length: Math.min(cores, 8) }, (_, i) => ({ key: `core:${i}`, label: String(i + 1) }));
  const all: { title: string; lines: Line[]; max?: number; base?: number; format: (n: number) => string; why?: string; hide?: boolean }[] = [
    { title: "CPU", max: 100, format: pct, why: why("stat"), lines: [{ key: "cpu", label: t("Total") }, { key: "iowait", label: t("Waiting for disk") }, { key: "steal", label: t("Taken by others") }] },
    { title: cores > 8 ? t("CPU of the first 8 cores") : t("CPU of each core"), max: 100, format: pct, lines: each, why: why("stat"), hide: !each.length },
    { title: t("Load"), format: few, why: why("load"), lines: [{ key: "load1", label: "1 min" }, { key: "load5", label: "5 min" }, { key: "load15", label: "15 min" }] },
    { title: t("Memory and swap"), max: 100, format: pct, why: why("mem"), lines: [{ key: "mem", label: t("Memory") }, { key: "swap", label: t("Swap") }] },
    { title: t("Swap movement"), base: 1024, format: speed, why: why("vm"), lines: [{ key: "swap_in", label: t("Back to memory") }, { key: "swap_out", label: t("Out to disk") }] },
    { title: t("Network"), base: 1024, format: speed, why: why("dev"), lines: [{ key: "rx", label: t("Received") }, { key: "tx", label: t("Sent") }] },
    { title: t("Packets per second"), format: few, why: why("dev"), lines: [{ key: "rx_packets", label: t("Received") }, { key: "tx_packets", label: t("Sent") }] },
    { title: t("TCP connections"), format: few, why: why("snmp"), lines: [{ key: "tcp", label: t("Established") }, { key: "closing", label: t("Closing") }] },
    { title: t("Disk speed"), base: 1024, format: speed, why: why("disk"), lines: [{ key: "read", label: t("Read") }, { key: "write", label: t("Written") }] },
    { title: t("Disk operations per second"), format: few, why: why("disk"), lines: [{ key: "reads", label: t("Reads") }, { key: "writes", label: t("Writes") }] },
    { title: t("Wait of each disk operation"), format: ms, why: why("disk") ?? t("The disk had nothing to do"), lines: [{ key: "wait", label: t("Wait") }] },
    { title: t("nginx requests per second"), format: few, why: s?.missing.nginx?.code === "no_log" ? t("nginx leaves no log on this server") : why("nginx"), lines: [{ key: "ok2", label: "2xx" }, { key: "ok3", label: "3xx" }, { key: "bad4", label: "4xx" }, { key: "bad5", label: "5xx" }] },
    { title: t("Time that programs wait for"), format: pct, lines: [{ key: "press_cpu", label: "CPU" }, { key: "press_mem", label: t("Memory") }, { key: "press_io", label: t("Disk") }], hide: s?.cpu.pressure == null && s?.disk.pressure == null },
  ];
  return <div className="timecharts">{all.filter((c) => !c.hide).map(({ hide: _, ...c }) => <TimeChart key={c.title} {...c} data={data} span={span} />)}</div>;
}

type Order = "name" | "cpu" | "memory";
/** Milliseconds between one classification and the next. */
const RANK = 10_000;
function Containers({ id, s, data, span, query }: { id: string; s: MonitorSample; data: Window; span: Span; query: string }) {
  const [order, setOrder] = useState<Order>("name");
  const [open, setOpen] = useState<string | null>(null);
  const over = useRef(false);
  const rank = useRef<{ order: Order; at: number; ids: string[] } | null>(null);
  if (!s.containers) return <p className="note none">{because(s.missing.docker) ?? t("No data")}</p>;
  const by: Record<Order, (a: MonitorContainer, b: MonitorContainer) => number> = {
    name: () => 0, cpu: (a, b) => (b.cpu ?? -1) - (a.cpu ?? -1), memory: (a, b) => (b.memory ?? -1) - (a.memory ?? -1),
  };
  // Rows that change place every second cannot be read, so they wait, and more so under the pointer or with one open.
  const last = rank.current, wait = order !== "name" && last?.order === order && (over.current || open !== null || Math.abs(s.at - last.at) < RANK);
  const sorted = steady(s.containers, wait ? last!.ids : null, (a, b) => by[order](a, b) || a.name.localeCompare(b.name));
  rank.current = { order, at: wait ? last!.at : s.at, ids: sorted.map((c) => c.id) };
  const list = sorted.filter((c) => matches(query, c.name, c.image, c.project));
  if (!list.length) return <p className="note none">{query ? t("Nothing matches “{0}”", query) : t("There are no containers")}</p>;
  const head = (key: Order, label: string, cls?: string) => (
    <th className={cls} aria-sort={order === key ? (key === "name" ? "ascending" : "descending") : undefined}>
      <button className={`sorter ${order === key ? "on" : ""}`} onClick={() => { rank.current = null; setOrder(key); }}>{label}{order === key && (key === "name" ? " ↑" : " ↓")}</button></th>
  );
  return (
    <div className="sideways"><table className={`montable ${order === "name" ? "" : "ranked"}`} onPointerEnter={() => { over.current = true; }} onPointerLeave={() => { over.current = false; }}>
      <thead><tr>{head("name", t("Name"))}<th>{t("Status")}</th>{head("cpu", "CPU", "num")}{head("memory", t("Memory"), "num")}<th className="num hide-s">{t("Network")} ↓ ↑</th>
        <th className="num hide-s">{t("Disk, read and written")}</th><th className="num hide-s">{t("Processes")}</th><th className="num" title={t("In the last hour")}>{t("Restarts")}</th></tr></thead>
      <tbody>{list.map((c) => {
        const [tone, state] = states[c.state] ?? ["", c.state];
        const sick = c.health === "unhealthy", shown = open === c.name;
        const toggle = () => setOpen(shown ? null : c.name);
        const two = (a: number | null, b: number | null, field: string) => (a == null && b == null ? <span title={because(c.missing[field])}>–</span> : `${some(a, speed)}  ${some(b, speed)}`);
        return (
          <Fragment key={c.id}>
            <tr className={`click ${shown ? "on" : ""}`} tabIndex={0} aria-expanded={shown} onClick={toggle} onKeyDown={(e) => { if (e.target === e.currentTarget && e.key === "Enter") toggle(); }}>
              <td><div className="cell"><Container size={16} color="var(--teal)" /><span>{c.name}</span>{c.project && !c.name.startsWith(c.project) && <small className="hide-s">{c.project}</small>}</div></td>
              <td><span className={`st ${sick ? "bad" : tone}`} title={c.status}><i />{sick ? t("Not healthy") : t(state)}{c.health === "starting" && ` (${t("Checking")})`}</span></td>
              <td className="num">{some(c.cpu, pct)}</td>
              <td className="num" title={c.limited ? t("Limit of {0}", bytes(c.memory_limit!)) : t("Without a limit of its own")}>{some(c.memory, bytes)}{memoryShare(c) != null && <small className={c.limited && memoryShare(c)! >= 90 ? "low" : ""}> {pct(memoryShare(c)!)}</small>}</td>
              <td className="num hide-s">{two(c.rx, c.tx, "net")}</td><td className="num hide-s">{two(c.read, c.write, "disk")}</td><td className="num hide-s">{some(c.pids, number)}</td>
              <td className={`num ${(c.restarts ?? 0) > 2 ? "low" : ""}`} title={c.at_least ? t("At least. Docker does not remember all of them") : undefined}>{some(c.restarts, number)}{c.at_least && "+"}</td>
            </tr>
            {shown && <tr className="inner"><td colSpan={8}>
              <div className="timecharts">
                <TimeChart title="CPU" lines={[{ key: `box:${c.name}:cpu`, label: "CPU" }]} data={data} span={span} format={pct} why={because(c.missing.cpu)} />
                <TimeChart title={t("Memory")} lines={[{ key: `box:${c.name}:mem`, label: t("Memory") }]} data={data} span={span} base={1024} max={c.limited ? c.memory_limit! : undefined} format={bytes} />
                <TimeChart title={t("Network")} lines={[{ key: `box:${c.name}:rx`, label: t("Received") }, { key: `box:${c.name}:tx`, label: t("Sent") }]} data={data} span={span} base={1024} format={speed} why={because(c.missing.net)} />
                <TimeChart title={t("Disk")} lines={[{ key: `box:${c.name}:read`, label: t("Read") }, { key: `box:${c.name}:write`, label: t("Written") }]} data={data} span={span} base={1024} format={speed} why={because(c.missing.disk)} />
              </div>
              <dl className="facts">
                <div><dt>{t("Image")}</dt><dd className="sel">{c.image || "–"}</dd></div>
                {c.started && <div><dt>{t("Started")}</dt><dd title={dateTime(c.started)}>{relative(c.started)}</dd></div>}
                <div><dt>{t("CPU limit")}</dt><dd>{c.cpu_limit ? plural(c.cpu_limit, "1 core", "{0} cores") : t("Without limit")}</dd></div>
                {(c.killed ?? 0) > 0 && <div><dt>{t("Ended for lack of memory")}</dt><dd className="low">{plural(c.killed!, "1 time", "{0} times")}</dd></div>}
                {c.exit_code !== null && <div><dt>{t("Exit code")}</dt><dd className={c.exit_code ? "low" : ""}>{c.exit_code}</dd></div>}
                <Btn kind="line" icon={Container} label={t("Open container")} onClick={() => go({ view: "container", id, name: c.name })} />
              </dl>
            </td></tr>}
          </Fragment>
        );
      })}</tbody>
    </table></div>
  );
}

function Top({ title, list, first }: { title: string; list: MonitorProcess[]; first: "cpu" | "memory" }) {
  const cpu = (p: MonitorProcess) => <td key="c" className="num">{some(p.cpu, pct)}</td>, memory = (p: MonitorProcess) => <td key="m" className="num">{bytes(p.memory)}</td>;
  const cols = first === "cpu" ? [cpu, memory] : [memory, cpu];
  const names = first === "cpu" ? ["CPU", t("Memory")] : [t("Memory"), "CPU"];
  return (
    <section className="top">
      <div className="section"><h2>{title}</h2></div>
      <table className="montable small"><thead><tr><th>{t("Process")}</th><th className="num">{names[0]}</th><th className="num">{names[1]}</th></tr></thead>
        <tbody>{list.map((p, i) => <tr key={i}><td><div className="cell"><span>{p.name}</span><small title={p.container ? t("Container {0}", p.container) : undefined}>{p.pid}{p.container && `, ${p.container}`}</small></div></td>{cols.map((c) => c(p))}</tr>)}</tbody></table>
    </section>
  );
}

function Nginx({ s, errors, data }: { s: MonitorSample | null; errors: NginxError[]; data: Window }) {
  const mean = (key: string) => { const v = data.pick(key).filter((n) => n !== null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
  const total = mean("requests");
  const share = (keys: string[]) => (total ? keys.reduce((n, k) => n + (mean(k) ?? 0), 0) / total * 100 : null);
  const reason = s?.missing.nginx;
  return (
    <section>
      <div className="section"><h2>nginx</h2>{s?.nginx?.source === "container" && <span className="note">{t("From the log of its container")}</span>}</div>
      {!s?.nginx && total === null ? <p className="note none">{reason?.code === "no_log" ? t("nginx leaves no log in /var/log/nginx nor in a container") : because(reason) ?? t("No data")}</p> : <>
        <dl className="facts">
          <div><dt>{t("Requests now")}</dt><dd>{t("{0}/s", some(s?.nginx?.requests, few))}</dd></div>
          {([["2xx", ["ok2"]], ["3xx", ["ok3"]], ["4xx", ["bad4"]], ["5xx", ["bad5"]], [t("Others"), ["other"]]] as [string, string[]][]).filter(([, k]) => k[0] !== "other" || share(k)).map(([label, keys]) => (
            <div key={label} title={t("In the period of the charts")}><dt>{label}</dt><dd className={label === "5xx" && (share(keys) ?? 0) >= 1 ? "low" : ""}>{some(share(keys), pct)}</dd></div>
          ))}
        </dl>
        <h3>{t("Last errors")}</h3>
        {/* Written by whoever visits the sites: only text. */}
        {errors.length ? <ul className="code monlog">{errors.map((e, i) => <li key={i} className={e.old ? "old" : ""}>{e.text}</li>)}</ul> : <p className="note none">{t("No errors in its log")}</p>}
      </>}
    </section>
  );
}

function Security({ f }: { f: MonitorFacts }) {
  const a = f.attempts;
  return (
    <section>
      <div className="section"><h2>{t("Security")}</h2></div>
      <dl className="facts">
        <div><dt>{t("Failed SSH attempts, last hour")}</dt><dd className={(a?.failed ?? 0) >= 100 ? "low" : ""}>{a ? `${a.at_least ? t("At least") + " " : ""}${number(a.failed)}` : because(f.missing.attempts) ?? "–"}</dd></div>
        <div><dt>{t("Accepted, last hour")}</dt><dd>{some(a?.accepted, number)}</dd></div>
        <div><dt>{t("Open sessions")}</dt><dd>{f.sessions ? number(f.sessions.length) : because(f.missing.sessions) ?? "–"}</dd></div>
      </dl>
      {(a?.addresses.length ?? 0) > 0 && <table className="montable small"><thead><tr><th>{t("Most insistent addresses")}</th><th className="num">{t("Attempts")}</th></tr></thead>
        <tbody>{a!.addresses.map(([ip, n]) => <tr key={ip}><td className="sel">{ip}</td><td className="num">{number(n)}</td></tr>)}</tbody></table>}
      {(a?.users.length ?? 0) > 0 && <p className="note none">{t("Users they tried: {0}", a!.users.map(([u, n]) => `${u} (${number(n)})`).join(", "))}</p>}
      {(f.sessions?.length ?? 0) > 0 && <table className="montable small"><thead><tr><th>{t("Session")}</th><th>{t("From")}</th><th>{t("Since")}</th></tr></thead>
        <tbody>{f.sessions!.map((x, i) => <tr key={i}><td><div className="cell"><span>{x.user}</span><small>{x.terminal}</small></div></td><td className="sel">{x.from || t("The server itself")}</td><td>{x.since}</td></tr>)}</tbody></table>}
      {(a?.entries.length ?? 0) > 0 && <details className="more"><summary>{t("Last accepted")}</summary><table className="montable small"><tbody>
        {a!.entries.map((x, i) => <tr key={i}><td><div className="cell"><span>{x.user}</span><small>{x.method === "publickey" ? t("With a key") : x.method === "password" ? t("With a password") : x.method}</small></div></td><td className="sel">{x.address}</td><td>{x.at.slice(0, 19).replace("T", " ")}</td></tr>)}</tbody></table></details>}
    </section>
  );
}

function System({ s, f }: { s: MonitorSample | null; f: MonitorFacts }) {
  const h = f.host, u = f.upkeep;
  const main = ["nginx", "docker", "firewalld", "ufw"];
  const list = f.services?.filter((x) => x.installed || (main.includes(x.name) && x.name !== "ufw")) ?? [];
  const fact = (label: string, value: ReactNode) => value != null && value !== "" && <div><dt>{label}</dt><dd>{value}</dd></div>;
  return (
    <section>
      <div className="section"><h2>{t("System")}</h2></div>
      <dl className="facts">
        {fact(t("Uptime"), s && lasted(s.uptime))}
        {fact(t("Pending restart"), u?.reboot == null ? null : u.reboot ? <span title={u.because.join(", ")}>{t("Yes, to finish an update")}</span> : t("No"))}
        {fact(t("Updates"), u?.updates != null && (u.security_updates ? t("{0}, {1} of security", u.updates, u.security_updates) : number(u.updates)))}
        {fact(t("System"), h?.os)}{fact(t("Kernel"), h?.kernel)}{fact(t("Processor"), h && `${h.model || "–"}, ${plural(h.cores, "1 core", "{0} cores")}`)}
        {fact(t("Processes"), s?.processes.total != null && <span title={t("{0} threads, {1} waiting for the disk, {2} finished without being collected", some(s.processes.threads, number), some(s.processes.blocked, number), some(s.processes.zombie, number))}>{number(s.processes.total)}</span>)}
        {fact(t("Open files"), s?.files_open != null && number(s.files_open))}
        {fact(t("Connections of the firewall"), s?.tracked != null && `${number(s.tracked)}${s.tracked_max ? ` / ${number(s.tracked_max)}` : ""}`)}
        {fact(t("Ended for lack of memory"), s?.memory.killed ? <span className="low">{plural(s.memory.killed, "1 time", "{0} times")}</span> : null)}
      </dl>
      <h3>{t("Services")}</h3>
      {f.services ? <ul className="monserv">{list.map((x) => {
        const [tone, state] = x.installed ? units[x.state] ?? ["", x.state] : ["", "Not installed"];
        return <li key={x.name}><span>{x.name}</span><span className={`st ${tone}`}><i />{t(state)}</span></li>;
      })}</ul> : <p className="note none">{because(f.missing.services) ?? t("No data")}</p>}
      {(u?.failed_units?.length ?? 0) > 0 && <p className="note none">{t("Failed: {0}", u!.failed_units!.join(", "))}</p>}
    </section>
  );
}

function Storage({ s, f }: { s: MonitorSample | null; f: MonitorFacts }) {
  const devices = s?.disk.devices ?? [];
  const bar = (n: number | null) => n === null ? "–" : <div className="monbar"><div className="usage"><i className={n >= 90 ? "full" : ""} style={{ width: `${n}%` }} /></div>{pct(n)}</div>;
  return (
    <section>
      <div className="section"><h2>{t("Disks")}</h2></div>
      {f.mounts ? <table className="montable small"><thead><tr><th>{t("Folder")}</th><th>{t("Usage")}</th><th className="num">{t("Space")}</th><th className="num" title={t("Part of the number of files that fit")}>{t("Files")}</th></tr></thead>
        <tbody>{f.mounts.map((m) => <tr key={m.path}><td title={`${m.device}, ${m.kind}`}>{m.path}</td><td>{bar(m.percent)}</td><td className="num">{t("{0} of {1}", bytes(m.used), bytes(m.total))}</td><td className="num">{some(m.inodes, pct)}</td></tr>)}</tbody></table>
        : <p className="note none">{because(f.missing.mounts) ?? t("No data")}</p>}
      {devices.length > 0 && <table className="montable small"><thead><tr><th>{t("Device")}</th><th className="num">{t("Read")}</th><th className="num">{t("Written")}</th><th className="num">{t("Operations")}</th><th className="num">{t("Wait")}</th><th className="num">{t("Busy")}</th></tr></thead>
        <tbody>{devices.map((d) => <tr key={d.name}><td>{d.name}</td><td className="num">{some(d.read_bytes, speed)}</td><td className="num">{some(d.write_bytes, speed)}</td>
          <td className="num">{t("{0}/s", some(d.reads === null ? null : d.reads + (d.writes ?? 0), few))}</td><td className="num">{some(d.wait_ms, ms)}</td><td className="num">{some(d.busy, pct)}</td></tr>)}</tbody></table>}
    </section>
  );
}

function Ports({ s }: { s: MonitorSample }) {
  return (
    <section>
      <div className="section"><h2>{t("Network interfaces")}</h2></div>
      <table className="montable small"><thead><tr><th>{t("Name")}</th><th className="num">{t("Received")}</th><th className="num">{t("Sent")}</th><th className="num">{t("Packets")} ↓ ↑</th><th className="num">{t("Lost")}</th></tr></thead>
        <tbody>{s.net.ports.map((p) => <tr key={p.name}><td><div className="cell"><span>{p.name}</span>{p.main ? <span className="tag">Internet</span> : /^(docker|br-)/.test(p.name) && <span className="tag">Docker</span>}</div></td>
          <td className="num">{some(p.rx, speed)}</td><td className="num">{some(p.tx, speed)}</td><td className="num">{some(p.rx_packets, few)}  {some(p.tx_packets, few)}</td><td className={`num ${p.lost ? "low" : ""}`}>{t("{0}/s", some(p.lost, few))}</td></tr>)}</tbody></table>
    </section>
  );
}

function Certificates({ f }: { f: MonitorFacts }) {
  const list = f.certificates;
  return (
    <section>
      <div className="section"><h2>{t("HTTPS certificates")}</h2></div>
      {list?.length ? <table className="montable small"><thead><tr><th>{t("Name")}</th><th>{t("Expires")}</th><th className="num">{t("Days left")}</th></tr></thead>
        <tbody>{[...list].sort((a, b) => a.days - b.days).map((c) => <tr key={c.name + c.served}><td><div className="cell"><span>{c.name}</span>{c.served && <span className="tag" title={t("What the server answers with on port 443 when no site is asked for")}>{t("In use")}</span>}</div></td>
          <td>{dateTime(c.until)}</td><td className="num"><span className={`st ${c.days < 5 ? "bad" : c.days < 15 ? "warn" : "ok"}`}><i />{number(c.days)}</span></td></tr>)}</tbody></table>
        : <p className="note none">{because(f.missing.certificates) ?? t("There are no certificates of Let's Encrypt, and nothing answers on port 443")}</p>}
    </section>
  );
}

const read = (key: string) => { try { return localStorage.getItem(key); } catch { return null; } };
const write = (key: string, value: string) => { try { localStorage.setItem(key, value); } catch { /* Only a preference. */ } };

function Machine({ id }: { id: string }) {
  const { query } = useUi();
  const name = useApp().config.servers.find((s) => s.id === id)?.name ?? "";
  const [span, setSpan] = useState<Span>(() => spans.find(([s]) => String(s) === read(SPAN))?.[0] ?? 60);
  const [keep, setKeep] = useState(() => read(KEEP) === "yes");
  const looking = useLooking();
  useReading(id, keep || looking);
  const now = useSyncExternalStore(subscribe, () => live(id));
  const [frozen, setFrozen] = useState<{ end: number; view: typeof now } | null>(null);
  // Everything on the screen is from the same moment, also when it is paused.
  const { sample: s, facts: f, errors } = frozen?.view ?? now;
  const { history, link, down } = now;
  const end = frozen?.end ?? s?.at ?? Date.now();
  const cache = useRef<{ key: string; data: Window; minute: Window } | null>(null);
  const key = `${end} ${span}`;
  if (cache.current?.key !== key) cache.current = { key, data: history.window(end, span), minute: history.window(end, 60) };
  const { data, minute } = cache.current;
  const recent = (k: string) => { const v = minute.pick(k).filter((n) => n !== null); return v.length >= 20 ? v.reduce((a, b) => a + b, 0) / v.length : null; };
  const notes = notices(s, f, recent);

  const csv = async () => {
    const stamp = new Date(end - new Date(end).getTimezoneOffset() * 60000).toISOString().slice(0, 19).replace("T", " ").replaceAll(":", "-");
    const path = await save({ defaultPath: `${name.replace(/[\\/:*?"<>|]/g, "_")} ${stamp}.csv`, filters: [{ name: "CSV", extensions: ["csv"] }] });
    if (!path) return;
    const comma = (1.5).toLocaleString(locale).includes(",");
    await api.saveText(path, history.csv(end, span, title, { comma, at: t("Moment (ms)"), time: t("Time") }));
    toast("ok", t("Saved"), path);
  };
  const [tone, state] = frozen ? ["warn", t("Paused. The reading goes on")] : link === "on" ? ["ok", t("Live")] : link === "down" ? ["bad", t("Without connection")] : link === "off" ? ["warn", t("Stopped while you are away")] : ["run", t("Connecting…")];
  const step = steps[span];
  return (
    <div className="body monitor">
      <Toolbar>
        <Btn icon={frozen ? Play : Pause} label={frozen ? t("Resume") : t("Pause")} disabled={!s} onClick={() => setFrozen(frozen ? null : { end, view: now })} />
        <Btn icon={Download} label={t("Export CSV")} disabled={!history.fine.total} onClick={csv} />
      </Toolbar>
      <div className="monbarra">
        <Seg value={String(span)} set={(v) => { setSpan(Number(v) as Span); write(SPAN, v); }} options={spans.map(([v, l]): [string, string] => [String(v), l])} />
        <span className={`st ${tone}`}><i />{state}</span>
        <span className="note" title={t("Processor of the server that this reading takes, of one core: {0}", some(recent("own"), pct))}>
          {s && link === "on" && !frozen && t("Read in {0}", s.took_ms < 10 ? t("less than 10 ms") : ms(s.took_ms))}{step > 0 && ` · ${t("Each point is the average of {0}", step >= 60 ? `${step / 60} min` : `${step} s`)}`}</span>
        <label title={t("When it is off, the reading stops if you use another window or minimize this one")}><span>{t("Keep reading with other windows")}</span><Switch on={keep} set={(on) => { setKeep(on); write(KEEP, on ? "yes" : "no"); }} label={t("Keep reading with other windows")} /></label>
      </div>
      {down && <div className="monlost"><Banner title={down.until === null ? t("The server cannot be read") : t("The connection was lost")} text={down.detail}>
        {down.until === null ? <Btn kind="line" label={t("Try again")} onClick={reload} /> : <span className="note"><Countdown until={down.until} /></span>}</Banner></div>}
      {!s && !down && <Loading />}
      {!s && down && <Empty icon={Activity} color="var(--teal)" title={t("Nothing was read yet")} />}
      {s && <>
        <Cards s={s} f={f} />
        {notes.length > 0 && <ul className="monnotes">{notes.map((n, i) => <li key={i} className={`st ${n.bad ? "bad" : "warn"}`}><i />{t(n.text, ...n.args)}</li>)}</ul>}
        <Charts data={data} span={span} s={s} />
        <section><div className="section"><h2>{t("Containers")}</h2></div><Containers id={id} s={s} data={data} span={span} query={query} /></section>
        <div className="monpair">
          <Top title={t("Processes that use the most CPU")} first="cpu" list={s.processes.by_cpu.filter((p) => matches(query, p.name, p.container, String(p.pid)))} />
          <Top title={t("Processes that use the most memory")} first="memory" list={s.processes.by_memory.filter((p) => matches(query, p.name, p.container, String(p.pid)))} />
        </div>
        <Nginx s={s} errors={errors} data={data} />
        {f && <div className="monpair"><System s={s} f={f} /><Security f={f} /></div>}
        <div className="monpair">{f && <Storage s={s} f={f} />}<Ports s={s} /></div>
        {f && <Certificates f={f} />}
      </>}
    </div>
  );
}

export function Monitor({ r }: { r: R; open: Open }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  return r.id && known ? <Machine key={r.id} id={r.id} /> : null;
}
