import { save } from "@tauri-apps/plugin-dialog";
import { Box, ChevronUp, Download, Pause, Play, RotateCw, ScrollText, Square, SquareTerminal, Trash2 } from "lucide-react";
import { memo, useEffect, useLayoutEffect, useRef, useState } from "react";
import { api, type Written } from "../api";
import type { Open } from "../App";
import { Btn, Empty, Loading, matches, Problem, Seg, Switch } from "../components";
import { dateTime, number, t } from "../i18n";
import { go, openTab, toast, useApp, useCount, useRemote, useUi } from "../state";
import { Toolbar } from "../toolbar";
import { State } from "./Docker";

interface Inspected {
  Name: string; Created: string; RestartCount: number; Path: string; Args: string[] | null;
  State: { Status: string; StartedAt: string; FinishedAt: string; ExitCode: number; OOMKilled: boolean; Health?: { Status: string } };
  Config: { Image: string; Env: string[] | null; Labels: Record<string, string> | null };
  HostConfig: { RestartPolicy?: { Name: string } };
  Mounts: { Type: string; Name?: string; Source: string; Destination: string; RW: boolean }[] | null;
  NetworkSettings: { Ports: Record<string, { HostIp: string; HostPort: string }[] | null> | null; Networks: Record<string, { IPAddress: string; Aliases?: string[] | null }> | null };
}

const PERIODS = [["15m", "Last 15 minutes"], ["1h", "Last hour"], ["6h", "Last 6 hours"], ["24h", "Last 24 hours"], ["168h", "Last 7 days"], ["720h", "Last 30 days"], ["", "Everything"]] as const;
const SIZES = [500, 2000, 5000, 20000];
const MOST = SIZES[SIZES.length - 1];

const clock = new Intl.DateTimeFormat("sv-SE", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const Line = memo(({ at, text }: { at: string; text: string }) => {
  const tone = /\b(error|fatal|panic|exception|critical)\b/i.test(text) ? "bad" : /\bwarn(ing)?\b/i.test(text) ? "warn" : "";
  return <div className={tone}><time title={at}>{clock.format(new Date(at))}</time><span>{text}</span></div>;
});

function Logs({ server, name }: { server: string; name: string }) {
  const { query, reload } = useUi();
  const [period, setPeriod] = useState("24h");
  const [size, setSize] = useState(SIZES[0]);
  const [live, setLive] = useState(true);
  const [data, setData] = useState<{ lines: Written[]; more: boolean; cut: boolean } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const following = useRef(live);
  following.current = live;
  const box = useRef<HTMLDivElement>(null);
  const view = useRef({ bottom: true, height: 0, older: false });

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    let lines: Written[] | null = null;
    // Chained rather than periodic, so a slow server never accumulates requests.
    const next = () => { if (alive) timer = setTimeout(() => (document.hidden || !following.current ? next() : void read()), 2000); };
    const read = async () => {
      const last = lines?.at(-1)?.[0];
      try {
        const r = await api.dockerLogs(server, name, last ?? period, last ? MOST : size);
        if (!alive) return;
        const fresh = last ? r.lines.filter(([at]) => at > last) : r.lines;
        if (!lines || fresh.length) {
          lines = [...(lines ?? []), ...fresh].slice(-MOST);
          const all = lines;
          setData((d) => ({ lines: all, more: last ? !!d?.more : r.more, cut: last ? !!d?.cut : r.cut }));
        }
        setError(null);
      } catch (e) {
        if (alive) setError(e);
      }
      if (alive) setLoading(false);
      next();
    };
    setLoading(true);
    void read();
    return () => { alive = false; clearTimeout(timer); };
  }, [server, name, period, size, reload]);

  const shown = (data?.lines ?? []).filter(([, text]) => matches(query, text));
  useCount(data ? shown.length : null);
  // New lines keep the end in view, unless the user is reading something above. Older ones do not move what is being read.
  useLayoutEffect(() => {
    const b = box.current;
    if (!b) return;
    if (view.current.older) b.scrollTop += b.scrollHeight - view.current.height;
    else if (view.current.bottom) b.scrollTop = b.scrollHeight;
    view.current.older = false;
  }, [data, query]);

  const at = PERIODS.findIndex(([p]) => p === period);
  const bigger = data?.more && !data.cut ? SIZES[SIZES.indexOf(size) + 1] : undefined;
  const wider = data && !data.more && !data.cut ? PERIODS[at + 1] : undefined;
  const older = () => {
    view.current = { bottom: false, height: box.current?.scrollHeight ?? 0, older: true };
    if (bigger) setSize(bigger);
    else if (wider) setPeriod(wider[0]);
  };
  const edge = bigger || wider
    ? <Btn kind="line" icon={ChevronUp} disabled={loading} label={bigger ? t("Show older lines") : t("Look further back: {0}", t(wider![1]).toLowerCase())} onClick={older} />
    : data && <p className="note">{data.more || data.cut ? t("These are the last {0} lines. For older ones use a terminal.", number(data.lines.length)) : t("This is where the logs begin")}</p>;
  return (
    <>
      <div className="logbar">
        <select aria-label={t("Period")} value={period} onChange={(e) => { view.current.bottom = true; setPeriod(e.target.value); }}>
          {PERIODS.map(([v, label]) => <option key={v} value={v}>{t(label)}</option>)}
        </select>
        <label className="live"><Switch label={t("Live")} on={live} set={setLive} /><span>{t("Live")}</span></label>
        <Btn icon={Download} label={t("Save")} disabled={!shown.length} onClick={async () => {
          const path = await save({ defaultPath: `${name}.log` });
          if (!path) return;
          await api.saveText(path, shown.map((l) => l.join(" ")).join("\n") + "\n");
          toast("ok", t("Exported to {0}", path));
        }} />
      </div>
      {error !== null && <div className="logbar"><Problem error={error} /></div>}
      {!data ? error === null && <Loading /> : (
        <div ref={box} className="log code" tabIndex={0} aria-label={t("Logs")} aria-busy={loading}
          onScroll={(e) => { const b = e.currentTarget; view.current.bottom = b.scrollHeight - b.scrollTop - b.clientHeight < 30; }}>
          <div className="edge">{edge}</div>
          {shown.map(([when, text], i) => <Line key={i} at={when} text={text} />)}
          {!shown.length && <Empty icon={ScrollText} color="var(--green)" title={query ? t("Nothing matches “{0}”", query) : t("Nothing written in this period")} />}
        </div>
      )}
    </>
  );
}

const past = (iso: string) => (iso.startsWith("0001") ? "" : dateTime(iso));
const policies: Record<string, string> = { always: "Always", "unless-stopped": "Always, unless you stop it", "on-failure": "Only after an error", no: "Never", "": "Never" };

function Details({ c }: { c: Inspected }) {
  const [clear, setClear] = useState(false);
  const labels = c.Config.Labels ?? {};
  const facts: [string, string | undefined][] = [
    ["Image", c.Config.Image], ["Command", [c.Path, ...(c.Args ?? [])].join(" ")], ["Project", labels["com.docker.compose.project"]], ["Folder", labels["com.docker.compose.project.working_dir"]],
    ["Created on", past(c.Created)], ["Started", past(c.State.StartedAt)], ["Finished", c.State.Status === "running" ? "" : past(c.State.FinishedAt)],
    ["Exit code", c.State.Status === "exited" ? `${c.State.ExitCode}${c.State.OOMKilled ? ` (${t("ran out of memory")})` : ""}` : ""],
    ["Starts by itself", t(policies[c.HostConfig.RestartPolicy?.Name ?? ""] ?? c.HostConfig.RestartPolicy!.Name)], ["Automatic restarts", String(c.RestartCount)],
  ];
  const ports = Object.entries(c.NetworkSettings.Ports ?? {});
  const networks = Object.entries(c.NetworkSettings.Networks ?? {});
  const env = (c.Config.Env ?? []).map((e) => [e.slice(0, e.indexOf("=")), e.slice(e.indexOf("=") + 1)]).sort(([a], [b]) => a.localeCompare(b));
  return (
    <div className="body">
      <dl className="pairs">{facts.filter(([, v]) => v).map(([k, v]) => <div key={k}><dt>{t(k)}</dt><dd className="sel">{v}</dd></div>)}</dl>
      {ports.length > 0 && <section><div className="section"><h2>{t("Ports")}</h2></div>
        <table><thead><tr><th>{t("In the container")}</th><th>{t("On the server")}</th></tr></thead>
          <tbody>{ports.map(([p, to]) => <tr key={p}><td>{p}</td><td className="sel">{to?.length ? [...new Set(to.map((x) => `${x.HostIp}:${x.HostPort}`))].join(", ") : t("Only from other containers")}</td></tr>)}</tbody></table></section>}
      {networks.length > 0 && <section><div className="section"><h2>{t("Networks")}</h2></div>
        <table><thead><tr><th>{t("Name")}</th><th>{t("Address")}</th></tr></thead><tbody>{networks.map(([n, x]) => <tr key={n}><td>{n}</td><td className="sel">{x.IPAddress}</td></tr>)}</tbody></table></section>}
      {!!c.Mounts?.length && <section><div className="section"><h2>{t("Volumes")}</h2></div>
        <table><thead><tr><th>{t("In the container")}</th><th>{t("On the server")}</th><th>{t("Permissions")}</th></tr></thead>
          <tbody>{c.Mounts.map((m) => <tr key={m.Destination}><td title={m.Destination}>{m.Destination}</td><td title={m.Source}><span className="sel">{m.Name || m.Source}</span></td><td>{t(m.RW ? "Read and write" : "Read only")}</td></tr>)}</tbody></table></section>}
      {env.length > 0 && <section><div className="section"><h2>{t("Variables")}</h2><span className="note">{t("Show values")}</span><Switch label={t("Show values")} on={clear} set={setClear} /></div>
        <table><thead><tr><th>{t("Name")}</th><th>{t("Value")}</th></tr></thead><tbody>{env.map(([k, v]) => <tr key={k}><td>{k}</td><td title={clear ? v : undefined}>{clear ? <span className="sel">{v}</span> : "••••••"}</td></tr>)}</tbody></table></section>}
    </div>
  );
}

export function ContainerPage({ id, name, open }: { id: string; name: string; open: Open }) {
  const server = useApp().config.servers.find((s) => s.id === id);
  const [tab, setTab] = useState<"logs" | "details" | "all">("logs");
  const one = useRemote(() => api.dockerInspect(id, name) as Promise<Inspected>, [id, name], 5000);
  const usage = useRemote(async () => (await api.docker(id, "stats")).find((s) => s.Name === name) ?? null, [id, name], 5000);
  if (!server) return null;
  const c = one.data;
  const status = c?.State.Status;
  const act = (action: string) => async () => { await api.dockerAct(id, action, name); await one.again(); };
  const u = status === "running" ? usage.data : null;
  return (
    <div className="page">
      {c && <Toolbar>
        {status === "paused" ? <Btn icon={Play} label={t("Resume")} onClick={act("unpause")} />
          : status === "running" || status === "restarting" ? <Btn icon={Square} label={t("Stop")} onClick={act("stop")} />
          : <Btn icon={Play} label={t("Start")} onClick={act("start")} />}
        {status === "running" && <Btn icon={Pause} label={t("Pause")} onClick={act("pause")} />}
        <Btn icon={RotateCw} label={t("Restart")} onClick={act("restart")} />
        {status === "running" && <Btn icon={SquareTerminal} label={t("Console")} onClick={() => openTab(id, name, { kind: "container", name })} />}
        <Btn icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: {
          title: t("Delete {0}?", name), text: t("The container stops and is deleted. Its volumes are kept."), action: t("Delete"),
          run: async () => { await api.dockerAct(id, "remove", name); go({ view: "containers", id }); },
        } })} />
      </Toolbar>}
      {one.error !== null && <div className="logbar"><Problem error={one.error} retry={one.again} /></div>}
      {!c && one.error === null && <Loading />}
      {c && <>
        <dl className="facts">
          <div><dt>{t("Status")}</dt><dd><State r={{ State: status!, Status: c.State.Health?.Status === "unhealthy" ? "(unhealthy)" : "" }} /></dd></div>
          <div><dt>{t("Image")}</dt><dd className="sel">{c.Config.Image}</dd></div>
          {status === "running" && <div><dt>{t("Started")}</dt><dd>{past(c.State.StartedAt)}</dd></div>}
          {u && <><div><dt>CPU</dt><dd>{u.CPUPerc}</dd></div><div><dt>{t("Memory")}</dt><dd>{u.MemUsage}</dd></div><div><dt>{t("Network, in / out")}</dt><dd>{u.NetIO}</dd></div></>}
        </dl>
        <div className="logbar"><Seg value={tab} set={setTab} options={[["logs", t("Logs")], ["details", t("Details")], ["all", t("Full data")]]} /></div>
        {tab === "logs" ? <Logs server={id} name={name} /> : tab === "details" ? <Details c={c} /> : <div className="body"><pre className="code" style={{ margin: 0 }}>{JSON.stringify(c, null, 2)}</pre></div>}
      </>}
      {!c && !one.loading && one.error === null && <Empty icon={Box} title={t("Nothing here")} />}
    </div>
  );
}
