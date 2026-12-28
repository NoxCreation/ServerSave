import { Database as DatabaseIcon, FileText, FolderClosed, Globe, Network, PlugZap, Box, RefreshCw, X, type LucideIcon } from "lucide-react";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { api, type MapFinding, type MapLink, type MapNode } from "../api";
import { Banner, Btn, Empty, Loading, Problem, Seg } from "../components";
import { t } from "../i18n";
import { COLUMNS, column, HIGH, join, layout, levels, narrow, path } from "../map";
import { go, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";
import { say } from "../work";

type R = Extract<Route, { view: "map" }>;

const kinds: Record<MapNode["kind"], [LucideIcon, string, string]> = {
  domain: [Globe, "var(--blue)", "Domain"], site: [FileText, "var(--green)", "Site"], port: [PlugZap, "var(--folder)", "Port"],
  app: [Box, "var(--teal)", "Program"], folder: [FolderClosed, "var(--folder)", "Folder"], database: [DatabaseIcon, "var(--violet)", "Database"],
};
const heads = ["Domains", "Sites of nginx", "Ports", "Containers and programs", "Databases"];
const dots = { bad: "bad", warn: "warn", info: "run" } as const;
const FEW = 5;
const MANY = 8;
/** Free space between two columns, where the lines go. */
const GAP = 46;

const name = (n: MapNode) => n.label || t("Any other name");

function Go({ id, link }: { id: string; link: MapLink | null }) {
  if (!link) return null;
  const [label, to]: [string, Route] = link.kind === "site" ? [t("Open in nginx"), { view: "site", id, path: link.path, at: link.at ?? undefined }]
    : link.kind === "container" ? [t("Open the container"), { view: "container", id, name: link.name }]
    : link.kind === "folder" ? [t("Open the folder"), { view: "remote", id, path: link.path }]
    : [t("Open the firewall"), { view: "firewall", id }];
  return <Btn kind="line" label={label} onClick={() => go(to)} />;
}

function Findings({ id, all, chosen, choose, checking }: { id: string; all: MapFinding[]; chosen: string | null; choose: (f: MapFinding) => void; checking: boolean }) {
  const [more, setMore] = useState(false);
  const shown = more ? all : all.slice(0, FEW);
  return (
    <section>
      <h2>{t("What was found")}{all.length > 0 && ` (${all.length})`}</h2>
      {checking && <p className="note none">{t("Opening each site and looking for its domain in the DNS…")}</p>}
      {!all.length && !checking && <p className="st ok none"><i />{t("Everything that was looked at is in its place")}</p>}
      <ul className="findings">{shown.map((f) => (
        <li key={f.id} className={f.id === chosen ? "on" : ""}>
          <button type="button" aria-pressed={f.id === chosen} onClick={() => choose(f)}>
            <span className={`st ${dots[f.level]}`}><i /></span><span><b>{say(f.what)}</b><small>{say(f.why)}</small></span>
          </button>
          <Go id={id} link={f.link} />
        </li>
      ))}</ul>
      {all.length > FEW && <Btn label={more ? t("Show fewer") : t("Show all ({0})", all.length)} onClick={() => setMore(!more)} />}
    </section>
  );
}

function Machine({ id }: { id: string }) {
  const { query } = useUi();
  const all = useRemote(() => api.mapOverview(id), [id]);
  const m = all.data;
  const later = useRemote(async () => (m?.asks.length ? { of: m, done: await api.mapCheck(id, m.asks) } : null), [m]);
  const checked = later.data?.of === m ? later.data?.done ?? null : null;
  const checking = !!m?.asks.length && !checked && later.error === null;
  const [only, setOnly] = useState<"all" | "problems">("all");
  const [chosen, choose] = useState<{ nodes: string[]; finding?: string } | null>(null);
  const [over, setOver] = useState<string | null>(null);

  const findings = useMemo(() => (m ? join(m, checked) : []), [m, checked]);
  const worst = useMemo(() => levels(findings), [findings]);
  const nodes = useMemo(() => (m ? narrow(m, findings, query, only === "problems") : []), [m, findings, query, only]);
  const { spots, height } = useMemo(() => layout(nodes, m?.edges ?? []), [nodes, m]);
  const lit = useMemo(() => {
    const from = over ? [over] : chosen?.nodes;
    return m && from ? path(m.edges, from) : null;
  }, [m, over, chosen]);
  useCount(m ? nodes.length : null);

  const frame = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const el = frame.current;
    if (!el) return;
    const see = new ResizeObserver(() => setWidth(el.clientWidth));
    see.observe(el);
    return () => see.disconnect();
  }, [!!m?.nodes.length]);
  const wide = Math.max(116, (width - GAP * (COLUMNS - 1)) / COLUMNS);
  const x = (col: number) => col * (wide + GAP);
  const line = (a: string, b: string) => {
    const [from, to] = [spots.get(a)!, spots.get(b)!];
    const [y1, y2, x1] = [from.y + HIGH / 2, to.y + HIGH / 2, x(from.col) + wide];
    if (from.col === to.col) return `M${x1} ${y1} C${x1 + 34} ${y1} ${x1 + 34} ${y2} ${x1} ${y2}`;
    const x2 = x(to.col);
    // The bend is in the last gap, so a long line goes straight behind the column in between.
    const bend = Math.max(x1, x2 - GAP);
    return `M${x1} ${y1} H${bend} C${bend + GAP / 2} ${y1} ${x2 - GAP / 2} ${y2} ${x2} ${y2}`;
  };
  const edges = (m?.edges ?? []).filter((e) => spots.has(e.from) && spots.has(e.to));
  const single = chosen?.nodes.length === 1 && !chosen.finding ? m?.nodes.find((n) => n.id === chosen.nodes[0]) : undefined;
  /** The whole path when it is short, so it can be read without scrolling. */
  const way = (id: string) => {
    const all = path(m!.edges, [id]), whole = m!.edges.filter((e) => all.has(e.from) && all.has(e.to));
    return whole.length > MANY ? m!.edges.filter((e) => e.from === id || e.to === id) : whole.sort((a, b) => spots.get(a.from)?.col! - spots.get(b.from)?.col!);
  };
  const label = (id: string) => { const n = m!.nodes.find((n) => n.id === id)!; return n.kind === "port" ? t("port {0}", n.label) : name(n); };

  return (
    <div className="body servermap">
      <Toolbar>{m && <Btn icon={RefreshCw} label={t("Check")} onClick={async () => { choose(null); await all.again(); }} />}</Toolbar>
      {all.error !== null && <Problem error={all.error} retry={all.again} />}
      {!m && all.error === null && <><Loading /><p className="note busy">{t("Reading nginx, the ports and the containers…")}</p></>}
      {m && <>
        {[...m.notes, ...(checked?.notes ?? [])].map((n) => <Banner key={say(n)} warn title={say(n)} />)}
        {later.error !== null && <Problem error={later.error} retry={later.again} />}
        {!m.nodes.length ? <Empty icon={Network} color="var(--blue)" title={t("There is nothing to draw yet")} text={t("No sites, open ports or databases were found on this server.")} /> : <>
          <Findings id={id} all={findings} chosen={chosen?.finding ?? null} checking={checking} choose={(f) => choose(chosen?.finding === f.id ? null : { nodes: f.nodes, finding: f.id })} />
          <section>
            <div className="maphead">
              <h2>{t("Map")}</h2>
              <Seg value={only} set={setOnly} options={[["all", t("Everything")], ["problems", t("Only problems")]]} />
              <p className="legend note">
                <span><svg width="26" height="6"><path className="seen" d="M0 3H26" /></svg>{t("seen now")}</span>
                <span><svg width="26" height="6"><path className="written" d="M0 3H26" /></svg>{t("in the configuration")}</span>
                <span><svg width="26" height="6"><path className="guess" d="M0 3H26" /></svg>{t("probable")}</span>
              </p>
            </div>
            {!nodes.length ? <p className="note none">{query ? t("Nothing matches “{0}”", query) : t("Nothing with problems")}</p> : <div className="mapframe">
              <div className="mapheads" style={{ gridTemplateColumns: `repeat(${COLUMNS}, ${wide}px)`, columnGap: GAP }}>{heads.map((h) => <span key={h}>{t(h)}</span>)}</div>
              <div ref={frame} className="mapdraw" style={{ height }}>
                <svg width={x(COLUMNS - 1) + wide} height={height} aria-hidden>{edges.map((e) => (
                  <path key={`${e.from} ${e.to}`} className={`${e.sure} ${lit ? (lit.has(e.from) && lit.has(e.to) ? "lit" : "dim") : ""}`} d={line(e.from, e.to)} />
                ))}</svg>
                {[...spots.values()].map(({ node: n, col, y }) => {
                  const [Icon, color, kind] = kinds[n.kind];
                  const level = worst.get(n.id);
                  const on = chosen?.nodes.includes(n.id);
                  return (
                    <button type="button" key={n.id} className={`mapnode ${level ?? ""} ${n.on === false ? "off" : ""} ${on ? "on" : ""} ${lit && !lit.has(n.id) ? "dim" : ""}`}
                      style={{ left: x(col), top: y, width: wide, height: HIGH }} title={[`${t(kind)}: ${name(n)}`, n.about].filter(Boolean).join("\n")} aria-pressed={!!on}
                      onMouseEnter={() => setOver(n.id)} onMouseLeave={() => setOver(null)} onFocus={(e) => e.currentTarget.matches(":focus-visible") && setOver(n.id)} onBlur={() => setOver(null)}
                      onClick={() => choose(on && !chosen?.finding ? null : { nodes: [n.id] })}>
                      <Icon size={15} color={level === "bad" ? "var(--red)" : color} /><span className="two"><span>{name(n)}</span>{n.about && <small>{n.about}</small>}</span>
                    </button>
                  );
                })}
              </div>
            </div>}
          </section>
        </>}
        {single && spots.has(single.id) && <aside className="mapdetail" aria-label={name(single)}>
          <header><b>{name(single)}</b><span className="note">{t(kinds[single.kind][2])}</span>
            {single.on !== null && column(single) > 0 && <span className={`st ${single.on ? "ok" : "bad"}`}><i />{single.on ? t("It works") : t("It does not work")}</span>}
            <span className="fill" /><Go id={id} link={single.link} /><Btn iconOnly icon={X} label={t("Close")} onClick={() => choose(null)} /></header>
          <div>
            {!!single.facts.length && <dl className="facts flat">{single.facts.map(([k, v]) => <div key={k}><dt>{t(k)}</dt><dd className="sel">{v === "*" ? t("Every address") : v}</dd></div>)}</dl>}
            <ul className="points">{way(single.id).map((e) => (
              <li key={e.from + e.to}><b>{label(e.from)} → {label(e.to)}</b>: {say(e.why)}</li>
            ))}</ul>
          </div>
        </aside>}
      </>}
    </div>
  );
}

export function ServerMapPage({ r }: { r: R }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  return known ? <Machine key={r.id} id={r.id!} /> : <div className="body" />;
}
