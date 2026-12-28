import { ArrowUp, Brush, File as FileIcon, FolderClosed, FolderTree, HardDrive, Link as LinkIcon, RefreshCw, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, type Junk, type JunkKind, type SpaceDisk, type SpaceOverview, type SpaceScan } from "../api";
import { Banner, Btn, Dialog, Empty, Loading, matches, Problem, Seg } from "../components";
import { bytes, dateTime, number, t } from "../i18n";
import { emptied, inside, kinds, level, parent, state, suggested, total } from "../space";
import { go, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";
import { say, useWork, WorkDialog } from "../work";

type R = Extract<Route, { view: "space" }>;
type Tab = "folders" | "files" | "clean";

const percent = (n: number) => `${number(Math.round(n))} %`;

function Disk({ d, on, open }: { d: SpaceDisk; on: boolean; open: () => void }) {
  const s = state(d), files = d.files !== null && level(d.files) !== "ok";
  return (
    <button type="button" className={`disk ${on ? "on" : ""}`} aria-pressed={on} title={`${d.device}, ${d.format}`} onClick={open}>
      <span className="name"><HardDrive size={16} color="var(--orange)" /><b>{d.path}</b><span>{percent(d.percent)}</span></span>
      <span className={`meter ${s}`}><i style={{ width: `${Math.min(100, d.percent)}%` }} /></span>
      <small>{t("{0} free of {1}", bytes(d.free), bytes(d.size))}</small>
      {files && <small className={level(d.files!)}>{t("{0} of the files that it admits", percent(d.files!))}</small>}
    </button>
  );
}

/** Reads something slow of the server, which can be stopped. Leaving the screen stops it too. */
function useSlow<T>(read: (token: string) => Promise<T>, deps: unknown[]) {
  const token = useRef("");
  const [stopped, setStopped] = useState(false);
  const r = useRemote(async () => {
    if (token.current) void api.spaceCancel(token.current);
    const mine = (token.current = crypto.randomUUID());
    setStopped(false);
    try { return { key: deps.join("\n"), data: await read(mine) }; } finally { if (token.current === mine) token.current = ""; }
  }, deps);
  useEffect(() => () => { if (token.current) void api.spaceCancel(token.current); }, []);
  const data = r.data?.key === deps.join("\n") ? r.data.data : null;
  return { data, error: stopped ? null : r.error, waiting: !stopped && !data && r.error === null || r.loading && !stopped, stopped, again: r.again, stop: () => { setStopped(true); return api.spaceCancel(token.current); } };
}

function Waiting({ text, stop }: { text: string; stop: () => unknown }) {
  return <div className="waiting"><Loading /><p className="note">{text}</p><Btn kind="line" label={t("Stop")} onClick={stop} /></div>;
}

function Where({ id, path, enter }: { id: string; path: string; enter: (p: string) => void }) {
  return (
    <div className="where">
      <Btn iconOnly icon={ArrowUp} label={t("Up one level")} disabled={path === "/"} onClick={() => enter(parent(path))} />
      <b className="sel" title={path}>{path}</b>
      <Btn kind="line" icon={FolderTree} label={t("Open in the explorer")} onClick={() => go({ view: "remote", id, path })} />
    </div>
  );
}

const icons = { folder: [FolderClosed, "var(--folder)"], file: [FileIcon, "var(--soft)"], link: [LinkIcon, "var(--faint)"], other: [FileIcon, "var(--faint)"] } as const;

function Folders({ id, path, enter }: { id: string; path: string; enter: (p: string) => void }) {
  const { query } = useUi();
  const r = useSlow((token) => api.spaceFolder(id, path, token), [id, path]);
  const f = r.waiting ? null : r.data;
  const all = f?.entries.filter((e) => matches(query, e.name)) ?? [];
  const most = Math.max(1, ...(f?.entries.map((e) => e.bytes ?? 0) ?? []));
  useCount(f ? all.length : null);
  return <>
    <Where id={id} path={path} enter={enter} />
    {f?.hint && <Banner warn title={say(f.hint)} />}
    {r.error !== null && <Problem error={r.error} retry={r.again} />}
    {r.waiting && <Waiting text={t("Measuring what is inside. A big folder takes some seconds.")} stop={r.stop} />}
    {r.stopped && <p className="note none">{t("It was stopped")} <Btn label={t("Try again")} onClick={r.again} /></p>}
    {f?.partial && <Banner warn title={t("Not everything could be measured in time or with this user")} text={t("Open the folders without a size to measure them on their own.")} />}
    {f && (!all.length ? <Empty title={query ? t("Nothing matches “{0}”", query) : t("Empty folder")} /> : <table className="sizes"><tbody>{all.map((e) => {
      const [Icon, color] = icons[e.kind];
      const into = e.kind === "folder" ? () => enter(inside(path, e.name)) : undefined;
      return (
        <tr key={e.name} className={into ? "click" : ""} tabIndex={into ? 0 : undefined} onClick={into} onKeyDown={(k) => k.key === "Enter" && into?.()}>
          <td><div className="cell"><Icon size={17} color={color} /><div className="two"><span title={e.name}>{e.name}</span>{e.hint && !f.hint && <small title={say(e.hint)}>{say(e.hint)}</small>}</div></div></td>
          <td className="part"><span className="meter"><i style={{ width: `${((e.bytes ?? 0) / most) * 100}%` }} /></span></td>
          <td className="size">{e.other_disk ? <span className="note">{t("Another disk")}</span> : e.bytes === null ? <span className="note">{t("Not measured")}</span> : bytes(e.bytes)}</td>
        </tr>
      );
    })}</tbody></table>)}
    {!!f?.more && <p className="note none">{t("{0} smaller ones are not shown", number(f.more))}</p>}
  </>;
}

function Files({ id, path, enter }: { id: string; path: string; enter: (p: string) => void }) {
  const { query } = useUi();
  const r = useSlow((token) => api.spaceBiggest(id, path, token), [id, path]);
  const f = r.waiting ? null : r.data;
  const all = f?.files.filter((x) => matches(query, x.path)) ?? [];
  useCount(f ? all.length : null);
  return <>
    <Where id={id} path={path} enter={enter} />
    {r.error !== null && <Problem error={r.error} retry={r.again} />}
    {r.waiting && <Waiting text={t("Looking for files of more than 20 MB…")} stop={r.stop} />}
    {r.stopped && <p className="note none">{t("It was stopped")} <Btn label={t("Try again")} onClick={r.again} /></p>}
    {f?.partial && <Banner warn title={t("There was no time to look at everything")} text={t("Choose a folder to look only inside it.")} />}
    {f && (!all.length ? <Empty icon={FileIcon} title={query ? t("Nothing matches “{0}”", query) : t("There are no files of more than 20 MB here")} /> : <table className="sizes"><tbody>{all.map((x) => (
      <tr key={x.path}>
        <td><div className="cell"><FileIcon size={17} color="var(--soft)" /><div className="two"><span title={x.path}>{x.path.slice(x.path.lastIndexOf("/") + 1)}</span><small title={x.path}>{x.hint ? say(x.hint) : parent(x.path)}</small></div></div></td>
        <td className="size">{bytes(x.bytes)}</td>
        <td className="extra">{dateTime(x.at * 1000)}</td>
        <td className="open"><Btn iconOnly icon={FolderTree} label={t("Open its folder in the explorer")} onClick={() => go({ view: "remote", id, path: parent(x.path) })} /></td>
      </tr>
    ))}</tbody></table>)}
  </>;
}

const listed = (j: Junk) => j.items.map((i) => `${bytes(i.bytes).padStart(9)}  ${i.name.replace(/\n/g, "↵")}`).join("\n") + (j.more ? `\n${t("{0} more, for the next cleaning", number(j.more))}` : "");

function CleanDialog({ junk, close, run }: { junk: Junk[]; close: () => void; run: () => Promise<void> }) {
  const all = junk.reduce((n, j) => n + j.bytes, 0);
  return (
    <Dialog wide danger title={t("Clean {0}?", bytes(all))} close={close} action={t("Clean")} submit={run}>
      <p className="note">{t("Only this goes. Before each step ServerSave looks again, and whatever changed or is in use stays. It cannot be undone.")}</p>
      {junk.map((j) => (
        <div key={j.kind} className="going">
          <div className="cap"><b>{t(kinds[j.kind].title)}</b><span>{bytes(j.bytes)}</span></div>
          {j.command && <p className="note">{t("The server runs: {0}", j.command)}</p>}
          {emptied(j.kind) && <p className="note">{t("These files are emptied, not deleted.")}</p>}
          <pre className="code box">{listed(j)}</pre>
        </div>
      ))}
    </Dialog>
  );
}

function Cleaning({ id, root, freed }: { id: string; root: boolean; freed: () => unknown }) {
  const { query } = useUi();
  const all = useRemote<SpaceScan | null>(async () => (root ? api.spaceScan(id) : null), [id, root]);
  const { work, follow } = useWork(id, api.spaceWork, () => { void all.again(); void freed(); });
  const [chosen, choose] = useState<JunkKind[]>([]);
  const [asking, ask] = useState<Junk[] | null>(null);
  const [shown, show] = useState(false);
  const s = all.data;
  useEffect(() => { if (s) choose(suggested(s.junk)); }, [s?.id]);
  const busy = !!work?.running;
  const junk = s?.junk.filter((j) => matches(query, t(kinds[j.kind].title), ...j.items.map((i) => i.name))) ?? [];
  useCount(s ? junk.length : null);
  if (!root) return <Banner warn title={t("Cleaning needs root")} text={t("This needs root. Use that user for this server, or one with sudo without password and turn on sudo in its settings.")} />;
  const going = s?.junk.filter((j) => !j.why_not && chosen.includes(j.kind)) ?? [];
  return <>
    {work && <p className="lastclean"><button type="button" className="link" onClick={() => show(true)}><span className={`st ${busy ? "run" : work.fault ? "bad" : "ok"}`}><i />{busy ? t("Cleaning now") : work.result ? say(work.result) : t("The last cleaning failed")}</span></button></p>}
    {all.error !== null && <Problem error={all.error} retry={all.again} />}
    {all.loading && <div className="waiting"><Loading /><p className="note">{t("Looking for junk and measuring it. Nothing is deleted yet.")}</p></div>}
    {s && !all.loading && <>
      {s.notes.map((n) => <Banner key={say(n)} warn title={say(n)} />)}
      {!s.junk.length ? <Empty icon={Brush} color="var(--green)" title={t("There is nothing to clean")} text={t("No known junk was found on this server.")} /> : <>
        <div className="cleanbar">
          <span>{t("{0} chosen", bytes(total(s.junk, chosen)))}</span>
          <Btn kind="solid" icon={Trash2} label={t("Clean…")} disabled={busy || !going.length} onClick={() => ask(going)} />
        </div>
        {!junk.length && <p className="note none">{t("Nothing matches “{0}”", query)}</p>}
        <ul className="junk">{junk.map((j) => {
          const k = kinds[j.kind];
          return (
            <li key={j.kind}>
              <input type="checkbox" aria-label={t(k.title)} disabled={!!j.why_not || busy} checked={!j.why_not && chosen.includes(j.kind)} onChange={(e) => choose(e.target.checked ? [...chosen, j.kind] : chosen.filter((x) => x !== j.kind))} />
              <div>
                <b>{t(k.title)}</b>
                <p>{t(k.what)}</p>
                {j.why_not ? <p className="st warn"><i />{say(j.why_not)}</p>
                  : <p className="note"><span className={`st ${k.safe ? "ok" : "warn"}`}><i />{k.safe ? t("Safe to clean") : t("Look at it first")}</span><span>{k.back ? t("It fills again with use") : t("It does not come back by itself")}</span></p>}
                {!!j.items.length && <details><summary>{j.command && j.items.length === 1 ? t("See what it does") : t("See the list ({0})", number(j.items.length + j.more))}</summary>
                  {j.command && <p className="note">{t("The server runs: {0}", j.command)}</p>}<pre className="code box">{listed(j)}</pre></details>}
              </div>
              <span className="size">{bytes(j.bytes)}</span>
            </li>
          );
        })}</ul>
        <p className="note none">{t("Data of databases, Docker volumes, mail, websites and personal files are never touched.")}</p>
      </>}
    </>}
    {asking && <CleanDialog junk={asking} close={() => ask(null)} run={async () => { follow(await api.spaceStart(id, { kind: "clean", scan: s!.id, kinds: asking.map((j) => j.kind) })); ask(null); show(true); }} />}
    {shown && work && <WorkDialog title={t("Cleaning the server")} w={work} close={() => show(false)} />}
  </>;
}

const uses: Record<string, string> = { Images: "Images", Containers: "Containers", "Local Volumes": "Volumes", "Build Cache": "Build cache" };

function Also({ id, o }: { id: string; o: SpaceOverview }) {
  return <>
    {!!o.docker?.length && <section>
      <div className="cap"><h2>{t("What Docker uses")}</h2><Btn kind="line" label={t("Open Docker")} onClick={() => go({ view: "containers", id })} /></div>
      <dl className="facts">{o.docker.map((d) => <div key={d.kind}><dt>{t(uses[d.kind] ?? d.kind)} ({number(d.count)})</dt><dd>{bytes(d.bytes)}{d.free > 0 && <small className="note">{" "}{t("{0} without use", bytes(d.free))}</small>}</dd></div>)}</dl>
    </section>}
    {!!o.gone.length && <section>
      <div className="cap"><h2>{t("Deleted files that still take space")}</h2></div>
      <p className="note none">{t("A program has them open, so the space comes back when it restarts. ServerSave does not restart anything by itself.")}</p>
      <table className="sizes"><tbody>{o.gone.map((g) => (
        <tr key={g.path + g.pid}><td><div className="two"><span title={g.path}>{g.path}</span><small>{g.program} ({t("process {0}", g.pid)})</small></div></td><td className="size">{bytes(g.bytes)}</td></tr>
      ))}</tbody></table>
    </section>}
  </>;
}

function Machine({ id }: { id: string }) {
  const all = useRemote(() => api.spaceOverview(id), [id]);
  const [tab, setTab] = useState<Tab>("folders");
  const [path, enter] = useState("/");
  const o = all.data;
  const full = o?.disks.filter((d) => state(d) === "bad") ?? [];
  // The folder belongs to the disk with the longest path that it is in.
  const disk = o?.disks.filter((d) => path === d.path || path.startsWith(inside(d.path, ""))).sort((a, b) => b.path.length - a.path.length)[0];
  return (
    <div className="body space">
      <Toolbar>{o && <Btn icon={RefreshCw} label={t("Check")} onClick={all.again} />}</Toolbar>
      {all.error !== null && <Problem error={all.error} retry={all.again} />}
      {!o && all.error === null && <Loading />}
      {o && <>
        {full.map((d) => <Banner key={d.path} title={t("The disk {0} is almost full", d.path)} text={level(d.percent) === "bad" ? t("Without space, databases stop and sites fail. Start with Cleaning.") : t("It has space, but it admits almost no more files. Many small files somewhere are the reason: temporary files, sessions or caches.")}>{tab !== "clean" && <Btn kind="line" label={t("Cleaning")} onClick={() => setTab("clean")} />}</Banner>)}
        {o.notes.map((n) => <Banner key={say(n)} warn title={say(n)} />)}
        <div className="disks">{o.disks.map((d) => <Disk key={d.path} d={d} on={tab !== "clean" && d === disk} open={() => { enter(d.path); if (tab === "clean") setTab("folders"); }} />)}</div>
        <div className="tabs"><Seg value={tab} set={setTab} options={[["folders", t("Folders")], ["files", t("Biggest files")], ["clean", t("Cleaning")]]} /></div>
        {tab === "folders" ? <Folders id={id} path={path} enter={enter} /> : tab === "files" ? <Files id={id} path={path} enter={enter} /> : <Cleaning id={id} root={o.root} freed={all.again} />}
        <Also id={id} o={o} />
      </>}
    </div>
  );
}

export function Space({ r }: { r: R }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  return known ? <Machine key={r.id} id={r.id!} /> : <div className="body" />;
}
