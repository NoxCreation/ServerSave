import { save } from "@tauri-apps/plugin-dialog";
import { Box, Download, EyeOff, FolderCode, OctagonX, PackageCheck, RefreshCw, ScanSearch, ServerCog, Trash2, Undo2 } from "lucide-react";
import { useState } from "react";
import { api, type Accepted, type Checks, type Finding, type FindingKind, type ScanCounts, type Scanned, type ScanTarget, type Severity, type TrivyAction, type TrivyOverview, type TrivyReport } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg, Toggle } from "../components";
import { csvOf } from "../data";
import { dateTime, relative, t } from "../i18n";
import { go, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";
import { columns, fileName, filtered, grouped, json, remedy, rows, severities, total, type Filter, type Group } from "../trivy";
import { useWork, WorkDialog } from "../work";
import { Unsure } from "./Updates";

type R = Extract<Route, { view: "trivy" }>;
type Run = (a: TrivyAction) => Promise<void>;

const names: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Not rated" };
const kinds: Record<FindingKind, string> = { vulnerability: "Vulnerabilities", configuration: "Bad configuration", secret: "Secrets" };
const icons = { image: Box, system: ServerCog, folder: FolderCode } as const;
const everything: Checks = { vulnerabilities: true, configuration: true, secrets: true };
/** Groups that are drawn at once. */
const PAGE = 100;

const nameOf = (s: { kind: string; name: string }) => (s.kind === "system" ? t("Packages of the system") : s.name);
const targetOf = (s: Scanned): ScanTarget => (s.kind === "image" ? { kind: "image", name: s.name } : s.kind === "folder" ? { kind: "folder", path: s.name } : { kind: "system" });
/** What it looked for the last time, so scanning again compares the same things. */
const checksOf = (s: Scanned): Checks => {
  const l = s.summary?.looked;
  return l?.length ? { vulnerabilities: l.includes("vuln"), configuration: l.includes("misconfig"), secrets: l.includes("secret") } : everything;
};

function InstallDialog({ o, close, run }: { o: TrivyOverview; close: () => void; run: Run }) {
  return (
    <Dialog title={t("Install Trivy?")} close={close} action={t("Install")} submit={() => run({ kind: "install" })}>
      <ul className="points">
        <li>{t("It comes from the official repository of its makers (Aqua Security), which is added to the server. The system checks its signature.")}</li>
        <li>{t("Afterwards, new versions arrive with the updates of the system.")}</li>
        <li>{t("It takes 200 MB, and 2 GB more with the list of known vulnerabilities, which it downloads the first time that it looks.")}{o.disk !== null && ` ${t("The server has {0} GB free.", (o.disk / 1024).toFixed(1))}`}</li>
        <li>{t("It only reads. Nothing that you have is changed, and nothing about your server is sent out.")}</li>
      </ul>
    </Dialog>
  );
}

function ScanDialog({ o, close, run }: { o: TrivyOverview; close: () => void; run: Run }) {
  const [kind, setKind] = useState<ScanTarget["kind"]>(o.containers.length ? "running" : "system");
  const [name, setName] = useState(o.images[0] ?? "");
  const [path, setPath] = useState("");
  const [checks, setChecks] = useState(everything);
  const target: ScanTarget = kind === "image" ? { kind, name } : kind === "folder" ? { kind, path: path.trim() } : { kind };
  const options: [ScanTarget["kind"], string][] = [];
  if (o.containers.length) options.push(["running", t("What is running")]);
  if (o.images.length) options.push(["image", t("One image")]);
  options.push(["system", t("The system")], ["folder", t("A folder")]);
  const some = kind === "system" || checks.vulnerabilities || checks.configuration || checks.secrets;
  const put = (k: keyof Checks) => (v: boolean) => setChecks({ ...checks, [k]: v });
  const images = new Set(o.containers.map((c) => c.image)).size;
  return (
    <Dialog wide title={t("Look for problems")} close={close} action={t("Look")} disabled={!some || (kind === "image" && !name) || (kind === "folder" && !path.trim().startsWith("/"))}
      submit={() => run({ kind: "scan", target, checks })}>
      <Seg value={kind} set={setKind} options={options} />
      {kind === "running" && <p className="note">{t("The images of all the containers that run now, one after another: {0}.", images)}</p>}
      {kind === "system" && <p className="note">{t("The programs that were installed with the packages of the system. It takes a few seconds.")}</p>}
      {kind === "image" && <Field label={t("Image")}><select value={name} onChange={(e) => setName(e.target.value)}>{o.images.map((i) => <option key={i}>{i}</option>)}</select></Field>}
      {kind === "folder" && <Field label={t("Folder of the project")} hint={t("Example: {0}", "/opt/my-project")}><input type="text" className="code" data-first autoComplete="off" spellCheck={false} value={path} onChange={(e) => setPath(e.target.value)} /></Field>}
      {kind !== "system" && <>
        <Toggle label={t("Vulnerabilities")} hint={t("Programs and libraries with known security holes")} on={checks.vulnerabilities} set={put("vulnerabilities")} />
        <Toggle label={t("Bad configuration")} hint={t("Risky options in files such as the Dockerfile")} on={checks.configuration} set={put("configuration")} />
        <Toggle label={t("Secrets")} hint={t("Passwords and keys left inside files. ServerSave only shows where they are, never their value.")} on={checks.secrets} set={put("secrets")} />
      </>}
      {o.memory !== null && o.memory < 700 && <Banner warn title={t("The server has little free memory now ({0} MB)", o.memory)} text={t("It can fail or slow the server down. It is better to do it when it is less busy.")} />}
      <p className="note">{t("It gives way to everything else on the server, and it goes on even if you close ServerSave.")}</p>
    </Dialog>
  );
}

function AcceptDialog({ id, f, close, done }: { id: string; f: Finding; close: () => void; done: () => unknown }) {
  const [reason, setReason] = useState("");
  const where = f.package || f.file;
  return (
    <Dialog title={t("Accept this finding?")} close={close} action={t("Accept it")} disabled={!reason.trim()}
      submit={async () => { await api.trivyIgnore(id, f.what, [f.id, where].join(", "), reason); close(); await done(); }}>
      <p className="note">{t("{0} in {1} is no longer counted, in any target of this server. You can undo it in “Accepted”.", f.id, where)}</p>
      <Field label={t("Reason")} hint={t("So whoever looks later knows why")}><input type="text" data-first maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
    </Dialog>
  );
}

function AcceptedDialog({ id, all, close, done }: { id: string; all: Accepted[]; close: () => void; done: () => unknown }) {
  const [list, setList] = useState(all);
  const [error, setError] = useState<unknown>(null);
  return (
    <Dialog wide title={t("Accepted findings")} close={() => { close(); if (list !== all) void done(); }}>
      {error !== null && <Problem error={error} />}
      {!list.length ? <p className="note">{t("None. A finding that does not affect you can be accepted from its result, with a reason.")}</p> : <ul className="accepted">{list.map((a) => (
        <li key={a.what}><div className="two"><span>{a.about || a.what}</span><small>{a.reason}, {relative(a.at)}</small></div>
          <Btn icon={Undo2} label={t("Undo")} onClick={async () => { try { setList(await api.trivyIgnore(id, a.what, "", null)); setError(null); } catch (e) { setError(e); } }} /></li>
      ))}</ul>}
    </Dialog>
  );
}

function Counts({ c, partial }: { c: ScanCounts; partial: boolean }) {
  if (!total(c)) return <span className={`st ${partial ? "warn" : "ok"}`}><i />{t(partial ? "Nothing in what could be looked at" : "Nothing found")}</span>;
  return <span className="severities">{severities.filter((s) => c[s]).map((s) => <span key={s} className={`severity ${s}`} title={t(names[s])}><b>{c[s]}</b>{t(names[s])}</span>)}</span>;
}

/** Who fixes it, and the way there. */
function Fix({ id, r, o }: { id: string; r: TrivyReport; o: TrivyOverview | null }) {
  if (!r.summary.counts.vulnerabilities) return null;
  const how = remedy(r, o);
  const text = {
    system: t("They are fixed with the updates of the system."),
    update: t("They are fixed with a newer image. If there is one, Updates changes the container to it."),
    own: t("They are fixed with a newer image: download it, or build it again if it is yours, and create the container with it."),
    project: t("They are fixed in the project: update the libraries that have a fix and publish it again."),
  }[how];
  return (
    <p className="note none">{text}{r.kind === "image" && ` ${t("Look again afterwards.")}`}
      {(how === "system" || how === "update") && <>{" "}<button type="button" className="link" onClick={() => go(how === "system" ? { view: "updates", id } : { view: "updates", id, tab: "docker" })}>{t("Go to Updates")}</button></>}</p>
  );
}

function FindingRow({ f, accept }: { f: Finding; accept?: (f: Finding) => void }) {
  const place = f.kind === "vulnerability" ? (f.file && f.file !== f.package ? f.file : "") : f.line ? t("Line {0}", f.line) : "";
  return (
    <li>
      <span className={`severity ${f.severity}`}>{t(names[f.severity])}</span>
      <div>
        <p>{f.title || f.id}{f.new && <span className="tag">{t("New")}</span>}</p>
        <small>
          {f.url ? <button type="button" className="link" title={f.url} onClick={() => api.openLink(f.url)}>{f.id}</button> : f.id}
          {f.kind === "vulnerability" && <span>{f.fixed ? t("Fixed in {0}", f.fixed) : t("Without a fix yet")}</span>}
          {place && <span className="sel">{place}</span>}
        </small>
        {f.help && <small>{f.help}</small>}
        {f.kind === "secret" && <small>{t("Change it where it is used: whoever had this file could have read it. Then take it out of the file.")}</small>}
        {f.ignored && <small>{t("Accepted: {0}", f.ignored)}</small>}
      </div>
      {accept && <Btn iconOnly icon={EyeOff} label={t("Accept it")} onClick={() => accept(f)} />}
    </li>
  );
}

function GroupRow({ g, open, accept }: { g: Group; open: boolean; accept?: (f: Finding) => void }) {
  const [shown, show] = useState(open);
  return (
    <details className="finding" open={shown} onToggle={(e) => show(e.currentTarget.open)}>
      <summary>
        <span className={`severity ${g.worst}`}>{t(names[g.worst])}</span>
        <span className="who" title={g.name}>{g.name}</span>
        <span className="extra">{g.installed || t(kinds[g.kind])}</span>
        <span className="many">{g.findings.length === 1 ? t("1 finding") : t("{0} findings", g.findings.length)}{g.kind === "vulnerability" && <>, {g.fixes === g.findings.length ? t("with a fix") : g.fixes ? t("{0} with a fix", g.fixes) : t("without a fix")}</>}</span>
      </summary>
      {shown && <ul>{g.findings.map((f, i) => <FindingRow key={i} f={f} accept={accept} />)}</ul>}
    </details>
  );
}

const start: Omit<Filter, "query"> = { severities: new Set(), kind: "all", fix: false, fresh: false, accepted: false };

function Result({ id, k, o, ended, busy, again, scan }: { id: string; k: string; o: TrivyOverview | null; ended: number; busy: boolean; again: () => unknown; scan: (s: Scanned) => void }) {
  const { query } = useUi();
  const all = useRemote(() => api.trivyReport(id, k), [id, k, ended]);
  const [f, setF] = useState(start);
  const [pages, setPages] = useState(1);
  const [accepting, accept] = useState<Finding | null>(null);
  const r = all.data;
  const list = r ? filtered(r.findings, { ...f, query }) : [];
  const groups = grouped(list);
  useCount(r ? list.length : null);
  if (all.error !== null) return <Problem error={all.error} retry={all.again} />;
  if (!r) return <Loading />;
  const s = r.summary;
  const put = (more: Partial<typeof start>) => { setF({ ...f, ...more }); setPages(1); };
  const flip = (x: Severity) => {
    const next = new Set(f.severities);
    if (!next.delete(x)) next.add(x);
    put({ severities: next });
  };
  const target = o?.scanned.find((x) => x.key === k);
  const found = (["vulnerability", "configuration", "secret"] as const).filter((x) => r.findings.some((y) => y.kind === x));
  const write = async (ext: "csv" | "json") => {
    const path = await save({ defaultPath: `${fileName(r)}.${ext}`, filters: [{ name: ext.toUpperCase(), extensions: [ext] }] });
    if (!path) return;
    await api.saveText(path, ext === "csv" ? csvOf(columns, rows(list)) : json(r, list));
    toast("ok", t("Exported to {0}", path));
  };
  const looked = [["vuln", "Vulnerabilities"], ["misconfig", "Bad configuration"], ["secret", "Secrets"]].filter(([w]) => s.looked.includes(w)).map(([, x]) => t(x).toLowerCase());
  return <>
    <dl className="facts">
      <div><dt>{t("What was looked at")}</dt><dd className="sel">{nameOf(r)}</dd></div>
      <div><dt>{t("Looked at")}</dt><dd title={r.at ? dateTime(r.at) : undefined}>{r.at ? relative(r.at) : t("Unknown")}</dd></div>
      <div><dt>{t("Looked for")}</dt><dd>{looked.join(", ") || t("Unknown")}</dd></div>
      {s.os && <div><dt>{t("System inside")}</dt><dd>{s.os}</dd></div>}
      <div><dt>{t("Since the time before")}</dt><dd>{!s.compared ? t("Not compared") : !s.new && !s.gone ? t("The same") : t("{0} new, {1} gone", s.new, s.gone)}</dd></div>
    </dl>
    {s.ended && <Banner warn title={t("{0} no longer receives security fixes", s.os)} text={t("Change to an image or a system with a newer version. Until then, what is found here is not fixed.")} />}
    <Unsure title={t("This result is not complete")} all={r.notes} />
    <Fix id={id} r={r} o={o} />
    <div className="updatebar">
      {severities.filter((x) => s.counts[x]).map((x) => <button key={x} type="button" className={`severity big ${x}`} aria-pressed={f.severities.has(x)} onClick={() => flip(x)}><b>{s.counts[x]}</b>{t(names[x])}</button>)}
      {found.length > 1 && <select aria-label={t("Kind")} value={f.kind} onChange={(e) => put({ kind: e.target.value as Filter["kind"] })}><option value="all">{t("Everything")}</option>{found.map((x) => <option key={x} value={x}>{t(kinds[x])}</option>)}</select>}
      {!!s.counts.fixable && <label className="check"><input type="checkbox" checked={f.fix} onChange={(e) => put({ fix: e.target.checked })} />{t("Only those with a fix")}</label>}
      {!!s.new && <label className="check"><input type="checkbox" checked={f.fresh} onChange={(e) => put({ fresh: e.target.checked })} />{t("Only the new ones")}</label>}
      {!!s.ignored && <label className="check"><input type="checkbox" checked={f.accepted} onChange={(e) => put({ accepted: e.target.checked })} />{t("Accepted ({0})", s.ignored)}</label>}
      <div className="rowactions">
        {target && <Btn kind="line" icon={RefreshCw} label={t("Look again")} disabled={busy || !o?.root} onClick={() => scan(target)} />}
        {!!list.length && <><Btn kind="line" icon={Download} label="CSV" onClick={() => write("csv")} /><Btn kind="line" icon={Download} label="JSON" onClick={() => write("json")} /></>}
      </div>
    </div>
    {!!r.left_out && <p className="note none">{t("There are {0} more, the least serious, which are not shown.", r.left_out)}</p>}
    {!r.findings.length ? <Empty icon={PackageCheck} color={s.partial ? "var(--orange)" : "var(--green)"} title={t(s.partial ? "Nothing in what could be looked at" : "Nothing found")} />
      : !groups.length ? <p className="note none">{t("Nothing here with those filters")}</p>
        : <div className="holes">{groups.slice(0, pages * PAGE).map((g, i) => <GroupRow key={g.key} g={g} open={i === 0 && groups.length < 4} accept={f.accepted ? undefined : accept} />)}</div>}
    {groups.length > pages * PAGE && <div className="updatebar"><Btn kind="line" label={t("Show more ({0})", groups.length - pages * PAGE)} onClick={() => setPages(pages + 1)} /></div>}
    {!!r.gone.length && !f.accepted && <details className="gone"><summary>{t("No longer there since the time before ({0})", s.gone)}</summary>
      <ul className="packages">{r.gone.map((x, i) => <li key={i}><b>{x.package || x.file}</b><span>{x.id}</span></li>)}</ul></details>}
    {accepting && <AcceptDialog id={id} f={accepting} close={() => accept(null)} done={async () => { await Promise.all([all.again(), again()]); }} />}
  </>;
}

function Targets({ id, o, busy, open, again, scan, ask }: { id: string; o: TrivyOverview; busy: boolean; open: Open; again: () => unknown; scan: (s: Scanned) => void; ask: () => void }) {
  const { query } = useUi();
  const worst = (s: Scanned) => severities.map((x) => s.summary?.counts[x] ?? 0);
  const shown = o.scanned.filter((s) => matches(query, nameOf(s))).sort((a, b) => {
    const [x, y] = [worst(a), worst(b)];
    const i = x.findIndex((n, j) => n !== y[j]);
    return i < 0 ? nameOf(a).localeCompare(nameOf(b)) : y[i] - x[i];
  });
  useCount(shown.length);
  // Without root the results cannot be read, which is not the same as having none.
  if (!o.root) return null;
  if (!o.scanned.length) return (
    <Empty icon={ScanSearch} color="var(--violet)" title={t("Nothing has been looked at yet")} text={t("Trivy looks for known security holes, risky options and forgotten passwords in your images, the system or a project. It changes nothing.")}>
      <Btn kind="solid" icon={ScanSearch} label={t("Look for problems")} disabled={busy || !o.root || !o.version || o.stolen} onClick={ask} />
    </Empty>
  );
  if (!shown.length) return <p className="note none">{t("Nothing matches “{0}”", query)}</p>;
  return (
    <table className="certs updates targets">
      <thead><tr><th>{t("What was looked at")}</th><th style={{ width: "42%" }}>{t("Found")}</th><th className="wide" style={{ width: 120 }}>{t("When")}</th><th style={{ width: 92 }} /></tr></thead>
      <tbody>{shown.map((s) => {
        const Icon = icons[s.kind as keyof typeof icons] ?? Box;
        const look = () => go({ view: "trivy", id, key: s.key });
        const used = s.kind === "image" ? o.containers.filter((c) => c.image === s.name).map((c) => c.name) : [];
        const m = s.summary;
        return (
          <tr key={s.key} className="click" tabIndex={0} onClick={look} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && look()}>
            <td title={nameOf(s)}><div className="cell"><Icon size={18} color="var(--violet)" /><div className="two"><span>{nameOf(s)}</span>{s.kind === "image" && <small>{used.length ? t("Used by {0}", used.join(", ")) : o.docker ? t("No container uses it now") : t("It is not known who uses it")}</small>}</div></div></td>
            <td><div className="two">{m ? <Counts c={m.counts} partial={m.partial} /> : <span className="note">{t("Open it to count what it found")}</span>}
              {m && (!!m.counts.secrets || !!m.counts.fixable || m.compared && !!(m.new + m.gone)) && <small>{[!!m.counts.secrets && t("Secrets: {0}", m.counts.secrets), !!m.counts.fixable && t("{0} with a fix", m.counts.fixable), m.compared && !!(m.new + m.gone) && t("{0} new, {1} gone", m.new, m.gone)].filter(Boolean).join(", ")}</small>}</div></td>
            <td className="wide" title={s.at ? dateTime(s.at) : undefined}>{s.at ? relative(s.at) : ""}</td>
            <td onClick={(e) => e.stopPropagation()}><div className="rowactions">
              <Btn iconOnly icon={RefreshCw} label={t("Look again")} disabled={busy || !o.root || !o.version || o.stolen} onClick={() => scan(s)} />
              <Btn iconOnly icon={Trash2} label={t("Delete the result")} disabled={busy} onClick={() => open({ kind: "ask", ask: { title: t("Delete the result of {0}?", nameOf(s)), text: t("Only what Trivy wrote about it. You can look again at any moment."), action: t("Delete"), run: async () => { await api.trivyForget(id, s.key); await again(); } } })} />
            </div></td>
          </tr>
        );
      })}</tbody>
    </table>
  );
}

const verbs: Record<TrivyAction["kind"], string> = { install: "Installing Trivy", uninstall: "Removing Trivy", database: "Updating the list of vulnerabilities", scan: "Looking at {0}" };
function naming(a: TrivyAction): string {
  if (a.kind !== "scan") return t(verbs[a.kind]);
  const x = a.target;
  return t(verbs.scan, x.kind === "image" ? x.name : x.kind === "folder" ? x.path : x.kind === "system" ? t("the system") : t("what is running"));
}

function Machine({ id, k, open }: { id: string; k?: string; open: Open }) {
  const [ended, setEnded] = useState(0);
  const all = useRemote(() => api.trivyOverview(id), [id]);
  const { work, follow } = useWork(id, api.trivyWork, () => { setEnded((n) => n + 1); return all.again(); });
  const [dialog, show] = useState<"install" | "scan" | "accepted" | "work" | null>(null);
  const o = all.data;
  const busy = !!work?.running;
  const ready = !!o?.version && !o.stolen;
  const run: Run = async (a) => { follow(await api.trivyStart(id, a)); show("work"); };
  const again = (s: Scanned) => open({ kind: "ask", ask: { title: t("Look at {0} again?", nameOf(s)), text: t("It looks for the same things as the last time, and then says what changed."), action: t("Look again"), calm: true, run: () => run({ kind: "scan", target: targetOf(s), checks: checksOf(s) }) } });
  const old = !!o?.database && Date.now() - Date.parse(o.database) > 7 * 86_400_000;
  const remove = () => open({ kind: "ask", ask: { title: t("Remove Trivy?"), text: t("It also removes its repository, its key and its list of vulnerabilities, and leaves the disk free. The results that you have stay."), action: t("Remove"), run: () => run({ kind: "uninstall" }) } });
  const stoppable = busy && (work.action.kind === "scan" || work.action.kind === "database");
  return (
    <div className="body certbot">
      <Toolbar>
        {ready && !k && <Btn kind="solid" icon={ScanSearch} label={t("Look for problems")} disabled={busy || !o.root} onClick={() => show("scan")} />}
        {stoppable && <Btn icon={OctagonX} label={t("Stop")} onClick={() => api.trivyStop(id)} />}
        {o?.root && (ready || !!o.ignored.length) && <Btn icon={EyeOff} label={t("Accepted ({0})", o.ignored.length)} onClick={() => show("accepted")} />}
        {ready && !k && <Btn icon={RefreshCw} label={t("Update its list")} disabled={busy || !o.root} onClick={() => run({ kind: "database" })} />}
        {o?.ours && !k && <Btn icon={Trash2} label={t("Remove Trivy")} disabled={busy || !o.root} onClick={remove} />}
      </Toolbar>
      {all.error !== null && <Problem error={all.error} retry={all.again} />}
      {!k && (o || work) && <dl className="facts">
        {o && <>
          <div><dt>Trivy</dt><dd>{o.version ?? t("Not installed")}</dd></div>
          {ready && <div><dt>{t("List of vulnerabilities")}</dt><dd title={o.database ? dateTime(o.database) : undefined}>{o.database ? <span className={`st ${old ? "warn" : "ok"}`}><i />{relative(o.database)}</span> : !o.root || o.listed ? t("Unknown") : t("Not downloaded yet")}</dd></div>}
          <div><dt>{t("Free on the disk")}</dt><dd>{o.disk === null ? t("Unknown") : `${(o.disk / 1024).toFixed(1)} GB`}{o.cache ? ` (${t("the list takes {0} GB", (o.cache / 1024).toFixed(1))})` : ""}</dd></div>
        </>}
        <div className="now"><dt>{t("Operation")}</dt><dd>{work ? <button type="button" className="link" onClick={() => show("work")}>
          <span className={`st ${busy ? "run" : work.fault ? "bad" : "ok"}`}><i />{naming(work.action)}{busy ? "" : `, ${work.fault ? t("failed") : t("finished")}`}</span></button> : t("Nothing under way")}</dd></div>
      </dl>}
      {k && busy && <p className="note none"><button type="button" className="link" onClick={() => show("work")}><span className="st run"><i />{naming(work.action)}</span></button></p>}
      {o && !o.root && <Banner warn title={t("Trivy needs root here")} text={t("This needs root. Use that user for this server, or one with sudo without password and turn on sudo in its settings.")} />}
      {o && <Unsure title={t("It could not be known")} all={o.unread} />}
      {o?.stolen && <Banner title={t("This Trivy ({0}) was published by an attacker", o.version!)} text={t("It steals credentials, so ServerSave does not run it. Remove it with the packages of the system, and change the passwords and keys that this server had.")} />}
      {o?.foreign && <Banner warn title={t("There is a Trivy copied by hand in {0}", o.foreign)} text={t("ServerSave does not use it, because it cannot check who made it. Some copies that went around in 2026 stole credentials.")} />}
      {k ? <Result key={k} id={id} k={k} o={o} ended={ended} busy={busy} again={all.again} scan={again} /> : !o ? all.error === null && <Loading />
        : <>
          {!o.version && <Empty icon={ScanSearch} color="var(--violet)" title={t("Trivy is not installed on this server")}
            text={o.installer ? t("It is a free program that looks for known security holes, risky options and forgotten passwords in your images, the system or a project. It changes nothing.") : t("Its makers publish no package for {0}.", o.system || t("this system"))}>
            {o.installer && <Btn kind="solid" icon={Download} label={t("Install Trivy")} disabled={busy || !o.root} onClick={() => show("install")} />}
          </Empty>}
          {(!!o.version || !!o.scanned.length) && <Targets id={id} o={o} busy={busy} open={open} again={all.again} scan={again} ask={() => show("scan")} />}
        </>}
      {dialog === "install" && o && <InstallDialog o={o} close={() => show(null)} run={run} />}
      {dialog === "scan" && o && <ScanDialog o={o} close={() => show(null)} run={run} />}
      {dialog === "accepted" && o && <AcceptedDialog id={id} all={o.ignored} close={() => show(null)} done={async () => { setEnded((n) => n + 1); await all.again(); }} />}
      {dialog === "work" && work && <WorkDialog title={naming(work.action)} w={work} close={() => show(null)} />}
    </div>
  );
}

export function Trivy({ r, open }: { r: R; open: Open }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  return known ? <Machine key={r.id} id={r.id!} k={r.key} open={open} /> : <div className="body" />;
}
