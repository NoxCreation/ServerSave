import { Copy, Database, PackageCheck, RefreshCw, ServerCog, ShieldAlert, SquareTerminal, Undo2 } from "lucide-react";
import { useRef, useState } from "react";
import { api, type ContainerImage, type PackageChange, type Said, type UpdateAction, type UpdateScope, type UpdatesOverview } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Loading, matches, Problem, Seg } from "../components";
import { dateTime, relative, t } from "../i18n";
import { go, openTab, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";
import { groups, scopeOf, sorted } from "../updates";
import { say, useWork, WorkDialog } from "../work";

type R = Extract<Route, { view: "updates" }>;
type Run = (a: UpdateAction) => Promise<void>;

const kinds: Record<PackageChange["kind"], string> = { remove: "To remove", downgrade: "To an older version", install: "To install", upgrade: "To update", reinstall: "To install again" };
const automatic: Record<string, string> = { off: "Off", tells: "Only tells", installs: "On" };
const titles: Record<UpdateScope["of"], string> = { all: "Update everything", security: "Update only security", chosen: "Update the chosen ones" };

function PlanDialog({ id, scope, close, run }: { id: string; scope: UpdateScope; close: () => void; run: Run }) {
  const plan = useRemote(() => api.updatesPlan(id, scope), [id]);
  const p = plan.data;
  const none = !!p && !p.changes.length;
  return (
    <Dialog wide title={t(titles[scope.of])} close={close} action={t("Update")} danger={p?.changes.some((c) => c.kind === "remove")} disabled={!p || none || plan.loading}
      submit={() => run({ kind: "system", scope, seal: p!.seal })}>
      {plan.error !== null && <Problem error={plan.error} />}
      {!p && plan.error === null && <><p className="note">{t("The server rehearses it, without changing anything")}</p><Loading /></>}
      {none && <p className="note">{t("There is nothing to update")}</p>}
      {p && !none && <>
        <p className="note">{t("The server does it by itself. It goes on even if the connection drops or you close ServerSave, and it is not cut halfway.")}{p.download && ` ${t("It downloads {0}.", p.download)}`}</p>
        {!!p.warnings.length && <Banner warn title={t("Before going on")}><ul className="points">{p.warnings.map((w, i) => <li key={i}>{say(w)}</li>)}</ul></Banner>}
        {groups(p.changes).map(([kind, rows]) => (
          <details key={kind} open={kind !== "upgrade" || rows.length < 13}>
            <summary><span className={kind === "remove" || kind === "downgrade" ? "st bad" : ""}>{t(kinds[kind])} ({rows.length})</span></summary>
            <ul className="packages">{rows.map((c) => <li key={c.name + c.arch + c.from + c.to}><b>{c.name}</b><span>{[c.from, c.to].filter(Boolean).join(" → ")}</span></li>)}</ul>
          </details>
        ))}
        {!!p.left_out.length && <p className="note">{t("Left out because something they need is missing: {0}", p.left_out.join(", "))}</p>}
      </>}
    </Dialog>
  );
}

function ImageDialog({ id, c, close, run }: { id: string; c: ContainerImage; close: () => void; run: Run }) {
  const plan = useRemote(() => api.updatesImagePlan(id, c.name), [id, c.name]);
  const p = plan.data;
  return (
    <Dialog wide title={t("Update {0}?", c.name)} close={close} action={t("Update")} disabled={!p} submit={() => run({ kind: "container", name: c.name, seal: p!.seal })}>
      <p className="note">{t("It downloads the image, creates the container again in its own project and checks that it stays well. Its volumes are kept. It stops for a moment.")}</p>
      {plan.error !== null && <Problem error={plan.error} />}
      {!p && plan.error === null && <Loading />}
      {p && <>
        <dl className="facts flat">
          <div><dt>{t("Image")}</dt><dd className="sel">{p.image}</dd></div>
          <div><dt>{t("Project")}</dt><dd>{p.project}, {p.service}</dd></div>
          <div><dt>{t("Folder")}</dt><dd className="sel">{p.folder}</dd></div>
        </dl>
        {(p.database || p.changed !== false || !!p.others.length) && <Banner warn title={t("Before going on")}>
          {p.database && <Btn kind="line" icon={Database} label={t("Databases")} onClick={() => go({ view: "databases" })} />}
          <ul className="points">
            {p.database && <li>{t("It is a database ({0}). Make a copy first. If the new image is another major version, it is not used.", p.database)}</li>}
            {p.changed === null && <li>{t("It could not be known whether the files of its project changed since it was created. If they did, those changes are applied too.")}</li>}
            {p.changed && <li>{t("The files of its project changed since it was created. Those changes are applied too.")}</li>}
            {!!p.others.length && <li>{t("These containers of the same service change with it: {0}", p.others.join(", "))}</li>}
          </ul>
        </Banner>}
      </>}
    </Dialog>
  );
}

/** Why ServerSave does not know or does not do it, and how to do it by hand. */
function WhyDialog({ c, close }: { c: ContainerImage; close: () => void }) {
  const command = `docker pull ${c.image}`;
  return (
    <Dialog title={c.name} close={close}>
      {c.why && <p className="note">{say(c.why)}</p>}
      {c.detail && <pre className="code box">{c.detail}</pre>}
      {!c.updates && c.news !== "same" && c.news !== "fixed" && <>
        <p className="note">{t("This downloads its image. The container goes on with the old one until you create it again with the same options.")}</p>
        <div className="cap"><code className="sel">{command}</code>
          <Btn iconOnly icon={Copy} label={t("Copy")} onClick={async () => { await navigator.clipboard.writeText(command); toast("ok", t("Copied")); }} /></div>
      </>}
    </Dialog>
  );
}

function Restart({ id, why }: { id: string; why: string[] }) {
  const { hostinger, config } = useApp();
  const name = config.servers.find((s) => s.id === id)?.name ?? "";
  const how = hostinger ? t("Choose the moment and restart it from Hostinger, or with the command “reboot” in a terminal.") : t("Choose the moment and restart it with the command “reboot” in a terminal.");
  return (
    <Banner warn title={t("The server has to restart to use what was updated")} text={[why.slice(0, 6).join(", "), how].filter(Boolean).join("\n")}>
      {hostinger && <Btn kind="line" icon={ServerCog} label="Hostinger" onClick={() => go({ view: "hostinger" })} />}
      <Btn kind="line" icon={SquareTerminal} label={t("Terminal")} onClick={() => openTab(id, name, { kind: "shell" })} />
    </Banner>
  );
}

/** What could not be looked at, so that an empty place is not taken for good news. */
export function Unsure({ title, all }: { title: string; all: Said[] }) {
  if (!all.length) return null;
  return <Banner warn title={title}><ul className="points">{all.map((s, i) => <li key={i}>{say(s)}</li>)}</ul></Banner>;
}

function System({ id, o, busy, ask }: { id: string; o: UpdatesOverview; busy: boolean; ask: (s: UpdateScope) => void }) {
  const { query } = useUi();
  const [chosen, choose] = useState<Set<string>>(new Set());
  const shown = o.pending.filter((p) => matches(query, p.name));
  const urgent = o.pending.filter((p) => p.security).length;
  const some = scopeOf(o.pending, chosen);
  const able = o.root && !busy && !o.broken;
  const all = shown.length > 0 && shown.every((p) => chosen.has(p.name));
  useCount(shown.length);
  const flip = (name: string) => {
    const next = new Set(chosen);
    if (!next.delete(name)) next.add(name);
    choose(next);
  };
  return <>
    {o.broken && <Banner title={t("An earlier installation was left halfway")} text={`${t("To repair it, open a terminal and run: dpkg --configure -a, and then: apt-get -f install")}\n${o.broken}`} />}
    {o.holder && !busy && <Banner warn title={t("Another program is installing packages now ({0})", o.holder)} text={t("ServerSave waits for it to finish before changing anything.")} />}
    {o.problem && <Banner title={t("The server could not check its updates")} text={t(o.problem)} />}
    {o.reboot && <Restart id={id} why={o.because} />}
    <Unsure title={t("It could not be known")} all={o.unsure} />
    {!!o.stale.length && !o.reboot && <Banner warn title={t("These services still use the version before the update")} text={`${o.stale.join(", ")}\n${t("They change to the new one when they restart, or when the server does.")}`} />}
    {!o.manager && <Empty icon={PackageCheck} color="var(--green)" title={t("ServerSave does not update {0}", o.system || t("this system"))} text={t("It knows dnf 4 (AlmaLinux, Rocky, RHEL) and apt (Debian, Ubuntu).")} />}
    {o.manager && !o.pending.length && !o.problem && !o.holder && <Empty icon={PackageCheck} color="var(--green)" title={t("The system is up to date")} text={o.checked ? t("Last look at the repositories: {0}", dateTime(o.checked)) : undefined} />}
    {!!o.pending.length && <>
      <div className="updatebar">
        <Btn kind="solid" icon={PackageCheck} label={t("Update everything")} disabled={!able} onClick={() => ask({ of: "all" })} />
        {!!urgent && urgent < o.pending.length && <Btn kind="line" icon={ShieldAlert} label={t("Only security ({0})", urgent)} disabled={!able} onClick={() => ask({ of: "security" })} />}
        {some && <Btn kind="line" label={t("The chosen ones ({0})", some.packages.length)} disabled={!able} onClick={() => ask(some)} />}
        <span className="note">{t("You see exactly what changes before accepting")}</span>
      </div>
      {!shown.length ? <p className="note none">{t("Nothing matches “{0}”", query)}</p> : <table className="certs updates">
        <thead><tr><th style={{ width: 44 }}><input type="checkbox" aria-label={t("Choose all")} checked={all} onChange={() => choose(all ? new Set() : new Set(shown.map((p) => p.name)))} /></th>
          <th>{t("Package")}</th><th>{t("Now")}</th><th>{t("New version")}</th><th style={{ width: 130 }}>{t("Reason")}</th></tr></thead>
        <tbody>{shown.map((p) => (
          <tr key={`${p.name}.${p.arch}.${p.to}`} className="click" onClick={() => flip(p.name)}>
            <td><input type="checkbox" aria-label={p.name} checked={chosen.has(p.name)} onClick={(e) => e.stopPropagation()} onChange={() => flip(p.name)} /></td>
            <td title={p.arch}>{p.name}</td><td title={p.from}>{p.from}</td><td title={p.to}>{p.to}</td>
            <td>{p.security ? <span className="st bad"><i />{t("Security")}</span> : p.kept ? <span className="st" title={t("The system leaves it for later. Choose it to update it now.")}><i />{t("On hold")}</span> : t("Improvement")}</td>
          </tr>
        ))}</tbody>
      </table>}
    </>}
  </>;
}

const news = { newer: ["warn", "There is a newer one"], same: ["ok", "The newest"], fixed: ["", "Always the same"], unknown: ["", "Not known"], unasked: ["", "Not checked yet"] } as const;

/** `asks` goes up each time the user wants the registries asked, and `ended` when an operation ends. */
function Images({ id, o, asks, ended, busy, run, open }: { id: string; o: UpdatesOverview | null; asks: number; ended: number; busy: boolean; run: Run; open: Open }) {
  const { query } = useUi();
  const asked = useRef(0);
  const list = useRemote(() => {
    const now = asks > asked.current;
    asked.current = asks;
    return api.updatesImages(id, now);
  }, [id, asks, ended]);
  const [shown, show] = useState<{ c: ContainerImage; why: boolean } | null>(null);
  const rows = sorted(list.data?.containers ?? []).filter((c) => matches(query, c.name, c.image, c.project));
  useCount(list.data ? rows.length : null);
  const able = !!o?.root && !busy;
  const back = (c: ContainerImage) => open({ kind: "ask", ask: {
    title: t("Take {0} back to its previous image?", c.name), action: t("Go back"), calm: !c.database,
    text: [t("The container is created again with the image it had before {0}. It stops for a moment.", dateTime(c.previous!)), t("If the files of its project changed, those changes are applied too."), c.database && t("What the database wrote since then stays in its volume.")].filter(Boolean).join("\n"),
    run: () => run({ kind: "back", name: c.name, current: c.image_id, previous: c.previous_id }),
  } });
  return <>
    <p className="note none">{o?.engine.length ? t("Docker itself is updated with the packages of the system. It has something pending: {0}.", o.engine.join(", ")) : t("Docker itself is updated with the packages of the system.")}
      {" "}<button type="button" className="link" onClick={() => go({ view: "updates", id })}>{t("See the system")}</button></p>
    {list.error !== null && <Problem error={list.error} retry={list.again} />}
    {list.loading && !!list.data && asks > 0 && <p className="note none">{t("Asking the registries. It can take two minutes.")}</p>}
    {!!list.data?.unread && <Banner warn title={t("Containers that could not be read: {0}", list.data.unread)} text={t("They are not in this list.")} />}
    {!list.data && list.error === null && <Loading />}
    {list.data && (!rows.length ? <Empty icon={PackageCheck} color="var(--teal)" title={query ? t("Nothing matches “{0}”", query) : t("No containers")} /> : <table className="certs updates">
      <thead><tr><th>{t("Container")}</th><th>{t("Image")}</th><th>{t("State")}</th><th className="wide" style={{ width: 110 }}>{t("Made")}</th><th style={{ width: 150 }} /></tr></thead>
      <tbody>{rows.map((c) => {
        const [tone, word] = news[c.news];
        const can = c.updates && c.running && (c.news === "newer" || c.news === "unasked");
        return (
          <tr key={c.name}>
            <td title={c.name}><div className="two"><span>{c.name}</span><small>{c.project ? `${c.project}, ${c.service}` : t("Started by hand")}</small></div></td>
            <td title={c.image}><div className="two"><span>{c.image}</span>{c.database && <small>{t("Database")}: {c.database}</small>}</div></td>
            <td title={c.why ? say(c.why) : undefined}><div className="two"><span className={`st ${tone}`}><i />{t(word)}</span>{c.why && c.news === "unknown" && <small>{say(c.why)}</small>}</div></td>
            <td className="wide" title={c.made ? dateTime(c.made) : undefined}>{c.made ? relative(c.made) : ""}</td>
            <td><div className="rowactions">
              {c.previous && <Btn iconOnly icon={Undo2} label={t("Go back")} disabled={!able} onClick={() => back(c)} />}
              {can ? <Btn kind="line" label={t("Update")} disabled={!able} onClick={() => show({ c, why: false })} />
                : c.why && <Btn label={c.updates || c.news === "same" || c.news === "fixed" ? t("Why") : t("How to")} onClick={() => show({ c, why: true })} />}
            </div></td>
          </tr>
        );
      })}</tbody>
    </table>)}
    {shown && (shown.why ? <WhyDialog c={shown.c} close={() => show(null)} /> : <ImageDialog id={id} c={shown.c} close={() => show(null)} run={async (a) => { await run(a); show(null); }} />)}
  </>;
}

const verbs: Record<UpdateAction["kind"], string> = { system: "Updating the system", container: "Updating {0}", back: "Taking {0} back" };
const naming = (a: UpdateAction) => t(verbs[a.kind], "name" in a ? a.name : "");

function Machine({ id, tab, open }: { id: string; tab?: "docker"; open: Open }) {
  const fresh = useRef(false);
  const [asks, setAsks] = useState(0);
  const [ended, setEnded] = useState(0);
  const all = useRemote(() => {
    const now = fresh.current;
    fresh.current = false;
    return api.updatesOverview(id, now);
  }, [id]);
  const { work, follow } = useWork(id, api.updatesWork, () => { setEnded((n) => n + 1); return all.again(); });
  const [scope, ask] = useState<UpdateScope | null>(null);
  const [watching, watch] = useState(false);
  const o = all.data;
  const busy = !!work?.running;
  const urgent = o?.pending.filter((p) => p.security).length ?? 0;
  const run: Run = async (a) => { follow(await api.updatesStart(id, a)); ask(null); watch(true); };
  const check = async () => {
    if (tab) return setAsks((n) => n + 1);
    fresh.current = true;
    await all.again();
  };
  return (
    <div className="body certbot">
      <Toolbar>
        <Btn icon={RefreshCw} label={t("Check for updates")} disabled={busy} onClick={check} />
        <Seg value={tab ?? "system"} set={(v) => go(v === "docker" ? { view: "updates", id, tab: v } : { view: "updates", id })} options={[["system", t("System")], ["docker", "Docker"]]} />
      </Toolbar>
      {all.error !== null && <Problem error={all.error} retry={all.again} />}
      {(o || work) && <dl className="facts">
        {o && <>
          <div><dt>{t("System")}</dt><dd>{o.system || t("Unknown")}</dd></div>
          <div><dt>{t("Pending")}</dt><dd>{!o.pending.length && (!o.manager || o.holder || o.problem) ? t("Unknown") : <span className={`st ${urgent ? "bad" : o.pending.length ? "warn" : "ok"}`}><i />{urgent ? t("{0}, {1} of security", o.pending.length, urgent) : o.pending.length || t("None")}</span>}</dd></div>
          <div><dt>{t("Last update")}</dt><dd title={o.last ? dateTime(o.last) : undefined}>{o.last ? relative(o.last) : t("Unknown")}</dd></div>
          <div><dt>{t("Automatic update")}</dt><dd>{t(automatic[o.automatic] ?? "Unknown")}</dd></div>
        </>}
        <div className="now"><dt>{t("Operation")}</dt><dd>{work ? <button type="button" className="link" onClick={() => watch(true)}>
          <span className={`st ${busy ? "run" : work.fault ? "bad" : "ok"}`}><i />{naming(work.action)}{busy ? "" : `, ${work.fault ? t("failed") : t("finished")}`}</span></button> : t("Nothing under way")}</dd></div>
      </dl>}
      {o && !o.root && <Banner warn title={t("You can look, but updating needs root")} text={t("This needs root. Use that user for this server, or one with sudo without password and turn on sudo in its settings.")} />}
      {tab ? <Images id={id} o={o} asks={asks} ended={ended} busy={busy} run={run} open={open} />
        : o ? <System id={id} o={o} busy={busy} ask={ask} /> : all.error === null && <Loading />}
      {scope && <PlanDialog id={id} scope={scope} close={() => ask(null)} run={run} />}
      {watching && work && <WorkDialog title={naming(work.action)} w={work} close={() => watch(false)} />}
    </div>
  );
}

export function Updates({ r, open }: { r: R; open: Open }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  return known ? <Machine key={r.id} id={r.id!} tab={r.tab} open={open} /> : <div className="body" />;
}
