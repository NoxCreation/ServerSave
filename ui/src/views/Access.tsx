import { Ban, Check, Download, KeyRound, LockKeyhole, Plus, RefreshCw, ShieldCheck, SlidersHorizontal, Trash2, Undo2 } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { advice, clock, isPrivate, kind, lasted, portFault, seconds, units, type Unit } from "../access";
import { api, type Bans, type Jail, type SshAction, type SshChange, type SshKey, type SshKeys, type SshOverview, type SshUser, type SshWaiting } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg, Toggle } from "../components";
import { dateTime, every, number, plural, relative, t } from "../i18n";
import { toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";
import { useWork, WorkDialog } from "../work";

type R = Extract<Route, { view: "access" }>;
type Tab = "keys" | "visits" | "settings" | "bans";
type Run = (a: SshAction) => Promise<void>;

/** The reasons of the core are fixed sentences, and most of them are translated. */
const clear = (e: unknown) => (e && typeof e === "object" && "detail" in e ? { ...e, detail: t(String(e.detail)) } : e);
const told = async <T,>(work: Promise<T>) => { try { return await work; } catch (e) { throw clear(e); } };

const naming = (a: SshAction) => ({
  port: () => t("Changing the port of SSH to {0}", "to" in a ? a.to : ""), passwords: () => ("on" in a && a.on ? t("Turning passwords on") : t("Turning passwords off")), root: () => t("Changing how root enters"),
  confirm: () => t("Keeping the change"), undo: () => t("Undoing the change"), install: () => t("Installing fail2ban"), jail: () => t("Saving fail2ban"),
}[a.kind]());

const roots: [string, string][] = [["yes", "Any way"], ["prohibit-password", "Only with a key"], ["no", "Never"]];
const changed = (c: SshChange) => c.kind === "port" ? t("SSH listens on ports {0} and {1}", c.from, c.to) : c.kind === "passwords" ? (c.on ? t("Passwords are on") : t("Passwords are off"))
  : t("Root enters: {0}", t(roots.find(([v]) => v === c.value)?.[1] ?? c.value));

/** Seconds that are left of a change. When they end, it asks what the server did. */
function useLeft(w: SshWaiting | null | undefined, again: () => unknown) {
  const [left, setLeft] = useState(0);
  useEffect(() => {
    if (!w || w.stage === "undone" || w.stage === "stuck") return;
    const end = Date.now() + w.left * 1000;
    let last = Date.now();
    const look = () => {
      setLeft(Math.max(0, (end - Date.now()) / 1000));
      // Now and then also before, because another window can confirm it.
      if (Date.now() - last > (Date.now() > end || w.stage === "undoing" ? 4000 : 30000)) { last = Date.now(); void again(); }
    };
    look();
    const timer = setInterval(look, 1000);
    return () => clearInterval(timer);
  }, [w]);
  return left;
}

function Pending({ w, left, busy, confirm, undo, seen }: { w: SshWaiting; left: number; busy: boolean; confirm: () => void; undo: () => Promise<void>; seen: () => Promise<void> }) {
  if (w.stage === "undone") return (
    <Banner warn title={t("The server undid the last change, because nobody confirmed it in time")} text={`${w.at ? `${dateTime(w.at)}. ` : ""}${t("Everything is as it was before.")}`}>
      <Btn kind="line" icon={Check} label={t("Understood")} onClick={seen} />
    </Banner>
  );
  if (w.stage === "stuck") return <Banner title={t("The server could not put everything back. Look at SSH and the firewall now, and do not close the connections that are open.")} />;
  if (w.stage === "undoing" || left <= 0) return <Banner warn title={t("The time is over and the server is putting everything back…")} />;
  return (
    <Banner warn title={`${changed(w.change)}. ${t("Your confirmation is missing.")}`} text={t("In {0} the server undoes it by itself.", clock(left))}>
      <div className="answers2">
        <Btn kind="solid" icon={Check} label={w.change.kind === "port" ? t("Confirm and close port {0}", w.change.from) : t("Keep the change")} disabled={busy} onClick={confirm} />
        <Btn kind="line" icon={Undo2} label={t("Undo now")} disabled={busy} onClick={undo} />
      </div>
    </Banner>
  );
}

// ---------------------------------------------------------------- keys

function AddKey({ id, users, first, close, done }: { id: string; users: SshUser[]; first: string; close: () => void; done: () => Promise<unknown> }) {
  const [user, setUser] = useState(first);
  const [text, setText] = useState("");
  const [leak, setLeak] = useState(false);
  // It is taken away at once: a private key is not even kept in the field.
  const write = (v: string) => { const bad = isPrivate(v); setLeak(bad); setText(bad ? "" : v); };
  return (
    <Dialog wide title={t("Add a key")} close={close} action={t("Add")} disabled={!text.trim() || !user} submit={async () => {
      const kept = await told(api.sshKeyAdd(id, user, text));
      toast("ok", t("Key added"), kept.trim() && t("The previous version of the file is in {0}", kept.trim()));
      close();
      await done();
    }}>
      <Field label={t("Enters as")}><select value={user} onChange={(e) => setUser(e.target.value)}>{users.map((u) => <option key={u.name}>{u.name}</option>)}</select></Field>
      <Field label={t("Public key")} hint={t("One line that starts with ssh-ed25519 or ssh-rsa. It is in the file that ends in .pub")}>
        <textarea data-first className="code" rows={5} spellCheck={false} value={text} onChange={(e) => write(e.target.value)} />
      </Field>
      {leak && <Banner title={t("That was a private key, so the field was emptied")} text={t("It must never leave the computer of its owner. Paste the public one, from the file that ends in .pub.")} />}
      <p className="note">{t("Whoever has the private half of this key will be able to enter as {0}. If you do not know whose it is, do not add it.", user)}</p>
    </Dialog>
  );
}

function Marks({ k }: { k: SshKey }) {
  return <>
    {k.mine && <span className="tag" title={t("ServerSave enters this server with this key, so it cannot be revoked here")}>ServerSave</span>}
    {k.deploy && <span className="tag" title={k.deploy.repository}>{t("Automatic deploy")}</span>}
    {!!k.options.length && <span className="tag" title={k.options.join("\n")}>{t("Limited")}</span>}
  </>;
}

const revoking = (u: SshUser, k: SshKey, password: boolean) => [
  t("Whoever uses it can no longer enter as {0}. The sessions that are already open go on.", u.name),
  k.deploy && (k.deploy.repository ? t("The automatic deploy of {0} enters with this key, so it stops working.", k.deploy.repository) : t("An automatic deploy enters with this key, so it stops working.")),
  u.keys.length === 1 && !password && t("It is the only key of this user, and this server does not accept passwords: nobody will enter with that name."),
  `${kind(k.kind, k.bits)} ${k.comment}\n${k.print}`,
].filter(Boolean).join("\n\n");

function KeysTab({ id, round, open }: { id: string; round: number; open: Open }) {
  const { query } = useUi();
  const all = useRemote(() => api.sshKeys(id), [id, round]);
  const [adding, setAdding] = useState(false);
  const d: SshKeys | null = all.data;
  const { config } = useApp();
  const users = (d?.users ?? []).map((u) => ({ ...u, shown: u.keys.filter((k) => matches(query, u.name, k.comment, k.print, k.kind)) })).filter((u) => u.shown.length);
  useCount(d ? users.reduce((n, u) => n + u.shown.length, 0) : null);
  const revoke = (u: SshUser, k: SshKey) => open({ kind: "ask", ask: {
    title: t("Revoke this key?"), text: revoking(u, k, d!.password), action: t("Revoke"), run: async () => {
      await told(api.sshKeyRevoke(id, u.name, k.path, k.print));
      toast("ok", t("Key revoked"));
      await all.again();
    },
  } });
  const enter = config.servers.find((s) => s.id === id)?.user ?? "";
  return <>
    <Toolbar>{d && !!d.users.length && <Btn icon={Plus} label={t("Add key")} onClick={() => setAdding(true)} />}</Toolbar>
    {all.error !== null && <Problem error={clear(all.error)} retry={all.again} />}
    {!d && all.error === null && <Loading />}
    {d && <>
      {d.program && <Banner warn title={t("A program of the server also gives keys")} text={t("They are not in any file, so they are not on this list.")} />}
      {d.unsure && <Banner warn title={t("ServerSave could not know which key it uses itself, so none can be revoked")} />}
      {!users.length ? (query ? <p className="note none">{t("Nothing matches “{0}”", query)}</p> : <Empty icon={KeyRound} title={t("Nobody has a key on this server")} text={t("With a key you enter without a password, and it cannot be guessed.")} />)
        : <table className="certs accesskeys">
          <thead><tr><th>{t("Key")}</th><th>{t("Type")}</th><th>{t("Last use")}</th><th className="wide">{t("Fingerprint")}</th><th style={{ width: 110 }} /></tr></thead>
          {users.map((u) => <tbody key={u.name}>
            <tr className="who"><td colSpan={5}>{u.name}<span className="note">{[!u.shell && t("only for files, without a terminal"), !!u.odd && plural(u.odd, "1 line could not be read", "{0} lines could not be read")].filter(Boolean).join(", ")}</span></td></tr>
            {u.shown.map((k) => <tr key={k.path + k.print}>
              <td title={k.path}><div className="cell"><span>{k.comment || t("Without a name")}</span><Marks k={k} /></div></td>
              <td>{kind(k.kind, k.bits)}</td>
              <td title={k.last ? `${dateTime(k.last)}\n${k.from}` : undefined}>{k.last ? relative(k.last) : d.since ? t("Not since {0}", new Date(d.since).toLocaleDateString()) : t("Not known")}</td>
              <td className="wide sel" title={k.print}><span className="code">{k.print}</span></td>
              <td><div className="rowacts">{!k.mine && !d.unsure && <Btn icon={Trash2} label={t("Revoke")} onClick={() => revoke(u, k)} />}</div></td>
            </tr>)}
          </tbody>)}
        </table>}
      {adding && <AddKey id={id} users={d.users} first={d.users.find((u) => u.name === enter)?.name ?? d.users[0].name} close={() => setAdding(false)} done={all.again} />}
    </>}
  </>;
}

// ---------------------------------------------------------------- sign-ins

const methods: Record<string, string> = { publickey: "Key", password: "Password", "keyboard-interactive/pam": "Password" };

function Visits({ id, round }: { id: string; round: number }) {
  const { query } = useUi();
  const all = useRemote(() => api.sshVisits(id), [id, round]);
  const [some, setSome] = useState(50);
  const d = all.data;
  const signins = (d?.signins ?? []).filter((s) => matches(query, s.user, s.address));
  const attempts = (d?.attempts ?? []).filter((a) => matches(query, a.user, a.address));
  const inside = d?.signins.filter((s) => s.open).length ?? 0;
  useCount(d ? signins.length : null);
  return <>
    {all.error !== null && <Problem error={clear(all.error)} retry={all.again} />}
    {!d && all.error === null && <Loading />}
    {d && <>
      <dl className="facts">
        <div><dt>{t("Inside now")}</dt><dd>{number(inside)}</dd></div>
        <div><dt>{t("Failed attempts")}</dt><dd>{number(d.failed)}</dd></div>
        <div><dt>{t("Addresses that failed")}</dt><dd>{number(d.addresses)}</dd></div>
        <div><dt>{t("Known since")}</dt><dd>{d.since ? dateTime(d.since) : t("Unknown")}</dd></div>
        <div><dt>{t("Your address")}</dt><dd className="sel">{d.me || t("Unknown")}</dd></div>
      </dl>
      {!d.from && <Banner warn title={t("This server keeps no log of SSH")} text={t("Only the sessions with a terminal are shown, and the failed attempts are not known.")} />}
      <section><h2>{t("Who came in")}</h2>
        {!signins.length ? <p className="note none">{query ? t("Nothing matches “{0}”", query) : t("Nobody came in")}</p> : <table className="certs">
          <thead><tr><th>{t("User")}</th><th>{t("From")}</th><th>{t("When")}</th><th>{t("Time inside")}</th><th className="wide">{t("How")}</th></tr></thead>
          <tbody>{signins.slice(0, some).map((s, i) => <tr key={i}>
            <td><div className="cell"><span>{s.user}</span>{s.current ? <span className="tag">{t("This connection")}</span> : s.mine && <span className="tag" title={t("From the address of this computer")}>ServerSave</span>}</div></td>
            <td className="sel">{s.address || t("Unknown")}</td>
            <td title={dateTime(s.at)}>{relative(s.at)}</td>
            <td>{s.open ? <span className="st ok"><i />{t("Inside now")}</span> : s.until ? lasted(s.at, s.until) : t("Unknown")}</td>
            <td className="wide" title={s.key ?? undefined}>{t(methods[s.method] ?? (s.method || "Unknown"))}{s.key && <span className="note"> {s.key.slice(0, 18)}…</span>}</td>
          </tr>)}</tbody>
        </table>}
        {signins.length > some && <Btn label={t("Load more")} onClick={() => setSome(some + 200)} />}
      </section>
      {!!d.from && <section><h2>{t("Who tried and failed")}</h2>
        {!attempts.length ? <p className="note none">{query ? t("Nothing matches “{0}”", query) : t("Nobody failed")}</p> : <table className="certs">
          <thead><tr><th>{t("From")}</th><th>{t("Attempts")}</th><th>{t("Last one")}</th><th>{t("Last name tried")}</th></tr></thead>
          <tbody>{attempts.map((a) => <tr key={a.address}>
            <td className="sel"><div className="cell"><span>{a.address}</span>{a.mine && <span className="tag">{t("Your address")}</span>}</div></td>
            <td>{number(a.times)}</td><td title={a.last ? dateTime(a.last) : undefined}>{relative(a.last) || t("Unknown")}</td><td>{a.user}</td>
          </tr>)}</tbody>
        </table>}
        {d.addresses > d.attempts.length && <p className="note none">{t("The {0} addresses that tried most are shown", number(d.attempts.length))}</p>}
      </section>}
    </>}
  </>;
}

// ---------------------------------------------------------------- settings of sshd

const Steps = ({ all }: { all: ReactNode[] }) => <ol className="points">{all.map((x, i) => <li key={i}>{x}</li>)}</ol>;
const guarded = () => t("If you do not confirm in 10 minutes, the server puts everything back by itself, even if ServerSave is closed.");

function PortDialog({ o, close, run }: { o: SshOverview; close: () => void; run: Run }) {
  const [text, setText] = useState("");
  const fault = portFault(text, o.settings.ports);
  const port = text.trim() || t("new");
  return (
    <Dialog wide title={t("Change the port of SSH")} close={close} action={t("Open the new port")} disabled={!!fault} submit={() => run({ kind: "port", to: Number(text) })}>
      <Field label={t("New port")} hint={text && fault ? t(fault) : t("Between 1024 and 65535 it rarely clashes with another service. Now it is {0}.", o.port)}>
        <input type="text" inputMode="numeric" autoComplete="off" maxLength={5} value={text} onChange={(e) => setText(e.target.value)} />
      </Field>
      <Banner warn title={t("What ServerSave cannot change for you")}>
        <ul className="points">
          <li>{t("The firewall of your provider, such as the one in the panel of Hostinger. If you use one, open port {0} there before going on.", port)}</li>
          <li>{o.deploys.length ? t("GitHub keeps the old port for the automatic deploys of {0}. Afterwards you have to set them up again.", o.deploys.join(", ")) : t("Automatic deploys made by other means keep the old port in their own settings.")}</li>
          <li>{t("Other programs and computers that enter this server, such as FileZilla, will need the new port.")}</li>
        </ul>
      </Banner>
      <div><h3 className="how">{t("How it goes")}</h3><Steps all={[
        t("The new port opens in the firewall of the server and in SSH. The old one stays open."),
        t("ServerSave enters through the new one with another connection. If it cannot, everything goes back at once."),
        t("You confirm, and only then the old port closes. fail2ban and ServerSave get the new one."),
      ]} /></div>
      <p className="note">{guarded()}</p>
    </Dialog>
  );
}

function PasswordsDialog({ o, close, run }: { o: SshOverview; close: () => void; run: Run }) {
  const [sure, setSure] = useState(false);
  return (
    <Dialog wide title={t("Turn passwords off?")} close={close} action={t("Test and turn off")} danger disabled={o.password || !sure} submit={() => run({ kind: "passwords", on: false })}>
      {o.password ? <Banner title={t("ServerSave enters this server with a password, so it would be left out")} text={t("Add a key for {0} in the tab Keys, choose it in the settings of this server in ServerSave, and come back.", o.user)} /> : <>
        <p className="note">{t("Only who has a key on this server will be able to enter. Trying passwords will be useless.")}</p>
        <Banner warn title={t("Before going on")}>
          <ul className="points">
            <li>{t("Programs that enter with a password, such as FileZilla by SFTP, stop entering. They need a key.")}</li>
            <li>{t("Other people without a key are left out. Look at who has one in the tab Keys.")}</li>
          </ul>
        </Banner>
        <div><h3 className="how">{t("How it goes")}</h3><Steps all={[
          t("ServerSave enters with another connection that offers only its key. If it does not open, nothing changes."),
          t("The configuration is tested, applied and tried again. The connection that is open now stays open."),
          t("It stays only when you confirm."),
        ]} /></div>
        <p className="note">{guarded()}</p>
        <label className="check"><input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} />{t("Everyone who has to enter already has a key")}</label>
      </>}
    </Dialog>
  );
}

function RootDialog({ o, close, run }: { o: SshOverview; close: () => void; run: Run }) {
  const [value, setValue] = useState(o.settings.root === "yes" ? "prohibit-password" : o.settings.root);
  const mine = o.user === "root";
  const fault = mine && value === "no" ? t("ServerSave enters as root, so it would be left out. First change its user in the settings of this server.")
    : mine && o.password && value === "prohibit-password" ? t("ServerSave enters as root with a password, so it would be left out. First add a key in the tab Keys and choose it in the settings of this server.") : null;
  return (
    <Dialog title={t("How root enters")} close={close} action={t("Test and apply")} disabled={!!fault || value === o.settings.root} submit={() => run({ kind: "root", value })}>
      <Field label={t("Root enters")}><select value={value} onChange={(e) => setValue(e.target.value)}>
        {!roots.some(([v]) => v === value) && <option value={value}>{value}</option>}
        {roots.map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}
      </select></Field>
      {fault && <Banner title={fault} />}
      {value === "no" && !mine && <p className="note">{t("Make sure that another user can use sudo, or nobody will be able to manage the server.")}</p>}
      {value === "yes" && <p className="note">{t("With passwords on, anyone can try the one of root.")}</p>}
      <p className="note">{t("ServerSave applies it and enters again with another connection.")} {guarded()}</p>
    </Dialog>
  );
}

const labels = { ports: "Port", passwords: "Enter with a password", root: "Root enters", pubkey: "Enter with a key", tries: "Attempts" } as const;
function Settings({ o, busy, show, open, run }: { o: SshOverview; busy: boolean; show: (s: "port" | "passwords" | "root") => void; open: Open; run: Run }) {
  const s = o.settings;
  const passwords = s.password || s.interactive;
  const on = () => open({ kind: "ask", ask: { title: t("Turn passwords on?"), text: `${t("Anyone who knows the address of the server will be able to try passwords. Turn it on only if you need it, and for as long as you need it.")}\n\n${guarded()}`, action: t("Turn on"), run: () => run({ kind: "passwords", on: true }) } });
  const act = {
    ports: <Btn icon={SlidersHorizontal} label={t("Change")} disabled={busy} onClick={() => show("port")} />,
    passwords: <Btn icon={LockKeyhole} label={passwords ? t("Refuse them") : t("Accept them")} disabled={busy} onClick={passwords ? () => show("passwords") : on} />,
    root: <Btn icon={SlidersHorizontal} label={t("Change")} disabled={busy} onClick={() => show("root")} />,
    pubkey: null, tries: null,
  };
  if (s.error) return <Banner title={t("SSH does not accept its current configuration. Repair it before changing anything here.")} text={s.error} />;
  return <>
    <ul className="sshset">{advice(s).map((a) => <li key={a.id}>
      <div className="two"><b>{t(labels[a.id])}</b><span className={`st ${a.tone}`}><i />{a.id === "ports" || a.id === "tries" ? a.value : t(a.value)}</span></div>
      <p className="note">{t(a.about)}</p>
      <div>{act[a.id]}</div>
    </li>)}</ul>
    {s.methods && <Banner warn title={t("This server asks for several proofs at once")} text={s.methods} />}
    {!!s.apart.length && <details className="more"><summary>{t("Some users or addresses have other rules")}</summary><pre className="code box">{s.apart.join("\n")}</pre></details>}
    <p className="note none">{s.socket ? t("On this server systemd receives the connections of SSH, and ServerSave changes the port there too.") : t("These are the values in use, whichever file they are written in.")}</p>
  </>;
}

// ---------------------------------------------------------------- fail2ban

const packages = {
  dnf: "It will add the EPEL repository and install fail2ban with dnf.",
  rhel: "It will install the EPEL repository from dl.fedoraproject.org and fail2ban with dnf.",
  apt: "It will update the list of packages and install fail2ban with apt.",
};
const walls: Record<string, string> = { firewalld: "firewalld", ufw: "ufw", nftables: "nftables", iptables: "iptables" };

function InstallDialog({ b, close, run }: { b: Bans; close: () => void; run: Run }) {
  const [spare, setSpare] = useState(true);
  return (
    <Dialog title={t("Install fail2ban?")} close={close} action={t("Install")} submit={() => run({ kind: "install", spare })}>
      <p className="note">{t(packages[b.installer!])} {t("Then it starts watching SSH: 5 failed attempts in 10 minutes block an address for 1 hour, with {0}, the firewall of this server.", walls[b.wall] ?? b.wall)}</p>
      {b.me && <Toggle label={t("Never ban this computer")} hint={t("Its address now is {0}. If your provider changes it often, add the new one when it changes.", b.me)} on={spare} set={setSpare} />}
    </Dialog>
  );
}

const names: Record<Unit, string> = { seconds: "seconds", minutes: "minutes", hours: "hours", days: "days" };
function Time({ label, hint, value, set, ever }: { label: string; hint?: string; value: number; set: (v: number) => void; ever?: boolean }) {
  const start = units(value < 0 ? 3600 : value);
  const [n, setN] = useState(String(start.n));
  const [unit, setUnit] = useState<Unit | "ever">(value < 0 ? "ever" : start.unit);
  const put = (n: string, u: Unit | "ever") => { setN(n); setUnit(u); set(u === "ever" ? -1 : /^\d+$/.test(n) ? seconds(Number(n), u) : 0); };
  return (
    <Field label={label} hint={hint}><div className="row">
      {unit !== "ever" && <input type="number" min={1} required value={n} onChange={(e) => put(e.target.value, unit)} />}
      <select aria-label={t("Unit")} value={unit} onChange={(e) => put(n, e.target.value as Unit)}>
        {(Object.keys(names) as Unit[]).map((u) => <option key={u} value={u}>{t(names[u])}</option>)}
        {ever && <option value="ever">{t("for ever")}</option>}
      </select>
    </div></Field>
  );
}

function JailDialog({ b, close, run }: { b: Bans; close: () => void; run: Run }) {
  const [j, setJ] = useState<Jail>(b.jail);
  const [ignore, setIgnore] = useState(b.jail.ignore.filter((a) => !["127.0.0.1/8", "127.0.0.0/8", "::1"].includes(a)).join("\n"));
  const list = ignore.split(/[\s,]+/).filter(Boolean);
  const put = (p: Partial<Jail>) => setJ({ ...j, ...p });
  return (
    <Dialog wide title={t("Protection of SSH")} close={close} disabled={j.maxretry < 1 || j.findtime < 1 || j.bantime === 0} submit={() => run({ kind: "jail", jail: { ...j, ignore: list } })}>
      <Toggle label={t("Watch SSH")} hint={t("It blocks the addresses that fail too many times")} on={j.on} set={(on) => put({ on })} />
      <div className="row">
        <Field label={t("Failed attempts")} hint={t("With fewer than 3 a slip of yours is enough")}><input type="number" min={1} max={1000} required value={j.maxretry || ""} onChange={(e) => put({ maxretry: Number(e.target.value) })} /></Field>
        <Time label={t("Within")} value={j.findtime} set={(findtime) => put({ findtime })} />
        <Time label={t("Blocked for")} value={j.bantime} set={(bantime) => put({ bantime })} ever />
      </div>
      <Field label={t("Never banned")} hint={t("Addresses, networks or names, one per line. The server itself is always included.")}>
        <textarea className="code" rows={4} spellCheck={false} value={ignore} onChange={(e) => setIgnore(e.target.value)} />
      </Field>
      {b.me && !list.includes(b.me) && <Banner warn title={t("Your address, {0}, is not on the list", b.me)} text={t("A few wrong passwords from here would leave you out.")}>
        <Btn kind="line" icon={Plus} label={t("Add it")} onClick={() => setIgnore([...list, b.me].join("\n"))} /></Banner>}
      <p className="note">{t("It is tested before it is applied. If fail2ban does not accept it, the previous configuration comes back.")}</p>
    </Dialog>
  );
}

function BanDialog({ id, b, close, done }: { id: string; b: Bans; close: () => void; done: () => Promise<unknown> }) {
  const [address, setAddress] = useState("");
  const [jail, setJail] = useState(b.jails.find((j) => j.name === "sshd")?.name ?? b.jails[0].name);
  return (
    <Dialog title={t("Ban an address")} close={close} action={t("Ban")} danger disabled={!address.trim()} submit={async () => {
      await told(api.sshBan(id, jail, address.trim(), true));
      toast("ok", t("{0} is banned", address.trim()));
      close();
      await done();
    }}>
      <Field label={t("Address")}><input type="text" autoComplete="off" spellCheck={false} placeholder="203.0.113.7" value={address} onChange={(e) => setAddress(e.target.value)} /></Field>
      {b.jails.length > 1 && <Field label={t("Jail")} hint={t("Each one watches a service and has its own bans")}><select value={jail} onChange={(e) => setJail(e.target.value)}>{b.jails.map((j) => <option key={j.name}>{j.name}</option>)}</select></Field>}
      <p className="note">{t("It lasts as long as the bans of that jail. The address of ServerSave cannot be banned here.")}</p>
    </Dialog>
  );
}

function BansTab({ id, round, busy, run, open }: { id: string; round: number; busy: boolean; run: Run; open: Open }) {
  const { query } = useUi();
  const all = useRemote(() => api.sshBans(id), [id, round]);
  const [shown, show] = useState<"install" | "jail" | "ban" | null>(null);
  const b = all.data;
  const close = () => show(null);
  const start: Run = async (a) => { await told(run(a)); close(); };
  const banned = (b?.jails ?? []).flatMap((j) => j.banned.map((address) => ({ jail: j.name, address }))).filter((x) => matches(query, x.address, x.jail));
  useCount(b ? banned.length : null);
  const free = (x: { jail: string; address: string }) => open({ kind: "ask", ask: { title: t("Let {0} in again?", x.address), text: t("If it fails again it will be banned again."), action: t("Unban"), calm: true, run: async () => {
    await told(api.sshBan(id, x.jail, x.address, false));
    toast("ok", t("{0} can enter again", x.address));
    await all.again();
  } } });
  const time = (s: number) => (s < 0 ? t("for ever") : s % 60 ? `${number(s)} ${t("seconds")}` : every(s / 60));
  const here = b?.jail.ignore.includes(b.me);
  // Stopped it watches nothing, although it may be on for when it starts.
  const on = !!b?.running && b.jail.on;
  return <>
    <Toolbar>{b?.version && <>
      <Btn icon={SlidersHorizontal} label={t("Configure")} disabled={busy} onClick={() => show("jail")} />
      {!!b.jails.length && <Btn icon={Ban} label={t("Ban an address")} disabled={busy} onClick={() => show("ban")} />}
    </>}</Toolbar>
    {all.error !== null && <Problem error={clear(all.error)} retry={all.again} />}
    {!b && all.error === null && <Loading />}
    {b && !b.version && <Empty icon={ShieldCheck} color="var(--red)" title={t("fail2ban is not installed on this server")}
      text={b.installer ? t("It blocks by itself the addresses that try passwords again and again.") : t("ServerSave does not know how to install fail2ban on {0}", b.system || t("this system"))}>
      {b.installer && <Btn kind="solid" icon={Download} label={t("Install fail2ban")} disabled={busy} onClick={() => show("install")} />}
    </Empty>}
    {b?.version && <>
      <dl className="facts">
        <div><dt>fail2ban</dt><dd><span className={`st ${b.running ? "ok" : "bad"}`}><i />{b.running ? b.version : t("Stopped")}</span></dd></div>
        <div><dt>{t("Watches SSH")}</dt><dd><span className={`st ${on ? "ok" : "bad"}`}><i />{on ? t("Yes") : t("No")}</span></dd></div>
        <div><dt>{t("Bans after")}</dt><dd>{t("{0} failures in {1}", b.jail.maxretry, time(b.jail.findtime))}</dd></div>
        <div><dt>{t("Blocked for")}</dt><dd>{time(b.jail.bantime)}</dd></div>
        <div><dt>{t("Bans with")}</dt><dd>{walls[b.wall] ?? b.wall}</dd></div>
      </dl>
      {!on && <Banner warn title={t("fail2ban does not watch SSH")} text={t("Nothing stops who tries passwords again and again.")}><Btn kind="line" label={t("Turn it on")} disabled={busy} onClick={() => run({ kind: "jail", jail: { ...b.jail, on: true } })} /></Banner>}
      {b.apart && <Banner warn title={t("Its bans do not go through {0}, the firewall of this server", walls[b.wall] ?? b.wall)} text={t("It uses “{0}”, so what it blocks does not show in the firewall and may not work. Save the protection once and ServerSave puts the right one.", b.action)}>
        <Btn kind="line" label={t("Repair")} disabled={busy} onClick={() => show("jail")} /></Banner>}
      {on && b.me && !here && <Banner warn title={t("Your address, {0}, can be banned", b.me)} text={t("A few wrong passwords from here would leave you out.")}>
        <Btn kind="line" label={t("Never ban it")} disabled={busy} onClick={() => run({ kind: "jail", jail: { ...b.jail, ignore: [...b.jail.ignore, b.me] } })} /></Banner>}
      {!!b.jails.length && <section><h2>{t("What it watches")}</h2><table className="certs">
        <thead><tr><th>{t("Jail")}</th><th>{t("Banned now")}</th><th>{t("Banned in total")}</th><th>{t("Failed attempts")}</th></tr></thead>
        <tbody>{b.jails.map((j) => <tr key={j.name}><td>{j.name}</td><td>{number(j.now)}</td><td>{number(j.total)}</td><td>{number(j.failed)}</td></tr>)}</tbody>
      </table></section>}
      <section><h2>{t("Banned addresses")}</h2>
        {!banned.length ? <p className="note none">{query ? t("Nothing matches “{0}”", query) : t("No address is banned now")}</p> : <table className="certs">
          <thead><tr><th>{t("Address")}</th><th>{t("Jail")}</th><th style={{ width: 150 }} /></tr></thead>
          <tbody>{banned.slice(0, 500).map((x) => <tr key={x.jail + x.address}><td className="sel">{x.address}</td><td>{x.jail}</td><td><div className="rowacts"><Btn label={t("Unban")} disabled={busy} onClick={() => free(x)} /></div></td></tr>)}</tbody>
        </table>}
      </section>
    </>}
    {b && shown === "install" && <InstallDialog b={b} close={close} run={start} />}
    {b && shown === "jail" && <JailDialog b={b} close={close} run={start} />}
    {b && shown === "ban" && <BanDialog id={id} b={b} close={close} done={all.again} />}
  </>;
}

// ----------------------------------------------------------------

function Machine({ id, open }: { id: string; open: Open }) {
  const [tab, setTab] = useState<Tab>("keys");
  const [round, setRound] = useState(0);
  const all = useRemote(() => api.sshOverview(id), [id, round]);
  const { work, follow } = useWork(id, api.sshWork, () => setRound((n) => n + 1));
  const [shown, show] = useState<"work" | "port" | "passwords" | "root" | null>(null);
  const o = all.data;
  const w = o?.waiting ?? null;
  const left = useLeft(w, all.again);
  const busy = !!work?.running;
  // Nothing else can be changed meanwhile, and the server would refuse it.
  const held = busy || (!!w && w.stage !== "undone");
  const close = () => show(null);
  const run: Run = async (a) => { follow(await told(api.sshStart(id, a))); show("work"); };
  const confirm = () => {
    if (!w) return;
    if (w.change.kind !== "port") return void run({ kind: "confirm", token: w.token }).catch((e) => toast("error", t("err.remote"), String((e as { detail?: string }).detail ?? "")));
    const { from, to } = w.change;
    open({ kind: "ask", ask: { title: t("Close port {0}?", from), action: t("Close port {0}", from),
      text: t("From now on every program and person has to use port {0}. ServerSave enters through it before closing the other one and once more afterwards, and if it fails the server opens the other one again.", to),
      run: () => run({ kind: "confirm", token: w.token }) } });
  };
  const undo = () => run({ kind: "undo", token: w!.token });
  const pending = (seen?: boolean) => w && (seen || w.stage === "waiting") && <Pending w={w} left={left} busy={busy} confirm={confirm} undo={undo} seen={async () => { await told(api.sshSeen(id, w.token)); await all.again(); }} />;
  return (
    <div className="body certbot access">
      <Toolbar><Btn icon={RefreshCw} label={t("Refresh")} onClick={() => setRound(round + 1)} /></Toolbar>
      {all.error !== null && <Problem error={clear(all.error)} retry={all.again} />}
      {!o && all.error === null && <Loading />}
      {o && !o.root && <Empty icon={LockKeyhole} title={t("The access can only be seen as root")} text={t("This needs root. Use that user for this server, or one with sudo without password and turn on sudo in its settings.")} />}
      {o?.root && <>
        {pending(true)}
        <div className="picker">
          <Seg value={tab} set={setTab} options={[["keys", t("Keys")], ["visits", t("Sign-ins")], ["settings", t("Settings")], ["bans", "fail2ban"]]} />
          {work && <button type="button" className="link" onClick={() => show("work")}><span className={`st ${busy ? "run" : work.fault ? "bad" : "ok"}`}><i />{naming(work.action)}{busy ? "" : `, ${work.fault ? t("failed") : t("finished")}`}</span></button>}
        </div>
        {tab === "keys" && <KeysTab id={id} round={round} open={open} />}
        {tab === "visits" && <Visits id={id} round={round} />}
        {tab === "settings" && <Settings o={o} busy={held} show={show} open={open} run={run} />}
        {tab === "bans" && <BansTab id={id} round={round} busy={held} run={run} open={open} />}
        {shown === "port" && <PortDialog o={o} close={close} run={run} />}
        {shown === "passwords" && <PasswordsDialog o={o} close={close} run={run} />}
        {shown === "root" && <RootDialog o={o} close={close} run={run} />}
      </>}
      {shown === "work" && work && <WorkDialog title={naming(work.action)} w={work} close={close}>{!work.running && pending()}</WorkDialog>}
    </div>
  );
}

export function Access({ r, open }: { r: R; open: Open }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  return r.id && known ? <Machine key={r.id} id={r.id} open={open} /> : null;
}
