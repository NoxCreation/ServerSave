import { open as pick, save } from "@tauri-apps/plugin-dialog";
import {
  Archive, Download, FileText, Folder, Forward, HardDriveDownload, Inbox, KeyRound, Mail as MailIcon, MailOpen, Palette, Paperclip, Pencil, PenLine, Plus, Reply, ReplyAll, Send,
  ShieldAlert, Star, Trash2, X, type LucideIcon,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api, type AppError, type BillionMail, type MailAccount, type MailDraft, type MailFolder, type MailMessage, type MailPage, type MailPlace, type MailRole, type MailSummary, type Server, type Source,
} from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Field, Loading, Problem } from "../components";
import { bytes, dateTime, locale, t } from "../i18n";
import { domain, domains, full, guess, merge, page, person, recipients, reply, type Kind } from "../mail";
import { fail, go, refreshState, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";

type R = Extract<Route, { view: "mail" }>;

// ---------------------------------------------------------------- accounts

const LOCAL = "127.0.0.1";
const fresh = (p: Partial<MailAccount> = {}): MailAccount => ({
  id: crypto.randomUUID(), name: "", address: "", user: "", imap: { host: "", port: 993, security: "tls" }, smtp: { host: "", port: 465, security: "tls" }, server_id: null, certificate: null, ...p,
});
const through = (server: string, b: BillionMail): Partial<MailAccount> => ({
  server_id: server, imap: { host: LOCAL, port: b.imap_port ?? 993, security: "tls" }, smtp: { host: LOCAL, port: b.smtp_port ?? 465, security: "tls" },
});

function AccountDialog({ start, close }: { start: Partial<MailAccount>; close: () => void }) {
  const { config } = useApp();
  const old = config.mail.find((x) => x.id === start.id);
  const [a, setA] = useState<MailAccount>(() => old ?? fresh(start));
  const [password, setPassword] = useState("");
  const [print, setPrint] = useState<string | null>(null);
  const [touched, setTouched] = useState(!!old || !!start.server_id);
  const [error, setError] = useState<unknown>(null);
  const put = (p: Partial<MailAccount>) => setA((x) => ({ ...x, ...p }));
  const write = (address: string) => {
    const g = guess(address);
    put(touched ? { address } : { address, imap: { host: g.imap, port: 993, security: "tls" }, smtp: { host: g.smtp, port: g.smtpPort, security: g.smtpPort === 587 ? "starttls" : "tls" } });
  };
  const host = (what: "imap" | "smtp", p: Partial<MailAccount["imap"]>) => { setTouched(true); put({ [what]: { ...a[what], ...p }, certificate: null }); };
  const submit = async () => {
    setError(null);
    const next = { ...a, address: a.address.trim(), user: a.user.trim() || a.address.trim(), name: a.name.trim(), certificate: print ?? a.certificate };
    try {
      await api.mailSave(next, password || null);
    } catch (e) {
      const { code, detail } = e as AppError;
      if (code === "certificate" && detail !== print) return setPrint(detail);
      // Back to the form, where the data can be corrected.
      setPrint(null);
      return setError(e);
    }
    await refreshState();
    toast("ok", t("Connected to {0}", next.address));
    close();
    if (!old) go({ view: "mail", id: next.id });
  };
  if (print) return (
    <Dialog key="trust" title={t("Is this your mail server?")} close={close} submit={submit} action={t("Yes, trust it")}>
      <p className="note">{t("No known authority vouches for the certificate of {0}. That is normal in a server of your own, but it can also mean that someone is intercepting the connection. If you accept it, ServerSave will refuse any other.", a.imap.host)}</p>
      <div className="code finger">{print}</div>
    </Dialog>
  );
  const box = start.server_id && start.address && !old;
  return (
    <Dialog key="form" title={old ? t("Edit account") : t("Add mail account")} close={close} submit={submit} action={old ? t("Save") : t("Connect")}>
      <div className="row">
        <Field label={t("Mail address")}><input type="text" required autoFocus={!start.address} value={a.address} placeholder="ana@example.com" onChange={(e) => write(e.target.value)} /></Field>
        <Field label={t("Your name")}><input type="text" value={a.name} placeholder={t("What others see when you write")} onChange={(e) => put({ name: e.target.value })} /></Field>
      </div>
      <Field label={t("Password")} hint={t("Saved in the Windows Credential Manager. The assistant can never read your mail.")}>
        <input type="password" autoComplete="off" data-first={start.address && !old ? "" : undefined} required={!old} value={password} placeholder={old ? t("Saved. Type to replace it") : ""} onChange={(e) => setPassword(e.target.value)} />
      </Field>
      {/gmail\.|yahoo\.|icloud\.|@me\.com/i.test(a.address) && <p className="note">{t("This provider asks for an app password, which you create in the security page of your account. Your usual password does not work here.")}</p>}
      {!box && <>
        <Field label={t("How to reach it")}>
          <select value={a.server_id ?? ""} onChange={(e) => {
            const server_id = e.target.value || null;
            const g = guess(a.address);
            setTouched(!!server_id);
            put({ server_id, certificate: null, imap: { ...a.imap, host: server_id ? LOCAL : g.imap }, smtp: { ...a.smtp, host: server_id ? LOCAL : g.smtp } });
          }}><option value="">{t("Directly over the internet")}</option>{config.servers.map((s) => <option key={s.id} value={s.id}>{t("Through {0}", s.name)}</option>)}</select>
        </Field>
        {(["imap", "smtp"] as const).map((w) => (
          <div className="row" key={w}>
            <Field label={w === "imap" ? t("Incoming server (IMAP)") : t("Outgoing server (SMTP)")}><input type="text" required disabled={!!a.server_id} value={a[w].host} onChange={(e) => host(w, { host: e.target.value.trim() })} /></Field>
            <Field label={t("Port")} className="fit"><input type="number" required min={1} max={65535} value={a[w].port || ""} onChange={(e) => host(w, { port: Number(e.target.value) })} /></Field>
            <Field label={t("Encryption")} className="fit"><select value={a[w].security} onChange={(e) => host(w, { security: e.target.value as "tls" })}><option value="tls">TLS</option><option value="starttls">STARTTLS</option></select></Field>
          </div>
        ))}
        <Field label={t("User")}><input type="text" value={a.user} placeholder={a.address || t("The address itself")} onChange={(e) => put({ user: e.target.value })} /></Field>
      </>}
      {error !== null && <Problem error={error} />}
    </Dialog>
  );
}

/** What is not mail nor settings, and what cannot be copied while it is in use. */
const SKIP = ["postgresql-data", "redis-data", "postfix-data", ".git", "logs"];
/** Whole paths, because a mailbox can have any of those names. */
const skip = (folder: string) => SKIP.map((n) => `${folder.replace(/\/$/, "")}/${n}`);

function Installation({ server, add, only, found }: { server: Server; add: (p: Partial<MailAccount>) => void; only: string; found: (server: string, addresses: string[]) => void }) {
  const { config } = useApp();
  const { data: b, error, loading, again } = useRemote(() => api.billionMail(server.id), [server.id]);
  useEffect(() => { if (b) found(server.id, b.mailboxes.map((m) => m.address)); }, [b]);
  if (error !== null) return <Problem error={error} retry={again} />;
  if (!b) return loading ? <p className="note none">{t("Looking for BillionMail in {0}…", server.name)}</p> : null;
  const source = server.sources.find((s) => s.kind === "folder" && s.enabled && (b.folder === s.path || b.folder.startsWith(`${s.path}/`)) && !s.exclude.includes("vmail-data"));
  const saved = !!source && server.enabled && (!b.postgres || config.databases.some((d) => d.server_id === server.id && d.container === b.postgres));
  const keep = async () => {
    const mine: Source = { id: crypto.randomUUID(), name: "BillionMail", kind: "folder", path: b.folder, include: [], exclude: skip(b.folder), enabled: true };
    if (!source || !server.enabled) await api.saveServer({ ...server, enabled: true, sources: source ? server.sources : [...server.sources, mine] }, null);
    // Without the database there are messages but not the accounts that own them.
    const pg = b.postgres && (await api.findPostgres(server.id)).find((x) => x.container === b.postgres);
    if (pg && !config.databases.some((d) => d.server_id === server.id && d.container === pg.container)) {
      await api.saveDatabases([{ id: crypto.randomUUID(), name: "BillionMail", server_id: server.id, container: pg.container, host: pg.container, port: 5432, dbname: pg.dbname, user: pg.user, tls: "prefer", interval_min: null, enabled: true }], null);
    }
    await refreshState();
    await api.run({ kind: "files", id: server.id });
    toast("ok", t("The mailboxes are being copied"), t("From now on they are copied with the rest of {0}, only what changed.", server.name));
  };
  return (
    <section>
      <div className="section"><h2>{t("BillionMail in {0}", server.name)}</h2>
        <span className={`st ${b.running ? "ok" : "bad"}`}><i />{b.running ? t("Running") : t("Stopped")}</span>
        {saved ? <span className="st ok"><i />{t("All mailboxes are in the copies")}</span> : <Btn kind="solid" icon={HardDriveDownload} label={t("Back up all mailboxes")} onClick={keep} />}
      </div>
      {!b.imap_port && <Banner warn title={t("The mail server does not publish its IMAP port")} text={t("The mailboxes can be copied but not opened from here.")} />}
      {b.problem && <Banner warn title={t("The mailboxes could not be listed")} text={b.problem} />}
      {b.mailboxes.length > 0 && <table><tbody>{b.mailboxes.filter((m) => !only || domain(m.address) === only).map((m) => {
        const mine = config.mail.find((x) => x.address.toLowerCase() === m.address.toLowerCase());
        return (
          <tr key={m.address} className={mine ? "click" : ""} onClick={() => mine && go({ view: "mail", id: mine.id })}>
            <td><div className="cell"><Inbox size={17} color="var(--folder)" /><span>{m.address}</span></div></td>
            <td>{m.name !== m.address.split("@")[0] && m.name}</td>
            <td><span className={`st ${m.active ? "ok" : ""}`}><i />{m.active ? t("On") : t("Turned off")}</span></td>
            <td style={{ width: 150 }}><div className="rowacts" style={{ opacity: 1 }}>
              {mine ? <Btn icon={MailOpen} label={t("Open")} onClick={() => go({ view: "mail", id: mine.id })} />
                : <Btn icon={KeyRound} label={t("Sign in")} disabled={!b.imap_port || !m.active} onClick={() => add({ address: m.address, user: m.address, name: m.name, ...through(server.id, b) })} />}
            </div></td>
          </tr>
        );
      })}</tbody></table>}
    </section>
  );
}

/** The domain chosen in the list, while ServerSave is open. */
let picked = "";

function Accounts({ open }: { open: Open }) {
  const { config } = useApp();
  const [form, setForm] = useState<Partial<MailAccount> | null>(null);
  const [boxes, setBoxes] = useState<Record<string, string[]>>({});
  const found = useCallback((server: string, addresses: string[]) => setBoxes((x) => ({ ...x, [server]: addresses })), []);
  const all = domains([...config.mail.map((a) => a.address), ...Object.values(boxes).flat()]);
  const [chosen, setChosen] = useState(picked);
  // The domain chosen before can be gone.
  const only = all.some(([d]) => d === chosen) ? chosen : "";
  const mine = config.mail.filter((a) => !only || domain(a.address) === only);
  useCount(mine.length || null);
  return (
    <div className="body">
      <Toolbar><Btn icon={Plus} label={t("Add mail account")} onClick={() => setForm({})} /></Toolbar>
      {all.length > 1 && <label className="bydomain"><span>{t("Domain")}</span><select value={only} onChange={(e) => { picked = e.target.value; setChosen(picked); }}>
        <option value="">{t("All domains")}</option>{all.map(([d, n]) => <option key={d} value={d}>{d} ({n})</option>)}</select></label>}
      {!config.mail.length && <div className="starter"><MailIcon size={30} color="var(--folder)" /><div><h2>{t("Read and answer your mail from here")}</h2>
        <p className="note">{config.servers.length ? t("Sign in to one of the mailboxes found in your servers, or add an account of any provider.") : t("Add an account of any provider that offers IMAP and SMTP.")}</p></div>
        <Btn kind="solid" icon={Plus} label={t("Add mail account")} onClick={() => setForm({})} /></div>}
      {mine.length > 0 && <table>
        <thead><tr><th>{t("Account")}</th><th className="hide-s">{t("Name")}</th><th>{t("Server")}</th><th style={{ width: 90 }} /></tr></thead>
        <tbody>{mine.map((a) => (
          <tr key={a.id} className="click" tabIndex={0} onClick={() => go({ view: "mail", id: a.id })} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && go({ view: "mail", id: a.id })}>
            <td><div className="cell"><MailIcon size={18} color="var(--folder)" /><span>{a.address}</span></div></td>
            <td className="hide-s">{a.name}</td>
            <td>{a.server_id ? t("Through {0}", config.servers.find((s) => s.id === a.server_id)?.name ?? "") : a.imap.host}</td>
            <td><div className="rowacts">
              <Btn iconOnly icon={Pencil} label={t("Edit")} onClick={() => setForm(a)} />
              <Btn iconOnly icon={Trash2} label={t("Remove")} onClick={() => open({ kind: "ask", ask: { title: t("Remove {0}?", a.address), text: t("It is removed from this computer with its password. The mail stays on its server."), action: t("Remove"),
                run: async () => { await api.mailRemove(a.id); await refreshState(); } } })} />
            </div></td>
          </tr>
        ))}</tbody>
      </table>}
      {config.servers.map((s) => <Installation key={s.id} server={s} add={setForm} only={only} found={found} />)}
      {form && <AccountDialog start={form} close={() => setForm(null)} />}
    </div>
  );
}

// ---------------------------------------------------------------- writing

interface Writing extends MailDraft { key: string; title: string }
/** What was being written when its window closed. */
const kept: Record<string, Writing> = {};
const empty = (account: string): Writing => ({ key: account, title: t("New message"), to: [], cc: [], bcc: [], subject: "", text: "", attachments: [], original: null });

function Compose({ a, start, close, sent }: { a: MailAccount; start: Writing; close: () => void; sent: () => unknown }) {
  const old = kept[start.key];
  const first = old ?? start;
  const [w, setW] = useState(first);
  const [to, setTo] = useState(first.to.join(", "));
  const [cc, setCc] = useState(first.cc.join(", "));
  const [bcc, setBcc] = useState(first.bcc.join(", "));
  const [more, setMore] = useState(!!(first.cc.length || first.bcc.length));
  const [error, setError] = useState<unknown>(null);
  const area = useRef<HTMLTextAreaElement>(null);
  const now = (): Writing => ({ ...w, to: recipients(to), cc: recipients(cc), bcc: recipients(bcc) });
  const changed = () => JSON.stringify(now()) !== JSON.stringify({ ...start, to: recipients(start.to.join(", ")), cc: recipients(start.cc.join(", ")), bcc: [] });
  useEffect(() => {
    // An answer is written above the original.
    if (start.original) { area.current?.setSelectionRange(0, 0); area.current?.scrollTo(0, 0); }
  }, []);
  const leave = () => {
    if (changed()) { kept[start.key] = now(); toast("ok", t("Draft kept"), t("It comes back when you write again, until you close ServerSave.")); } else delete kept[start.key];
    close();
  };
  const discard = () => { delete kept[start.key]; close(); };
  const send = async () => {
    setError(null);
    const { key: _k, title: _t, ...draft } = now();
    if (!draft.to.length && !draft.cc.length && !draft.bcc.length) throw { code: "invalid", detail: t("Write at least one recipient") };
    const after = await api.mailSend(a.id, draft);
    delete kept[start.key];
    if (after) toast("error", t("Sent, but it could not be kept with the sent messages"), after.detail); else toast("ok", t("Sent"));
    close();
    void sent();
  };
  return (
    <Dialog wide title={w.title} close={leave} submit={send} action={t("Send")} lead={<>
      <Btn icon={Paperclip} label={t("Attach")} onClick={async () => {
        const files = await pick({ multiple: true });
        if (files) setW((x) => ({ ...x, attachments: [...new Set([...x.attachments, ...files])] }));
      }} />{(old || changed()) && <Btn icon={Trash2} label={t("Discard")} onClick={discard} />}</>}>
      <div className="row" style={{ alignItems: "flex-end" }}>
        <Field label={t("Recipients")}><input type="text" autoFocus value={to} placeholder="ana@example.com, luis@example.com" onChange={(e) => setTo(e.target.value)} /></Field>
        {!more && <Btn className="fixed" label={t("Copy to others")} onClick={() => setMore(true)} />}
      </div>
      {more && <div className="row">
        <Field label={t("Copy (Cc)")}><input type="text" value={cc} onChange={(e) => setCc(e.target.value)} /></Field>
        <Field label={t("Hidden copy (Bcc)")}><input type="text" value={bcc} onChange={(e) => setBcc(e.target.value)} /></Field>
      </div>}
      <Field label={t("Subject")}><input type="text" value={w.subject} onChange={(e) => setW({ ...w, subject: e.target.value })} /></Field>
      <textarea ref={area} data-first={start.original?.[0] === "answer" ? "" : undefined} rows={13} aria-label={t("Message")} value={w.text} onChange={(e) => setW({ ...w, text: e.target.value })} />
      {(w.attachments.length > 0 || w.original?.[0] === "forward") && <div className="files">
        {w.original?.[0] === "forward" && <span className="tag">{t("The files of the original go with it")}</span>}
        {w.attachments.map((f) => <span className="tag" key={f} title={f}><Paperclip size={13} />{f.split(/[\\/]/).pop()}
          <button type="button" aria-label={t("Remove")} onClick={() => setW({ ...w, attachments: w.attachments.filter((x) => x !== f) })}><X size={13} /></button></span>)}
      </div>}
      {error !== null && <Problem error={error} />}
    </Dialog>
  );
}

// ---------------------------------------------------------------- reading

const roles: Record<MailRole, [LucideIcon, string]> = {
  inbox: [Inbox, "Inbox"], drafts: [PenLine, "Drafts"], sent: [Send, "Sent mail"], archive: [Archive, "Archive"], junk: [ShieldAlert, "Junk"], trash: [Trash2, "Trash"], other: [Folder, ""],
};
const nameOf = (f: MailFolder) => (f.role === "other" ? f.name : t(roles[f.role][1]));

function when(date: string | null): string {
  if (!date) return "";
  const d = new Date(date), now = new Date();
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
  return d.toLocaleDateString(locale, d.getFullYear() === now.getFullYear() ? { day: "numeric", month: "short" } : { day: "2-digit", month: "2-digit", year: "2-digit" });
}

/** The message has no scripts, and its links are only opened after showing where they lead. */
function Html({ html, pictures, link }: { html: string; pictures: boolean; link: (url: string) => void }) {
  const doc = useMemo(() => page(html, pictures), [html, pictures]);
  return <iframe className="letter" title={t("Message")} sandbox="allow-same-origin" srcDoc={doc} onLoad={(e) => {
    const d = e.currentTarget.contentDocument;
    const go = (x: MouseEvent) => {
      const a = (x.target as Element | null)?.closest?.("a");
      if (!a) return;
      x.preventDefault();
      const url = a.getAttribute("href");
      if (url) link(url);
    };
    d?.addEventListener("click", go);
    d?.addEventListener("auxclick", go);
  }} />;
}

function Reader({ a, at, m, folders, act, write, open, close }: {
  a: MailAccount; at: MailPlace; m: MailSummary; folders: MailFolder[]; open: Open; close: () => void;
  act: (what: "read" | "unread" | "star" | "unstar" | "trash" | "erase" | { to: string }, m: MailSummary) => Promise<void>; write: (w: Writing) => void;
}) {
  const [pictures, setPictures] = useState(false);
  const [plain, setPlain] = useState(false);
  const { data, error, again } = useRemote<MailMessage>(() => api.mailMessage(a.id, at, m.uid, pictures), [a.id, at.folder, at.validity, m.uid, pictures]);
  const seen = !!data;
  useEffect(() => { if (seen && !m.read) void act("read", m).catch(() => {}); }, [seen]);
  const here = folders.find((f) => f.id === at.folder);
  const last = here?.role === "trash" || here?.role === "junk";
  const start = (kind: Kind) => {
    const date = data!.date ? dateTime(data!.date) : "";
    const said = kind === "forward"
      ? [t("Forwarded message"), `${t("Sender")}: ${data!.from.map(full).join(", ")}`, `${t("Date")}: ${date}`, `${t("Subject")}: ${data!.subject}`, `${t("Recipients")}: ${data!.to.map(full).join(", ")}`, ""].join("\n")
      : t("On {0}, {1} wrote:", date, data!.from.map(full).join(", "));
    write({ ...empty(a.id), ...reply(kind, a, data!, said), key: `${a.id}:${kind}:${at.folder}:${m.uid}`, title: kind === "forward" ? t("Forward it") : t("Answer it"), original: [kind === "forward" ? "forward" : "answer", at, m.uid] });
  };
  const link = (url: string) => {
    if (/^mailto:/i.test(url)) {
      const [to, rest] = url.slice(7).split("?");
      const q = new URLSearchParams(rest);
      let address = to;
      try { address = decodeURIComponent(to); } catch { /* As it came. */ }
      return write({ ...empty(a.id), key: `${a.id}:${address}`, to: recipients(address), subject: q.get("subject") ?? "", text: q.get("body") ?? "" });
    }
    open({ kind: "ask", ask: { title: t("Open this link?"), text: `${url}\n\n${t("Check that the address is the one you expect. It opens in your browser.")}`, action: t("Open"), calm: true, run: () => api.openLink(url) } });
  };
  const people = data && [["Recipients", data.to], ["Copy (Cc)", data.cc]] as const;
  return (
    <article className="reader">
      <header>
        <div className="tools">
          <Btn icon={Reply} label={t("Answer it")} disabled={!data} onClick={() => start("answer")} />
          {!!data && data.to.length + data.cc.length > 1 && <Btn iconOnly icon={ReplyAll} label={t("Answer everyone")} onClick={() => start("answer_all")} />}
          <Btn iconOnly icon={Forward} label={t("Forward it")} disabled={!data} onClick={() => start("forward")} />
          <span className="grow" />
          {!!data?.html && <Btn iconOnly icon={plain ? Palette : FileText} label={plain ? t("With format") : t("Only text")} onClick={() => setPlain(!plain)} />}
          <Btn iconOnly icon={Star} className={m.starred ? "starred" : ""} label={m.starred ? t("Remove the star") : t("Star")} onClick={() => act(m.starred ? "unstar" : "star", m)} />
          <Btn iconOnly icon={MailIcon} label={t("Mark as unread")} onClick={async () => { await act("unread", m); close(); }} />
          <select aria-label={t("Move to")} value="" onChange={(e) => void act({ to: e.target.value }, m).catch(fail)}>
            <option value="" disabled>{t("Move to")}</option>{folders.filter((f) => f.opens && f.id !== at.folder).map((f) => <option key={f.id} value={f.id}>{nameOf(f)}</option>)}
          </select>
          <Btn iconOnly icon={Trash2} label={last ? t("Delete forever") : t("Delete")} onClick={() => !last ? act("trash", m)
            : open({ kind: "ask", ask: { title: t("Delete forever?"), text: `${m.subject}\n\n${t("It cannot be recovered.")}`, action: t("Delete forever"), run: () => act("erase", m) } })} />
          <Btn iconOnly icon={X} label={t("Close")} onClick={close} />
        </div>
        <h2 className="sel">{m.subject || t("(no subject)")}</h2>
        <div className="who sel"><b>{m.from.map(person).join(", ")}</b> <span>{m.from.map((p) => p.name && p.address).filter(Boolean).join(", ")}</span><time>{(data?.date ?? m.date) && dateTime((data?.date ?? m.date)!)}</time></div>
        {people?.map(([k, l]) => l.length > 0 && <div className="who sel" key={k}><span>{t(k)}: {l.map(full).join(", ")}</span></div>)}
      </header>
      {error !== null && <div className="pad"><Problem error={error} retry={again} /></div>}
      {!data && error === null && <Loading />}
      {data && <>
        {data.attachments.length > 0 && <div className="files pad">{data.attachments.map((f) => (
          <Btn key={f.index} kind="line" icon={Download} label={`${f.name} (${bytes(f.size)})`} onClick={async () => {
            const into = await save({ defaultPath: f.name.replace(/[\\/:*?"<>|]/g, "_") });
            if (!into) return;
            await api.mailAttachment(a.id, at, m.uid, f.index, into);
            toast("ok", t("Saved"), into);
          }} />
        ))}</div>}
        {data.remote && !pictures && !plain && <div className="pad"><Banner warn title={t("Pictures from the internet are not shown")} text={t("Loading them tells the sender that you read the message and from where.")}><Btn kind="line" label={t("Show them")} onClick={() => setPictures(true)} /></Banner></div>}
        {data.html && !plain ? <Html html={data.html} pictures={pictures} link={link} /> : <div className="words sel">{data.text || t("This message has no text")}</div>}
      </>}
    </article>
  );
}

function Mailbox({ a, folder, open }: { a: MailAccount; folder?: string; open: Open }) {
  const { query } = useUi();
  const [words, setWords] = useState("");
  const [typed, setTyped] = useState("");
  const [from, setFrom] = useState("");
  useEffect(() => { const x = setTimeout(() => setWords(query.trim()), 450); return () => clearTimeout(x); }, [query]);
  useEffect(() => { const x = setTimeout(() => setFrom(typed.trim().replace(/^@+/, "").toLowerCase()), typed ? 450 : 0); return () => clearTimeout(x); }, [typed]);
  const all = useRemote(() => api.mailFolders(a.id), [a.id], 60000);
  const folders = all.data ?? [];
  const here = folders.find((f) => f.id === folder) ?? folders.find((f) => f.role === "inbox") ?? folders.find((f) => f.opens);
  const [list, setList] = useState<MailPage | null>(null);
  const [failed, setFailed] = useState<unknown>(null);
  const [chosen, setChosen] = useState<MailSummary | null>(null);
  const [writing, setWriting] = useState<Writing | null>(null);
  const out = here?.role === "sent" || here?.role === "drafts";
  const place = `${a.id}\n${here?.id ?? ""}\n${words}\n${from}`;
  const current = useRef(place);
  current.current = place;
  const id = here?.id;
  const { reload } = useUi();
  const load = useCallback(async (skip = 0) => {
    if (!id) return;
    try {
      const p = await api.mailMessages(a.id, id, { words, domain: from, sent: out }, skip);
      if (current.current !== place) return;
      setFailed(null);
      setList((o) => skip && o?.validity === p.validity ? { ...p, messages: [...o.messages, ...p.messages.filter((m) => !o.messages.some((x) => x.uid === m.uid))] } : merge(o, p));
    } catch (e) { if (current.current === place) setFailed(e); }
  }, [place]);
  useEffect(() => { setList(null); setChosen(null); setFailed(null); }, [place]);
  // Those seen in this folder, also after choosing one of them.
  const seen = useRef<{ id?: string; all: Set<string> }>({ all: new Set() });
  if (seen.current.id !== id) seen.current = { id, all: new Set() };
  for (const m of list?.messages ?? []) for (const p of out ? [...m.to] : m.from) seen.current.all.add(p.address.toLowerCase());
  useEffect(() => { setTyped(""); setFrom(""); }, [id]);
  // With other numbers, the message that is open could be another one.
  useEffect(() => setChosen(null), [list?.validity]);
  // The folders are read every minute, and so is the list, without losing what was loaded.
  useEffect(() => void load(), [load, reload, all.data]);
  const at: MailPlace = { folder: id ?? "", validity: list?.validity ?? 0 };
  const patch = (uid: number, p: Partial<MailSummary> | null) => {
    setList((l) => l && { ...l, total: l.total - (p ? 0 : 1), messages: p ? l.messages.map((m) => (m.uid === uid ? { ...m, ...p } : m)) : l.messages.filter((m) => m.uid !== uid) });
    setChosen((c) => (c?.uid !== uid ? c : p ? { ...c, ...p } : null));
  };
  const act: Parameters<typeof Reader>[0]["act"] = async (what, m) => {
    if (what === "read" || what === "unread") { await api.mailMark(a.id, at, [m.uid], "read", what === "read"); patch(m.uid, { read: what === "read" }); }
    else if (what === "star" || what === "unstar") return api.mailMark(a.id, at, [m.uid], "starred", what === "star").then(() => patch(m.uid, { starred: what === "star" }));
    else {
      if (typeof what === "object") await api.mailMove(a.id, at, [m.uid], what.to); else await api.mailDelete(a.id, at, [m.uid], what === "erase");
      patch(m.uid, null);
      toast("ok", typeof what === "object" ? t("Moved") : what === "erase" ? t("Deleted") : t("In the trash"));
    }
    void all.again();
  };
  useCount(list ? list.total : null);
  if (all.error !== null && !all.data) return <div className="body"><Problem error={all.error} retry={all.again} /><Btn kind="line" icon={Pencil} label={t("Review the account")} onClick={() => go({ view: "mail" })} /></div>;
  if (!all.data) return <Loading />;
  const pickFolder = (f: string) => go({ view: "mail", id: a.id, folder: f });
  return (
    <div className={`post ${chosen ? "reading" : ""}`}>
      <Toolbar><Btn icon={PenLine} label={kept[a.id] ? t("Continue the draft") : t("New message")} onClick={() => setWriting(empty(a.id))} /></Toolbar>
      <nav className="folders" aria-label={t("Folders")}>
        {folders.map((f) => {
          const Icon = roles[f.role][0];
          return <button key={f.id} disabled={!f.opens} className={f.id === id ? "on" : ""} aria-current={f.id === id ? "true" : undefined} style={f.depth ? { paddingLeft: 10 + f.depth * 14 } : undefined} onClick={() => pickFolder(f.id)}>
            <Icon size={16} /><span title={nameOf(f)}>{nameOf(f)}</span>{f.unread > 0 && <b>{f.unread}</b>}</button>;
        })}
      </nav>
      <section className="inbox">
        <select className="narrow" aria-label={t("Folders")} value={id} onChange={(e) => pickFolder(e.target.value)}>{folders.filter((f) => f.opens).map((f) => <option key={f.id} value={f.id}>{nameOf(f)}{f.unread ? ` (${f.unread})` : ""}</option>)}</select>
        <div className="bydomain"><input type="text" list="domains" value={typed} aria-label={out ? t("Domain of the recipient") : t("Domain of the sender")} placeholder={out ? t("Domain of the recipient") : t("Domain of the sender")} spellCheck={false} onChange={(e) => setTyped(e.target.value)} />
          <datalist id="domains">{domains([...seen.current.all]).map(([d]) => <option key={d} value={d} />)}</datalist></div>
        {failed !== null && <Problem error={failed} retry={() => load()} />}
        {!list && failed === null && <Loading />}
        {list?.messages.map((m) => (
          <button key={m.uid} className={`mail ${m.read ? "" : "new"} ${chosen?.uid === m.uid ? "on" : ""}`} onClick={() => setChosen(m)}>
            <span className="from">{(out ? m.to : m.from).map(person).join(", ") || t("(nobody)")}</span><time>{when(m.date)}</time>
            <span className="about">{m.subject || t("(no subject)")}</span>
            <span className="signs">{m.answered && <Reply size={13} aria-label={t("Answered")} />}{m.attached && <Paperclip size={13} aria-label={t("With files")} />}{m.starred && <Star size={13} className="starred" aria-label={t("Starred")} />}</span>
          </button>
        ))}
        {list && !list.messages.length && <Empty icon={words || from ? FileText : MailOpen} title={words || from ? t("Nothing matches “{0}”", [words, from && `@${from}`].filter(Boolean).join(" ")) : t("There is nothing here")} />}
        {list && list.messages.length < list.total && list.messages.length > 0 && <Btn kind="line" className="older" label={t("Older messages")} onClick={() => load(list.messages.length)} />}
      </section>
      {chosen ? <Reader key={`${place}${at.validity}:${chosen.uid}`} a={a} at={at} m={chosen} folders={folders} act={act} write={setWriting} open={open} close={() => setChosen(null)} />
        : <div className="reader none"><Empty icon={MailOpen} title={t("Choose a message")} /></div>}
      {writing && <Compose key={writing.key} a={a} start={writing} close={() => setWriting(null)} sent={async () => { await all.again(); }} />}
    </div>
  );
}

export function Mail({ r, open }: { r: R; open: Open }) {
  const a = useApp().config.mail.find((x) => x.id === r.id);
  return a ? <Mailbox key={a.id} a={a} folder={r.folder} open={open} /> : <Accounts open={open} />;
}
