import { FileCog, Globe, Info, Lock, Play, Plus, RefreshCw, RotateCw, Save, Trash2, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, type NginxFile, type NginxOverview, type Probe } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg, Switch, Toggle } from "../components";
import { dateTime, t } from "../i18n";
import * as conf from "../nginx";
import { fail, go, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";

type R = Extract<Route, { view: "nginx" }>;
type SiteRoute = Extract<Route, { view: "site" }>;

const base = (path: string) => path.split("/").pop() ?? path;
const plainName = (n: string) => /^[a-z0-9_.-]+$/i.test(n) && n !== "_" && n !== "";

interface Summary { names: string[]; answers: string[]; tls: boolean; certificate: string; probe: Probe | null }
/** What a file serves, or null when it cannot be read here. */
function summary(f: NginxFile): Summary | null {
  const all = conf.parse(f.text);
  if (!all) return null;
  const servers = conf.servers(all);
  const names = [...new Set(servers.flatMap((s) => conf.find(s, "server_name")?.args.map((a) => a.text) ?? []))];
  const answers = servers.flatMap((s) => [conf.answer(s), ...conf.locations(s).map(conf.answer)]).filter((d) => d && d.name !== "return").map(conf.value);
  const moved = servers.map(conf.answer).filter((d) => d?.name === "return").map(conf.value);
  const places = servers.flatMap((s) => {
    const name = conf.find(s, "server_name")?.args.map((a) => a.text).find(plainName);
    return name ? conf.listens(s).filter((l) => !l.socket).map((l) => ({ name, port: l.port, tls: l.tls })) : [];
  });
  return {
    names, answers: [...new Set(answers.length ? answers : moved)], tls: servers.some((s) => conf.listens(s).some((l) => l.tls)),
    certificate: conf.value(servers.map((s) => conf.find(s, "ssl_certificate")).find(Boolean)),
    probe: places.find((p) => p.tls) ?? places[0] ?? null,
  };
}

const days = (until: string) => Math.floor((Date.parse(until) - Date.now()) / 86400000);

function Answer({ a }: { a: { status: number; trusted: boolean; error: string } }) {
  if (!a.status) return <span className="st bad" title={a.error}><i />{t("No answer")}</span>;
  if ([502, 503, 504].includes(a.status)) return <span className="st bad" title={t("nginx works, but the application behind it does not answer")}><i />{a.status}, {t("application down")}</span>;
  if (a.status >= 500) return <span className="st bad"><i />{a.status}</span>;
  if (!a.trusted) return <span className="st warn" title={a.error}><i />{a.status}, {t("certificate not valid")}</span>;
  return <span className={`st ${a.status < 400 ? "ok" : "warn"}`}><i />{a.status}</span>;
}

function NewSite({ r, o, close, done }: { r: R & { id: string }; o: NginxOverview; close: () => void; done: () => Promise<void> }) {
  const [n, setN] = useState<conf.NewSite>({ names: "", kind: "app", target: "", tls: "", sockets: true, size: "" });
  const put = (p: Partial<conf.NewSite>) => setN({ ...n, ...p });
  const target = {
    app: { label: t("Where the application listens"), ...(r.at ? { hint: t("As this container sees it: the name of the other container and its port, both in the same Docker network"), example: "http://app:3000" }
      : { hint: t("A port of this server, or an address such as http://10.0.0.5:3000"), example: "3000" }) },
    folder: { label: t("Folder with the files"), hint: "", example: "/var/www/site" },
    redirect: { label: t("Address to send visitors to"), hint: "", example: "https://example.com" },
  }[n.kind];
  const ready = n.names.trim() && n.target.trim();
  return (
    <Dialog wide title={t("New site")} close={close} action={t("Create and publish")} submit={async () => {
      const name = n.names.trim().split(/[\s,]+/)[0].replace(/^\*\./, "");
      const x = await api.nginxChange(r.id, r.at, { kind: "create", name, text: conf.site(n) });
      toast(x.valid && x.running ? "ok" : "error", x.valid && x.running ? t("{0} is published", name) : t("{0} was created, but nginx is not serving it", name), x.path);
      close();
      await done();
    }}>
      <Field label={t("Domains")} hint={t("Separated by spaces. They must already point to this server.")}><input type="text" required pattern="[A-Za-z0-9.\-_*, ]+" placeholder="app.example.com" value={n.names} onChange={(e) => put({ names: e.target.value })} /></Field>
      <Field label={t("What it shows")}>
        <Seg value={n.kind} set={(kind) => put({ kind, target: "" })} options={[["app", t("Application or container")], ["folder", t("Files in a folder")], ["redirect", t("Redirect")]]} />
      </Field>
      <Field label={target.label} hint={target.hint}><input type="text" required pattern={r.at && n.kind === "app" ? ".*[^0-9].*" : undefined} placeholder={target.example} value={n.target} onChange={(e) => put({ target: e.target.value })} /></Field>
      <Field label="HTTPS" hint={o.certificates.length ? undefined : t("There are no Let's Encrypt certificates on this server. Create the site first, then issue one in Certbot.")}>
        <select value={n.tls} onChange={(e) => put({ tls: e.target.value })}>
          <option value="">{t("Without HTTPS for now")}</option>
          {o.certificates.map((c) => <option key={c.path} value={c.path}>{c.path.split("/").at(-2)}</option>)}
        </select>
      </Field>
      {n.kind === "app" && <Toggle label={t("Allow WebSockets")} hint={t("For live updates, chats and similar")} on={n.sockets} set={(sockets) => put({ sockets })} />}
      {ready && <div><p className="note">{t("This is what will be written")}</p><pre className="code box">{conf.site(n)}</pre></div>}
    </Dialog>
  );
}

function Machine({ r, open }: { r: R & { id: string }; open: Open }) {
  const { query } = useUi();
  const [adding, setAdding] = useState(false);
  const boxes = useRemote(() => api.nginxContainers(r.id), [r.id]);
  const all = useRemote(() => api.nginxOverview(r.id, r.at), [r.id, r.at]);
  const o = all.data;
  const rows = (o?.files ?? []).map((f) => ({ f, s: summary(f) }));
  const probes = rows.filter((x) => x.f.enabled && x.f.kind !== "main" && x.s?.probe).map((x) => ({ path: x.f.path, probe: x.s!.probe! }));
  const answers = useRemote(async () => {
    if (!o?.running || !probes.length) return {};
    const found = await api.nginxProbe(r.id, r.at, probes.map((p) => p.probe));
    return Object.fromEntries(probes.map((p, i) => [p.path, found[i]]));
  }, [o]);
  const missing = (all.error as { code?: string } | null)?.code === "not_found";
  // nginx often lives in a container only.
  useEffect(() => { if (missing && r.at === undefined && boxes.data?.length) go({ ...r, at: boxes.data[0] }); }, [missing, boxes.data]);
  const shown = rows.filter(({ f, s }) => matches(query, f.path, ...(s?.names ?? []), ...(s?.answers ?? [])));
  useCount(o ? shown.length : null);

  const control = (what: "start" | "reload" | "restart") => async () => {
    try { await api.nginxControl(r.id, r.at, what); } finally { await all.again(); }
    toast("ok", t("nginx is running with the current configuration"));
  };
  const enter = (f: NginxFile) => go({ view: "site", id: r.id, at: r.at, path: f.path });
  const turn = async (f: NginxFile, on: boolean) => {
    try {
      const x = await api.nginxChange(r.id, r.at, { kind: "enable", path: f.path, on });
      toast("ok", on ? t("{0} is on", base(f.path)) : t("{0} is off", base(f.path)), x.reloaded ? "" : t("nginx did not reload"));
    } catch (e) { fail(e); }
    await all.again();
  };
  return (
    <div className="body">
      <Toolbar>
        {o && <>
          <Btn icon={Plus} label={t("New site")} onClick={() => setAdding(true)} />
          <Btn icon={RefreshCw} label={t("Check")} onClick={async () => { await all.again(); toast("ok", t("Checked")); }} />
          {o.running ? <>
            <Btn icon={FileCog} label={t("Reload")} onClick={control("reload")} />
            <Btn icon={RotateCw} label={t("Restart")} onClick={() => open({ kind: "ask", ask: { title: t("Restart nginx?"), text: t("The configuration is tested first. Every site is offline for a moment; to apply changes, reloading is enough and has no cut."), action: t("Restart"), run: control("restart") } })} />
          </> : <Btn icon={Play} label={t("Start")} onClick={control("start")} />}
        </>}
      </Toolbar>
      {!!boxes.data?.length && <div className="picker"><Seg value={r.at ?? ""} set={(at) => go({ ...r, at: at || undefined })} options={[["", t("On the server")], ...boxes.data.map((b): [string, string] => [b, b])]} /></div>}
      {missing ? <Empty icon={Globe} color="var(--green)" title={t("nginx was not found")} text={t("It is not installed here, or the user of this server cannot run it.")} />
        : all.error !== null && <Problem error={all.error} retry={all.again} />}
      {!o && all.error === null && <Loading />}
      {o && !missing && <>
        <dl className="facts">
          <div><dt>{t("Status")}</dt><dd><span className={`st ${o.running ? "ok" : "bad"}`}><i />{o.running ? t("Running") : t("Stopped")}</span></dd></div>
          <div><dt>{t("Configuration")}</dt><dd><span className={`st ${o.valid ? "ok" : "bad"}`}><i />{o.valid ? t("Correct") : t("With errors")}</span></dd></div>
          <div><dt>{t("Version")}</dt><dd>{o.version}</dd></div>
          <div><dt>{t("Folder")}</dt><dd className="sel">{o.root}</dd></div>
        </dl>
        {!o.valid && <Banner title={t("nginx does not accept the current configuration")} text={o.test}>
          {/permission denied/i.test(o.test) && <p className="note">{t("This user cannot read everything nginx needs. Turn on sudo in the server, or use root.")}</p>}
        </Banner>}
        {!shown.length ? <Empty icon={Globe} color="var(--green)" title={query ? t("Nothing matches “{0}”", query) : t("No sites yet")} /> : <table>
          <thead><tr><th>{t("Site")}</th><th>{t("Sends to")}</th><th>HTTPS</th><th>{t("Answer")}</th><th style={{ width: 70 }}>{t("On")}</th><th style={{ width: 60 }} /></tr></thead>
          <tbody>{shown.map(({ f, s }) => {
            const c = s?.certificate ? o.certificates.find((x) => x.path === s.certificate) : undefined;
            const left = c?.until ? days(c.until) : null;
            const a = answers.data?.[f.path];
            return (
              <tr key={f.path} className="click" tabIndex={0} onClick={() => enter(f)} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && enter(f)}>
                <td title={f.path}><div className="cell">{f.kind === "main" ? <FileCog size={17} color="var(--soft)" /> : <Globe size={17} color={f.enabled ? "var(--green)" : "var(--faint)"} />}
                  <span>{f.kind === "main" ? t("General configuration") : s?.names.filter((n) => n !== "_").join(", ") || base(f.path)}</span></div></td>
                <td title={s?.answers.join("\n")}>{s ? s.answers.join(", ") : <span className="note">{t("Only as text")}</span>}</td>
                <td>{s?.tls && <span className={`st ${left !== null && left < 0 ? "bad" : left !== null && left < 15 ? "warn" : ""}`} title={c?.until && dateTime(Date.parse(c.until))}><Lock size={14} />{left === null ? t("Yes") : left < 0 ? t("Expired") : t("{0} days", left)}</span>}</td>
                <td>{a ? <Answer a={a} /> : answers.error !== null && s?.probe ? <span className="note" title={String((answers.error as { detail?: string }).detail ?? "")}>{t("Not checked")}</span> : null}</td>
                <td>{f.kind === "site" && <Switch label={t("On")} on={f.enabled} set={(on) => void turn(f, on)} />}</td>
                <td><div className="rowacts">{f.kind === "site" && <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: {
                  title: t("Delete {0}?", base(f.path)), text: t("The site stops being served. A copy of the file is kept on the server."), action: t("Delete"),
                  run: async () => { const x = await api.nginxChange(r.id, r.at, { kind: "delete", path: f.path, seal: f.seal }); toast("ok", t("Deleted"), x.kept ? t("Previous version: {0}", x.kept) : ""); await all.again(); },
                } })} />}</div></td>
              </tr>
            );
          })}</tbody>
        </table>}
        {o.log && <details className="more"><summary>{t("Latest errors of nginx")}</summary><pre className="code box">{o.log}</pre></details>}
      </>}
      {adding && o && <NewSite r={r} o={o} close={() => setAdding(false)} done={all.again} />}
    </div>
  );
}

export function Nginx({ r, open }: { r: R; open: Open }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  if (!r.id || !known) return null;
  return <Machine key={r.id + (r.at ?? "")} r={{ ...r, id: r.id }} open={open} />;
}

/** Shows what is typed while it has the focus, and what the file says the rest of the time. */
function Value({ label, value, set, placeholder, optional }: { label: string; value: string; set: (v: string) => void; placeholder?: string; optional?: boolean }) {
  const [typed, setTyped] = useState<string | null>(null);
  return <input type="text" aria-label={label} placeholder={placeholder} value={typed ?? value} onFocus={() => setTyped(value)} onBlur={() => setTyped(null)}
    onChange={(e) => { setTyped(e.target.value); const v = e.target.value.trim(); if (v || optional) set(v); }} />;
}

const kinds: Record<string, string> = {
  proxy_pass: "Application", fastcgi_pass: "PHP", uwsgi_pass: "Application", grpc_pass: "Application", root: "Folder", alias: "Folder", return: "Fixed answer or redirect",
};

function Visual({ text, set, o }: { text: string; set: (s: string) => void; o: NginxOverview }) {
  const all = conf.parse(text);
  if (!all) return <Empty icon={FileCog} color="var(--faint)" title={t("This file can only be edited as text")} text={t("It has something that could not be read completely, such as an unclosed brace.")} />;
  const servers = conf.servers(all);
  if (!servers.length) return <Empty icon={FileCog} color="var(--faint)" title={t("There are no sites in this file")} text={t("Its general options are edited as text.")} />;
  return (
    <div className="body sites">
      {servers.map((s, i) => {
        const names = conf.find(s, "server_name");
        const main = conf.answer(s);
        const certificate = conf.find(s, "ssl_certificate");
        const key = conf.find(s, "ssl_certificate_key");
        const ports = conf.listens(s);
        const usable = o.certificates.filter((c) => c.path !== conf.value(certificate));
        const use = (path: string) => {
          const pem = path.replace(/fullchain\.pem$/, "privkey.pem");
          if (!certificate || !key) return set(conf.append(text, s, ["listen 443 ssl;", `ssl_certificate ${conf.quoted(path)};`, `ssl_certificate_key ${conf.quoted(pem)};`]));
          // The later one first, so that the position of the other stays right.
          const both = [{ d: certificate, v: path }, { d: key, v: pem }].sort((a, b) => b.d.from - a.d.from);
          set(both.reduce((x, { d, v }) => conf.setArgs(x, d, [v]), text));
        };
        return (
          <section className="site" key={i}>
            <header><h2>{conf.value(names) || t("Any domain")}</h2>{ports.map((p) => <span className="tag" key={`${p.port}${p.socket}`}>{p.tls && <Lock size={12} />}{p.socket ? "socket" : p.port}</span>)}</header>
            <div className="fields">
              <Field label={t("Domains")}><Value label={t("Domains")} value={conf.written(text, names)} set={(v) => set(conf.setValue(text, s, "server_name", v))} /></Field>
              {main && <Field label={t(kinds[main.name])}><Value label={t(kinds[main.name])} value={conf.written(text, main)} set={(v) => set(conf.setText(text, main, v))} /></Field>}
              <Field label={t("Largest upload")}><Value optional label={t("Largest upload")} placeholder={t("Default (1m)")} value={conf.written(text, conf.find(s, "client_max_body_size"))} set={(v) => set(conf.setValue(text, s, "client_max_body_size", v))} /></Field>
              {(certificate || o.certificates.length > 0) && <Field label={t("Certificate")}>
                <select value={conf.value(certificate)} onChange={(e) => e.target.value && use(e.target.value)}>
                  <option value={conf.value(certificate)}>{certificate ? conf.value(certificate).split("/").at(-2) ?? conf.value(certificate) : t("Without HTTPS")}</option>
                  {usable.map((c) => <option key={c.path} value={c.path}>{c.path.split("/").at(-2)}</option>)}
                </select>
              </Field>}
            </div>
            {conf.locations(s).map((l, j) => {
              const to = conf.answer(l);
              return (
                <div className="place" key={j}>
                  <Value label={t("Path")} value={conf.written(text, l)} set={(v) => set(conf.setText(text, l, v))} />
                  <span className="note">{to ? t(kinds[to.name]) : t("Other rules")}</span>
                  {to ? <Value label={t(kinds[to.name])} value={conf.written(text, to)} set={(v) => set(conf.setText(text, to, v))} /> : <span className="note">{l.children.map((c) => c.name).join(", ")}</span>}
                  <Btn iconOnly icon={Trash2} label={t("Remove path")} onClick={() => set(conf.remove(text, l))} />
                </div>
              );
            })}
            <Btn icon={Plus} label={t("Add path")} onClick={() => set(conf.append(text, s, ["", "location /new {", "    proxy_pass http://127.0.0.1:3000;", "    proxy_set_header Host $host;", "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;", "    proxy_set_header X-Forwarded-Proto $scheme;", "}"]))} />
          </section>
        );
      })}
    </div>
  );
}

interface Draft { text: string; original: string; seal: string; crlf: boolean }
/** Unsaved changes survive looking at something else, until ServerSave closes. */
const drafts = new Map<string, Draft>();
const drafted = (f: NginxFile): Draft => {
  const text = f.text.replaceAll("\r\n", "\n");
  return { text, original: text, seal: f.seal, crlf: text.includes("\n") && !/(^|[^\r])\n/.test(f.text) };
};

export function Site({ r, open }: { r: SiteRoute; open: Open }) {
  const key = [r.id, r.at ?? "", r.path].join(":");
  const [mode, setMode] = useState<"visual" | "text">("visual");
  const [draft, setDraft] = useState<Draft | null>(drafts.get(key) ?? null);
  const [refused, setRefused] = useState<unknown>(null);
  const [saved, setSaved] = useState(false);
  const all = useRemote(() => api.nginxOverview(r.id, r.at), [r.id, r.at]);
  const file = all.data?.files.find((f) => f.path === r.path);
  const latest = useRef(draft);
  latest.current = draft;
  useEffect(() => {
    if (!file) return;
    const fresh = drafted(file);
    const kept = drafts.get(key);
    if (!kept) return setDraft(fresh);
    // Written while the previous version was being saved: it continues from what is now on the server.
    if (kept.original === fresh.text && kept.seal !== fresh.seal) { const next = { ...kept, seal: fresh.seal }; drafts.set(key, next); setDraft(next); }
  }, [file]);
  const dirty = !!draft && draft.text !== draft.original;
  const edit = (text: string) => {
    const next = { ...draft!, text };
    if (text === next.original) drafts.delete(key); else drafts.set(key, next);
    setDraft(next);
  };
  const saving = useRef(false);
  const store = async () => {
    // Holding Ctrl+S repeats the key.
    if (saving.current || !draft) return;
    saving.current = true;
    setRefused(null);
    setSaved(false);
    try {
      const x = await api.nginxChange(r.id, r.at, { kind: "save", path: r.path, text: draft.crlf ? draft.text.replaceAll("\n", "\r\n") : draft.text, seal: draft.seal });
      const now = { ...latest.current!, original: draft.text };
      if (now.text === draft.text) drafts.delete(key); else drafts.set(key, now);
      setDraft(now);
      const note = x.kept ? t("Previous version: {0}", x.kept) : "";
      if (x.valid && (x.reloaded || !x.running)) toast("ok", x.reloaded ? t("Saved and applied") : t("Saved. nginx is stopped"), note);
      else { setSaved(true); setRefused({ code: "invalid", detail: x.test }); }
      await all.again();
    } catch (e) { setRefused(e); } finally { saving.current = false; }
  };
  const save = useRef(store);
  save.current = store;
  useEffect(() => {
    const press = (e: KeyboardEvent) => { if (e.ctrlKey && e.key.toLowerCase() === "s") { e.preventDefault(); void save.current(); } };
    window.addEventListener("keydown", press);
    return () => window.removeEventListener("keydown", press);
  }, []);
  return (
    <div className="page">
      <Toolbar>
        {dirty && <Btn icon={X} label={t("Discard")} onClick={() => { drafts.delete(key); setRefused(null); if (file) setDraft(drafted(file)); }} />}
        {draft && <Btn kind="solid" icon={Save} label={t("Save and apply")} disabled={!dirty} onClick={store} />}
        {file?.kind === "site" && <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: {
          title: t("Delete {0}?", base(r.path)), text: t("The site stops being served. A copy of the file is kept on the server."), action: t("Delete"),
          run: async () => { await api.nginxChange(r.id, r.at, { kind: "delete", path: r.path, seal: file.seal }); drafts.delete(key); go({ view: "nginx", id: r.id, at: r.at }); },
        } })} />}
      </Toolbar>
      <div className="logbar">
        <Seg value={mode} set={setMode} options={[["visual", t("Form")], ["text", t("Text")]]} />
        <span className="note sel">{r.path}</span>{dirty && <span className="unsaved">{t("Not saved")}</span>}
      </div>
      {refused !== null && <div className="logbar">{(refused as { code?: string }).code === "invalid"
        ? <Banner title={saved ? t("Saved, but nginx still does not accept the whole configuration") : t("nginx did not accept the change, so everything on the server stays as it was")} text={(refused as { detail: string }).detail} />
        : <Problem error={refused} />}</div>}
      {file && !file.enabled && <div className="logbar"><p className="note"><Info size={13} /> {t("This site is off, so nginx tests it only when you turn it on.")}</p></div>}
      {all.error !== null && <div className="logbar"><Problem error={all.error} retry={all.again} /></div>}
      {!draft && all.error === null && (all.data && !file ? <Empty icon={Globe} title={t("This file is no longer on the server")} /> : <Loading />)}
      {draft && all.data && (mode === "visual" ? <Visual text={draft.text} set={edit} o={all.data} />
        : <textarea className="code edit" spellCheck={false} wrap="off" aria-label={r.path} value={draft.text} onChange={(e) => edit(e.target.value)} />)}
    </div>
  );
}
