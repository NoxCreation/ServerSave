import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open as choose } from "@tauri-apps/plugin-dialog";
import { AppWindow, Download, FilePlus, FileText, FolderClosed, FolderPlus, FolderUp, KeyRound, Link2, Pencil, Save, SquareTerminal, Trash2, Upload, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, type Moved, type RemoteEntry } from "../api";
import type { Open } from "../App";
import { Btn, Dialog, Empty, Field, Loading, matches, Problem } from "../components";
import { forget, remember } from "../explorer";
import { bytes, dateTime, t } from "../i18n";
import { fail, go, openConsole, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";

type R = Extract<Route, { view: "remote" }>;

const inside = (folder: string, name: string) => `${folder === "/" ? "" : folder}/${name}`;
const base = (path: string) => path.split(/[\\/]/).filter(Boolean).pop() ?? path;
const rights = (mode: number) => [6, 3, 0].map((s) => ["r", "w", "x"].map((c, i) => ((mode >> s) & (4 >> i) ? c : "-")).join("")).join("");

interface Draft { text: string; original: string; seal: string; crlf: boolean; locked: boolean }
/** Unsaved changes survive looking at something else, until ServerSave closes. */
const drafts = new Map<string, Draft>();
const moving = new Set<string>();
/** What closing this window would lose, and how to stop what is moving. */
export const unfinished = () => ({ unsaved: drafts.size > 0, moving: moving.size > 0, stop: () => Promise.all([...moving].map(api.remoteCancel)) });

function Editor({ server, path, entry, saved }: { server: string; path: string; entry: RemoteEntry; saved: () => Promise<void> }) {
  const key = `${server}:${path}`;
  const [draft, setDraft] = useState<Draft | null>(drafts.get(key) ?? null);
  const [state, setState] = useState<"loading" | "ready" | "binary">(draft ? "ready" : "loading");
  const [error, setError] = useState<unknown>(null);
  const load = async () => {
    setError(null);
    try {
      const r = await api.remoteRead(server, path);
      drafts.delete(key);
      if (r.text === null) return setState("binary");
      // A text box only knows "\n". The original line ends are put back when saving, and mixed ones cannot be.
      const text = r.text.replaceAll("\r\n", "\n");
      const crlf = r.text.includes("\r\n");
      setDraft({ text, original: text, seal: r.seal, crlf, locked: (crlf ? text.replaceAll("\n", "\r\n") : text) !== r.text || text.includes("\r") });
      setState("ready");
    } catch (e) { setError(e); }
  };
  useEffect(() => { if (!draft) void load(); }, []);
  const dirty = !!draft && draft.text !== draft.original;
  const edit = (text: string) => {
    const next = { ...draft!, text };
    if (text === next.original) drafts.delete(key); else drafts.set(key, next);
    setDraft(next);
  };
  const storing = useRef(false);
  const store = async () => {
    // Holding Ctrl+S repeats the key.
    if (storing.current) return;
    storing.current = true;
    try { await send(draft!); } finally { storing.current = false; }
  };
  const send = async (d: Draft) => {
    const r = await api.remoteSave(server, path, d.crlf ? d.text.replaceAll("\n", "\r\n") : d.text, d.seal);
    // What was typed while it was being saved is still unsaved.
    const typed = drafts.get(key)?.text ?? d.original;
    const next = { ...d, text: typed, original: d.text, seal: r.seal };
    if (typed === d.text) drafts.delete(key); else drafts.set(key, next);
    setDraft(next);
    const copy = r.text?.match(/^Previous version: (.*)$/m)?.[1];
    toast("ok", t("Saved"), copy && t("Previous version: {0}", copy));
    await saved();
  };
  return (
    <>
      <header>
        <div title={path}>{entry.name}{dirty && <span className="unsaved">{t("Not saved")}</span>}<p className="note">{bytes(entry.size)}, {rights(entry.mode)}, {dateTime(entry.mtime * 1000)}</p></div>
        {dirty && <Btn icon={X} label={t("Discard")} onClick={() => { drafts.delete(key); return load(); }} />}
        {draft && !draft.locked && <Btn kind="solid" icon={Save} label={t("Save")} disabled={!dirty} onClick={store} />}
      </header>
      {error !== null ? <Problem error={error} retry={load} /> : state === "loading" ? <Loading />
        : state === "binary" ? <Empty icon={FileText} color="var(--faint)" title={t("This file is not text or is too large to show")} />
        : <>
          {draft!.locked && <p className="note" style={{ padding: "8px 18px 0" }}>{t("This file mixes two kinds of line ends, so here it can only be read")}</p>}
          <textarea className="code edit" spellCheck={false} wrap="off" aria-label={path} readOnly={draft!.locked} value={draft!.text} onChange={(e) => edit(e.target.value)}
            onKeyDown={(e) => { if (e.ctrlKey && e.key.toLowerCase() === "s") { e.preventDefault(); if (dirty) void store().catch(fail); } }} />
        </>}
    </>
  );
}

type Form = { kind: "folder" | "file" } | { kind: "rename" | "rights"; entry: RemoteEntry };

function NameForm({ server, path, form, close, done }: { server: string; path: string; form: Form; close: () => void; done: (name: string) => Promise<void> }) {
  const [value, setValue] = useState(form.kind === "rename" ? form.entry.name : form.kind === "rights" ? form.entry.mode.toString(8).padStart(3, "0") : "");
  const title = { folder: t("New folder"), file: t("New file"), rename: t("Rename"), rights: t("Permissions") }[form.kind];
  return (
    <Dialog title={"entry" in form ? `${title}: ${form.entry.name}` : title} close={close} action={"entry" in form ? t("Save") : t("Create")} submit={async () => {
      const name = value.trim();
      const target = inside(path, name);
      if (form.kind === "folder") await api.remoteCreateFolder(server, target);
      else if (form.kind === "file") await api.remoteSave(server, target, "", null);
      else if (form.kind === "rename") {
        if (name !== form.entry.name) {
          const from = inside(path, form.entry.name);
          await api.remoteRename(server, from, target);
          const draft = drafts.get(`${server}:${from}`);
          if (draft) { drafts.delete(`${server}:${from}`); drafts.set(`${server}:${target}`, draft); }
        }
      }
      else if ("entry" in form) await api.remotePermissions(server, inside(path, form.entry.name), parseInt(name, 8));
      await done(name);
      close();
    }}>
      {form.kind === "rights"
        ? <Field label={t("Number")} hint={/^[0-7]{3,4}$/.test(value) ? t("Owner, group and others: {0}", rights(parseInt(value, 8))) : t("For example 644 for files and 755 for folders")}><input type="text" required pattern="[0-7]{3,4}" value={value} onChange={(e) => setValue(e.target.value)} /></Field>
        : <Field label={t("Name")}><input type="text" required pattern="[^\/]+" value={value} onChange={(e) => setValue(e.target.value)} /></Field>}
    </Dialog>
  );
}

interface Transfer { id: string; up: boolean; moved: Moved | null }

export function Explorer({ r, open }: { r: R; open: Open }) {
  const server = useApp().config.servers.find((s) => s.id === r.id);
  const { query } = useUi();
  const list = useRemote(async () => ({ path: r.path, entries: await api.remoteList(r.id, r.path) }), [r.id, r.path]);
  const [file, setFile] = useState<{ path: string; entry: RemoteEntry } | null>(null);
  const [form, setForm] = useState<Form | null>(null);
  const [transfers, setTransfers] = useState<Transfer[]>([]);
  const [over, setOver] = useState(false);
  useEffect(() => setFile(null), [r.path]);
  const entries = list.data?.path === r.path ? list.data.entries : null;
  const seen = !!entries;
  useEffect(() => { if (seen) remember(r.id, r.path); }, [r.id, r.path, seen]);
  useEffect(() => { if ((list.error as { code?: string } | null)?.code === "not_found") forget(r.id, r.path); }, [list.error]);
  const shown = (entries ?? []).filter((e) => matches(query, e.name));
  useCount(entries ? shown.length : null);

  const cancelled = useRef(new Set<string>());
  const travel = async (up: boolean, run: (id: string, note: (m: Moved) => void) => Promise<[string, string?]>) => {
    const id = crypto.randomUUID();
    moving.add(id);
    setTransfers((all) => [...all, { id, up, moved: null }]);
    try {
      toast("ok", ...(await run(id, (moved) => setTransfers((all) => all.map((x) => (x.id === id ? { ...x, moved } : x))))));
    } catch (e) {
      if (cancelled.current.delete(id)) toast("ok", t("Transfer cancelled")); else fail(e);
    } finally { moving.delete(id); setTransfers((all) => all.filter((x) => x.id !== id)); }
  };
  const again = useRef(list.again);
  again.current = list.again;
  const upload = async (paths: string[]) => {
    if (!paths.length || !entries) return;
    const into = r.path;
    const taken = paths.map(base).filter((n) => entries.some((e) => e.name === n));
    const send = (replace: boolean) => travel(true, async (id, note) => {
      const links = await api.remoteUpload(r.id, id, paths, into, replace, note);
      return [t("Uploaded to {0}", into), links ? t("Links left out: {0}", links) : undefined];
    })
      .then(() => again.current());
    if (!taken.length) return void send(false);
    open({ kind: "ask", ask: {
      title: t("Replace what is already there?"), text: t("{0} already exists in this folder. Its files are replaced by the ones on this computer, without a copy.", taken.join(", ")),
      // The question closes at once; the transfer shows its own progress.
      action: t("Replace"), run: async () => void send(true),
    } });
  };
  const uploadNow = useRef(upload);
  uploadNow.current = upload;
  useEffect(() => {
    const off = getCurrentWebview().onDragDropEvent(({ payload: p }) => {
      if (document.querySelector("dialog[open]")) return;
      if (p.type === "enter") setOver(true);
      else if (p.type === "leave") setOver(false);
      else if (p.type === "drop") { setOver(false); void uploadNow.current(p.paths).catch(fail); }
    });
    return () => void off.then((f) => f());
  }, []);
  const pick = useCallback(async (directory: boolean) => {
    const chosen = await choose({ multiple: true, directory });
    if (chosen) await uploadNow.current(chosen);
  }, []);
  if (!server) return null;

  const download = async (e: RemoteEntry) => {
    const into = await choose({ directory: true, title: t("Where to save {0}", e.name) });
    if (!into) return;
    void travel(false, async (id, note) => [t("Saved in this computer"), String(await api.remoteDownload(r.id, id, inside(r.path, e.name), into, note))]);
  };
  const enter = (e: RemoteEntry) => {
    const path = inside(r.path, e.name);
    if (e.kind === "folder") go({ ...r, path });
    else if (e.kind === "file") setFile({ path, entry: e });
  };
  const places = [...new Set(["/", ...server.sources.map((s) => s.path.replace(/\/+$/, "")).filter((p) => p.startsWith("/"))])];
  return (
    <div className={`page ${over ? "over" : ""}`}>
      <Toolbar>
        <Btn icon={Upload} label={t("Upload files")} disabled={!entries} onClick={() => pick(false)} />
        <Btn iconOnly icon={FolderUp} label={t("Upload folder")} disabled={!entries} onClick={() => pick(true)} />
        <Btn iconOnly icon={FolderPlus} label={t("New folder")} disabled={!entries} onClick={() => setForm({ kind: "folder" })} />
        <Btn iconOnly icon={FilePlus} label={t("New file")} disabled={!entries} onClick={() => setForm({ kind: "file" })} />
        <Btn iconOnly icon={SquareTerminal} label={t("Open a console in this folder")} disabled={!entries} onClick={() => openConsole(r.id, r.path)} />
        <Btn iconOnly icon={AppWindow} label={t("Open in its own window")} disabled={!entries} onClick={() => api.explorerWindow(r.id, r.path)} />
      </Toolbar>
      {places.length > 1 && <div className="places">{places.map((p) => <button key={p} className={p === r.path ? "on" : ""} onClick={() => go({ ...r, path: p })}>{p}</button>)}</div>}
      <div className={`browser ${file ? "" : "alone"}`}>
        <div>
          {list.error !== null && <Problem error={list.error} retry={list.again} />}
          {!entries && list.error === null && <Loading />}
          {entries && !shown.length && <Empty title={query ? t("Nothing matches “{0}”", query) : t("This folder is empty")} text={query ? undefined : t("Drop files here to upload them")} />}
          {!!shown.length && <table>
            <thead><tr><th>{t("Name")}</th><th className="num">{t("Size")}</th>{!file && <><th className="hide-s">{t("Modified")}</th><th className="hide-s">{t("Permissions")}</th></>}<th style={{ width: 140 }} /></tr></thead>
            <tbody>{shown.map((e) => (
              <tr key={e.name} className={`click ${file?.entry.name === e.name ? "on" : ""}`} tabIndex={0} onClick={() => enter(e)} onKeyDown={(k) => k.key === "Enter" && k.target === k.currentTarget && enter(e)}>
                <td title={e.link !== null ? t("Link to {0}", e.link) : e.name}><div className="cell">
                  {e.kind === "folder" ? <FolderClosed size={18} color="var(--folder)" fill="var(--folder)" fillOpacity={0.3} /> : e.link !== null ? <Link2 size={18} color="var(--blue)" /> : <FileText size={18} color="var(--soft)" />}
                  <span>{e.name}</span>{e.link !== null && <small>→ {e.link}</small>}{drafts.has(`${r.id}:${inside(r.path, e.name)}`) && <span className="unsaved">{t("Not saved")}</span>}</div></td>
                <td className="num">{e.kind === "file" ? bytes(e.size) : ""}</td>
                {!file && <><td className="hide-s">{dateTime(e.mtime * 1000)}</td><td className="hide-s" title={`${e.mode.toString(8)}, ${e.uid}:${e.gid}`}><span className="mono">{rights(e.mode)}</span></td></>}
                <td><div className="rowacts">
                  {e.kind !== "other" && <Btn iconOnly icon={Download} label={t("Download")} onClick={() => download(e)} />}
                  <Btn iconOnly icon={Pencil} label={t("Rename")} onClick={() => setForm({ kind: "rename", entry: e })} />
                  <Btn iconOnly icon={KeyRound} label={t("Permissions")} onClick={() => setForm({ kind: "rights", entry: e })} />
                  <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: {
                    title: t("Delete {0}?", e.name), action: t("Delete"),
                    text: e.link !== null ? t("Only the link is deleted, not what it points to.") : e.kind === "folder" ? t("The folder {0} and everything inside are deleted from the server for good.", inside(r.path, e.name)) : t("{0} is deleted from the server for good.", inside(r.path, e.name)),
                    run: async () => { await api.remoteDelete(r.id, inside(r.path, e.name)); drafts.delete(`${r.id}:${inside(r.path, e.name)}`); if (file?.entry.name === e.name) setFile(null); await list.again(); },
                  } })} />
                </div></td>
              </tr>
            ))}</tbody>
          </table>}
        </div>
        {file && <div className="view"><Editor key={file.path} server={r.id} path={file.path} entry={entries?.find((e) => e.name === file.entry.name) ?? file.entry} saved={list.again} /></div>}
      </div>
      {transfers.map((x) => (
        <div className="transfer" key={x.id} role="status">
          {x.up ? <Upload size={16} color="var(--blue)" /> : <Download size={16} color="var(--blue)" />}
          <div><span>{x.moved ? base(x.moved.name) : t("Preparing")}</span><div className={`track ${x.moved?.total ? "" : "wait"}`}><i style={x.moved?.total ? { width: `${(x.moved.bytes / x.moved.total) * 100}%` } : undefined} /></div></div>
          {x.moved && <small>{t("{0} of {1}", bytes(x.moved.bytes), bytes(x.moved.total))}</small>}
          <Btn kind="line" label={t("Cancel")} onClick={() => { cancelled.current.add(x.id); return api.remoteCancel(x.id); }} />
        </div>
      ))}
      {form && <NameForm server={r.id} path={r.path} form={form} close={() => setForm(null)} done={async () => { if (form.kind === "rename") setFile(null); await list.again(); }} />}
    </div>
  );
}
