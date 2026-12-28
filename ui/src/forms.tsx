import { open as pickFile } from "@tauri-apps/plugin-dialog";
import { Database as DatabaseIcon, FolderOpen } from "lucide-react";
import { useEffect, useState } from "react";
import { api, type Database, type PgContainer, type Server, type TlsMode } from "./api";
import { Btn, Dialog, Field, Frequency, Problem, Seg, Toggle } from "./components";
import { t } from "./i18n";
import { go, refreshState, toast, useApp } from "./state";

const uid = () => crypto.randomUUID();

export function ServerForm({ id, host = "", name = "", close }: { id?: string; host?: string; name?: string; close: () => void }) {
  const { config } = useApp();
  const old = config.servers.find((s) => s.id === id);
  const [s, setS] = useState<Server>(() => old ?? {
    id: uid(), name, host, port: 22, user: "root", auth: { kind: "password" }, host_key: null, use_sudo: false, sources: [], interval_min: null, enabled: true,
  });
  const [secret, setSecret] = useState("");
  const [print, setPrint] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const put = (p: Partial<Server>) => setS({ ...s, ...p });
  const moved = !old || old.host !== s.host || old.port !== s.port;
  // A stored password belongs to the previous sign-in method.
  const typed = secret || (old && old.auth.kind === s.auth.kind ? null : s.auth.kind === "key" ? "" : null);

  const finish = async (host_key: string) => {
    const server = { ...s, host: s.host.trim(), user: s.user.trim(), name: s.name.trim() || s.host.trim(), host_key };
    try {
      const info = await api.testServer(server, typed);
      await api.saveServer(server, typed);
      await refreshState();
      toast("ok", t("Connected to {0}", server.name), info.os);
      close();
      if (!old) go({ view: "server", id: server.id });
    } catch (e) {
      // Back to the form, where the data can be corrected.
      setPrint(null);
      setError(e);
    }
  };
  const submit = async () => {
    setError(null);
    if (print) return finish(print);
    const seen = await api.probe(s.host.trim(), s.port);
    if (!moved && seen === s.host_key) return finish(seen);
    setPrint(seen);
  };

  if (print) {
    return (
      <Dialog key="trust" title={t("Is this your server?")} close={close} submit={submit} action={t("Yes, trust it")}>
        {old && !moved && <Problem error={{ code: "host_key_changed", detail: old.host_key ?? "" }} />}
        <p className="note">{t("This is the fingerprint {0} presented. If you have it from your provider, compare it. ServerSave will refuse any other from now on.", s.host)}</p>
        <div className="code finger">{print}</div>
      </Dialog>
    );
  }
  return (
    <Dialog key="form" title={old ? t("Edit server") : t("Add server")} close={close} submit={submit} action={old ? t("Save") : t("Continue")}>
      <div className="row">
        <Field label={t("Address")}><input type="text" required autoFocus value={s.host} placeholder="203.0.113.10" onChange={(e) => put({ host: e.target.value })} /></Field>
        <Field label={t("Port")} className="fit"><input type="number" required min={1} max={65535} value={s.port || ""} onChange={(e) => put({ port: Number(e.target.value) })} /></Field>
      </div>
      <div className="row">
        <Field label={t("User")}><input type="text" required value={s.user} onChange={(e) => put({ user: e.target.value })} /></Field>
        <Field label={t("Name")}><input type="text" value={s.name} placeholder={t("How it appears in ServerSave")} onChange={(e) => put({ name: e.target.value })} /></Field>
      </div>
      <div className="field"><span>{t("Sign in with")}</span>
        <div><Seg value={s.auth.kind} set={(k) => put({ auth: k === "key" ? { kind: "key", path: "" } : { kind: "password" } })}
          options={[["password", t("Password")], ["key", t("Private key")]]} /></div>
      </div>
      {s.auth.kind === "key" && (
        <Field label={t("Private key")}>
          <div className="row" style={{ alignItems: "center", gap: 8 }}>
            <input type="text" required value={s.auth.path} placeholder="C:\Users\…\.ssh\id_ed25519" onChange={(e) => put({ auth: { kind: "key", path: e.target.value } })} />
            <Btn kind="line" icon={FolderOpen} iconOnly label={t("Browse")} className="fixed" onClick={async () => {
              const path = await pickFile({ multiple: false });
              if (path) put({ auth: { kind: "key", path } });
            }} />
          </div>
        </Field>
      )}
      <Field label={s.auth.kind === "key" ? t("Key passphrase") : t("Password")}>
        <input type="password" autoComplete="off" value={secret} required={s.auth.kind === "password" && (!old || old.auth.kind === "key")} onChange={(e) => setSecret(e.target.value)}
          placeholder={s.auth.kind === "key" ? t("Only if the key has one") : old?.auth.kind === "password" ? t("Saved. Type to replace it") : ""} />
      </Field>
      <Toggle label={t("Use sudo")} hint={t("For users that need it to read files or use Docker. It must work without asking for a password")} on={s.use_sudo} set={(use_sudo) => put({ use_sudo })} />
      {old && <>
        <Field label={t("Frequency")}><Frequency value={s.interval_min} set={(interval_min) => put({ interval_min })} inherit={config.settings.files_interval_min} /></Field>
        <Toggle label={t("Automatic copies")} on={s.enabled} set={(enabled) => put({ enabled })} />
      </>}
      {error !== null && <Problem error={error} />}
    </Dialog>
  );
}

export function DatabaseForm({ id, close }: { id?: string; close: () => void }) {
  const { config } = useApp();
  const old = config.databases.find((d) => d.id === id);
  const [d, setD] = useState<Database>(() => old ?? {
    id: uid(), name: "", server_id: config.servers[0]?.id ?? null, container: null, host: "127.0.0.1", port: 5432, dbname: "", user: "postgres",
    tls: "prefer", interval_min: null, enabled: true,
  });
  const [secret, setSecret] = useState("");
  const [found, setFound] = useState<PgContainer[] | null>(null);
  const [findError, setFindError] = useState<unknown>(null);
  const [names, setNames] = useState<string[] | null>(null);
  const [chosen, setChosen] = useState<string[]>([]);
  const put = (p: Partial<Database>) => { setD({ ...d, ...p }); setNames(null); };
  const picked = found?.find((c) => c.container === d.container);
  const taken = (name: string) => config.databases.some((x) => x.dbname === name && x.server_id === d.server_id && x.container === d.container && x.host === d.host && x.port === d.port);

  useEffect(() => {
    if (old || !d.server_id) return;
    let alive = true;
    setFound(null);
    setFindError(null);
    api.findPostgres(d.server_id).then(
      (l) => {
        if (!alive) return;
        const up = l.filter((c) => c.running);
        setFound(up);
        if (up.length) choose(up[0]);
      },
      (e) => { if (alive) { setFound([]); setFindError(e); } },
    );
    return () => { alive = false; };
  }, [d.server_id]);

  const choose = (c: PgContainer) => {
    setD((x) => ({ ...x, container: c.container, user: c.user, dbname: c.dbname, port: 5432, host: c.container }));
    setNames(null);
  };
  const typed = secret || null;
  const list = async () => {
    // Databases are listed from the one the user named, or the standard one.
    const l = await api.testDatabase({ ...d, dbname: d.dbname || "postgres" }, typed);
    setNames(l);
    setChosen(l.filter((n) => !taken(n) && (n === d.dbname || (n !== "postgres" && !d.dbname))));
  };
  const submit = async () => {
    if (old) {
      const next = { ...d, name: d.name.trim() || d.dbname };
      await api.testDatabase(next, typed);
      await api.saveDatabases([next], typed);
    } else {
      if (!names) return list();
      const all = chosen.map((dbname, i) => ({ ...d, id: i === 0 ? d.id : uid(), dbname, name: dbname }));
      await api.saveDatabases(all, typed);
      if (all.length === 1) go({ view: "database", id: all[0].id });
      else go({ view: "databases" });
    }
    await refreshState();
    close();
  };

  return (
    <Dialog title={old ? t("Edit database") : t("Add database")} close={close} submit={submit} disabled={!old && !!names && !chosen.length}
      action={old ? t("Save") : names ? t("Add database") : t("See databases")}>
      {!old && (
        <Field label={t("How to reach it")}>
          <select value={d.server_id ?? ""} onChange={(e) => put({ server_id: e.target.value || null, container: null, host: e.target.value ? "127.0.0.1" : "", user: "postgres", dbname: "" })}>
            {config.servers.map((s) => <option key={s.id} value={s.id}>{t("Through {0}", s.name)}</option>)}
            <option value="">{t("Directly over the internet")}</option>
          </select>
        </Field>
      )}
      {!old && d.server_id && !findError && (
        <div className="field"><span>{t("Found in Docker")}</span>
          {found === null ? <p className="note">{t("Looking for PostgreSQL containers…")}</p>
            : found.length === 0 ? <p className="note">{t("No PostgreSQL containers here. Enter the access data below.")}</p>
            : <div className="picks">
              {found.map((c) => (
                <button type="button" key={c.container} className={`pick ${d.container === c.container ? "on" : ""}`} onClick={() => choose(c)}>
                  <DatabaseIcon size={18} color="var(--blue)" /><div>{c.container}<p>{c.image}</p></div>
                </button>
              ))}
              <button type="button" className={`pick ${d.container ? "" : "on"}`} onClick={() => d.container && put({ container: null, host: "127.0.0.1", user: "postgres", dbname: "" })}><div>{t("Other")}</div></button>
            </div>}
        </div>
      )}
      {findError !== null && <Problem error={findError} />}
      {old && <Field label={t("Name")}><input type="text" value={d.name} onChange={(e) => put({ name: e.target.value })} /></Field>}
      {!d.container && (
        <div className="row">
          <Field label={t("Host")} hint={d.server_id ? t("As seen from the server") : undefined}><input type="text" required value={d.host} onChange={(e) => put({ host: e.target.value })} /></Field>
          <Field label={t("Port")} className="fit"><input type="number" required min={1} max={65535} value={d.port || ""} onChange={(e) => put({ port: Number(e.target.value) })} /></Field>
        </div>
      )}
      <div className="row">
        <Field label={t("User")}><input type="text" required value={d.user} onChange={(e) => put({ user: e.target.value })} /></Field>
        <Field label={t("Password")}>
          <input type="password" autoComplete="off" value={secret} onChange={(e) => { setSecret(e.target.value); setNames(null); }}
            placeholder={old ? t("Saved. Type to replace it") : picked?.has_password ? t("Found in the container") : ""} />
        </Field>
      </div>
      {(old || !names) && <Field label={t("Database")}><input type="text" required={!!old} value={d.dbname} placeholder="postgres" onChange={(e) => put({ dbname: e.target.value })} /></Field>}
      {!d.server_id && (
        <Field label={t("Encryption")} hint={d.tls === "disable" || d.tls === "prefer" ? t("Without encryption the password and data can be read on the way") : undefined}>
          <select value={d.tls} onChange={(e) => put({ tls: e.target.value as TlsMode })}>
            <option value="prefer">{t("If available")}</option><option value="require">{t("Required")}</option>
            <option value="verify_full">{t("Required, checking the certificate")}</option><option value="disable">{t("None")}</option>
          </select>
        </Field>
      )}
      {!old && names && (
        <div className="field"><span>{t("Databases to keep in sync")}</span>
          <div className="checks">
            {names.map((n) => (
              <label className="check" key={n}>
                <input type="checkbox" disabled={taken(n)} checked={taken(n) || chosen.includes(n)} onChange={(e) => setChosen(e.target.checked ? [...chosen, n] : chosen.filter((x) => x !== n))} />{n}
              </label>
            ))}
          </div>
        </div>
      )}
      {old && <Toggle label={t("Automatic copies")} on={d.enabled} set={(enabled) => put({ enabled })} />}
      <Field label={t("Frequency")}><Frequency value={d.interval_min} set={(v) => setD({ ...d, interval_min: v })} inherit={config.settings.db_interval_min} /></Field>
    </Dialog>
  );
}
