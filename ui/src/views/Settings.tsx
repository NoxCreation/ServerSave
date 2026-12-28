import { open as pick } from "@tauri-apps/plugin-dialog";
import { FolderOpen, RotateCw } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api, type Ask, type Service, type Settings as S } from "../api";
import type { Open } from "../App";
import { ConnectDialog, services } from "../cloud";
import { ConnectGitHub } from "./GitHub";
import { Btn, Dialog, Field, Frequency, Problem, Switch } from "../components";
import { bytes, errorText, t } from "../i18n";
import { fail, refreshState, useApp, useRemote } from "../state";

const Set = ({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) => (
  <div className="set"><div>{label}{hint && <p>{hint}</p>}</div><div className="ctl">{children}</div></div>
);

/** Saves when the user leaves the field, and goes back to the last valid value otherwise. */
function Num({ label, value, set, min, max, unit }: { label: string; value: number; set: (n: number) => void; min: number; max: number; unit?: string }) {
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);
  const done = () => {
    const n = Math.round(Number(text));
    if (text && n >= min && n <= max) { if (n !== value) set(n); } else setText(String(value));
  };
  return <><input type="number" aria-label={label} style={{ width: 90 }} min={min} max={max} value={text} onChange={(e) => setText(e.target.value)} onBlur={done}
    onKeyDown={(e) => e.key === "Enter" && done()} />{unit && <span className="note">{unit}</span>}</>;
}

function AiDialog({ close }: { close: () => void }) {
  const app = useApp();
  const s = app.config.settings;
  const [url, setUrl] = useState(s.ai_url || "https://api.deepseek.com");
  const [model, setModel] = useState(s.ai_model);
  const [key, setKey] = useState("");
  const [models, setModels] = useState<string[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const look = async () => {
    setError(null);
    try {
      const found = await api.aiModels(url.trim(), key.trim() || null);
      setModels(found);
      if (!model && found.length) setModel(found[0]);
    } catch (e) { setError(e); }
  };
  return (
    <Dialog title={t("AI service")} close={close} disabled={!model.trim()} submit={async () => {
      await api.aiModels(url.trim(), key.trim() || null);
      await api.saveAi(url.trim(), model.trim(), s.ai_ask, key.trim() || null);
      await refreshState();
      close();
    }}>
      <Field label={t("Address of the API")} hint={t("Any service compatible with the ChatGPT API")}><input type="text" required autoFocus value={url} placeholder="https://api.deepseek.com" onChange={(e) => { setUrl(e.target.value); setModels(null); }} /></Field>
      <Field label={t("API key")} hint={t("Saved in the Windows Credential Manager and sent only to that address")}><input type="password" autoComplete="off" value={key} placeholder={app.has_ai_key ? t("Saved. Type to replace it") : ""} onChange={(e) => setKey(e.target.value)} /></Field>
      <div className="row" style={{ alignItems: "flex-end" }}>
        <Field label={t("Model")}>{models?.length ? <select value={model} onChange={(e) => setModel(e.target.value)}>{models.includes(model) || <option>{model}</option>}{models.map((m) => <option key={m}>{m}</option>)}</select>
          : <input type="text" required value={model} onChange={(e) => setModel(e.target.value)} />}</Field>
        <Btn kind="line" className="fixed" label={t("See models")} onClick={look} />
      </div>
      {error !== null && <Problem error={error} />}
      <p className="note">{t("What you write to the assistant and what it reads on your servers are sent to this service. Passwords and keys are hidden before sending.")}</p>
    </Dialog>
  );
}

/** Only DeepSeek says how much is left. */
function Credit({ service }: { service: string }) {
  const { data, error, again } = useRemote(() => api.aiBalance(), [service]);
  if (data === null && error === null) return null;
  const money = (n: string, currency: string) => (Number.isFinite(Number(n)) ? new Intl.NumberFormat(document.documentElement.lang, { style: "currency", currency }).format(Number(n)) : `${n} ${currency}`);
  const all = data?.balance_infos ?? [];
  const parts = all.filter((b) => Number(b.granted_balance) > 0).map((b) => t("{0} topped up and {1} granted", money(b.topped_up_balance, b.currency), money(b.granted_balance, b.currency)));
  return (
    <Set label={t("Balance in DeepSeek")} hint={error !== null ? errorText(error).detail || errorText(error).title : data && !data.is_available ? <span className="low">{t("Not enough to keep using it. Top it up in platform.deepseek.com")}</span> : parts.join(", ")}>
      {all.map((b) => <strong key={b.currency} className={data!.is_available ? "" : "low"}>{money(b.total_balance, b.currency)}</strong>)}
      <Btn kind="line" iconOnly icon={RotateCw} label={t("Refresh")} onClick={again} />
    </Set>
  );
}

export function Settings({ open }: { open: Open }) {
  const [dialog, setDialog] = useState<"ai" | "github" | Service | null>(null);
  const app = useApp();
  const s = app.config.settings;
  const [dump, setDump] = useState(s.pg_dump_path);
  const put = async (p: Partial<S>) => {
    try { await api.saveSettings({ ...s, ...p }); } catch (e) { fail(e); }
    await refreshState();
  };
  return (
    <div className="body"><div className="settings">
      <section>
        <div className="section"><h2>{t("Copy frequency")}</h2></div>
        <Set label={t("Databases")} hint={t("Only what changed is downloaded")}><Frequency value={s.db_interval_min} set={(v) => v && put({ db_interval_min: v })} /></Set>
        <Set label={t("Server files")} hint={t("nginx, Docker and the folders you chose")}><Frequency value={s.files_interval_min} set={(v) => v && put({ files_interval_min: v })} /></Set>
        <Set label={t("Pause all copies")}><Switch label={t("Pause all copies")} on={s.paused} set={(paused) => put({ paused })} /></Set>
      </section>
      <section>
        <div className="section"><h2>{t("Assistant")}</h2></div>
        <Set label={t("AI service")} hint={s.ai_url ? `${s.ai_model} (${s.ai_url})` : t("Compatible with the ChatGPT API, such as DeepSeek")}>
          {s.ai_url && <Btn kind="line" label={t("Remove")} onClick={() => open({ kind: "ask", ask: { title: t("Remove the AI service?"), text: t("Its key is deleted from this computer. Conversations and memory stay."), action: t("Remove"),
            run: async () => { await api.saveAi("", "", s.ai_ask, ""); await refreshState(); } } })} />}
          <Btn kind={s.ai_url ? "line" : "solid"} label={s.ai_url ? t("Edit") : t("Connect")} onClick={() => setDialog("ai")} />
        </Set>
        {s.ai_url && <Credit key={s.ai_url} service={s.ai_url} />}
        <Set label={t("When it asks you")} hint={s.ai_ask === "never" ? t("It works by itself. It still asks before deleting, touching secrets, the firewall or SSH, and before restarting the server or spending money.")
          : s.ai_ask === "always" ? t("It asks before every step, even to read") : t("It reads by itself and asks before every change")}>
          <select value={s.ai_ask} aria-label={t("When it asks you")} onChange={(e) => {
            const ask = e.target.value as Ask;
            const save = async () => { await api.saveAi(s.ai_url, s.ai_model, ask, null); await refreshState(); };
            if (ask !== "never") return void save().catch(fail);
            open({ kind: "ask", ask: { title: t("Let the assistant work without asking?"), action: t("Do not ask me"), run: save,
              text: t("It will run commands, write files and change your accounts in all the servers without waiting for you. It still asks before deleting, touching secrets, the firewall or SSH, and before restarting the server or spending money. A mistake, or a text with bad intentions in a file it reads, could do damage before you see it.") } });
          }}><option value="always">{t("Always")}</option><option value="changes">{t("Only before changes")}</option><option value="never">{t("Almost never")}</option></select>
        </Set>
      </section>
      <section>
        <div className="section"><h2>{t("Accounts")}</h2></div>
        {(["hostinger", "cloudflare"] as const).map((x) => (
          <Set key={x} label={services[x].name} hint={app[x] ? t("Connected") : t(x === "hostinger" ? "VPSs, domains, DNS and subscriptions" : "Domains, DNS records and their settings")}>
            {app[x] && <Btn kind="line" label={t("Disconnect")} onClick={() => open({ kind: "ask", ask: { title: t("Disconnect {0}?", services[x].name), text: t("The token is deleted from this computer. Delete it in {0} too if you no longer use it.", services[x].name), action: t("Disconnect"),
              run: async () => { await api.connect(x, ""); await refreshState(); } } })} />}
            <Btn kind={app[x] ? "line" : "solid"} label={app[x] ? t("Change token") : t("Connect")} onClick={() => setDialog(x)} />
          </Set>
        ))}
        <Set label="GitHub" hint={app.github ? t("Connected") : t("Your repositories, to publish them on a server")}>
          {app.github && <Btn kind="line" label={t("Disconnect")} onClick={() => open({ kind: "ask", ask: { title: t("Disconnect {0}?", "GitHub"), text: t("The token is deleted from this computer. Delete it in {0} too if you no longer use it.", "GitHub"), action: t("Disconnect"),
            run: async () => { await api.githubConnect(""); await refreshState(); } } })} />}
          <Btn kind={app.github ? "line" : "solid"} label={app.github ? t("Change token") : t("Connect")} onClick={() => setDialog("github")} />
        </Set>
      </section>
      <section>
        <div className="section"><h2>{t("Storage")}</h2></div>
        <Set label={t("Backup folder")} hint={<>{s.backup_dir}{app.free_space !== null && ` (${t("{0} free", bytes(app.free_space))})`}<br />{t("Copies already made stay in the previous folder. Move them yourself to keep using them.")}
          <br />{t("Copies are not encrypted on this computer and include passwords from .env files. Keep this folder private.")}</>}>
          <Btn kind="line" iconOnly icon={FolderOpen} label={t("Open folder")} onClick={() => api.openFolder(null)} />
          <Btn kind="line" label={t("Browse")} onClick={async () => {
            const dir = await pick({ directory: true, defaultPath: s.backup_dir });
            if (dir) await put({ backup_dir: dir });
          }} />
        </Set>
        <Set label={t("Recent restore points")} hint={t("Always kept, for each server and database")}><Num label={t("Recent restore points")} value={s.keep_recent} min={1} max={1000} set={(keep_recent) => put({ keep_recent })} /></Set>
        <Set label={t("Daily restore points")} hint={t("One per day, for this many days")}><Num label={t("Daily restore points")} value={s.keep_daily} min={0} max={3650} unit={t("days")} set={(keep_daily) => put({ keep_daily })} /></Set>
        <Set label={t("Largest file")} hint={t("Larger files on the server are skipped with a warning")}><Num label={t("Largest file")} value={s.max_file_mb} min={1} max={100000} unit="MB" set={(max_file_mb) => put({ max_file_mb })} /></Set>
      </section>
      <section>
        <div className="section"><h2>{t("Application")}</h2></div>
        <Set label={t("Start with Windows")} hint={t("Copies run in the background")}><Switch label={t("Start with Windows")} on={app.autostart} set={async (on) => { try { await api.setAutostart(on); } catch (e) { fail(e); } await refreshState(); }} /></Set>
        <Set label={t("Keep running when closed")} hint={t("ServerSave stays next to the clock")}><Switch label={t("Keep running when closed")} on={s.close_to_tray} set={(close_to_tray) => put({ close_to_tray })} /></Set>
        <Set label={t("Notify failures")}><Switch label={t("Notify failures")} on={s.notify_failures} set={(notify_failures) => put({ notify_failures })} /></Set>
        <Set label={t("Language")}>
          <select value={s.language} aria-label={t("Language")} onChange={(e) => put({ language: e.target.value })}><option value="auto">{t("Same as Windows")}</option><option value="es">Español</option><option value="en">English</option></select>
        </Set>
        <Set label={t("pg_dump program")} hint={s.pg_dump_path || t("Leave empty to find it automatically")}>
          <input type="text" aria-label={t("pg_dump program")} value={dump} placeholder={t("Automatic")} onChange={(e) => setDump(e.target.value)} onBlur={() => dump !== s.pg_dump_path && put({ pg_dump_path: dump.trim() })} />
        </Set>
      </section>
      <p className="note">ServerSave {app.version}</p>
      {dialog === "ai" && <AiDialog close={() => setDialog(null)} />}
      {dialog === "github" && <ConnectGitHub close={() => setDialog(null)} />}
      {dialog && dialog !== "ai" && dialog !== "github" && <ConnectDialog service={dialog} close={() => setDialog(null)} />}
    </div></div>
  );
}
