import { Container, FileCog, FolderClosed, Folders, Pencil, Plus, FolderTree, SquareTerminal, Trash2, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { api, jobKey, type HostInfo, type Job, type Server, type Source } from "../api";
import type { Open } from "../App";
import { Btn, Dialog, Field, Problem, Switch } from "../components";
import { folderOf } from "../explorer";
import { bytes, t } from "../i18n";
import { fail, go, openTab, refreshState, useApp, useRemote } from "../state";
import { Toolbar } from "../toolbar";
import { RunButton } from "./Home";
import { LastResult, RestorePoints } from "./RestorePoints";

const PROJECT_FILES = ["Dockerfile*", "*.Dockerfile", "docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml", ".env*", ".dockerignore"];
const SKIP = ["node_modules", ".git"];

const icons: Record<Source["kind"], [LucideIcon, string]> = {
  folder: [FolderClosed, "var(--folder)"], projects: [Folders, "var(--orange)"], docker_auto: [Container, "var(--teal)"],
};

const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);

function SourceForm({ server, source, close }: { server: Server; source?: Source; close: () => void }) {
  const [s, setS] = useState<Source | null>(source ?? null);
  const [include, setInclude] = useState(source?.include.join("\n") ?? "");
  const [exclude, setExclude] = useState(source?.exclude.join("\n") ?? "");
  const start = (p: Partial<Source>) => {
    const next: Source = { id: crypto.randomUUID(), name: "", kind: "folder", path: "", include: [], exclude: [], enabled: true, ...p };
    setS(next);
    setInclude(next.include.join("\n"));
    setExclude(next.exclude.join("\n"));
  };
  const store = async (x: Source) => {
    const sources = source ? server.sources.map((o) => (o.id === x.id ? x : o)) : [...server.sources, x];
    await api.saveServer({ ...server, sources }, null);
    await refreshState();
    close();
  };
  if (!s) {
    const has = (f: (x: Source) => boolean) => server.sources.some(f);
    const options: { show: boolean; icon: LucideIcon; color: string; title: string; text: string; pick: () => unknown }[] = [
      { show: !has((x) => x.path === "/etc/nginx"), icon: FileCog, color: "var(--green)", title: t("nginx configuration"), text: t("Everything in /etc/nginx"),
        pick: () => start({ name: "nginx", path: "/etc/nginx" }) },
      { show: !has((x) => x.kind === "docker_auto"), icon: Container, color: "var(--teal)", title: t("Docker (automatic)"),
        text: t("Finds your Compose projects and saves their files and the definition of every container"),
        pick: () => store({ id: crypto.randomUUID(), name: t("Docker (automatic)"), kind: "docker_auto", path: "", include: [], exclude: [], enabled: true }) },
      { show: true, icon: Folders, color: "var(--orange)", title: t("Projects folder"), text: t("Looks inside a folder for the Dockerfile, Compose and .env of each project"),
        pick: () => start({ name: t("Docker projects"), kind: "projects", include: PROJECT_FILES, exclude: SKIP }) },
      { show: true, icon: FolderClosed, color: "var(--folder)", title: t("Any folder"), text: t("Every file inside a folder you choose"), pick: () => start({ exclude: SKIP }) },
    ];
    return (
      <Dialog title={t("What to copy")} close={close}>
        <div className="picks">
          {options.filter((o) => o.show).map((o) => (
            <button type="button" className="pick" key={o.title} onClick={async () => { try { await o.pick(); } catch (e) { fail(e); } }}>
              <o.icon size={22} color={o.color} /><div>{o.title}<p>{o.text}</p></div>
            </button>
          ))}
        </div>
      </Dialog>
    );
  }
  const put = (p: Partial<Source>) => setS({ ...s, ...p });
  return (
    <Dialog key="edit" title={source ? t("Edit") : t("Add folder")} close={close}
      submit={() => store({ ...s, name: s.name.trim() || s.path, path: s.path.trim().replace(/(.)\/+$/, "$1"), include: lines(include), exclude: lines(exclude) })}>
      <Field label={t("Name")}><input type="text" value={s.name} onChange={(e) => put({ name: e.target.value })} /></Field>
      {s.kind !== "docker_auto" && (
        <Field label={t("Folder on the server")}><input type="text" required autoFocus pattern="/.*" title="/…" placeholder="/opt/apps" value={s.path} onChange={(e) => put({ path: e.target.value })} /></Field>
      )}
      <div className="row">
        {s.kind === "projects" && <Field label={t("Only files named")} hint={t("One per line")}><textarea rows={8} value={include} onChange={(e) => setInclude(e.target.value)} /></Field>}
        {s.kind !== "docker_auto" && <Field label={t("Skip")} hint={t("One per line")}><textarea rows={s.kind === "projects" ? 8 : 3} value={exclude} onChange={(e) => setExclude(e.target.value)} /></Field>}
      </div>
    </Dialog>
  );
}

const uptime = (s: number) => (s >= 172800 ? t("{0} days", Math.floor(s / 86400)) : t("{0} hours", Math.floor(s / 3600)));

function Usage({ label, used, total }: { label: string; used: number; total: number }) {
  const part = total ? used / total : 0;
  return (
    <div><dt>{label}</dt><dd>{bytes(used)} / {bytes(total)}</dd><div className="usage"><i className={part > 0.9 ? "full" : ""} style={{ width: `${part * 100}%` }} /></div></div>
  );
}

function Host({ h }: { h: HostInfo }) {
  return (
    <dl className="facts">
      <div><dt>{t("System")}</dt><dd>{h.os}</dd></div>
      <Usage label={t("Disk")} used={h.disk_used} total={h.disk_total} />
      <Usage label={t("Memory")} used={h.mem_used} total={h.mem_total} />
      <div><dt>{t("Load")}</dt><dd>{h.load.toFixed(2)}, {t("{0} cores", h.cpus)}</dd></div>
      <div><dt>{t("Uptime")}</dt><dd>{uptime(h.uptime_s)}</dd></div>
      {h.docker && <div><dt>Docker</dt><dd>{h.docker}</dd></div>}
    </dl>
  );
}

export function ServerPage({ id, open }: { id: string; open: Open }) {
  const s = useApp().config.servers.find((x) => x.id === id);
  const host = useRemote(() => api.hostInfo(id), [id], 30000);
  const [form, setForm] = useState<{ source?: Source } | null>(null);
  useEffect(() => { if (!s) go({ view: "files" }); }, [s]);
  if (!s) return null;
  const job: Job = { kind: "files", id };
  const save = async (sources: Source[]) => { await api.saveServer({ ...s, sources }, null); await refreshState(); };
  return (
    <div className="body">
      <Toolbar>
        <Btn icon={SquareTerminal} label={t("Terminal")} onClick={() => openTab(id, s.name, { kind: "shell" })} />
        <Btn icon={FolderTree} label={t("Explorer")} onClick={() => go({ view: "remote", id, path: folderOf(id) })} />
        <Btn icon={Container} label="Docker" onClick={() => go({ view: "containers", id })} />
        <Btn icon={Pencil} label={t("Edit")} onClick={() => open({ kind: "server", id })} />
        <Btn icon={Trash2} label={t("Remove")} onClick={() => open({ kind: "ask", ask: {
          title: t("Remove {0}?", s.name), action: t("Remove"), text: t("Automatic copies stop. The copies already on this computer stay in the backup folder."),
          run: async () => { await api.removeServer(id); go({ view: "files" }); await refreshState(); },
        } })} />
        {s.sources.length > 0 && <RunButton job={job} solid />}
      </Toolbar>
      {host.error !== null && <Problem error={host.error} retry={host.again} />}
      {host.error === null && <LastResult k={jobKey(job)} />}
      {host.data && <Host h={host.data} />}
      <div className="section"><h2>{t("What to copy")}</h2><Btn icon={Plus} label={t("Add folder")} onClick={() => setForm({})} /></div>
      {s.sources.length === 0 && <p className="note" style={{ padding: "4px 10px 12px" }}>{t("Choose what to copy from this server")}</p>}
      <table><tbody>
        {s.sources.map((x) => {
          const [Icon, color] = icons[x.kind];
          return (
            <tr key={x.id}>
              <td><div className="cell"><Icon size={18} color={color} /><span>{x.name}</span><small>{x.path}</small></div></td>
              <td className="hide-s">{x.kind === "projects" ? x.include.join(" ") : ""}</td>
              <td style={{ width: 140 }}><div className="rowacts" style={{ alignItems: "center", opacity: 1 }}>
                <Btn iconOnly icon={Pencil} label={t("Edit")} onClick={() => setForm({ source: x })} />
                <Btn iconOnly icon={Trash2} label={t("Remove")} onClick={() => save(s.sources.filter((o) => o.id !== x.id))} />
                <Switch label={x.name} on={x.enabled} set={(enabled) => void save(s.sources.map((o) => (o.id === x.id ? { ...o, enabled } : o))).catch(fail)} />
              </div></td>
            </tr>
          );
        })}
      </tbody></table>
      <RestorePoints job={job} name={s.name} />
      {form && <SourceForm server={s} source={form.source} close={() => setForm(null)} />}
    </div>
  );
}
