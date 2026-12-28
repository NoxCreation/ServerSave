import { Database as DatabaseIcon, FolderClosed, Play, Plus, Server as ServerIcon, Square } from "lucide-react";
import type { ReactNode } from "react";
import { api, jobKey, type Job } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Empty, LastCopy, matches, StatusText } from "../components";
import { bytes, errorText, every, relative, t } from "../i18n";
import { go, useApp, useCount, useUi } from "../state";
import { Toolbar } from "../toolbar";

export function RunButton({ job, solid }: { job: Job; solid?: boolean }) {
  const s = useApp().statuses[jobKey(job)];
  const busy = s?.phase === "running" || s?.phase === "queued";
  return busy
    ? <Btn icon={Square} iconOnly={!solid} label={t("Stop")} onClick={() => api.cancel(job)} />
    : <Btn icon={Play} iconOnly={!solid} kind={solid ? "solid" : undefined} label={t("Back up now")} onClick={() => api.run(job)} />;
}

interface Item { job: Job; name: string; place: string; enabled: boolean; interval: number }

function useItems() {
  const { config } = useApp();
  const { query } = useUi();
  const files: Item[] = config.servers.map((s) => ({
    job: { kind: "files", id: s.id }, name: s.name, place: s.host, enabled: s.enabled && s.sources.some((x) => x.enabled),
    interval: s.interval_min ?? config.settings.files_interval_min,
  }));
  const dbs: Item[] = config.databases.map((d) => ({
    job: { kind: "database", id: d.id }, name: d.name, enabled: d.enabled, interval: d.interval_min ?? config.settings.db_interval_min,
    place: [d.container ?? d.host, config.servers.find((s) => s.id === d.server_id)?.name].filter(Boolean).join(", "),
  }));
  const pick = (l: Item[]) => l.filter((i) => matches(query, i.name, i.place));
  return { files: pick(files), dbs: pick(dbs) };
}

function Rows({ items }: { items: Item[] }) {
  const app = useApp();
  return (
    <table>
      <thead><tr>
        <th>{t("Name")}</th><th style={{ width: 210 }}>{t("Status")}</th><th style={{ width: 130 }}>{t("Last copy")}</th>
        <th className="hide-s" style={{ width: 130 }}>{t("Next")}</th><th className="num" style={{ width: 90 }}>{t("On disk")}</th><th style={{ width: 52 }} />
      </tr></thead>
      <tbody>
        {items.map((i) => {
          const k = jobKey(i.job);
          const s = app.statuses[k];
          const open = () => go({ view: i.job.kind === "files" ? "server" : "database", id: i.job.id });
          return (
            <tr key={k} className="click" tabIndex={0} onClick={open} onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) open(); }}>
              <td><div className="cell">
                {i.job.kind === "files" ? <FolderClosed size={18} color="var(--folder)" fill="var(--folder)" fillOpacity={0.25} /> : <DatabaseIcon size={18} color="var(--blue)" />}
                <span>{i.name}</span><small>{i.place}</small>
              </div></td>
              <td><StatusText k={k} enabled={i.enabled} /></td>
              <td><LastCopy s={s} /></td>
              <td className="hide-s" title={every(i.interval)}>{i.enabled && s?.next && s.phase !== "running" ? relative(s.next) : ""}</td>
              <td className="num">{s?.size ? bytes(s.size) : ""}</td>
              <td><div className="rowacts"><RunButton job={i.job} /></div></td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function Section({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="section"><h2>{title}</h2>{children}</div>;
}

const Welcome = ({ open }: { open: Open }) => (
  <Empty icon={ServerIcon} color="var(--violet)" title={t("Add your first server")} text={t("Connect by SSH to copy nginx, Docker and PostgreSQL to this computer")}>
    <Btn kind="solid" icon={Plus} label={t("Add server")} onClick={() => open({ kind: "server" })} />
    <Btn kind="line" icon={DatabaseIcon} label={t("Add database")} onClick={() => open({ kind: "database" })} />
  </Empty>
);

export function Home({ open }: { open: Open }) {
  const app = useApp();
  const { query } = useUi();
  const { files, dbs } = useItems();
  const total = files.length + dbs.length;
  useCount(total);
  if (!app.config.servers.length && !app.config.databases.length) return <div className="body"><Welcome open={open} /></div>;
  const failing = [...dbs, ...files].filter((i) => i.enabled && app.statuses[jobKey(i.job)]?.phase === "failed");
  return (
    <div className="body">
      <Toolbar><Btn icon={Play} label={t("Back up everything")} onClick={() => api.runAll()} /></Toolbar>
      {failing.map((i) => {
        const s = app.statuses[jobKey(i.job)];
        return <Banner key={jobKey(i.job)} title={`${i.name}: ${errorText({ code: s.error_code, detail: "" }).title}`} text={s.error ?? ""} />;
      })}
      {total === 0 && <Empty title={t("Nothing matches “{0}”", query)} />}
      {dbs.length > 0 && <><Section title={t("Databases")} /><Rows items={dbs} /></>}
      {files.length > 0 && <><Section title={t("Files and Docker")} /><Rows items={files} /></>}
    </div>
  );
}

export function DatabaseList({ open }: { open: Open }) {
  const { config } = useApp();
  const { query } = useUi();
  const { dbs } = useItems();
  useCount(dbs.length);
  return (
    <div className="body">
      <Toolbar><Btn icon={Plus} label={t("Add database")} onClick={() => open({ kind: "database" })} /></Toolbar>
      {dbs.length ? <Rows items={dbs} /> : config.databases.length ? <Empty title={t("Nothing matches “{0}”", query)} /> : (
        <Empty icon={DatabaseIcon} color="var(--blue)" title={t("Databases to keep in sync")} text={t("Only what changed is downloaded")}>
          <Btn kind="solid" icon={Plus} label={t("Add database")} onClick={() => open({ kind: "database" })} />
        </Empty>
      )}
    </div>
  );
}

export function FileList({ open }: { open: Open }) {
  const { config } = useApp();
  const { query } = useUi();
  const { files } = useItems();
  useCount(files.length);
  return (
    <div className="body">
      <Toolbar><Btn icon={Plus} label={t("Add server")} onClick={() => open({ kind: "server" })} /></Toolbar>
      {files.length ? <Rows items={files} /> : config.servers.length ? <Empty title={t("Nothing matches “{0}”", query)} /> : <Welcome open={open} />}
    </div>
  );
}
