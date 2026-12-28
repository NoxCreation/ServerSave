import { save } from "@tauri-apps/plugin-dialog";
import { Download, FolderOpen, History, RotateCcw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { api, jobKey, type Database, type Job, type Snapshot } from "../api";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, ProgressLine } from "../components";
import { dateTime, number, plural, relative, t } from "../i18n";
import { go, toast, useApp, useCount, useRemote, useUi } from "../state";

function RestoreDialog({ db, point, close }: { db: Database; point: Snapshot; close: () => void }) {
  const { progress } = useUi();
  const [name, setName] = useState("");
  const running = progress[`restore:${db.id}`];
  return (
    <Dialog title={t("Restore into another database")} close={close} action={t("Restore")} submit={async () => {
      await api.restore(db.id, point.id, { ...db, dbname: name.trim() }, null);
      toast("ok", t("Restored into {0}", name.trim()));
      close();
    }}>
      <p className="note">{dateTime(point.at)}. {t("Create an empty database first. ServerSave never writes over existing data.")}</p>
      <Field label={t("Empty database name")} hint={t("Same user and password as the original")}>
        <input type="text" required autoFocus value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {running && <ProgressLine p={running} />}
    </Dialog>
  );
}

export function RestorePoints({ job, db, name }: { job: Job; db?: Database; name: string }) {
  const status = useApp().statuses[jobKey(job)];
  const { query } = useUi();
  const { data, error, loading } = useRemote(() => api.snapshots(job), [job.kind, job.id, status?.last_change]);
  const [restoring, setRestoring] = useState<Snapshot | null>(null);
  const shown = data?.filter((s) => matches(query, dateTime(s.at)));
  useCount(shown?.length ?? null);

  const exportTo = async (s: Snapshot) => {
    const ext = job.kind === "files" ? "tar.gz" : "sql";
    const safe = name.replace(/[^\p{L}\p{N}._-]+/gu, "_");
    const path = await save({ defaultPath: `${safe}-${s.id.slice(0, 13)}.${ext}`, filters: [{ name: ext, extensions: [job.kind === "files" ? "gz" : "sql"] }] });
    if (!path) return;
    await api.export(job, s.id, path);
    toast("ok", t("Exported to {0}", path));
  };

  return (
    <>
      <div className="section"><h2>{t("Restore points")}</h2><Btn icon={FolderOpen} label={t("Open folder")} onClick={() => api.openFolder(job)} /></div>
      {error !== null && <Problem error={error} />}
      {!data && loading && <Loading />}
      {data?.length === 0 && <Empty icon={History} color="var(--faint)" title={t("No restore points yet")} text={t("The first one appears when a copy finishes")} />}
      {!!shown?.length && (
        <table>
          <thead><tr>
            <th>{t("Created")}</th><th style={{ width: 120 }} className="hide-s" /><th>{job.kind === "files" ? t("Files") : t("Rows")}</th><th /><th style={{ width: 120 }} />
          </tr></thead>
          <tbody>
            {shown.map((s) => (
              <tr key={s.id} className={job.kind === "files" ? "click" : ""} tabIndex={job.kind === "files" ? 0 : undefined}
                onClick={() => job.kind === "files" && go({ view: "snapshot", id: job.id, snapshot: s.id, path: "" })}
                onKeyDown={(e) => { if (job.kind === "files" && e.key === "Enter" && e.target === e.currentTarget) go({ view: "snapshot", id: job.id, snapshot: s.id, path: "" }); }}>
                <td>{dateTime(s.at)}</td>
                <td className="hide-s">{relative(s.at)}</td>
                <td>{job.kind === "files" ? plural(s.items, "1 file", "{0} files") : `${plural(s.items, "1 row", "{0} rows")}, ${plural(s.tables, "1 table", "{0} tables")}`}</td>
                <td title={s.warnings.join("\n")}>
                  {job.kind === "files"
                    ? [s.added && t("{0} added", s.added), s.modified && t("{0} changed", s.modified), s.removed && t("{0} removed", s.removed)].filter(Boolean).join(", ")
                    : !s.restorable && <span className="st warn"><i />{t("Structure missing, data only")}</span>}
                </td>
                <td><div className="rowacts">
                  <Btn iconOnly icon={ShieldCheck} label={t("Verify")} onClick={async () => toast("ok", t("Copy verified: {0} blocks are intact", number(await api.verify(job, s.id))))} />
                  <Btn iconOnly icon={Download} label={t("Export")} disabled={!s.restorable} onClick={() => exportTo(s)} />
                  {db && <Btn iconOnly icon={RotateCcw} label={t("Restore")} disabled={!s.restorable} onClick={() => setRestoring(s)} />}
                </div></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {restoring && db && <RestoreDialog db={db} point={restoring} close={() => setRestoring(null)} />}
    </>
  );
}

/** Error and warnings of the last run. */
export function LastResult({ k }: { k: string }) {
  const s = useApp().statuses[k];
  if (!s || s.phase === "running" || s.phase === "queued") return null;
  if (s.phase === "failed" || s.phase === "waiting_network") {
    return <Banner warn={s.phase === "waiting_network"} title={t(`err.${s.error_code}`)} text={s.error ?? ""} />;
  }
  return s.warnings.length ? <Banner warn title={t("With warnings")} text={s.warnings.join("\n")} /> : null;
}
