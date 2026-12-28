import { Pencil, Table2, Trash2 } from "lucide-react";
import { useEffect } from "react";
import { api, jobKey, type Job } from "../api";
import type { Open } from "../App";
import { Btn, LastCopy, StatusText } from "../components";
import { bytes, every, number, relative, t } from "../i18n";
import { go, refreshState, useApp } from "../state";
import { Toolbar } from "../toolbar";
import { RunButton } from "./Home";
import { LastResult, RestorePoints } from "./RestorePoints";

export function DatabasePage({ id, open }: { id: string; open: Open }) {
  const { config, statuses } = useApp();
  const d = config.databases.find((x) => x.id === id);
  useEffect(() => { if (!d) go({ view: "databases" }); }, [d]);
  if (!d) return null;
  const job: Job = { kind: "database", id };
  const s = statuses[jobKey(job)];
  return (
    <div className="body">
      <Toolbar>
        <Btn icon={Pencil} label={t("Edit")} onClick={() => open({ kind: "database", id })} />
        <Btn icon={Trash2} label={t("Remove")} onClick={() => open({ kind: "ask", ask: {
          title: t("Remove {0}?", d.name), action: t("Remove"), text: t("Automatic copies stop. The copies already on this computer stay in the backup folder."),
          run: async () => { await api.removeDatabase(id); go({ view: "databases" }); await refreshState(); },
        } })} />
        <Btn icon={Table2} label={t("See the data")} onClick={() => go({ view: "data", id })} />
        <RunButton job={job} solid />
      </Toolbar>
      <LastResult k={jobKey(job)} />
      <dl className="facts">
        <div style={{ minWidth: 170 }}><dt>{t("Status")}</dt><dd><StatusText k={jobKey(job)} enabled={d.enabled} /></dd></div>
        <div><dt>{t("Last copy")}</dt><dd>{s?.last_ok ? <LastCopy s={s} /> : t("Never copied")}</dd></div>
        <div><dt>{t("Next")}</dt><dd>{(d.enabled && s?.next && relative(s.next)) || t("Off")}</dd></div>
        <div><dt>{t("Frequency")}</dt><dd>{every(d.interval_min ?? config.settings.db_interval_min)}</dd></div>
        {s?.last_ok && <>
          <div><dt>{t("Rows")}</dt><dd>{number(s.items)}</dd></div>
          <div><dt>{t("Downloaded last time")}</dt><dd>{bytes(s.downloaded)}</dd></div>
          <div><dt>{t("On disk")}</dt><dd>{bytes(s.size)}</dd></div>
        </>}
      </dl>
      <RestorePoints job={job} db={d} name={d.name} />
    </div>
  );
}
