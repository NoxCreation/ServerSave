import { Activity as ActivityIcon, Database as DatabaseIcon, FolderClosed } from "lucide-react";
import { Empty, matches } from "../components";
import { bytes, dateTime, t } from "../i18n";
import { useApp, useCount, useUi } from "../state";

const outcomes: Record<string, [string, string]> = {
  changed: ["ok", "New copy"], unchanged: ["", "No changes"], failed: ["bad", "Failed"], offline: ["warn", "Offline"],
};

export function Activity() {
  const { log } = useApp();
  const { query } = useUi();
  const shown = log.filter((l) => matches(query, l.name, l.detail, t(outcomes[l.outcome]?.[1] ?? "")));
  useCount(shown.length);
  if (!shown.length) {
    return <div className="body">{query ? <Empty title={t("Nothing matches “{0}”", query)} /> : <Empty icon={ActivityIcon} color="var(--pink)" title={t("No activity yet")} text={t("Copies and errors appear here")} />}</div>;
  }
  return (
    <div className="body">
      <table>
        <thead><tr><th style={{ width: 190 }}>{t("When")}</th><th>{t("Name")}</th><th style={{ width: 130 }}>{t("Result")}</th><th>{/* detail */}</th>
          <th className="num" style={{ width: 110 }}>{t("Downloaded")}</th><th className="num" style={{ width: 90 }}>{t("Duration")}</th></tr></thead>
        <tbody>
          {shown.map((l, i) => {
            const [cls, text] = outcomes[l.outcome] ?? ["", l.outcome];
            return (
              <tr key={`${l.at}${l.key}${i}`}>
                <td>{dateTime(l.at)}</td>
                <td><div className="cell">{l.key.startsWith("db:") ? <DatabaseIcon size={16} color="var(--blue)" /> : <FolderClosed size={16} color="var(--folder)" />}<span>{l.name}</span></div></td>
                <td><span className={`st ${cls}`}><i />{t(text)}</span></td>
                <td title={l.detail}>{l.detail.split("\n")[0]}</td>
                <td className="num">{l.downloaded ? bytes(l.downloaded) : ""}</td>
                <td className="num">{l.seconds.toFixed(1)} s</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
