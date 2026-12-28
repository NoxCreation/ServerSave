import { Plus, Server as ServerIcon, SquareTerminal } from "lucide-react";
import type { Open } from "../App";
import { Btn, Empty, matches } from "../components";
import { t } from "../i18n";
import { openTab, useApp, useCount, useUi } from "../state";

export function TerminalPicker({ open }: { open: Open }) {
  const { servers } = useApp().config;
  const { query } = useUi();
  const shown = servers.filter((s) => matches(query, s.name, s.host));
  useCount(shown.length);
  if (!servers.length) {
    return (
      <div className="body"><Empty icon={SquareTerminal} color="var(--green)" title={t("No server yet")}>
        <Btn kind="solid" icon={Plus} label={t("Add server")} onClick={() => open({ kind: "server" })} />
      </Empty></div>
    );
  }
  return (
    <div className="body">
      <div className="section"><h2>{t("Open a terminal on")}</h2></div>
      <table><tbody>
        {shown.map((s) => {
          const start = () => openTab(s.id, s.name, { kind: "shell" });
          return (
            <tr key={s.id} className="click" tabIndex={0} onClick={start} onKeyDown={(e) => e.key === "Enter" && start()}>
              <td><div className="cell"><ServerIcon size={18} color="var(--violet)" /><span>{s.name}</span><small>{s.user}@{s.host}</small></div></td>
            </tr>
          );
        })}
      </tbody></table>
    </div>
  );
}
