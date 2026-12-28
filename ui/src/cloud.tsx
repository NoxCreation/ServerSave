import { Cloud, ExternalLink, KeyRound, Play, TriangleAlert } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { api, type Json, type Operation, type Param, type Service } from "./api";
import { Btn, Dialog, Empty, Field, Loading, matches, Problem } from "./components";
import { t } from "./i18n";
import { refreshState, toast, useApp, useCount, useRemote, useUi } from "./state";

export const services: Record<Service, { name: string; color: string; steps: string }> = {
  hostinger: {
    name: "Hostinger", color: "var(--violet)",
    steps: "Open the API page of your Hostinger account, create a token and paste it here.",
  },
  cloudflare: {
    name: "Cloudflare", color: "var(--orange)",
    steps: "Open the API tokens page of your Cloudflare account and create a custom token. For domains and DNS give it the permissions Zone Edit, DNS Edit, Zone Settings Edit and Cache Purge. Add others only for what you want to manage from here.",
  },
  github: { name: "GitHub", color: "var(--soft)", steps: "" },
};

export function ConnectDialog({ service, close }: { service: Service; close: () => void }) {
  const s = services[service];
  const [token, setToken] = useState("");
  return (
    <Dialog title={t("Connect {0}", s.name)} close={close} action={t("Connect")} disabled={!token.trim()} submit={async () => {
      await api.connect(service, token.trim());
      await refreshState();
      toast("ok", t("Connected to {0}", s.name));
      close();
    }}>
      <p style={{ color: "var(--soft)" }}>{t(s.steps)}</p>
      <div><Btn kind="line" icon={ExternalLink} label={t("Open {0}", s.name)} onClick={() => api.openAccount(service)} /></div>
      <Field label={t("API token")} hint={t("It is saved in the Windows Credential Manager. The assistant can use the account with your approval but never sees the token.")}>
        <input type="password" autoFocus required autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} />
      </Field>
    </Dialog>
  );
}

/** Shows the content only when the account is connected. */
export function Connected({ service, children }: { service: Service; children: ReactNode }) {
  const [asking, setAsking] = useState(false);
  const s = services[service];
  if (useApp()[service]) return children;
  return (
    <div className="body">
      <Empty icon={Cloud} color={s.color} title={t("Connect {0}", s.name)}
        text={t(service === "hostinger" ? "Manage your VPSs, domains, DNS and subscriptions from here" : "Manage your domains, DNS records and their settings from here")}>
        <Btn kind="solid" icon={KeyRound} label={t("Connect")} onClick={() => setAsking(true)} />
      </Empty>
      {asking && <ConnectDialog service={service} close={() => setAsking(false)} />}
    </div>
  );
}

const risks: Record<Operation["risk"], [string, string]> = {
  read: ["ok", "Only reads"], change: ["warn", "Makes changes"], danger: ["bad", "Can cut service or lose data"],
};

/** An example request built from the schema, with only the required fields when it says which ones they are. */
function example(s: Json | undefined, deep = 0): unknown {
  if (!s || deep > 5) return null;
  if (s.example !== undefined) return s.example;
  const pick = (s.anyOf ?? s.oneOf ?? s.allOf) as Json[] | undefined;
  if (pick) return example(pick[0], deep + 1);
  if (Array.isArray(s.enum)) return s.enum[0];
  if (s.type === "object" || s.properties) {
    const required = s.required as string[] | undefined;
    const fields = Object.entries((s.properties ?? {}) as Record<string, Json>);
    return Object.fromEntries(fields.filter(([k]) => !required?.length || required.includes(k)).map(([k, v]) => [k, example(v, deep + 1)]));
  }
  if (s.type === "array") return [example(s.items as Json, deep + 1)];
  return s.type === "string" ? "" : s.type === "boolean" ? false : s.type === "integer" || s.type === "number" ? 0 : null;
}

/** The value of a form field in the type the service expects; undefined leaves it out. */
function typed(p: Param, text: string): unknown {
  if (!text.trim()) return undefined;
  if (p.type === "boolean") return text === "true";
  if (p.type === "integer" || p.type === "number") return Number(text);
  if (p.type === "array") return text.split(",").map((x) => x.trim()).filter(Boolean);
  return text.trim();
}

function RunDialog({ service, op, close }: { service: Service; op: Operation; close: () => void }) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [body, setBody] = useState(() => (op.body ? JSON.stringify(example(op.body), null, 2) : ""));
  const [sure, setSure] = useState(false);
  const [result, setResult] = useState<{ value: unknown } | null>(null);
  const [cls, risk] = risks[op.risk];
  const change = (name: string, v: string) => setValues({ ...values, [name]: v });
  const run = async () => {
    let sent: unknown = null;
    if (op.body && body.trim()) {
      try { sent = JSON.parse(body); } catch (e) { throw { code: "invalid", detail: (e as Error).message }; }
    }
    const params = Object.fromEntries(op.params.map((p) => [p.name, typed(p, values[p.name] ?? "")]).filter(([, v]) => v !== undefined));
    setResult(null);
    setResult({ value: await api.cloud(service, op.id, params, sent) });
    setSure(false);
  };
  return (
    <Dialog wide title={op.title} close={close} action={t("Run")} danger={op.risk === "danger"} disabled={op.risk !== "read" && !sure} submit={run}>
      <div>
        <span className={`st ${cls}`}><i />{t(risk)}</span>
        <p className="code note">{op.method} {op.path}</p>
        {op.about && op.about !== op.title && <p className="note about">{op.about}</p>}
      </div>
      {result && <pre className="code finger result">{result.value === null ? t("Done") : typeof result.value === "string" ? result.value : JSON.stringify(result.value, null, 2)}</pre>}
      {op.params.length > 0 && <div className="fields">
        {[...op.params].sort((a, b) => Number(b.required) - Number(a.required)).map((p) => (
          <Field key={p.name} label={p.required ? p.name : t("{0} (optional)", p.name)} hint={p.about}>
            {p.enum || p.type === "boolean"
              ? <select required={p.required} value={values[p.name] ?? ""} onChange={(e) => change(p.name, e.target.value)}><option value="" />{(p.enum ?? ["true", "false"]).map((v) => <option key={v}>{v}</option>)}</select>
              : <input type={p.type === "integer" || p.type === "number" ? "number" : "text"} step="any" required={p.required} value={values[p.name] ?? ""} onChange={(e) => change(p.name, e.target.value)} />}
          </Field>
        ))}
      </div>}
      {op.body && <Field label={t("Data (JSON)")} hint={t("This is an example. Replace its values with yours.")}>
        <textarea className="code" rows={8} spellCheck={false} value={body} onChange={(e) => setBody(e.target.value)} />
      </Field>}
      {op.risk !== "read" && <label className="check"><input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} />{t("I reviewed the data and want to run it on my account")}</label>}
    </Dialog>
  );
}

const catalogs: Partial<Record<Service, Operation[]>> = {};

/** Everything the service offers, including what has no screen of its own. */
export function Operations({ service }: { service: Service }) {
  const { query } = useUi();
  const [group, setGroup] = useState("");
  const [running, setRunning] = useState<Operation | null>(null);
  const { data, error } = useRemote(async () => (catalogs[service] ??= await api.operations(service)), [service]);
  const groups = useMemo(() => [...new Set((data ?? []).map((o) => o.group))].sort(), [data]);
  const words = query.trim().split(/\s+/);
  const shown = (data ?? []).filter((o) => (!group || o.group === group) && words.every((w) => matches(w, o.title, o.group, o.path)));
  useCount(data ? shown.length : null);
  if (error !== null) return <Problem error={error} />;
  if (!data) return <Loading />;
  return (
    <>
      <div className="section">
        <p className="note grow">{t("Everything {0} allows, with the names it uses in its documentation", services[service].name)}</p>
        <select aria-label={t("Group")} style={{ width: 280 }} value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">{t("All groups")}</option>{groups.map((g) => <option key={g}>{g}</option>)}
        </select>
      </div>
      {shown.length > 0 ? <table className="fit">
        <thead><tr><th>{t("Name")}</th><th style={{ width: "28%" }}>{t("Group")}</th><th style={{ width: 185 }}>{t("Effect")}</th><th style={{ width: 60 }} /></tr></thead>
        <tbody>
          {shown.slice(0, 200).map((o) => (
            <tr key={o.id} className="click" tabIndex={0} onClick={() => setRunning(o)} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && setRunning(o)}>
              <td title={o.path}><div className="cell"><span>{o.title}</span>{o.secret && <KeyRound size={14} color="var(--folder)" aria-label={t("Handles credentials")} />}</div></td>
              <td>{o.group}</td>
              <td><span className={`st ${risks[o.risk][0]}`}><i />{t(risks[o.risk][1])}</span></td>
              <td><div className="rowacts"><Btn iconOnly icon={o.risk === "danger" ? TriangleAlert : Play} label={t("Open")} onClick={() => setRunning(o)} /></div></td>
            </tr>
          ))}
        </tbody>
      </table> : <Empty icon={Cloud} color={services[service].color} title={t("Nothing matches “{0}”", query)} />}
      {shown.length > 200 && <p className="note more">{t("These are the first 200. Search or choose a group to see the others.")}</p>}
      {running && <RunDialog key={running.id} service={service} op={running} close={() => setRunning(null)} />}
    </>
  );
}
