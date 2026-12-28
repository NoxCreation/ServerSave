import { Camera, CreditCard, Globe, History, Pencil, Play, Plus, RotateCw, Server as ServerIcon, ShieldCheck, Square, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { api, type Json } from "../api";
import type { Open } from "../App";
import { Chart, type Point } from "../chart";
import { Connected, Operations } from "../cloud";
import { Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg, Switch } from "../components";
import { bytes, dateTime, locale, plural, t } from "../i18n";
import { fail, go, toast, useApp, useCount, useRemote, useUi } from "../state";
import { Toolbar } from "../toolbar";

const call = <T,>(operation: string, params: Json = {}, body: unknown = null) => api.cloud<T>("hostinger", operation, params, body);
interface Page<T> { data: T[]; meta?: { current_page: number; per_page: number; total: number } }
async function every<T>(operation: string, params: Json = {}): Promise<T[]> {
  const all: T[] = [];
  for (let page = 1; page <= 100; page++) {
    const r = await call<Page<T>>(operation, { ...params, page });
    all.push(...r.data);
    if (!r.data.length || !r.meta || page * r.meta.per_page >= r.meta.total) break;
  }
  return all;
}

interface Vm {
  id: number; firewall_group_id: number | null; plan: string | null; hostname: string; state: string; actions_lock: string; cpus: number; memory: number; disk: number;
  ipv4: { address: string }[] | null; template: { name: string } | null;
}
interface Backup { id: number; size?: number; restore_time: number; created_at: string; location?: string }
interface Snapshot { id: number; created_at: string; expires_at: string }
interface Action { id: number; name: string; state: string; created_at: string }
interface Firewall { id: number; name: string; is_synced: boolean; rules: Rule[] }
interface Rule { id: number; action: string; protocol: string; port: string | null; source: string; source_detail: string | null }
interface Domain { id: number; domain: string | null; status: string; expires_at: string | null }
interface Subscription { id: string; name: string; status: string; billing_period: number; billing_period_unit: string; currency_code: string; renewal_price: number; is_auto_renewed?: boolean; expires_at?: string | null; next_billing_at?: string | null }
interface DnsSet { name: string; type: string; ttl: number; records: { content: string; is_disabled: boolean }[] }

const words: Record<string, [string, string]> = {
  running: ["ok", "Running"], stopped: ["", "Stopped"], active: ["ok", "Active"], success: ["ok", "Done"], error: ["bad", "Failed"], suspended: ["bad", "Suspended"], expired: ["bad", "Expired"],
  not_renewing: ["warn", "Will not renew"], cancelled: ["", "Cancelled"], in_trial: ["ok", "Trial"], future: ["", "Not started"], paused: ["warn", "Paused"], failed: ["bad", "Failed"],
  pending_setup: ["warn", "Setup pending"], pending_verification: ["warn", "Verification pending"], starting: ["run", "Starting"], stopping: ["run", "Stopping"], creating: ["run", "Preparing"],
  started: ["run", "In progress"], created: ["run", "In progress"], sent: ["run", "In progress"], delayed: ["run", "In progress"], restoring: ["run", "Restoring"], recovery: ["warn", "Recovery mode"],
};
const Word = ({ s }: { s: string }) => <span className={`st ${words[s]?.[0] ?? ""}`}><i />{t(words[s]?.[1] ?? s)}</span>;
const day = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString(locale, { day: "numeric", month: "short", year: "numeric" }) : "");
const MB = 1024 * 1024;

/** The parts every list shares: loading, error, nothing and the table. */
function List<T>({ list, shown, icon, none, children }: { list: { data: T[] | null; error: unknown; again: () => Promise<void> }; shown: number; icon: typeof Globe; none: string; children: ReactNode }) {
  const { query } = useUi();
  useCount(list.data ? shown : null);
  return (
    <>
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {!list.data && list.error === null && <Loading />}
      {list.data && (shown ? <table>{children}</table> : <Empty icon={icon} color="var(--violet)" title={query ? t("Nothing matches “{0}”", query) : t(none)} />)}
    </>
  );
}

/** What turns a VPS on and off. `done` runs after the service accepts the order. */
function Power({ vm, open, done, small }: { vm: Vm; open: Open; done: () => Promise<unknown>; small?: boolean }) {
  const act = (operation: string) => async () => { await call(operation, { virtualMachineId: vm.id }); toast("ok", t("Started. It can take several minutes"), vm.hostname); await done(); };
  const locked = vm.actions_lock === "locked";
  if (vm.state !== "running") return <Btn iconOnly={small} icon={Play} label={t("Start")} disabled={locked} onClick={act("VPS_startVirtualMachineV1")} />;
  return <>
    <Btn iconOnly={small} icon={RotateCw} label={t("Restart")} disabled={locked} onClick={() => open({ kind: "ask", ask: { title: t("Restart {0}?", vm.hostname), text: t("Everything it serves is offline for a moment."), action: t("Restart"), run: act("VPS_restartVirtualMachineV1") } })} />
    <Btn iconOnly={small} icon={Square} label={t("Turn off")} disabled={locked} onClick={() => open({ kind: "ask", ask: { title: t("Turn off {0}?", vm.hostname), text: t("Everything it serves stays offline until you start it again."), action: t("Turn off"), run: act("VPS_stopVirtualMachineV1") } })} />
  </>;
}

function Machines({ open }: { open: Open }) {
  const { servers } = useApp().config;
  const { query } = useUi();
  const list = useRemote(() => call<Vm[]>("VPS_getVirtualMachinesV1"), [], 30000);
  const shown = (list.data ?? []).filter((v) => matches(query, v.hostname, v.plan, v.ipv4?.[0]?.address));
  const enter = (v: Vm) => go({ view: "vps", id: String(v.id), name: v.hostname });
  return (
    <List list={list} shown={shown.length} icon={ServerIcon} none="No VPS in this account">
      <thead><tr><th>{t("Name")}</th><th>{t("Status")}</th><th>{t("Plan")}</th><th>{t("Address")}</th><th className="hide-s">{t("System")}</th><th style={{ width: 170 }} /><th style={{ width: 90 }} /></tr></thead>
      <tbody>{shown.map((v) => {
        const ip = v.ipv4?.[0]?.address;
        const known = servers.find((s) => s.host === ip || s.host === v.hostname);
        return (
          <tr key={v.id} className="click" tabIndex={0} onClick={() => enter(v)} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && enter(v)}>
            <td><div className="cell"><ServerIcon size={17} color="var(--violet)" /><span>{v.hostname}</span></div></td><td><Word s={v.state} /></td><td>{v.plan}</td><td><span className="sel">{ip}</span></td><td className="hide-s">{v.template?.name}</td>
            <td>{known ? <span className="note">{t("Connected as {0}", known.name)}</span> : ip && <Btn icon={Plus} label={t("Add server")} onClick={() => open({ kind: "server", host: ip, name: v.hostname })} />}</td>
            <td><div className="rowacts"><Power small vm={v} open={open} done={list.again} /></div></td>
          </tr>
        );
      })}</tbody>
    </List>
  );
}

function Domains() {
  const { query } = useUi();
  const list = useRemote(() => call<Domain[]>("domains_getDomainListV1"), []);
  const shown = (list.data ?? []).filter((d) => d.domain && matches(query, d.domain));
  return (
    <List list={list} shown={shown.length} icon={Globe} none="No domains yet">
      <thead><tr><th>{t("Domain")}</th><th>{t("Status")}</th><th>{t("Expires")}</th></tr></thead>
      <tbody>{shown.map((d) => (
        <tr key={d.id} className="click" tabIndex={0} onClick={() => go({ view: "domain", id: d.domain! })} onKeyDown={(e) => e.key === "Enter" && go({ view: "domain", id: d.domain! })}>
          <td><div className="cell"><Globe size={17} color="var(--violet)" /><span>{d.domain}</span></div></td><td><Word s={d.status} /></td><td>{day(d.expires_at)}</td>
        </tr>
      ))}</tbody>
    </List>
  );
}

const units: Record<string, [string, string]> = { day: ["1 day", "{0} days"], week: ["1 week", "{0} weeks"], month: ["1 month", "{0} months"], year: ["1 year", "{0} years"] };

function Subscriptions({ open }: { open: Open }) {
  const { query } = useUi();
  const list = useRemote(() => call<Subscription[]>("billing_getSubscriptionListV1"), []);
  const shown = (list.data ?? []).filter((s) => matches(query, s.name));
  const renew = async (s: Subscription, on: boolean) => {
    await call(on ? "billing_enableAutoRenewalV1" : "billing_disableAutoRenewalV1", { subscriptionId: s.id });
    await list.again();
  };
  return (
    <List list={list} shown={shown.length} icon={CreditCard} none="No subscriptions">
      <thead><tr><th>{t("Name")}</th><th>{t("Status")}</th><th className="num">{t("Renewal price")}</th><th>{t("Period")}</th><th>{t("Next charge")}</th><th>{t("Automatic renewal")}</th></tr></thead>
      <tbody>{shown.map((s) => (
        <tr key={s.id}>
          <td><div className="cell"><CreditCard size={17} color="var(--violet)" /><span>{s.name}</span></div></td><td><Word s={s.status} /></td>
          <td className="num">{(s.renewal_price / 100).toLocaleString(locale, { style: "currency", currency: s.currency_code })}</td>
          <td>{units[s.billing_period_unit] ? plural(s.billing_period, ...units[s.billing_period_unit]) : `${s.billing_period} ${s.billing_period_unit}`}</td><td>{day(s.next_billing_at ?? s.expires_at)}</td>
          <td>{s.is_auto_renewed !== undefined && <Switch label={t("Automatic renewal")} on={s.is_auto_renewed} set={(on) => on ? void renew(s, true).catch(fail) : open({ kind: "ask", ask: {
            title: t("Stop renewing {0}?", s.name), text: t("The service ends when the period already paid is over."), action: t("Stop renewing"), run: () => renew(s, false),
          } })} />}</td>
        </tr>
      ))}</tbody>
    </List>
  );
}

const periods = [["daily", "Day"], ["weekly", "Week"], ["monthly", "Month"], ["6months", "6 months"]] as [string, string][];
interface Sample { timestamp: number | null; cpu_usage: { avg: number | null } | null; memory: { used_avg: number | null } | null; disk: { used_avg: number | null } | null; bandwidth: { total: number | null } | null }

function Metrics({ vm }: { vm: Vm }) {
  const [period, setPeriod] = useState("daily");
  const r = useRemote(async () => ({ period, points: (await call<{ points: Sample[] }>("VPS_getMetricsV2", { virtualMachineId: vm.id, period })).points }), [vm.id, period]);
  const rows = (r.data?.points ?? []).filter((p) => p.timestamp !== null);
  const line = (f: (s: Sample) => number | null | undefined): Point[] => rows.map((s) => ({ at: s.timestamp! * 1000, value: f(s) ?? null }));
  const when = (at: number) => dateTime(at);
  return (
    <section>
      <div className="section"><h2>{t("Usage")}</h2><Seg value={period} set={setPeriod} options={periods.map(([v, l]) => [v, t(l)])} /></div>
      {r.error !== null && <Problem error={r.error} retry={r.again} />}
      {!r.data && r.error === null && <Loading />}
      {r.data && <div className="charts">
        <Chart title="CPU" points={line((s) => s.cpu_usage?.avg)} max={100} format={(n) => `${n.toLocaleString(locale, { maximumFractionDigits: 1 })} %`} when={when} />
        <Chart title={t("Memory")} points={line((s) => s.memory?.used_avg)} max={vm.memory * MB} format={bytes} when={when} />
        <Chart title={t("Disk")} points={line((s) => s.disk?.used_avg)} max={vm.disk * MB} format={bytes} when={when} />
        <Chart title={t("Network")} points={line((s) => s.bandwidth?.total)} format={bytes} when={when} />
      </div>}
    </section>
  );
}

const protocols = ["TCP", "UDP", "ICMP", "SSH", "HTTP", "HTTPS", "MySQL", "PostgreSQL", "any"];

function RuleForm({ firewall, close, done }: { firewall: number; close: () => void; done: () => Promise<void> }) {
  const [r, setR] = useState({ protocol: "TCP", port: "", from: "" });
  return (
    <Dialog title={t("Allow access")} close={close} action={t("Allow")} submit={async () => {
      const from = r.from.trim();
      await call("VPS_createFirewallRuleV1", { firewallId: firewall }, { protocol: r.protocol, port: r.port.trim() || "any", source: from ? "custom" : "any", source_detail: from || "any" });
      await done();
      close();
    }}>
      <div className="row">
        <Field label={t("Type")}><select value={r.protocol} onChange={(e) => setR({ ...r, protocol: e.target.value })}>{protocols.map((p) => <option key={p}>{p}</option>)}</select></Field>
        <Field label={t("Port")} hint={t("One, or a range such as 8000:8100")}><input type="text" required={["TCP", "UDP"].includes(r.protocol)} pattern="\d+(:\d+)?" value={r.port} onChange={(e) => setR({ ...r, port: e.target.value })} /></Field>
      </div>
      <Field label={t("From")} hint={t("Empty means anyone. Use an address such as 203.0.113.10 or a range such as 203.0.113.0/24 to limit it.")}><input type="text" value={r.from} onChange={(e) => setR({ ...r, from: e.target.value })} /></Field>
    </Dialog>
  );
}

function Walls({ vm, open, changed }: { vm: Vm; open: Open; changed: () => Promise<void> }) {
  const list = useRemote(() => every<Firewall>("VPS_getFirewallListV1"), []);
  const [adding, setAdding] = useState(false);
  const { servers } = useApp().config;
  const wall = list.data?.find((f) => f.id === vm.firewall_group_id);
  // Nothing changes on the server until the firewall is chosen for it.
  const create = async () => {
    const ssh = servers.find((s) => vm.ipv4?.some((i) => i.address === s.host))?.port ?? 22;
    const made = await call<Firewall>("VPS_createNewFirewallV1", {}, { name: "Web + SSH" });
    for (const port of [ssh, 80, 443])
      await call("VPS_createFirewallRuleV1", { firewallId: made.id }, { protocol: "TCP", port: String(port), source: "any", source_detail: "any" });
    await list.again();
    toast("ok", t("Firewall created"), t("Choose it in the list to use it on this server"));
  };
  const sync = async (id: number) => { await call("VPS_syncFirewallToAllAssignedVMsV1", { firewallId: id }); await list.again(); };
  return (
    <section>
      <div className="section"><h2>{t("Firewall")}</h2>
        {wall && <Btn icon={Plus} label={t("Allow access")} onClick={() => setAdding(true)} />}
        {wall && !wall.is_synced && <Btn kind="solid" icon={RotateCw} label={t("Apply changes")} onClick={() => sync(wall.id)} />}
        {!!list.data?.length && <select aria-label={t("Firewall")} style={{ width: 200 }} value={wall?.id ?? ""} onChange={(e) => {
          const id = Number(e.target.value);
          const next = list.data!.find((f) => f.id === id);
          open({ kind: "ask", ask: {
            title: next ? t("Use the firewall {0}?", next.name) : t("Turn off the firewall?"),
            text: next ? t("Only what its rules allow gets in. Without a rule for SSH you lose access to this server.") : t("Every port of the server becomes reachable from the internet."),
            action: next ? t("Use it") : t("Turn it off"),
            run: async () => {
              await (next ? call("VPS_activateFirewallV1", { firewallId: id, virtualMachineId: vm.id }) : call("VPS_deactivateFirewallV1", { firewallId: wall!.id, virtualMachineId: vm.id }));
              await changed();
            },
          } });
        }}><option value="">{t("Without firewall")}</option>{list.data.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}</select>}
      </div>
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {list.data?.length === 0 && <div className="row"><p className="note">{t("There is no firewall in this account. The new one lets in SSH and the web only, and does nothing until you choose it.")}</p>
        <Btn kind="line" className="fixed" icon={ShieldCheck} label={t("Create firewall")} onClick={create} /></div>}
      {wall && (wall.rules.length ? <table>
        <thead><tr><th>{t("Type")}</th><th>{t("Port")}</th><th>{t("From")}</th><th>{t("Effect")}</th><th style={{ width: 60 }} /></tr></thead>
        <tbody>{wall.rules.map((r) => (
          <tr key={r.id}><td>{r.protocol}</td><td>{r.port}</td><td>{r.source === "any" ? t("Anyone") : r.source_detail}</td><td><span className={`st ${r.action === "accept" ? "ok" : "bad"}`}><i />{t(r.action === "accept" ? "Allowed" : "Blocked")}</span></td>
            <td><div className="rowacts"><Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: {
              title: t("Delete the rule for {0}?", `${r.protocol} ${r.port ?? ""}`.trim()), text: t("That access is closed when you apply the changes. Do not delete the one for SSH, or you lose access to the server."), action: t("Delete"),
              run: async () => { await call("VPS_deleteFirewallRuleV1", { firewallId: wall.id, ruleId: r.id }); await list.again(); },
            } })} /></div></td></tr>
        ))}</tbody>
      </table> : <p className="note">{t("This firewall has no rules, so nothing gets in")}</p>)}
      {adding && wall && <RuleForm firewall={wall.id} close={() => setAdding(false)} done={list.again} />}
    </section>
  );
}

function Recovery({ vm, open }: { vm: Vm; open: Open }) {
  const id = { virtualMachineId: vm.id };
  const snapshot = useRemote(async () => {
    // Without a snapshot the service may answer with an error or with nothing.
    try { return await call<Snapshot | null>("VPS_getSnapshotV1", id); } catch (e) {
      if (String((e as { detail?: string }).detail).startsWith("404")) return null;
      throw e;
    }
  }, [vm.id]);
  const backups = useRemote(() => every<Backup>("VPS_getBackupsV1", id), [vm.id]);
  const s = snapshot.data?.id ? snapshot.data : null;
  const started = () => toast("ok", t("Started. It can take several minutes"));
  const create = async () => { await call("VPS_createSnapshotV1", id); started(); };
  const lost = t("The whole disk goes back to that moment. Everything saved after it is lost, and the server is off meanwhile.");
  return (
    <section>
      <div className="section"><h2>{t("Snapshot and backups of the whole server")}</h2>
        <Btn icon={Camera} label={t("Take snapshot")} onClick={() => (s ? open({ kind: "ask", ask: { title: t("Replace the snapshot?"), text: t("Hostinger keeps only one. The one from {0} is replaced.", dateTime(s.created_at)), action: t("Replace"), run: create } }) : create())} /></div>
      {snapshot.error !== null && <Problem error={snapshot.error} retry={snapshot.again} />}
      {backups.error !== null && <Problem error={backups.error} retry={backups.again} />}
      {backups.data?.length === 0 && !s && <p className="note">{t("None yet")}</p>}
      {(s || !!backups.data?.length) && <table>
        <thead><tr><th>{t("When")}</th><th>{t("Type")}</th><th className="num">{t("Size")}</th><th style={{ width: 90 }} /></tr></thead>
        <tbody>
          {s && <tr><td>{dateTime(s.created_at)}</td><td title={s.expires_at && dateTime(s.expires_at)}>{t("Snapshot, kept until {0}", day(s.expires_at))}</td><td /><td><div className="rowacts">
            <Btn iconOnly icon={History} label={t("Restore")} onClick={() => open({ kind: "ask", ask: { title: t("Restore {0}?", vm.hostname), text: lost, action: t("Restore"), run: async () => { await call("VPS_restoreSnapshotV1", id); started(); } } })} />
            <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: { title: t("Delete the snapshot?"), text: t("This cannot be undone."), action: t("Delete"), run: async () => { await call("VPS_deleteSnapshotV1", id); await snapshot.again(); } } })} />
          </div></td></tr>}
          {backups.data?.map((b) => <tr key={b.id}><td>{dateTime(b.created_at)}</td><td>{t("Backup by Hostinger")}</td><td className="num">{b.size ? bytes(b.size) : ""}</td><td><div className="rowacts">
            <Btn iconOnly icon={History} label={t("Restore")} onClick={() => open({ kind: "ask", ask: { title: t("Restore {0}?", vm.hostname), text: lost, action: t("Restore"), run: async () => { await call("VPS_restoreBackupV1", { ...id, backupId: b.id }); started(); } } })} />
          </div></td></tr>)}
        </tbody>
      </table>}
    </section>
  );
}

export function VpsPage({ id, open }: { id: string; open: Open }) {
  const params = { virtualMachineId: Number(id) };
  const one = useRemote(async () => (await call<Vm[]>("VPS_getVirtualMachinesV1")).find((v) => String(v.id) === id) ?? null, [id], 15000);
  const actions = useRemote(async () => (await call<Page<Action>>("VPS_getActionsV1", params)).data, [id], 15000);
  useCount(null);
  const vm = one.data;
  const locked = vm?.actions_lock === "locked";
  return (
    <Connected service="hostinger"><div className="body">
      {vm && <Toolbar><Power vm={vm} open={open} done={async () => { await one.again(); await actions.again(); }} /></Toolbar>}
      {one.error !== null && <Problem error={one.error} retry={one.again} />}
      {!vm && one.error === null && (one.loading ? <Loading /> : <Empty icon={ServerIcon} color="var(--violet)" title={t("This VPS is no longer in the account")} />)}
      {vm && <>
        <dl className="facts">
          <div><dt>{t("Status")}</dt><dd><Word s={vm.state} /></dd></div><div><dt>{t("Address")}</dt><dd className="sel">{vm.ipv4?.map((i) => i.address).join(", ")}</dd></div>
          <div><dt>{t("Plan")}</dt><dd>{vm.plan}</dd></div><div><dt>CPU</dt><dd>{t("{0} cores", vm.cpus)}</dd></div><div><dt>{t("Memory")}</dt><dd>{bytes(vm.memory * MB)}</dd></div>
          <div><dt>{t("Disk")}</dt><dd>{bytes(vm.disk * MB)}</dd></div><div><dt>{t("System")}</dt><dd>{vm.template?.name}</dd></div>
        </dl>
        {locked && <p className="note">{t("Hostinger is working on this server. Its actions come back when it finishes.")}</p>}
        <Metrics vm={vm} />
        <Walls vm={vm} open={open} changed={one.again} />
        <Recovery vm={vm} open={open} />
        {!!actions.data?.length && <section>
          <div className="section"><h2>{t("Latest actions")}</h2></div>
          <table><tbody>{actions.data.slice(0, 10).map((a) => <tr key={a.id}><td>{a.name}</td><td><Word s={a.state} /></td><td>{dateTime(a.created_at)}</td></tr>)}</tbody></table>
        </section>}
      </>}
    </div></Connected>
  );
}

const kinds = ["A", "AAAA", "CNAME", "ALIAS", "TXT", "MX", "NS", "SRV", "CAA"];
interface Entry { name: string; type: string; content: string; ttl: number }

function EntryForm({ domain, entry, close, done }: { domain: string; entry?: Entry; close: () => void; done: () => Promise<void> }) {
  const [e, setE] = useState<Entry>(entry ?? { name: "", type: "A", content: "", ttl: 14400 });
  return (
    <Dialog title={entry ? t("Edit record") : t("Add record")} close={close} submit={async () => {
      const name = e.name.trim() || "@";
      const content = e.content.trim();
      if (entry) await call("DNS_updateOneDNSRecordV1", { domain }, { name: entry.name, type: entry.type, content: entry.content, new_content: content, ttl: e.ttl });
      else await call("DNS_addDNSRecordV1", { domain }, { name, type: e.type, content, ttl: e.ttl });
      await done();
      close();
    }}>
      <div className="row">
        <Field className="fit" label={t("Type")}><select disabled={!!entry} value={e.type} onChange={(x) => setE({ ...e, type: x.target.value })}>{(kinds.includes(e.type) ? kinds : [e.type]).map((k) => <option key={k}>{k}</option>)}</select></Field>
        <Field label={t("Name")} hint={t("@ is {0}", domain)}><input type="text" disabled={!!entry} placeholder="www" value={e.name} onChange={(x) => setE({ ...e, name: x.target.value })} /></Field>
        <Field className="fit" label={t("Seconds")}><input type="number" required min={60} max={604800} value={e.ttl} onChange={(x) => setE({ ...e, ttl: Number(x.target.value) })} /></Field>
      </div>
      <Field label={t("Content")}><input type="text" required autoFocus={!!entry} value={e.content} onChange={(x) => setE({ ...e, content: x.target.value })} /></Field>
    </Dialog>
  );
}

export function DomainPage({ domain, open }: { domain: string; open: Open }) {
  const { query } = useUi();
  const [form, setForm] = useState<{ entry?: Entry } | null>(null);
  const info = useRemote(() => call<{ status?: string; expires_at?: string; name_servers?: Record<string, string | null> }>("domains_getDomainDetailsV1", { domain }), [domain]);
  const list = useRemote(async () => (await call<DnsSet[]>("DNS_getDNSRecordsV1", { domain })).flatMap((s) => s.records.map((r) => ({ name: s.name, type: s.type, ttl: s.ttl, content: r.content }))), [domain]);
  const shown = (list.data ?? []).filter((r) => matches(query, r.name, r.type, r.content));
  const servers = Object.values(info.data?.name_servers ?? {}).filter((x): x is string => !!x);
  return (
    <Connected service="hostinger"><div className="body">
      <Toolbar><Btn icon={Plus} label={t("Add record")} onClick={() => setForm({})} /></Toolbar>
      {info.data && <dl className="facts">{info.data.status && <div><dt>{t("Status")}</dt><dd><Word s={info.data.status} /></dd></div>}<div><dt>{t("Expires")}</dt><dd>{day(info.data.expires_at)}</dd></div>
        {servers.length > 0 && <div><dt>{t("Name servers")}</dt><dd className="sel">{servers.join(", ")}</dd></div>}</dl>}
      {servers.some((s) => s.endsWith(".cloudflare.com")) && <p className="note">{t("This domain uses Cloudflare. The records that count are the ones there, not these.")}</p>}
      <List list={list} shown={shown.length} icon={Globe} none="No records yet">
        <thead><tr><th style={{ width: 80 }}>{t("Type")}</th><th>{t("Name")}</th><th>{t("Content")}</th><th className="num">{t("Seconds")}</th><th style={{ width: 90 }} /></tr></thead>
        <tbody>{shown.map((r) => (
          <tr key={r.type + r.name + r.content}><td>{r.type}</td><td className="main">{r.name}</td><td title={r.content}><span className="sel">{r.content}</span></td><td className="num">{r.ttl}</td>
            <td><div className="rowacts"><Btn iconOnly icon={Pencil} label={t("Edit")} onClick={() => setForm({ entry: r })} />
              <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: {
                title: t("Delete {0}?", `${r.type} ${r.name}`), text: t("Whatever depends on this record stops working. {0}", r.content), action: t("Delete"),
                run: async () => { await call("DNS_deleteDNSRecordsV1", { domain }, { filters: [{ name: r.name, type: r.type, content: r.content }] }); await list.again(); },
              } })} /></div></td></tr>
        ))}</tbody>
      </List>
      {form && <EntryForm domain={domain} entry={form.entry} close={() => setForm(null)} done={list.again} />}
    </div></Connected>
  );
}

export function Hostinger({ open }: { open: Open }) {
  const [tab, setTab] = useState<"vps" | "domains" | "billing" | "all">("vps");
  return (
    <Connected service="hostinger"><div className="body">
      <div className="tabs"><Seg value={tab} set={setTab} options={[["vps", "VPS"], ["domains", t("Domains")], ["billing", t("Subscriptions")], ["all", t("All operations")]]} /></div>
      {tab === "vps" ? <Machines open={open} /> : tab === "domains" ? <Domains /> : tab === "billing" ? <Subscriptions open={open} /> : <Operations service="hostinger" />}
    </div></Connected>
  );
}
