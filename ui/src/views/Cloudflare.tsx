import { save } from "@tauri-apps/plugin-dialog";
import { Eraser, Globe, Pencil, Plus, RefreshCw, Trash2, Upload } from "lucide-react";
import { useState } from "react";
import { api, type Json } from "../api";
import type { Open } from "../App";
import { Connected, Operations } from "../cloud";
import { Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg, Switch, Toggle } from "../components";
import { t } from "../i18n";
import { fail, go, toast, useApp, useCount, useRemote, useUi } from "../state";
import { Toolbar } from "../toolbar";

interface Page<T> { result: T[]; result_info?: { total_pages?: number } }
interface Zone { id: string; name: string; status: string; paused: boolean; name_servers?: string[]; plan?: { name: string }; account: { id: string; name: string } }
interface Dns { id: string; type: string; name: string; content?: string; ttl: number; proxied?: boolean; proxiable?: boolean; priority?: number; comment?: string | null; data?: Json }

const call = <T,>(operation: string, params: Json = {}, body: unknown = null) => api.cloud<T>("cloudflare", operation, params, body);

/** Reads every page; the limit only guards against a service that never ends. */
async function every<T>(operation: string, params: Json, size: number): Promise<T[]> {
  const all: T[] = [];
  for (let page = 1; page <= 100; page++) {
    const r = await call<Page<T>>(operation, { ...params, page, per_page: size });
    all.push(...r.result);
    if (page >= (r.result_info?.total_pages ?? 1)) break;
  }
  return all;
}

const states: Record<string, [string, string]> = {
  active: ["ok", "Active"], pending: ["warn", "Waiting for the name servers"], initializing: ["run", "Preparing"], moved: ["bad", "Points elsewhere"],
};
function State({ z }: { z: Zone }) {
  const [cls, label] = z.paused ? ["warn", "Paused"] : states[z.status] ?? ["", z.status];
  return <span className={`st ${cls}`}><i />{t(label)}</span>;
}

function AddZone({ close, done }: { close: () => void; done: () => Promise<void> }) {
  const [name, setName] = useState("");
  const [account, setAccount] = useState("");
  const accounts = useRemote(() => every<{ id: string; name: string }>("accounts-list-accounts", {}, 50), []);
  const chosen = account || accounts.data?.[0]?.id;
  return (
    <Dialog title={t("Add domain")} close={close} action={t("Add")} disabled={!chosen} submit={async () => {
      const r = await call<{ result: Zone }>("zones-post", {}, { name: name.trim().toLowerCase(), account: { id: chosen }, type: "full" });
      await done();
      close();
      go({ view: "zone", id: r.result.id, name: r.result.name });
    }}>
      <Field label={t("Domain")} hint={t("After adding it, change its name servers where you bought it")}>
        <input type="text" required autoFocus placeholder="example.com" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      {(accounts.data?.length ?? 0) > 1 && <Field label={t("Account")}><select value={chosen} onChange={(e) => setAccount(e.target.value)}>{accounts.data!.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></Field>}
      {accounts.error !== null && <Problem error={accounts.error} />}
      {accounts.data?.length === 0 && <p className="note">{t("The token cannot see any account. Add the permission Account Settings: Read.")}</p>}
    </Dialog>
  );
}

function Zones() {
  const { query } = useUi();
  const [adding, setAdding] = useState(false);
  const list = useRemote(() => every<Zone>("zones-get", {}, 50), []);
  const shown = (list.data ?? []).filter((z) => matches(query, z.name, z.account.name));
  const enter = (z: Zone) => go({ view: "zone", id: z.id, name: z.name });
  useCount(list.data ? shown.length : null);
  return (
    <>
      <Toolbar><Btn icon={Plus} label={t("Add domain")} onClick={() => setAdding(true)} /></Toolbar>
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {!list.data && list.error === null && <Loading />}
      {list.data && (shown.length ? <table>
        <thead><tr><th>{t("Domain")}</th><th>{t("Status")}</th><th>{t("Plan")}</th><th>{t("Account")}</th></tr></thead>
        <tbody>{shown.map((z) => (
          <tr key={z.id} className="click" tabIndex={0} onClick={() => enter(z)} onKeyDown={(e) => e.key === "Enter" && enter(z)}>
            <td><div className="cell"><Globe size={17} color="var(--orange)" /><span>{z.name}</span></div></td><td><State z={z} /></td><td>{z.plan?.name}</td><td>{z.account.name}</td>
          </tr>
        ))}</tbody>
      </table> : <Empty icon={Globe} color="var(--orange)" title={query ? t("Nothing matches “{0}”", query) : t("No domains yet")} />)}
      {adding && <AddZone close={() => setAdding(false)} done={list.again} />}
    </>
  );
}

const types = ["A", "AAAA", "CNAME", "TXT", "MX", "NS"];
const lives: [number, string][] = [[1, "Automatic"], [60, "1 minute"], [300, "{0} minutes"], [3600, "1 hour"], [86400, "1 day"]];
const life = (s: number) => {
  const known = lives.find(([v]) => v === s);
  return known ? t(known[1], s / 60) : `${s} s`;
};
/** The name inside the zone, with @ for the domain itself. */
const short = (name: string, zone: string) => (name === zone ? "@" : name.endsWith(`.${zone}`) ? name.slice(0, -zone.length - 1) : name);

const hints: Record<string, [string, string]> = {
  A: ["IPv4 address", "203.0.113.10"], AAAA: ["IPv6 address", "2001:db8::1"], CNAME: ["Target", "example.com"], TXT: ["Text", "v=spf1 …"], MX: ["Mail server", "mail.example.com"], NS: ["Name server", "ns1.example.com"],
};

function RecordForm({ zone, zoneName, record, close, done }: { zone: string; zoneName: string; record?: Dns; close: () => void; done: () => Promise<void> }) {
  const { servers } = useApp().config;
  const [r, setR] = useState<Dns>(record ? { ...record, name: short(record.name, zoneName) } : { id: "", type: "A", name: "", content: "", ttl: 1, proxied: true, priority: 10 });
  const canProxy = ["A", "AAAA", "CNAME"].includes(r.type) && record?.proxiable !== false;
  // Types with a structure of their own (SRV, CAA) are edited from "All operations".
  const plain = types.includes(r.type);
  const addresses = r.type === "A" ? servers.filter((s) => /^\d+(\.\d+){3}$/.test(s.host)) : [];
  return (
    <Dialog title={record ? t("Edit record") : t("Add record")} close={close} submit={async () => {
      const name = r.name.trim().toLowerCase();
      const full = !name || name === "@" ? zoneName : name === zoneName || name.endsWith(`.${zoneName}`) ? name : `${name}.${zoneName}`;
      const body: Json = { type: r.type, name: full, ttl: canProxy && r.proxied ? 1 : r.ttl, comment: r.comment ?? "" };
      if (plain) body.content = r.content?.trim();
      if (canProxy) body.proxied = !!r.proxied;
      if (r.type === "MX") body.priority = r.priority ?? 10;
      await (record ? call("dns-records-for-a-zone-patch-dns-record", { zone_id: zone, dns_record_id: record.id }, body) : call("dns-records-for-a-zone-create-dns-record", { zone_id: zone }, body));
      await done();
      close();
    }}>
      <div className="row">
        <Field className="fit" label={t("Type")}><select value={r.type} disabled={!!record} onChange={(e) => setR({ ...r, type: e.target.value })}>{(plain ? types : [r.type]).map((x) => <option key={x}>{x}</option>)}</select></Field>
        <Field label={t("Name")} hint={t("@ is {0}", zoneName)}><input type="text" autoFocus={!record} placeholder="www" value={r.name} onChange={(e) => setR({ ...r, name: e.target.value })} /></Field>
        {r.type === "MX" && <Field className="fit" label={t("Priority")}><input type="number" min={0} max={65535} required value={r.priority ?? ""} onChange={(e) => setR({ ...r, priority: Number(e.target.value) })} /></Field>}
      </div>
      {plain ? <Field label={t(hints[r.type][0])}>
        {r.type === "TXT" ? <textarea required placeholder={hints.TXT[1]} value={r.content ?? ""} onChange={(e) => setR({ ...r, content: e.target.value })} />
          : <input type="text" required list="addresses" placeholder={hints[r.type][1]} value={r.content ?? ""} onChange={(e) => setR({ ...r, content: e.target.value })} />}
        <datalist id="addresses">{addresses.map((s) => <option key={s.id} value={s.host}>{s.name}</option>)}</datalist>
      </Field> : <p className="note">{t("The content of {0} records is edited from “All operations”", r.type)}</p>}
      {canProxy && <Toggle label={t("Through Cloudflare")} hint={t("Hides the address of your server and adds its cache and protection")} on={!!r.proxied} set={(proxied) => setR({ ...r, proxied })} />}
      <div className="row">
        {!(canProxy && r.proxied) && <Field label={t("Remembered for")}><select value={r.ttl} onChange={(e) => setR({ ...r, ttl: Number(e.target.value) })}>
          {lives.some(([v]) => v === r.ttl) || <option value={r.ttl}>{life(r.ttl)}</option>}{lives.map(([v]) => <option key={v} value={v}>{life(v)}</option>)}
        </select></Field>}
        <Field label={t("Comment")}><input type="text" maxLength={100} value={r.comment ?? ""} onChange={(e) => setR({ ...r, comment: e.target.value })} /></Field>
      </div>
    </Dialog>
  );
}

function Records({ id, name, open }: { id: string; name: string; open: Open }) {
  const { query } = useUi();
  const [form, setForm] = useState<{ record?: Dns } | null>(null);
  const list = useRemote(() => every<Dns>("dns-records-for-a-zone-list-dns-records", { zone_id: id }, 100), [id]);
  const shown = (list.data ?? []).filter((r) => matches(query, r.type, r.name, r.content, r.comment));
  useCount(list.data ? shown.length : null);
  const proxy = (r: Dns) => async (proxied: boolean) => {
    try { await call("dns-records-for-a-zone-patch-dns-record", { zone_id: id, dns_record_id: r.id }, { proxied }); } catch (e) { fail(e); }
    await list.again();
  };
  return (
    <>
      <Toolbar>
        <Btn icon={Plus} label={t("Add record")} onClick={() => setForm({})} />
        <Btn icon={Upload} label={t("Export")} onClick={async () => {
          const path = await save({ defaultPath: `${name}.zone.txt` });
          if (!path) return;
          await api.saveText(path, await call<string>("dns-records-for-a-zone-export-dns-records", { zone_id: id }));
          toast("ok", t("Exported to {0}", path));
        }} />
      </Toolbar>
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {!list.data && list.error === null && <Loading />}
      {list.data && (shown.length ? <table>
        <thead><tr><th style={{ width: 70 }}>{t("Type")}</th><th>{t("Name")}</th><th>{t("Content")}</th><th className="hide-s">{t("Remembered for")}</th><th>{t("Through Cloudflare")}</th><th style={{ width: 90 }} /></tr></thead>
        <tbody>{shown.map((r) => (
          <tr key={r.id}>
            <td>{r.type}</td><td className="main" title={r.name}>{short(r.name, name)}</td>
            <td title={[r.content, r.comment].filter(Boolean).join("\n")}><span className="sel">{r.type === "MX" ? `${r.priority} ${r.content}` : r.content}</span></td><td className="hide-s">{life(r.ttl)}</td>
            <td>{r.proxiable && <Switch label={t("Through Cloudflare")} on={!!r.proxied} set={proxy(r)} />}</td>
            <td><div className="rowacts">
              <Btn iconOnly icon={Pencil} label={t("Edit")} onClick={() => setForm({ record: r })} />
              <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: {
                title: t("Delete {0}?", `${r.type} ${r.name}`), text: t("Whatever depends on this record stops working. {0}", r.content ?? ""), action: t("Delete"),
                run: async () => { await call("dns-records-for-a-zone-delete-dns-record", { zone_id: id, dns_record_id: r.id }); await list.again(); },
              } })} />
            </div></td>
          </tr>
        ))}</tbody>
      </table> : <Empty icon={Globe} color="var(--orange)" title={query ? t("Nothing matches “{0}”", query) : t("No records yet")} />)}
      {form && <RecordForm zone={id} zoneName={name} record={form.record} close={() => setForm(null)} done={list.again} />}
    </>
  );
}

const settings: [string, string, string, [string, string][] | null][] = [
  ["ssl", "Encryption to your server", "Strict is the safe one and needs a valid certificate on the server", [["off", "Off"], ["flexible", "Only to visitors"], ["full", "Full"], ["strict", "Full, strict"]]],
  ["always_use_https", "Always use HTTPS", "Visitors who arrive without encryption are redirected", null],
  ["automatic_https_rewrites", "Fix insecure links", "Changes http links in your pages to https", null],
  ["min_tls_version", "Oldest TLS allowed", "1.2 or newer is recommended", [["1.0", "1.0"], ["1.1", "1.1"], ["1.2", "1.2"], ["1.3", "1.3"]]],
  ["security_level", "Security level", "How easily suspicious visitors get a check", [["essentially_off", "Almost off"], ["low", "Low"], ["medium", "Medium"], ["high", "High"], ["under_attack", "Under attack"]]],
  ["brotli", "Compression", "Pages load faster", null],
  ["development_mode", "Development mode", "Skips the cache for three hours", null],
];

function ZoneSettings({ id, name, open }: { id: string; name: string; open: Open }) {
  const zone = useRemote(async () => (await call<{ result: Zone }>("zones-0-get", { zone_id: id })).result, [id]);
  // One by one, because the plan or the token may not allow some of them.
  const values = useRemote(async () => Object.fromEntries(await Promise.all(settings.map(async ([key]) => {
    try { return [key, (await call<{ result: { value: string; editable?: boolean } }>("zone-settings-get-single-setting", { zone_id: id, setting_id: key })).result] as const; } catch { return [key, null] as const; }
  }))), [id]);
  const dnssec = useRemote(async () => (await call<{ result: { status: string } }>("dnssec-dnssec-details", { zone_id: id })).result.status, [id]);
  useCount(null);
  const put = (key: string) => async (value: string) => {
    try { await call("zone-settings-edit-single-setting", { zone_id: id, setting_id: key }, { value }); } catch (e) { fail(e); }
    await values.again();
  };
  const z = zone.data;
  return (
    <div className="settings">
      {zone.error !== null && <Problem error={zone.error} retry={zone.again} />}
      {z && <section>
        <dl className="facts"><div><dt>{t("Status")}</dt><dd><State z={z} /></dd></div><div><dt>{t("Plan")}</dt><dd>{z.plan?.name}</dd></div>
          <div><dt>{t("Name servers")}</dt><dd className="sel">{z.name_servers?.join(", ")}</dd></div>{dnssec.data && <div><dt>DNSSEC</dt><dd>{t(({ active: "Active", disabled: "Off" } as Record<string, string>)[dnssec.data] ?? dnssec.data)}</dd></div>}</dl>
        {z.status !== "active" && <div><p className="note">{t("Set those name servers where you bought the domain. Cloudflare activates it when it sees them.")}</p>
          <Btn kind="line" icon={RefreshCw} label={t("Check again")} onClick={async () => { await call("put-zones-zone_id-activation_check", { zone_id: id }); toast("ok", t("Cloudflare will check it in a few minutes")); }} /></div>}
      </section>}
      <section>
        {!values.data && <Loading />}
        {values.data && settings.map(([key, label, hint, options]) => {
          const v = values.data![key];
          return (
            <div className="set" key={key}><div>{t(label)}<p>{v ? t(hint) : t("Not available with this plan or token")}</p></div><div className="ctl">
              {v && (options ? <select aria-label={t(label)} disabled={v.editable === false} value={v.value} onChange={(e) => void put(key)(e.target.value)}>
                {options.some(([o]) => o === v.value) || <option>{v.value}</option>}{options.map(([o, l]) => <option key={o} value={o}>{t(l)}</option>)}</select>
                : <Switch label={t(label)} on={v.value === "on"} set={(on) => void put(key)(on ? "on" : "off")} />)}
            </div></div>
          );
        })}
        <div className="set"><div>{t("Cache")}<p>{t("Visitors get everything fresh from your server")}</p></div>
          <Btn kind="line" icon={Eraser} label={t("Clear")} onClick={async () => { await call("zone-purge", { zone_id: id }, { purge_everything: true }); toast("ok", t("Cache cleared"), name); }} /></div>
        <div className="set"><div>{t("Remove from Cloudflare")}<p>{t("Deletes its records and settings there. You keep the domain itself.")}</p></div>
          <Btn kind="danger" label={t("Remove")} onClick={() => open({ kind: "ask", ask: {
            title: t("Remove {0} from Cloudflare?", name), text: t("All its DNS records and settings are deleted, and its sites and mail stop working until another service has them."), action: t("Remove"),
            run: async () => { await call("zones-0-delete", { zone_id: id }); go({ view: "cloudflare" }); },
          } })} /></div>
      </section>
    </div>
  );
}

export function ZonePage({ id, name, open }: { id: string; name: string; open: Open }) {
  const [tab, setTab] = useState<"dns" | "settings">("dns");
  return (
    <Connected service="cloudflare"><div className="body">
      <div className="tabs"><Seg value={tab} set={setTab} options={[["dns", t("DNS records")], ["settings", t("Settings")]]} /></div>
      {tab === "dns" ? <Records id={id} name={name} open={open} /> : <ZoneSettings id={id} name={name} open={open} />}
    </div></Connected>
  );
}

export function Cloudflare() {
  const [tab, setTab] = useState<"zones" | "all">("zones");
  return (
    <Connected service="cloudflare"><div className="body">
      <div className="tabs"><Seg value={tab} set={setTab} options={[["zones", t("Domains")], ["all", t("All operations")]]} /></div>
      {tab === "zones" ? <Zones /> : <Operations service="cloudflare" />}
    </div></Connected>
  );
}
