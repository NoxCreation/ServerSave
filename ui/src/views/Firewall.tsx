import { ArrowDown, ArrowUp, Pencil, Plus, Power, Save, ShieldCheck, ShieldOff, Trash2 } from "lucide-react";
import { useState } from "react";
import { api, type FirewallChange, type FirewallForm, type FirewallGroup, type FirewallKind, type FirewallRule, type FirewallTool } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg } from "../components";
import { t } from "../i18n";
import { toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";

type R = Extract<Route, { view: "firewall" }>;

const names: Record<FirewallKind, string> = { ufw: "ufw", firewalld: "firewalld", nftables: "nftables", iptables: "iptables" };
const actions: Record<string, [string, string]> = { allow: ["ok", "Allow"], deny: ["bad", "Block"], reject: ["bad", "Reject"], limit: ["warn", "Limit"] };
const hooks: Record<string, string> = { input: "Incoming", output: "Outgoing", forward: "Passing through", prerouting: "Before routing", postrouting: "After routing" };
const policies: Record<string, string> = {
  incoming: "Incoming", outgoing: "Outgoing", routed: "Passing through", policy: "Everything else", target: "Everything else",
  allow: "Allow", deny: "Block", reject: "Reject", accept: "Allow", drop: "Block", ACCEPT: "Allow", DROP: "Block", "%%REJECT%%": "Reject", default: "Block, except ping",
};
const blank: FirewallForm = { action: "allow", direction: "in", proto: "tcp", port: "", source: "", source_port: "", destination: "", interface: "", interface_out: "", comment: "", family: "" };

const covers = (ports: string, port: number) => !ports || ports.split(",").some((p) => {
  const [a, b] = p.split("-").map(Number);
  return port >= a && port <= (b || a);
});
/** Whether the rule is one of those that let ServerSave in. */
const opens = (g: FirewallGroup, r: FirewallRule, ssh: number) =>
  ["allow", "limit"].includes(r.form.action) && !r.extra && (g.hook === "input" || r.form.direction === "in" || !g.ordered) && ["", "tcp"].includes(r.form.proto)
  && (covers(r.form.port, ssh) || (r.form.port === "ssh" && ssh === 22)) && !!(r.form.port || r.form.source);

type Editing = { group: FirewallGroup; index: number | null; form: FirewallForm; text: string; mode: "form" | "text" };

function RuleDialog({ tool, start, close, apply }: { tool: FirewallTool; start: Editing; close: () => void; apply: (c: FirewallChange) => Promise<void> }) {
  const [mode, setMode] = useState(start.mode);
  const [f, setF] = useState(start.form);
  const [text, setText] = useState(start.text);
  const [first, setFirst] = useState(false);
  const { group, index } = start;
  const put = (p: Partial<FirewallForm>) => setF({ ...f, ...p });
  const field = (k: keyof FirewallForm, label: string, hint?: string, example?: string) =>
    <Field label={label} hint={hint}><input type="text" value={f[k]} placeholder={example} onChange={(e) => put({ [k]: e.target.value })} /></Field>;
  const zone = tool.kind === "firewalld";
  const ufw = tool.kind === "ufw";
  const route = ufw && f.direction === "route";
  // Elsewhere the list itself is of one version, and an address already decides it.
  const family = !f.source && !f.destination && !["ip", "ip6"].includes(group.family);
  const example = { ufw: "allow in proto tcp from any to any port 80", firewalld: "port 80/tcp", nftables: "tcp dport 80 accept", iptables: "-p tcp --dport 80 -j ACCEPT" }[tool.kind];
  return (
    <Dialog wide title={index === null ? t("New rule") : t("Edit rule")} close={close} action={t("Apply")} submit={async () => {
      const rule = mode === "form" ? { kind: "form" as const, form: f } : { kind: "text" as const, text };
      const at = { group: group.id, seal: group.seal };
      await apply(index === null ? { kind: "add", ...at, at: first ? 0 : null, rule } : { kind: "replace", ...at, index, rule });
      close();
    }}>
      <Seg value={mode} set={setMode} options={[["form", t("Form")], ["text", t("Text")]]} />
      {mode === "text" ? <Field label={t("As {0} writes it", names[tool.kind])} hint={t("Example: {0}", example)}><input type="text" className="code" required spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} /></Field> : <>
        <div className="row">
          <Field label={t("Action")}><select value={f.action} onChange={(e) => put({ action: e.target.value })}>
            {Object.entries(actions).filter(([a]) => ufw || a !== "limit").map(([a, [, label]]) => <option key={a} value={a}>{t(label)}</option>)}
          </select></Field>
          {ufw && <Field label={t("Traffic")}><select value={f.direction} onChange={(e) => put({ direction: e.target.value, interface_out: "" })}>
            <option value="in">{t("Incoming")}</option><option value="out">{t("Outgoing")}</option><option value="route">{t("Passing through")}</option>
          </select></Field>}
          <Field label={t("Protocol")}><select value={f.proto} onChange={(e) => put({ proto: e.target.value })}>
            <option value="tcp">TCP</option><option value="udp">UDP</option><option value="">{t("Any")}</option>
            {!["tcp", "udp", ""].includes(f.proto) && <option>{f.proto}</option>}
          </select></Field>
          {field("port", t("Port"), ufw ? t("Example: 80,443 or 8000-8100. Also the name of an application of ufw") : zone ? t("Example: 80,443 or 8000-8100. Also the name of a service") : t("Example: 80,443 or 8000-8100. Empty means all"))}
        </div>
        {f.action === "limit" && <p className="note">{t("Blocks an address that connects 6 times in 30 seconds. Useful for SSH.")}</p>}
        <div className="row">
          {field("source", t("From"), t("An address or a network. Empty means anyone"), "203.0.113.0/24")}
          {field("destination", t("To"), t("Empty means this server"))}
          {family && <Field label={t("Version of IP")}><select value={f.family} onChange={(e) => put({ family: e.target.value })}>
            <option value="">{t("IPv4 and IPv6")}</option><option value="ip">{t("Only IPv4")}</option><option value="ip6">{t("Only IPv6")}</option>
          </select></Field>}
        </div>
        {!zone && <div className="row">
          {field("interface", route ? t("Enters through") : t("Network interface"), undefined, "eth0")}
          {route && field("interface_out", t("Leaves through"), undefined, "docker0")}
          {field("comment", t("Note"))}
        </div>}
      </>}
      {index === null && group.ordered && group.rules.length > 0 && <label className="check"><input type="checkbox" checked={first} onChange={(e) => setFirst(e.target.checked)} />{t("Put it first. The first rule that matches decides")}</label>}
      <p className="note">{t("ServerSave connects again after the change. If it cannot, the server puts back the previous rules by itself.")}</p>
    </Dialog>
  );
}

function Rules({ g, ssh, busy, query, edit, act, open }: {
  g: FirewallGroup; ssh: number; busy: boolean; query: string; edit: (e: Editing) => void; act: (c: FirewallChange, done: string) => Promise<void>; open: Open;
}) {
  const at = { group: g.id, seal: g.seal };
  const both = !["ip", "ip6"].includes(g.family);
  const shown = g.rules.map((r, i) => ({ r, i })).filter(({ r }) => matches(query, r.text, r.form.comment, t(actions[r.form.action]?.[1] ?? r.form.action)));
  if (!shown.length) return <p className="note none">{query ? t("Nothing matches “{0}”", query) : t("No rules. What the general rule says applies to everything.")}</p>;
  return (
    <table className="rules">
      <thead><tr>{g.ordered && <th style={{ width: 34 }}>#</th>}<th style={{ width: 120 }}>{t("Action")}</th><th style={{ width: 170 }}>{t("Port")}</th><th>{t("From")}</th><th>{t("To")}</th><th style={{ width: 130 }}>{t("Interface")}</th><th>{t("Note")}</th><th style={{ width: 140 }} /></tr></thead>
      <tbody>{shown.map(({ r, i }) => {
        const [tone, label] = actions[r.form.action] ?? ["", r.form.action];
        const way = r.form.direction === "out" ? t("Outgoing") : r.form.direction === "route" ? t("Passing through") : "";
        const mine = opens(g, r, ssh);
        const start: Editing = { group: g, index: i, form: { ...blank, ...r.form }, text: r.text, mode: r.extra || !actions[r.form.action] ? "text" : "form" };
        return (
          <tr key={i} title={r.text}>
            {g.ordered && <td className="note">{i + 1}</td>}
            <td><span className={`st ${tone}`}><i />{t(label)}</span></td>
            <td><div className="cell"><span>{[r.form.port || t("All"), r.form.proto.toUpperCase()].filter(Boolean).join(" ")}</span>{mine && <span className="tag" title={t("ServerSave gets in through this rule")}>SSH</span>}</div></td>
            <td>{r.form.source || t("Anyone")}{r.form.source_port && `:${r.form.source_port}`}{both && r.family && <span className="tag">{r.family === "ip" ? "IPv4" : "IPv6"}</span>}</td>
            <td>{r.form.destination || (way ? "" : t("This server"))}{way && <span className="tag">{way}</span>}</td>
            <td>{[r.form.interface, r.form.interface_out].filter(Boolean).join(" → ")}</td>
            <td>{[r.form.comment, r.extra].filter(Boolean).join(". ")}</td>
            <td>{g.editable && <div className="rowacts">
              {g.ordered && <Btn iconOnly icon={ArrowUp} label={t("Move up")} disabled={busy || i === 0} onClick={() => act({ kind: "move", ...at, index: i, to: i - 1 }, t("Moved"))} />}
              {g.ordered && <Btn iconOnly icon={ArrowDown} label={t("Move down")} disabled={busy || i === g.rules.length - 1} onClick={() => act({ kind: "move", ...at, index: i, to: i + 1 }, t("Moved"))} />}
              <Btn iconOnly icon={Pencil} label={t("Edit")} disabled={busy} onClick={() => edit(start)} />
              <Btn iconOnly icon={Trash2} label={t("Delete")} disabled={busy} onClick={() => open({ kind: "ask", ask: {
                title: t("Delete this rule?"), action: t("Delete"),
                text: mine ? t("{0}\n\nServerSave gets in through this rule. If nothing else lets it in, the server puts the rule back by itself.", r.text) : r.text,
                run: () => act({ kind: "remove", ...at, index: i }, t("Deleted")),
              } })} />
            </div>}</td>
          </tr>
        );
      })}</tbody>
    </table>
  );
}

function Machine({ id, open }: { id: string; open: Open }) {
  const { query } = useUi();
  const all = useRemote(() => api.firewall(id), [id]);
  const [chosen, setChosen] = useState<FirewallKind | null>(null);
  const [mode, setMode] = useState<"rules" | "ports" | "raw">("rules");
  const [editing, setEditing] = useState<Editing | null>(null);
  const [busy, setBusy] = useState(false);
  const o = all.data;
  const tool = o?.tools.find((x) => x.kind === chosen) ?? o?.tools.find((x) => x.in_charge) ?? o?.tools[0];
  useCount(tool && mode === "rules" ? tool.groups.reduce((n, g) => n + g.rules.length, 0) : null);

  const change = async (c: FirewallChange, done: string) => {
    setBusy(true);
    try {
      await api.firewallChange(id, tool!.kind, c);
      toast("ok", done, tool!.switch ? t("The access was checked") : t("The access was checked. It is lost at the next restart until you save it"));
    } finally { await all.again(); setBusy(false); }
  };
  const ask = (title: string, text: string, action: string, run: () => Promise<unknown>) => open({ kind: "ask", ask: { title, text, action, run } });
  const back = t("If ServerSave cannot connect again, the server undoes it by itself.");
  const other = o?.tools.find((x) => x.in_charge && x.kind !== tool?.kind);
  const power = () => tool!.active
    ? ask(t("Turn off {0}?", names[tool!.kind]), t("Every port with a program behind becomes reachable from the internet. The rules stay saved."), t("Turn it off"), () => change({ kind: "power", on: false }, t("{0} is off", names[tool!.kind])))
    : ask(t("Turn on {0}?", names[tool!.kind]), `${t("Only what its rules allow gets in. The port of SSH ({0}) is allowed first if it is not yet.", o!.ssh_port)} ${back}${other ? `\n\n${t("{0} already has rules on this server. Both would decide at the same time, and it is easy to block something without noticing. Move those rules to one of them.", names[other.kind])}` : ""}`, t("Turn it on"), () => change({ kind: "power", on: true }, t("{0} is on", names[tool!.kind])));
  const start = (group: FirewallGroup, port = "", proto = "tcp"): Editing => ({ group, index: null, form: { ...blank, port, proto }, text: "", mode: "form" });
  const main = tool?.groups.find((g) => g.editable && (g.hook === "input" || tool.kind === "ufw" || tool.kind === "firewalld"));
  const own = tool?.groups.filter((g) => g.editable && g.used && (g.hook || g.rules.length || g.policies.length)) ?? [];
  const rest = tool?.groups.filter((g) => !own.includes(g) && g.rules.length) ?? [];

  const choose = (g: FirewallGroup) => g.policies.map((p) => (
    <label key={p.id}><span className="note">{t(policies[p.id] ?? p.id)}</span>
      <select value={p.value} disabled={busy || !g.editable} onChange={(e) => {
        const value = e.target.value;
        ask(t("Change what happens with everything else?"), `${t("{0}: {1}. It applies to what no rule mentions.", t(policies[p.id] ?? p.id), t(policies[value] ?? value))} ${back}`, t("Change"),
          () => change({ kind: "policy", group: g.id, seal: g.seal, id: p.id, value }, t("Changed")));
      }}>{(p.options.includes(p.value) ? p.options : [p.value, ...p.options]).map((x) => <option key={x} value={x}>{t(policies[x] ?? x)}</option>)}</select></label>
  ));
  const section = (g: FirewallGroup) => (
    <section key={g.id}>
      <div className="section wall"><h2>{tool!.kind === "ufw" ? t("Rules") : tool!.kind === "firewalld" ? t("Zone {0}", g.name) : hooks[g.hook] ? t(hooks[g.hook]) : g.name}
        <small>{[tool!.kind === "firewalld" ? g.hook : g.hook && g.name, g.table, { ip: "IPv4", ip6: "IPv6" }[g.family] ?? g.family].filter(Boolean).join(", ")}</small></h2>
        {choose(g)}
        {g.editable && g !== main && <Btn icon={Plus} label={t("Add rule")} disabled={busy} onClick={() => setEditing(start(g))} />}
      </div>
      <Rules g={g} ssh={o!.ssh_port} busy={busy} query={query} edit={setEditing} act={change} open={open} />
    </section>
  );
  return (
    <div className="body">
      <Toolbar>
        {tool && main && (tool.active || !tool.switch) && <Btn icon={Plus} label={t("New rule")} disabled={busy} onClick={() => setEditing(start(main))} />}
        {tool && !tool.switch && own.some((g) => g.rules.length) && <Btn icon={Save} label={t("Keep after restart")} disabled={busy} onClick={() => ask(t("Keep these rules after a restart?"),
          tool.kind === "nftables" ? t("nftables.conf is written again with the current rules, without the comments it had. A copy of the previous one stays on the server.") : t("The current rules are saved in the file that the server reads when it starts. A copy of the previous one stays on the server."), t("Save"),
          async () => { toast("ok", t("Saved"), await api.firewallPersist(id, tool.kind)); })} />}
        {tool?.switch && <Btn icon={Power} label={tool.active ? t("Turn it off") : t("Turn it on")} disabled={busy} onClick={power} />}
      </Toolbar>
      {all.error !== null && <Problem error={all.error} retry={all.again} />}
      {!o && all.error === null && <Loading />}
      {o && !tool && <Empty icon={ShieldOff} color="var(--red)" title={t("This server has no firewall")} text={t("Install ufw from a terminal and turn it on here: apt install ufw")} />}
      {o && tool && <>
        <div className="picker">
          {o.tools.length > 1 && <Seg value={tool.kind} set={setChosen} options={o.tools.map((x): [FirewallKind, string] => [x.kind, names[x.kind]])} />}
          <Seg value={mode} set={setMode} options={[["rules", t("Rules")], ["ports", t("Open ports")], ["raw", t("Full configuration")]]} />
          <span className={`st ${tool.active ? "ok" : "bad"}`}><i />{tool.active ? t("Protecting") : tool.switch ? t("Turned off") : t("Without rules")}</span>
          {busy && <span className="note">{t("Applying and checking the access…")}</span>}
        </div>
        {!o.tools.some((x) => x.in_charge) && <Banner title={t("No firewall is protecting this server")} text={t("Every port with a program behind can be reached from the internet, unless your provider filters it.")} />}
        {mode === "rules" && <>
          {tool.kind === "iptables" && !main && <Banner warn title={t("Only to look at")} text={t("The active firewall writes these rules. Make the changes in it.")} />}
          {tool.active && o.published.length > 0 && <Banner warn title={t("Docker opens some ports without asking this firewall")}
            text={`${o.published.map((p) => `${p.container}: ${p.port}`).join(", ")}. ${t("To close one, publish it as 127.0.0.1:port:port in its compose file.")}`} />}
          {tool.logging && <div className="section wall"><h2>{t("General")}</h2><label><span className="note">{t("Log")}</span>
            <select value={tool.logging} disabled={busy} onChange={(e) => void change({ kind: "logging", level: e.target.value }, t("Changed")).catch((x) => toast("error", t("err.remote"), (x as { detail?: string }).detail))}>
              {[["off", "Turned off"], ["low", "Low"], ["medium", "Medium"], ["high", "High"], ["full", "Everything"]].map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}</select></label></div>}
          {tool.kind === "firewalld" && !tool.active ? <Empty icon={ShieldOff} title={t("firewalld is turned off")} text={t("Its rules can be seen and changed once it is on.")} /> : own.map(section)}
          {rest.length > 0 && <details className="more"><summary>{tool.kind === "firewalld" ? t("Zones not in use") : t("Rules that other programs write")}</summary>{rest.map(section)}</details>}
        </>}
        {mode === "ports" && (!o.listening.length ? <Empty icon={ShieldCheck} title={t("Nothing to show")} /> : <table>
          <thead><tr><th>{t("Port")}</th><th>{t("Program")}</th><th>{t("Reachable from")}</th><th style={{ width: 150 }} /></tr></thead>
          <tbody>{o.listening.filter((l) => matches(query, String(l.port), l.program, l.address)).map((l) => {
            const local = l.address.startsWith("127.") || l.address === "::1";
            return <tr key={`${l.proto}${l.address}${l.port}`}><td>{l.port} {l.proto.toUpperCase()}</td><td>{l.program}</td>
              <td>{local ? t("Only this server") : l.address || t("Anywhere the firewall allows")}</td>
              <td><div className="rowacts">{!local && main && (tool.active || !tool.switch) && <Btn icon={Plus} label={t("Add rule")} disabled={busy} onClick={() => setEditing(start(main, String(l.port), l.proto))} />}</div></td></tr>;
          })}</tbody>
        </table>)}
        {mode === "raw" && <pre className="code box sel">{tool.raw}</pre>}
        {editing && <RuleDialog tool={tool} start={editing} close={() => setEditing(null)} apply={(c) => change(c, t("Applied"))} />}
      </>}
    </div>
  );
}

export function Firewall({ r, open }: { r: R; open: Open }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  return r.id && known ? <Machine key={r.id} id={r.id} open={open} /> : null;
}
