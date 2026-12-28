import { BadgeCheck, Download, FlaskConical, Plus, RefreshCw, RotateCw, Trash2, Unplug } from "lucide-react";
import { useState } from "react";
import { api, type CertAction, type Certbot as Overview, type Certificate, type CertRun, type CertSite, type Json } from "../api";
import type { Open } from "../App";
import { diff, zones } from "../certbot";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, Toggle } from "../components";
import { dateTime, relative, t } from "../i18n";
import { go, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";
import { say, useWork, WorkDialog } from "../work";

type R = Extract<Route, { view: "certbot" }>;

const modes: Record<string, string> = { off: "Off", flexible: "Flexible", full: "Full", strict: "Full (strict)" };

/** The mode of Cloudflare for a domain, only to show it. Nothing when it is not in the account. */
async function ssl(domain: string): Promise<{ zone: string; mode: string } | null> {
  for (const name of zones(domain)) {
    const zone = (await api.cloud<{ result: { id: string }[] }>("cloudflare", "zones-get", { name })).result[0];
    if (!zone) continue;
    const { result } = await api.cloud<{ result: { value: string } }>("cloudflare", "zone-settings-get-single-setting", { zone_id: zone.id, setting_id: "ssl" });
    return { zone: name, mode: result.value };
  }
  return null;
}

/** What has to be known before a site gets HTTPS. */
export function Notice({ domain, redirect }: { domain: string; redirect?: boolean }) {
  const { cloudflare } = useApp();
  const now = useRemote(async () => (cloudflare && domain ? ssl(domain) : null), [domain, cloudflare]);
  const z = now.data;
  return (
    <Banner warn title={t("Before going on")}>
      <ul className="points">
        <li>{t("The site will listen on port 443 for everybody on the internet, not only for 127.0.0.1.")}</li>
        <li>{t("If Cloudflare is in “Flexible”, nothing changes for visitors until you put the zone in “Full (strict)”. With “Full (strict)” and no valid certificate, Cloudflare answers with error 526.")}</li>
        {cloudflare && <li>{now.loading ? t("Looking at the SSL mode in Cloudflare…") : now.error ? t("The SSL mode in Cloudflare could not be read")
          : z ? <>{t("Now {0} is in “{1}” in Cloudflare.", z.zone, modes[z.mode] ?? z.mode)} {z.mode === "strict" ? t("That is right for this certificate.") : t("When the certificate works, change it to “Full (strict)” yourself: ServerSave does not touch it.")}</>
            : t("This domain is not in your Cloudflare account")}</li>}
        {redirect && z?.mode === "flexible" && <li><b>{t("With “Flexible”, sending HTTP to HTTPS leaves the site in an endless loop. Turn it off here, or change the mode first.")}</b></li>}
      </ul>
    </Banner>
  );
}

const about: Record<string, string> = {
  certbot_install: "It installs certbot with the packages of the system and turns on its automatic renewal. On AlmaLinux and similar it also adds the EPEL repository.",
  certbot_issue: "The app copies the files, adds the folder of the check to the site if it is missing, checks that the domain arrives at this server, rehearses, asks Let's Encrypt for the certificate, turns on port 443 and tests nginx. If something fails, the site goes back to how it was.",
  certbot_renew: "It asks Let's Encrypt for the same certificate again and loads it in nginx. If it is not due, nothing changes.",
  certbot_test_renewal: "It rehearses the renewal with the trial service of Let's Encrypt. Nothing changes.",
  certbot_detach: "The sites that use this certificate stop answering over HTTPS and stay on port 80. The current file is kept in /root/nginx-removed. With Cloudflare in “Full” or “Full (strict)” they stop opening.",
  certbot_remove: "The certificate stops being valid for ever and is deleted from the server. This cannot be undone: another one would have to be asked for.",
};
/** Mail servers and others that would be left without it. */
function Others({ id, name }: { id: string; name: string }) {
  const d = useRemote(() => api.certbotDetail(id, name), [id, name]);
  if (d.error !== null) return <Problem error={d.error} />;
  return d.data?.others.length ? <Banner warn title={t("Other programs also name it")} text={d.data.others.join("\n")} /> : null;
}

/** Plain words for the question of the assistant. */
export function Explained({ id, tool, args }: { id: string; tool: string; args: Json }) {
  const domains = Array.isArray(args.domains) ? args.domains.map(String) : [];
  return <>
    {about[tool] && <p className="note">{t(about[tool])}</p>}
    {args.force === true && <p className="note">{t("It asks even if it is not due. Let's Encrypt allows only a few each week.")}</p>}
    {tool === "certbot_remove" && args.detach === true && <p className="note">{t("Before that, its sites lose port 443.")}</p>}
    {tool === "certbot_remove" && <Others id={id} name={String(args.name ?? "")} />}
    {args.redirect === true && <p className="note">{t("It also sends HTTP to HTTPS.")}</p>}
    {tool === "certbot_issue" && <Notice domain={domains[0] ?? ""} redirect={args.redirect === true} />}
  </>;
}

function Diff({ before, after }: { before: string; after: string }) {
  return <pre className="code box diff">{diff(before, after).map((l, i) => <div key={i} className={l.mark === "+" ? "add" : l.mark === "-" ? "del" : ""}>{l.mark} {l.text}</div>)}</pre>;
}

function IssueDialog({ id, o, start, close, run }: { id: string; o: Overview; start: CertSite; close: () => void; run: (a: CertAction) => Promise<void> }) {
  const [site, setSite] = useState(start);
  const [domains, setDomains] = useState(start.domains);
  const [email, setEmail] = useState("");
  const [redirect, setRedirect] = useState(false);
  const [trial, setTrial] = useState(true);
  const plan = useRemote(async () => (domains.length ? { of: domains, plan: await api.certbotPlan(id, domains, redirect) } : null), [domains.join(), redirect]);
  const p = !plan.error && plan.data?.of === domains ? plan.data.plan : null;
  const pick = (s: CertSite) => { setSite(s); setDomains(s.domains); };
  return (
    <Dialog wide title={t("Issue a certificate")} close={close} action={t("Issue")} disabled={!p || plan.loading} submit={() => run({ kind: "issue", domains, email, redirect, trial })}>
      {o.sites.length > 1 && <Field label={t("Site")}><select value={o.sites.indexOf(site)} onChange={(e) => pick(o.sites[Number(e.target.value)])}>
        {o.sites.map((s, i) => <option key={i} value={i}>{s.domains.join(", ")}</option>)}
      </select></Field>}
      {site.domains.length > 1 && <fieldset className="certnames"><legend>{t("Domains of the certificate")}</legend>
        {site.domains.map((d) => <label key={d}><input type="checkbox" checked={domains.includes(d)} onChange={(e) => setDomains(site.domains.filter((x) => (x === d ? e.target.checked : domains.includes(x))))} />{d}</label>)}
      </fieldset>}
      <Notice domain={domains[0] ?? ""} redirect={redirect} />
      {!o.account && <Field label={t("Mail address (optional)")} hint={t("Only the first time, to create the account of this server in Let's Encrypt")}><input type="text" inputMode="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} /></Field>}
      <Toggle label={t("Rehearse first")} hint={t("With the trial service, so a mistake does not count for the limits of Let's Encrypt")} on={trial} set={setTrial} />
      <Toggle label={t("Send HTTP to HTTPS")} hint={t("Leave it off if the domain goes through Cloudflare in “Flexible”: the site would never open")} on={redirect} set={setRedirect} />
      {plan.error !== null && <Problem error={plan.error} />}
      <div className="plan">
        {p?.ready && <p className="note">{t("The certificate {0} already covers these domains, so no other one is asked for", p.ready)}</p>}
        {p?.secure && <p className="note">{t("This site is already on port 443. Only its certificate changes.")}</p>}
        {p ? <details><summary>{t("What changes in {0}", p.path)}</summary><Diff before={p.before} after={p.after} /></details>
          : plan.error === null && <p className="note">{domains.length ? t("Reading the site…") : t("Choose at least one domain")}</p>}
      </div>
    </Dialog>
  );
}

function DetailDialog({ id, c, close, ask, run }: { id: string; c: Certificate; close: () => void; ask: (kind: "detach" | "remove") => void; run: (a: CertAction) => Promise<void> }) {
  const d = useRemote(() => api.certbotDetail(id, c.name), [id, c.name]);
  return (
    <Dialog wide title={c.name} close={close} lead={<>
      <Btn icon={FlaskConical} label={t("Rehearse")} onClick={() => run({ kind: "trial", name: c.name })} />
      {!!c.files.length && <Btn icon={Unplug} label={t("Take out port 443")} onClick={() => ask("detach")} />}
      <Btn icon={Trash2} label={t("Revoke and delete")} onClick={() => ask("remove")} />
    </>}>
      <dl className="facts flat">
        <div><dt>{t("Domains")}</dt><dd className="sel">{c.domains.join(", ") || t("Unknown")}</dd></div>
        <div><dt>{t("Issuer")}</dt><dd>{c.issuer || t("Unknown")}</dd></div>
        <div><dt>{t("Expires")}</dt><dd>{c.until ? dateTime(c.until) : t("Unknown")}</dd></div>
        <div><dt>{t("Last attempt")}</dt><dd>{c.last ? `${t(outcomes[c.last.outcome][1])}, ${dateTime(c.last.at)}` : t("Unknown")}</dd></div>
        <div><dt>{t("Loads after renewing")}</dt><dd>{c.reloads ? t("Yes") : t("Not known")}</dd></div>
      </dl>
      {c.why && <Banner warn title={t("It does not renew by itself")} text={say(c.why)} />}
      {!c.reloads && !!c.files.length && <p className="note">{t("Nothing was found that makes nginx load the new certificate after an automatic renewal. If it goes on showing the old one, reload nginx.")}</p>}
      {c.failed && c.last && <Banner title={t("The last renewal failed, {0}", dateTime(c.last.at))} text={c.last.error} />}
      {d.error !== null && <Problem error={d.error} />}
      {!d.data && d.error === null && <Loading />}
      {d.data && <>
        {!!d.data.others.length && <p className="note">{t("Other programs also name it: {0}", d.data.others.join(", "))}</p>}
        {d.data.files.map(([path, text]) => <div key={path}><div className="cap"><span className="sel">{path}</span>
          <Btn label={t("Open in nginx")} onClick={() => go({ view: "site", id, path })} /></div><pre className="code box">{text}</pre></div>)}
        {!d.data.files.length && <p className="note">{t("No active site of nginx uses it")}</p>}
        <div><div className="cap"><span className="sel">{d.data.renewal_path}</span></div><pre className="code box">{d.data.renewal || t("It has no renewal configuration in certbot")}</pre></div>
      </>}
    </Dialog>
  );
}

function RemoveDialog({ id, c, close, run }: { id: string; c: Certificate; close: () => void; run: (a: CertAction) => Promise<void> }) {
  const [typed, setTyped] = useState("");
  const [detach, setDetach] = useState(false);
  const d = useRemote(() => api.certbotDetail(id, c.name), [id, c.name]);
  const used = !!c.files.length;
  return (
    <Dialog title={t("Revoke and delete {0}?", c.name)} close={close} danger action={t("Revoke and delete")} disabled={typed.trim().toLowerCase() !== c.name.toLowerCase() || (used && !detach)}
      submit={() => run({ kind: "remove", name: c.name, detach })}>
      <p className="note">{t(about.certbot_remove)}</p>
      {used && <Toggle label={t("Take port 443 out of its sites first")} hint={t("{0} uses it, and nginx would not start without it. The site stays on port 80 and its current file is kept.", c.files.join(", "))} on={detach} set={setDetach} />}
      {!!d.data?.others.length && <Banner warn title={t("Other programs also name it")} text={d.data.others.join("\n")} />}
      <Field label={t("Write {0} to confirm", c.name)}><input type="text" data-first autoComplete="off" spellCheck={false} value={typed} onChange={(e) => setTyped(e.target.value)} /></Field>
    </Dialog>
  );
}

const verbs: Record<CertAction["kind"], string> = {
  install: "Installing certbot", issue: "Issuing {0}", renew: "Renewing {0}", trial: "Rehearsing the renewal", detach: "Taking out port 443 of {0}", remove: "Deleting {0}",
};
const naming = (a: CertAction) => t(verbs[a.kind], a.kind === "issue" ? a.domains[0] : "name" in a ? a.name ?? "" : "");

function Status({ c }: { c: Certificate }) {
  const left = c.days === null ? t("It could not be read") : c.days < 0 ? t("Expired") : c.days === 1 ? t("1 day") : t("{0} days", c.days);
  const cls = { good: "ok", soon: "warn", bad: "bad" }[c.health];
  const word = c.failed ? t("renewal failed") : c.days === null || c.days < 0 ? "" : { good: t("valid"), soon: t("expires soon"), bad: t("about to expire") }[c.health];
  return <span className={`st ${cls}`} title={c.failed ? c.last?.error : undefined}><i />{[left, word].filter(Boolean).join(", ")}</span>;
}

const outcomes = { ok: ["ok", "Worked"], failed: ["bad", "Failed"], skipped: ["", "Not due yet"] } as const;
function Last({ title, r }: { title: string; r?: CertRun }) {
  return (
    <div className="lastrun">
      <h3>{title}</h3>
      {!r ? <p className="note">{t("Nothing in the logs of certbot")}</p> : <>
        <p><span className={`st ${outcomes[r.outcome][0]}`}><i />{t(outcomes[r.outcome][1])}</span><span className="note">{dateTime(r.at)}, {r.certificates.map((c) => c[0]).join(", ")}</span></p>
        {r.error && <pre className="code box">{r.error}</pre>}
        <details><summary>{t("Lines of the log")}</summary><pre className="code box">{r.lines}</pre></details>
      </>}
    </div>
  );
}

type Shown = { kind: "issue"; site: CertSite } | { kind: "detail" | "detach" | "remove"; c: Certificate } | { kind: "work" };

const packages = {
  dnf: "It will add the EPEL repository and install certbot with dnf. Then it turns on certbot-renew.timer, which renews the certificates by itself.",
  rhel: "It will install the EPEL repository from dl.fedoraproject.org and certbot with dnf. Then it turns on certbot-renew.timer, which renews the certificates by itself.",
  apt: "It will update the list of packages and install certbot with apt. Then it turns on certbot.timer, which renews the certificates by itself.",
};

function Machine({ id, open }: { id: string; open: Open }) {
  const { query } = useUi();
  const all = useRemote(() => api.certbotOverview(id), [id]);
  const { work, follow } = useWork(id, api.certbotWork, () => all.again());
  const [shown, show] = useState<Shown | null>(null);
  const o = all.data;
  const busy = !!work?.running;
  const close = () => show(null);
  const run = async (a: CertAction) => { follow(await api.certbotStart(id, a)); show({ kind: "work" }); };
  const certificates = (o?.certificates ?? []).filter((c) => matches(query, c.name, c.issuer, ...c.domains));
  const sites = (o?.sites ?? []).filter((s) => matches(query, s.path, ...s.domains));
  useCount(o ? certificates.length : null);

  const install = () => open({ kind: "ask", ask: { title: t("Install certbot?"), text: t(packages[o!.installer!]), action: t("Install"), calm: true, run: () => run({ kind: "install" }) } });
  const last = (trial: boolean) => o?.runs.find((r) => r.trial === trial);
  const timer = o?.timer;
  const usable = !!o?.root && o.version !== null;
  return (
    <div className="body certbot">
      <Toolbar>
        {usable && <>
          <Btn icon={Plus} label={t("Issue certificate")} disabled={busy || !o.sites.length || o.nginx !== "host"} onClick={() => show({ kind: "issue", site: o.sites[0] })} />
          <Btn icon={FlaskConical} label={t("Rehearse renewal")} disabled={busy || !o.certificates.length} onClick={() => run({ kind: "trial", name: null })} />
        </>}
        {o && <Btn icon={RefreshCw} label={t("Check")} onClick={async () => { await all.again(); toast("ok", t("Checked")); }} />}
      </Toolbar>
      {all.error !== null && <Problem error={all.error} retry={all.again} />}
      {!o && all.error === null && <Loading />}
      {o && <>
        <dl className="facts">
          <div><dt>Certbot</dt><dd>{o.version ?? t("Not installed")}</dd></div>
          <div><dt>{t("Automatic renewal")}</dt><dd title={timer ? timer.name : undefined}><span className={`st ${timer?.active ? "ok" : "bad"}`}><i />{timer?.active ? t("On") : t("Off")}</span></dd></div>
          <div><dt>{t("Next run")}</dt><dd title={timer?.next ? dateTime(timer.next) : timer?.schedule}>{timer?.next ? relative(timer.next) : timer?.cron ? `cron ${timer.schedule}` : t("None")}</dd></div>
          <div className="now"><dt>{t("Operation")}</dt><dd>{work ? <button type="button" className="link" onClick={() => show({ kind: "work" })}>
            <span className={`st ${busy ? "run" : work.fault ? "bad" : "ok"}`}><i />{naming(work.action)}{busy ? "" : `, ${work.fault ? t("failed") : t("finished")}`}</span></button> : t("Nothing under way")}</dd></div>
        </dl>
        {!o.root && <Banner title={t("Certificates need root")} text={t("This needs root. Use that user for this server, or one with sudo without password and turn on sudo in its settings.")} />}
        {o.nginx === "container" && <Banner warn title={t("nginx is in a container")} text={t("nginx runs in a container here ({0}), and this module only changes the one of the server itself. Its certificates are handled in that container.", o.nginx_detail)} />}
        {o.nginx === "stopped" && <Banner warn title={t("nginx is stopped. Start it first, because Let's Encrypt checks the domain through it.")} />}
        {o.nginx === "invalid" && <Banner title={t("nginx does not accept its current configuration. Repair it before changing certificates.")} text={o.nginx_detail} />}
        {o.nginx === "failed" && <Banner title={t("nginx could not be read")} text={o.nginx_detail} />}
        {o.root && o.version === null && <Empty icon={BadgeCheck} color="var(--teal)" title={t("Certbot is not installed on this server")}
          text={o.installer ? t("It gets free certificates of Let's Encrypt and renews them by itself.") : t("ServerSave does not know how to install certbot on {0}. Its own page explains it: certbot.eff.org", o.system || t("this system"))}>
          {o.installer && <Btn kind="solid" icon={Download} label={t("Install certbot")} disabled={busy} onClick={install} />}
        </Empty>}
        {usable && <>
          {!certificates.length ? <p className="note none">{query ? t("Nothing matches “{0}”", query) : t("No certificates yet")}</p> : <table className="certs">
            <thead><tr><th>{t("Certificate")}</th><th>{t("Time left")}</th><th className="extra">{t("Issuer")}</th><th>{t("Renews alone")}</th><th className="wide">{t("Last attempt")}</th><th style={{ width: 56 }} /></tr></thead>
            <tbody>{certificates.map((c) => (
              <tr key={c.name} className="click" tabIndex={0} onClick={() => show({ kind: "detail", c })} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && show({ kind: "detail", c })}>
                <td title={c.domains.join("\n")}><div className="two"><span>{c.name}{c.trial && ` (${t("trial")})`}</span>{c.domains.length > 1 && <small>{c.domains.filter((d) => d !== c.name).join(", ")}</small>}</div></td>
                <td><div className="two"><Status c={c} />{c.until && <small>{dateTime(c.until)}</small>}</div></td>
                <td className="extra">{c.issuer}</td>
                <td title={c.why ? say(c.why) : undefined}>{c.renews ? t("Yes") : <span className="st warn"><i />{t("No")}</span>}</td>
                <td className="wide" title={c.last ? dateTime(c.last.at) : undefined}>{c.last ? <div className="two"><span>{t(outcomes[c.last.outcome][1])}</span><small>{relative(c.last.at)}</small></div> : t("Unknown")}</td>
                <td><Btn iconOnly icon={RotateCw} label={t("Renew")} disabled={busy} onClick={() => open({ kind: "ask", ask: {
                  title: t("Renew {0} now?", c.name), action: t("Renew"), calm: true,
                  text: (c.days ?? 0) > 30 ? t("It is not due yet, so it is asked for ahead of time. Let's Encrypt allows only a few each week.") : t("It asks Let's Encrypt for the same certificate again and loads it in nginx. If it is not due, nothing changes."),
                  run: () => run({ kind: "renew", name: c.name, force: (c.days ?? 0) > 30 }),
                } })} /></td>
              </tr>
            ))}</tbody>
          </table>}
          {!!sites.length && <section>
            <h2>{t("Sites without a certificate")}</h2>
            <table className="certs"><tbody>{sites.map((s) => (
              <tr key={s.path + s.domains}>
                <td title={s.domains.join("\n")}><div className="two"><span>{s.domains.join(", ")}</span><small>{s.path}</small></div></td>
                <td>{s.ready ? t("The certificate {0} already covers it", s.ready) : t("Only on port 80")}</td>
                <td style={{ width: 90 }}><Btn kind="line" label={s.ready ? t("Use it") : t("Issue")} disabled={busy || o.nginx !== "host"} onClick={() => show({ kind: "issue", site: s })} /></td>
              </tr>
            ))}</tbody></table>
          </section>}
          <section><h2>{t("Last results")}</h2><div className="lastruns"><Last title={t("Attempt")} r={last(false)} /><Last title={t("Rehearsal")} r={last(true)} /></div></section>
        </>}
      </>}
      {shown?.kind === "issue" && <IssueDialog id={id} o={o!} start={shown.site} close={close} run={run} />}
      {shown?.kind === "detail" && <DetailDialog id={id} c={shown.c} close={close} run={run} ask={(kind) => show({ kind, c: shown.c })} />}
      {shown?.kind === "remove" && <RemoveDialog id={id} c={shown.c} close={close} run={run} />}
      {shown?.kind === "detach" && <Dialog title={t("Take out port 443 of {0}?", shown.c.name)} close={close} danger action={t("Take out port 443")} submit={() => run({ kind: "detach", name: shown.c.name, path: null })}>
        <p className="note">{t(about.certbot_detach)}</p><p className="note sel">{shown.c.files.join("\n")}</p>
      </Dialog>}
      {shown?.kind === "work" && work && <WorkDialog title={naming(work.action)} w={work} close={close} />}
    </div>
  );
}

export function Certbot({ r, open }: { r: R; open: Open }) {
  const known = useApp().config.servers.some((s) => s.id === r.id);
  return known ? <Machine key={r.id} id={r.id!} open={open} /> : <div className="body" />;
}
