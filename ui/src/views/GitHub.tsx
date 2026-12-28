import { Download, ExternalLink, FolderGit2, KeyRound, LockKeyhole, Plus, Rocket, Star } from "lucide-react";
import { useState } from "react";
import { api, type GitProject, type Repository } from "../api";
import type { Open } from "../App";
import { Operations } from "../cloud";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg, Toggle } from "../components";
import { chosen, onlyPublic, type Order, type Who } from "../github";
import { Item, Items, Language, visit } from "../hub";
import { dateTime, number, relative, t } from "../i18n";
import { go, refreshState, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";
import { DeployDialog, type Start } from "./Deploy";

const permissions: [string, string][] = [
  ["See and download the code", "Metadata and Contents, read only"], ["Change files, branches and releases", "Contents, read and write"], ["Issues", "Issues, read and write"],
  ["Pull requests", "Pull requests and Contents, read and write"], ["See and run Actions", "Actions, read and write"], ["Settings, visibility and deletion", "Administration, read and write"],
  ["Automatic deploys", "Contents, Workflows, Secrets and Actions, read and write"],
];

export function ConnectGitHub({ close }: { close: () => void }) {
  const [token, setToken] = useState("");
  return (
    <Dialog title={t("Connect {0}", "GitHub")} close={close} action={t("Connect")} disabled={!token.trim()} submit={async () => {
      await api.githubConnect(token.trim());
      await refreshState();
      toast("ok", t("Connected to {0}", "GitHub"));
      close();
    }}>
      <p style={{ color: "var(--soft)" }}>{t("Create a fine-grained token in GitHub. In Repository access choose your repositories, because it starts with only the public ones. Then give it only what you want to use from here:")}</p>
      <dl className="pairs permissions">{permissions.map(([what, needs]) => <div key={what}><dt>{t(what)}</dt><dd>{t(needs)}</dd></div>)}</dl>
      <div><Btn kind="line" icon={ExternalLink} label={t("Open {0}", "GitHub")} onClick={() => api.openAccount(null)} /></div>
      <Field label={t("API token")} hint={t("It is saved in the Windows Credential Manager. The assistant can use the account with your approval but never sees the token, and it is not kept on your servers.")}>
        <input type="password" autoFocus required autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} />
      </Field>
    </Dialog>
  );
}

export function PublishDialog({ repo, close }: { repo: Repository; close: () => void }) {
  const { config } = useApp();
  const [server, setServer] = useState(config.servers[0]?.id ?? "");
  const parent = (id: string) => config.servers.find((s) => s.id === id)?.sources.find((s) => s.kind === "projects")?.path ?? "";
  const [folder, setFolder] = useState(parent(server));
  const [domain, setDomain] = useState("");
  const [branch, setBranch] = useState(repo.default_branch);
  const ready = !!config.settings.ai_url;
  return (
    <Dialog title={t("Publish {0}", repo.full_name)} close={close} action={t("Ask the assistant")} disabled={!ready || !server} submit={async () => {
      const lines = [
        t("Publish my GitHub repository {0} on this server, the same way as the other projects.", repo.full_name),
        t("Branch: {0}", branch.trim() || repo.default_branch),
        folder.trim() ? t("Put it in its own folder inside {0}.", folder.trim()) : t("Put it in its own folder, next to the other projects."),
        t("Start it with Docker and check that it works."),
        domain.trim() ? t("Domain: {0}. Create its DNS record if Cloudflare is connected, configure nginx for it with its certificate, and check that it answers.", domain.trim()) : t("It has no domain for now, so do not change the DNS or nginx."),
      ];
      await api.send(server, lines.join("\n"));
      close();
      go({ view: "assistant", id: server });
    }}>
      {!ready && <Banner warn title={t("Connect an AI service first")} text={t("The assistant does this job. It is configured in Settings.")}><Btn kind="line" label={t("Settings")} onClick={() => { close(); go({ view: "settings" }); }} /></Banner>}
      <div className="row">
        <Field label={t("Server")}><select value={server} onChange={(e) => { setServer(e.target.value); setFolder(parent(e.target.value)); }}>{config.servers.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></Field>
        <Field label={t("Branch")}><input type="text" value={branch} onChange={(e) => setBranch(e.target.value)} /></Field>
      </div>
      <Field label={t("Projects folder")} hint={t("Empty: the assistant looks for where you keep the others")}><input type="text" pattern="/.*" title="/…" value={folder} placeholder="/opt/apps" onChange={(e) => setFolder(e.target.value)} /></Field>
      <Field label={t("Domain")} hint={t("Empty: it is not published yet")}><input type="text" data-first="" value={domain} placeholder="app.example.com" onChange={(e) => setDomain(e.target.value)} /></Field>
      <p className="note">{t("The assistant clones it, starts it with Docker and configures the domain, asking you as you chose in Settings.")}</p>
    </Dialog>
  );
}

function CreateDialog({ user, close }: { user: string; close: () => void }) {
  const [v, setV] = useState({ name: "", description: "", owner: "", isPrivate: true, readme: true });
  return (
    <Dialog title={t("New repository")} close={close} action={t("Create")} submit={async () => {
      const body = { name: v.name.trim(), description: v.description, private: v.isPrivate, auto_init: v.readme };
      const org = v.owner.trim();
      const made = org && org !== user ? await api.cloud<Repository>("github", "repos/create-in-org", { org }, body) : await api.cloud<Repository>("github", "repos/create-for-authenticated-user", {}, body);
      close();
      go({ view: "repository", name: made.full_name });
    }}>
      <div className="row">
        <Field label={t("Name")}><input type="text" data-first="" required pattern="[A-Za-z0-9._\-]+" value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label={t("Account or organization")}><input type="text" placeholder={user} value={v.owner} onChange={(e) => setV({ ...v, owner: e.target.value })} /></Field>
      </div>
      <Field label={t("{0} (optional)", t("Description"))}><input type="text" value={v.description} onChange={(e) => setV({ ...v, description: e.target.value })} /></Field>
      <Toggle label={t("Private")} hint={v.isPrivate ? t("Only the people you choose see it") : t("Anybody on the internet sees it")} on={v.isPrivate} set={(isPrivate) => setV({ ...v, isPrivate })} />
      <Toggle label={t("Start with a README")} hint={t("Without it, the repository has no branch until the first push")} on={v.readme} set={(readme) => setV({ ...v, readme })} />
    </Dialog>
  );
}

function Repositories({ open }: { open: Open }) {
  const { query } = useUi();
  const { config } = useApp();
  const [publish, setPublish] = useState<Repository | null>(null);
  const [dialog, setDialog] = useState<"token" | "create" | null>(null);
  const [who, setWho] = useState<Who>("all");
  const [owner, setOwner] = useState("");
  const [order, setOrder] = useState<Order>("pushed");
  const { data, error, again } = useRemote(() => api.github(), []);
  const shown = data ? chosen(data.repositories, who, owner, order).filter((r) => matches(query, r.full_name, r.description, r.language)) : [];
  useCount(data ? shown.length : null);
  if (error !== null && !data) return <Problem error={error} retry={again} />;
  if (!data) return <Loading />;
  const owners = [...new Set(data.repositories.map((r) => r.full_name.split("/")[0]))].sort();
  const missing = onlyPublic(data);
  const enter = (r: Repository) => go({ view: "repository", name: r.full_name });
  return (
    <>
      <Toolbar><Btn icon={Plus} label={t("New repository")} onClick={() => setDialog("create")} /></Toolbar>
      {error !== null && <Problem error={error} retry={again} />}
      {missing && <Banner warn title={t("Your token only reaches public repositories")} text={missing === "scope"
        ? t("It is a classic token without the scope “repo”. Edit it in GitHub and mark that one, or create a fine-grained token with the repositories you choose.")
        : t("Edit it in GitHub. In Repository access choose “All repositories” or the ones you want, and in Permissions give it Contents, which brings Metadata. If you have no private repositories, ignore this.")}>
        <Btn kind="line" icon={ExternalLink} label={t("Edit the token")} onClick={() => visit(open, missing === "scope" ? "https://github.com/settings/tokens" : "https://github.com/settings/personal-access-tokens")} />
        <Btn kind="line" label={t("Change token")} onClick={() => setDialog("token")} />
      </Banner>}
      <div className="picker">
        <Seg value={who} set={setWho} options={[["all", t("All")], ["private", t("Private ones")], ["public", t("Public ones")]]} />
        {owners.length > 1 && <select aria-label={t("Account or organization")} value={owner} onChange={(e) => setOwner(e.target.value)}><option value="">{t("All the accounts")}</option>{owners.map((o) => <option key={o}>{o}</option>)}</select>}
        <select aria-label={t("Order")} value={order} onChange={(e) => setOrder(e.target.value as Order)}><option value="pushed">{t("Last change first")}</option><option value="name">{t("By name")}</option><option value="stars">{t("Most stars first")}</option></select>
        {data.access.expires && <span className="note">{t("The token expires on {0}", data.access.expires.slice(0, 10))}</span>}
      </div>
      {!shown.length ? <Empty icon={FolderGit2} title={query ? t("Nothing matches “{0}”", query) : data.repositories.length ? t("None is like that") : t("The token does not reach any repository")} text={data.repositories.length ? undefined : t("Edit it in GitHub and choose the repositories it can read.")} /> : <Items className="repos">{shown.map((r) => (
        <Item key={r.full_name} icon={r.private ? <LockKeyhole size={17} color="var(--folder)" aria-label={t("Private")} /> : <FolderGit2 size={17} color="var(--soft)" />} enter={() => enter(r)} hint={r.full_name}
          title={r.full_name.startsWith(`${data.user}/`) ? r.full_name.slice(data.user.length + 1) : r.full_name} tags={r.archived && <span className="tag">{t("Archived")}</span>}
          note={r.description || (r.private ? t("Private") : t("Public"))}
          end={<>{r.language ? <Language name={r.language} /> : <span className="lang" />}<span className="lang stars" title={t("Stars")}>{r.stargazers_count > 0 && <><Star size={13} />{number(r.stargazers_count)}</>}</span><span className="note when">{relative(r.pushed_at)}</span>
            <Btn iconOnly icon={Rocket} label={t("Publish")} disabled={!config.servers.length} onClick={() => setPublish(r)} /><Btn iconOnly icon={ExternalLink} label={t("Open {0}", "GitHub")} onClick={() => visit(open, r.html_url)} /></>} />
      ))}</Items>}
      {publish && <PublishDialog repo={publish} close={() => setPublish(null)} />}
      {dialog === "create" && <CreateDialog user={data.user} close={() => setDialog(null)} />}
      {dialog === "token" && <ConnectGitHub close={() => { setDialog(null); void again(); }} />}
    </>
  );
}

function ServerProjects({ id, name, deploy }: { id: string; name: string; deploy: (s: Start, done: () => Promise<void>) => void }) {
  const { query } = useUi();
  const { data, error, loading, again } = useRemote(async () => {
    const [projects, deploys] = await Promise.all([api.githubProjects(id), api.githubDeploys()]);
    return { projects, deploys: deploys.filter((d) => d.server_id === id) };
  }, [id]);
  const shown = data?.projects.filter((p) => matches(query, p.repository, p.folder, p.branch, p.subject)) ?? [];
  const enter = (p: GitProject, tab?: string) => go({ view: "repository", name: p.repository, tab, branch: p.branch ?? undefined });
  return (
    <>
      <div className="section"><h2>{name}</h2></div>
      {error !== null && <Problem error={error} retry={again} />}
      {!data && loading && <p className="note none">{t("Looking for projects on the server…")}</p>}
      {data && !shown.length && <p className="note none">{query ? t("Nothing matches “{0}”", query) : t("No folder of this server comes from GitHub")}</p>}
      {shown.length > 0 && <table className="fit">
        <thead><tr><th>{t("Repository")}</th><th style={{ width: "23%" }}>{t("Folder")}</th><th className="hide-s" style={{ width: 100 }}>{t("Branch")}</th><th className="hide-s" style={{ width: "23%" }}>{t("Last commit")}</th><th style={{ width: 185 }}>{t("Status")}</th><th style={{ width: 90 }} /></tr></thead>
        <tbody>{shown.map((p) => {
          const own = data!.deploys.find((d) => d.folder === p.folder);
          return (
            <tr key={p.folder} className="click" tabIndex={0} onClick={() => enter(p)} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && enter(p)}>
              <td title={p.repository}><div className="cell"><FolderGit2 size={17} color="var(--soft)" /><span>{p.repository}</span></div></td><td title={p.folder}>{p.folder}</td><td className="hide-s">{p.branch ?? t("None")}</td>
              <td className="hide-s" title={`${p.subject}\n${p.at && dateTime(p.at)}`}>{p.subject}</td>
              <td>{p.behind === null ? <span className="note">{t("Not known")}</span> : p.behind === 0 ? <span className="st ok"><i />{t("Up to date")}</span> : <span className="st warn"><i />{p.behind === 1 ? t("1 commit behind") : t("{0} commits behind", p.behind)}</span>}</td>
              <td><div className="rowacts" style={{ opacity: 1 }}>
                <Btn iconOnly icon={Download} label={t("Update")} disabled={!p.branch || p.behind === 0} onClick={async () => { const said = await api.githubUpdate(id, p.folder); toast("ok", t("Updated"), said); await again(); }} />
                <Btn iconOnly icon={Rocket} label={own ? t("See its automatic deploy") : t("Deploy automatically")} className={own ? "on" : ""} disabled={!p.branch} onClick={() => (own ? enter(p, "deploy") : deploy({ repository: p.repository, branch: p.branch!, server: id, folder: p.folder }, again))} />
              </div></td>
            </tr>
          );
        })}</tbody>
      </table>}
    </>
  );
}

function Projects() {
  const { servers } = useApp().config;
  const [plan, setPlan] = useState<{ start: Start; done: () => Promise<void> } | null>(null);
  if (!servers.length) return <Empty icon={FolderGit2} color="var(--soft)" title={t("Add a server first")} />;
  return (
    <>
      <p className="note">{t("Updating brings the new commits and never loses changes made on the server. It does not restart anything: do it afterwards if the project needs it.")}</p>
      {servers.map((s) => <ServerProjects key={s.id} id={s.id} name={s.name} deploy={(start, done) => setPlan({ start, done })} />)}
      {plan && <DeployDialog start={plan.start} close={() => setPlan(null)} done={plan.done} />}
    </>
  );
}

export function GitHub({ r, open }: { r: Extract<Route, { view: "github" }>; open: Open }) {
  const [asking, setAsking] = useState(false);
  if (useApp().github) return (
    <div className="body">
      <div className="tabs"><Seg value={r.at ?? "repositories"} set={(at) => go({ view: "github", at: at === "repositories" ? undefined : at })} options={[["repositories", t("Repositories")], ["projects", t("Projects on your servers")], ["operations", t("All operations")]]} /></div>
      {r.at === "projects" ? <Projects /> : r.at === "operations" ? <Operations service="github" /> : <Repositories open={open} />}
    </div>
  );
  return (
    <div className="body">
      <Empty icon={FolderGit2} color="var(--soft)" title={t("Connect {0}", "GitHub")} text={t("Manage your repositories, their issues and their Actions, and publish them on your server so that they update by themselves")}>
        <Btn kind="solid" icon={KeyRound} label={t("Connect")} onClick={() => setAsking(true)} />
      </Empty>
      {asking && <ConnectGitHub close={() => setAsking(false)} />}
    </div>
  );
}
