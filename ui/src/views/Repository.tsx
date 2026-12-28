import { Archive, CircleDot, Code2, ExternalLink, GitPullRequest, Globe, LockKeyhole, Play, Plus, Rocket, Settings, Star, Tag, Trash2, Zap, type LucideIcon } from "lucide-react";
import { useState } from "react";
import { api, type Repository as Repo } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, Toggle } from "../components";
import { opened } from "../github";
import { hub, Language, State, Text, useList, visit } from "../hub";
import { bytes, dateTime, errorText, number, relative, t } from "../i18n";
import { go, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";
import { Actions } from "./Actions";
import { Branches, Code, Commits } from "./Code";
import { Deploys } from "./Deploy";
import { PublishDialog } from "./GitHub";
import { Discussions } from "./Discussions";

export type R = Extract<Route, { view: "repository" }>;
export interface Full extends Repo { homepage: string | null; has_issues: boolean; topics?: string[]; permissions?: { admin?: boolean; push?: boolean }; size: number }
export interface Part { repo: Full; r: R; open: Open; again: () => Promise<void> }

/** The commits and the branches belong to the code, and are reached from its bar. */
const inside = ["commits", "branches"];
const tabs: [string, string, LucideIcon][] = [
  ["code", "Code", Code2], ["issues", "Issues", CircleDot], ["pulls", "Pull requests", GitPullRequest], ["actions", "Actions", Play], ["releases", "Releases", Tag], ["deploy", "Automatic deploy", Zap], ["settings", "Settings", Settings],
];

export const useBranches = (name: string) => useRemote(() => hub<{ name: string; protected: boolean; commit: { sha: string } }[]>("repos/list-branches", name, { per_page: 100 }), [name]);

export function Branch({ repo, value, set, label }: { repo: Full; value: string; set: (b: string) => void; label?: string }) {
  const { data } = useBranches(repo.full_name);
  const all = [...new Set([value, repo.default_branch, ...(data ?? []).map((b) => b.name)])];
  return <select aria-label={label ?? t("Branch")} className="branch" value={value} onChange={(e) => set(e.target.value)}>{all.map((b) => <option key={b}>{b}</option>)}</select>;
}

interface Release { id: number; name: string | null; tag_name: string; body: string | null; draft: boolean; prerelease: boolean; published_at: string | null; created_at: string; html_url: string; assets: { id: number; name: string; size: number; download_count: number }[] }

function NewRelease({ repo, close, done }: { repo: Full; close: () => void; done: () => Promise<void> }) {
  const [v, setV] = useState({ tag: "", name: "", target: repo.default_branch, body: "", pre: false, draft: false, notes: true });
  return (
    <Dialog title={t("New release")} close={close} action={v.draft ? t("Save as draft") : t("Publish")} submit={async () => {
      await hub("repos/create-release", repo.full_name, {}, { tag_name: v.tag.trim(), target_commitish: v.target, name: v.name.trim() || v.tag.trim(), body: v.body, prerelease: v.pre, draft: v.draft, generate_release_notes: v.notes });
      await done();
      close();
    }}>
      <div className="row">
        <Field label={t("Tag")} hint={t("It is created if it does not exist")}><input type="text" required placeholder="v1.0.0" value={v.tag} onChange={(e) => setV({ ...v, tag: e.target.value })} /></Field>
        <Field label={t("Branch")}><Branch repo={repo} value={v.target} set={(target) => setV({ ...v, target })} /></Field>
      </div>
      <Field label={t("{0} (optional)", t("Title"))}><input type="text" value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
      <Field label={t("{0} (optional)", t("Notes"))}><textarea value={v.body} onChange={(e) => setV({ ...v, body: e.target.value })} /></Field>
      <Toggle label={t("Add the changes since the previous one")} on={v.notes} set={(notes) => setV({ ...v, notes })} />
      <Toggle label={t("It is a test version")} on={v.pre} set={(pre) => setV({ ...v, pre })} />
      <Toggle label={t("Save as draft")} hint={t("Only those who can write in the repository see it")} on={v.draft} set={(draft) => setV({ ...v, draft })} />
    </Dialog>
  );
}

function Releases({ repo, open }: Part) {
  const { query } = useUi();
  const [adding, setAdding] = useState(false);
  const list = useList((p) => hub<Release[]>("repos/list-releases", repo.full_name, p), []);
  const shown = list.items?.filter((x) => matches(query, x.name, x.tag_name)) ?? [];
  useCount(list.items ? shown.length : null);
  return (
    <>
      <Toolbar><Btn icon={Plus} label={t("New release")} onClick={() => setAdding(true)} /></Toolbar>
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {!list.items && list.error === null && <Loading />}
      {list.items && !shown.length && <Empty icon={Tag} color="var(--soft)" title={query ? t("Nothing matches “{0}”", query) : t("No releases yet")} />}
      {shown.map((x) => (
        <section key={x.id} className="site">
          <header><Tag size={16} color="var(--soft)" /><h2>{x.name || x.tag_name}</h2>
            {x.draft && <span className="tag">{t("Draft")}</span>}{x.prerelease && <span className="tag">{t("Test version")}</span>}<span className="note">{x.tag_name}, {relative(x.published_at ?? x.created_at)}</span>
            <Btn iconOnly icon={ExternalLink} label={t("Open {0}", "GitHub")} onClick={() => visit(open, x.html_url)} />
            <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: { title: t("Delete {0}?", x.name || x.tag_name), text: t("Its notes and files are deleted. The tag stays."), action: t("Delete"),
              run: async () => { await hub("repos/delete-release", repo.full_name, { release_id: x.id }); toast("ok", t("Deleted")); await list.again(); } } })} />
          </header>
          {x.body && <Text open={open}>{x.body}</Text>}
          {x.assets.length > 0 && <p className="note">{x.assets.map((a) => `${a.name} (${bytes(a.size)})`).join(", ")}</p>}
        </section>
      ))}
      {list.next}
      {adding && <NewRelease repo={repo} close={() => setAdding(false)} done={list.again} />}
    </>
  );
}

function Access({ repo }: { repo: Full }) {
  const { data, error } = useRemote(() => api.githubAbilities(repo.full_name), []);
  return (
    <section>
      <div className="section"><h2>{t("What the token can read here")}</h2></div>
      {error !== null && <Problem error={error} />}
      {data?.map((a) => <div key={a.name} className="set"><div>{t(a.name)}{a.why && <p>{a.why.detail || errorText(a.why).title}</p>}</div><State of={a.why ? ["bad", "No"] : ["ok", "Yes"]} /></div>)}
      <p className="note">{t("They are real answers of GitHub. What it can change is known when you try it, and the error says which permission is missing.")}</p>
    </section>
  );
}

function RepositorySettings({ repo, again, open }: Part) {
  const [v, setV] = useState({ description: repo.description ?? "", homepage: repo.homepage ?? "" });
  const [removing, setRemoving] = useState(false);
  const [typed, setTyped] = useState("");
  const update = async (body: object) => { await hub("repos/update", repo.full_name, {}, body); toast("ok", t("Saved")); await again(); };
  const ask = (title: string, text: string, action: string, body: object) => open({ kind: "ask", ask: { title, text, action, run: () => update(body) } });
  return (
    <div className="settings">
      <section>
        <div className="section"><h2>{t("About it")}</h2></div>
        <form className="stack" onSubmit={(e) => e.preventDefault()}>
          <Field label={t("Description")}><input type="text" value={v.description} disabled={repo.archived} onChange={(e) => setV({ ...v, description: e.target.value })} /></Field>
          <Field label={t("Page")}><input type="text" value={v.homepage} placeholder="https://" disabled={repo.archived} onChange={(e) => setV({ ...v, homepage: e.target.value })} /></Field>
          <div><Btn kind="solid" label={t("Save")} disabled={repo.archived || (v.description === (repo.description ?? "") && v.homepage === (repo.homepage ?? ""))} onClick={() => update(v)} /></div>
        </form>
      </section>
      <Access repo={repo} />
      <section>
        <div className="section"><h2>{t("Careful")}</h2></div>
        <div className="set"><div>{repo.private ? t("Private") : t("Public")}<p>{repo.private ? t("Only the people you choose see it") : t("Anybody on the internet sees it")}</p></div>
          <Btn kind="line" label={repo.private ? t("Make it public") : t("Make it private")} disabled={repo.archived} onClick={() => (repo.private
            ? ask(t("Make {0} public?", repo.full_name), t("Anybody will be able to see all its code and its whole history, including secrets that were ever saved in it, and the logs of its Actions."), t("Make it public"), { private: false })
            : ask(t("Make {0} private?", repo.full_name), t("It loses its stars and watchers, and its public copies stay public."), t("Make it private"), { private: true }))} /></div>
        <div className="set"><div>{repo.archived ? t("Archived") : t("Archive it")}<p>{t("An archived repository can only be read")}</p></div>
          <Btn kind="line" icon={Archive} label={repo.archived ? t("Unarchive") : t("Archive it")} onClick={() => ask(repo.archived ? t("Unarchive {0}?", repo.full_name) : t("Archive {0}?", repo.full_name), repo.archived ? t("It can be changed again.") : t("Nobody can push, open issues or run its Actions until you undo it."), repo.archived ? t("Unarchive") : t("Archive"), { archived: !repo.archived })} /></div>
        <div className="set"><div>{t("Delete the repository")}<p>{t("Its code, issues and releases are lost")}</p></div><Btn kind="danger" icon={Trash2} label={t("Delete")} onClick={() => { setTyped(""); setRemoving(true); }} /></div>
      </section>
      {removing && <Dialog danger title={t("Delete {0}?", repo.full_name)} close={() => setRemoving(false)} action={t("Delete")} disabled={typed !== repo.full_name} submit={async () => {
        await hub("repos/delete", repo.full_name);
        toast("ok", t("Deleted"));
        go({ view: "github" });
      }}>
        <p style={{ color: "var(--soft)" }}>{t("Its code, issues, pull requests and releases disappear from GitHub. If it has an automatic deploy, remove it first, or its key stays on the server.")}</p>
        <Field label={t("Write {0} to confirm", repo.full_name)}><input type="text" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} /></Field>
      </Dialog>}
    </div>
  );
}

const views: Record<string, (p: Part) => React.ReactNode> = {
  code: Code, commits: Commits, branches: Branches, issues: (p) => <Discussions {...p} pulls={false} />, pulls: (p) => <Discussions {...p} pulls />,
  actions: Actions, releases: Releases, deploy: Deploys, settings: RepositorySettings,
};

export function RepositoryPage({ r, open }: { r: R; open: Open }) {
  const { github, config } = useApp();
  const { data: repo, error, again } = useRemote(() => hub<Full>("repos/get", r.name), [r.name]);
  const [publish, setPublish] = useState(false);
  const tab = r.tab && r.tab in views ? r.tab : "code";
  const pulls = useRemote(async () => (await hub<unknown[]>("pulls/list", r.name, { state: "open", per_page: 100 })).length, [r.name]);
  const View = views[tab];
  const count = repo && pulls.data !== null ? opened(repo.open_issues_count, pulls.data) : null;
  if (!github) return <div className="body"><Empty title={t("Connect {0}", "GitHub")}><Btn kind="solid" label={t("Connect")} onClick={() => go({ view: "github" })} /></Empty></div>;
  if (!repo) return error !== null ? <div className="body"><Problem error={error} retry={again} /></div> : <Loading />;
  return (
    <div className="body">
      <Toolbar>
        <Btn icon={Rocket} label={t("Publish")} disabled={!config.servers.length} onClick={() => setPublish(true)} />
        <Btn iconOnly icon={ExternalLink} label={t("Open {0}", "GitHub")} onClick={() => visit(open, repo.html_url)} />
      </Toolbar>
      <header className="repohead">
        <p><span className="tag">{repo.private ? <LockKeyhole size={12} /> : <Globe size={12} />}{repo.private ? t("Private") : t("Public")}</span>{repo.archived && <span className="tag">{t("Archived")}</span>}
          {repo.language && <Language name={repo.language} />}{repo.stargazers_count > 0 && <span className="lang" title={t("Stars")}><Star size={13} />{number(repo.stargazers_count)}</span>}
          <span className="note" title={repo.pushed_at ? dateTime(repo.pushed_at) : undefined}>{t("Changed {0}", relative(repo.pushed_at))}</span></p>
        {repo.description && <p className="sel">{repo.description}</p>}
      </header>
      <nav className="tabline">{tabs.map(([x, label, Icon]) => {
        const on = x === tab || (x === "code" && inside.includes(tab));
        const n = x === "issues" ? count?.issues : x === "pulls" ? Number(pulls.data) && count?.pulls : 0;
        return <button type="button" key={x} className={on ? "on" : ""} aria-current={on ? "page" : undefined} title={t(label)} onClick={() => go({ view: "repository", name: r.name, tab: x, branch: r.branch })}><Icon size={15} /><span>{t(label)}</span>{!!n && <small>{n}</small>}</button>;
      })}</nav>
      {error !== null && <Problem error={error} retry={again} />}
      {repo.archived && tab !== "code" && tab !== "settings" && <Banner warn title={t("This repository is archived: it can only be read")} />}
      <View key={tab} repo={repo} r={r} open={open} again={again} />
      {publish && <PublishDialog repo={repo} close={() => setPublish(false)} />}
    </div>
  );
}

