import { ArrowLeft, BookOpen, Copy, Download, ExternalLink, File, FileCode, FileCog, FileImage, FileText, Folder, FolderGit2, GitBranch, GitCommitHorizontal, History, LockKeyhole, Plus, Search, Trash2, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";
import type { Open } from "../App";
import { Btn, Dialog, Empty, Field, Loading, matches, Problem } from "../components";
import { byDay, fileKind, find, limited, type FileKind } from "../github";
import { Changes, hub, Item, Items, Text, useList, visit, type Changed } from "../hub";
import { bytes, dateTime, locale, relative, t } from "../i18n";
import { go, toast, useCount, useRemote, useUi } from "../state";
import { Toolbar } from "../toolbar";
import { Branch, useBranches, type Full, type Part, type R } from "./Repository";

interface Entry { name: string; path: string; type: "file" | "dir" | "symlink" | "submodule"; size: number }
interface Content extends Entry { content: string | null; encoding: string; html_url: string }
interface Commit { sha: string; html_url: string; commit: { message: string; author: { name: string; date: string } | null }; author: { login: string } | null }

const icons: Record<FileKind, [LucideIcon, string]> = {
  code: [FileCode, "#7fb6e8"], text: [FileText, "var(--soft)"], settings: [FileCog, "#b9a37a"], image: [FileImage, "var(--violet)"], other: [File, "var(--faint)"],
};
const subject = (c: Commit) => c.commit.message.split("\n")[0];
const writer = (c: Commit) => c.author?.login ?? c.commit.author?.name ?? t("Somebody");
const copy = async (text: string) => { await navigator.clipboard.writeText(text); toast("ok", t("Copied")); };
const at = (r: R, more: Partial<R>): R => ({ ...r, tab: "code", item: undefined, ...more });

/** The commits that already answered. A file of one commit never changes, so nothing is asked twice. */
const known = new Map<string, Commit | null>();
/** The last commit of each entry of a folder, a few at a time and only up to a number of them. */
function useTouched(name: string, sha: string | null, list: Entry[] | null) {
  const [, draw] = useState(0);
  const key = (path: string) => `${name}@${sha}:${path}`;
  const paths = list?.slice(0, 60).map((e) => e.path) ?? [];
  useEffect(() => {
    if (!sha) return;
    let alive = true;
    void limited(paths.filter((p) => !known.has(key(p))), 5, async (path) => {
      const [c] = await hub<Commit[]>("repos/list-commits", name, { sha, path, per_page: 1 });
      if (known.size > 5000) known.clear();
      known.set(key(path), c ?? null);
      if (alive) draw((n) => n + 1);
      return alive;
    });
    return () => { alive = false; };
  }, [name, sha, paths.join("\n")]);
  return (path: string) => known.get(key(path)) ?? null;
}

function CommitDialog({ repo, sha, open, close }: { repo: Full; sha: string; open: Open; close: () => void }) {
  const { data, error } = useRemote(() => hub<Commit & { files?: Changed[] }>("repos/get-commit", repo.full_name, { ref: sha }), [sha]);
  return (
    <Dialog wide title={data ? subject(data) : sha.slice(0, 7)} close={close} lead={data && <Btn icon={ExternalLink} label={t("Open {0}", "GitHub")} onClick={() => { close(); visit(open, data.html_url); }} />}>
      {error !== null && <Problem error={error} />}
      {!data && error === null && <Loading />}
      {data && <>
        <p className="note sel">{sha.slice(0, 7)}, {data.commit.author?.name}, {data.commit.author && dateTime(data.commit.author.date)}</p>
        {data.commit.message.includes("\n") && <pre className="code about">{data.commit.message.split("\n").slice(1).join("\n").trim()}</pre>}
        <Changes files={data.files ?? []} />
      </>}
    </Dialog>
  );
}

function CloneDialog({ repo, close }: { repo: Full; close: () => void }) {
  const ways = [["HTTPS", `https://github.com/${repo.full_name}.git`], ["SSH", `git@github.com:${repo.full_name}.git`], [t("Command"), `git clone https://github.com/${repo.full_name}.git`]];
  return (
    <Dialog title={t("Clone {0}", repo.full_name)} close={close}>
      {ways.map(([label, text]) => <Field key={label} label={label}><div className="copyable"><input type="text" readOnly value={text} onFocus={(e) => e.target.select()} /><Btn iconOnly kind="line" icon={Copy} label={t("Copy")} onClick={() => copy(text)} /></div></Field>)}
      {repo.private && <p className="note">{t("It is private, so git will ask you to sign in on that computer.")}</p>}
    </Dialog>
  );
}

/** Finds a file in any folder. The list of files is asked for the first time that it is used. */
function Finder({ repo, sha, r }: { repo: Full; sha: string | null; r: R }) {
  const [text, setText] = useState("");
  const [on, setOn] = useState(false);
  const [chosen, setChosen] = useState(0);
  const tree = useRemote(async () => {
    if (!on || !sha) return null;
    const { tree: all, truncated } = await hub<{ tree: { path: string; type: string }[]; truncated: boolean }>("git/get-tree", repo.full_name, { tree_sha: sha, recursive: "1" });
    return { files: all.filter((x) => x.type === "blob").map((x) => x.path), truncated };
  }, [on, sha]);
  const found = tree.data ? find(tree.data.files, text) : [];
  const enter = (path?: string) => { if (path) { setText(""); go(at(r, { path })); } };
  return (
    <div className="finder" onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setText(""); }}>
      <Search size={15} />
      <input type="text" role="combobox" aria-expanded={!!text} aria-label={t("Find a file in the repository")} placeholder={t("Find a file in the repository")} value={text} onFocus={() => setOn(true)}
        onChange={(e) => { setText(e.target.value); setChosen(0); }}
        onKeyDown={(e) => {
          if (e.key === "Escape") setText("");
          else if (e.key === "Enter") enter(found[chosen]);
          else if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); setChosen(Math.max(0, Math.min(found.length - 1, chosen + (e.key === "ArrowDown" ? 1 : -1)))); }
        }} />
      {text && <div className="found">
        {tree.error !== null ? <Problem error={tree.error} retry={tree.again} /> : !tree.data ? <p className="note">{t("Reading the list of files…")}</p> : !found.length ? <p className="note">{t("Nothing matches “{0}”", text)}</p>
          : found.map((p, i) => <button type="button" key={p} className={i === chosen ? "on" : ""} onMouseEnter={() => setChosen(i)} onClick={() => enter(p)}><FileMark name={p} /><span>{p.slice(p.lastIndexOf("/") + 1)}</span><small>{p.includes("/") && p.slice(0, p.lastIndexOf("/"))}</small></button>)}
        {tree.data?.truncated && <p className="note">{t("The repository is so large that some files may be missing.")}</p>}
      </div>}
    </div>
  );
}

const FileMark = ({ name }: { name: string }) => { const [Icon, color] = icons[fileKind(name)]; return <Icon size={17} color={color} />; };

/** What the code, its commits and its branches share: where one is and how to move. */
function CodeBar({ repo, r, sha, on }: Part & { sha: string | null; on: "code" | "commits" | "branches" }) {
  const [cloning, setCloning] = useState(false);
  const { data } = useBranches(repo.full_name);
  const ref = r.branch ?? repo.default_branch;
  const count = data && (data.length === 100 ? "100+" : String(data.length));
  return (
    <div className="codebar">
      {on === "branches" ? <Btn icon={ArrowLeft} label={t("Back to the code")} onClick={() => go(at(r, { path: undefined }))} /> : <>
        <Branch repo={repo} value={ref} set={(branch) => go({ ...r, item: undefined, branch, path: undefined })} />
        <Btn icon={GitBranch} label={!count ? t("Branches") : count === "1" ? t("1 branch") : t("{0} branches", count)} onClick={() => go(at(r, { tab: "branches", path: undefined }))} />
        {on === "commits" ? <Btn icon={Folder} label={t("Code")} onClick={() => go(at(r, {}))} /> : <Btn icon={History} label="Commits" onClick={() => go(at(r, { tab: "commits", path: undefined }))} />}
      </>}
      <span className="grow" />
      {on === "code" && <Finder repo={repo} sha={sha} r={r} />}
      {on !== "branches" && <Btn kind="line" icon={Download} label={t("Clone")} onClick={() => setCloning(true)} />}
      {cloning && <CloneDialog repo={repo} close={() => setCloning(false)} />}
    </div>
  );
}

function Readme({ repo, r, open, folder }: Part & { folder: string }) {
  const op = folder ? "repos/get-readme-in-directory" : "repos/get-readme";
  const { data } = useRemote(() => hub<Content>(op, repo.full_name, { ref: r.branch ?? repo.default_branch, ...(folder ? { dir: folder } : {}) }).catch(() => null), [folder, r.branch]);
  if (!data?.content) return null;
  return (
    <section className="card readme">
      <header><BookOpen size={16} color="var(--soft)" /><h2>{data.name}</h2></header>
      {/\.(md|markdown)$/i.test(data.name) ? <Text open={open} folder={folder} enter={(path) => go(at(r, { path }))}>{data.content}</Text> : <pre className="code">{data.content}</pre>}
    </section>
  );
}

function FileView({ r, open, file }: Part & { file: Content }) {
  const markdown = /\.(md|markdown)$/i.test(file.name);
  const [plain, setPlain] = useState(false);
  const text = file.encoding === "none" ? null : file.content;
  const lines = text?.replace(/\n$/, "").split("\n");
  return (
    <section className="card file">
      <header><FileMark name={file.name} /><h2>{file.name}</h2><span className="note">{[lines && (lines.length === 1 ? t("1 line") : t("{0} lines", lines.length)), bytes(file.size)].filter(Boolean).join(", ")}</span>
        {markdown && text && <Btn label={plain ? t("See it with its format") : t("See the text")} onClick={() => setPlain(!plain)} />}
        <Btn icon={History} label={t("History")} onClick={() => go(at(r, { tab: "commits" }))} />
        {text && <Btn iconOnly icon={Copy} label={t("Copy")} onClick={() => copy(text)} />}
        <Btn iconOnly icon={ExternalLink} label={t("Open {0}", "GitHub")} onClick={() => visit(open, file.html_url)} />
      </header>
      {file.type === "submodule" ? <Empty icon={FolderGit2} title={t("This is another repository")} />
        : !lines || text === null ? <Empty icon={File} color="var(--faint)" title={t("This file cannot be shown here")} text={t("It is not a text, or it is too large. You can open it in GitHub.")} />
        : markdown && !plain ? <Text open={open} folder={r.path?.split("/").slice(0, -1).join("/")} enter={(path) => go(at(r, { path }))}>{text}</Text>
        // Thousands of numbered lines would make the window slow.
        : lines.length > 4000 ? <pre className="code">{text}</pre>
        : <pre className="code numbered">{lines.map((l, i) => <div key={i}>{l || " "}</div>)}</pre>}
    </section>
  );
}

export function Code(p: Part) {
  const { repo, r, open } = p;
  const { query } = useUi();
  const [seen, setSeen] = useState<string | null>(null);
  const path = r.path ?? "";
  const ref = r.branch ?? repo.default_branch;
  const { data, error, again } = useRemote(async () => ({ path, ref, found: await hub<Entry[] | Content>("repos/get-content", repo.full_name, { path, ref }) }), [path, ref]);
  // Without a path this is the last commit of the branch, which also names the files of the finder.
  const head = useRemote(async () => ({ ref, sha: (await hub<Commit[]>("repos/list-commits", repo.full_name, { sha: ref, per_page: 1 }))[0]?.sha ?? null }), [ref]);
  const last = useRemote(async () => ({ path, ref, commit: (await hub<Commit[]>("repos/list-commits", repo.full_name, { sha: ref, path: path || undefined, per_page: 1 }))[0] ?? null }), [path, ref]);
  const here = data?.path === path && data.ref === ref ? data.found : null;
  const all = Array.isArray(here) ? here : null;
  const sha = head.data?.ref === ref ? head.data.sha : null;
  const touched = useTouched(repo.full_name, sha, all);
  const list = all?.filter((e) => matches(query, e.name)) ?? null;
  useCount(list?.length ?? null);
  const file = here && !Array.isArray(here) ? here : null;
  const commit = last.data?.path === path && last.data.ref === ref ? last.data.commit : null;
  const enter = (to: string) => go(at(r, { path: to }));
  return (
    <>
      <CodeBar {...p} sha={sha} on="code" />
      {commit && <div className="lastcommit">
        <GitCommitHorizontal size={16} color="var(--soft)" /><b>{writer(commit)}</b><button type="button" className="what" title={commit.commit.message} onClick={() => setSeen(commit.sha)}>{subject(commit)}</button>
        <span className="note mono">{commit.sha.slice(0, 7)}</span><span className="note" title={commit.commit.author ? dateTime(commit.commit.author.date) : undefined}>{relative(commit.commit.author?.date ?? null)}</span>
      </div>}
      {error !== null && <Problem error={error} retry={again} />}
      {!here && error === null && <Loading />}
      {list && <>
        {!list.length ? <Empty icon={Folder} title={query ? t("Nothing matches “{0}”", query) : t("There is nothing here")} /> : <table className="fit repofiles">
          <thead><tr><th>{t("Name")}</th><th className="hide-s" style={{ width: "44%" }}>{t("Last commit")}</th><th style={{ width: 120 }}>{t("Date")}</th><th className="num" style={{ width: 90 }}>{t("Size")}</th></tr></thead>
          <tbody>{[...list].sort((a, b) => Number(b.type === "dir") - Number(a.type === "dir") || a.name.localeCompare(b.name)).map((e) => {
            const c = touched(e.path);
            return (
              <tr key={e.path} className="click" tabIndex={0} onClick={() => enter(e.path)} onKeyDown={(k) => k.key === "Enter" && k.target === k.currentTarget && enter(e.path)}>
                <td title={e.name}><div className="cell">{e.type === "dir" ? <Folder size={17} color="var(--folder)" /> : e.type === "submodule" ? <FolderGit2 size={17} color="var(--soft)" /> : <FileMark name={e.name} />}<span>{e.name}</span>{e.type === "submodule" && <span className="tag">{t("Another repository")}</span>}</div></td>
                <td className="hide-s">{c && <button type="button" className="quiet" title={c.commit.message} onClick={(x) => { x.stopPropagation(); setSeen(c.sha); }}>{subject(c)}</button>}</td>
                <td title={c?.commit.author ? dateTime(c.commit.author.date) : undefined}>{c && relative(c.commit.author?.date ?? null)}</td>
                <td className="num">{e.type === "file" && bytes(e.size)}</td>
              </tr>
            );
          })}</tbody>
        </table>}
        <Readme {...p} folder={path} />
      </>}
      {file && <FileView key={path} {...p} file={file} />}
      {seen && <CommitDialog repo={repo} sha={seen} open={open} close={() => setSeen(null)} />}
    </>
  );
}

export function Commits(p: Part) {
  const { repo, r, open } = p;
  const { query } = useUi();
  const [seen, setSeen] = useState<string | null>(null);
  const sha = r.branch ?? repo.default_branch;
  const list = useList((page) => hub<Commit[]>("repos/list-commits", repo.full_name, { sha, path: r.path, ...page }), [sha, r.path]);
  const shown = list.items?.filter((c) => matches(query, c.commit.message, c.sha, writer(c))) ?? [];
  useCount(list.items ? shown.length : null);
  return (
    <>
      <CodeBar {...p} sha={null} on="commits" />
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {!list.items && list.error === null && <Loading />}
      {list.items && !shown.length && <Empty icon={GitCommitHorizontal} color="var(--soft)" title={query ? t("Nothing matches “{0}”", query) : t("There is nothing here")} />}
      {byDay(shown, (c) => c.commit.author?.date ?? "", locale).map(([day, some]) => (
        <section key={day} className="day"><h3>{day}</h3>
          <Items>{some.map((c) => <Item key={c.sha} icon={<GitCommitHorizontal size={17} color="var(--soft)" />} title={subject(c)} hint={c.commit.message} note={`${writer(c)}, ${relative(c.commit.author?.date ?? null)}`} enter={() => setSeen(c.sha)}
            end={<><span className="mono note">{c.sha.slice(0, 7)}</span><Btn iconOnly icon={Copy} label={t("Copy its number")} onClick={() => copy(c.sha)} /></>} />)}</Items>
        </section>
      ))}
      {list.next}
      {seen && <CommitDialog repo={repo} sha={seen} open={open} close={() => setSeen(null)} />}
    </>
  );
}

export function Branches(p: Part) {
  const { repo, r, open } = p;
  const { query } = useUi();
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [from, setFrom] = useState(repo.default_branch);
  const { data, error, again } = useBranches(repo.full_name);
  const shown = (data?.filter((b) => matches(query, b.name)) ?? []).sort((a, b) => Number(b.name === repo.default_branch) - Number(a.name === repo.default_branch));
  useCount(data ? shown.length : null);
  return (
    <>
      <Toolbar><Btn icon={Plus} label={t("New branch")} disabled={repo.archived} onClick={() => setAdding(true)} /></Toolbar>
      <CodeBar {...p} sha={null} on="branches" />
      {error !== null && <Problem error={error} retry={again} />}
      {!data && error === null && <Loading />}
      <Items>{shown.map((b) => (
        <Item key={b.name} icon={<GitBranch size={17} color={b.name === repo.default_branch ? "var(--green)" : "var(--soft)"} />} title={b.name} enter={() => go(at(r, { branch: b.name, path: undefined }))}
          tags={<>{b.name === repo.default_branch && <span className="tag">{t("Main one")}</span>}{b.protected && <span className="tag"><LockKeyhole size={12} />{t("Protected")}</span>}</>}
          end={<><span className="mono note">{b.commit.sha.slice(0, 7)}</span><Btn icon={History} label="Commits" onClick={() => go(at(r, { tab: "commits", branch: b.name, path: undefined }))} />
            {b.name !== repo.default_branch && <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => open({ kind: "ask", ask: {
              title: t("Delete {0}?", b.name), text: t("The commits that are only in this branch are lost."), action: t("Delete"),
              run: async () => { await hub("git/delete-ref", repo.full_name, { ref: `heads/${b.name}` }); toast("ok", t("Deleted")); await again(); },
            } })} />}</>} />
      ))}</Items>
      {adding && <Dialog title={t("New branch")} close={() => setAdding(false)} action={t("Create")} submit={async () => {
        const start = data?.find((b) => b.name === from) ?? await hub<{ commit: { sha: string } }>("repos/get-branch", repo.full_name, { branch: from });
        await hub("git/create-ref", repo.full_name, {}, { ref: `refs/heads/${name.trim()}`, sha: start.commit.sha });
        setAdding(false);
        setName("");
        await again();
      }}>
        <Field label={t("Name")}><input type="text" required value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <Field label={t("It starts from")}><Branch repo={repo} value={from} set={setFrom} label={t("It starts from")} /></Field>
      </Dialog>}
    </>
  );
}
