import { CircleCheck, CircleDot, ExternalLink, GitMerge, GitPullRequest, GitPullRequestClosed, MessageSquare, Plus } from "lucide-react";
import { useState } from "react";
import { Banner, Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg, Toggle } from "../components";
import { labelColor } from "../github";
import { Changes, hub, Item as Entry, Items, Text, useList, visit, type Changed } from "../hub";
import { dateTime, relative, t } from "../i18n";
import { go, toast, useCount, useRemote, useUi } from "../state";
import { Toolbar } from "../toolbar";
import { Branch, type Full, type Part } from "./Repository";

interface Person { login: string }
interface Issue {
  number: number; title: string; state: "open" | "closed"; body: string | null; user: Person | null; created_at: string; updated_at: string; html_url: string; comments?: number;
  labels: { name: string; color?: string }[]; draft?: boolean; pull_request?: { merged_at: string | null };
}
interface Pull extends Issue { merged: boolean; merged_at: string | null; mergeable: boolean | null; mergeable_state: string; head: { ref: string; sha: string; label: string }; base: { ref: string }; additions: number; deletions: number; changed_files: number; commits: number }
interface Comment { id: number; body: string | null; user: Person | null; created_at: string }
interface Review extends Comment { state: string; submitted_at: string | null }

const Mark = ({ x, pull }: { x: Issue & { merged_at?: string | null }; pull: boolean }) => {
  const merged = x.merged_at ?? x.pull_request?.merged_at;
  return merged ? <GitMerge size={17} color="var(--violet)" /> : x.state === "closed" ? (pull ? <GitPullRequestClosed size={17} color="var(--red)" /> : <CircleCheck size={17} color="var(--violet)" />)
    : pull ? <GitPullRequest size={17} color={x.draft ? "var(--faint)" : "var(--green)"} /> : <CircleDot size={17} color="var(--green)" />;
};

function Create({ repo, pulls, close, done }: { repo: Full; pulls: boolean; close: () => void; done: (n: number) => void }) {
  const [v, setV] = useState({ title: "", body: "", head: repo.default_branch, base: repo.default_branch, draft: false });
  return (
    <Dialog title={pulls ? t("New pull request") : t("New issue")} close={close} action={t("Create")} disabled={pulls && v.head === v.base} submit={async () => {
      const { title, body, head, base, draft } = v;
      const x = pulls ? await hub<Issue>("pulls/create", repo.full_name, {}, { title: title.trim(), body, head, base, draft }) : await hub<Issue>("issues/create", repo.full_name, {}, { title: title.trim(), body });
      close();
      done(x.number);
    }}>
      {pulls && <div className="row"><Field label={t("From the branch")}><Branch repo={repo} value={v.head} set={(head) => setV({ ...v, head })} label={t("From the branch")} /></Field><Field label={t("Into the branch")}><Branch repo={repo} value={v.base} set={(base) => setV({ ...v, base })} label={t("Into the branch")} /></Field></div>}
      <Field label={t("Title")}><input type="text" data-first="" required value={v.title} onChange={(e) => setV({ ...v, title: e.target.value })} /></Field>
      <Field label={t("{0} (optional)", t("Description"))}><textarea rows={6} value={v.body} onChange={(e) => setV({ ...v, body: e.target.value })} /></Field>
      {pulls && <Toggle label={t("It is a draft")} hint={t("It cannot be merged until it is ready")} on={v.draft} set={(draft) => setV({ ...v, draft })} />}
    </Dialog>
  );
}

const ways = [["merge", "Keep all the commits and add one that joins them"], ["squash", "Join everything in one commit"], ["rebase", "Put its commits on top, one by one"]] as const;
function Merge({ repo, pull, close, done }: { repo: Full; pull: Pull; close: () => void; done: () => Promise<void> }) {
  const [way, setWay] = useState<string>("merge");
  return (
    <Dialog danger title={t("Merge #{0}?", pull.number)} close={close} action={t("Merge")} submit={async () => {
      // With the last commit that was shown, so nothing newer enters unseen.
      await hub("pulls/merge", repo.full_name, { pull_number: pull.number }, { merge_method: way, sha: pull.head.sha });
      toast("ok", t("Merged"));
      close();
      await done();
    }}>
      <p style={{ color: "var(--soft)" }}>{t("The changes of {0} enter {1}. If that branch has an automatic deploy, it runs on the server.", pull.head.label, pull.base.ref)}</p>
      <div className="picks">{ways.map(([v, label]) => <button key={v} type="button" className={`pick ${way === v ? "on" : ""}`} aria-pressed={way === v} onClick={() => setWay(v)}><div>{t(label)}</div></button>)}</div>
      {pull.mergeable === false && <Banner warn title={t("It has conflicts. Solve them in its branch first.")} />}
    </Dialog>
  );
}

const events = [["COMMENT", "Only comment"], ["APPROVE", "Approve"], ["REQUEST_CHANGES", "Ask for changes"]] as const;
function ReviewDialog({ repo, pull, close, done }: { repo: Full; pull: Pull; close: () => void; done: () => Promise<void> }) {
  const [event, setEvent] = useState<(typeof events)[number][0]>("COMMENT");
  const [body, setBody] = useState("");
  return (
    <Dialog title={t("Review #{0}", pull.number)} close={close} action={t("Send")} disabled={event !== "APPROVE" && !body.trim()} submit={async () => {
      await hub("pulls/create-review", repo.full_name, { pull_number: pull.number }, { event, body, commit_id: pull.head.sha });
      close();
      await done();
    }}>
      <div><Seg value={event} set={setEvent} options={events.map(([v, l]) => [v, t(l)])} /></div>
      <Field label={t("Comment")}><textarea rows={5} value={body} onChange={(e) => setBody(e.target.value)} /></Field>
    </Dialog>
  );
}

const verdicts: Record<string, string> = { APPROVED: "Approved it", CHANGES_REQUESTED: "Asked for changes", COMMENTED: "Reviewed it", DISMISSED: "Review dismissed", PENDING: "Review not sent yet" };

function Item({ repo, open, pulls, n }: Part & { pulls: boolean; n: number }) {
  const [comment, setComment] = useState("");
  const [dialog, setDialog] = useState<"merge" | "review" | null>(null);
  const at = { issue_number: n };
  const { data, error, again } = useRemote(async () => {
    const [issue, comments, reviews, files] = await Promise.all([
      pulls ? hub<Pull>("pulls/get", repo.full_name, { pull_number: n }) : hub<Issue>("issues/get", repo.full_name, at),
      hub<Comment[]>("issues/list-comments", repo.full_name, { ...at, per_page: 100 }),
      pulls ? hub<Review[]>("pulls/list-reviews", repo.full_name, { pull_number: n, per_page: 100 }) : [],
      pulls ? hub<Changed[]>("pulls/list-files", repo.full_name, { pull_number: n, per_page: 100 }) : [],
    ]);
    const said = [...comments.map((c) => ({ ...c, note: "" })), ...reviews.filter((r) => r.body || r.state !== "COMMENTED").map((r) => ({ ...r, created_at: r.submitted_at ?? r.created_at, note: verdicts[r.state] ?? r.state }))];
    return { issue, files, said: said.sort((a, b) => (a.created_at ?? "").localeCompare(b.created_at ?? "")) };
  }, [n]);
  if (!data) return error !== null ? <Problem error={error} retry={again} /> : <Loading />;
  const { issue, said, files } = data;
  const pull = pulls ? (issue as Pull) : null;
  const turn = async () => {
    const state = issue.state === "open" ? "closed" : "open";
    await (pulls ? hub("pulls/update", repo.full_name, { pull_number: n }, { state }) : hub("issues/update", repo.full_name, at, { state }));
    await again();
  };
  const who = (c: Comment | Issue) => <header><b>{c.user?.login ?? t("Somebody")}</b><span className="note" title={dateTime(c.created_at)}>{relative(c.created_at)}</span></header>;
  return (
    <div className="talk thread">
      {error !== null && <Problem error={error} retry={again} />}
      <div className="section"><Mark x={issue} pull={pulls} /><h2>{issue.title} <span className="note">#{n}</span></h2><Btn iconOnly icon={ExternalLink} label={t("Open {0}", "GitHub")} onClick={() => visit(open, issue.html_url)} /></div>
      {pull && <p className="note">{pull.merged ? t("Merged") : pull.draft ? t("Draft") : pull.state === "open" ? t("Still open") : t("Closed")}. {t("From {0} into {1}", pull.head.label, pull.base.ref)}. {t("{0} commits, {1} files", pull.commits, pull.changed_files)}, +{pull.additions} −{pull.deletions}</p>}
      <section className="said">{who(issue)}{issue.body ? <Text open={open}>{issue.body}</Text> : <p className="note">{t("Without description")}</p>}</section>
      {said.map((c) => <section key={`${c.note}${c.id}`} className="said">{who(c)}{c.note && <p className="note">{t(c.note)}</p>}{c.body && <Text open={open}>{c.body}</Text>}</section>)}
      <Field label={t("Your comment")}><textarea value={comment} onChange={(e) => setComment(e.target.value)} /></Field>
      <div className="choices">
        <Btn kind="solid" icon={MessageSquare} label={t("Add comment")} disabled={!comment.trim()} onClick={async () => { await hub("issues/create-comment", repo.full_name, at, { body: comment }); setComment(""); await again(); }} />
        {pull && !pull.merged && pull.state === "open" && <>
          <Btn kind="line" label={t("Review")} onClick={() => setDialog("review")} />
          <Btn kind="line" icon={GitMerge} label={t("Merge")} disabled={!!pull.draft} onClick={() => setDialog("merge")} />
        </>}
        {!pull?.merged && <Btn kind="line" label={issue.state === "open" ? t("Close it") : t("Open it again")} onClick={turn} />}
      </div>
      {pull && <><div className="section"><h2>{t("Changes")}</h2></div>{files.length < pull.changed_files && <p className="note">{t("These are the first {0} files.", files.length)}</p>}<Changes files={files} /></>}
      {pull && dialog === "merge" && <Merge repo={repo} pull={pull} close={() => setDialog(null)} done={again} />}
      {pull && dialog === "review" && <ReviewDialog repo={repo} pull={pull} close={() => setDialog(null)} done={again} />}
    </div>
  );
}

/** Issues and pull requests, which GitHub keeps in one numbered list. */
export function Discussions(p: Part & { pulls: boolean }) {
  const { repo, r, pulls } = p;
  return r.item ? <Item key={r.item} {...p} n={r.item} /> : <List key={repo.full_name} {...p} pulls={pulls} />;
}

function List({ repo, r, pulls }: Part & { pulls: boolean }) {
  const { query } = useUi();
  const [state, setState] = useState<"open" | "closed">("open");
  const [adding, setAdding] = useState(false);
  const list = useList((page) => hub<Issue[]>(pulls ? "pulls/list" : "issues/list-for-repo", repo.full_name, { state, ...page }), [state]);
  const shown = list.items?.filter((x) => (pulls || !x.pull_request) && matches(query, x.title, `#${x.number}`, x.user?.login, ...x.labels.map((l) => l.name))) ?? [];
  useCount(list.items ? shown.length : null);
  const enter = (item: number) => go({ ...r, tab: pulls ? "pulls" : "issues", path: undefined, item });
  return (
    <>
      <Toolbar><Btn icon={Plus} label={pulls ? t("New pull request") : t("New issue")} disabled={repo.archived} onClick={() => setAdding(true)} /></Toolbar>
      <div className="picker"><Seg value={state} set={setState} options={[["open", t("Open ones")], ["closed", t("Closed ones")]]} /></div>
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {!list.items && list.error === null && <Loading />}
      {list.items && !shown.length && <Empty icon={pulls ? GitPullRequest : CircleDot} color="var(--soft)" title={query ? t("Nothing matches “{0}”", query) : state === "open" ? t("Nothing is open") : t("Nothing is closed")} />}
      {shown.length > 0 && <Items>{shown.map((x) => (
        <Entry key={x.number} icon={<Mark x={x} pull={pulls} />} title={x.title} enter={() => enter(x.number)}
          tags={<>{x.draft && <span className="tag">{t("Draft")}</span>}{x.labels.map((l) => <span key={l.name} className="label"><i style={{ background: labelColor(l.color) }} />{l.name}</span>)}</>}
          note={<>#{x.number}, {x.user?.login ?? t("Somebody")}, {t("changed {0}", relative(x.updated_at))}{pulls && (x as Pull).head && `, ${(x as Pull).head.ref} → ${(x as Pull).base.ref}`}</>}
          end={!!x.comments && <span className="lang" title={t("Comments")}><MessageSquare size={14} />{x.comments}</span>} />
      ))}</Items>}
      {list.next}
      {adding && <Create repo={repo} pulls={pulls} close={() => setAdding(false)} done={enter} />}
    </>
  );
}
