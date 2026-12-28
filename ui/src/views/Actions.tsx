import { CircleAlert, CircleCheck, CircleSlash, Clock, ExternalLink, LoaderCircle, Play, RotateCw, ScrollText, Square } from "lucide-react";
import { useState } from "react";
import { Btn, Dialog, Empty, Field, Loading, matches, Problem } from "../components";
import { lasted, outcome } from "../github";
import { hub, Item, Items, State, useList, visit } from "../hub";
import { dateTime, relative, t } from "../i18n";
import { go, toast, useCount, useRemote, useUi } from "../state";
import { Toolbar } from "../toolbar";
import { Branch, type Part } from "./Repository";

export interface Run { id: number; name: string | null; display_title: string; status: string; conclusion: string | null; head_branch: string | null; head_sha: string; event: string; run_number: number; run_attempt?: number; created_at: string; run_started_at?: string; updated_at?: string; html_url: string; actor: { login: string } | null }
interface Job { id: number; name: string; status: string; conclusion: string | null; started_at: string | null; completed_at: string | null; steps?: { number: number; name: string; status: string; conclusion: string | null }[] }

/** The result as a sign, for lists that are read at a glance. */
export function Sign({ status, conclusion }: { status: string; conclusion: string | null }) {
  const [cls, label] = outcome(status, conclusion);
  const moving = status === "in_progress";
  const [Icon, color] = { ok: [CircleCheck, "var(--green)"] as const, bad: [CircleAlert, "var(--red)"] as const, warn: [Clock, "var(--folder)"] as const, run: [moving ? LoaderCircle : Clock, "var(--blue)"] as const }[cls] ?? ([CircleSlash, "var(--faint)"] as const);
  return <Icon size={17} color={color} className={moving ? "spin" : ""} aria-label={t(label)} />;
}

/** Something is still moving, so it is worth asking more often. */
const alive = (all?: { status: string }[] | null) => !!all?.some((r) => r.status !== "completed");

function Log({ repo, job }: { repo: string; job: number }) {
  const { data, error, again } = useRemote(() => hub<string>("actions/download-job-logs-for-workflow-run", repo, { job_id: job }), [job]);
  if (error !== null) return <Problem error={error} retry={again} />;
  // Each line begins with a long time.
  return data === null ? <Loading /> : <pre className="code finger runlog">{data.replace(/^\d{4}-\d\d-\d\dT(\d\d:\d\d:\d\d)\.\d+Z /gm, "$1  ")}</pre>;
}

/** A run with its jobs, followed until it ends. */
export function RunView({ repo, id, open }: { repo: string; id: number; open: Part["open"] }) {
  const [log, setLog] = useState<number | null>(null);
  const { data, error, again } = useRemote(async () => {
    const [run, jobs] = await Promise.all([hub<Run>("actions/get-workflow-run", repo, { run_id: id }), hub<{ jobs: Job[] }>("actions/list-jobs-for-workflow-run", repo, { run_id: id, per_page: 100 })]);
    return { run, jobs: jobs.jobs };
  }, [id], 8000);
  if (!data) return error !== null ? <Problem error={error} retry={again} /> : <Loading />;
  const { run, jobs } = data;
  const act = (op: string, said: string) => async () => { await hub(op, repo, { run_id: id }); toast("ok", said); await again(); };
  const done = run.status === "completed";
  return (
    <>
      <div className="section wrap"><h2>{run.display_title}</h2><State of={outcome(run.status, run.conclusion)} />
        {!done && <Btn kind="line" icon={Square} label={t("Cancel it")} onClick={act("actions/cancel-workflow-run", t("It is being cancelled"))} />}
        {done && <Btn kind="line" icon={RotateCw} label={t("Run it again")} onClick={act("actions/re-run-workflow", t("It is starting again"))} />}
        {done && run.conclusion === "failure" && jobs.length > 1 && <Btn kind="line" label={t("Only what failed")} onClick={act("actions/re-run-workflow-failed-jobs", t("It is starting again"))} />}
        <Btn iconOnly icon={ExternalLink} label={t("Open {0}", "GitHub")} onClick={() => visit(open, run.html_url)} />
      </div>
      <p className="note">{run.name}, {run.head_branch}, {run.head_sha.slice(0, 7)}, {run.actor?.login}, {dateTime(run.created_at)}</p>
      {error !== null && <Problem error={error} retry={again} />}
      {jobs.map((j) => (
        <section key={j.id} className="site job">
          <header><h2>{j.name}</h2><State of={outcome(j.status, j.conclusion)} />
            <Btn icon={ScrollText} label={log === j.id ? t("Hide the log") : t("See the log")} disabled={j.status !== "completed"} onClick={() => setLog(log === j.id ? null : j.id)} /></header>
          {j.steps?.map((s) => <div key={s.number} className="stage"><span className={`st ${outcome(s.status, s.conclusion)[0]}`} title={t(outcome(s.status, s.conclusion)[1])}><i />{s.name}</span></div>)}
          {log === j.id && <Log repo={repo} job={j.id} />}
        </section>
      ))}
    </>
  );
}

function Dispatch({ repo, close, done }: Pick<Part, "repo"> & { close: () => void; done: () => Promise<void> }) {
  const flows = useRemote(() => hub<{ workflows: { id: number; name: string; path: string; state: string }[] }>("actions/list-repo-workflows", repo.full_name, { per_page: 100 }), []);
  const all = flows.data?.workflows.filter((w) => w.state === "active") ?? [];
  const [flow, setFlow] = useState("");
  const [ref, setRef] = useState(repo.default_branch);
  const [values, setValues] = useState("");
  return (
    <Dialog title={t("Run a workflow")} close={close} action={t("Run")} disabled={!all.length} submit={async () => {
      const inputs = Object.fromEntries(values.split("\n").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")).trim(), l.slice(l.indexOf("=") + 1).trim()]));
      await hub("actions/create-workflow-dispatch", repo.full_name, { workflow_id: flow || all[0].id }, { ref, inputs });
      toast("ok", t("It is starting"));
      close();
      await done();
    }}>
      {flows.error !== null && <Problem error={flows.error} />}
      <Field label={t("Workflow")} hint={t("Only those that allow it can be started by hand (workflow_dispatch)")}><select value={flow} onChange={(e) => setFlow(e.target.value)}>{all.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}</select></Field>
      <Field label={t("Branch")}><Branch repo={repo} value={ref} set={setRef} /></Field>
      <Field label={t("{0} (optional)", t("Values"))} hint={t("One per line: name=value")}><textarea className="code" rows={3} value={values} onChange={(e) => setValues(e.target.value)} /></Field>
    </Dialog>
  );
}

export function Actions(p: Part) {
  return p.r.item ? <RunView key={p.r.item} repo={p.repo.full_name} id={p.r.item} open={p.open} /> : <Runs {...p} />;
}

function Runs({ repo, r }: Part) {
  const { query } = useUi();
  const [starting, setStarting] = useState(false);
  const [busy, setBusy] = useState(false);
  const list = useList(async (page) => {
    const { workflow_runs: all } = await hub<{ workflow_runs: Run[] }>("actions/list-workflow-runs-for-repo", repo.full_name, page);
    if (page.page === 1) setBusy(alive(all));
    return all;
  }, [], busy ? 10000 : 60000);
  const shown = list.items?.filter((x) => matches(query, x.display_title, x.name, x.head_branch)) ?? [];
  useCount(list.items ? shown.length : null);
  const enter = (item: number) => go({ ...r, tab: "actions", path: undefined, item });
  return (
    <>
      <Toolbar><Btn icon={Play} label={t("Run a workflow")} disabled={repo.archived} onClick={() => setStarting(true)} /></Toolbar>
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {!list.items && list.error === null && <Loading />}
      {list.items && !shown.length && <Empty icon={Play} color="var(--soft)" title={query ? t("Nothing matches “{0}”", query) : t("Nothing has run yet")} text={query ? undefined : t("Actions run by themselves the workflows that the repository keeps in .github/workflows")} />}
      {shown.length > 0 && <Items>{shown.map((x) => (
        <Item key={x.id} icon={<Sign status={x.status} conclusion={x.conclusion} />} title={x.display_title} enter={() => enter(x.id)}
          note={[x.name, x.head_branch, `#${x.run_number}`, relative(x.created_at)].filter(Boolean).join(", ")}
          end={<span className="note">{x.status === "completed" ? [t(outcome(x.status, x.conclusion)[1]), lasted(x.run_started_at, x.updated_at)].filter(Boolean).join(", ") : t(outcome(x.status, x.conclusion)[1])}</span>} />
      ))}</Items>}
      {list.next}
      {starting && <Dispatch repo={repo} close={() => setStarting(false)} done={list.again} />}
    </>
  );
}
