import { ListX, Plus, Rocket, RotateCw, Trash2 } from "lucide-react";
import { useState } from "react";
import { api, type Deploy } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Field, Loading, Problem } from "../components";
import { inner, outcome } from "../github";
import { hub, State } from "../hub";
import { dateTime, relative, t } from "../i18n";
import { go, toast, useApp, useCount, useRemote } from "../state";
import { Toolbar } from "../toolbar";
import type { Run } from "./Actions";
import type { Part } from "./Repository";

export interface Start { repository: string; branch: string; isPrivate?: boolean; server?: string; folder?: string }

export function DeployDialog({ start, close, done }: { start: Start; close: () => void; done: () => Promise<void> }) {
  const { servers } = useApp().config;
  const home = (id: string) => {
    const parent = servers.find((s) => s.id === id)?.sources.find((s) => s.kind === "projects")?.path.replace(/\/$/, "") || "/opt";
    return `${parent}/${start.repository.split("/")[1]}`;
  };
  const first = start.server ?? servers[0]?.id ?? "";
  const [v, setV] = useState({ server: first, branch: start.branch, folder: start.folder ?? home(first), command: "docker compose up -d --build", address: "" });
  const [sure, setSure] = useState(false);
  const server = servers.find((s) => s.id === v.server);
  return (
    <Dialog title={t("Deploy {0} automatically", start.repository)} close={close} action={t("Set up")} disabled={!sure || !server} submit={async () => {
      await api.githubDeploy({ repository: start.repository, branch: v.branch.trim(), server_id: v.server, folder: v.folder.trim(), command: v.command, address: v.address.trim() || null });
      toast("ok", t("Automatic deploy ready"), t("The first one is starting now. You can follow it here."));
      close();
      await done();
    }}>
      <p style={{ color: "var(--soft)" }}>{t("After each push to the branch, GitHub enters your server with a key that can only do this: bring the new commits to the folder and run the command.")}</p>
      <div className="row">
        <Field label={t("Server")}><select value={v.server} disabled={!!start.server} onChange={(e) => setV({ ...v, server: e.target.value, folder: start.folder ?? home(e.target.value) })}>{servers.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></Field>
        <Field label={t("Branch")}><input type="text" required value={v.branch} onChange={(e) => setV({ ...v, branch: e.target.value })} /></Field>
      </div>
      <Field label={t("Folder of the project")} hint={t("If it does not exist, the repository is downloaded there")}><input type="text" required disabled={!!start.folder} value={v.folder} onChange={(e) => setV({ ...v, folder: e.target.value })} /></Field>
      <Field label={t("Command after each update")} hint={t("It runs inside the folder. Do not write passwords in it.")}><textarea className="code" data-first="" rows={2} required value={v.command} onChange={(e) => setV({ ...v, command: e.target.value })} /></Field>
      <Field label={t("{0} (optional)", t("Address of the server for GitHub"))} hint={t("Only if it is not the one ServerSave uses")}><input type="text" placeholder={server?.host} value={v.address} onChange={(e) => setV({ ...v, address: e.target.value })} /></Field>
      {inner(v.address.trim() || server?.host || "") && <Banner warn title={t("GitHub cannot reach that address")} text={t("It only exists inside your network. Write the public address of the server.")} />}
      <Banner warn title={t("Before you continue")} text={[
        t("Whoever can push to that branch will be able to run things on the server."),
        t("Port {0} for SSH must accept connections from GitHub, whose addresses change. A firewall that only lets yours in blocks the deploys.", server?.port ?? 22),
        start.isPrivate === false ? t("The repository is public: anybody can read what the command writes in the log.") : "",
      ].filter(Boolean).join("\n")} />
      <label className="check"><input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} />{t("I understand it and want to set it up")}</label>
    </Dialog>
  );
}

function One({ d, open, again }: { d: Deploy; open: Open; again: () => Promise<void> }) {
  const ready = d.reached === "ready" && !d.left.length;
  const runs = useRemote(async () => (ready ? (await hub<{ workflow_runs: Run[] }>("actions/list-workflow-runs", d.repository, { workflow_id: `serversave-${d.id}.yml`, per_page: 5 })).workflow_runs : []), [d.id, ready], 10000);
  return (
    <section className="site">
      <header><Rocket size={16} color={ready ? "var(--green)" : "var(--folder)"} /><h2>{d.server}: {d.folder}</h2>
        {ready && <Btn icon={RotateCw} label={t("Deploy now")} onClick={async () => { await api.githubDeployTest(d.id); toast("ok", t("It is starting")); await runs.again(); }} />}
        <Btn iconOnly icon={Trash2} label={t("Remove")} onClick={() => open({ kind: "ask", ask: {
          title: t("Remove this automatic deploy?"), text: t("Its key is removed from the server, and its workflow and secrets from GitHub. The project stays as it is."), action: t("Remove"),
          run: async () => {
            const left = await api.githubDeployRemove(d.id);
            if (left.length) toast("error", t("Something could not be removed"), left.join("\n")); else toast("ok", t("Removed"));
            await again();
          },
        } })} />
        {!ready && <Btn iconOnly icon={ListX} label={t("Take it off the list")} onClick={() => open({ kind: "ask", ask: {
          title: t("Take it off the list?"), text: t("Nothing else is removed. Do it only if you already removed by hand what is written there."), action: t("Take it off the list"), run: async () => { await api.githubDeployForget(d.id); await again(); },
        } })} />}
      </header>
      {!ready && <Banner title={d.left.length ? t("This could not be removed") : t("It was left halfway")} text={d.left.join("\n") || t("Remove it to clean what was made, and set it up again.")} />}
      <dl className="pairs">
        <div><dt>{t("Branch")}</dt><dd>{d.branch}</dd></div>
        <div><dt>{t("Command")}</dt><dd className="mono sel">{d.command}</dd></div>
        <div><dt>{t("Since")}</dt><dd>{dateTime(d.made)}</dd></div>
      </dl>
      {runs.error !== null && <Problem error={runs.error} retry={runs.again} />}
      {!!runs.data?.length && <table>
        <thead><tr><th>{t("Latest deploys")}</th><th style={{ width: 170 }}>{t("Result")}</th><th style={{ width: 130 }}>{t("Date")}</th></tr></thead>
        <tbody>{runs.data.map((x) => {
          const enter = () => go({ view: "repository", name: d.repository, tab: "actions", item: x.id });
          return <tr key={x.id} className="click" tabIndex={0} onClick={enter} onKeyDown={(e) => e.key === "Enter" && enter()}><td title={x.display_title}>{x.display_title}</td><td><State of={outcome(x.status, x.conclusion)} /></td><td>{relative(x.created_at)}</td></tr>;
        })}</tbody>
      </table>}
      {ready && runs.data?.length === 0 && <p className="note">{t("It has not run yet")}</p>}
    </section>
  );
}

export function Deploys({ repo, open }: Part) {
  const { servers } = useApp().config;
  const [adding, setAdding] = useState(false);
  const { data, error, again } = useRemote(() => api.githubDeploys(), []);
  const mine = data?.filter((d) => d.repository.toLowerCase() === repo.full_name.toLowerCase()) ?? [];
  useCount(data ? mine.length : null);
  const add = <Btn icon={Plus} label={t("New automatic deploy")} disabled={!servers.length || repo.archived} onClick={() => setAdding(true)} />;
  return (
    <>
      <Toolbar>{add}</Toolbar>
      {error !== null && <Problem error={error} retry={again} />}
      {!data && error === null && <Loading />}
      {data && !mine.length && <Empty icon={Rocket} color="var(--soft)" title={t("It does not deploy by itself yet")} text={t("Choose a branch, a folder of your server and a command. Each time that branch changes, GitHub updates the folder and runs it.")}>{add}</Empty>}
      {mine.map((d) => <One key={d.id} d={d} open={open} again={again} />)}
      {adding && <DeployDialog start={{ repository: repo.full_name, branch: repo.default_branch, isPrivate: repo.private }} close={() => setAdding(false)} done={again} />}
    </>
  );
}
