import {
  Box, Container, Download, Eraser, HardDrive, Info, Layers, Network, Pause, Play, Plus, Power, RotateCw, ScrollText, Server as ServerIcon, Square, SquareTerminal, Trash2,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { api, type DockerList, type Row } from "../api";
import type { Open } from "../App";
import { Btn, Dialog, Empty, Field, Loading, matches, Problem, Seg } from "../components";
import { t } from "../i18n";
import { go, openTab, toast, useApp, useCount, useRemote, useUi } from "../state";
import { Toolbar } from "../toolbar";

type Kind = "containers" | "stacks" | "images" | "volumes" | "networks";

const PROJECT = "com.docker.compose.project";
const labels = (r: Row) => Object.fromEntries((r.Labels ?? "").split(",").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));

const states: Record<string, [string, string]> = {
  running: ["ok", "Running"], exited: ["", "Stopped"], created: ["", "Stopped"], paused: ["warn", "Paused"], restarting: ["bad", "Restarting"], dead: ["bad", "Dead"],
};
export function State({ r }: { r: Row }) {
  const [cls, text] = states[r.State] ?? ["", r.State];
  const sick = r.Status?.includes("(unhealthy)");
  return <span className={`st ${sick ? "bad" : cls}`} title={r.Status}><i />{t(text)}{sick && " (unhealthy)"}</span>;
}

/** "0.0.0.0:80->80/tcp, [::]:80->80/tcp" repeats every port; shows each one once. */
const ports = (p = "") => [...new Set(p.split(", ").map((x) => x.replace(/^(0\.0\.0\.0|\[::\]|:::?):?/, "").replace("->", " → ")).filter(Boolean))].join(", ");

function InspectDialog({ server, target, close }: { server: string; target: string; close: () => void }) {
  const { data, error } = useRemote(() => api.dockerInspect(server, target), [target]);
  return (
    <Dialog wide title={target} close={close}>
      {error !== null ? <Problem error={error} /> : data ? <pre className="code" style={{ margin: 0 }}>{JSON.stringify(data, null, 2)}</pre> : <Loading />}
    </Dialog>
  );
}

function PullDialog({ server, close, done }: { server: string; close: () => void; done: () => void }) {
  const [name, setName] = useState("");
  return (
    <Dialog title={t("Pull image")} close={close} action={t("Pull")} submit={async () => {
      await api.dockerAct(server, "pull_image", name.trim());
      toast("ok", t("Done"), name.trim());
      done();
      close();
    }}>
      <Field label={t("Image name")}><input type="text" required autoFocus placeholder="nginx:latest" value={name} onChange={(e) => setName(e.target.value)} /></Field>
    </Dialog>
  );
}

/** `docker system prune -a`, showing first which containers would go. */
function PruneDialog({ server, close, done }: { server: string; close: () => void; done: () => void }) {
  const list = useRemote(() => api.docker(server, "containers"), []);
  const stopped = list.data?.filter((r) => ["exited", "created", "dead"].includes(r.State));
  return (
    <Dialog danger title={t("Clean up Docker?")} close={close} action={t("Clean up")} disabled={!stopped} submit={async () => {
      const said = await api.dockerAct(server, "prune", "");
      toast("ok", t("Docker is clean"), t("Space freed: {0}", said.match(/Total reclaimed space: (.*)/)?.[1] ?? "0B"));
      done();
      close();
    }}>
      <p>{t("Everything that no running container uses is deleted for good:")}</p>
      <ul className="plain">
        <li>{!stopped ? t("Stopped containers") : stopped.length ? <>{t("Stopped containers ({0}):", stopped.length)} <b>{stopped.map((r) => r.Names).join(", ")}</b></> : t("No stopped containers, there are none")}</li>
        <li>{t("Images without a container, also those with a name. They are downloaded or built again when needed.")}</li>
        <li>{t("Networks without containers and the build cache")}</li>
      </ul>
      <p className="note">{t("Volumes, with the data of databases and applications, are not touched.")}</p>
      {list.error !== null && <Problem error={list.error} />}
    </Dialog>
  );
}

export function Docker({ id, open }: { id: string; open: Open }) {
  const server = useApp().config.servers.find((s) => s.id === id);
  const { query } = useUi();
  const [kind, setKind] = useState<Kind>("containers");
  const [inspecting, setInspecting] = useState<string | null>(null);
  const [pulling, setPulling] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const source: DockerList = kind === "stacks" ? "containers" : kind;
  const list = useRemote(async () => ({ source, rows: await api.docker(id, source) }), [id, source], 5000);
  // Statistics take a couple of seconds, so they load apart from the list.
  const stats = useRemote(() => (kind === "containers" ? api.docker(id, "stats") : Promise.resolve([])), [id, kind], 5000);
  useEffect(() => { if (!server) go({ view: "docker" }); }, [server]);
  const rows = list.data?.source === source ? list.data.rows : null;
  const shown = (rows ?? []).filter((r) => matches(query, r.Names, r.Image, r.Repository, r.Name, r.Tag, labels(r)[PROJECT]));
  const stacks = Object.entries(Object.groupBy(shown.filter((r) => labels(r)[PROJECT]), (r) => labels(r)[PROJECT])).sort(([a], [b]) => a.localeCompare(b));
  useCount(rows ? (kind === "stacks" ? stacks.length : shown.length) : null);
  if (!server) return null;

  const act = (action: string, target: string) => async () => { await api.dockerAct(id, action, target); await list.again(); };
  const stack = (action: string, project: string) => async () => { await api.dockerStack(id, project, action); await list.again(); toast("ok", t("Done"), project); };
  const remove = (action: string, target: string, name: string, text: string) => () =>
    open({ kind: "ask", ask: { title: t("Delete {0}?", name), text, action: t("Delete"), run: act(action, target) } });

  const enter = (r: Row) => go({ view: "container", id, name: r.Names });

  const table = (head: ReactNode, body: ReactNode) => <table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>;
  const usage = Object.fromEntries((stats.data ?? []).map((s) => [s.Name, s]));

  const views: Record<Kind, () => ReactNode> = {
    containers: () => table(
      <><th>{t("Name")}</th><th>{t("Status")}</th><th className="hide-s">{t("Image")}</th><th className="hide-s">{t("Ports")}</th><th className="num">{t("CPU")}</th><th className="num">{t("Memory")}</th><th style={{ width: 230 }} /></>,
      shown.map((r) => {
        const on = r.State === "running";
        const u = usage[r.Names];
        return (
          <tr key={r.ID} className="click" tabIndex={0} onClick={() => enter(r)} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && enter(r)}>
            <td title={r.Names}><div className="cell"><Box size={17} color={on ? "var(--teal)" : "var(--faint)"} /><span>{r.Names}</span></div></td>
            <td><State r={r} /></td>
            <td className="hide-s" style={{ maxWidth: 180 }} title={r.Image}>{r.Image}</td><td className="hide-s" style={{ maxWidth: 170 }} title={r.Ports}>{ports(r.Ports)}</td>
            <td className="num">{u?.CPUPerc}</td><td className="num" title={u?.MemUsage}>{u?.MemUsage?.split(" / ")[0]}</td>
            <td><div className="rowacts">
              {on ? <Btn iconOnly icon={Square} label={t("Stop")} onClick={act("stop", r.Names)} />
                : r.State === "paused" ? <Btn iconOnly icon={Play} label={t("Resume")} onClick={act("unpause", r.Names)} />
                : <Btn iconOnly icon={Play} label={t("Start")} onClick={act("start", r.Names)} />}
              <Btn iconOnly icon={RotateCw} label={t("Restart")} onClick={act("restart", r.Names)} />
              {on && <Btn iconOnly icon={Pause} label={t("Pause")} onClick={act("pause", r.Names)} />}
              <Btn iconOnly icon={ScrollText} label={t("Logs")} onClick={() => enter(r)} />
              {on && <Btn iconOnly icon={SquareTerminal} label={t("Console")} onClick={() => openTab(id, r.Names, { kind: "container", name: r.Names })} />}
              <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={remove("remove", r.Names, r.Names, t("The container stops and is deleted. Its volumes are kept."))} />
            </div></td>
          </tr>
        );
      })),
    stacks: () => table(
      <><th>{t("Name")}</th><th>{t("Status")}</th><th>{t("Containers")}</th><th style={{ width: 170 }} /></>,
      stacks.map(([name, all = []]) => {
        const up = all.filter((r) => r.State === "running").length;
        return (
          <tr key={name}>
            <td><div className="cell"><Layers size={17} color="var(--orange)" /><span>{name}</span></div></td>
            <td><span className={`st ${up === all.length ? "ok" : up ? "warn" : ""}`}><i />{t("{0} of {1} running", up, all.length)}</span></td>
            <td title={all.map((r) => r.Names).join("\n")}>{all.map((r) => r.Names).join(", ")}</td>
            <td><div className="rowacts">
              <Btn iconOnly icon={Play} label={t("Start up")} onClick={stack("up", name)} />
              <Btn iconOnly icon={RotateCw} label={t("Restart")} onClick={stack("restart", name)} />
              <Btn iconOnly icon={Square} label={t("Stop")} onClick={stack("stop", name)} />
              <Btn iconOnly icon={Download} label={t("Update images")} onClick={stack("pull", name)} />
              <Btn iconOnly icon={Power} label={t("Shut down")} onClick={() => open({ kind: "ask", ask: {
                title: t("Shut down {0}?", name), text: t("Its containers and networks are removed. Volumes are kept."), action: t("Shut down"), run: stack("down", name),
              } })} />
            </div></td>
          </tr>
        );
      })),
    images: () => table(
      <><th>{t("Name")}</th><th>{t("Tag")}</th><th>{t("Created")}</th><th className="num">{t("Size")}</th><th style={{ width: 60 }} /></>,
      shown.map((r) => {
        const name = r.Repository === "<none>" ? r.ID : `${r.Repository}:${r.Tag}`;
        return (
          <tr key={r.ID + name}>
            <td><div className="cell"><Layers size={17} color="var(--blue)" /><span>{r.Repository}</span></div></td><td>{r.Tag}</td><td>{r.CreatedSince}</td><td className="num">{r.Size}</td>
            <td><div className="rowacts"><Btn iconOnly icon={Trash2} label={t("Delete")} onClick={remove("remove_image", r.Tag === "<none>" ? r.ID : name, name, t("This cannot be undone."))} /></div></td>
          </tr>
        );
      })),
    volumes: () => table(
      <><th>{t("Name")}</th><th>{t("Driver")}</th><th style={{ width: 100 }} /></>,
      shown.map((r) => (
        <tr key={r.Name}><td title={r.Name}><div className="cell"><HardDrive size={17} color="var(--folder)" /><span>{r.Name}</span></div></td><td>{r.Driver}</td>
          <td><div className="rowacts"><Btn iconOnly icon={Info} label={t("Inspect")} onClick={() => setInspecting(r.Name)} />
            <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={remove("remove_volume", r.Name, r.Name, t("The volume and all the data inside are deleted for good."))} /></div></td></tr>
      ))),
    networks: () => table(
      <><th>{t("Name")}</th><th>{t("Driver")}</th><th>{t("Scope")}</th><th style={{ width: 100 }} /></>,
      shown.map((r) => (
        <tr key={r.ID}><td><div className="cell"><Network size={17} color="var(--violet)" /><span>{r.Name}</span></div></td><td>{r.Driver}</td><td>{r.Scope}</td>
          <td><div className="rowacts"><Btn iconOnly icon={Info} label={t("Inspect")} onClick={() => setInspecting(r.Name)} />
            {!["bridge", "host", "none"].includes(r.Name) && <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={remove("remove_network", r.Name, r.Name, t("This cannot be undone."))} />}</div></td></tr>
      ))),
  };
  const none = kind === "stacks" ? !stacks.length : !shown.length;
  return (
    <div className="body">
      <Toolbar>
        {kind === "images" && <>
          <Btn icon={Download} label={t("Pull image")} onClick={() => setPulling(true)} />
          <Btn icon={Trash2} label={t("Remove unused images")} onClick={() => open({ kind: "ask", ask: {
            title: t("Remove unused images?"), text: t("Images without a tag that no container uses are deleted."), action: t("Delete"), run: act("prune_images", ""),
          } })} />
        </>}
        <Btn icon={Eraser} label={t("Clean up")} onClick={() => setCleaning(true)} />
        <Seg value={kind} set={setKind} options={[["containers", t("Containers")], ["stacks", t("Stacks")], ["images", t("Images")], ["volumes", t("Volumes")], ["networks", t("Networks")]]} />
      </Toolbar>
      {list.error !== null && <Problem error={list.error} retry={list.again} />}
      {!rows && list.error === null && <Loading />}
      {rows && (none ? <Empty icon={Container} color="var(--teal)" title={query ? t("Nothing matches “{0}”", query) : kind === "containers" ? t("No containers") : t("Nothing here")} /> : views[kind]())}
      {inspecting && <InspectDialog server={id} target={inspecting} close={() => setInspecting(null)} />}
      {cleaning && <PruneDialog server={id} close={() => setCleaning(false)} done={list.again} />}
      {pulling && <PullDialog server={id} close={() => setPulling(false)} done={list.again} />}
    </div>
  );
}

/** Asks for the server when there are several. */
export function DockerServers({ open, to }: { open: Open; to: "containers" | "nginx" | "certbot" | "access" | "map" | "space" | "updates" | "trivy" | "firewall" | "monitor" }) {
  const { servers } = useApp().config;
  const { query } = useUi();
  const shown = servers.filter((s) => matches(query, s.name, s.host));
  // With one server there is nothing to choose.
  useEffect(() => { if (servers.length === 1) go({ view: to, id: servers[0].id }); }, []);
  useCount(shown.length);
  return (
    <div className="body">
      {!servers.length && <Empty icon={ServerIcon} color="var(--violet)" title={t("No server yet")}><Btn kind="solid" icon={Plus} label={t("Add server")} onClick={() => open({ kind: "server" })} /></Empty>}
      <table><tbody>
        {shown.map((s) => (
          <tr key={s.id} className="click" tabIndex={0} onClick={() => go({ view: to, id: s.id })} onKeyDown={(e) => e.key === "Enter" && go({ view: to, id: s.id })}>
            <td><div className="cell"><ServerIcon size={18} color="var(--violet)" /><span>{s.name}</span><small>{s.host}</small></div></td>
          </tr>
        ))}
      </tbody></table>
    </div>
  );
}
