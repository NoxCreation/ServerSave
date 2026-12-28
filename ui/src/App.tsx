import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  Activity as ActivityIcon, ArrowLeft, ArrowRight, ArrowUp, BadgeCheck, Bot, ChevronRight, Cloud, Container, Copy, Database as DatabaseIcon, FolderClosed, FolderGit2, FolderTree, Gauge, Globe, History, House, Info, KeyRound, Network,
  Mail as MailIcon, Minus, PackageCheck, ScanSearch, PanelLeft, Plus, RotateCw, Search, Server as ServerIcon, Settings as SettingsIcon, ServerCog, Square, ShieldCheck, SquareTerminal, X,
  type LucideIcon,
  HardDrive,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import icon from "../../assets/icon.svg";
import { jobKey } from "./api";
import { Btn, Confirm, Empty, Toasts, type Ask } from "./components";
import { folderOf } from "./explorer";
import { DatabaseForm, ServerForm } from "./forms";
import { bytes, dateTime, t } from "./i18n";
import { apart, closeTab, go, openTab, refreshState, reload, route, setQuery, step, useApp, useUi, type Route } from "./state";
import { Terminals } from "./terminal";
import { About } from "./views/About";
import { Activity } from "./views/Activity";
import { Assistant } from "./views/Assistant";
import { Certbot } from "./views/Certbot";
import { Access } from "./views/Access";
import { ServerMapPage } from "./views/Map";
import { Space } from "./views/Space";
import { Cloudflare, ZonePage } from "./views/Cloudflare";
import { ContainerPage } from "./views/ContainerPage";
import { saved } from "./data";
import { DataPage } from "./views/Data";
import { DatabasePage } from "./views/DatabasePage";
import { Docker, DockerServers } from "./views/Docker";
import { Explorer, unfinished } from "./views/Explorer";
import { Firewall } from "./views/Firewall";
import { GitHub } from "./views/GitHub";
import { RepositoryPage } from "./views/Repository";
import { DatabaseList, FileList, Home } from "./views/Home";
import { DomainPage, Hostinger, VpsPage } from "./views/Hostinger";
import { Mail } from "./views/Mail";
import { Monitor } from "./views/Monitor";
import { Nginx, Site } from "./views/Nginx";
import { ServerPage } from "./views/ServerPage";
import { Settings } from "./views/Settings";
import { SnapshotBrowser } from "./views/SnapshotBrowser";
import { TerminalPicker } from "./views/TerminalPicker";
import { Trivy } from "./views/Trivy";
import { Updates } from "./views/Updates";

export type Modal = { kind: "server"; id?: string; host?: string; name?: string } | { kind: "database"; id?: string } | { kind: "ask"; ask: Ask };
export type Open = (m: Modal) => void;

interface Crumb { label: string; to: Route }

function useCrumbs(r: Route): Crumb[] {
  const { config } = useApp();
  const { tabs } = useUi();
  const account = (id: string) => config.mail.find((a) => a.id === id)?.address ?? "";
  const server = (id: string) => config.servers.find((s) => s.id === id)?.name ?? "";
  switch (r.view) {
    case "home": return [{ label: t("Home"), to: r }];
    case "settings": return [{ label: t("Settings"), to: r }];
    case "about": return [{ label: t("About"), to: r }];
    case "activity": return [{ label: t("Activity"), to: r }];
    case "databases": return [{ label: t("Databases"), to: r }];
    case "files": return [{ label: t("Files"), to: r }];
    case "docker": return [{ label: "Docker", to: r }];
    case "terminals": return [{ label: t("Terminal"), to: r }];
    case "assistant": return [{ label: t("Assistant"), to: { view: "assistant" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "cloudflare": return [{ label: "Cloudflare", to: r }];
    case "zone": return [{ label: "Cloudflare", to: { view: "cloudflare" } }, { label: r.name, to: r }];
    case "hostinger": return [{ label: "Hostinger", to: r }];
    case "vps": return [{ label: "Hostinger", to: { view: "hostinger" } }, { label: r.name, to: r }];
    case "domain": return [{ label: "Hostinger", to: { view: "hostinger" } }, { label: r.id, to: r }];
    case "server": return [{ label: t("Files"), to: { view: "files" } }, { label: server(r.id), to: r }];
    case "containers": return [{ label: "Docker", to: { view: "docker" } }, { label: server(r.id), to: r }];
    case "container": return [{ label: "Docker", to: { view: "docker" } }, { label: server(r.id), to: { view: "containers", id: r.id } }, { label: r.name, to: r }];
    case "nginx": return [{ label: "nginx", to: { view: "nginx" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "trivy": return [{ label: "Trivy", to: { view: "trivy" } }, ...(r.id ? [{ label: server(r.id), to: { view: "trivy", id: r.id } as Route }] : []), ...(r.key ? [{ label: t("Result"), to: r }] : [])];
    case "updates": return [{ label: t("Updates"), to: { view: "updates" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "certbot": return [{ label: "Certbot", to: { view: "certbot" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "access": return [{ label: t("SSH access"), to: { view: "access" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "map": return [{ label: t("Map"), to: { view: "map" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "space": return [{ label: t("Disk space"), to: { view: "space" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "firewall": return [{ label: t("Firewall"), to: { view: "firewall" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "mail": return [{ label: t("Mail"), to: { view: "mail" } }, ...(r.id ? [{ label: account(r.id), to: r }] : [])];
    case "github": return [{ label: "GitHub", to: r }];
    case "repository": return [
      { label: "GitHub", to: { view: "github" } }, { label: r.name, to: { view: "repository", name: r.name, tab: r.path || r.item ? r.tab : undefined, branch: r.branch } },
      ...(r.item ? [{ label: `#${r.item}`, to: r }] : []),
      ...(r.path ?? "").split("/").filter(Boolean).map((p, i, all) => ({ label: p, to: { ...r, path: all.slice(0, i + 1).join("/") } })),
    ];
    case "monitor": return [{ label: t("Monitor"), to: { view: "monitor" } }, ...(r.id ? [{ label: server(r.id), to: r }] : [])];
    case "site": return [{ label: "nginx", to: { view: "nginx" } }, { label: server(r.id), to: { view: "nginx", id: r.id, at: r.at } }, { label: r.path.split("/").pop()!, to: r }];
    case "database":
      return [{ label: t("Databases"), to: { view: "databases" } }, { label: config.databases.find((d) => d.id === r.id)?.name ?? "", to: r }];
    case "data": return [
      { label: t("Databases"), to: { view: "databases" } }, { label: config.databases.find((d) => d.id === r.id)?.name ?? "", to: { view: "database", id: r.id } },
      { label: t("Data"), to: { view: "data", id: r.id, snapshot: r.snapshot } }, ...(r.sql ? [{ label: "SQL", to: r }] : r.table ? [{ label: r.snapshot ? saved(r.table) : r.table, to: r }] : []),
    ];
    case "tab": return [{ label: t("Terminal"), to: { view: "terminals" } }, { label: tabs.find((x) => x.id === r.id)?.title ?? "", to: r }];
    case "remote": return [
      // An explorer apart has nowhere else to go.
      ...(apart ? [{ label: server(r.id), to: { ...r, path: "/" } }] : [{ label: server(r.id), to: { view: "server", id: r.id } as Route }, { label: "/", to: { ...r, path: "/" } }]),
      ...r.path.split("/").filter(Boolean).map((p, i, all) => ({ label: p, to: { ...r, path: "/" + all.slice(0, i + 1).join("/") } })),
    ];
    case "snapshot": {
      const base: Route = { ...r, path: "" };
      const parts = r.path.split("/").filter(Boolean);
      const when = dateTime(r.snapshot.replace(/^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d).*/, "$1-$2-$3T$4:$5:$6Z"));
      return [
        { label: t("Files"), to: { view: "files" } }, { label: server(r.id), to: { view: "server", id: r.id } }, { label: when, to: base },
        ...parts.map((p, i) => ({ label: p, to: { ...r, path: "/" + parts.slice(0, i + 1).join("/") } })),
      ];
    }
  }
}

function TitleBar({ place, toggle, wide, searchable }: { place: string; searchable: boolean; toggle: () => void; wide: boolean }) {
  const ui = useUi();
  const win = getCurrentWindow();
  const input = useRef<HTMLInputElement>(null);
  const [max, setMax] = useState(false);
  useEffect(() => {
    const sync = () => void win.isMaximized().then(setMax);
    sync();
    const off = win.onResized(sync);
    const key = (e: KeyboardEvent) => {
      if (document.querySelector("dialog[open]") || (e.target as HTMLElement).closest?.(".term")) return;
      if (e.ctrlKey && e.key.toLowerCase() === "f") { e.preventDefault(); input.current?.select(); }
      if (e.altKey && e.key === "ArrowLeft") { e.preventDefault(); step(-1); }
      if (e.altKey && e.key === "ArrowRight") { e.preventDefault(); step(1); }
      if (e.key === "F5") { e.preventDefault(); reload(); }
    };
    window.addEventListener("keydown", key);
    return () => { window.removeEventListener("keydown", key); void off.then((f) => f()); };
  }, []);
  return (
    <div className="titlebar" data-tauri-drag-region>
      <div className="left" data-tauri-drag-region>
        <img src={icon} alt="" />
        <Btn iconOnly icon={ArrowLeft} label={t("Back")} disabled={ui.at === 0} onClick={() => step(-1)} />
        <Btn iconOnly icon={ArrowRight} label={t("Forward")} disabled={ui.at >= ui.history.length - 1} onClick={() => step(1)} />
        <Btn iconOnly icon={RotateCw} label={t("Refresh")} onClick={() => { reload(); return refreshState(); }} />
        {!apart && <Btn iconOnly icon={PanelLeft} label={wide ? t("Show sidebar") : t("Hide sidebar")} onClick={toggle} />}
      </div>
      <label className="search" style={searchable ? undefined : { visibility: "hidden" }}>
        <Search size={15} />
        <input ref={input} type="search" value={ui.query} placeholder={t("Search in {0} (Ctrl+F)", place)} aria-label={t("Search in {0} (Ctrl+F)", place)}
          onChange={(e) => setQuery(e.target.value)} onKeyDown={(e) => { if (e.key === "Escape") { setQuery(""); e.currentTarget.blur(); } }} />
      </label>
      <div className="right">
        {!apart && <Btn iconOnly icon={History} label={t("Activity")} className={ui.unseen ? "dot" : ""} onClick={() => go({ view: "activity" })} />}
        <button className="win" aria-label={t("Minimize")} onClick={() => win.minimize()}><Minus size={16} /></button>
        <button className="win" aria-label={t("Maximize")} onClick={() => win.toggleMaximize()}>{max ? <Copy size={13} /> : <Square size={13} />}</button>
        <button className="win close" aria-label={t("Close")} onClick={() => win.close()}><X size={17} /></button>
      </div>
    </div>
  );
}

function Side({ icon: Icon, color, label, end, on, onClick, child, twist }: {
  icon: LucideIcon; color?: string; label: string; end?: ReactNode; on?: boolean; onClick: () => void; child?: boolean; twist?: ReactNode;
}) {
  return (
    <div role="button" tabIndex={0} className={`side ${on ? "on" : ""} ${child ? "child" : ""}`} aria-current={on ? "page" : undefined}
      onClick={onClick} onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); onClick(); } }}>
      {twist}<Icon size={16} color={color} /><span className="name" title={label}>{label}</span>{end && <span className="end">{end}</span>}
    </div>
  );
}

function Sidebar({ r, open }: { r: Route; open: Open }) {
  const app = useApp();
  const { tabs } = useUi();
  const [folded, setFolded] = useState<Record<string, boolean>>({});
  const { servers, databases, settings } = app.config;
  const all = Object.values(app.statuses);
  const count = (p: string) => all.filter((s) => s.phase === p).length;
  const chip = settings.paused ? t("Paused") : count("running") ? t("{0} running", count("running")) : count("failed") ? t("{0} failing", count("failed"))
    : count("waiting_network") ? t("No connection") : all.some((s) => s.last_ok) ? t("Up to date") : null;
  const modules: [Route["view"], LucideIcon, string, string, Route["view"][]?][] = [
    ["assistant", Bot, "var(--blue)", t("Assistant")],
    ["databases", DatabaseIcon, "var(--blue)", t("short.databases")], ["files", FolderClosed, "var(--folder)", t("Files")],
    ["docker", Container, "var(--teal)", "Docker"], ["terminals", SquareTerminal, "var(--green)", t("Terminal")],
    ["nginx", Globe, "var(--green)", "nginx", ["site"]], ["certbot", BadgeCheck, "var(--teal)", "Certbot"], ["access", KeyRound, "var(--folder)", t("SSH access")], ["map", Network, "var(--blue)", t("Map")], ["space", HardDrive, "var(--orange)", t("Disks")], ["updates", PackageCheck, "var(--green)", t("short.updates")], ["trivy", ScanSearch, "var(--violet)", "Trivy"], ["firewall", ShieldCheck, "var(--red)", t("Firewall")], ["hostinger", ServerCog, "var(--violet)", "Hostinger", ["vps", "domain"]], ["cloudflare", Cloud, "var(--orange)", "Cloudflare", ["zone"]],
    ["mail", MailIcon, "var(--folder)", t("Mail")], ["github", FolderGit2, "var(--soft)", "GitHub", ["repository"]],
    ["monitor", Gauge, "var(--teal)", t("Monitor")],
    ["activity", ActivityIcon, "var(--pink)", t("Activity")],
  ];
  const at = (view: string, id?: string) => r.view === view && (!id || ("id" in r && r.id === id));
  return (
    <nav className="sidebar">
      <div className="scroll">
        <Side icon={House} color="var(--orange)" label={t("Home")} on={at("home")} onClick={() => go({ view: "home" })} />
        <hr />
        <div className="grid">
          {modules.map(([view, Icon, color, label, inner]) => (
            <button key={view} className={at(view) || inner?.includes(r.view) ? "on" : ""} title={label} onClick={() => go({ view } as Route)}><Icon size={20} color={color} /><span>{label}</span></button>
          ))}
        </div>
        <hr />
        <div className="group"><span>{t("Servers")}</span><Btn iconOnly icon={Plus} label={t("Add server")} onClick={() => open({ kind: "server" })} /></div>
        {servers.map((s) => {
          const shut = folded[s.id];
          return (
            <div key={s.id}>
              <Side icon={ServerIcon} color="var(--violet)" label={s.name} on={at("server", s.id)} onClick={() => go({ view: "server", id: s.id })}
                end={bytes(app.statuses[jobKey({ kind: "files", id: s.id })]?.size ?? 0)}
                twist={<button className={`twist ${shut ? "" : "open"}`} aria-expanded={!shut} aria-label={t("Show")}
                  onClick={(e) => { e.stopPropagation(); setFolded({ ...folded, [s.id]: !shut }); }}><ChevronRight size={14} /></button>} />
              {!shut && <>
                <Side child icon={Bot} color="var(--blue)" label={t("Assistant")} on={at("assistant", s.id)} onClick={() => go({ view: "assistant", id: s.id })} />
                <Side child icon={Gauge} color="var(--teal)" label={t("Monitor")} on={at("monitor", s.id)} onClick={() => go({ view: "monitor", id: s.id })} />
                <Side child icon={Container} color="var(--teal)" label={t("Containers")} on={at("containers", s.id) || at("container", s.id)} onClick={() => go({ view: "containers", id: s.id })} />
                <Side child icon={Globe} color="var(--green)" label="nginx" on={at("nginx", s.id) || at("site", s.id)} onClick={() => go({ view: "nginx", id: s.id })} />
                <Side child icon={BadgeCheck} color="var(--teal)" label="Certbot" on={at("certbot", s.id)} onClick={() => go({ view: "certbot", id: s.id })} />
                <Side child icon={KeyRound} color="var(--folder)" label={t("SSH access")} on={at("access", s.id)} onClick={() => go({ view: "access", id: s.id })} />
                <Side child icon={Network} color="var(--blue)" label={t("Map")} on={at("map", s.id)} onClick={() => go({ view: "map", id: s.id })} />
                <Side child icon={HardDrive} color="var(--orange)" label={t("Disk space")} on={at("space", s.id)} onClick={() => go({ view: "space", id: s.id })} />
                <Side child icon={PackageCheck} color="var(--green)" label={t("Updates")} on={at("updates", s.id)} onClick={() => go({ view: "updates", id: s.id })} />
                <Side child icon={ScanSearch} color="var(--violet)" label="Trivy" on={at("trivy", s.id)} onClick={() => go({ view: "trivy", id: s.id })} />
                <Side child icon={ShieldCheck} color="var(--red)" label={t("Firewall")} on={at("firewall", s.id)} onClick={() => go({ view: "firewall", id: s.id })} />
                <Side child icon={FolderTree} color="var(--folder)" label={t("Explorer")} on={at("remote", s.id)} onClick={() => go({ view: "remote", id: s.id, path: folderOf(s.id) })} />
                <Side child icon={SquareTerminal} color="var(--green)" label={t("New terminal")} onClick={() => openTab(s.id, s.name, { kind: "shell" })} />
              </>}
            </div>
          );
        })}
        <hr />
        <div className="group"><span>{t("Databases")}</span><Btn iconOnly icon={Plus} label={t("Add database")} onClick={() => open({ kind: "database" })} /></div>
        {databases.map((d) => (
          <Side key={d.id} icon={DatabaseIcon} color={app.statuses[`db:${d.id}`]?.phase === "failed" ? "var(--red)" : "var(--blue)"} label={d.name}
            on={at("database", d.id)} end={bytes(app.statuses[`db:${d.id}`]?.size ?? 0)} onClick={() => go({ view: "database", id: d.id })} />
        ))}
        {tabs.length > 0 && <>
          <hr />
          <div className="group"><span>{t("Tabs")}</span></div>
          {tabs.map((x) => (
            <Side key={x.id} icon={SquareTerminal} color="var(--green)" label={x.title} on={at("tab", x.id)}
              onClick={() => go({ view: "tab", id: x.id })}
              end={<button aria-label={t("Close")} onClick={(e) => { e.stopPropagation(); closeTab(x.id); }}><X size={14} /></button>} />
          ))}
        </>}
      </div>
      <div className="foot">
        <Side icon={Info} label={t("About")} on={at("about")} onClick={() => go({ view: "about" })} />
        <Side icon={SettingsIcon} label={t("Settings")} on={at("settings")} onClick={() => go({ view: "settings" })} />
        {chip && <button className={`chip ${count("failed") && !settings.paused ? "bad" : ""}`} onClick={() => go({ view: settings.paused ? "settings" : "home" })}>{chip}</button>}
      </div>
    </nav>
  );
}

function View({ r, open }: { r: Route; open: Open }) {
  switch (r.view) {
    case "home": return <Home open={open} />;
    case "databases": return <DatabaseList open={open} />;
    case "files": return <FileList open={open} />;
    case "docker": return <DockerServers key="docker" to="containers" open={open} />;
    case "nginx": return r.id ? <Nginx r={r} open={open} /> : <DockerServers key="nginx" to="nginx" open={open} />;
    case "trivy": return r.id ? <Trivy r={r} open={open} /> : <DockerServers key="trivy" to="trivy" open={open} />;
    case "updates": return r.id ? <Updates r={r} open={open} /> : <DockerServers key="updates" to="updates" open={open} />;
    case "certbot": return r.id ? <Certbot r={r} open={open} /> : <DockerServers key="certbot" to="certbot" open={open} />;
    case "access": return r.id ? <Access r={r} open={open} /> : <DockerServers key="access" to="access" open={open} />;
    case "map": return r.id ? <ServerMapPage r={r} /> : <DockerServers key="map" to="map" open={open} />;
    case "space": return r.id ? <Space r={r} /> : <DockerServers key="space" to="space" open={open} />;
    case "firewall": return r.id ? <Firewall r={r} open={open} /> : <DockerServers key="firewall" to="firewall" open={open} />;
    case "mail": return <Mail r={r} open={open} />;
    case "github": return <GitHub r={r} open={open} />;
    case "repository": return <RepositoryPage key={r.name} r={r} open={open} />;
    case "monitor": return r.id ? <Monitor r={r} open={open} /> : <DockerServers key="monitor" to="monitor" open={open} />;
    case "site": return <Site key={r.id + (r.at ?? "") + r.path} r={r} open={open} />;
    case "terminals": return <TerminalPicker open={open} />;
    case "activity": return <Activity />;
    case "settings": return <Settings open={open} />;
    case "about": return <About />;
    case "assistant": return <Assistant id={r.id} open={open} />;
    case "cloudflare": return <Cloudflare />;
    case "zone": return <ZonePage key={r.id} id={r.id} name={r.name} open={open} />;
    case "hostinger": return <Hostinger open={open} />;
    case "vps": return <VpsPage key={r.id} id={r.id} open={open} />;
    case "domain": return <DomainPage key={r.id} domain={r.id} open={open} />;
    case "server": return <ServerPage key={r.id} id={r.id} open={open} />;
    case "containers": return <Docker key={r.id} id={r.id} open={open} />;
    case "remote": return <Explorer key={r.id} r={r} open={open} />;
    case "container": return <ContainerPage key={r.id + r.name} id={r.id} name={r.name} open={open} />;
    case "database": return <DatabasePage key={r.id} id={r.id} open={open} />;
    case "data": return <DataPage key={r.id} r={r} open={open} />;
    case "snapshot": return <SnapshotBrowser key={r.id + r.snapshot} r={r} />;
    case "tab": return null;
  }
}

export function App() {
  const ui = useUi();
  const { config } = useApp();
  const [wide, setWide] = useState(!!apart);
  const [modal, setModal] = useState<Modal | null>(null);
  const r = route(ui);
  const crumbs = useCrumbs(r);
  const close = () => setModal(null);
  useEffect(() => {
    if (!apart) return;
    const win = getCurrentWindow();
    const offs = [
      win.onCloseRequested((e) => {
        const { unsaved, moving, stop } = unfinished();
        if (!unsaved && !moving) return;
        e.preventDefault();
        setModal({ kind: "ask", ask: {
          title: t("Close this window?"), action: t("Close"), run: async () => { await stop(); await win.destroy(); },
          text: [unsaved ? t("There are changes in files that are not saved. They are lost.") : "", moving ? t("An upload or a download is not finished. It is cancelled.") : ""].filter(Boolean).join("\n"),
        } });
      }),
      // The servers are edited in the main window.
      win.onFocusChanged(({ payload }) => { if (payload) void refreshState().catch(() => {}); }),
    ];
    return () => offs.forEach((o) => void o.then((f) => f()));
  }, []);
  const gone = !!apart && !config.servers.some((s) => s.id === apart!.id);
  return (
    <div className={`shell ${wide ? "wide" : ""} ${apart ? "apart" : ""}`} onContextMenu={(e) => { if (!(e.target as HTMLElement).closest("input,textarea,.term,.code")) e.preventDefault(); }}>
      <TitleBar place={crumbs[crumbs.length - 1].label} searchable={!["settings", "about", "site", "tab", "assistant", "vps"].includes(r.view)} toggle={() => setWide(!wide)} wide={wide} />
      {!apart && <Sidebar r={r} open={setModal} />}
      <main className="pane">
        <div className="bar">
          <Btn iconOnly icon={ArrowUp} label={t("Up one level")} disabled={crumbs.length < 2} onClick={() => go(crumbs[crumbs.length - 2].to)} />
          <div className="crumbs">
            {crumbs.map((c, i) => [<ChevronRight key={`s${i}`} size={14} />, <button key={i} title={c.label} onClick={() => go(c.to)}>{c.label}</button>])}
          </div>
          <div className="actions" id="actions" />
        </div>
        {ui.tabs.length > 0 && <div className="body flush" style={{ display: r.view === "tab" ? undefined : "none" }}><Terminals current={r.view === "tab" ? r.id : null} /></div>}
        {gone ? <Empty icon={ServerIcon} color="var(--violet)" title={t("This server is no longer in ServerSave")} /> : <View r={r} open={setModal} />}
        <div className="statusbar">{ui.count !== null && <span>{ui.count === 1 ? t("1 item") : t("{0} items", ui.count)}</span>}</div>
      </main>
      {modal?.kind === "server" && <ServerForm id={modal.id} host={modal.host} name={modal.name} close={close} />}
      {modal?.kind === "database" && <DatabaseForm id={modal.id} close={close} />}
      {modal?.kind === "ask" && <Confirm ask={modal.ask} close={close} />}
      <Toasts />
    </div>
  );
}
