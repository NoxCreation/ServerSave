import { getVersion } from "@tauri-apps/api/app";
import {
  BadgeCheck, Bot, Cloud, Container, Database, FolderClosed, FolderGit2, FolderTree, Gauge, Globe, History, KeyRound, Mail, PackageCheck, ScanSearch, Network, ServerCog, ShieldCheck, SquareTerminal, Table2, type LucideIcon,
  HardDrive,
} from "lucide-react";
import { useEffect, useState, type CSSProperties } from "react";
import icon from "../../../assets/icon.svg";
import { api } from "../api";
import { folderOf } from "../explorer";
import { t } from "../i18n";
import { go, useApp, type Route } from "../state";

const SITE = "https://noxcreation.dev";

type Card = [LucideIcon, string, string, string, Route];

export function About() {
  const { config } = useApp();
  const [version, setVersion] = useState("");
  useEffect(() => void getVersion().then(setVersion), []);
  const first = config.servers[0]?.id;
  const cards: Card[] = [
    [FolderClosed, "var(--folder)", t("Copies of your server"), t("nginx, Docker and the folders you choose, downloading only what changed."), { view: "files" }],
    [Database, "var(--blue)", t("Databases always up to date"), t("Several PostgreSQL databases at once. When the network comes back, they go on where they were."), { view: "databases" }],
    [Table2, "var(--violet)", t("Look inside your databases"), t("Tables, rows and SQL queries. What you change is saved on the server and in your copy."), { view: "databases" }],
    [History, "var(--pink)", t("Go back in time"), t("Restore points to recover a file or a whole database as it was."), { view: "activity" }],
    [Bot, "var(--blue)", t("An assistant that knows your server"), t("It looks for problems, improves the security and publishes projects your way, without seeing your passwords."), { view: "assistant" }],
    [Gauge, "var(--teal)", t("Monitor"), t("Processor, memory, disk, network, containers and visits, second by second."), { view: "monitor" }],
    [Container, "var(--teal)", "Docker", t("Start, stop and update containers and projects, read their logs and clean what is left over."), { view: "docker" }],
    [Globe, "var(--green)", "nginx", t("Sites as forms, checked before they are applied."), { view: "nginx" }],
    [BadgeCheck, "var(--teal)", "Certbot", t("HTTPS for your sites with Let's Encrypt: issue, renew and remove, with a rehearsal first."), { view: "certbot" }],
    [KeyRound, "var(--folder)", t("SSH access"), t("Who can enter each server: keys, sign-ins, the port, passwords and fail2ban, with a way back if something goes wrong."), { view: "access" }],
    [Network, "var(--blue)", t("Map"), t("Which domain leads to which site, port, container and database, and what is broken or left over."), { view: "map" }],
    [HardDrive, "var(--orange)", t("Disk space"), t("What fills the disks, folder by folder, and a cleaning that shows exactly what goes before deleting it."), { view: "space" }],
    [PackageCheck, "var(--green)", t("Updates"), t("The system and the images of your containers, seeing first what changes and going on without connection."), { view: "updates" }],
    [ScanSearch, "var(--violet)", "Trivy", t("Known security holes, risky options and forgotten passwords in your images, the system and your projects."), { view: "trivy" }],
    [ShieldCheck, "var(--red)", t("Firewall"), t("Finds the one you have and changes its rules without leaving you outside."), { view: "firewall" }],
    [SquareTerminal, "var(--green)", t("Terminal"), t("Several tabs over SSH, on the server or inside a container."), { view: "terminals" }],
    [FolderTree, "var(--folder)", t("File explorer"), t("Browse the server, edit, upload and download."), first ? { view: "remote", id: first, path: folderOf(first) } : { view: "files" }],
    [Mail, "var(--folder)", t("Mail"), t("Your accounts in one place. It finds BillionMail and copies all its mailboxes."), { view: "mail" }],
    [FolderGit2, "var(--soft)", "GitHub", t("All of your repositories, private ones too, with deploys that start by themselves when you push."), { view: "github" }],
    [ServerCog, "var(--violet)", "Hostinger", t("Your VPSs, domains, DNS and payments, and everything else its service allows."), { view: "hostinger" }],
    [Cloud, "var(--orange)", "Cloudflare", t("Domains, DNS records, cache and settings of each zone."), { view: "cloudflare" }],
    [KeyRound, "var(--violet)", t("Your credentials, safe"), t("They live in the Windows Credential Manager. Closing the window leaves the copies working next to the clock."), { view: "settings" }],
  ];
  const [before, after] = t("A system created by {0}", "\n").split("\n");
  return (
    <div className="body about-page">
      <header>
        <img src={icon} alt="" />
        <h1>ServerSave</h1>
        <p>{before}<button className="link" title={SITE} onClick={() => api.openLink(SITE)}>NOX Creation</button>{after}</p>
        {version && <p className="note sel">{t("Version {0}", version)}</p>}
      </header>
      <div className="features">
        {cards.map(([Icon, color, title, text, to]) => (
          <button key={title} style={{ "--tint": color } as CSSProperties} onClick={() => go(to)}>
            <Icon size={22} color={color} /><span><b>{title}</b>{text}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
