/** The space of a server: what the numbers mean and what each kind of junk is, in plain words. */
import type { Junk, JunkKind, SpaceDisk } from "./api";

export type Level = "ok" | "warn" | "bad";
export const level = (percent: number): Level => (percent >= 95 ? "bad" : percent >= 85 ? "warn" : "ok");
const worse: Level[] = ["ok", "warn", "bad"];
/** A disk without room for more files is as full as one without space. */
export const state = (d: SpaceDisk): Level => worse[Math.max(worse.indexOf(level(d.percent)), worse.indexOf(level(d.files ?? 0)))];

export const inside = (folder: string, name: string) => `${folder.replace(/\/+$/, "")}/${name}`;
export const parent = (path: string) => path.slice(0, path.lastIndexOf("/")) || "/";

interface About { title: string; what: string; /** Whether what goes is missed by nobody. */ safe: boolean; /** Whether it appears again with use. */ back: boolean }
export const kinds: Record<JunkKind, About> = {
  packages: { title: "Downloaded packages", what: "Files of programs that are already installed. The system downloads them again if it needs them.", safe: true, back: true },
  journal: { title: "Log of the system", what: "What the system wrote long ago. The last 200 MB stay.", safe: true, back: true },
  old_logs: { title: "Old logs", what: "Logs of more than a week ago that were already set aside. The current ones stay.", safe: true, back: true },
  big_logs: { title: "Big logs", what: "Logs of more than 100 MB. They are emptied, not deleted, so their programs go on writing in them. What they say is lost.", safe: false, back: true },
  docker_logs: { title: "Big logs of the containers", what: "Logs of more than 50 MB. They are emptied, not deleted, so the containers go on writing in them. What they say is lost.", safe: false, back: true },
  temporary: { title: "Forgotten temporary files", what: "Nobody has read or changed them in 10 days, and no program has them open.", safe: true, back: true },
  dumps: { title: "Reports of failures", what: "What the system saved when a program failed. They only help to find out why.", safe: true, back: true },
  kernels: { title: "Old versions of the kernel", what: "The one that is running and the two newest stay, so the server can always start.", safe: false, back: true },
  unused: { title: "Packages that nothing uses", what: "They were installed for others that are no longer there. Read the list first: if you use one of them, leave this out.", safe: false, back: false },
  user_caches: { title: "Caches of development tools", what: "Downloads of npm, pip, yarn and others. The next installation takes longer.", safe: true, back: true },
  build_cache: { title: "Build cache of Docker", what: "Pieces kept from building images. The next build takes longer.", safe: true, back: true },
  images: { title: "Docker images without use", what: "No container uses them, not even a stopped one. One from the internet can be downloaded again; one built here has to be built again.", safe: false, back: false },
  copies: { title: "Old copies of ServerSave", what: "Previous versions of files that ServerSave changed. The last three of each file stay, and all the ones of the last 30 days.", safe: true, back: true },
};
/** Files are emptied instead of deleted. */
export const emptied = (k: JunkKind) => k === "big_logs" || k === "docker_logs";

/** What is chosen when the list arrives: only what nobody misses. */
export const suggested = (junk: Junk[]): JunkKind[] => junk.filter((j) => !j.why_not && kinds[j.kind].safe).map((j) => j.kind);
export const total = (junk: Junk[], chosen: JunkKind[]) => junk.filter((j) => !j.why_not && chosen.includes(j.kind)).reduce((n, j) => n + j.bytes, 0);
