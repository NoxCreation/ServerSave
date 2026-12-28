/** What the GitHub screens work out by themselves, without the network. */
import type { GitHubOverview, Repository } from "./api";

export type Who = "all" | "private" | "public";
export type Order = "pushed" | "name" | "stars";

export function chosen(all: Repository[], who: Who, owner: string, order: Order): Repository[] {
  const list = all.filter((r) => (who === "all" || r.private === (who === "private")) && (!owner || r.full_name.split("/")[0] === owner));
  if (order === "name") list.sort((a, b) => a.full_name.localeCompare(b.full_name, undefined, { sensitivity: "base" }));
  if (order === "stars") list.sort((a, b) => b.stargazers_count - a.stargazers_count);
  return list;
}

/** Why no private repository appears: the scopes of a classic token, or what was chosen for a fine-grained one. */
export function onlyPublic(o: Pick<GitHubOverview, "access" | "repositories">): "scope" | "choice" | null {
  if (o.access.scopes) return o.access.scopes.includes("repo") ? null : "scope";
  // Zero is an account without private repositories, so nothing is missing.
  return o.access.private === 0 || o.repositories.some((r) => r.private) ? null : "choice";
}

export type Line = [kind: "add" | "del" | "at" | "", text: string];
/** The lines of a change, and how many were left out. */
export function lines(patch: string, most = 600): { shown: Line[]; left: number } {
  const all = patch.split("\n");
  const kind = (l: string): Line[0] => (l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : l.startsWith("@@") ? "at" : "");
  return { shown: all.slice(0, most).map((l) => [kind(l), l]), left: Math.max(0, all.length - most) };
}

/** Where a link of a text goes: inside the repository, to the internet, or nowhere. */
export function target(href: string, folder: string): { path: string } | { url: string } | null {
  if (/^(https?:|mailto:)/i.test(href)) return { url: href };
  if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("//") || href.startsWith("#")) return null;
  const parts = href.startsWith("/") ? [] : folder.split("/").filter(Boolean);
  let clean = href.split(/[?#]/)[0];
  try { clean = decodeURIComponent(clean); } catch { /* As it came. */ }
  for (const p of clean.split("/")) {
    if (p === "..") { if (!parts.length) return null; parts.pop(); }
    else if (p && p !== ".") parts.push(p);
  }
  return { path: parts.join("/") };
}

/** Colour and words for a run or a job. */
export function outcome(status: string, conclusion: string | null): [string, string] {
  if (status !== "completed") return ["run", status === "in_progress" ? "Running now" : "In the queue"];
  switch (conclusion) {
    case "success": return ["ok", "It went well"];
    case "failure": case "timed_out": case "startup_failure": return ["bad", "It failed"];
    case "action_required": return ["warn", "Waiting for a decision"];
    case "cancelled": return ["", "Cancelled"];
    case "skipped": return ["", "Skipped"];
    default: return ["", conclusion ?? ""];
  }
}

/** Whether an address only exists inside a network, where GitHub cannot enter. */
export function inner(host: string): boolean {
  const h = host.trim().toLowerCase();
  return /^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/.test(h) || /\.(local|lan|internal|ts\.net)$/.test(h) || (!!h && !/[.:]/.test(h));
}

export type FileKind = "code" | "text" | "settings" | "image" | "other";
const kinds: [FileKind, RegExp][] = [
  ["settings", /(^|\/)(\.[^/]+|dockerfile[^/]*|makefile|[^/]*\.(json|ya?ml|toml|ini|conf|cfg|lock|properties|env))$/i],
  ["text", /(^|\/)([^/]*\.(md|markdown|txt|rst|adoc|csv|log|pdf)|license|readme|changelog)$/i],
  ["image", /\.(png|jpe?g|gif|webp|svg|ico|avif|bmp)$/i],
  ["code", /\.(tsx?|jsx?|mjs|cjs|vue|svelte|astro|rs|go|py|rb|php|java|kt|cs|c|h|cc|cpp|hpp|swift|dart|sql|sh|bash|ps1|bat|html?|css|scss|sass|less|prisma|graphql|proto|lua|r|ex|exs|tf)$/i],
];
export const fileKind = (path: string): FileKind => kinds.find(([, r]) => r.test(path))?.[0] ?? "other";

/** The files that best match what was typed: first by their name, then by their folder, then letter by letter. */
export function find(paths: string[], typed: string, most = 30): string[] {
  const q = typed.trim().toLowerCase();
  if (!q) return [];
  const score = (path: string): number => {
    const p = path.toLowerCase();
    const name = p.slice(p.lastIndexOf("/") + 1);
    if (name === q) return 0;
    if (name.startsWith(q)) return 1;
    if (name.includes(q)) return 2;
    if (p.includes(q)) return 3;
    let i = 0;
    for (const c of p) if (c === q[i]) i++;
    return i === q.length ? 4 : -1;
  };
  const all = paths.map((p): [number, string] => [score(p), p]).filter(([n]) => n >= 0);
  return all.sort(([a, x], [b, y]) => a - b || x.length - y.length || x.localeCompare(y)).slice(0, most).map(([, p]) => p);
}

/** Runs over a list with a few at a time. It stops at the first error, or when `work` answers false. */
export async function limited<T>(all: T[], most: number, work: (x: T) => Promise<boolean>): Promise<void> {
  let next = 0;
  let on = true;
  const one = async () => { while (on && next < all.length) { try { on = (await work(all[next++])) && on; } catch { on = false; } } };
  await Promise.all(Array.from({ length: Math.min(most, all.length) }, one));
}

/** Consecutive things of the same day, in the language of the screen. */
export function byDay<T>(all: T[], when: (x: T) => string, locale: string): [string, T[]][] {
  const out: [string, T[]][] = [];
  for (const x of all) {
    const date = new Date(when(x));
    const day = Number.isNaN(date.getTime()) ? "" : date.toLocaleDateString(locale, { day: "numeric", month: "long", year: "numeric" });
    if (out.at(-1)?.[0] === day) out.at(-1)![1].push(x); else out.push([day, [x]]);
  }
  return out;
}

/** What is open, apart: GitHub counts the pull requests also as issues. */
export const opened = (both: number, pulls: number): { issues: number; pulls: string } =>
  ({ issues: Math.max(0, both - pulls), pulls: pulls >= 100 ? "99+" : String(pulls) });

const tints: Record<string, string> = {
  TypeScript: "#3f86d6", JavaScript: "#e6d050", Python: "#4f86b8", Rust: "#d29a72", Go: "#2fb3d6", Java: "#c08a3a", Kotlin: "#a97bff", PHP: "#7d85c0", Ruby: "#c4453e", "C#": "#3fa03f", "C++": "#e0648c", C: "#8a8a8a",
  HTML: "#e2613c", CSS: "#8a63c4", SCSS: "#c7669b", Shell: "#89d15f", Dart: "#2ba8a0", Swift: "#ef6a4c", Vue: "#4fb886", Svelte: "#f0572c", PLpgSQL: "#4f7fae", Dockerfile: "#5b7a8c",
};
export const tint = (language: string) => tints[language] ?? "var(--faint)";

/** The colour of a label, only when it is one. */
export const labelColor = (hex: string | undefined) => (/^[0-9a-f]{6}$/i.test(hex ?? "") ? `#${hex}` : "var(--faint)");

/** How long something took, like "2 min 5 s". */
export function lasted(from: string | null | undefined, to: string | null | undefined): string {
  const s = Math.round((new Date(to ?? "").getTime() - new Date(from ?? "").getTime()) / 1000);
  if (!Number.isFinite(s) || s < 0) return "";
  const [h, m] = [Math.floor(s / 3600), Math.floor((s % 3600) / 60)];
  return h ? `${h} h ${m} min` : m ? `${m} min ${s % 60} s` : `${s} s`;
}
