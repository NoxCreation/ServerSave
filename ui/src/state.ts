import { listen } from "@tauri-apps/api/event";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { api, type AgentEvent, type AppState, type Chat, type EngineEvent, type Progress } from "./api";
import { consoleTitle } from "./explorer";
import { errorText, setLanguage } from "./i18n";

export type TermKind = { kind: "shell"; folder?: string } | { kind: "container"; name: string };
export interface Tab { id: string; serverId: string; title: string; what: TermKind }

export type Route =
  | { view: "home" | "settings" | "activity" | "about" }
  | { view: "databases" | "files" | "docker" | "terminals" }
  | { view: "server"; id: string }
  | { view: "snapshot"; id: string; snapshot: string; path: string }
  | { view: "database"; id: string }
  /** The rows of the server, or those of a restore point. There `table` is the name that the copy keeps. */
  | { view: "data"; id: string; snapshot?: string; schema?: string; table?: string; sql?: boolean }
  | { view: "containers"; id: string }
  | { view: "remote"; id: string; path: string }
  /** `at` is the container where nginx runs, when it is not on the server itself. */
  | { view: "nginx"; id?: string; at?: string }
  | { view: "certbot"; id?: string }
  | { view: "access"; id?: string }
  | { view: "map"; id?: string }
  | { view: "space"; id?: string }
  | { view: "updates"; id?: string; tab?: "docker" }
  /** `key` is one of the things that were looked at. */
  | { view: "trivy"; id?: string; key?: string }
  | { view: "firewall"; id?: string }
  | { view: "mail"; id?: string; folder?: string }
  | { view: "github"; at?: "projects" | "operations" }
  /** `path` is a folder or a file of the code, inside `branch`. */
  | { view: "repository"; name: string; tab?: string; path?: string; branch?: string; item?: number }
  | { view: "monitor"; id?: string }
  | { view: "site"; id: string; at?: string; path: string }
  | { view: "container"; id: string; name: string }
  | { view: "assistant"; id?: string }
  | { view: "cloudflare" | "hostinger" }
  | { view: "zone"; id: string; name: string }
  | { view: "vps"; id: string; name: string }
  | { view: "domain"; id: string }
  | { view: "tab"; id: string };

export interface Toast { id: number; tone: "ok" | "error"; title: string; detail: string }

interface UiState {
  app: AppState | null;
  progress: Record<string, Progress>;
  chats: Record<string, Chat>;
  history: Route[];
  at: number;
  query: string;
  tabs: Tab[];
  toasts: Toast[];
  unseen: boolean;
  reload: number;
  /** Item count shown in the status bar by the current view. */
  count: number | null;
}

/** This window is an explorer apart, and this is where it starts. */
export const apart = (window as { __EXPLORER__?: { id: string; path: string } }).__EXPLORER__;

let state: UiState = {
  app: null, progress: {}, chats: {}, history: [apart ? { view: "remote", ...apart } : { view: "home" }], at: 0, query: "", tabs: [], toasts: [], unseen: false, reload: 0, count: null,
};
const listeners = new Set<() => void>();

function set(patch: Partial<UiState>) {
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}

export function useUi(): UiState {
  return useSyncExternalStore((l) => (listeners.add(l), () => listeners.delete(l)), () => state);
}
/** For components that only render once the state is loaded. */
export const useApp = () => useUi().app!;
export const route = (s: UiState) => s.history[s.at];

export async function refreshState() {
  const app = await api.state();
  setLanguage(app.config.settings.language);
  set({ app });
}

export async function init() {
  await listen<EngineEvent>("engine", ({ payload: e }) => {
    if (e.type === "progress") {
      set({ progress: { ...state.progress, [e.key]: e.progress } });
    } else if (e.type === "status" && state.app) {
      const progress = { ...state.progress };
      if (e.status.phase !== "running") delete progress[e.key];
      set({ progress, app: { ...state.app, statuses: { ...state.app.statuses, [e.key]: e.status } } });
    } else if (e.type === "log" && state.app) {
      const unseen = state.unseen || (e.outcome === "failed" && route(state).view !== "activity");
      set({ unseen, app: { ...state.app, log: [e, ...state.app.log].slice(0, 500) } });
    }
  });
  await listen<AgentEvent>("agent", ({ payload: e }) => {
    const chat = state.chats[e.server];
    if (e.type === "changed") void loadChat(e.server).catch(() => {});
    else if (chat) set({ chats: { ...state.chats, [e.server]: { ...chat, live: chat.live + e.text } } });
  });
  if (!apart) await listen<{ id: string; path: string }>("console", ({ payload: p }) => openConsole(p.id, p.path));
  await refreshState();
}

const asked: Record<string, number> = {};
/** Answers can arrive out of order; only the latest request counts. */
export async function loadChat(server: string) {
  const turn = (asked[server] = (asked[server] ?? 0) + 1);
  const chat = await api.chat(server);
  if (asked[server] === turn) set({ chats: { ...state.chats, [server]: chat } });
}

export function go(r: Route) {
  if (JSON.stringify(r) === JSON.stringify(route(state))) return;
  const history = [...state.history.slice(0, state.at + 1), r].slice(-60);
  set({ history, at: history.length - 1, query: "", count: null, unseen: r.view === "activity" ? false : state.unseen });
}
export function step(by: number) {
  const at = state.at + by;
  if (at >= 0 && at < state.history.length) set({ at, query: "", count: null });
}
export const setQuery = (query: string) => set({ query });
export const reload = () => set({ reload: state.reload + 1 });

export function useCount(n: number | null) {
  useEffect(() => set({ count: n }), [n]);
  useEffect(() => () => set({ count: null }), []);
}

let nextToast = 1;
export function toast(tone: Toast["tone"], title: string, detail = "") {
  const id = nextToast++;
  set({ toasts: [...state.toasts.slice(-3), { id, tone, title, detail }] });
  setTimeout(() => dismiss(id), tone === "ok" ? 4000 : 12000);
}
export const dismiss = (id: number) => set({ toasts: state.toasts.filter((x) => x.id !== id) });
export function fail(e: unknown) {
  const { title, detail } = errorText(e);
  toast("error", title, detail);
}

export function openTab(serverId: string, title: string, what: TermKind) {
  const id = crypto.randomUUID();
  set({ tabs: [...state.tabs, { id, serverId, title, what }] });
  go({ view: "tab", id });
}
/** A console in a folder of the server. It opens in the main window, where they all live. */
export function openConsole(serverId: string, folder: string) {
  if (apart) return void api.explorerConsole(serverId, folder).catch(fail);
  const server = state.app?.config.servers.find((s) => s.id === serverId);
  if (server) openTab(serverId, consoleTitle(server.name, folder), { kind: "shell", folder });
}
export function closeTab(id: string) {
  const gone = (r: Route) => r.view === "tab" && r.id === id;
  const current = gone(route(state));
  const history = state.history.filter((r) => !gone(r));
  const at = Math.max(0, state.history.slice(0, state.at + 1).filter((r) => !gone(r)).length - 1);
  set({ tabs: state.tabs.filter((x) => x.id !== id), history: history.length ? history : [{ view: "home" }], at });
  if (current) set({ query: "", count: null });
}

/** Loads remote data; reloads with the toolbar button and optionally on an interval. */
export function useRemote<T>(load: () => Promise<T>, deps: unknown[], everyMs?: number) {
  const { reload: nonce } = useUi();
  const [s, setS] = useState<{ data: T | null; error: unknown; loading: boolean }>({ data: null, error: null, loading: true });
  const run = useRef<() => Promise<void>>(async () => {});
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    run.current = async () => {
      clearTimeout(timer);
      try {
        const data = await load();
        if (alive) setS({ data, error: null, loading: false });
      } catch (error) {
        if (alive) setS((p) => ({ data: p.data, error, loading: false }));
      }
      // Chained rather than periodic, so a slow server never accumulates requests.
      if (alive && everyMs) {
        clearTimeout(timer);
        timer = setTimeout(() => (document.hidden ? undefined : run.current()), everyMs);
      }
    };
    const wake = () => !document.hidden && everyMs && run.current();
    document.addEventListener("visibilitychange", wake);
    setS((p) => ({ ...p, loading: true }));
    void run.current();
    return () => {
      alive = false;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", wake);
    };
  }, [...deps, nonce]);
  return { ...s, again: () => run.current() };
}
