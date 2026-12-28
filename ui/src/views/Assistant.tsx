import {
  ArrowUp, BadgeCheck, Bot, Brain, ChevronRight, CircleAlert, CircleCheck, CloudCog, Copy, Eraser, FolderGit2, FilePen, HardDriveDownload, Hand, LoaderCircle, Pencil, Plus, Search,
  Settings as SettingsIcon, ShieldCheck, Square, SquareTerminal, Stethoscope, Trash2, Rocket, GraduationCap, Gauge, type LucideIcon,
} from "lucide-react";
import { memo, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { api, type Chat, type Decision, type Json, type Message, type Note, type ToolCall } from "../api";
import type { Open } from "../App";
import { Btn, Dialog, Empty, Field, Loading, Problem } from "../components";
import { dateTime, t } from "../i18n";
import { fail, go, loadChat, toast, useApp, useCount, useUi } from "../state";
import { Toolbar } from "../toolbar";
import { Explained } from "./Certbot";

const text = (node: ReactNode): string =>
  typeof node === "string" ? node : Array.isArray(node) ? node.map(text).join("") : node && typeof node === "object" && "props" in node ? text((node.props as { children?: ReactNode }).children) : "";

/** Answers can quote content from the server, so nothing in them loads or opens by itself. */
const Answer = memo(({ children }: { children: string }) => (
  <div className="md">
    <Markdown remarkPlugins={[remarkGfm]} disallowedElements={["img"]} components={{
      a: ({ href, children: c }) => <span className="link" title={href}>{c}{href && text(c) !== href && <small> ({href})</small>}</span>,
      pre: ({ children: c }) => (
        <div className="snippet"><pre className="code">{c}</pre>
          <Btn iconOnly icon={Copy} label={t("Copy")} onClick={async () => { await navigator.clipboard.writeText(text(c).trimEnd()); toast("ok", t("Copied")); }} />
        </div>
      ),
    }}>{children}</Markdown>
  </div>
));

const tools: Record<string, [LucideIcon, string]> = {
  run_command: [SquareTerminal, "Run a command"], write_file: [FilePen, "Write a file"], server_status: [Gauge, "Look at the state of the server"],
  read_terminal: [SquareTerminal, "Read the open terminal"], backup_now: [HardDriveDownload, "Back up now"], remember: [Brain, "Save in memory"],
  cloud_search: [Search, "Search what the account allows"], cloud_call: [CloudCog, "Use the account"],
  github_repositories: [Search, "Look at your repositories"], github_clone: [FolderGit2, "Bring a repository to the server"], github_update: [FolderGit2, "Update a project from GitHub"],
  certbot_certificates: [BadgeCheck, "Look at the certificates"], certbot_timer: [BadgeCheck, "Look at the automatic renewal"], certbot_logs: [BadgeCheck, "Read the logs of certbot"],
  certbot_install: [BadgeCheck, "Install certbot"], certbot_issue: [BadgeCheck, "Issue a certificate"], certbot_renew: [BadgeCheck, "Renew a certificate"],
  certbot_test_renewal: [BadgeCheck, "Rehearse the renewal"], certbot_detach: [BadgeCheck, "Take HTTPS out of a site"], certbot_remove: [BadgeCheck, "Revoke and delete a certificate"],
  github_projects: [Search, "Look at the projects of the server"], github_auto_deploy: [Rocket, "Set up an automatic deploy"], github_auto_deploy_remove: [Trash2, "Remove an automatic deploy"],
};

function read(call: ToolCall): Json {
  try { return JSON.parse(call.function.arguments || "{}") as Json; } catch { return { command: call.function.arguments }; }
}

/** Exactly what will run or ran, without interpretation. */
function detail(name: string, a: Json): string {
  const s = (k: string) => String(a[k] ?? "");
  switch (name) {
    case "run_command": return s("command") + (Number(a.seconds) > 120 ? `\n\n${t("Time limit: {0} seconds", Number(a.seconds))}` : "");
    case "write_file": return `${s("path")}\n\n${s("content")}`;
    case "remember": return `${s("topic")}\n\n${s("content")}`;
    case "cloud_search": return `${s("service")}: ${s("words")}`;
    case "cloud_call": return [`${s("service")}: ${s("operation")}`, ...[a.params, a.body].filter((x) => x != null).map((x) => JSON.stringify(x, null, 2))].join("\n\n");
    case "github_repositories": return s("words");
    case "github_clone": return [`${s("repository")}${a.branch ? ` (${s("branch")})` : ""}`, s("folder")].join("\n");
    case "github_update": return s("folder");
    case "certbot_issue": return [(Array.isArray(a.domains) ? a.domains : []).join("\n"), s("email")].filter(Boolean).join("\n\n");
    case "certbot_renew": case "certbot_test_renewal": case "certbot_detach": case "certbot_remove": return [s("name"), s("path")].filter(Boolean).join("\n");
    case "github_auto_deploy": return [`${s("repository")} (${s("branch")})`, s("folder"), s("command"), t("Whoever can push to that branch will be able to run things on the server.")].join("\n\n");
    case "github_auto_deploy_remove": return s("folder");
    default: return "";
  }
}

function Step({ id, call, result, chat, decide }: { id: string; call: ToolCall; result?: Message; chat: Chat; decide: (d: Decision) => Promise<void> }) {
  const name = call.function.name;
  const args = read(call);
  const [Icon, title] = tools[name] ?? [SquareTerminal, name];
  const waiting = chat.pending?.[0] === call.id;
  const alone = !!chat.pending?.[1];
  const [open, setOpen] = useState(false);
  const what = detail(name, args);
  const shown = open || waiting;
  const State = waiting ? Hand : result ? (result.ok === false ? CircleAlert : CircleCheck) : chat.busy ? LoaderCircle : CircleAlert;
  const color = waiting ? "var(--folder)" : result ? (result.ok === false ? "var(--red)" : "var(--green)") : "var(--faint)";
  return (
    <div className={`step ${waiting ? "ask" : ""}`}>
      <button type="button" className="head" aria-expanded={shown} onClick={() => setOpen(!open)}>
        <Icon size={16} color="var(--soft)" />
        <span className="what">{waiting && args.reason ? <><b>{t(title)}</b><br /></> : null}{String(args.reason ?? "") || t(title)}</span>
        <State size={15} color={color} className={State === LoaderCircle ? "spin" : ""} aria-label={waiting ? t("Waiting for you") : result ? (result.ok === false ? t("Failed") : t("Done")) : ""} />
        <ChevronRight size={14} className={`arrow ${shown ? "open" : ""}`} />
      </button>
      {shown && <div className="inside">
        {what && <pre className="code">{what}</pre>}
        {waiting && name.startsWith("certbot_") && <Explained id={id} tool={name} args={args} />}
        {result && <pre className="code out">{result.content || t("No output")}</pre>}
      </div>}
      {waiting && <div className="choose">
        {alone && <p className="note">{t("Read it carefully. Actions of this kind are always asked, because they could cut service, lose data or show private data.")}</p>}
        <Btn kind={alone ? "danger" : "solid"} label={t("Run")} onClick={() => decide("run")} />
        {!alone && <Btn kind="line" label={t("Allow routine steps in this answer")} onClick={() => decide("run_all")} />}
        <Btn kind="line" label={t("Do not run")} onClick={() => decide("refuse")} />
      </div>}
    </div>
  );
}

const starts: [LucideIcon, string, string, string, boolean][] = [
  [GraduationCap, "Learn my server", "So it can do things the way you already do them",
    "Learn how this server is set up, only reading: system, users, where the projects live, how each one uses Docker, how nginx sends each domain to its project and how the certificates are managed. Save what matters in memory, one topic per note, and give me a short summary.", true],
  [Stethoscope, "Find problems", "Disk, memory, containers, nginx and logs",
    "Check this server for problems, only reading: disk, memory, containers that restart or are unhealthy, recent errors in the logs, nginx configuration and certificates about to expire. Tell me what you find, most serious first, and how you would fix each thing.", true],
  [ShieldCheck, "Review security", "What is exposed and how to close it",
    "Review the security of this server, only reading: SSH access, firewall, ports open to the internet, containers and databases exposed, pending updates, and permissions of files with passwords. Recommend improvements, most important first, and explain the risk of each one. Do not change anything yet.", true],
  [Rocket, "Publish a project", "Clone it, start it with Docker and give it a domain",
    "Publish this project the same way as the others. Repository: … Domain: …", false],
];

const drafts: Record<string, string> = {};

function Composer({ id, busy, prefill }: { id: string; busy: boolean; prefill: { text: string } | null }) {
  const [value, setValue] = useState(drafts[id] ?? "");
  const [sending, setSending] = useState(false);
  const area = useRef<HTMLTextAreaElement>(null);
  const change = (v: string) => { drafts[id] = v; setValue(v); };
  useEffect(() => { if (prefill) { change(prefill.text); area.current?.focus(); } }, [prefill]);
  useLayoutEffect(() => {
    const a = area.current!;
    a.style.height = "auto";
    a.style.height = `${Math.min(a.scrollHeight + 2, 220)}px`;
  }, [value]);
  const send = async () => {
    if (!value.trim() || busy || sending) return;
    setSending(true);
    try { await api.send(id, value); change(""); } catch (e) { fail(e); } finally { setSending(false); }
  };
  return (
    <div className="composer">
      <textarea ref={area} rows={1} autoFocus value={value} aria-label={t("Message")} placeholder={t("Ask, or say what you need done")} onChange={(e) => change(e.target.value)}
        onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); void send(); } }} />
      {busy ? <Btn kind="line" iconOnly icon={Square} label={t("Stop")} onClick={() => api.stopChat(id)} />
        : <Btn kind="solid" iconOnly icon={ArrowUp} label={t("Send")} disabled={!value.trim()} onClick={send} />}
    </div>
  );
}

function MemoryDialog({ id, notes, close }: { id: string; notes: Note[]; close: () => void }) {
  const [edit, setEdit] = useState<{ topic: string; content: string; fresh: boolean } | null>(null);
  if (edit) return (
    <Dialog key="edit" wide title={edit.fresh ? t("New note") : edit.topic} close={() => setEdit(null)} submit={async () => { await api.remember(id, edit.topic, edit.content); setEdit(null); }}>
      {edit.fresh && <Field label={t("Topic")}><input type="text" required maxLength={80} autoFocus value={edit.topic} onChange={(e) => setEdit({ ...edit, topic: e.target.value })} /></Field>}
      <Field label={t("Note")} hint={t("Do not write passwords here: notes are sent to the AI service with every message.")}>
        <textarea required rows={12} value={edit.content} onChange={(e) => setEdit({ ...edit, content: e.target.value })} />
      </Field>
    </Dialog>
  );
  return (
    <Dialog key="list" wide title={t("What it remembers about this server")} close={close} lead={<Btn icon={Plus} label={t("New note")} onClick={() => setEdit({ topic: "", content: "", fresh: true })} />}>
      {!notes.length && <p className="note">{t("Nothing yet. Ask it to learn your server, or write a note yourself.")}</p>}
      {notes.map((n) => (
        <div className="memo" key={n.topic}>
          <header><h2>{n.topic}</h2><small className="note">{dateTime(n.at)}</small>
            <Btn iconOnly icon={Pencil} label={t("Edit")} onClick={() => setEdit({ ...n, fresh: false })} />
            <Btn iconOnly icon={Trash2} label={t("Delete")} onClick={() => api.remember(id, n.topic, "")} />
          </header>
          <Answer>{n.content}</Answer>
        </div>
      ))}
    </Dialog>
  );
}

let last = "";

export function Assistant({ id: asked, open }: { id?: string; open: Open }) {
  const { config } = useApp();
  const { chats } = useUi();
  const { servers, settings } = config;
  const id = [asked, last].find((x) => servers.some((s) => s.id === x)) ?? servers[0]?.id;
  const chat: Chat | undefined = chats[id ?? ""];
  const ready = !!(settings.ai_url && settings.ai_model);
  const [memory, setMemory] = useState(false);
  const [prefill, setPrefill] = useState<{ text: string } | null>(null);
  const [problem, setProblem] = useState<unknown>(null);
  const box = useRef<HTMLDivElement>(null);
  const pinned = useRef(true);
  useCount(null);
  useEffect(() => {
    if (!id) return;
    last = id;
    pinned.current = true;
    setProblem(null);
    loadChat(id).catch(setProblem);
  }, [id]);
  useEffect(() => {
    if (pinned.current && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [chat]);

  if (!id) return (
    <div className="body"><Empty icon={Bot} color="var(--blue)" title={t("No server yet")} text={t("The assistant works on the servers you add here")}>
      <Btn kind="solid" icon={Plus} label={t("Add server")} onClick={() => open({ kind: "server" })} />
    </Empty></div>
  );
  if (!ready) return (
    <div className="body"><Empty icon={Bot} color="var(--blue)" title={t("Connect an AI service")}
      text={t("Use any service compatible with the ChatGPT API, such as DeepSeek. The assistant looks at your server by itself and asks before changing anything.")}>
      <Btn kind="solid" icon={SettingsIcon} label={t("Open Settings")} onClick={() => go({ view: "settings" })} />
    </Empty></div>
  );

  const send = async (message: string | null) => { pinned.current = true; await api.send(id, message); };
  const results = Object.fromEntries((chat?.messages ?? []).filter((m) => m.role === "tool").map((m) => [m.tool_call_id, m]));
  const end = chat?.messages.at(-1);
  const unfinished = !!chat && !chat.busy && !!end && !(end.role === "assistant" && !end.tool_calls);
  return (
    <div className="chat">
      <Toolbar>
        {servers.length > 1 && <select aria-label={t("Server")} style={{ width: 170 }} value={id} onChange={(e) => go({ view: "assistant", id: e.target.value })}>
          {servers.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
        </select>}
        <Btn icon={Brain} label={t("Memory")} disabled={!chat} onClick={() => setMemory(true)} />
        <Btn icon={Eraser} label={t("New conversation")} disabled={!chat?.messages.length || chat.busy} onClick={() => open({ kind: "ask", ask: {
          title: t("Start a new conversation?"), text: t("The current one is deleted. The assistant keeps its memory of the server."), action: t("New conversation"), run: () => api.clearChat(id),
        } })} />
      </Toolbar>
      <div className="flow" ref={box} onScroll={(e) => { const b = e.currentTarget; pinned.current = b.scrollHeight - b.scrollTop - b.clientHeight < 60; }}>
        <div className="talk">
          {problem !== null && <Problem error={problem} />}
          {!chat && problem === null && <Loading />}
          {chat && !chat.messages.length && <div className="starts">
            <h2>{t("What do we do on {0}?", servers.find((s) => s.id === id)!.name)}</h2>
            <div className="picks">
              {starts.map(([Icon, title, about, prompt, now]) => (
                <button key={title} type="button" className="pick" onClick={() => (now ? void send(t(prompt)).catch(fail) : setPrefill({ text: t(prompt) }))}>
                  <Icon size={19} color="var(--blue)" /><div>{t(title)}<p>{t(about)}</p></div>
                </button>
              ))}
            </div>
            <p className="note">{t("It reads without asking and asks before any change. What you write and what it reads go to {0}, with passwords hidden.", settings.ai_url)}</p>
          </div>}
          {chat?.messages.map((m, i) =>
            m.role === "user" ? <div className="mine" key={i}>{m.content}</div>
            : m.role === "assistant" ? (
              <div className="turn" key={i}>
                {m.content && <Answer>{m.content}</Answer>}
                {m.tool_calls?.map((c) => <Step key={c.id} id={id} call={c} result={results[c.id]} chat={chat} decide={(d) => api.decide(id, c.id, d)} />)}
              </div>
            ) : null)}
          {chat?.live && <Answer>{chat.live}</Answer>}
          {chat?.busy && !chat.pending && !chat.live && <p className="note thinking"><LoaderCircle size={14} className="spin" />{t("Working")}</p>}
          {chat?.error && <Problem error={chat.error} />}
          {unfinished && <div><Btn kind="line" label={t("Continue")} onClick={() => send(null)} /></div>}
        </div>
      </div>
      <Composer key={id} id={id} busy={!!chat?.busy} prefill={prefill} />
      {memory && chat && <MemoryDialog id={id} notes={chat.notes} close={() => setMemory(false)} />}
    </div>
  );
}
