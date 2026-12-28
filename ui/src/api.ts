import { Channel, invoke } from "@tauri-apps/api/core";

export type SshAuth = { kind: "password" } | { kind: "key"; path: string };
/** When the assistant waits for the user. */
export type Ask = "always" | "changes" | "never";
export type SourceKind = "folder" | "projects" | "docker_auto";
export interface Source {
  id: string; name: string; kind: SourceKind; path: string; include: string[]; exclude: string[]; enabled: boolean;
}
export interface Server {
  id: string; name: string; host: string; port: number; user: string; auth: SshAuth; host_key: string | null;
  use_sudo: boolean; sources: Source[]; interval_min: number | null; enabled: boolean;
}
export type TlsMode = "disable" | "prefer" | "require" | "verify_full";
export interface Database {
  id: string; name: string; server_id: string | null; container: string | null; host: string; port: number;
  dbname: string; user: string; tls: TlsMode; interval_min: number | null; enabled: boolean;
}
export interface Settings {
  backup_dir: string; files_interval_min: number; db_interval_min: number; keep_recent: number; keep_daily: number;
  max_file_mb: number; paused: boolean; close_to_tray: boolean; notify_failures: boolean; language: string; pg_dump_path: string;
  ai_url: string; ai_model: string; ai_ask: Ask;
}
/** Never carries the password, which stays in the Credential Manager. */
export interface MailAccount {
  id: string; name: string; address: string; user: string; imap: MailEndpoint; smtp: MailEndpoint; server_id: string | null; certificate: string | null;
}
export interface MailEndpoint { host: string; port: number; security: "tls" | "starttls" }
export interface Config { settings: Settings; servers: Server[]; databases: Database[]; mail: MailAccount[] }
export type Phase = "new" | "queued" | "running" | "ok" | "waiting_network" | "failed";
export interface Status {
  phase: Phase; last_attempt: string | null; last_ok: string | null; last_change: string | null; error_code: string | null;
  error: string | null; warnings: string[]; downloaded: number; items: number; size: number; next: string | null;
}
export interface Progress { phase: string; item: string; done: number; total: number; bytes: number }
export interface LogLine { at: string; key: string; name: string; outcome: string; detail: string; downloaded: number; seconds: number }
export type EngineEvent =
  | { type: "status"; key: string; status: Status }
  | { type: "progress"; key: string; progress: Progress }
  | ({ type: "log" } & LogLine);
export interface AppState {
  config: Config; statuses: Record<string, Status>; log: LogLine[]; autostart: boolean; free_space: number | null; version: string;
  has_ai_key: boolean; hostinger: boolean; cloudflare: boolean; github: boolean;
}
export type Job = { kind: "files" | "database"; id: string };
export interface Snapshot {
  id: string; at: string; items: number; tables: number; warnings: string[]; added: number; modified: number; removed: number; restorable: boolean;
}
export interface FileEntry {
  source: string; path: string; kind: "f" | "l" | "g"; size: number; mtime: number; mode: number; user: string; group: string;
  target?: string; blob?: string;
}
export interface FilesManifest { server: string; entries: FileEntry[]; warnings: string[] }
export interface HostInfo {
  os: string; uptime_s: number; cpus: number; load: number; mem_total: number; mem_used: number; disk_total: number;
  disk_used: number; docker: string | null;
}
export interface PgContainer { container: string; image: string; running: boolean; user: string; dbname: string; has_password: boolean }
export type DockerList = "containers" | "images" | "volumes" | "networks" | "stats";
export type Row = Record<string, string>;
export interface ToolCall { id: string; function: { name: string; arguments: string } }
export interface Message { role: "user" | "assistant" | "tool"; content: string | null; tool_calls?: ToolCall[]; tool_call_id?: string; ok?: boolean }
export interface Note { topic: string; content: string; at: string }
export interface Chat {
  messages: Message[]; notes: Note[]; busy: boolean; live: string;
  /** Call waiting for the user, and whether it can only be approved on its own. */
  pending: [string, boolean] | null;
  error: AppError | null;
}
export type Decision = "run" | "run_all" | "refuse";
export type AgentEvent = { type: "text"; server: string; text: string } | { type: "changed"; server: string };

export type Service = "hostinger" | "cloudflare" | "github";
export type Json = Record<string, unknown>;
export interface Param { name: string; in: "path" | "query"; required: boolean; type: string; enum?: string[]; about?: string }
export interface Operation {
  id: string; method: string; path: string; title: string; group: string; about?: string;
  risk: "read" | "change" | "danger"; secret: boolean; params: Param[]; body?: Json;
}
/** Time and text of a line of a container. */
export type Written = [string, string];
export interface NginxFile { kind: "main" | "site" | "other"; enabled: boolean; path: string; text: string; seal: string }
export interface NginxOverview {
  version: string; root: string; running: boolean; valid: boolean; test: string; log: string; files: NginxFile[]; certificates: { path: string; until: string }[];
}
export type NginxChange = { kind: "save"; path: string; text: string; seal: string } | { kind: "create"; name: string; text: string }
  | { kind: "enable"; path: string; on: boolean } | { kind: "delete"; path: string; seal: string };
/** A sentence of the engine. `text` is also its key in the translations. */
export interface Said { text: string; args: string[] }
export interface Fault { code: string; what: Said | null; detail: string }
/** An operation of a server that goes on by itself. */
export interface Work<A> {
  id: number; action: A; started: string; running: boolean; steps: { what: Said; state: "running" | "done" | "notice" | "failed" }[]; log: string; result: Said | null; fault: Fault | null;
}
export type CertOutcome = "ok" | "failed" | "skipped";
export interface CertRun { at: string; renewal: boolean; trial: boolean; outcome: CertOutcome; error: string; certificates: [string, CertOutcome, string][]; lines: string }
export interface Certificate {
  name: string; domains: string[]; issuer: string; until: string | null; days: number | null; health: "good" | "soon" | "bad"; renews: boolean; why: Said | null;
  last: { at: string; outcome: CertOutcome; error: string } | null; failed: boolean; trial: boolean; reloads: boolean; files: string[];
}
export interface CertSite { path: string; domains: string[]; ready: string | null }
export interface Certbot {
  root: boolean; system: string; installer: "dnf" | "rhel" | "apt" | null; version: string | null; account: boolean; certificates: Certificate[];
  timer: { name: string; cron: boolean; active: boolean; next: string | null; last: string | null; schedule: string } | null;
  runs: CertRun[]; sites: CertSite[]; nginx: "host" | "container" | "stopped" | "invalid" | "missing" | "failed"; nginx_detail: string;
}
export type CertAction = { kind: "install" } | { kind: "issue"; domains: string[]; email: string; redirect: boolean; trial: boolean } | { kind: "renew"; name: string; force: boolean }
  | { kind: "trial"; name: string | null } | { kind: "detach"; name: string; path: string | null } | { kind: "remove"; name: string; detach: boolean };
export type CertWork = Work<CertAction>;
export interface CertPlan { path: string; before: string; after: string; ready: string | null; account: boolean; secure: boolean }
export interface CertDetail { renewal_path: string; renewal: string; files: [string, string][]; others: string[] }

export type MapLevel = "bad" | "warn" | "info";
export type MapLink = { kind: "site"; path: string; at: string | null } | { kind: "container"; name: string } | { kind: "folder"; path: string } | { kind: "firewall" };
/** `label` is empty for the site that answers to any other name. `on` is null when it is not known. */
export interface MapNode { id: string; kind: "domain" | "site" | "port" | "app" | "folder" | "database"; label: string; about: string; on: boolean | null; facts: [string, string][]; link: MapLink | null }
export interface MapFinding { id: string; level: MapLevel; what: Said; why: Said; nodes: string[]; link: MapLink | null }
export interface MapAsk { site: string; names: string[]; port: number; tls: boolean; at: string | null }
/** `guess` is only a network in common, `written` is in a configuration and `seen` is happening now. */
export interface ServerMap { nodes: MapNode[]; edges: { from: string; to: string; sure: "guess" | "written" | "seen"; why: Said }[]; findings: MapFinding[]; notes: Said[]; asks: MapAsk[] }
export interface MapChecked { findings: MapFinding[]; answers: [string, number][]; notes: Said[] }

/** `files` is the percentage used of the files that it admits, or null without a limit. */
export interface SpaceDisk { path: string; device: string; format: string; size: number; used: number; free: number; percent: number; files: number | null }
export interface SpaceOverview {
  root: boolean; disks: SpaceDisk[]; gone: { path: string; bytes: number; program: string; pid: number }[]; docker: { kind: string; count: number; bytes: number; free: number }[] | null; notes: Said[];
}
/** `bytes` is null for a folder that there was no time to measure. */
export interface SpaceEntry { name: string; kind: "folder" | "file" | "link" | "other"; bytes: number | null; other_disk: boolean; hint: Said | null }
export interface SpaceFolder { path: string; entries: SpaceEntry[]; more: number; partial: boolean; hint: Said | null }
export interface SpaceBiggest { files: { path: string; bytes: number; at: number; hint: Said | null }[]; partial: boolean }
export type JunkKind = "packages" | "journal" | "old_logs" | "big_logs" | "docker_logs" | "temporary" | "dumps" | "kernels" | "unused" | "user_caches" | "build_cache" | "images" | "copies";
export interface Junk { kind: JunkKind; bytes: number; items: { name: string; bytes: number }[]; more: number; command: string | null; why_not: Said | null }
export interface SpaceScan { id: string; junk: Junk[]; notes: Said[] }
/** `scan` is the list that the user saw. The server never receives a path from here. */
export type SpaceAction = { kind: "clean"; scan: string; kinds: JunkKind[] };
export interface PendingUpdate { name: string; arch: string; from: string; to: string; security: boolean; kept: boolean }
export interface UpdatesOverview {
  root: boolean; system: string; manager: "dnf" | "apt" | null; pending: PendingUpdate[]; problem: string; checked: string | null; last: string | null;
  reboot: boolean | null; because: string[]; stale: string[]; automatic: "" | "off" | "tells" | "installs"; broken: string; holder: string; docker: string | null; engine: string[]; unsure: Said[];
}
export type UpdateScope = { of: "all" } | { of: "security" } | { of: "chosen"; packages: string[] };
export interface PackageChange { kind: "remove" | "downgrade" | "install" | "upgrade" | "reinstall"; name: string; arch: string; from: string; to: string }
export interface UpdatePlan { changes: PackageChange[]; seal: string; download: string; warnings: Said[]; left_out: string[] }
export interface ContainerImage {
  name: string; image: string; image_id: string; running: boolean; project: string; service: string; news: "unasked" | "newer" | "same" | "fixed" | "unknown"; why: Said | null; detail: string;
  updates: boolean; database: string; made: string | null; previous: string | null; previous_id: string;
}
export interface ContainerImages { containers: ContainerImage[]; asked: string | null; unread: number }
export interface ImagePlan { image: string; project: string; service: string; folder: string; database: string; changed: boolean | null; others: string[]; seal: string }
export type UpdateAction = { kind: "system"; scope: UpdateScope; seal: string } | { kind: "container"; name: string; seal: string } | { kind: "back"; name: string; current: string; previous: string };
export type UpdateWork = Work<UpdateAction>;

export type Severity = "critical" | "high" | "medium" | "low" | "unknown";
export type FindingKind = "vulnerability" | "configuration" | "secret";
export type ScanCounts = Record<Severity, number> & { vulnerabilities: number; configuration: number; secrets: number; fixable: number };
export interface ScanSummary { counts: ScanCounts; ignored: number; compared: boolean; new: number; gone: number; os: string; ended: boolean; looked: string[]; partial: boolean }
/** Of a secret there is only its kind, its file and its line. */
export interface Finding {
  what: string; kind: FindingKind; id: string; severity: Severity; package: string; file: string; line: number; installed: string; fixed: string; status: string;
  title: string; help: string; url: string; new: boolean; ignored: string | null;
}
export interface Scanned { key: string; kind: string; name: string; at: string | null; summary: ScanSummary | null }
export interface Accepted { what: string; about: string; reason: string; at: string }
export interface TrivyOverview {
  root: boolean; system: string; version: string | null; stolen: boolean; foreign: string | null; ours: boolean; installer: string | null; database: string | null; listed: boolean;
  memory: number | null; disk: number | null; cache: number | null; docker: boolean; images: string[]; containers: { name: string; image: string; updates: boolean }[]; scanned: Scanned[]; ignored: Accepted[]; unread: Said[];
}
export interface TrivyReport { key: string; kind: string; name: string; at: string | null; summary: ScanSummary; findings: Finding[]; gone: Finding[]; left_out: number; notes: Said[] }
export type ScanTarget = { kind: "image"; name: string } | { kind: "running" } | { kind: "system" } | { kind: "folder"; path: string };
export interface Checks { vulnerabilities: boolean; configuration: boolean; secrets: boolean }
export type TrivyAction = { kind: "install" } | { kind: "uninstall" } | { kind: "database" } | { kind: "scan"; target: ScanTarget; checks: Checks };
export type TrivyWork = Work<TrivyAction>;

export interface Probe { name: string; port: number; tls: boolean }

export type FirewallKind = "ufw" | "firewalld" | "nftables" | "iptables";
export interface FirewallForm {
  action: string; direction: string; proto: string; port: string; source: string; source_port: string; destination: string; interface: string; interface_out: string; comment: string; family: string;
}
/** `extra` is what the form does not show. Such a rule is edited as text. */
export interface FirewallRule { text: string; form: FirewallForm; extra: string; family: string }
export interface FirewallGroup {
  id: string; name: string; table: string; family: string; hook: string; policies: { id: string; value: string; options: string[] }[]; rules: FirewallRule[];
  ordered: boolean; editable: boolean; used: boolean; seal: string;
}
export interface FirewallTool { kind: FirewallKind; active: boolean; in_charge: boolean; switch: boolean; logging: string; groups: FirewallGroup[]; raw: string }
export interface FirewallOverview {
  tools: FirewallTool[]; published: { container: string; port: string; proto: string }[]; listening: { proto: string; address: string; port: number; program: string }[]; ssh_port: number;
}
type NewRule = { kind: "form"; form: FirewallForm } | { kind: "text"; text: string };
type InGroup = { group: string; seal: string };
export type FirewallChange = ({ kind: "add"; at: number | null; rule: NewRule } & InGroup) | ({ kind: "replace"; index: number; rule: NewRule } & InGroup)
  | ({ kind: "remove"; index: number } & InGroup) | ({ kind: "move"; index: number; to: number } & InGroup) | ({ kind: "policy"; id: string; value: string } & InGroup)
  | { kind: "logging"; level: string } | { kind: "power"; on: boolean };
export interface Balance { is_available: boolean; balance_infos: { currency: string; total_balance: string; granted_balance: string; topped_up_balance: string }[] }

/** Why a measure of the monitor is missing. */
export interface MonitorReason { code: string; detail: string }
type Missing = Record<string, MonitorReason>;
type Num = number | null;
export interface MonitorContainer {
  id: string; name: string; image: string; project: string; cpu: Num; cpu_limit: Num; memory: Num; memory_limit: Num; limited: boolean; rx: Num; tx: Num; read: Num; write: Num; pids: Num; killed: Num;
  state: string; health: string; status: string; started: string; exit_code: Num; restarts: Num; at_least: boolean; missing: Missing;
}
export interface MonitorProcess { pid: number; name: string; cpu: Num; memory: number; container: string | null }
/** Rates are per second. Percentages of processes and containers count 100 for each core. */
export interface MonitorSample {
  at: number; took_ms: number; since: number; uptime: number;
  cpu: { total: Num; user: Num; system: Num; iowait: Num; steal: Num; cores: Num[]; load: [number, number, number] | null; pressure: Num; switches: Num };
  memory: { total: Num; used: Num; available: Num; cache: Num; dirty: Num; swap_total: Num; swap_used: Num; swap_in: Num; swap_out: Num; pressure: Num; killed: Num };
  disk: { reads: Num; writes: Num; read_bytes: Num; write_bytes: Num; wait_ms: Num; busy: Num; pressure: Num; devices: { name: string; reads: Num; writes: Num; read_bytes: Num; write_bytes: Num; wait_ms: Num; busy: Num }[] };
  net: { rx: Num; tx: Num; established: Num; closing: Num; accepted: Num; repeated: Num; ports: { name: string; main: boolean; rx: Num; tx: Num; rx_packets: Num; tx_packets: Num; lost: Num }[] };
  containers: MonitorContainer[] | null; running: Num;
  processes: { total: Num; threads: Num; running: Num; blocked: Num; zombie: Num; by_cpu: MonitorProcess[]; by_memory: MonitorProcess[] };
  nginx: { requests: number; classes: [number, number, number, number, number]; source: "host" | "container"; errors: { text: string; old: boolean }[]; error_rate: number } | null;
  files_open: Num; files_max: Num; tracked: Num; tracked_max: Num; own: Num; missing: Missing;
}
export interface MonitorFacts {
  host: { os: string; kernel: string; name: string; model: string; cores: number; zone: string; virt: string } | null;
  mounts: { path: string; device: string; kind: string; total: number; used: number; percent: Num; inodes: Num }[] | null;
  services: { name: string; installed: boolean; state: string }[] | null;
  sessions: { user: string; terminal: string; since: string; from: string }[] | null;
  attempts: { failed: number; at_least: boolean; addresses: [string, number][]; users: [string, number][]; accepted: number; entries: { method: string; address: string; user: string; at: string }[] } | null;
  upkeep: { reboot: boolean | null; because: string[]; failed_units: string[] | null; updates: Num; security_updates: Num } | null;
  certificates: { name: string; until: string; days: number; served: boolean }[] | null;
  missing: Missing;
}
export type MonitorEvent = { type: "up" } | { type: "sample"; sample: MonitorSample } | { type: "facts"; facts: MonitorFacts } | { type: "down"; code: string; detail: string; retry_in: number | null };

export interface RemoteEntry { name: string; kind: "folder" | "file" | "other"; link: string | null; size: number; mtime: number; mode: number; uid: number; gid: number }
export interface Moved { name: string; bytes: number; total: number }
export type MailRole = "inbox" | "drafts" | "sent" | "archive" | "junk" | "trash" | "other";
export interface MailFolder { id: string; name: string; depth: number; role: MailRole; total: number; unread: number; opens: boolean }
export interface MailPerson { name: string; address: string }
export interface MailSummary {
  uid: number; subject: string; from: MailPerson[]; to: MailPerson[]; date: string | null; size: number; read: boolean; starred: boolean; answered: boolean; attached: boolean;
}
/** `validity` changes when the server numbers its messages again. */
export interface MailPage { validity: number; total: number; messages: MailSummary[] }
export interface MailPlace { folder: string; validity: number }
export interface MailMessage {
  subject: string; from: MailPerson[]; to: MailPerson[]; cc: MailPerson[]; reply_to: MailPerson[]; date: string | null; html: string; text: string;
  /** It has pictures on the internet, which would tell the sender that it was read. */
  remote: boolean; attachments: { index: number; name: string; kind: string; size: number }[];
}
export interface MailDraft {
  to: string[]; cc: string[]; bcc: string[]; subject: string; text: string; attachments: string[]; original: ["answer" | "forward", MailPlace, number] | null;
}
export interface BillionMail {
  folder: string; running: boolean; imap_port: number | null; smtp_port: number | null; postgres: string | null;
  mailboxes: { address: string; name: string; active: boolean }[]; problem: string | null;
}
export interface Repository {
  full_name: string; description: string | null; private: boolean; archived: boolean; fork: boolean; default_branch: string; language: string | null; pushed_at: string | null; html_url: string;
  stargazers_count: number; open_issues_count: number;
}
/** The database browser. */
export interface DataObject { schema: string; name: string; kind: "table" | "view" | "materialized" | "foreign"; part: boolean; rows: number | null; size: number }
export interface DataColumn { name: string; kind: string; nullable: boolean; default: string | null; automatic: boolean; key: boolean; options: string[]; comment: string | null }
export interface DataDetails {
  columns: DataColumn[]; indexes: string[]; constraints: [string, string][]; triggers: string[]; definition: string | null; used_by: [string, "cascade" | "clear" | "refuse"][];
  insert: boolean; update: boolean; delete: boolean;
}
export interface DataFilter { column: string; op: "contains" | "equal" | "different" | "less" | "more" | "empty" | "filled"; value: string }
export interface DataView { filters: DataFilter[]; sort: [string, boolean] | null; skip: number }
export interface DataMark { table: number; place: string; seal: string }
/** `marks` is empty when the rows cannot be changed. `cut` are the cells of which only the beginning is here. */
export interface DataGrid { columns: string[]; rows: (string | null)[][]; marks: DataMark[]; cut: [number, number][]; more: boolean }
type Values = [string, string | null][];
export type DataEdit = { kind: "insert"; values: Values } | { kind: "update"; mark: DataMark; values: Values } | { kind: "delete"; mark: DataMark };
export interface DataAnswer { results: { grid: DataGrid | null; affected: number }[]; undone: boolean; seconds: number; copied: boolean }
/** `scopes` is null for a fine-grained token. `private` is how many private repositories the account has, when GitHub says it. */
export interface GitHubOverview { user: string; access: { scopes: string[] | null; expires: string | null; private: number | null }; repositories: Repository[] }
/** `behind` is null when it cannot be known. */
export interface GitProject { folder: string; repository: string; branch: string | null; commit: string; at: string; subject: string; behind: number | null }
export interface DeployPlan { repository: string; branch: string; server_id: string; folder: string; command: string; address: string | null }
export interface Deploy extends DeployPlan { id: string; server: string; made: string; reached: "nothing" | "server" | "secrets" | "workflow" | "ready"; left: string[] }
// SSH access
export interface SshSettings {
  error: string; ports: number[]; root: string; password: boolean; interactive: boolean; pubkey: boolean; tries: number; methods: string; apart: string[]; socket: boolean; program: boolean;
}
export type SshChange = { kind: "port"; from: number; to: number } | { kind: "passwords"; on: boolean } | { kind: "root"; value: string };
/** A change that the server undoes by itself after `left` seconds unless it is confirmed. */
export interface SshWaiting { token: string; change: SshChange; stage: "waiting" | "undoing" | "undone" | "stuck"; left: number; at: string | null }
export interface SshOverview { root: boolean; settings: SshSettings; user: string; port: number; password: boolean; waiting: SshWaiting | null; deploys: string[] }
/** Never the key itself, only what tells it apart. */
export interface SshKey {
  print: string; kind: string; bits: number; comment: string; options: string[]; path: string; mine: boolean; deploy: { id: string; repository: string } | null; last: string | null; from: string;
}
export interface SshUser { name: string; shell: boolean; keys: SshKey[]; odd: number }
export interface SshKeys { users: SshUser[]; since: string | null; password: boolean; program: boolean; unsure: boolean }
export interface SshVisits {
  signins: { user: string; address: string; at: string; until: string | null; open: boolean; method: string; key: string | null; mine: boolean; current: boolean }[];
  attempts: { address: string; times: number; last: string | null; user: string; mine: boolean }[]; failed: number; addresses: number; since: string | null; from: "log" | "journal" | ""; me: string;
}
/** Times in seconds. A negative `bantime` is for ever. */
export interface Jail { on: boolean; maxretry: number; findtime: number; bantime: number; ignore: string[] }
export interface Bans {
  system: string; installer: "dnf" | "rhel" | "apt" | null; version: string | null; running: boolean; jails: { name: string; failed: number; now: number; total: number; banned: string[] }[];
  jail: Jail; own: boolean; action: string; apart: boolean; wall: string; me: string;
}
export type SshAction = { kind: "port"; to: number } | { kind: "passwords"; on: boolean } | { kind: "root"; value: string } | { kind: "confirm" | "undo"; token: string }
  | { kind: "install"; spare: boolean } | { kind: "jail"; jail: Jail };
export type SshWork = Work<SshAction>;
export interface AppError { code: string; detail: string }

export const jobKey = (j: Job) => `${j.kind === "files" ? "files" : "db"}:${j.id}`;

export const api = {
  state: () => invoke<AppState>("get_state"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  setAutostart: (on: boolean) => invoke<void>("set_autostart", { on }),
  probe: (host: string, port: number) => invoke<string>("probe_host", { host, port }),
  testServer: (server: Server, secret: string | null) => invoke<HostInfo>("test_server", { server, secret }),
  saveServer: (server: Server, secret: string | null) => invoke<void>("save_server", { server, secret }),
  removeServer: (id: string) => invoke<void>("remove_server", { id }),
  hostInfo: (id: string) => invoke<HostInfo>("host_info", { id }),
  findPostgres: (serverId: string) => invoke<PgContainer[]>("find_postgres", { serverId }),
  testDatabase: (database: Database, secret: string | null) => invoke<string[]>("test_database", { database, secret }),
  saveDatabases: (databases: Database[], secret: string | null) => invoke<void>("save_databases", { databases, secret }),
  removeDatabase: (id: string) => invoke<void>("remove_database", { id }),
  run: (job: Job) => invoke<void>("run_job", { job }),
  runAll: () => invoke<void>("run_all"),
  cancel: (job: Job) => invoke<void>("cancel_job", { job }),
  snapshots: (job: Job) => invoke<Snapshot[]>("snapshots", { job }),
  filesIn: (serverId: string, snapshot: string) => invoke<FilesManifest>("files_in", { serverId, snapshot }),
  tablesIn: (databaseId: string, snapshot: string) => invoke<[string, number][]>("tables_in", { databaseId, snapshot }),
  readFile: (serverId: string, blob: string) => invoke<string | null>("read_file", { serverId, blob }),
  verify: (job: Job, snapshot: string) => invoke<number>("verify", { job, snapshot }),
  export: (job: Job, snapshot: string, path: string) => invoke<void>("export", { job, snapshot, path }),
  restore: (databaseId: string, snapshot: string, into: Database, secret: string | null) =>
    invoke<void>("restore", { databaseId, snapshot, into, secret }),
  openFolder: (job: Job | null) => invoke<void>("open_folder", { job }),
  docker: (serverId: string, what: DockerList) => invoke<Row[]>("docker_list", { serverId, what }),
  dockerAct: (serverId: string, action: string, target: string) => invoke<string>("docker_act", { serverId, action, target }),
  dockerStack: (serverId: string, project: string, action: string) => invoke<string>("docker_stack", { serverId, project, action }),
  dockerInspect: (serverId: string, target: string) => invoke<unknown>("docker_inspect", { serverId, target }),
  /** `since` is a time, a period such as "6h", or empty for everything. */
  dockerLogs: (serverId: string, target: string, since: string, tail: number) =>
    invoke<{ lines: Written[]; more: boolean; cut: boolean }>("docker_logs", { serverId, target, since, tail }),
  remoteList: (serverId: string, path: string) => invoke<RemoteEntry[]>("remote_list", { serverId, path }),
  firewall: (serverId: string) => invoke<FirewallOverview>("firewall_overview", { serverId }),
  /** Takes some seconds: it ends when a new connection works, or when the change was undone. */
  firewallChange: (serverId: string, tool: FirewallKind, change: FirewallChange) => invoke<string>("firewall_change", { serverId, tool, change }),
  firewallPersist: (serverId: string, tool: FirewallKind) => invoke<string>("firewall_persist", { serverId, tool }),
  /** Reads until `monitorStop` with the identifier that it answers. */
  monitorStart: (serverId: string, note: (e: MonitorEvent) => void) => invoke<string>("monitor_start", { serverId, onEvent: new Channel(note) }),
  monitorStop: (id: string) => invoke<void>("monitor_stop", { id }),
  nginxContainers: (serverId: string) => invoke<string[]>("nginx_containers", { serverId }),
  nginxOverview: (serverId: string, at?: string) => invoke<NginxOverview>("nginx_overview", { serverId, at }),
  nginxChange: (serverId: string, at: string | undefined, change: NginxChange) =>
    invoke<{ path: string; valid: boolean; reloaded: boolean; running: boolean; test: string; kept: string | null }>("nginx_change", { serverId, at, change }),
  nginxControl: (serverId: string, at: string | undefined, what: "start" | "reload" | "restart") => invoke<void>("nginx_control", { serverId, at, what }),
  nginxProbe: (serverId: string, at: string | undefined, sites: Probe[]) => invoke<{ status: number; trusted: boolean; error: string }[]>("nginx_probe", { serverId, at, sites }),
  certbotOverview: (serverId: string) => invoke<Certbot>("certbot_overview", { serverId }),
  certbotPlan: (serverId: string, domains: string[], redirect: boolean) => invoke<CertPlan>("certbot_plan", { serverId, domains, redirect }),
  certbotDetail: (serverId: string, name: string) => invoke<CertDetail>("certbot_detail", { serverId, name }),
  /** Returns at once. `certbotWork` tells how it goes, also after changing screens. */
  certbotStart: (serverId: string, action: CertAction) => invoke<CertWork>("certbot_start", { serverId, action }),
  certbotWork: (serverId: string) => invoke<CertWork | null>("certbot_work", { serverId }),
  mapOverview: (serverId: string) => invoke<ServerMap>("map_overview", { serverId }),
  /** Opens the sites and looks for their domains, which takes some seconds. */
  mapCheck: (serverId: string, asks: MapAsk[]) => invoke<MapChecked>("map_check", { serverId, asks }),
  spaceOverview: (serverId: string) => invoke<SpaceOverview>("space_overview", { serverId }),
  /** Both take an identifier of the caller, which `spaceCancel` uses. */
  spaceFolder: (serverId: string, path: string, token: string) => invoke<SpaceFolder>("space_folder", { serverId, path, token }),
  spaceBiggest: (serverId: string, path: string, token: string) => invoke<SpaceBiggest>("space_biggest", { serverId, path, token }),
  spaceCancel: (token: string) => invoke<void>("space_cancel", { token }),
  spaceScan: (serverId: string) => invoke<SpaceScan>("space_scan", { serverId }),
  spaceStart: (serverId: string, action: SpaceAction) => invoke<Work<SpaceAction>>("space_start", { serverId, action }),
  spaceWork: (serverId: string) => invoke<Work<SpaceAction> | null>("space_work", { serverId }),
  /** With `fresh` the server asks its repositories, which takes longer. */
  updatesOverview: (serverId: string, fresh: boolean) => invoke<UpdatesOverview>("updates_overview", { serverId, fresh }),
  updatesPlan: (serverId: string, scope: UpdateScope) => invoke<UpdatePlan>("updates_plan", { serverId, scope }),
  updatesImages: (serverId: string, fresh: boolean) => invoke<ContainerImages>("updates_images", { serverId, fresh }),
  updatesImagePlan: (serverId: string, name: string) => invoke<ImagePlan>("updates_image_plan", { serverId, name }),
  updatesStart: (serverId: string, action: UpdateAction) => invoke<UpdateWork>("updates_start", { serverId, action }),
  updatesWork: (serverId: string) => invoke<UpdateWork | null>("updates_work", { serverId }),
  trivyOverview: (serverId: string) => invoke<TrivyOverview>("trivy_overview", { serverId }),
  trivyReport: (serverId: string, key: string) => invoke<TrivyReport>("trivy_report", { serverId, key }),
  trivyForget: (serverId: string, key: string) => invoke<void>("trivy_forget", { serverId, key }),
  trivyIgnore: (serverId: string, what: string, about: string, reason: string | null) => invoke<Accepted[]>("trivy_ignore", { serverId, what, about, reason }),
  trivyStart: (serverId: string, action: TrivyAction) => invoke<TrivyWork>("trivy_start", { serverId, action }),
  trivyStop: (serverId: string) => invoke<void>("trivy_stop", { serverId }),
  trivyWork: (serverId: string) => invoke<TrivyWork | null>("trivy_work", { serverId }),
  remoteRead: (serverId: string, path: string) => invoke<{ text: string | null; seal: string }>("remote_read", { serverId, path }),
  /** `seen` is the time the file had when it was read, or null to create it. The answer says where the previous version is. */
  remoteSave: (serverId: string, path: string, text: string, seen: string | null) => invoke<{ text: string | null; seal: string }>("remote_save", { serverId, path, text, seen }),
  remoteCreateFolder: (serverId: string, path: string) => invoke<void>("remote_create_folder", { serverId, path }),
  remoteRename: (serverId: string, from: string, to: string) => invoke<void>("remote_rename", { serverId, from, to }),
  remotePermissions: (serverId: string, path: string, mode: number) => invoke<void>("remote_permissions", { serverId, path, mode }),
  remoteDelete: (serverId: string, path: string) => invoke<void>("remote_delete", { serverId, path }),
  /** Both take an identifier of the caller, which `remoteCancel` uses. */
  remoteDownload: (serverId: string, id: string, path: string, into: string, note: (m: Moved) => void) => invoke<string>("remote_download", { serverId, id, path, into, progress: new Channel(note) }),
  remoteUpload: (serverId: string, id: string, paths: string[], into: string, replace: boolean, note: (m: Moved) => void) =>
    invoke<number>("remote_upload", { serverId, id, paths, into, replace, progress: new Channel(note) }),
  explorerWindow: (serverId: string, path: string) => invoke<void>("explorer_window", { serverId, path }),
  /** Opens a console of the main window, from another one. */
  explorerConsole: (serverId: string, path: string) => invoke<void>("explorer_console", { serverId, path }),
  remoteCancel: (id: string) => invoke<void>("remote_cancel", { id }),
  /** `key` null keeps the saved one. */
  saveAi: (url: string, model: string, ask: Ask, key: string | null) => invoke<void>("save_ai", { url, model, ask, key }),
  aiModels: (url: string, key: string | null) => invoke<string[]>("ai_models", { url, key }),
  /** Null when the service is not DeepSeek. */
  aiBalance: () => invoke<Balance | null>("ai_balance"),
  chat: (serverId: string) => invoke<Chat>("agent_chat", { serverId }),
  /** Without `text` the assistant continues where it stopped. */
  send: (serverId: string, text: string | null) => invoke<void>("agent_send", { serverId, text }),
  decide: (serverId: string, call: string, decision: Decision) => invoke<void>("agent_decide", { serverId, call, decision }),
  stopChat: (serverId: string) => invoke<void>("agent_stop", { serverId }),
  clearChat: (serverId: string) => invoke<void>("agent_clear", { serverId }),
  /** Empty content deletes the note. */
  remember: (serverId: string, topic: string, content: string) => invoke<void>("agent_remember", { serverId, topic, content }),
  /** An empty token disconnects the account. */
  connect: (service: Service, token: string) => invoke<void>("cloud_connect", { service, token }),
  /** Checks the account and saves it. `password` null uses the saved one. */
  mailSave: (account: MailAccount, password: string | null) => invoke<void>("mail_save", { account, password }),
  mailRemove: (id: string) => invoke<void>("mail_remove", { id }),
  mailFolders: (id: string) => invoke<MailFolder[]>("mail_folders", { id }),
  mailMessages: (id: string, folder: string, search: { words: string; domain: string; sent: boolean }, skip: number) => invoke<MailPage>("mail_messages", { id, folder, search, skip }),
  mailMessage: (id: string, at: MailPlace, uid: number, pictures: boolean) => invoke<MailMessage>("mail_message", { id, at, uid, pictures }),
  mailAttachment: (id: string, at: MailPlace, uid: number, index: number, into: string) => invoke<void>("mail_attachment", { id, at, uid, index, into }),
  mailMark: (id: string, at: MailPlace, uids: number[], mark: "read" | "starred", on: boolean) => invoke<void>("mail_mark", { id, at, uids, mark, on }),
  mailMove: (id: string, at: MailPlace, uids: number[], to: string) => invoke<void>("mail_move", { id, at, uids, to }),
  /** Moves to the trash. `forever` erases, only from the trash and the junk folder. */
  mailDelete: (id: string, at: MailPlace, uids: number[], forever: boolean) => invoke<void>("mail_delete", { id, at, uids, forever }),
  /** The answer is what failed once the message was already sent. */
  mailSend: (id: string, draft: MailDraft) => invoke<AppError | null>("mail_send", { id, draft }),
  billionMail: (serverId: string) => invoke<BillionMail | null>("billionmail_find", { serverId }),
  openLink: (url: string) => invoke<void>("open_link", { url }),
  /** An empty token disconnects the account. */
  githubConnect: (token: string) => invoke<void>("github_connect", { token }),
  github: () => invoke<GitHubOverview>("github_overview"),
  /** `why` is null for what the token can read. */
  githubAbilities: (repository: string) => invoke<{ name: string; why: AppError | null }[]>("github_abilities", { repository }),
  githubProjects: (serverId: string) => invoke<GitProject[]>("github_projects", { serverId }),
  githubUpdate: (serverId: string, folder: string) => invoke<string>("github_update", { serverId, folder }),
  githubDeploys: () => invoke<Deploy[]>("github_deploys"),
  githubDeploy: (plan: DeployPlan) => invoke<Deploy>("github_deploy", { plan }),
  githubDeployTest: (id: string) => invoke<void>("github_deploy_test", { id }),
  /** The answer is what could not be removed. */
  githubDeployRemove: (id: string) => invoke<string[]>("github_deploy_remove", { id }),
  githubDeployForget: (id: string) => invoke<void>("github_deploy_forget", { id }),
  /** Null opens the page of GitHub. */
  openAccount: (service: Service | null) => invoke<void>("open_account", { service }),
  dataObjects: (id: string) => invoke<DataObject[]>("data_objects", { id }),
  dataDescribe: (id: string, schema: string, name: string) => invoke<DataDetails>("data_describe", { id, schema, name }),
  dataRows: (id: string, schema: string, name: string, view: DataView) => invoke<DataGrid>("data_rows", { id, schema, name, view }),
  dataCount: (id: string, schema: string, name: string, view: DataView) => invoke<number | null>("data_count", { id, schema, name, view }),
  dataCell: (id: string, schema: string, name: string, mark: DataMark, column: string) => invoke<string | null>("data_cell", { id, schema, name, mark, column }),
  /** All of them or none. Tells whether a copy starts because of it. */
  dataChange: (id: string, schema: string, name: string, edits: DataEdit[]) => invoke<boolean>("data_change", { id, schema, name, edits }),
  dataQuery: (id: string, sql: string, write: boolean) => invoke<DataAnswer>("data_query", { id, sql, write }),
  dataCancel: (id: string) => invoke<void>("data_cancel", { id }),
  dataSaved: (id: string, snapshot: string, table: string, skip: number) => invoke<DataGrid>("data_saved", { id, snapshot, table, skip }),
  saveText: (path: string, text: string) => invoke<void>("save_text", { path, text }),
  operations: (service: Service) => invoke<Operation[]>("cloud_operations", { service }),
  cloud: <T>(service: Service, operation: string, params: Json = {}, body: unknown = null) =>
    invoke<T>("cloud_call", { service, operation, params, body }),
  sshOverview: (serverId: string) => invoke<SshOverview>("access_overview", { serverId }),
  sshKeys: (serverId: string) => invoke<SshKeys>("access_keys", { serverId }),
  /** Both answer where the previous version of the file is. */
  sshKeyAdd: (serverId: string, user: string, text: string) => invoke<string>("access_key_add", { serverId, user, text }),
  sshKeyRevoke: (serverId: string, user: string, path: string, print: string) => invoke<string>("access_key_revoke", { serverId, user, path, print }),
  sshVisits: (serverId: string) => invoke<SshVisits>("access_visits", { serverId }),
  sshBans: (serverId: string) => invoke<Bans>("access_bans", { serverId }),
  sshBan: (serverId: string, jail: string, address: string, on: boolean) => invoke<void>("access_ban", { serverId, jail, address, on }),
  /** Returns at once. `sshWork` tells how it goes, also after changing screens. */
  sshStart: (serverId: string, action: SshAction) => invoke<SshWork>("access_start", { serverId, action }),
  sshWork: (serverId: string) => invoke<SshWork | null>("access_work", { serverId }),
  sshSeen: (serverId: string, token: string) => invoke<void>("access_seen", { serverId, token }),
};
