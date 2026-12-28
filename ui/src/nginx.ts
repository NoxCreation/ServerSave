/** Reads nginx files and changes single values, leaving everything else, comments included, as it was written. */

interface Token { text: string; from: number; to: number; mark?: boolean }

/** One directive with its position. `inner` is where the content of a block starts and ends. */
export interface Directive { name: string; args: Token[]; from: number; to: number; inner?: [number, number]; children: Directive[] }

function tokens(s: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "#") { while (i < s.length && s[i] !== "\n") i++; continue; }
    if (c === ";" || c === "{" || c === "}") { out.push({ text: c, from: i, to: ++i, mark: true }); continue; }
    const from = i;
    if (c === '"' || c === "'") {
      i++;
      while (i < s.length && s[i] !== c) i += s[i] === "\\" ? 2 : 1;
      i++;
      out.push({ text: s.slice(from + 1, i - 1).replace(/\\(["'\\])/g, "$1"), from, to: Math.min(i, s.length) });
      continue;
    }
    while (i < s.length && !/[\s;]/.test(s[i])) {
      if (s[i] === "\\") { i += 2; continue; }
      if (s[i] === "$" && s[i + 1] === "{") { while (i < s.length && s[i] !== "}") i++; i++; continue; }
      if (s[i] === "{" || s[i] === "}") break;
      i++;
    }
    out.push({ text: s.slice(from, i), from, to: Math.min(i, s.length) });
  }
  return out;
}

/** Null when the braces or semicolons do not match, or it has code of another language. */
export function parse(s: string): Directive[] | null {
  const all = tokens(s);
  let i = 0;
  const block = (deep: boolean): Directive[] | null => {
    const found: Directive[] = [];
    while (i < all.length) {
      if (all[i].mark) return deep && all[i].text === "}" ? found : null;
      const start = all[i++];
      if (/_by_lua(_block)?$/.test(start.text)) return null;
      const args: Token[] = [];
      while (i < all.length && !all[i].mark) args.push(all[i++]);
      const end = all[i++];
      if (!end || end.text === "}") return null;
      const d: Directive = { name: start.text, args, from: start.from, to: end.to, children: [] };
      if (end.text === "{") {
        const children = block(true);
        const close = all[i++];
        if (!children || !close) return null;
        d.children = children;
        d.inner = [end.to, close.from];
        d.to = close.to;
      }
      found.push(d);
    }
    return deep ? null : found;
  };
  return block(false);
}

export const find = (d: Directive, name: string) => d.children.find((c) => c.name === name);
export const value = (d?: Directive) => d?.args.map((a) => a.text).join(" ") ?? "";

/** Every `server`, also the ones inside `http`. */
export function servers(all: Directive[]): Directive[] {
  return all.flatMap((d) => (d.name === "server" && d.inner ? [d] : d.name === "http" ? servers(d.children) : []));
}

export interface Listen { port: number; tls: boolean; socket: boolean }
export function listens(server: Directive): Listen[] {
  const all = server.children.filter((c) => c.name === "listen").map((c) => {
    const at = c.args[0]?.text ?? "";
    const flags = c.args.slice(1).map((a) => a.text);
    const port = Number(/^\d+$/.test(at) ? at : /:(\d+)$/.exec(at)?.[1] ?? 80);
    return { port, tls: flags.includes("ssl") || flags.includes("quic") || value(find(server, "ssl")) === "on", socket: at.startsWith("unix:") };
  });
  // Without `listen`, nginx uses port 80. IPv4 and IPv6 repeat the port.
  if (!all.length) return [{ port: 80, tls: false, socket: false }];
  return all.filter((l, i) => all.findIndex((x) => x.port === l.port && x.socket === l.socket) === i);
}

/** The directive that decides what a `server` or `location` answers. */
const ANSWERS = ["return", "proxy_pass", "fastcgi_pass", "uwsgi_pass", "grpc_pass", "alias", "root"];
export function answer(d: Directive): Directive | undefined {
  for (const name of ANSWERS) { const c = find(d, name); if (c) return c; }
}

export const locations = (server: Directive) => server.children.filter((c) => c.name === "location" && c.inner);

const replace = (s: string, from: number, to: number, text: string) => s.slice(0, from) + text + s.slice(to);

/** Whether these are only arguments, which cannot reach what comes after them. */
function plain(s: string): boolean {
  const all = tokens(`${s};`);
  return all.length > 1 && all.every((x, i) => (i === all.length - 1 ? x.mark && x.from === s.length : !x.mark));
}

/** Quotes an argument that nginx would not read as one. Regular expressions are written as they are. */
export const quoted = (a: string) => (/[\s"'#]/.test(a) || !plain(a) ? `"${a.replace(/(["\\])/g, "\\$1")}"` : a);

/** Changes the arguments of a directive. Those that stay equal keep their original form. */
export function setArgs(s: string, d: Directive, args: string[]): string {
  if (!args.length) return s;
  const text = args.map((a, i) => (d.args[i]?.text === a ? s.slice(d.args[i].from, d.args[i].to) : quoted(a))).join(" ");
  if (!d.args.length) return replace(s, d.from + d.name.length, d.from + d.name.length, ` ${text}`);
  return replace(s, d.args[0].from, d.args[d.args.length - 1].to, text);
}

/** The arguments as they are written, with their quotes. */
export const written = (s: string, d?: Directive) => d?.args.map((a) => s.slice(a.from, a.to)).join(" ") ?? "";

/** What someone types as arguments. While it is not complete, for example with a quote still open, it is quoted. */
const typed = (text: string) => (plain(text) ? text : text.trim().split(/\s+/).map(quoted).join(" "));

export function setText(s: string, d: Directive, text: string): string {
  if (!text.trim()) return s;
  if (!d.args.length) return replace(s, d.from + d.name.length, d.from + d.name.length, ` ${typed(text)}`);
  return replace(s, d.args[0].from, d.args[d.args.length - 1].to, typed(text));
}

const newline = (s: string) => (s.includes("\r\n") ? "\r\n" : "\n");
const indent = (s: string, at: number) => /[ \t]*$/.exec(s.slice(0, at).split("\n").pop()!.match(/^[ \t]*/)![0])![0];

/** Adds lines at the end of a block, with the indentation of what is already inside. */
export function append(s: string, block: Directive, lines: string[]): string {
  const [from, to] = block.inner!;
  const nl = newline(s);
  const outer = indent(s, block.from);
  const deep = block.children.length ? indent(s, block.children[0].from) : `${outer}    `;
  const body = s.slice(from, to).trimEnd();
  return replace(s, from, to, `${body}${nl}${lines.map((l) => (l ? deep + l : l)).join(nl)}${nl}${outer}`);
}

/** Takes a directive out, with its line when nothing else is on it. */
export function remove(s: string, d: Directive): string {
  let { from, to } = d;
  const before = s.lastIndexOf("\n", from - 1) + 1;
  const after = s.indexOf("\n", to);
  const end = after < 0 ? s.length : after + 1;
  if (!s.slice(before, from).trim() && !s.slice(to, end).trim()) [from, to] = [before, end];
  return replace(s, from, to, "");
}

/** Sets, adds or, with an empty value, takes out a directive with one value. */
export function setValue(s: string, block: Directive, name: string, text: string): string {
  const d = find(block, name);
  if (!text) return d ? remove(s, d) : s;
  return d ? setText(s, d, text) : append(s, block, [`${name} ${typed(text)};`]);
}

export interface NewSite {
  names: string; kind: "app" | "folder" | "redirect"; target: string; tls: string; sockets: boolean; size: string;
}

/** A complete site. `tls` is the path of a certificate from Let's Encrypt, or empty. */
export function site(n: NewSite): string {
  const names = n.names.trim().split(/[\s,]+/).filter(Boolean).join(" ");
  const target = n.target.trim();
  const body: string[] = [];
  if (n.kind === "redirect") body.push(`return 301 ${quoted(`${target.replace(/\/+$/, "")}$request_uri`)};`);
  if (n.kind === "folder") body.push(`root ${quoted(target)};`, "index index.html;", "", "location / {", "    try_files $uri $uri/ =404;", "}");
  if (n.kind === "app") {
    const to = /^\d+$/.test(target) ? `http://127.0.0.1:${target}` : /^\w+:\/\//.test(target) ? target : `http://${target}`;
    body.push(...(n.size.trim() ? [`client_max_body_size ${n.size.trim()};`, ""] : []), "location / {", `    proxy_pass ${quoted(to)};`, "    proxy_http_version 1.1;",
      "    proxy_set_header Host $host;", "    proxy_set_header X-Real-IP $remote_addr;", "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
      "    proxy_set_header X-Forwarded-Proto $scheme;",
      ...(n.sockets ? ["    proxy_set_header Upgrade $http_upgrade;", '    proxy_set_header Connection "upgrade";', "    proxy_read_timeout 1h;"] : []), "}");
  }
  const server = (lines: string[]) => ["server {", ...lines.map((l) => (l ? `    ${l}` : l)), "}"];
  const plain = ["listen 80;", "listen [::]:80;", `server_name ${names};`, ""];
  if (!n.tls) return [...server([...plain, ...body]), ""].join("\n");
  const key = n.tls.replace(/fullchain\.pem$/, "privkey.pem");
  return [
    ...server([...plain, "return 301 https://$host$request_uri;"]), "",
    ...server(["listen 443 ssl;", "listen [::]:443 ssl;", `server_name ${names};`, "", `ssl_certificate ${quoted(n.tls)};`, `ssl_certificate_key ${quoted(key)};`, "", ...body]), "",
  ].join("\n");
}
