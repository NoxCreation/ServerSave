import type { MailAccount, MailDraft, MailMessage, MailPage, MailPerson } from "./api";

export const person = (p: MailPerson) => p.name || p.address;
/** A name with signs that also separate people goes between quotes, or it would swallow the next one. */
const safe = (name: string) => (/[",;<>@\n]/.test(name) ? `"${name.replace(/["<>\n]/g, " ").replace(/ +/g, " ").trim()}"` : name);
export const full = (p: MailPerson) => (p.name && p.name !== p.address ? `${safe(p.name)} <${p.address}>` : p.address);

export const domain = (address: string) => address.slice(address.lastIndexOf("@") + 1).trim().toLowerCase();
/** The domains of these addresses with how many have each, the most common first. */
export function domains(addresses: string[]): [string, number][] {
  const all = new Map<string, number>();
  for (const a of new Set(addresses.map((x) => x.trim().toLowerCase()))) if (a.includes("@")) all.set(domain(a), (all.get(domain(a)) ?? 0) + 1);
  return [...all].sort(([a, n], [b, m]) => m - n || a.localeCompare(b));
}

/** Splits what the user wrote in a field of recipients. A comma inside quotes or before the address belongs to the name. */
export function recipients(text: string): string[] {
  const out: string[] = [];
  let word = "", quoted = false;
  for (const c of text) {
    // Only a name that begins with quotes is quoted: in the middle they can be inches.
    if (c === '"') quoted = !quoted && !word.trim();
    // "Pérez, Ana <ana@x.com>" is one person: a name without its address yet does not end at a comma.
    if (!quoted && (c === ";" || c === "\n" || (c === "," && word.includes("@")))) { out.push(word); word = ""; } else word += c;
  }
  return [...out, word].map((x) => x.trim()).filter(Boolean);
}

/** Puts the first messages, just read, over the ones already loaded. */
export function merge(old: MailPage | null, now: MailPage): MailPage {
  if (!old || old.validity !== now.validity || !now.messages.length) return now;
  const last = now.messages[now.messages.length - 1].uid;
  const kept = now.messages.length < now.total ? old.messages.filter((m) => m.uid < last) : [];
  return { ...now, messages: [...now.messages, ...kept] };
}

export type Kind = "answer" | "answer_all" | "forward";

/** The message to start from when answering or forwarding. `said` is the line that introduces the original. */
export function reply(kind: Kind, a: MailAccount, m: MailMessage, said: string): Pick<MailDraft, "to" | "cc" | "subject" | "text"> {
  const mine = (p: MailPerson) => p.address.toLowerCase() === a.address.toLowerCase();
  const sender = m.reply_to.length ? m.reply_to : m.from;
  // Answering a message of one's own goes to those who received it.
  const to = kind === "forward" ? [] : sender.some(mine) && m.to.length ? m.to : sender;
  const seen = new Set(to.map((p) => p.address.toLowerCase()));
  const cc = kind !== "answer_all" ? [] : [...m.to, ...m.cc].filter((p) => {
    const k = p.address.toLowerCase();
    return !mine(p) && !seen.has(k) && !!seen.add(k);
  });
  const mark = kind === "forward" ? "Fwd: " : "Re: ";
  const known = kind === "forward" ? /^(fwd?|rv|reenv)\s*:/i : /^re\s*:/i;
  const body = m.text.trimEnd();
  const quoted = kind === "forward" ? body : body.split("\n").map((l) => (l.startsWith(">") ? `>${l}` : `> ${l}`)).join("\n");
  return { to: to.map(full), cc: cc.map(full), subject: known.test(m.subject) ? m.subject : mark + m.subject, text: `\n\n${said}\n${quoted}\n` };
}

/** Mail servers of well-known providers, and the usual names for the rest. */
export function guess(address: string): { imap: string; smtp: string; smtpPort: number } {
  const domain = address.split("@")[1]?.trim().toLowerCase() ?? "";
  if (!domain) return { imap: "", smtp: "", smtpPort: 465 };
  if (/^(gmail|googlemail)\.com$/.test(domain)) return { imap: "imap.gmail.com", smtp: "smtp.gmail.com", smtpPort: 465 };
  if (/^(icloud|me|mac)\.com$/.test(domain)) return { imap: "imap.mail.me.com", smtp: "smtp.mail.me.com", smtpPort: 587 };
  if (/^yahoo\./.test(domain)) return { imap: "imap.mail.yahoo.com", smtp: "smtp.mail.yahoo.com", smtpPort: 465 };
  return { imap: `mail.${domain}`, smtp: `mail.${domain}`, smtpPort: 465 };
}

/** The document of a message, which has no scripts and only loads pictures when the user asked for them. */
export const page = (html: string, pictures: boolean) => `<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:${pictures ? " https:" : ""}">
<style>html{color-scheme:light;background:#fff}body{margin:0;padding:18px 20px;font:14px/1.5 "Segoe UI",sans-serif;color:#1d2329;overflow-wrap:anywhere}img{max-width:100%;height:auto}pre{white-space:pre-wrap}a{color:#0b61b8}</style></head><body>${html}</body></html>`;
