import type { SshSettings } from "./api";

/** Minutes and seconds that are left. */
export const clock = (seconds: number) => {
  const s = Math.max(0, Math.round(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
};

export type Unit = "minutes" | "hours" | "days" | "seconds";
const sizes: Record<Unit, number> = { days: 86400, hours: 3600, minutes: 60, seconds: 1 };
export const seconds = (n: number, unit: Unit) => Math.round(n * sizes[unit]);
/** The biggest unit in which a time is a whole number. */
export function units(all: number): { n: number; unit: Unit } {
  const unit = (Object.keys(sizes) as Unit[]).find((u) => all > 0 && all % sizes[u] === 0) ?? "seconds";
  return { n: all / sizes[unit], unit };
}

/** How long a session was, with two units at most: `2 d 4 h`, `35 min`, `12 s`. */
export function lasted(from: string, to: string): string {
  const s = Math.max(0, Math.round((Date.parse(to) - Date.parse(from)) / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  const parts: [number, string][] = [[Math.floor(m / 1440), "d"], [Math.floor(m / 60) % 24, "h"], [m % 60, "min"]];
  const first = parts.findIndex(([n]) => n > 0);
  return parts.slice(first, first + 2).filter(([n]) => n > 0).map(([n, u]) => `${n} ${u}`).join(" ");
}

/** The usual name of a type of key. */
export function kind(name: string, bits: number): string {
  const card = name.startsWith("sk-");
  const base = name.includes("ed25519") ? "Ed25519" : name.includes("ecdsa") ? `ECDSA ${bits}` : name.includes("rsa") ? `RSA ${bits}` : name.includes("dss") ? "DSA" : name;
  return card ? `${base} (FIDO)` : base;
}

/** So that a private key is not even kept in the field. The core refuses it too. */
export const isPrivate = (text: string) => /PRIVATE KEY|PuTTY-User-Key-File/i.test(text);

/** Why a port cannot be asked for, as a key of the texts. */
export function portFault(text: string, now: number[]): string | null {
  if (!/^\d{1,5}$/.test(text.trim()) || +text < 1 || +text > 65535) return "A port is a number between 1 and 65535";
  return now.includes(+text) ? "SSH already listens on that port" : null;
}

export interface Advice { id: "ports" | "passwords" | "root" | "pubkey" | "tries"; tone: "ok" | "warn" | "bad" | ""; value: string; about: string }
/** What each setting means and whether it is advisable. All the texts are keys, except the value of the ports and attempts. */
export function advice(s: SshSettings): Advice[] {
  const open = s.password || s.interactive;
  return [
    { id: "ports", tone: "", value: s.ports.join(", "), about: s.ports.includes(22)
      ? "22 is the one that all the robots try. Another one avoids noise, but it does not replace good keys."
      : "It is not the usual one, so the robots try it less." },
    { id: "passwords", tone: !open ? "ok" : "warn", value: open ? "Accepted" : "Refused", about: open
      ? "Anyone can try passwords day and night. With a key for each person, it is best to turn them off."
      : "Only who has a key gets in. It is the advisable option." },
    { id: "root", tone: s.root === "yes" && open ? "bad" : s.root === "yes" ? "warn" : "ok",
      value: { yes: "Any way", "prohibit-password": "Only with a key", no: "Never", "forced-commands-only": "Only for fixed commands" }[s.root] ?? s.root,
      about: s.root === "yes" ? "Root can do everything and all the robots try that name. “Only with a key” is advisable at least." : s.root === "no"
        ? "Everyone enters with their own user and asks for permission with sudo." : "Root can do everything, but without its key nobody gets in with that name." },
    { id: "pubkey", tone: s.pubkey ? "ok" : "bad", value: s.pubkey ? "Accepted" : "Refused", about: s.pubkey
      ? "It is the safest way to enter." : "Without keys everything depends on passwords." },
    { id: "tries", tone: s.tries > 6 ? "warn" : "ok", value: String(s.tries), about: "Attempts in each connection before it is cut. Between 3 and 6 is reasonable." },
  ];
}
