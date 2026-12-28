import type { DataColumn } from "./api";

export type Cell = string | null;

/** How a value is written: from a list, in one line or in several. */
export function field(c: Pick<DataColumn, "kind" | "options">, v: Cell): "choice" | "line" | "long" {
  if (c.options.length || c.kind === "boolean") return "choice";
  return /^(text|jsonb?|xml)$/.test(c.kind) || (v?.length ?? 0) > 80 || !!v?.includes("\n") ? "long" : "line";
}

/** What was typed, with the ends of line that the value had. A field of the screen only gives `\n`. */
export function ends(v: string, old: Cell): string {
  return old?.includes("\r\n") ? v.replace(/\r?\n/g, "\r\n") : v;
}

/** A table of a copy, as people write it: `public."Odd"` is Odd. */
export function saved(ident: string): string {
  const parts = ident.match(/"(?:[^"]|"")*"|[^.]+/g) ?? [ident];
  const plain = parts.map((p) => (p.startsWith('"') ? p.slice(1, -1).replaceAll('""', '"') : p));
  return plain[0] === "public" ? plain.slice(1).join(".") : plain.join(".");
}

/** Nothing for NULL, and quotes for an empty text. */
export function csvOf(columns: string[], rows: Cell[][]): string {
  const one = (v: Cell) => (v === null ? "" : v === "" || /[",\r\n]/.test(v) ? `"${v.replaceAll('"', '""')}"` : v);
  return "\ufeff" + [columns, ...rows].map((r) => r.map(one).join(",")).join("\r\n") + "\r\n";
}
