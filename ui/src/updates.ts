import type { ContainerImage, PackageChange, PendingUpdate, UpdateScope } from "./api";

/** What matters most goes first: what disappears. */
const order: PackageChange["kind"][] = ["remove", "downgrade", "install", "upgrade", "reinstall"];
export const groups = (changes: PackageChange[]): [PackageChange["kind"], PackageChange[]][] =>
  order.map((k): [PackageChange["kind"], PackageChange[]] => [k, changes.filter((c) => c.kind === k)]).filter((g) => g[1].length);

/** What the user chose and is still pending. A package of two architectures is one choice. */
export function scopeOf(pending: PendingUpdate[], chosen: Set<string>): Extract<UpdateScope, { of: "chosen" }> | null {
  const packages = [...new Set(pending.map((p) => p.name).filter((n) => chosen.has(n)))];
  return packages.length ? { of: "chosen", packages } : null;
}

/** Newer ones first, and those that ServerSave can update before the rest. */
export function sorted(all: ContainerImage[]): ContainerImage[] {
  const rank = (c: ContainerImage) => (c.news === "newer" ? (c.updates ? 0 : 1) : c.news === "same" ? 3 : 2);
  return [...all].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}
