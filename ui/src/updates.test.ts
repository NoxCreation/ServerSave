import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import type { ContainerImage, PackageChange, PendingUpdate } from "./api.ts";
import { groups, scopeOf, sorted } from "./updates.ts";

const change = (kind: PackageChange["kind"], name: string): PackageChange => ({ kind, name, arch: "x86_64", from: "1", to: "2" });
const pending = (name: string, arch = "x86_64"): PendingUpdate => ({ name, arch, from: "1", to: "2", security: false, kept: false });

test("what disappears is seen first", () => {
  const all = groups([change("upgrade", "a"), change("install", "b"), change("remove", "c"), change("upgrade", "d")]);
  assert.deepEqual(all.map(([k, rows]) => [k, rows.length]), [["remove", 1], ["install", 1], ["upgrade", 2]]);
  assert.deepEqual(groups([]), []);
});

test("only what is still pending is asked for, once", () => {
  const list = [pending("glibc"), pending("glibc", "i686"), pending("acl")];
  assert.deepEqual(scopeOf(list, new Set(["glibc", "gone"])), { of: "chosen", packages: ["glibc"] });
  assert.equal(scopeOf(list, new Set(["gone"])), null);
});

test("the images that can be updated go first", () => {
  const c = (name: string, news: ContainerImage["news"], updates: boolean) => ({ name, news, updates }) as ContainerImage;
  const all = [c("same", "same", true), c("unknown", "unknown", true), c("hand", "newer", false), c("web", "newer", true)];
  assert.deepEqual(sorted(all).map((x) => x.name), ["web", "hand", "unknown", "same"]);
});

test("every sentence of the engine about updates has its translation", () => {
  const core = new URL("../../crates/core/src/", import.meta.url);
  const words = readFileSync(new URL("./i18n.ts", import.meta.url), "utf8").split("const en")[0];
  const files = [...readdirSync(new URL("updates/", core)).map((f) => `updates/${f}`), "work.rs"];
  const said = files.flatMap((f) => {
    const code = readFileSync(new URL(f, core), "utf8").split("#[cfg(test)]")[0];
    return [...code.matchAll(/\bsay\(\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  });
  assert.ok(said.length > 60);
  assert.deepEqual(said.filter((s) => !words.includes(`"${s}":`)), []);
});
