import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import type { Junk, JunkKind, SpaceDisk } from "./api.ts";
import { inside, kinds, parent, state, suggested, total } from "./space.ts";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const disk = (percent: number, files: number | null): SpaceDisk => ({ path: "/", device: "a", format: "ext4", size: 1, used: 1, free: 1, percent, files });
const junk = (kind: JunkKind, bytes: number, why = false): Junk => ({ kind, bytes, items: [], more: 0, command: null, why_not: why ? { text: "", args: [] } : null });

test("a disk is as full as its space or its files", () => {
  assert.deepEqual([disk(20, null), disk(85, 10), disk(20, 96), disk(99, 1)].map(state), ["ok", "warn", "bad", "bad"]);
});

test("walks up and down the folders", () => {
  assert.deepEqual([inside("/", "var"), inside("/var", "a b"), parent("/var/log"), parent("/var"), parent("/")], ["/var", "/var/a b", "/var", "/", "/"]);
});

test("chooses only what nobody misses, and does not count what cannot go", () => {
  const all = [junk("images", 100), junk("temporary", 10), junk("unused", 7, true), junk("old_logs", 1)];
  assert.deepEqual(suggested(all), ["temporary", "old_logs"]);
  assert.equal(total(all, ["temporary", "unused", "images"]), 110);
});

test("every sentence and every kind of the engine has its words", () => {
  const folder = "../../crates/core/src/space/";
  const words = read("./i18n.ts").split("const en")[0];
  const code = readdirSync(new URL(folder, import.meta.url)).filter((f) => f.endsWith(".rs")).map((f) => read(folder + f).split("#[cfg(test)]\nmod tests {")[0]).join("\n");
  const said = [...code.matchAll(/\bsay\(\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  // The ones of these two are chosen first and said later.
  const names = code.slice(code.indexOf("fn name(")).split("say(text")[0], hints = code.slice(code.indexOf("fn hint(")).split("say(text")[0];
  const later = [...names.matchAll(/=> "([^"]+)"/g), ...hints.matchAll(/^\s+"([^"/]+[^"]*)"$/gm)].map((m) => m[1]);
  assert.ok(said.length > 12 && later.length === 13 + 6, `${said.length} ${later.length}`);
  const own = Object.values(kinds).flatMap((k) => [k.title, k.what]);
  assert.deepEqual([...said, ...later, ...own].filter((s) => !words.includes(`"${s}":`)), []);
  const list = code.slice(code.indexOf("pub enum Kind {")).split("}")[0];
  const known = [...list.matchAll(/^\s+([A-Z]\w+),/gm)].map((m) => m[1].replace(/(?!^)([A-Z])/g, "_$1").toLowerCase());
  assert.deepEqual(known.sort(), Object.keys(kinds).sort());
});
