import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { diff, zones } from "./certbot.ts";

test("shows only the lines that change", () => {
  const marks = (a: string, b: string) => diff(a, b).map((l) => l.mark + l.text);
  assert.deepEqual(marks("server {\r\n  listen 80;\r\n}\r\n", "server {\n  listen 80;\n  listen 443 ssl;\n}\n"), [" server {", "   listen 80;", "+  listen 443 ssl;", " }"]);
  assert.deepEqual(marks("a\nold\nz", "a\nnew\nz"), [" a", "-old", "+new", " z"]);
});

test("finds the zone of a domain from the longest name", () => {
  assert.deepEqual(zones("a.shop.co.uk"), ["a.shop.co.uk", "shop.co.uk", "co.uk"]);
});

test("every sentence of the engine about certificates has its translation", () => {
  const folder = new URL("../../crates/core/src/certbot/", import.meta.url);
  const words = readFileSync(new URL("./i18n.ts", import.meta.url), "utf8").split("const en")[0];
  const said = readdirSync(folder).filter((f) => f.endsWith(".rs")).flatMap((f) => {
    const code = readFileSync(new URL(f, folder), "utf8").split("#[cfg(test)]")[0];
    return [...code.matchAll(/\bsay\(\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  });
  assert.ok(said.length > 60);
  assert.deepEqual(said.filter((s) => !words.includes(`"${s}":`)), []);
});
