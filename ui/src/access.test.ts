import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { advice, clock, isPrivate, kind, lasted, portFault, seconds, units } from "./access.ts";

const settings = { error: "", ports: [22], root: "yes", password: true, interactive: false, pubkey: true, tries: 6, methods: "", apart: [], socket: false, program: false };

test("counts down without going below zero", () => {
  assert.deepEqual([600, 65.4, 9, 0, -3].map(clock), ["10:00", "1:05", "0:09", "0:00", "0:00"]);
});

test("times go to the biggest whole unit and back", () => {
  for (const [s, n, unit] of [[600, 10, "minutes"], [86400, 1, "days"], [5400, 90, "minutes"], [7200, 2, "hours"], [45, 45, "seconds"]] as const) {
    assert.deepEqual(units(s), { n, unit });
    assert.equal(seconds(n, unit), s);
  }
});

test("tells how long a session was", () => {
  const from = "2026-12-27T10:00:00Z";
  const to = (s: number) => new Date(Date.parse(from) + s * 1000).toISOString();
  assert.deepEqual([12, 60, 2100, 5400, 7200, 187200, 86400 + 300, -5].map((s) => lasted(from, to(s))), ["12 s", "1 min", "35 min", "1 h 30 min", "2 h", "2 d 4 h", "1 d", "0 s"]);
});

test("names the types of key", () => {
  assert.deepEqual([kind("ssh-ed25519", 256), kind("ssh-rsa", 3072), kind("ecdsa-sha2-nistp256", 256), kind("sk-ssh-ed25519@openssh.com", 256), kind("other", 0)],
    ["Ed25519", "RSA 3072", "ECDSA 256", "Ed25519 (FIDO)", "other"]);
});

test("knows a private key", () => {
  assert.ok(isPrivate("-----BEGIN OPENSSH PRIVATE KEY-----\nabc") && isPrivate("PuTTY-User-Key-File-3: ssh-ed25519"));
  assert.ok(!isPrivate("ssh-ed25519 AAAAC3 me@home"));
});

test("only takes a port that can be used", () => {
  for (const bad of ["", "0", "65536", "-1", "22x", "2.2", "123456"]) assert.ok(portFault(bad, []), bad);
  assert.ok(portFault("22", [22]));
  assert.equal(portFault("2222", [22]), null);
});

test("root with a password is the worst, and keys only the best", () => {
  const tone = (s: Partial<typeof settings>, id: string) => advice({ ...settings, ...s }).find((a) => a.id === id)!.tone;
  assert.equal(tone({}, "root"), "bad");
  assert.equal(tone({ password: false }, "root"), "warn");
  assert.equal(tone({ root: "prohibit-password" }, "root"), "ok");
  // The other way of asking for a password counts too.
  assert.equal(tone({ password: false, interactive: true }, "passwords"), "warn");
  assert.equal(tone({ password: false }, "passwords"), "ok");
});

const words = readFileSync(new URL("./i18n.ts", import.meta.url), "utf8").split("const en")[0];
test("every text of the settings has its translation", () => {
  const all = [false, true].flatMap((on) => ["yes", "no", "prohibit-password", "forced-commands-only"].flatMap((root) => advice({ ...settings, root, password: on, pubkey: on, ports: [on ? 22 : 2222] })));
  const keys = [...all.map((a) => a.about), ...all.filter((a) => !["ports", "tries"].includes(a.id)).map((a) => a.value), portFault("", [])!, portFault("22", [22])!];
  assert.deepEqual([...new Set(keys)].filter((k) => !words.includes(`"${k}":`)), []);
});

test("every sentence of the engine about the access has its translation", () => {
  const folder = new URL("../../crates/core/src/access/", import.meta.url);
  const said = readdirSync(folder).filter((f) => f.endsWith(".rs")).flatMap((f) => {
    const code = readFileSync(new URL(f, folder), "utf8").split("#[cfg(test)]")[0];
    // Also the plain reasons, which the screen looks up as they are.
    return [...code.matchAll(/\b(?:say|invalid|Desk::new)\(\s*"((?:[^"\\]|\\.)*)"/g), ...code.matchAll(/AppError::new\(Code::\w+, "((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  });
  assert.ok(said.length > 80, String(said.length));
  assert.deepEqual([...new Set(said)].filter((s) => !words.includes(`"${s}":`)), []);
});
