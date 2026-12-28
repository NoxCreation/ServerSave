import assert from "node:assert/strict";
import { test } from "node:test";
import type { MailAccount, MailMessage, MailSummary } from "./api";
import { domains, full, guess, merge, page, recipients, reply } from "./mail.ts";

const me = { id: "1", name: "Yo", address: "Yo@x.com" } as MailAccount;
const p = (address: string, name = "") => ({ address, name });
const message = (m: Partial<MailMessage>): MailMessage => ({
  subject: "Hola", from: [p("ana@x.com", "Ana")], to: [p("yo@x.com"), p("eva@x.com")], cc: [p("luis@x.com"), p("ANA@x.com")], reply_to: [], date: null,
  html: "", text: "uno\n> dos\n", remote: false, attachments: [], ...m,
});

test("domains are counted without repeating an address", () => {
  assert.deepEqual(domains(["a@X.com", "A@x.com", "b@x.com", "c@a.dev", "nobody", "d@b.dev"]), [["x.com", 2], ["a.dev", 1], ["b.dev", 1]]);
});

test("recipients are split without breaking names", () => {
  assert.deepEqual(recipients('a@x.com, b@x.com;c@x.com'), ["a@x.com", "b@x.com", "c@x.com"]);
  assert.deepEqual(recipients('Pérez, Ana <ana@x.com>, "Ruiz; Luis" <l@x.com>,'), ["Pérez, Ana <ana@x.com>", '"Ruiz; Luis" <l@x.com>']);
  assert.deepEqual(recipients("  "), []);
  assert.deepEqual(recipients('Joe 24" screens <joe@x.com>, Ann <ann@x.com>'), ['Joe 24" screens <joe@x.com>', "Ann <ann@x.com>"]);
  for (const name of ['Joe 24" screens', '"Joe', "a@b.com, Inc", "Smith; Joe", "Pérez, Ana", "x <y@z.com>"]) {
    const two = recipients([p("joe@x.com", name), p("ann@x.com", "Ann")].map(full).join(", "));
    assert.equal(two.length, 2, name);
    assert.ok(two[0].endsWith(" <joe@x.com>") && two[1] === "Ann <ann@x.com>", name);
  }
});

test("answering reaches the right people once and never oneself", () => {
  const one = reply("answer", me, message({}), "Ana:");
  assert.deepEqual([one.to, one.cc, one.subject, one.text], [["Ana <ana@x.com>"], [], "Re: Hola", "\n\nAna:\n> uno\n>> dos\n"]);
  assert.deepEqual(reply("answer_all", me, message({ subject: "RE: Hola" }), "").cc, ["eva@x.com", "luis@x.com"]);
  assert.equal(reply("answer_all", me, message({ subject: "RE: Hola" }), "").subject, "RE: Hola");
  assert.deepEqual(reply("answer", me, message({ reply_to: [p("lista@x.com")] }), "").to, ["lista@x.com"]);
  assert.deepEqual(reply("answer", me, message({ from: [p("yo@x.com")], to: [p("eva@x.com")] }), "").to, ["eva@x.com"]);
  const f = reply("forward", me, message({}), "Original");
  assert.deepEqual([f.to, f.subject, f.text], [[], "Fwd: Hola", "\n\nOriginal\nuno\n> dos\n"]);
});

test("new messages join the ones already loaded, and erased ones go", () => {
  const list = (validity: number, total: number, ...uids: number[]) => ({ validity, total, messages: uids.map((uid) => ({ uid }) as MailSummary) });
  const uids = (x: { messages: MailSummary[] }) => x.messages.map((m) => m.uid);
  assert.deepEqual(uids(merge(list(1, 5, 5, 4, 3, 2, 1), list(1, 5, 6, 5, 3))), [6, 5, 3, 2, 1]);
  assert.deepEqual(uids(merge(list(1, 5, 5, 4, 3), list(2, 9, 9, 8))), [9, 8]);
  assert.deepEqual(uids(merge(list(1, 3, 3, 2, 1), list(1, 2, 3, 2))), [3, 2]);
  assert.deepEqual(uids(merge(list(1, 1, 1), list(1, 0))), []);
});

test("servers are guessed and pictures stay blocked until asked", () => {
  assert.equal(guess("a@gmail.com").imap, "imap.gmail.com");
  assert.equal(guess("a@nox.dev").smtp, "mail.nox.dev");
  assert.equal(guess("a").imap, "");
  assert.ok(!page("x", false).includes("https:") && page("x", true).includes("img-src data: https:"));
});
