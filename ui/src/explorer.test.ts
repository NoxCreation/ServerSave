import assert from "node:assert/strict";
import { test } from "node:test";
import { consoleTitle, folderOf, forget, remember } from "./explorer.ts";

test("each server goes back to its last folder", () => {
  assert.equal(folderOf("a"), "/");
  remember("a", "/etc");
  remember("a", "/etc/nginx");
  remember("b", "/srv");
  assert.deepEqual(["a", "b", "c"].map(folderOf), ["/etc/nginx", "/srv", "/"]);
});

test("a folder that is gone is not opened again, and another one stays", () => {
  remember("d", "/srv/old");
  forget("d", "/srv/other");
  assert.equal(folderOf("d"), "/srv/old");
  forget("d", "/srv/old");
  assert.equal(folderOf("d"), "/");
});

test("a console is named after its server and folder", () => {
  assert.equal(consoleTitle("VPS", "/etc/nginx"), "VPS: nginx");
  assert.equal(consoleTitle("VPS", "/"), "VPS: /");
});
