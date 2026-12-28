import assert from "node:assert/strict";
import { test } from "node:test";
import { csvOf, ends, field, saved } from "./data.ts";

test("each type has its field", () => {
  const kind = (k: string, options: string[] = [], v: string | null = null) => field({ kind: k, options }, v);
  assert.deepEqual([kind("boolean"), kind("mood", ["ok"]), kind("integer"), kind("jsonb"), kind("character varying(9)")], ["choice", "choice", "line", "long", "line"]);
  assert.equal(kind("character varying", [], "a\nb"), "long");
});

test("the ends of the lines stay as they were", () => {
  assert.equal(ends("a\nb\nc", "a\r\nb"), "a\r\nb\r\nc");
  assert.equal(ends("a\nb", "a"), "a\nb");
  assert.equal(ends("a\nb", null), "a\nb");
});

test("names of the tables of a copy", () => {
  assert.deepEqual(["public.people", 'public."Odd ""Name"".x"', 'other."A"'].map(saved), ["people", 'Odd "Name".x', "other.A"]);
});

test("csv tells NULL from an empty text", () => {
  assert.equal(csvOf(["a", "b,c"], [[null, ""], ['x"y', "1\n2"]]), '\ufeffa,"b,c"\r\n,""\r\n"x""y","1\n2"\r\n');
});
