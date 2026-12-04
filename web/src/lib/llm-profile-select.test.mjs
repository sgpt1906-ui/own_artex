import { EXPLICIT_EFFORT_LEVELS, fromStore, toStore, UNSET } from "./llm-profile-select.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("omitted stored value round-trips via UNSET sentinel without colliding with explicit 'none'", () => {
  const uiVal = fromStore("");
  assert.equal(uiVal, UNSET);
  assert.equal(fromStore(undefined), UNSET);
  assert.equal(toStore(uiVal), "");
});

test("explicit reasoning_effort='none' survives load and save unchanged", () => {
  const uiVal = fromStore("none");
  assert.equal(uiVal, "none");
  assert.notEqual(uiVal, UNSET);
  assert.equal(toStore(uiVal), "none");
  assert.ok(EXPLICIT_EFFORT_LEVELS.includes("none"));
});

test("other explicit reasoning levels round-trip unchanged", () => {
  for (const level of EXPLICIT_EFFORT_LEVELS) {
    assert.equal(toStore(fromStore(level)), level);
  }
});
