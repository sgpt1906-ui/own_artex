import ts from "typescript";

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";

const base = new URL("../src/app/(main)/analysis/", import.meta.url);
const sources = Object.fromEntries(
  await Promise.all(
    [
      "browser-recovery-key",
      "session-reservation",
      "agent-launch-journal",
      "plan-reservation",
      "action-reservation",
      "recipe-reservation",
    ].map(async (name) => [name, await readFile(new URL(`${name}.ts`, base), "utf8")]),
  ),
);

function browser() {
  const records = new Map();
  let username = "owner";
  let unavailable = false;
  const storage = {
    getItem(key) {
      if (unavailable) throw new Error("storage blocked");
      return records.get(key) ?? null;
    },
    setItem(key, value) {
      if (unavailable) throw new Error("storage blocked");
      records.set(key, value);
    },
    removeItem(key) {
      if (unavailable) throw new Error("storage blocked");
      records.delete(key);
    },
  };
  function load(name) {
    const module = { exports: {} };
    const code = ts.transpileModule(sources[name], {
      compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
    }).outputText;
    const require = (path) => {
      if (path === "@/lib/analysis-crypto") return { analysisUuid: () => webcrypto.randomUUID() };
      if (path === "@/lib/auth") return { auth: { getCurrentUser: () => (username === null ? null : { username }) } };
      if (path === "./browser-recovery-key") return load("browser-recovery-key");
      throw new Error("Unexpected module in pure recovery fixture");
    };
    vm.runInNewContext(code, {
      module,
      exports: module.exports,
      require,
      window: { sessionStorage: storage },
      crypto: webcrypto,
    });
    return module.exports;
  }
  return {
    load,
    records,
    setUser: (name) => {
      username = name;
    },
    blockStorage: () => {
      unavailable = true;
    },
  };
}
const uuid = () => webcrypto.randomUUID();
const body = () => ({ task_id: uuid(), profile: "static", sample_id: uuid() });
const plain = (value) => JSON.parse(JSON.stringify(value));

test("reservation survives reload with exact immutable identity", () => {
  const tab = browser();
  const original = body();
  const value = tab.load("session-reservation").reserveIdentity(original);
  const reload = tab.load("session-reservation");
  assert.deepEqual(plain(reload.pendingReservation()), plain(value));
  assert.equal(reload.reserveIdentity(original).request_id, value.request_id);
  assert.throws(() => reload.reserveIdentity(body()));
  reload.acknowledgeReservation(uuid());
  assert.ok(reload.pendingReservation());
  reload.acknowledgeReservation(value.request_id);
  assert.equal(reload.pendingReservation(), null);
});

test("profile/sample admission fails before storing a reservation", () => {
  const tab = browser();
  const api = tab.load("session-reservation");
  for (const value of [
    { ...body(), task_id: "bad" },
    { ...body(), profile: "windows" },
    { ...body(), sample_id: null },
    { ...body(), profile: "android-fixture" },
  ])
    assert.throws(() => api.reserveIdentity(value));
  assert.equal(tab.records.size, 0);
  assert.equal(api.reserveIdentity({ task_id: uuid(), profile: "android-fixture", sample_id: null }).sample_id, null);
});

test("malformed pending reference is retained, never silently replaced", () => {
  const tab = browser();
  const api = tab.load("session-reservation");
  api.reserveIdentity(body());
  const key = [...tab.records.keys()][0];
  for (const raw of ["{", "null", "x".repeat(2049), JSON.stringify({ ...body(), request_id: uuid(), extra: true })]) {
    tab.records.set(key, raw);
    assert.throws(() => api.reserveIdentity(body()));
    assert.equal(tab.records.get(key), raw);
  }
  api.forgetReservation();
  assert.equal(api.pendingReservation(), null);
});

test("blocked storage or absent identity cannot downgrade to an unjournaled launch", () => {
  for (const mode of ["storage", "identity"]) {
    const tab = browser();
    if (mode === "storage") tab.blockStorage();
    else tab.setUser(null);
    assert.throws(() => tab.load("session-reservation").reserveIdentity(body()));
    assert.throws(() => tab.load("agent-launch-journal").beginLaunchRecord());
    assert.equal(tab.records.size, 0);
  }
});

test("account namespace separates recovery references without storing tokens", () => {
  const tab = browser();
  const api = tab.load("session-reservation");
  const first = api.reserveIdentity(body());
  tab.setUser("other");
  assert.equal(api.pendingReservation(), null);
  const second = api.reserveIdentity(body());
  assert.notEqual(first.request_id, second.request_id);
  tab.setUser("owner");
  assert.equal(api.pendingReservation().request_id, first.request_id);
  assert.ok([...tab.records.keys()].every((key) => !key.includes("Bearer")));
});

test("non-idempotent agent submission remains blocked across every reload phase", () => {
  const tab = browser();
  const api = tab.load("agent-launch-journal");
  const record = api.beginLaunchRecord();
  for (const phase of ["conversation_pending", "turn_pending", "accepted"]) {
    record.phase = phase;
    record.conversation_id = phase === "conversation_pending" ? null : 42;
    api.writeLaunchRecord(record);
    const reload = tab.load("agent-launch-journal");
    assert.equal(reload.readLaunchRecord().phase, phase);
    assert.throws(() => reload.beginLaunchRecord());
  }
  api.forgetLaunchRecord();
  assert.equal(api.readLaunchRecord(), null);
  assert.notEqual(api.beginLaunchRecord().request_id, record.request_id);
});

test("launch journal stores references, not objective/sample/token material", () => {
  const tab = browser();
  tab.load("agent-launch-journal").beginLaunchRecord();
  assert.deepEqual(Object.keys(JSON.parse([...tab.records.values()][0])).sort(), [
    "conversation_id",
    "phase",
    "request_id",
    "saved_at",
    "version",
  ]);
});

test("plan reservation survives reload without changing its exact target", () => {
  const tab = browser();
  const sample = uuid();
  const api = tab.load("plan-reservation");
  const first = api.reservePlan("static", sample);
  const reload = tab.load("plan-reservation");
  assert.deepEqual(plain(reload.pendingPlan()), plain(first));
  assert.equal(reload.reservePlan("static", sample).plan_id, first.plan_id);
  assert.throws(() => reload.reservePlan("static", uuid()));
  assert.throws(() => reload.reservePlan("android-fixture", null));
  reload.acknowledgePlan(uuid());
  assert.ok(reload.pendingPlan());
  reload.acknowledgePlan(first.plan_id);
  assert.equal(reload.pendingPlan(), null);
});

test("plan recovery is account scoped and refuses corrupt local references", () => {
  const tab = browser();
  const api = tab.load("plan-reservation");
  const first = api.reservePlan("android-fixture", null);
  tab.setUser("different-owner");
  assert.equal(api.pendingPlan(), null);
  tab.setUser("owner");
  assert.equal(api.pendingPlan().plan_id, first.plan_id);
  const key = [...tab.records.keys()][0];
  tab.records.set(key, JSON.stringify({ ...first, extra: "not-allowed" }));
  assert.throws(() => api.reservePlan("android-fixture", null));
  assert.ok(tab.records.get(key).includes("not-allowed"));
});

test("plan reservation cannot silently proceed with blocked storage", () => {
  const tab = browser();
  tab.blockStorage();
  assert.throws(() => tab.load("plan-reservation").reservePlan("static", uuid()));
});

// Authored in the build-only window; not executed until BUILD COMPLETE.
test("fixed action identity survives reload and blocks switching uncertain targets", () => {
  const fixture = browser();
  const session = webcrypto.randomUUID();
  const action = fixture.load("action-reservation");
  const first = action.reserveAction(session, "dynamic.launch");
  const reloaded = fixture.load("action-reservation");
  assert.equal(reloaded.reserveAction(session, "dynamic.launch").operationId, first.operationId);
  assert.throws(() => reloaded.reserveAction(webcrypto.randomUUID(), "dynamic.launch"));
  assert.throws(() => reloaded.reserveAction(session, "dynamic.stop"));
  reloaded.acknowledgeAction(webcrypto.randomUUID());
  assert.equal(reloaded.pendingAction().operationId, first.operationId);
  reloaded.acknowledgeAction(first.operationId);
  assert.equal(reloaded.pendingAction(), null);
  assert.throws(() => reloaded.reserveAction(session, "dynamic.text"));
});

test("recipe version and target retain batch identity after reload and acknowledgement", () => {
  const fixture = browser();
  const target = uuid();
  const first = fixture.load("recipe-reservation").reserveRecipe(target, "fixed-observation", 1);
  const reloaded = fixture.load("recipe-reservation");
  assert.equal(reloaded.reserveRecipe(target, "fixed-observation", 1).batchId, first.batchId);
  assert.notEqual(reloaded.reserveRecipe(target, "fixed-observation", 2).batchId, first.batchId);
  assert.notEqual(reloaded.reserveRecipe(uuid(), "fixed-observation", 1).batchId, first.batchId);
  fixture.setUser("another-owner");
  assert.notEqual(reloaded.reserveRecipe(target, "fixed-observation", 1).batchId, first.batchId);
});
