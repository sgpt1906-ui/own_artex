import { analysisUuid } from "@/lib/analysis-crypto";

import { recoveryKey } from "./browser-recovery-key";

const KEY = "artex.analysis.recipe-identities.v1";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const NAME = /^[a-z][a-z0-9_-]{2,63}$/;
type RecipeReference = { sessionId: string; name: string; revision: number; batchId: string };

// Exact version/target references only, never recipe bodies, inputs or secrets.
// Keep acknowledged references too: a reload or repeat click must not turn the
// same displayed recipe invocation into a fresh external action sequence.
export function reserveRecipe(sessionId: string, name: string, revision: number): RecipeReference {
  if (!UUID.test(sessionId) || !NAME.test(name) || !Number.isSafeInteger(revision) || revision < 1)
    throw new Error("Exact recipe version and canonical target identity required.");
  const key = recoveryKey(KEY);
  const raw = window.sessionStorage.getItem(key);
  if (raw !== null && raw.length > 65536)
    throw new Error("Recipe recovery references exceed capacity; no work was sent.");
  const records = (raw === null ? [] : JSON.parse(raw)) as RecipeReference[];
  if (!Array.isArray(records) || records.length > 128)
    throw new Error("Invalid recipe recovery references; reconcile existing batches.");
  const seen = new Set<string>();
  const batches = new Set<string>();
  for (const record of records) {
    if (
      !record ||
      typeof record !== "object" ||
      Object.keys(record).sort().join(",") !== "batchId,name,revision,sessionId" ||
      typeof record.sessionId !== "string" ||
      !UUID.test(record.sessionId) ||
      typeof record.batchId !== "string" ||
      !UUID.test(record.batchId) ||
      typeof record.name !== "string" ||
      !NAME.test(record.name) ||
      !Number.isSafeInteger(record.revision) ||
      record.revision < 1
    )
      throw new Error("Invalid recipe recovery reference; no new invocation identity was created.");
    const identity = `${record.sessionId}:${record.name}:${record.revision}`;
    if (seen.has(identity) || batches.has(record.batchId)) throw new Error("Conflicting recipe recovery references.");
    seen.add(identity);
    batches.add(record.batchId);
  }
  const previous = records.find(
    (record) => record.sessionId === sessionId && record.name === name && record.revision === revision,
  );
  if (previous) return previous;
  if (records.length >= 128)
    throw new Error("Recipe identity capacity reached; reconcile existing work before a new invocation.");
  const value = { sessionId, name, revision, batchId: analysisUuid() };
  window.sessionStorage.setItem(key, JSON.stringify([...records, value]));
  return value;
}
