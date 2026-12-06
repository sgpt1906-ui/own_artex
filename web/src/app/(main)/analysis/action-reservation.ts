import { analysisUuid } from "@/lib/analysis-crypto";

import { recoveryKey } from "./browser-recovery-key";

const KEY = "artex.analysis.pending-fixed-action.v1";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const METHODS = new Set([
  "fixture.prepare",
  "fixture.launch",
  "fixture.observe",
  "fixture.advance",
  "fixture.screen",
  "fixture.logs",
  "fixture.reset",
  "fixture.stop",
  "dynamic.prepare",
  "dynamic.launch",
  "dynamic.observe",
  "dynamic.screen",
  "dynamic.logs",
  "dynamic.stop",
]);

// Fixed empty-argument actions only. No credentials, input text, file contents or
// assertions of server acceptance are persisted. The controller owns deduplication.
export type PendingAction = { sessionId: string; operationId: string; method: string };

export function pendingAction(): PendingAction | null {
  const raw = window.sessionStorage.getItem(recoveryKey(KEY));
  if (raw === null) return null;
  if (raw.length > 2048) throw new Error("Invalid action recovery reference; reconcile existing operations first.");
  const value = JSON.parse(raw) as PendingAction;
  if (
    !value ||
    typeof value !== "object" ||
    Object.keys(value).sort().join(",") !== "method,operationId,sessionId" ||
    typeof value.sessionId !== "string" ||
    !UUID.test(value.sessionId) ||
    typeof value.operationId !== "string" ||
    !UUID.test(value.operationId) ||
    !METHODS.has(value.method)
  )
    throw new Error("Invalid action recovery reference; do not silently replace uncertain work.");
  return value;
}

export function reserveAction(sessionId: string, method: string): PendingAction {
  if (!UUID.test(sessionId) || !METHODS.has(method))
    throw new Error("Fixed action and canonical session identity required.");
  const previous = pendingAction();
  if (previous) {
    if (previous.sessionId !== sessionId || previous.method !== method)
      throw new Error("Another action acknowledgement is pending. Reconcile its exact session and operation first.");
    return previous;
  }
  const value = { sessionId, operationId: analysisUuid(), method };
  // A storage failure prevents network ingress, rather than degrading to a new
  // action ID that would be lost on reload or session selection changes.
  window.sessionStorage.setItem(recoveryKey(KEY), JSON.stringify(value));
  return value;
}

export function acknowledgeAction(operationId: string): void {
  if (pendingAction()?.operationId === operationId) window.sessionStorage.removeItem(recoveryKey(KEY));
}
