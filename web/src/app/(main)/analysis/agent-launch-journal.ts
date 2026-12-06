import { analysisUuid } from "@/lib/analysis-crypto";

import { recoveryKey } from "./browser-recovery-key";

// Same-tab recovery of non-idempotent conversation/LLM submissions. Never
// stores objective text, sample bytes, tokens or server acceptance guesses.
const KEY = "artex.analysis.agent-launch.v1";
export type LaunchRecord = {
  version: 1;
  request_id: string;
  phase: "conversation_pending" | "turn_pending" | "accepted";
  conversation_id: number | null;
  saved_at: number;
};

export function readLaunchRecord(): LaunchRecord | null {
  const raw = window.sessionStorage.getItem(recoveryKey(KEY));
  if (raw === null) return null;
  if (raw.length > 2048) throw new Error("Invalid local launch reference; reconcile Chat before starting another run.");
  const value = JSON.parse(raw) as LaunchRecord;
  if (
    !value ||
    value.version !== 1 ||
    typeof value.request_id !== "string" ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value.request_id) ||
    !["conversation_pending", "turn_pending", "accepted"].includes(value.phase) ||
    (value.conversation_id !== null && (!Number.isSafeInteger(value.conversation_id) || value.conversation_id < 1)) ||
    !Number.isSafeInteger(value.saved_at) ||
    value.saved_at < 0
  )
    throw new Error("Invalid local launch reference; do not silently retry an uncertain non-idempotent request.");
  return value;
}

export function writeLaunchRecord(value: LaunchRecord): void {
  window.sessionStorage.setItem(recoveryKey(KEY), JSON.stringify(value));
}

export function beginLaunchRecord(): LaunchRecord {
  if (readLaunchRecord())
    throw new Error(
      "A previous launch reference exists. Reconcile it in Chat before intentionally preparing another conversation.",
    );
  const value: LaunchRecord = {
    version: 1,
    request_id: analysisUuid(),
    phase: "conversation_pending",
    conversation_id: null,
    saved_at: Date.now(),
  };
  writeLaunchRecord(value);
  return value;
}

export function forgetLaunchRecord(): void {
  // Explicit human action only. This does not cancel or prove absence of a
  // prior conversation/turn, and must never be called as an automatic retry.
  window.sessionStorage.removeItem(recoveryKey(KEY));
}
