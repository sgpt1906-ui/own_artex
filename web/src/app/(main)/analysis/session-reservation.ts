import { analysisUuid } from "@/lib/analysis-crypto";

import { recoveryKey } from "./browser-recovery-key";

// Browser recovery references only: no file bytes, objectives, credentials or
// claims of acceptance. The controller owns immutable identity/conflict checks.
const KEY = "artex.analysis.pending-session.v1";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export type Reservation = {
  request_id: string;
  task_id: string;
  profile: "static" | "android-fixture" | "android-offline" | "android-network" | "windows-host";
  sample_id: string | null;
};

export function pendingReservation(): Reservation | null {
  const raw = window.sessionStorage.getItem(recoveryKey(KEY));
  if (raw === null) return null;
  if (raw.length > 2048)
    throw new Error("Local reservation reference is invalid; recover the existing session before creating new work.");
  const value = JSON.parse(raw) as Reservation;
  if (
    !value ||
    typeof value !== "object" ||
    Object.keys(value).sort().join(",") !== "profile,request_id,sample_id,task_id" ||
    !UUID.test(value.request_id) ||
    !UUID.test(value.task_id) ||
    !["static", "android-fixture", "android-offline", "android-network", "windows-host"].includes(value.profile) ||
    (value.profile !== "android-fixture"
      ? typeof value.sample_id !== "string" || !UUID.test(value.sample_id)
      : value.sample_id !== null)
  )
    throw new Error("Local reservation reference is invalid; do not silently replace an uncertain request.");
  return value;
}

export function reserveIdentity(body: Omit<Reservation, "request_id">): Reservation {
  if (
    !UUID.test(body.task_id) ||
    !["static", "android-fixture", "android-offline", "android-network", "windows-host"].includes(body.profile) ||
    (body.profile !== "android-fixture"
      ? typeof body.sample_id !== "string" || !UUID.test(body.sample_id)
      : body.sample_id !== null)
  )
    throw new Error(
      "A canonical task UUID and the profile-appropriate sample identity are required before reservation.",
    );
  const previous = pendingReservation();
  if (previous) {
    if (previous.task_id !== body.task_id || previous.profile !== body.profile || previous.sample_id !== body.sample_id)
      throw new Error(
        "A different session reservation is pending. Reconcile its exact identity before starting new work.",
      );
    return previous;
  }
  const value: Reservation = { request_id: analysisUuid(), ...body };
  // Fail before network ingress if a durable same-tab recovery reference cannot
  // be written. Never silently downgrade to a fresh ID on retry/reload.
  window.sessionStorage.setItem(recoveryKey(KEY), JSON.stringify(value));
  return value;
}

export function acknowledgeReservation(requestId: string): void {
  const previous = pendingReservation();
  if (previous?.request_id === requestId) window.sessionStorage.removeItem(recoveryKey(KEY));
}

export function forgetReservation(): void {
  // Explicit user reconciliation only; this does not cancel or prove absence
  // of the corresponding server-side session.
  window.sessionStorage.removeItem(recoveryKey(KEY));
}
