import { analysisUuid } from "@/lib/analysis-crypto";

import { recoveryKey } from "./browser-recovery-key";

const KEY = "artex.analysis.pending-plan.v1";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export type PendingPlan = {
  plan_id: string;
  profile: "static" | "android-fixture" | "android-offline" | "android-network" | "windows-host";
  sample_id: string | null;
};

export function pendingPlan(): PendingPlan | null {
  const raw = window.sessionStorage.getItem(recoveryKey(KEY));
  if (raw === null) return null;
  if (raw.length > 2048) throw new Error("Invalid plan recovery reference. Reconcile existing plans before new work.");
  const value = JSON.parse(raw) as PendingPlan;
  if (
    !value ||
    typeof value !== "object" ||
    Object.keys(value).sort().join(",") !== "plan_id,profile,sample_id" ||
    typeof value.plan_id !== "string" ||
    !UUID.test(value.plan_id) ||
    !["static", "android-fixture", "android-offline", "android-network", "windows-host"].includes(value.profile) ||
    (value.profile !== "android-fixture"
      ? typeof value.sample_id !== "string" || !UUID.test(value.sample_id)
      : value.sample_id !== null)
  )
    throw new Error("Invalid plan recovery reference; an uncertain request must not be silently replaced.");
  return value;
}

export function reservePlan(profile: string, sample: string | null): PendingPlan {
  if (
    !["static", "android-fixture", "android-offline", "android-network", "windows-host"].includes(profile) ||
    (profile !== "android-fixture" ? typeof sample !== "string" || !UUID.test(sample) : sample !== null)
  )
    throw new Error("A supported profile and its appropriate sample identity are required.");
  const previous = pendingPlan();
  if (previous) {
    if (previous.profile !== profile || previous.sample_id !== sample)
      throw new Error("Another plan reservation is pending. Recover its exact identity before changing targets.");
    return previous;
  }
  const value: PendingPlan = { plan_id: analysisUuid(), profile: profile as PendingPlan["profile"], sample_id: sample };
  window.sessionStorage.setItem(recoveryKey(KEY), JSON.stringify(value));
  return value;
}

export function acknowledgePlan(planId: string): void {
  if (pendingPlan()?.plan_id === planId) window.sessionStorage.removeItem(recoveryKey(KEY));
}
