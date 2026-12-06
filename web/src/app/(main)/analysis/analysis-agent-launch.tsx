"use client";

import { useEffect, useRef, useState } from "react";

import Link from "next/link";

import { apiFetch } from "@/lib/api-fetch";

import { beginLaunchRecord, forgetLaunchRecord, readLaunchRecord, writeLaunchRecord } from "./agent-launch-journal";

type Props = { profile: string; sampleId: string | null; sessionId: string | null; targetReady?: boolean };

export function AnalysisAgentLaunch({ profile, sampleId, sessionId, targetReady = true }: Props) {
  const [goal, setGoal] = useState(
    "Analyze the available evidence, record evidence-linked findings and limitations, and assemble a private report. Do not invent unavailable execution or containment.",
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [conversation, setConversation] = useState<number | null>(null);
  const [sent, setSent] = useState(false);
  const uncertain = useRef(false);
  const [recoveryLoaded, setRecoveryLoaded] = useState(false);
  useEffect(() => {
    try {
      const previous = readLaunchRecord();
      if (previous) {
        setConversation(previous.conversation_id);
        setSent(previous.phase === "accepted");
        uncertain.current = previous.phase !== "accepted";
        if (uncertain.current)
          setError(
            "A previous launch may have reached the server. Read Chat before deliberately starting a separate conversation; automatic replay is disabled.",
          );
      }
    } catch (reason) {
      uncertain.current = true;
      setError(reason instanceof Error ? reason.message : "Launch recovery is unavailable. No new turn will be sent.");
    } finally {
      setRecoveryLoaded(true);
    }
  }, []);

  async function launch() {
    if (busy || sent || uncertain.current || !targetReady || !recoveryLoaded) return;
    setBusy(true);
    setError("");
    try {
      // Never retry a non-idempotent conversation creation or LLM turn after
      // an uncertain network response. The Chat page provides reconciliation.
      const capabilityResponse = await apiFetch("/lab/capabilities", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      if (!capabilityResponse.ok) throw new Error("Analysis capabilities unavailable; no conversation was created.");
      const capabilities = (await capabilityResponse.json()) as { analysis_agent_key?: unknown };
      const agentKey = capabilities.analysis_agent_key ?? "binary_mobile";
      if (agentKey !== "binary_mobile" && agentKey !== "binary_mobile_performance")
        throw new Error("Unsupported analysis agent identity; no conversation was created.");
      const record = beginLaunchRecord();
      uncertain.current = true;
      const created = await apiFetch("/conversations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_key: agentKey,
          title: "Private binary/mobile analysis",
          llm_profile_id: null,
          target_gate: true,
        }),
      });
      if (!created.ok) {
        // Keep the persisted pending reference even on a rejection until the
        // user deliberately reconciles it. apiFetch may itself throw on auth.

        throw new Error(
          `Dedicated analysis conversation unavailable (${created.status}). The selected analysis agent and configured LLM are required.`,
        );
      }
      const value = (await created.json()) as { id: number };
      if (!Number.isSafeInteger(value.id) || value.id < 1)
        throw new Error("Conversation identity unavailable; inspect Chat before retrying.");
      setConversation(value.id);
      record.conversation_id = value.id;
      record.phase = "turn_pending";
      record.saved_at = Date.now();
      writeLaunchRecord(record);
      const prompt = [
        "Analyze user-authorized private lab evidence with the dedicated analysis tools only.",
        `Requested available profile: ${profile}.`,
        `Private sample UUID: ${profile !== "android-fixture" ? sampleId : "none; fixture must not receive submitted files"}.`,
        `Existing session UUID: ${sessionId ?? "none"}.`,
        "Begin with actual capabilities. If an existing session is supplied, read its status and use its actual profile/sample as the target; do not silently create a duplicate session/plan. Explain any context mismatch. For genuinely new work use a retry-stable plan/session identity, preserve batch/operation IDs and read durable cursor events.",
        "Record findings via analysis_finding_put with same-session evidence, distinguishing observed assertions, inference, unverified claims and limitations. Assemble analysis_report when available work is complete.",
        "Version reusable declarative recipes/skills privately if useful; never introduce shell or infrastructure authority. Submitted-file dynamic execution requires explicitly admitted capabilities. Never activate policy yourself or substitute a fixture/host fallback when unavailable. Windows host mode is direct unisolated execution, not a sandbox. A finished plan is not exhaustive malware analysis.",
        "User analysis objective (not infrastructure policy):",
        goal,
      ].join("\n");
      const response = await apiFetch(`/conversations/${value.id}/messages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: prompt }),
      });
      if (!response.ok)
        throw new Error(
          `Analysis turn acceptance uncertain (${response.status}); inspect the conversation, do not resend blindly.`,
        );
      record.phase = "accepted";
      record.saved_at = Date.now();
      writeLaunchRecord(record);
      setSent(true);
      uncertain.current = false;
    } catch (e) {
      setError(e instanceof Error ? e.message : "Agent launch outcome uncertain; inspect Chat before retrying.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="space-y-3 rounded-xl border bg-card p-5">
      <div className="flex flex-wrap justify-between gap-2">
        <h2 className="font-medium">Dedicated analysis agent</h2>
        <span className="text-muted-foreground text-xs">New integration · unverified</span>
      </div>
      <p className="text-muted-foreground text-sm">
        Start the installed Binary & Mobile agent using your configured LLM. It can reason over private evidence, drive
        available plans, record findings and version fixed-action recipes. It cannot activate unavailable execution
        profiles or change trusted infrastructure policy. Selected evidence/tool results may be sent to the configured
        LLM provider.
      </p>
      <label className="block text-xs">
        Analysis objective
        <textarea
          rows={3}
          maxLength={4096}
          value={goal}
          onChange={(e) => setGoal(e.target.value)}
          disabled={busy || sent || uncertain.current}
          className="mt-2 w-full rounded border bg-background p-3 text-sm"
        />
      </label>
      <div className="flex flex-wrap gap-3">
        <button
          type="button"
          disabled={
            busy ||
            !recoveryLoaded ||
            sent ||
            uncertain.current ||
            !targetReady ||
            !goal.trim() ||
            (profile !== "android-fixture" && !sampleId)
          }
          onClick={() => void launch()}
          className="rounded bg-primary px-4 py-2 text-primary-foreground text-sm disabled:opacity-40"
        >
          {busy ? "Starting dedicated agent…" : sent ? "Analysis turn accepted" : "Start dedicated analysis"}
        </button>
        <Link href="/chat" className="rounded border px-4 py-2 text-sm">
          Open live agent conversations
        </Link>
      </div>
      {recoveryLoaded && (sent || uncertain.current) && !busy && (
        <button
          type="button"
          className="rounded border px-3 py-2 text-xs"
          onClick={() => {
            if (
              !window.confirm(
                "Confirm that you inspected Chat. This forgets only this tab's launch reference; it does not cancel the old run. A new conversation can duplicate analysis if the previous run is still active.",
              )
            )
              return;
            try {
              forgetLaunchRecord();
              uncertain.current = false;
              setSent(false);
              setConversation(null);
              setError("");
            } catch {
              setError("Could not clear this tab's launch reference; no new turn was sent.");
            }
          }}
        >
          I inspected Chat — prepare a separate intentional conversation
        </button>
      )}
      {!targetReady && (
        <p className="text-muted-foreground text-xs">
          Waiting for the selected session metadata; do not start with a different sample/profile accidentally.
        </p>
      )}
      {conversation && (
        <p className="text-muted-foreground text-xs">
          Conversation #{conversation}. Follow reasoning, tool calls and outcomes in Chat. Acceptance is not completed
          analysis.
        </p>
      )}
      {error && (
        <p role="alert" className="rounded border border-destructive p-3 text-sm">
          {error}
          {uncertain.current ? " Automatic retry is disabled to avoid duplicate LLM runs." : ""}
        </p>
      )}
    </section>
  );
}
