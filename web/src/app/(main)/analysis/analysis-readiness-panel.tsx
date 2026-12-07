"use client";

import { useEffect, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

type Readiness = {
  observed_at: number;
  source: string;
  full_project_ready: boolean;
  paths: { id: string; scope: string; state: string; notes: string }[];
  blockers: { id: string; owner: string; detail: string }[];
  scope: string;
};

export function AnalysisReadinessPanel() {
  const [value, setValue] = useState<Readiness | null>(null);
  const [error, setError] = useState("");
  const [receivedAt, setReceivedAt] = useState<number | null>(null);
  useEffect(() => {
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const response = await apiFetch("/lab/capabilities", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
          signal: abort.signal,
        });
        if (!response.ok) throw new Error(`Capability observation unavailable (${response.status}).`);
        const result = (await response.json()) as { readiness?: Readiness };
        if (!result.readiness || !Array.isArray(result.readiness.paths) || !Array.isArray(result.readiness.blockers))
          throw new Error("Controller does not provide the capability explanation schema yet.");
        if (!abort.signal.aborted) {
          setValue(result.readiness);
          setReceivedAt(Date.now());
          setError("");
        }
      } catch (reason) {
        if (!abort.signal.aborted)
          setError(reason instanceof Error ? reason.message : "Capability observation failed.");
      } finally {
        if (!abort.signal.aborted) timer = setTimeout(poll, 15000);
      }
    }
    void poll();
    return () => {
      abort.abort();
      clearTimeout(timer);
    };
  }, []);
  return (
    <details className="rounded-xl border bg-card p-5">
      <summary className="cursor-pointer font-medium">Capabilities, missing prerequisites & scope</summary>
      <p className="mt-3 text-muted-foreground text-sm">
        Configuration and host heartbeats are not successful analysis, containment or public TLS proof. This page cannot
        activate a disabled execution profile or repair account/certificate policy.
      </p>
      {error && (
        <p role="alert" className="mt-3 rounded border border-amber-500/60 p-3 text-sm">
          {error} Any observation below is stale; no readiness is implied.
        </p>
      )}
      {!value && !error && (
        <p className="mt-3 text-muted-foreground text-sm">Waiting for an authenticated controller observation…</p>
      )}
      {value && (
        <>
          <p className="mt-3 text-muted-foreground text-xs">
            Last received: {receivedAt ? new Date(receivedAt).toLocaleTimeString() : "unknown"}. Source: {value.source}.
          </p>
          <div className="mt-3 grid gap-2 md:grid-cols-2">
            {value.paths.map((path) => (
              <article key={path.id} className="rounded border p-3 text-xs">
                <strong>{path.id}</strong>
                <span className="ml-2 font-mono">{path.state}</span>
                <p className="mt-1">{path.scope}</p>
                <p className="mt-1 text-muted-foreground">{path.notes}</p>
              </article>
            ))}
          </div>
          <h3 className="mt-4 font-medium text-sm">Remaining trusted-operator / runtime work</h3>
          <ul className="mt-2 space-y-2 text-xs">
            {value.blockers.map((blocker) => (
              <li key={blocker.id} className="rounded border p-3">
                <strong>{blocker.id}</strong> · {blocker.owner}
                <p className="mt-1 text-muted-foreground">{blocker.detail}</p>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-muted-foreground text-xs">{value.scope}</p>
        </>
      )}
    </details>
  );
}
