"use client";

import { useEffect, useRef, useState } from "react";

import { analysisDigest, analysisUuid } from "@/lib/analysis-crypto";
import { apiFetch } from "@/lib/api-fetch";

import { acknowledgeAction, type PendingAction, pendingAction, reserveAction } from "./action-reservation";
import { AnalysisAgentLaunch } from "./analysis-agent-launch";
import { AnalysisArtifactBrowser } from "./analysis-artifact-browser";
import { AnalysisReadinessPanel } from "./analysis-readiness-panel";
import { AnalysisResultsPanel } from "./analysis-results-panel";
import { AnalysisSessionRecovery } from "./analysis-session-recovery";
import { AnalysisWorkbench } from "./analysis-workbench";
import { assertPrivatePngPreview } from "./evidence-image";
import { LiveEvidenceLog } from "./live-evidence-log";
import { LiveEvidenceScreen } from "./live-evidence-screen";
import {
  acknowledgeReservation,
  forgetReservation,
  pendingReservation,
  type Reservation,
  reserveIdentity,
} from "./session-reservation";

type Session = {
  session_id: string;
  task_id: string;
  sample_id: string | null;
  profile: string;
  state: string;
  revision: number;
};
type Event = { sequence: number; kind: string; body: unknown; created: number };
type Durability = { local_sequence: number; remote_sequence: number; evidence_at_risk: boolean };
const actions = ["prepare", "launch", "observe", "advance", "screen", "logs", "reset", "stop"];

async function request<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(`/lab/${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!response.ok) throw new Error(`Analysis request unavailable (${response.status}). No execution is implied.`);
  return response.json() as Promise<T>;
}

function EvidenceAttachment({ sessionId, body }: { sessionId: string; body: unknown }) {
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  useEffect(
    () => () => {
      if (url) URL.revokeObjectURL(url);
    },
    [url],
  );
  if (!body || typeof body !== "object") return null;
  const metadata = body as { blob_id?: unknown; kind?: unknown; length?: unknown; sha256?: unknown };
  if (
    typeof metadata.blob_id !== "string" ||
    typeof metadata.length !== "number" ||
    !Number.isSafeInteger(metadata.length) ||
    metadata.length > 32 * 1024 * 1024 ||
    metadata.length < 0 ||
    typeof metadata.sha256 !== "string"
  )
    return null;
  const blobId = metadata.blob_id;
  const length = metadata.length;
  async function load() {
    setLoading(true);
    setError("");
    try {
      const parts: Uint8Array<ArrayBuffer>[] = [];
      let offset = 0;
      while (offset < length) {
        const chunk = await request<{
          blob_id: string;
          sha256: string;
          base64: string;
          offset: number;
          length: number;
        }>(`sessions/${sessionId}/evidence`, { blob_id: blobId, offset });
        const binary = atob(chunk.base64);
        if (
          chunk.blob_id !== blobId ||
          chunk.sha256 !== metadata.sha256 ||
          chunk.offset !== offset ||
          chunk.length !== length ||
          binary.length === 0 ||
          binary.length > 256 * 1024 ||
          offset + binary.length > length
        )
          throw new Error("Evidence transfer integrity failure");
        parts.push(Uint8Array.from(binary, (value) => value.charCodeAt(0)));
        offset += binary.length;
      }
      const blob = new Blob(parts, { type: metadata.kind === "screenshot" ? "image/png" : "application/octet-stream" });
      const bytes = await blob.arrayBuffer();
      if (metadata.kind === "screenshot") assertPrivatePngPreview(bytes);
      const hash = await analysisDigest(bytes);
      if (hash !== metadata.sha256) throw new Error("Evidence hash mismatch");
      setUrl(URL.createObjectURL(blob));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Evidence unavailable");
    } finally {
      setLoading(false);
    }
  }
  return (
    <div className="mt-3 space-y-2">
      {!url && (
        <button
          type="button"
          disabled={loading}
          className="rounded border px-3 py-1 text-xs"
          onClick={() => void load()}
        >
          {loading ? "Loading private evidence…" : "Load hash-checked evidence"}
        </button>
      )}
      {error && <p className="text-destructive text-xs">{error}</p>}
      {url && (
        <>
          <a
            className="text-xs underline"
            href={url}
            download={`${blobId}${metadata.kind === "screenshot" ? ".png" : ".bin"}`}
          >
            Download private evidence
          </a>
          {metadata.kind === "screenshot" && (
            // biome-ignore lint/performance/noImgElement: Private verified blob remains in the browser, never an image optimizer.
            <img className="max-h-96 max-w-full rounded border" src={url} alt="Untrusted lab screenshot evidence" />
          )}
        </>
      )}
    </div>
  );
}

export default function AnalysisPage() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [events, setEvents] = useState<Event[]>([]);
  const [durability, setDurability] = useState<Durability | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [task, setTask] = useState("");
  const [reservationRecovery, setReservationRecovery] = useState(false);
  const [sample, setSample] = useState<string | null>(null);
  const [profile, setProfile] = useState("static");
  const [operation, setOperation] = useState<string | null>(null);
  const [uncertainAction, setUncertainAction] = useState<PendingAction | null>(null);
  const [operationOutcome, setOperationOutcome] = useState("");
  const pendingMacro = useRef(new Map<string, string>());
  const cursor = useRef(0);
  const activeSelection = useRef(selected);
  activeSelection.current = selected;
  const session = sessions.find((row) => row.session_id === selected);
  useEffect(() => {
    try {
      setUncertainAction(pendingAction());
      const pending = pendingReservation();
      setTask(pending?.task_id ?? analysisUuid());
      if (pending) {
        setProfile(pending.profile);
        setSample(pending.sample_id);
        setReservationRecovery(true);
      }
    } catch (reason) {
      setReservationRecovery(true);
      setError(reason instanceof Error ? reason.message : "Browser recovery storage unavailable; no request sent.");
    }
  }, []);

  useEffect(() => {
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const value = await request<{ sessions: Session[] }>("sessions/list", { task_id: null }, abort.signal);
        const selectedId = activeSelection.current;
        if (selectedId && !value.sessions.some((row) => row.session_id === selectedId)) {
          const recovered = await request<Session>(`sessions/${selectedId}/status`, {}, abort.signal);
          if (recovered.session_id !== selectedId) throw new Error("Recovered session identity mismatch.");
          value.sessions.push(recovered);
        }
        if (!abort.signal.aborted) setSessions(value.sessions);
      } catch (e) {
        if (!abort.signal.aborted) setError(e instanceof Error ? e.message : "Controller unavailable");
      }
      if (!abort.signal.aborted) timer = setTimeout(poll, 4000);
    };
    void poll();
    return () => {
      abort.abort();
      clearTimeout(timer);
    };
  }, []);

  useEffect(() => {
    cursor.current = 0;
    setEvents([]);
    setDurability(null);
    setOperation(null);
    setOperationOutcome("");
    if (!selected) return;
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      let caughtUp = true;
      try {
        const value = await request<{ events: Event[]; cursor: number; has_more: boolean; durability: Durability }>(
          `sessions/${selected}/events`,
          { after: cursor.current },
          abort.signal,
        );
        if (!abort.signal.aborted) {
          setEvents((previous) => [...previous, ...value.events].slice(-500));
          cursor.current = value.cursor;
          caughtUp = !value.has_more;
          setDurability(value.durability);
        }
      } catch (e) {
        if (!abort.signal.aborted) setError(e instanceof Error ? e.message : "Event stream unavailable");
      }
      if (!abort.signal.aborted) timer = setTimeout(poll, caughtUp ? 2000 : 150);
    };
    void poll();
    return () => {
      abort.abort();
      clearTimeout(timer);
    };
  }, [selected]);

  async function perform(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    try {
      await action();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Operation failed; outcome may be ambiguous");
    } finally {
      setBusy(false);
    }
  }

  async function reserveSession(recover = false) {
    let body: Reservation;
    if (recover) {
      const previous = pendingReservation();
      if (!previous) throw new Error("No pending same-tab reservation is available; browse existing sessions instead.");
      body = previous;
    } else {
      if (!["static", "android-fixture", "android-offline", "android-network", "windows-host"].includes(profile))
        throw new Error("Unsupported session profile.");
      body = reserveIdentity({
        task_id: task,
        profile: profile as Reservation["profile"],
        sample_id: profile !== "android-fixture" ? sample : null,
      });
    }
    setReservationRecovery(true);
    const value = await request<Session & { request_id: string }>("sessions/reserve", body);
    if (value.request_id !== body.request_id)
      throw new Error("Session reservation acknowledgement mismatch; reconcile the existing request.");
    setSessions((old) => [value, ...old.filter((row) => row.session_id !== value.session_id)]);
    setSelected(value.session_id);
    acknowledgeReservation(body.request_id);
    setReservationRecovery(false);
  }

  return (
    <main className="mx-auto flex w-full max-w-7xl flex-col gap-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-muted-foreground text-xs uppercase tracking-widest">Private analysis workspace</p>
          <h1 className="font-semibold text-3xl">Binary & mobile lab</h1>
        </div>
        <span className="rounded-full border px-3 py-1 text-xs">
          Experimental · execution requires trusted admission
        </span>
      </header>
      <p className="max-w-3xl text-muted-foreground text-sm">
        Static sessions inspect submitted bytes without executing them. Submitted APK and EXE execution requires
        separately admitted workers: offline Android or an explicitly unisolated Windows host. The harmless fixture
        remains a separate profile. This panel does not establish worker readiness or malware containment.
      </p>
      {error && (
        <div role="alert" className="rounded-lg border border-destructive p-4 text-sm">
          {error}
        </div>
      )}
      <section className="grid gap-4 rounded-xl border bg-card p-5 md:grid-cols-4">
        <label className="text-sm">
          Task UUID
          <input
            className="mt-2 w-full rounded border bg-background p-2"
            value={task}
            onChange={(e) => setTask(e.target.value)}
            placeholder="Opaque task identity"
          />
        </label>
        <label className="text-sm">
          Profile
          <select
            className="mt-2 w-full rounded border bg-background p-2"
            value={profile}
            onChange={(e) => setProfile(e.target.value)}
          >
            <option value="static">Static triage</option>
            <option value="android-fixture">Harmless Android fixture</option>
            <option value="android-offline">Submitted APK · offline emulator · policy required</option>
            <option value="android-network">Submitted APK · network-enabled emulator · policy required</option>
            <option value="windows-host">Submitted EXE · unisolated Windows host · policy required</option>
          </select>
        </label>
        <label className="text-sm">
          Private sample
          <input
            className="mt-2 w-full text-xs"
            type="file"
            disabled={busy || profile === "android-fixture"}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              setSample(null);
              void perform(async () => {
                const response = await apiFetch("/lab/samples/upload", {
                  method: "PUT",
                  body: file,
                  headers: { "Content-Type": "application/octet-stream" },
                });
                if (!response.ok) throw new Error(`Upload failed (${response.status}); no analysis started`);
                const value = (await response.json()) as { sample_id: string };
                setSample(value.sample_id);
              });
            }}
          />
          <span className="mt-2 block truncate text-muted-foreground text-xs">
            {sample ? `Imported: ${sample}` : "No sample imported"}
          </span>
        </label>
        <button
          type="button"
          className="self-center rounded-lg bg-primary px-4 py-2 text-primary-foreground text-sm disabled:opacity-40"
          disabled={busy || !task || (profile !== "android-fixture" && !sample)}
          onClick={() =>
            void perform(async () => {
              await reserveSession();
            })
          }
        >
          Create session
        </button>
      </section>
      {reservationRecovery && (
        <section className="rounded-xl border border-amber-500/60 p-4 text-sm">
          <p>
            A same-tab session reservation may have been accepted. Reconcile its exact saved request rather than
            creating duplicate work. A browser reference is not an acceptance or durability receipt.
          </p>
          <div className="mt-3 flex flex-wrap gap-3">
            <button
              type="button"
              disabled={busy}
              className="rounded border px-3 py-2 text-xs"
              onClick={() => void perform(() => reserveSession(true))}
            >
              Reconcile exact pending reservation
            </button>
            <button
              type="button"
              disabled={busy}
              className="rounded border px-3 py-2 text-xs"
              onClick={() => {
                if (
                  !window.confirm(
                    "Confirm that you inspected existing sessions. Forgetting this local reference does not cancel a session and can permit duplicate work. Prefer exact reconciliation first.",
                  )
                )
                  return;
                void perform(async () => {
                  forgetReservation();
                  setReservationRecovery(false);
                  setTask(analysisUuid());
                });
              }}
            >
              I inspected sessions — forget only this local reference
            </button>
          </div>
        </section>
      )}
      <AnalysisReadinessPanel />
      <AnalysisSessionRecovery onSelectSession={setSelected} />
      <AnalysisAgentLaunch
        profile={selected && session ? session.profile : profile}
        sampleId={selected && session ? session.sample_id : sample}
        sessionId={selected}
        targetReady={!selected || Boolean(session)}
      />
      <AnalysisWorkbench profile={profile} sampleId={sample} sessionId={selected} onSelectSession={setSelected} />
      <div className="grid min-h-96 gap-5 lg:grid-cols-[300px_1fr]">
        <aside className="rounded-xl border bg-card p-3">
          <h2 className="p-2 font-medium text-sm">Sessions</h2>
          {sessions.length === 0 && (
            <p className="p-2 text-muted-foreground text-sm">No sessions, or integration not configured.</p>
          )}
          {sessions.map((row) => (
            <button
              type="button"
              key={row.session_id}
              onClick={() => setSelected(row.session_id)}
              className={`my-1 w-full rounded-lg border p-3 text-left ${selected === row.session_id ? "border-primary bg-muted" : "border-transparent"}`}
            >
              <span className="flex justify-between text-sm">
                <strong>{row.profile}</strong>
                <span>{row.state}</span>
              </span>
              <span className="mt-2 block truncate font-mono text-muted-foreground text-xs">{row.session_id}</span>
            </button>
          ))}
        </aside>
        <section className="flex min-w-0 flex-col gap-4 rounded-xl border bg-card p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-medium">{session ? `${session.profile} · ${session.state}` : "Select a session"}</h2>
            {session && !["finished", "cancelled", "failed", "lost"].includes(session.state) && (
              <button
                type="button"
                disabled={busy}
                className="rounded border px-3 py-1 text-sm"
                onClick={() =>
                  void perform(async () => {
                    const value = await request<Session>(`sessions/${session.session_id}/transition`, {
                      state: "cancelled",
                      revision: session.revision,
                    });
                    setSessions((old) => old.map((row) => (row.session_id === value.session_id ? value : row)));
                  })
                }
              >
                Cancel session
              </button>
            )}
          </div>
          {durability && (
            <p
              className={`rounded border p-3 text-xs ${durability.evidence_at_risk ? "border-amber-500/60" : "border-emerald-500/60"}`}
            >
              Local sequence {durability.local_sequence} · remotely committed {durability.remote_sequence} ·{" "}
              {durability.evidence_at_risk
                ? "Recent evidence is not yet remotely durable"
                : "Indexed evidence remotely committed"}
            </p>
          )}
          <LiveEvidenceScreen sessionId={selected} events={events} />
          <LiveEvidenceLog sessionId={selected} events={events} />
          {session && ["android-offline", "android-network", "windows-host"].includes(session.profile) && (
            <p className="rounded border border-amber-500/60 p-3 text-xs">
              {session.profile === "windows-host"
                ? "Direct Windows-host execution is NOT malware isolation. A filtered token and disposable runner do not prevent same-account host tampering."
                : "Submitted APK execution requires an offline namespace worker. Policy admission is not proof of successful provisioning or containment."}{" "}
              Use a plan for the fixed prepare → launch → observe → screen → logs → stop sequence.
            </p>
          )}
          <AnalysisResultsPanel sessionId={selected} profile={session?.profile} />
          <AnalysisArtifactBrowser sessionId={selected} />
          {session?.profile === "android-fixture" && (
            <div className="space-y-2">
              <p className="text-muted-foreground text-xs">
                A private fixture worker is required. Allocation remains disabled unless a separately reviewed host
                allocator is configured.
              </p>
              <button
                type="button"
                className="rounded border px-3 py-2 text-xs"
                disabled={busy}
                onClick={() =>
                  void perform(async () => {
                    await request(`sessions/${session.session_id}/batch`, {
                      batch_id:
                        pendingMacro.current.get(session.session_id) ??
                        (() => {
                          const id = analysisUuid();
                          pendingMacro.current.set(session.session_id, id);
                          return id;
                        })(),
                      steps: [
                        "fixture.prepare",
                        "fixture.launch",
                        "fixture.observe",
                        "fixture.advance",
                        "fixture.observe",
                        "fixture.screen",
                        "fixture.logs",
                        "fixture.stop",
                      ],
                    });
                  })
                }
              >
                Queue harmless walkthrough (same identity on retry)
              </button>
            </div>
          )}
          {session &&
            ["android-fixture", "android-offline", "android-network", "windows-host"].includes(session.profile) && (
              <div className="flex flex-wrap gap-2">
                {(session.profile === "android-fixture"
                  ? actions
                  : ["prepare", "launch", "observe", "screen", "logs", "stop"]
                ).map((action) => (
                  <button
                    type="button"
                    key={action}
                    disabled={busy || uncertainAction !== null}
                    className="rounded border px-3 py-2 text-xs capitalize disabled:opacity-40"
                    onClick={() =>
                      void perform(async () => {
                        const original = reserveAction(
                          session.session_id,
                          `${session.profile === "android-fixture" ? "fixture" : "dynamic"}.${action}`,
                        );
                        setOperation(original.operationId);
                        setUncertainAction(original);
                        const value = await request<{ operation_id: string; method: string }>(
                          `sessions/${original.sessionId}/submit`,
                          {
                            operation_id: original.operationId,
                            method: original.method,
                            params: {},
                          },
                        );
                        if (value.operation_id !== original.operationId || value.method !== original.method)
                          throw new Error("Action acknowledgement identity mismatch; recover the original action.");
                        acknowledgeAction(original.operationId);
                        setUncertainAction(null);
                      })
                    }
                  >
                    {action}
                  </button>
                ))}
              </div>
            )}
          {uncertainAction && (
            <div className="space-y-2 rounded border border-amber-500/60 p-3 text-xs">
              <p>
                The last action acknowledgement is uncertain. New action identities are blocked until the original
                request is reconciled. Original session: {uncertainAction.sessionId}.
              </p>
              <button
                type="button"
                disabled={busy}
                className="rounded border px-3 py-1"
                onClick={() =>
                  void perform(async () => {
                    const original = uncertainAction;
                    const value = await request<{ operation_id: string; method: string }>(
                      `sessions/${original.sessionId}/submit`,
                      {
                        operation_id: original.operationId,
                        method: original.method,
                        params: {},
                      },
                    );
                    if (value.operation_id !== original.operationId || value.method !== original.method)
                      throw new Error("Action acknowledgement identity mismatch; no new action was sent.");
                    acknowledgeAction(original.operationId);
                    setOperationOutcome(JSON.stringify(value, null, 2));
                    setUncertainAction(null);
                  })
                }
              >
                Reconcile using the SAME operation identity
              </button>
            </div>
          )}
          {operation && selected && (
            <button
              type="button"
              disabled={busy}
              className="self-start rounded border px-3 py-1 text-xs"
              onClick={() =>
                void perform(async () => {
                  const value = await request(`sessions/${selected}/operation`, { operation_id: operation });
                  setOperationOutcome(JSON.stringify(value, null, 2));
                })
              }
            >
              Read last action outcome
            </button>
          )}
          {operationOutcome && (
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/50 p-3 text-xs">
              {operationOutcome}
            </pre>
          )}
          {operation && (
            <p className="break-all text-muted-foreground text-xs">
              Last operation: {operation}. An uncertain response is not permission to repeat an action.
            </p>
          )}
          <p className="text-muted-foreground text-xs">
            Evidence text is untrusted and shown literally. Display retains the latest 500 events; the private journal
            retains earlier records.
          </p>
          <div className="max-h-[520px] space-y-2 overflow-auto" aria-live="polite">
            {events.map((event) => (
              <article key={event.sequence} className="rounded-lg bg-muted/50 p-3">
                <div className="mb-2 flex justify-between gap-3 font-mono text-muted-foreground text-xs">
                  <span>
                    #{event.sequence} {event.kind}
                  </span>
                  <time>{new Date(event.created * 1000).toLocaleTimeString()}</time>
                </div>
                <pre className="whitespace-pre-wrap break-all text-xs">{JSON.stringify(event.body, null, 2)}</pre>
                {event.kind === "evidence.created" && selected && (
                  <EvidenceAttachment sessionId={selected} body={event.body} />
                )}
              </article>
            ))}
          </div>
        </section>
      </div>
    </main>
  );
}
