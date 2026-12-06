"use client";

import { useEffect, useRef, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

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
        const chunk = await request<{ base64: string; offset: number; length: number }>(
          `sessions/${sessionId}/evidence`,
          { blob_id: blobId, offset },
        );
        const binary = atob(chunk.base64);
        if (
          chunk.offset !== offset ||
          chunk.length !== length ||
          binary.length === 0 ||
          offset + binary.length > length
        )
          throw new Error("Evidence transfer integrity failure");
        parts.push(Uint8Array.from(binary, (value) => value.charCodeAt(0)));
        offset += binary.length;
      }
      const blob = new Blob(parts, { type: metadata.kind === "screenshot" ? "image/png" : "application/octet-stream" });
      const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
      const hash = Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, "0")).join("");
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
          {loading ? "Loading private evidence…" : "Load verified evidence"}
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
  const [sample, setSample] = useState<string | null>(null);
  const [profile, setProfile] = useState("static");
  const [operation, setOperation] = useState<string | null>(null);
  const cursor = useRef(0);
  const session = sessions.find((row) => row.session_id === selected);
  useEffect(() => {
    setTask(crypto.randomUUID());
  }, []);

  useEffect(() => {
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const value = await request<{ sessions: Session[] }>("sessions/list", { task_id: null }, abort.signal);
        setSessions(value.sessions);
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
    if (!selected) return;
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const value = await request<{ events: Event[]; cursor: number; durability: Durability }>(
          `sessions/${selected}/events`,
          { after: cursor.current },
          abort.signal,
        );
        if (!abort.signal.aborted) {
          setEvents((previous) => [...previous, ...value.events].slice(-500));
          cursor.current = value.cursor;
          setDurability(value.durability);
        }
      } catch (e) {
        if (!abort.signal.aborted) setError(e instanceof Error ? e.message : "Event stream unavailable");
      }
      if (!abort.signal.aborted) timer = setTimeout(poll, 2000);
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

  return (
    <main className="mx-auto flex w-full max-w-7xl flex-col gap-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-muted-foreground text-xs uppercase tracking-widest">Private analysis workspace</p>
          <h1 className="font-semibold text-3xl">Binary & mobile lab</h1>
        </div>
        <span className="rounded-full border px-3 py-1 text-xs">Experimental · unknown-file execution disabled</span>
      </header>
      <p className="max-w-3xl text-muted-foreground text-sm">
        Static sessions inspect submitted bytes without executing them. Live Android sessions operate only the
        repository-owned harmless fixture. This panel does not establish sandbox readiness.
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
          </select>
        </label>
        <label className="text-sm">
          Private sample
          <input
            className="mt-2 w-full text-xs"
            type="file"
            disabled={busy || profile !== "static"}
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
          disabled={busy || !task || (profile === "static" && !sample)}
          onClick={() =>
            void perform(async () => {
              const value = await request<Session>("sessions/create", {
                task_id: task,
                profile,
                sample_id: profile === "static" ? sample : null,
              });
              setSessions((old) => [value, ...old]);
              setSelected(value.session_id);
            })
          }
        >
          Create session
        </button>
      </section>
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
            {session && !["finished", "cancelled", "failed"].includes(session.state) && (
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
          {session?.profile === "android-fixture" && (
            <div className="space-y-2">
              <p className="text-muted-foreground text-xs">
                A privately provisioned fixture worker is required. Automatic dispatch is not enabled.
              </p>
              <button
                type="button"
                className="rounded border px-3 py-2 text-xs"
                disabled={busy}
                onClick={() =>
                  void perform(async () => {
                    await request(`sessions/${session.session_id}/batch`, {
                      batch_id: crypto.randomUUID(),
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
                Queue harmless walkthrough
              </button>
            </div>
          )}
          {session?.profile === "android-fixture" && (
            <div className="flex flex-wrap gap-2">
              {actions.map((action) => (
                <button
                  type="button"
                  key={action}
                  disabled={busy}
                  className="rounded border px-3 py-2 text-xs capitalize disabled:opacity-40"
                  onClick={() =>
                    void perform(async () => {
                      const id = crypto.randomUUID();
                      setOperation(id);
                      await request(`sessions/${session.session_id}/submit`, {
                        operation_id: id,
                        method: `fixture.${action}`,
                        params: {},
                      });
                    })
                  }
                >
                  {action}
                </button>
              ))}
            </div>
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
