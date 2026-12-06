"use client";

import { useEffect, useRef, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

type Cursor = { created_at: number; session_id: string } | null;
type Row = { session_id: string; profile: string; state: string; sample_id: string | null };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function AnalysisSessionRecovery({ onSelectSession }: { onSelectSession: (id: string) => void }) {
  const [rows, setRows] = useState<Row[]>([]);
  const [task, setTask] = useState("");
  const [sample, setSample] = useState("");
  const [profile, setProfile] = useState("");
  const [cursor, setCursor] = useState<Cursor>(null);
  const [more, setMore] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [direct, setDirect] = useState("");
  const generation = useRef(0);
  const active = useRef<AbortController | null>(null);
  useEffect(
    () => () => {
      generation.current++;
      active.current?.abort();
    },
    [],
  );
  function reset() {
    generation.current++;
    active.current?.abort();
    setBusy(false);
    setRows([]);
    setCursor(null);
    setMore(false);
    setError("");
  }
  async function load(append: boolean) {
    if (busy) return;
    if ((task && !UUID.test(task)) || (sample && !UUID.test(sample))) {
      setError("Filters must be canonical private UUID4 identities, not filenames or paths.");
      return;
    }
    const current = ++generation.current;
    const abort = new AbortController();
    active.current = abort;
    setBusy(true);
    setError("");
    try {
      const response = await apiFetch("/lab/sessions/catalog", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: abort.signal,
        body: JSON.stringify({
          after: append ? cursor : null,
          task_id: task || null,
          sample_id: sample || null,
          profile: profile || null,
        }),
      });
      if (!response.ok)
        throw new Error(`Session recovery unavailable (${response.status}); newer controller/bridge may be required.`);
      const page = (await response.json()) as { sessions: Row[]; has_more: boolean; next_after: Cursor };
      if (
        !Array.isArray(page.sessions) ||
        page.sessions.length > 100 ||
        page.sessions.some((row) => !UUID.test(row.session_id))
      )
        throw new Error("Invalid session catalog response; no session selected.");
      if (generation.current !== current || abort.signal.aborted) return;
      setRows((old) => {
        const merged = new Map((append ? old : []).map((row) => [row.session_id, row]));
        for (const row of page.sessions) merged.set(row.session_id, row);
        return [...merged.values()].slice(-1000);
      });
      setCursor(page.next_after);
      setMore(page.has_more === true);
    } catch (reason) {
      if (generation.current === current && !abort.signal.aborted)
        setError(reason instanceof Error ? reason.message : "Session recovery failed.");
    } finally {
      if (generation.current === current) setBusy(false);
    }
  }
  async function openDirect() {
    if (!UUID.test(direct)) {
      setError("Enter a canonical session UUID4.");
      return;
    }
    setBusy(true);
    setError("");
    const current = ++generation.current;
    const abort = new AbortController();
    active.current = abort;
    try {
      const response = await apiFetch(`/lab/sessions/${direct}/status`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
        signal: abort.signal,
      });
      if (!response.ok) throw new Error(`Session not accessible (${response.status}).`);
      const row = (await response.json()) as Row;
      if (row.session_id !== direct) throw new Error("Session identity mismatch.");
      if (generation.current === current && !abort.signal.aborted) onSelectSession(row.session_id);
    } catch (reason) {
      if (generation.current === current && !abort.signal.aborted)
        setError(reason instanceof Error ? reason.message : "Session lookup failed.");
    } finally {
      if (generation.current === current) setBusy(false);
    }
  }
  return (
    <details className="rounded-xl border bg-card p-5">
      <summary className="cursor-pointer font-medium">Recover an older session</summary>
      <p className="mt-3 text-muted-foreground text-sm">
        Browse beyond the newest 100 sessions without creating duplicate work. Filters are private identities; this does
        not dispatch or execute anything.
      </p>
      <div className="mt-3 grid gap-3 md:grid-cols-3">
        <label className="text-xs">
          Task UUID
          <input
            value={task}
            onChange={(event) => {
              reset();
              setTask(event.target.value.trim());
            }}
            className="mt-1 w-full rounded border bg-background p-2"
          />
        </label>
        <label className="text-xs">
          Sample UUID
          <input
            value={sample}
            onChange={(event) => {
              reset();
              setSample(event.target.value.trim());
            }}
            className="mt-1 w-full rounded border bg-background p-2"
          />
        </label>
        <label className="text-xs">
          Profile
          <select
            value={profile}
            onChange={(event) => {
              reset();
              setProfile(event.target.value);
            }}
            className="mt-1 w-full rounded border bg-background p-2"
          >
            <option value="">Any</option>
            <option value="static">Static</option>
            <option value="android-offline">Submitted APK · offline</option>
            <option value="android-network">Submitted APK · network enabled</option>
            <option value="windows-host">Submitted EXE · direct host</option>
            <option value="android-fixture">Android fixture</option>
            <option value="windows-fixture">Historical Windows fixture</option>
          </select>
        </label>
      </div>
      <div className="mt-3 flex flex-wrap gap-3">
        <button
          type="button"
          disabled={busy}
          onClick={() => void load(false)}
          className="rounded border px-3 py-2 text-xs"
        >
          Read first page
        </button>
        {more && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void load(true)}
            className="rounded border px-3 py-2 text-xs"
          >
            Read older page
          </button>
        )}
      </div>
      <div className="mt-3 max-h-72 space-y-2 overflow-auto">
        {rows.map((row) => (
          <button
            type="button"
            key={row.session_id}
            disabled={busy}
            onClick={() => onSelectSession(row.session_id)}
            className="block w-full rounded border p-3 text-left text-xs"
          >
            <strong>
              {row.profile} · {row.state}
            </strong>
            <span className="mt-1 block break-all font-mono">{row.session_id}</span>
          </button>
        ))}
      </div>
      <label className="mt-4 block text-xs">
        Or recover a known session UUID
        <input
          value={direct}
          disabled={busy}
          onChange={(event) => setDirect(event.target.value.trim())}
          className="mt-1 w-full rounded border bg-background p-2"
        />
      </label>
      <button
        type="button"
        disabled={busy || !direct}
        onClick={() => void openDirect()}
        className="mt-2 rounded border px-3 py-2 text-xs"
      >
        Read and open existing session
      </button>
      {error && (
        <p role="alert" className="mt-3 rounded border border-destructive p-3 text-sm">
          {error}
        </p>
      )}
    </details>
  );
}
