"use client";

import { useEffect, useRef, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

type Artifact = { blob_id: string; kind: string; sha256: string; length: number; created_at: number };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const KINDS = ["screenshot", "log", "ui-tree", "report", "file", "manifest"];

async function call<T>(session: string, action: string, body: unknown, signal: AbortSignal): Promise<T> {
  const response = await apiFetch(`/lab/sessions/${session}/${action}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!response.ok) throw new Error(`Private evidence unavailable (${response.status}); no success is implied.`);
  return response.json() as Promise<T>;
}

export function AnalysisArtifactBrowser({ sessionId }: { sessionId: string | null }) {
  const [rows, setRows] = useState<Artifact[]>([]);
  const [kind, setKind] = useState("");
  const [cursor, setCursor] = useState("");
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const generation = useRef(0);
  const active = useRef<AbortController | null>(null);
  const context = useRef({ sessionId, kind });
  context.current = { sessionId, kind };
  // Changing either value invalidates the entire request/display context.
  // biome-ignore lint/correctness/useExhaustiveDependencies: explicit reset on session or filter change
  useEffect(() => {
    generation.current++;
    active.current?.abort();
    setRows([]);
    setCursor("");
    setMore(false);
    setError("");
    setBusy(false);
    return () => {
      generation.current++;
      active.current?.abort();
    };
  }, [sessionId, kind]);
  async function perform(action: (session: string, signal: AbortSignal, current: () => boolean) => Promise<void>) {
    if (!sessionId || busy) return;
    const id = ++generation.current;
    const target = sessionId;
    const filter = kind;
    const abort = new AbortController();
    active.current = abort;
    const current = () =>
      generation.current === id &&
      !abort.signal.aborted &&
      context.current.sessionId === target &&
      context.current.kind === filter;
    setBusy(true);
    setError("");
    try {
      await action(target, abort.signal, current);
    } catch (reason) {
      if (current()) setError(reason instanceof Error ? reason.message : "Private evidence operation failed.");
    } finally {
      if (current()) setBusy(false);
    }
  }
  async function refresh(append: boolean) {
    await perform(async (session, signal, current) => {
      const page = await call<{ artifacts: Artifact[]; next_after: string; has_more: boolean }>(
        session,
        "artifacts",
        { after: append ? cursor : "", kind: kind || null },
        signal,
      );
      if (
        !Array.isArray(page.artifacts) ||
        page.artifacts.length > 100 ||
        page.artifacts.some(
          (item) =>
            !UUID.test(item.blob_id) ||
            !KINDS.includes(item.kind) ||
            !Number.isSafeInteger(item.length) ||
            item.length < 0 ||
            !/^[0-9a-f]{64}$/.test(item.sha256),
        )
      )
        throw new Error("Private evidence catalog identity/size schema mismatch.");
      if (!current()) return;
      setRows((old) => {
        const values = new Map((append ? old : []).map((item) => [item.blob_id, item]));
        for (const item of page.artifacts) values.set(item.blob_id, item);
        return [...values.values()].slice(-1000);
      });
      setCursor(page.next_after);
      setMore(page.has_more === true);
    });
  }
  async function download(item: Artifact) {
    await perform(async (session, signal, current) => {
      if (item.length > 32 * 1024 * 1024)
        throw new Error("Browser download policy is 32 MiB; use a trusted-host private export for larger evidence.");
      const parts: Uint8Array<ArrayBuffer>[] = [];
      let offset = 0;
      while (offset < item.length) {
        const chunk = await call<{
          blob_id: string;
          kind: string;
          sha256: string;
          length: number;
          offset: number;
          base64: string;
        }>(session, "evidence", { blob_id: item.blob_id, offset }, signal);
        if (!current()) return;
        if (typeof chunk.base64 !== "string" || chunk.base64.length > 350000)
          throw new Error("Private evidence chunk exceeds policy.");
        const raw = atob(chunk.base64);
        if (
          chunk.blob_id !== item.blob_id ||
          chunk.kind !== item.kind ||
          chunk.sha256 !== item.sha256 ||
          chunk.length !== item.length ||
          chunk.offset !== offset ||
          raw.length < 1 ||
          raw.length > 256 * 1024 ||
          offset + raw.length > item.length
        )
          throw new Error("Private evidence chunk identity/integrity mismatch.");
        parts.push(Uint8Array.from(raw, (value) => value.charCodeAt(0)));
        offset += raw.length;
      }
      const blob = new Blob(parts, { type: "application/octet-stream" });
      const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
      const sha = Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, "0")).join("");
      if (sha !== item.sha256) throw new Error("Private evidence final hash mismatch.");
      if (!current()) return;
      const url = URL.createObjectURL(blob);
      try {
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = `${item.kind}-${item.blob_id}.bin`;
        anchor.rel = "noopener";
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
      } finally {
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      }
    });
  }
  return (
    <details className="rounded-xl border p-4">
      <summary className="cursor-pointer font-medium text-sm">All indexed private files & evidence</summary>
      <p className="mt-3 text-muted-foreground text-xs">
        Recover evidence outside the recent event window. Downloads are hash-checked opaque binary files, not previews
        or executable actions. Treat every byte as untrusted. Refresh the first page to discover newly arrived evidence.
      </p>
      <div className="mt-3 flex flex-wrap gap-3">
        <select
          aria-label="Evidence kind"
          value={kind}
          disabled={busy}
          onChange={(event) => setKind(event.target.value)}
          className="rounded border bg-background p-2 text-xs"
        >
          <option value="">All kinds</option>
          {KINDS.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
        <button
          type="button"
          disabled={busy || !sessionId}
          onClick={() => void refresh(false)}
          className="rounded border px-3 py-2 text-xs"
        >
          Refresh first page
        </button>
        {more && (
          <button
            type="button"
            disabled={busy || !sessionId}
            onClick={() => void refresh(true)}
            className="rounded border px-3 py-2 text-xs"
          >
            Read next page
          </button>
        )}
      </div>
      <div className="mt-3 max-h-96 space-y-2 overflow-auto">
        {rows.map((item) => (
          <article key={item.blob_id} className="rounded border p-3 text-xs">
            <strong>
              {item.kind} · {item.length.toLocaleString()} bytes
            </strong>
            <p className="mt-1 break-all font-mono">{item.blob_id}</p>
            <p className="mt-1 break-all font-mono text-muted-foreground">SHA-256 {item.sha256}</p>
            <button
              type="button"
              disabled={busy}
              onClick={() => void download(item)}
              className="mt-2 rounded border px-3 py-1"
            >
              Download hash-checked binary
            </button>
          </article>
        ))}
      </div>
      {error && (
        <p role="alert" className="mt-3 rounded border border-destructive p-3 text-xs">
          {error}
        </p>
      )}
    </details>
  );
}
