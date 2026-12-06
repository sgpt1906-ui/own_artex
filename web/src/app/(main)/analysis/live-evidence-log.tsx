"use client";

import { useEffect, useState } from "react";

import { analysisDigest } from "@/lib/analysis-crypto";
import { apiFetch } from "@/lib/api-fetch";

type Event = { sequence: number; body: unknown; kind: string; created: number };
type LogRecord = { blob_id: string; kind: string; length: number; sha256: string };

export function LiveEvidenceLog({ sessionId, events }: { sessionId: string | null; events: Event[] }) {
  const [follow, setFollow] = useState(true);
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [loadedAt, setLoadedAt] = useState<number | null>(null);
  const latest = [...events].reverse().find((event) => {
    if (event.kind !== "evidence.created" || !event.body || typeof event.body !== "object") return false;
    const value = event.body as Partial<LogRecord>;
    return (
      value.kind === "log" &&
      typeof value.blob_id === "string" &&
      typeof value.length === "number" &&
      typeof value.sha256 === "string"
    );
  });
  const metadata = latest?.body as LogRecord | undefined;
  const blobId = metadata?.blob_id;
  const length = metadata?.length;
  const sha = metadata?.sha256;
  const created = latest?.created;

  useEffect(() => {
    setText("");
    setLoadedAt(null);
    setError("");
    if (!follow || !sessionId || !blobId || length === undefined || !sha || created === undefined) return;
    if (!Number.isSafeInteger(length) || length < 0 || length > 32 * 1024 * 1024 || !/^[0-9a-f]{64}$/.test(sha)) {
      setError("Private log metadata rejected; no content displayed.");
      return;
    }
    const abort = new AbortController();
    async function load() {
      try {
        const bytes = new Uint8Array(length as number);
        let offset = 0;
        while (offset < bytes.length) {
          const response = await apiFetch(`/lab/sessions/${sessionId}/evidence`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ blob_id: blobId, offset }),
            signal: abort.signal,
          });
          if (!response.ok) throw new Error(`Private log unavailable (${response.status}).`);
          const value = (await response.json()) as {
            blob_id: string;
            kind: string;
            length: number;
            sha256: string;
            offset: number;
            base64: string;
          };
          if (
            value.blob_id !== blobId ||
            value.kind !== "log" ||
            value.length !== length ||
            value.sha256 !== sha ||
            value.offset !== offset ||
            typeof value.base64 !== "string" ||
            value.base64.length > 350000
          )
            throw new Error("Private log cursor identity mismatch.");
          const raw = atob(value.base64);
          if (!raw.length || raw.length > 256 * 1024 || offset + raw.length > bytes.length)
            throw new Error("Private log cursor capacity rejected.");
          for (let i = 0; i < raw.length; i++) bytes[offset + i] = raw.charCodeAt(i);
          offset += raw.length;
        }
        if ((await analysisDigest(bytes)) !== sha) throw new Error("Private log SHA-256 mismatch.");
        if (abort.signal.aborted) return;
        // Display only an escaped, bounded tail after verifying the whole blob.
        // Strip terminal escape/control bytes; never render ANSI, HTML or links.
        const decoded = new TextDecoder().decode(bytes.subarray(Math.max(0, bytes.length - 65536)));
        setText(
          Array.from(decoded)
            .filter((character) => {
              const code = character.charCodeAt(0);
              return code === 9 || code === 10 || code === 13 || (code >= 32 && code !== 127);
            })
            .join(""),
        );
        setLoadedAt(created as number);
      } catch (reason) {
        if (!abort.signal.aborted) setError(reason instanceof Error ? reason.message : "Private live log unavailable.");
      }
    }
    void load();
    return () => abort.abort();
  }, [sessionId, blobId, length, sha, created, follow]);

  return (
    <section className="space-y-2 rounded border p-3">
      <div className="flex items-center justify-between gap-3 text-xs">
        <strong>Private live log · untrusted worker evidence</strong>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={follow} onChange={(event) => setFollow(event.target.checked)} />
          Follow latest
        </label>
      </div>
      <p className="text-muted-foreground text-xs">
        {loadedAt === null
          ? "No current log loaded. Pending allocation or stopped capture is not success."
          : `Captured ${new Date(loadedAt * 1000).toLocaleTimeString()} · verified blob · showing at most the last 64 KiB.`}
      </p>
      {error && <p className="text-destructive text-xs">{error}</p>}
      {text && (
        <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 text-xs">{text}</pre>
      )}
    </section>
  );
}
