"use client";

import { useEffect, useState } from "react";

import { apiFetch } from "@/lib/api-fetch";

import { assertPrivatePngPreview } from "./evidence-image";

type Screen = {
  sequence: number;
  body: { blob_id: string; kind: string; length: number; sha256: string };
  created: number;
};
type Event = { sequence: number; body: unknown; kind: string; created: number };

export function LiveEvidenceScreen({ sessionId, events }: { sessionId: string | null; events: Event[] }) {
  const [follow, setFollow] = useState(true);
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [shownAt, setShownAt] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const candidate = [...events].reverse().find((event) => {
    if (event.kind !== "evidence.created" || !event.body || typeof event.body !== "object") return false;
    const value = event.body as Record<string, unknown>;
    return (
      value.kind === "screenshot" &&
      typeof value.blob_id === "string" &&
      typeof value.sha256 === "string" &&
      typeof value.length === "number"
    );
  }) as Screen | undefined;
  const blobId = candidate?.body.blob_id;
  const length = candidate?.body.length;
  const sha256 = candidate?.body.sha256;
  const created = candidate?.created;

  // biome-ignore lint/correctness/useExhaustiveDependencies: Switching private sessions must discard the prior image even before new events arrive.
  useEffect(() => {
    setUrl(null);
    setShownAt(null);
    setError("");
    setLoading(false);
  }, [sessionId]);

  useEffect(() => {
    if (!follow) {
      setLoading(false);
      return;
    }
    if (
      !sessionId ||
      !blobId ||
      length === undefined ||
      !sha256 ||
      !Number.isSafeInteger(length) ||
      length < 1 ||
      length > 32 * 1024 * 1024 ||
      !/^[0-9a-f]{64}$/.test(sha256)
    )
      return;
    const abort = new AbortController();
    setLoading(true);
    setError("");
    async function load() {
      try {
        let offset = 0;
        const parts: Uint8Array<ArrayBuffer>[] = [];
        while (offset < (length as number)) {
          const response = await apiFetch(`/lab/sessions/${sessionId}/evidence`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ blob_id: blobId, offset }),
            signal: abort.signal,
          });
          if (!response.ok) throw new Error("Live screenshot transport unavailable; the prior frame may be stale.");
          const value = (await response.json()) as {
            blob_id: string;
            base64: string;
            offset: number;
            length: number;
            sha256: string;
          };
          const binary = atob(value.base64);
          if (
            value.blob_id !== blobId ||
            value.offset !== offset ||
            value.length !== length ||
            value.sha256 !== sha256 ||
            binary.length < 1 ||
            binary.length > 256 * 1024 ||
            offset + binary.length > (length as number)
          )
            throw new Error("Live screenshot integrity metadata mismatch.");
          parts.push(Uint8Array.from(binary, (character) => character.charCodeAt(0)));
          offset += binary.length;
        }
        const blob = new Blob(parts, { type: "image/png" });
        const bytes = await blob.arrayBuffer();
        assertPrivatePngPreview(bytes);
        const hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), (byte) =>
          byte.toString(16).padStart(2, "0"),
        ).join("");
        if (hash !== sha256) throw new Error("Live screenshot hash mismatch.");
        if (!abort.signal.aborted) {
          setUrl(URL.createObjectURL(blob));
          setShownAt(created ?? null);
        }
      } catch (e) {
        if (!abort.signal.aborted) setError(e instanceof Error ? e.message : "Live screenshot unavailable.");
      } finally {
        if (!abort.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => {
      abort.abort();
    };
  }, [follow, sessionId, blobId, length, sha256, created]);

  useEffect(
    () => () => {
      if (url) URL.revokeObjectURL(url);
    },
    [url],
  );

  return (
    <section className="space-y-3 rounded-lg border p-3">
      <div className="flex flex-wrap justify-between gap-2">
        <h3 className="font-medium text-sm">Latest private screenshot</h3>
        <label className="flex items-center gap-2 text-xs">
          <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
          Auto-follow evidence
        </label>
      </div>
      <p className="text-muted-foreground text-xs">
        Evidence-driven frames, not a video stream. A connected controller does not mean the guest is live.{" "}
        {shownAt ? `Last recorded ${new Date(shownAt * 1000).toLocaleTimeString()}.` : "No screenshot received."}{" "}
        {loading ? "Loading newer frame…" : ""}
      </p>
      {error && (
        <p role="status" className="text-destructive text-xs">
          {error}
        </p>
      )}
      {url && (
        // biome-ignore lint/performance/noImgElement: Private blob URLs must not pass through an external image optimizer.
        <img
          src={url}
          onError={() => setError("PNG decoding failed; hash integrity does not prove valid or safe image content.")}
          alt="Latest untrusted private guest screenshot evidence"
          className="max-h-[520px] max-w-full rounded border"
        />
      )}
    </section>
  );
}
