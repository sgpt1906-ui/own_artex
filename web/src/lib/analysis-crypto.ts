import { sha256 } from "@noble/hashes/sha2.js";

// Tailnet-only HTTP is an explicit operator transport, not HTTPS. Browsers
// withhold SubtleCrypto/randomUUID there. Never replace cryptography with
// Math.random or skip final evidence hashing when those APIs are unavailable.
export function analysisUuid(): string {
  const provider = globalThis.crypto;
  if (!provider?.getRandomValues) throw new Error("Secure browser randomness unavailable; no new operation created.");
  if (provider.randomUUID) return provider.randomUUID();
  const bytes = provider.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export async function analysisDigest(input: ArrayBuffer | Uint8Array): Promise<string> {
  const bytes = input instanceof Uint8Array ? Uint8Array.from(input) : new Uint8Array(input);
  const digest = globalThis.crypto?.subtle
    ? new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes))
    : sha256(bytes);
  return Array.from(digest, (value) => value.toString(16).padStart(2, "0")).join("");
}
