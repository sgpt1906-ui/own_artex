import { auth } from "@/lib/auth";

// A display-only namespace prevents accidental cross-account reuse in the same
// tab. This is not authentication or an authorization boundary; every server
// request is still authenticated independently. No token is stored in the key.
export function recoveryKey(prefix: string): string {
  const user = auth.getCurrentUser();
  if (!user || typeof user.username !== "string" || !user.username || user.username.length > 256)
    throw new Error("Authenticated browser identity unavailable; no new analysis request was sent.");
  return `${prefix}:${encodeURIComponent(user.username)}`;
}
