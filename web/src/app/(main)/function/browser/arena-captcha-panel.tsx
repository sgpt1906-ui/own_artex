"use client";

import * as React from "react";

import { Loader2Icon, RotateCwIcon, ShieldAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { ArenaCaptchaState } from "@/lib/types";
import { cn } from "@/lib/utils";

// Arena captcha panel: when an Arena web chat (one of the bridge tabs
// behind the LLM pool) hits a Security Verification check, the bridge
// parks the request with the tab open. The operator solves the check
// HERE: the panel shows the held tab's screenshot, and clicking it
// sends a trusted click at that point in the real bridge tab. The
// parked chat resumes on its own once the check clears. See
// server/arenacaptcha_api.go and arena-bridge/arena_api_server.py.

const BRIDGES = [1, 2, 3] as const;

function sinceLabel(since: number | null | undefined): string {
  if (!since) return "";
  const at = new Date(since * 1000);
  const mins = Math.max(0, Math.floor((Date.now() - since * 1000) / 60000));
  return mins >= 1 ? `${at.toLocaleTimeString()} · ${mins}m` : at.toLocaleTimeString();
}

export function ArenaCaptchaPanel() {
  const [states, setStates] = React.useState<Partial<Record<number, ArenaCaptchaState>>>({});
  const [down, setDown] = React.useState<Record<number, boolean>>({});
  const [bridge, setBridge] = React.useState<number>(1);
  const [shots, setShots] = React.useState<Record<string, string>>({});
  const [shotTick, setShotTick] = React.useState<Record<string, number>>({});
  const [busy, setBusy] = React.useState<Record<string, boolean>>({});
  const shotsRef = React.useRef(shots);
  shotsRef.current = shots;
  const lastAutoKey = React.useRef("");

  const heldOf = (b: number) => states[b]?.slots ?? [];
  const held = heldOf(bridge);

  const totalHeld = BRIDGES.reduce((n, b) => n + (states[b]?.captcha_required ?? 0), 0);
  const selected = states[bridge];

  // Poll captcha state on all bridges.
  React.useEffect(() => {
    if (MOCK) return;
    let closed = false;
    const poll = async () => {
      for (const b of BRIDGES) {
        try {
          const s = await api.arenaCaptchaState(b);
          if (closed) return;
          setStates((prev) => ({ ...prev, [b]: s }));
          setDown((prev) => (prev[b] ? { ...prev, [b]: false } : prev));
        } catch {
          if (closed) return;
          setDown((prev) => (prev[b] ? prev : { ...prev, [b]: true }));
        }
      }
    };
    void poll();
    const iv = setInterval(() => void poll(), 3000);
    return () => {
      closed = true;
      clearInterval(iv);
    };
  }, []);

  // Jump to a bridge with a fresh hold when the selected one is clear.
  React.useEffect(() => {
    if ((states[bridge]?.captcha_required ?? 0) > 0) return;
    for (const b of BRIDGES) {
      if (b === bridge) continue;
      const first = states[b]?.slots?.[0];
      if (first) {
        const key = `${b}:${first.slot}`;
        if (lastAutoKey.current !== key) {
          lastAutoKey.current = key;
          setBridge(b);
        }
        return;
      }
    }
  }, [states, bridge]);

  // Latest held slots, read by the interval effect without resetting it.
  const heldRef = React.useRef(held);
  heldRef.current = held;
  // Signature of the last screenshot fetched per slot: a state poll
  // re-runs the fetch effect every 3s, but only a changed signature
  // (new hold, manual refresh, click) actually refetches.
  const shotSigs = React.useRef<Record<string, string>>({});

  // (Re)fetch screenshots for the selected bridge's held slots whenever
  // the held set or a slot's refresh tick changes.
  React.useEffect(() => {
    if (MOCK) return;
    let live = true;
    for (const s of held) {
      const key = `${bridge}:${s.slot}`;
      const sig = `${s.since ?? 0}:${shotTick[key] ?? 0}`;
      if (shotSigs.current[key] === sig) continue;
      shotSigs.current[key] = sig;
      void api
        .arenaCaptchaScreenshot(bridge, s.slot)
        .then((blob) => {
          const url = URL.createObjectURL(blob);
          if (!live) {
            URL.revokeObjectURL(url);
            return;
          }
          setShots((prev) => {
            const old = prev[key];
            if (old) URL.revokeObjectURL(old);
            return { ...prev, [key]: url };
          });
        })
        .catch(() => {
          // Keep the previous screenshot; the next refresh retries.
          delete shotSigs.current[key];
        });
    }
    return () => {
      live = false;
    };
  }, [bridge, held, shotTick]);

  // Periodically refresh held screenshots so page changes show through.
  React.useEffect(() => {
    if (MOCK) return;
    const iv = setInterval(() => {
      const slots = heldRef.current;
      if (slots.length === 0) return;
      setShotTick((prev) => {
        const next = { ...prev };
        for (const s of slots) {
          const key = `${bridge}:${s.slot}`;
          next[key] = (next[key] ?? 0) + 1;
        }
        return next;
      });
    }, 10000);
    return () => clearInterval(iv);
  }, [bridge]);

  // Release object URLs on unmount.
  React.useEffect(
    () => () => {
      for (const url of Object.values(shotsRef.current)) URL.revokeObjectURL(url);
    },
    [],
  );

  const refreshSlot = (slot: number) => {
    const key = `${bridge}:${slot}`;
    setShotTick((p) => ({ ...p, [key]: (p[key] ?? 0) + 1 }));
  };

  const onShotClick = (
    e: React.MouseEvent<HTMLImageElement>,
    slot: number,
    viewport: { w: number; h: number } | null | undefined,
  ) => {
    const img = e.currentTarget;
    const rect = img.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const key = `${bridge}:${slot}`;
    const w = viewport?.w || img.naturalWidth || 1280;
    const h = viewport?.h || img.naturalHeight || 900;
    const x = Math.round(((e.clientX - rect.left) / rect.width) * w);
    const y = Math.round(((e.clientY - rect.top) / rect.height) * h);
    setBusy((p) => ({ ...p, [key]: true }));
    void api
      .arenaCaptchaClick(bridge, slot, x, y)
      .then(() => {
        // Give the page a moment to react, then show the new screenshot.
        setTimeout(() => refreshSlot(slot), 900);
      })
      .catch(() => {
        // The 3s state poll surfaces persistent problems.
      })
      .finally(() => setBusy((p) => ({ ...p, [key]: false })));
  };

  return (
    <div className="rounded-lg border p-4">
      <div className="flex flex-wrap items-center gap-2">
        <ShieldAlertIcon className="size-4 text-amber-600 dark:text-amber-400" />
        <h2 className="font-medium">{t("Arena captcha")}</h2>
        {totalHeld > 0 && (
          <Badge className="gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-300">
            {t("{count} waiting", { count: totalHeld })}
          </Badge>
        )}
        <p className="w-full text-sm text-muted-foreground">
          {t(
            "When an Arena chat behind the LLM pool hits a Security Verification check, the tab is held open here. Click the check in the screenshot to click through in the bridge tab; the chat then resumes by itself.",
          )}
        </p>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2">
        {BRIDGES.map((b) => {
          const n = states[b]?.captcha_required ?? 0;
          const isDown = down[b];
          let badge: React.ReactNode = null;
          if (isDown) {
            badge = <span className="text-muted-foreground">{t("(unreachable)")}</span>;
          } else if (n > 0) {
            badge = <Badge variant="secondary">{n}</Badge>;
          }
          return (
            <Button key={b} size="sm" variant={bridge === b ? "default" : "outline"} onClick={() => setBridge(b)}>
              {t("Bridge {bridge}", { bridge: b })}
              {badge}
            </Button>
          );
        })}
        {selected && selected.captcha_required > 0 && (
          <span className="text-xs text-muted-foreground">
            {selected.wait_s === 0
              ? t("Holding until solved — no timeout.")
              : t("Holding for up to {s}s per chat.", { s: selected.wait_s ?? 0 })}
          </span>
        )}
      </div>

      {held.length === 0 ? (
        <p className="mt-3 text-sm text-muted-foreground">
          {down[bridge]
            ? t("Bridge {bridge} is unreachable right now.", { bridge })
            : t("No Arena captcha is being held on bridge {bridge} right now.", { bridge })}
        </p>
      ) : (
        <div className="mt-3 flex flex-col gap-4">
          {held.map((s) => {
            const key = `${bridge}:${s.slot}`;
            const src = shots[key];
            const isBusy = busy[key];
            return (
              <div key={s.slot} className="rounded-md border p-3">
                <div className="mb-2 flex flex-wrap items-center gap-2">
                  <span className="text-sm font-medium">
                    {t("Bridge {bridge} · slot {slot}", { bridge, slot: s.slot })}
                  </span>
                  {s.since ? (
                    <span className="text-xs text-muted-foreground">
                      {t("waiting since {when}", { when: sinceLabel(s.since) })}
                    </span>
                  ) : null}
                  <Button
                    size="sm"
                    variant="outline"
                    className="ms-auto h-7"
                    disabled={isBusy}
                    onClick={() => refreshSlot(s.slot)}
                  >
                    {isBusy ? <Loader2Icon className="size-3.5 animate-spin" /> : <RotateCwIcon className="size-3.5" />}
                    {t("Refresh")}
                  </Button>
                </div>
                {src ? (
                  <>
                    {/* biome-ignore lint/performance/noImgElement: a live bridge-tab screenshot served from an object URL, not a static asset. */}
                    {/* biome-ignore lint/a11y/useKeyWithClickEvents: mouse coordinates are the input surface for the remote tab; there is no keyboard equivalent. */}
                    <img
                      src={src}
                      alt={t("Held Arena tab screenshot")}
                      className="max-w-full cursor-crosshair rounded border"
                      onClick={(e) => onShotClick(e, s.slot, s.viewport)}
                    />
                  </>
                ) : (
                  <div className="flex items-center gap-2 rounded border p-6 text-sm text-muted-foreground">
                    <Loader2Icon className="size-4 animate-spin" />
                    {t("Loading screenshot…")}
                  </div>
                )}
                <p className={cn("mt-2 text-xs text-muted-foreground")}>
                  {t(
                    "Click the checkbox or challenge tiles in the screenshot — each click lands in the real bridge tab. Use Refresh if the page changed.",
                  )}
                </p>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
