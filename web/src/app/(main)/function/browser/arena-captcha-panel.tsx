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

// Arena bridge panel (Function → Browser): every chat slot on bridges
// 1–3 behind the LLM pool, live. A chat parked on a Security
// Verification check pins to the top with a red "!"; solve it HERE by
// clicking the tab screenshot (each click lands in the real bridge
// tab, and the parked chat then resumes by itself). Working chats show
// their activity phase plus a live screenshot on demand. The bridge
// also pings ntfy on every new hold. See server/arenacaptcha_api.go
// and BrowserPool.slot_states in arena-bridge/arena_api_server.py.

const BRIDGES = [1, 2, 3] as const;

interface PanelSlot {
  slot: number;
  activity: string;
  busy: boolean;
  captcha: boolean;
  since: number | null;
  model: string | null;
  url: string | null;
  viewport: { w: number; h: number } | null | undefined;
}

function sinceLabel(since: number | null | undefined): string {
  if (!since) return "";
  const at = new Date(since * 1000);
  const mins = Math.max(0, Math.floor((Date.now() - since * 1000) / 60000));
  return mins >= 1 ? `${at.toLocaleTimeString()} · ${mins}m` : at.toLocaleTimeString();
}

function activityLabel(activity: string): string {
  switch (activity) {
    case "captcha":
      return t("Captcha needed");
    case "sending":
      return t("Sending…");
    case "generating":
      return t("Generating…");
    case "answering":
      return t("Answering…");
    case "consent":
      return t("Consent dialog…");
    case "login":
      return t("Login wall");
    case "idle":
      return t("Idle");
    default:
      return t("Waiting for Arena…");
  }
}

// Newer bridges report every slot (all_slots); older ones only the
// captcha-held slots. Normalize both, captcha first, then working,
// then idle.
function normalizeSlots(s: ArenaCaptchaState | undefined): PanelSlot[] {
  if (!s) return [];
  const rows: PanelSlot[] =
    s.all_slots && s.all_slots.length > 0
      ? s.all_slots.map((x) => ({
          slot: x.slot,
          activity: x.activity ?? "idle",
          busy: x.busy ?? (x.activity != null && x.activity !== "idle"),
          captcha: !!x.captcha_required,
          since: x.since ?? null,
          model: x.model ?? null,
          url: x.url ?? null,
          viewport: x.viewport,
        }))
      : s.slots.map((x) => ({
          slot: x.slot,
          activity: "captcha",
          busy: true,
          captcha: true,
          since: x.since ?? null,
          model: null,
          url: null,
          viewport: x.viewport,
        }));
  const rank = (x: PanelSlot) => {
    if (x.captcha) return 0;
    return x.busy ? 1 : 2;
  };
  rows.sort((a, b) => rank(a) - rank(b) || a.slot - b.slot);
  return rows;
}

function ExclaimBadge({ size = "md" }: { size?: "sm" | "md" }) {
  return (
    <span
      className={cn(
        "flex shrink-0 items-center justify-center rounded-full bg-red-600 font-bold text-white",
        size === "sm" ? "size-4 text-[10px]" : "size-5 text-xs",
      )}
    >
      !
    </span>
  );
}

export function ArenaCaptchaPanel() {
  const [states, setStates] = React.useState<Partial<Record<number, ArenaCaptchaState>>>({});
  const [down, setDown] = React.useState<Record<number, boolean>>({});
  const [bridge, setBridge] = React.useState<number>(1);
  const [viewSlot, setViewSlot] = React.useState<number | null>(null);
  const [shots, setShots] = React.useState<Record<string, string>>({});
  const [shotTick, setShotTick] = React.useState<Record<string, number>>({});
  const [busy, setBusy] = React.useState<Record<string, boolean>>({});
  const shotsRef = React.useRef(shots);
  shotsRef.current = shots;
  const lastAutoKey = React.useRef("");

  const slots = normalizeSlots(states[bridge]);
  const captchaSlots = slots.filter((s) => s.captcha);
  const busySlots = slots.filter((s) => s.busy && !s.captcha);
  const idleSlots = slots.filter((s) => !s.busy);
  const totalHeld = BRIDGES.reduce((n, b) => n + (states[b]?.captcha_required ?? 0), 0);
  const totalBusy = BRIDGES.reduce(
    (n, b) => n + normalizeSlots(states[b]).filter((s) => s.busy && !s.captcha).length,
    0,
  );
  const selected = states[bridge];
  const viewTarget = busySlots.find((s) => s.slot === viewSlot) ?? busySlots[0] ?? null;
  // Screenshots to maintain: every captcha slot plus the viewed
  // working slot. Held in a ref (read by the fetch/refresh effects)
  // so a fresh array identity per render does not reset the effects.
  const shotTargetsRef = React.useRef<PanelSlot[]>([]);
  shotTargetsRef.current = [...captchaSlots, ...(viewTarget ? [viewTarget] : [])];
  const _shotKey = shotTargetsRef.current.map((s) => `${bridge}:${s.slot}`).join(",");

  // Poll bridge state on all bridges.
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
          setViewSlot(null);
        }
        return;
      }
    }
  }, [states, bridge]);

  // Signature of the last screenshot fetched per slot: a state poll
  // re-runs the fetch effect every 3s, but only a changed signature
  // (new chat/hold, manual refresh, click) actually refetches.
  const shotSigs = React.useRef<Record<string, string>>({});

  // (Re)fetch screenshots for captcha slots + the viewed working slot
  // whenever the target set or a slot's refresh tick changes.
  React.useEffect(() => {
    if (MOCK) return;
    let live = true;
    for (const s of shotTargetsRef.current) {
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
  }, [bridge, shotTick]);

  // Periodically refresh visible screenshots so page changes show
  // through. The slot list is read via ref so the interval is not
  // reset by every 3s state poll.
  React.useEffect(() => {
    if (MOCK) return;
    const iv = setInterval(() => {
      const list = shotTargetsRef.current.map((s) => s.slot);
      if (list.length === 0) return;
      setShotTick((prev) => {
        const next = { ...prev };
        for (const slot of list) {
          const key = `${bridge}:${slot}`;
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

  const switchBridge = (b: number) => {
    setBridge(b);
    setViewSlot(null);
  };

  const jumpToCaptcha = () => {
    for (const b of BRIDGES) {
      if ((states[b]?.captcha_required ?? 0) > 0) {
        switchBridge(b);
        return;
      }
    }
  };

  const onShotClick = (
    e: React.MouseEvent<HTMLImageElement>,
    slot: number,
    viewport: { w: number; h: number } | null | undefined,
  ) => {
    // Clicks only ever land on captcha tabs — never disturb a chat
    // that is mid-generation.
    if (!slots.find((s) => s.slot === slot)?.captcha) return;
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

  const slotCard = (s: PanelSlot, mode: "captcha" | "live") => {
    const key = `${bridge}:${s.slot}`;
    const src = shots[key];
    const isBusy = busy[key];
    const isCaptcha = mode === "captcha";
    let sinceText: string | null = null;
    if (s.since) {
      sinceText = isCaptcha
        ? t("waiting since {when}", { when: sinceLabel(s.since) })
        : t("working since {when}", { when: sinceLabel(s.since) });
    }
    const caption = isCaptcha
      ? t(
          "Click the checkbox or challenge tiles in the screenshot — each click lands in the real bridge tab. Use Refresh if the page changed.",
        )
      : t(
          "Live view of the working tab (bridge {bridge} · slot {slot}). Clicks are only sent on captcha tabs so a running answer is not disturbed.",
          { bridge, slot: s.slot },
        );
    let shot: React.ReactNode;
    if (!src) {
      shot = (
        <div className="flex items-center gap-2 rounded border p-6 text-muted-foreground text-sm">
          <Loader2Icon className="size-4 animate-spin" />
          {t("Loading screenshot…")}
        </div>
      );
    } else if (isCaptcha) {
      shot = (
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
      );
    } else {
      shot = (
        <>
          {/* biome-ignore lint/performance/noImgElement: a live bridge-tab screenshot served from an object URL, not a static asset. */}
          <img src={src} alt={t("Live working tab screenshot")} className="max-w-full rounded border" />
        </>
      );
    }
    return (
      <div key={s.slot} className={cn("rounded-md border p-3", isCaptcha && "border-red-500/60")}>
        <div className="mb-2 flex flex-wrap items-center gap-2">
          {isCaptcha && <ExclaimBadge />}
          <span className="font-medium text-sm">{t("Bridge {bridge} · slot {slot}", { bridge, slot: s.slot })}</span>
          {isCaptcha ? (
            <Badge className="bg-red-500/15 text-red-700 dark:text-red-300">{t("Captcha needed")}</Badge>
          ) : (
            <Badge variant="secondary">{activityLabel(s.activity)}</Badge>
          )}
          {sinceText ? <span className="text-muted-foreground text-xs">{sinceText}</span> : null}
          {s.model ? <span className="text-muted-foreground text-xs">{s.model}</span> : null}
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
        {shot}
        <p className="mt-2 text-muted-foreground text-xs">{caption}</p>
      </div>
    );
  };

  return (
    <div className="rounded-lg border p-4">
      <div className="flex flex-wrap items-center gap-2">
        <ShieldAlertIcon className="size-4 text-amber-600 dark:text-amber-400" />
        <h2 className="font-medium">{t("Arena captcha")}</h2>
        {totalHeld > 0 && (
          <Badge className="gap-1 bg-red-500/15 text-red-700 dark:text-red-300">
            {t("{count} waiting", { count: totalHeld })}
          </Badge>
        )}
        {totalBusy > 0 && <Badge variant="secondary">{t("{count} working", { count: totalBusy })}</Badge>}
        <p className="w-full text-muted-foreground text-sm">
          {t(
            "When an Arena chat behind the LLM pool hits a Security Verification check, the tab is held open here. Click the check in the screenshot to click through in the bridge tab; the chat then resumes by itself.",
          )}
        </p>
      </div>

      {totalHeld > 0 && (
        <div className="mt-3 flex items-center gap-2 rounded-md border border-red-500/50 bg-red-500/10 px-3 py-2">
          <ExclaimBadge />
          <span className="font-medium text-red-700 text-sm dark:text-red-300">
            {t("{count} captcha(s) waiting — solve below", { count: totalHeld })}
          </span>
          <Button
            size="sm"
            variant="outline"
            className="ms-auto h-7 border-red-500/50 text-red-700 dark:text-red-300"
            onClick={jumpToCaptcha}
          >
            {t("View")}
          </Button>
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        {BRIDGES.map((b) => {
          const nCap = states[b]?.captcha_required ?? 0;
          const nBusy = normalizeSlots(states[b]).filter((s) => s.busy && !s.captcha).length;
          const isDown = down[b];
          let badge: React.ReactNode = null;
          if (isDown) {
            badge = <span className="text-muted-foreground">{t("(unreachable)")}</span>;
          } else if (nCap > 0) {
            badge = (
              <span className="ms-1 flex items-center gap-1">
                <ExclaimBadge size="sm" />
                <Badge className="bg-red-500/15 text-red-700 dark:text-red-300">{nCap}</Badge>
              </span>
            );
          } else if (nBusy > 0) {
            badge = (
              <Badge variant="secondary" className="ms-1">
                {nBusy}
              </Badge>
            );
          }
          return (
            <Button key={b} size="sm" variant={bridge === b ? "default" : "outline"} onClick={() => switchBridge(b)}>
              {t("Bridge {bridge}", { bridge: b })}
              {badge}
            </Button>
          );
        })}
        {selected && selected.captcha_required > 0 && (
          <span className="text-muted-foreground text-xs">
            {selected.wait_s === 0
              ? t("Holding until solved — no timeout.")
              : t("Holding for up to {s}s per chat.", { s: selected.wait_s ?? 0 })}
          </span>
        )}
      </div>

      {down[bridge] && (
        <p className="mt-3 text-muted-foreground text-sm">
          {t("Bridge {bridge} is unreachable right now.", { bridge })}
        </p>
      )}
      {!down[bridge] && selected && (
        <div className="mt-3 flex flex-col gap-4">
          {captchaSlots.map((s) => slotCard(s, "captcha"))}

          {busySlots.length > 0 && (
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-sm">{t("Working now")}</span>
                {busySlots.map((s) => (
                  <Button
                    key={s.slot}
                    size="sm"
                    variant={viewTarget?.slot === s.slot ? "default" : "outline"}
                    className="h-7"
                    onClick={() => setViewSlot(s.slot)}
                  >
                    {t("Bridge {bridge} · slot {slot}", { bridge, slot: s.slot })} · {activityLabel(s.activity)}
                  </Button>
                ))}
              </div>
              {viewTarget && slotCard(viewTarget, "live")}
            </div>
          )}

          {idleSlots.length > 0 && (
            <div>
              <span className="font-medium text-sm">{t("Idle")}</span>
              <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
                {idleSlots.map((s) => (
                  <span key={s.slot} className="text-muted-foreground text-xs">
                    {t("Bridge {bridge} · slot {slot}", { bridge, slot: s.slot })}
                    {s.model ? ` · ${s.model}` : ""}
                  </span>
                ))}
              </div>
              {captchaSlots.length === 0 && busySlots.length === 0 && (
                <p className="mt-2 text-muted-foreground text-sm">
                  {t("All chats idle on bridge {bridge}.", { bridge })}
                </p>
              )}
            </div>
          )}

          {slots.length === 0 && (
            <p className="text-muted-foreground text-sm">
              {t("No Arena captcha is being held on bridge {bridge} right now.", { bridge })}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
