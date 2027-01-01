"use client";

import * as React from "react";

import { Loader2Icon, RotateCwIcon, ShieldAlertIcon, ZoomInIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { ArenaCaptchaState } from "@/lib/types";
import { cn } from "@/lib/utils";

// Arena bridge panel (Function → Browser): every chat slot on bridges
// 1–3 behind the LLM pool, live. A chat parked on a Security
// Verification check pins to the top with a red "!"; solve it HERE by
// clicking the check in the tab's live view (each click lands in the
// real bridge tab, and the parked chat then resumes by itself).
// Working chats show their activity phase plus a live view of the tab.
// The bridge also pings ntfy on every new hold. See
// server/arenacaptcha_api.go (live.mjpg stream) and
// BrowserPool.slot_states in arena-bridge/arena_api_server.py.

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

function findSeq(buf: Uint8Array, seq: number[]): number {
  outer: for (let i = 0; i + seq.length <= buf.length; i++) {
    for (let j = 0; j < seq.length; j++) {
      if (buf[i + j] !== seq[j]) continue outer;
    }
    return i;
  }
  return -1;
}

// Live view of one bridge tab: fetches the MJPEG stream (multipart
// JPEG frames) with the API token and paints frames to a canvas.
// interactive renders clicks through to the caller (captcha tabs
// only); working tabs are view-only so a misclick can never disturb
// a running answer. Remount (key change) reconnects the stream.
function LiveView({
  bridge,
  slot,
  interactive,
  zoomed = false,
  onCanvasClick,
}: {
  bridge: number;
  slot: number;
  interactive: boolean;
  zoomed?: boolean;
  onCanvasClick?: (e: React.MouseEvent<HTMLCanvasElement>) => void;
}) {
  const canvasRef = React.useRef<HTMLCanvasElement>(null);
  const [status, setStatus] = React.useState<"loading" | "live" | "error">("loading");
  const wrapRef = React.useRef<HTMLDivElement>(null);

  // Zoomed to natural pixels the view scrolls; center it on the page
  // middle where the captcha modal lives.
  React.useEffect(() => {
    const el = wrapRef.current;
    if (el && zoomed && status === "live") {
      el.scrollLeft = Math.max(0, (el.scrollWidth - el.clientWidth) / 2);
    }
  }, [zoomed, status]);

  React.useEffect(() => {
    const ctrl = new AbortController();
    let cancelled = false;
    void (async () => {
      try {
        const resp = await api.arenaCaptchaLive(bridge, slot, ctrl.signal);
        if (!resp.ok || !resp.body) throw new Error(`live status ${resp.status}`);
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buf = new Uint8Array(0);
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          const merged = new Uint8Array(buf.length + value.length);
          merged.set(buf);
          merged.set(value, buf.length);
          buf = merged;
          for (;;) {
            const hEnd = findSeq(buf, [13, 10, 13, 10]);
            if (hEnd < 0) break;
            const header = decoder.decode(buf.slice(0, hEnd));
            const m = /Content-Length:\s*(\d+)/i.exec(header);
            if (!m) {
              buf = buf.slice(hEnd + 4);
              continue;
            }
            const len = Number(m[1]);
            const start = hEnd + 4;
            if (buf.length < start + len) break;
            const frame = buf.slice(start, start + len);
            buf = buf.slice(start + len);
            const canvas = canvasRef.current;
            if (!canvas || cancelled) continue;
            const bmp = await createImageBitmap(new Blob([frame], { type: "image/jpeg" }));
            canvas.width = bmp.width;
            canvas.height = bmp.height;
            const ctx = canvas.getContext("2d");
            if (ctx) ctx.drawImage(bmp, 0, 0);
            bmp.close();
            if (!cancelled) setStatus("live");
          }
        }
        if (!cancelled) setStatus((prev) => (prev === "live" ? prev : "error"));
      } catch {
        if (!cancelled) setStatus("error");
      }
    })();
    return () => {
      cancelled = true;
      ctrl.abort();
    };
  }, [bridge, slot]);

  return (
    <div ref={wrapRef} className={zoomed ? "overflow-x-auto" : ""}>
      <canvas
        ref={canvasRef}
        onClick={onCanvasClick}
        className={cn(
          zoomed ? "max-w-none rounded border" : "max-w-full rounded border",
          interactive ? "cursor-crosshair" : "cursor-default",
          status !== "live" && "hidden",
        )}
      />
      {status !== "live" && (
        <div className="flex items-center gap-2 rounded border p-6 text-muted-foreground text-sm">
          {status === "loading" ? (
            <>
              <Loader2Icon className="size-4 animate-spin" />
              {t("Loading live view…")}
            </>
          ) : (
            <span>{t("Live view unavailable — press Refresh to reconnect.")}</span>
          )}
        </div>
      )}
    </div>
  );
}

export function ArenaCaptchaPanel() {
  const [states, setStates] = React.useState<Partial<Record<number, ArenaCaptchaState>>>({});
  const [down, setDown] = React.useState<Record<number, boolean>>({});
  const [bridge, setBridge] = React.useState<number>(1);
  const [viewSlot, setViewSlot] = React.useState<number | null>(null);
  const [liveNonce, setLiveNonce] = React.useState<Record<string, number>>({});
  const [zoomSlots, setZoomSlots] = React.useState<Record<string, boolean>>({});
  const [controlSlots, setControlSlots] = React.useState<Record<string, boolean>>({});
  const [controlText, setControlText] = React.useState("");
  const [busy, setBusy] = React.useState<Record<string, boolean>>({});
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

  // Reconnect a slot's live stream (Refresh button, post-click).
  const refreshSlot = (slot: number) => {
    const key = `${bridge}:${slot}`;
    setLiveNonce((p) => ({ ...p, [key]: (p[key] ?? 0) + 1 }));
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

  // Clicks land only on captcha tabs or slots the operator has
  // explicitly taken full control of.
  const onViewClick = (e: React.MouseEvent<HTMLCanvasElement>, s: PanelSlot) => {
    const key = `${bridge}:${s.slot}`;
    if (!s.captcha && !controlSlots[key]) return;
    const canvas = e.currentTarget;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const w = s.viewport?.w || canvas.width || 1280;
    const h = s.viewport?.h || canvas.height || 900;
    const x = Math.round(((e.clientX - rect.left) / rect.width) * w);
    const y = Math.round(((e.clientY - rect.top) / rect.height) * h);
    setBusy((p) => ({ ...p, [key]: true }));
    void api
      .arenaCaptchaClick(bridge, s.slot, x, y)
      // No stream remount after a click: reconnecting blanks the view
      // for ~1-2s right when the user is checking whether a tile
      // registered (and invites a re-click that toggles it back off).
      // The 3s state poll still updates badges and hold state.
      .catch(() => {
        // The 3s state poll surfaces persistent problems.
      })
      .finally(() => setBusy((p) => ({ ...p, [key]: false })));
  };

  // Full-control typing: text lands in the tab's focused element
  // (click the composer first), Enter optionally submits it.
  const sendControlText = (s: PanelSlot, enter: boolean) => {
    const key = `${bridge}:${s.slot}`;
    if (!controlText || busy[key]) return;
    setBusy((p) => ({ ...p, [key]: true }));
    void api
      .arenaCaptchaType(bridge, s.slot, controlText, enter)
      .then(() => {
        if (enter) setControlText("");
      })
      .catch(() => {
        // The 3s state poll surfaces persistent problems.
      })
      .finally(() => setBusy((p) => ({ ...p, [key]: false })));
  };

  const slotCard = (s: PanelSlot, mode: "captcha" | "live") => {
    const key = `${bridge}:${s.slot}`;
    const isBusy = busy[key];
    const isCaptcha = mode === "captcha";
    const control = !!controlSlots[key];
    let sinceText: string | null = null;
    if (s.since) {
      sinceText = isCaptcha
        ? t("waiting since {when}", { when: sinceLabel(s.since) })
        : t("working since {when}", { when: sinceLabel(s.since) });
    }
    let caption = isCaptcha
      ? t(
          "Click the checkbox or challenge tiles in the live view — each click lands in the real bridge tab. Use Refresh if the page changed.",
        )
      : t(
          "Live view of the working tab (bridge {bridge} · slot {slot}). Clicks are only sent on captcha tabs so a running answer is not disturbed.",
          { bridge, slot: s.slot },
        );
    if (!isCaptcha && control) {
      caption = t(
        "Full control: clicks and typing land in the real bridge tab. The running chat continues in the background — your clicks can disturb it. Release control when done.",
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
          {isCaptcha || control ? (
            <Button
              size="sm"
              variant="outline"
              className="h-7"
              onClick={() => setZoomSlots((p) => ({ ...p, [key]: !p[key] }))}
            >
              <ZoomInIcon className="size-3.5" />
              {zoomSlots[key] ? t("Fit width") : t("Zoom 1:1")}
            </Button>
          ) : null}
          {!isCaptcha ? (
            <Button
              size="sm"
              variant={control ? "default" : "outline"}
              className="h-7"
              onClick={() => setControlSlots((p) => ({ ...p, [key]: !p[key] }))}
            >
              {control ? t("Release control") : t("Take control")}
            </Button>
          ) : null}
        </div>
        <LiveView
          key={`${bridge}:${s.slot}:${liveNonce[key] ?? 0}`}
          bridge={bridge}
          slot={s.slot}
          interactive={isCaptcha || control}
          zoomed={!!zoomSlots[key]}
          onCanvasClick={isCaptcha || control ? (e) => onViewClick(e, s) : undefined}
        />
        <p className="mt-2 text-muted-foreground text-xs">{caption}</p>
        {!isCaptcha && control ? (
          <div className="mt-2 flex gap-2">
            <Input
              value={controlText}
              onChange={(e) => setControlText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") sendControlText(s, true);
              }}
              placeholder={t("Type into the tab…")}
              disabled={isBusy}
              className="h-8"
            />
            <Button
              size="sm"
              variant="outline"
              className="h-8 shrink-0"
              disabled={isBusy || !controlText}
              onClick={() => sendControlText(s, false)}
            >
              {t("Type")}
            </Button>
            <Button
              size="sm"
              className="h-8 shrink-0"
              disabled={isBusy || !controlText}
              onClick={() => sendControlText(s, true)}
            >
              {t("Type + Enter")}
            </Button>
          </div>
        ) : null}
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
