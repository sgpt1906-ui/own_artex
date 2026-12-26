#!/usr/bin/env python3
"""Best-effort session alerts (webhook / phone push / Telegram / SMTP email).

Used by the ARTEX session workflow when checkpoints keep failing or a
session ends without a newer snapshot. All channels are optional and read
from the environment; with nothing configured the script just logs a warning
and exits 0 (alerts must never break a session).

Configuration (GitHub secrets/vars):
  ARTEX_ALERT_WEBHOOK_URL            any URL accepting POST JSON {title,message,...}
  ARTEX_NTFY_TOPIC                   secret: ntfy topic for true phone push
                                     (long random string; anyone knowing it can
                                     publish/subscribe — treat like a password)
  ARTEX_NTFY_BASE_URL                optional, default https://ntfy.sh
                                     (self-hosted ntfy server URL)
  ARTEX_NTFY_TOKEN                   optional bearer token (self-hosted auth)
  ARTEX_ALERT_TELEGRAM_BOT_TOKEN     secret
  ARTEX_ALERT_TELEGRAM_CHAT_ID       var or secret
  ARTEX_ALERT_SMTP_HOST              var (SMTP relay host)
  ARTEX_ALERT_SMTP_PORT              var (default 587)
  ARTEX_ALERT_SMTP_USERNAME          secret (optional)
  ARTEX_ALERT_SMTP_PASSWORD          secret (optional)
  ARTEX_ALERT_EMAIL_FROM             var
  ARTEX_ALERT_EMAIL_TO               var (comma-separated)
"""
from __future__ import annotations

import argparse
import json
import os
import smtplib
import sys
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path


def configured_channels(env: dict | None = None) -> list[str]:
    env = os.environ if env is None else env
    out = []
    if env.get("ARTEX_ALERT_WEBHOOK_URL", "").strip():
        out.append("webhook")
    if env.get("ARTEX_ALERT_TELEGRAM_BOT_TOKEN", "").strip() and env.get("ARTEX_ALERT_TELEGRAM_CHAT_ID", "").strip():
        out.append("telegram")
    if env.get("ARTEX_ALERT_SMTP_HOST", "").strip() and env.get("ARTEX_ALERT_EMAIL_FROM", "").strip() \
            and env.get("ARTEX_ALERT_EMAIL_TO", "").strip():
        out.append("email")
    if env.get("ARTEX_NTFY_TOPIC", "").strip():
        out.append("push")
    return out


def format_message(title: str, message: str, status: dict | None = None, severity: str = "error") -> str:
    lines = [f"[{severity.upper()}] {title}", "", message]
    if status:
        lines += ["", "Session status:"]
        for key in ("phase", "run_url", "restored_snapshot_id", "published_snapshot_id",
                    "last_checkpoint_at", "last_checkpoint_result", "checkpoint_failures",
                    "last_error", "hackerone_verdict"):
            val = status.get(key)
            if val not in (None, ""):
                lines.append(f"- {key}: {val}")
    run_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com") + "/" \
        + os.environ.get("GITHUB_REPOSITORY", "") + "/actions/runs/" + os.environ.get("GITHUB_RUN_ID", "")
    if os.environ.get("GITHUB_RUN_ID"):
        lines += ["", f"Run: {run_url}"]
    return "\n".join(lines)


def _post_json(url: str, payload: dict, timeout: int = 15) -> None:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (configured URL)
        resp.read(2000)


def send_webhook(title: str, text: str, status: dict | None) -> None:
    url = os.environ["ARTEX_ALERT_WEBHOOK_URL"].strip()
    _post_json(url, {"title": title, "text": text, "message": text, "status": status or {}})


def build_telegram_payload(chat_id: str, text: str) -> dict:
    return {"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True}


def send_telegram(title: str, text: str) -> None:
    token = os.environ["ARTEX_ALERT_TELEGRAM_BOT_TOKEN"].strip()
    chat_id = os.environ["ARTEX_ALERT_TELEGRAM_CHAT_ID"].strip()
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    data = urllib.parse.urlencode(build_telegram_payload(chat_id, text)).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 (fixed API host)
        resp.read(2000)


def _push_title(title: str) -> str:
    """HTTP header values must be latin-1 safe; keep the Title header ASCII."""
    cleaned = " ".join(str(title or "").split())
    cleaned = "".join(c if 32 <= ord(c) < 127 else "?" for c in cleaned)
    return cleaned[:120] or "ARTEX alert"


def build_push_request(title: str, text: str, severity: str = "error",
                       env: dict | None = None) -> tuple[str, dict, bytes]:
    """Build (url, headers, body) for an ntfy publish POST {base}/{topic}."""
    env = os.environ if env is None else env
    base = (env.get("ARTEX_NTFY_BASE_URL") or "https://ntfy.sh").strip().rstrip("/")
    topic = urllib.parse.quote((env.get("ARTEX_NTFY_TOPIC") or "").strip(), safe="")
    sev = (severity or "error").lower()
    tags = "rotating_light,warning" if sev in ("error", "critical") else ("warning" if sev == "warning" else "bell")
    priority = "5" if sev == "critical" else ("4" if sev in ("error", "warning") else "3")
    headers = {
        "Title": _push_title(title),
        "Tags": tags,
        "Priority": priority,
    }
    token = (env.get("ARTEX_NTFY_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = (text or "")[:3500].encode("utf-8", "replace")
    return f"{base}/{topic}", headers, body


def send_push(title: str, text: str, severity: str = "error") -> None:
    url, headers, body = build_push_request(title, text, severity)
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 (configured ntfy server)
        resp.read(2000)


def send_email(title: str, text: str) -> None:
    host = os.environ["ARTEX_ALERT_SMTP_HOST"].strip()
    port = int(os.environ.get("ARTEX_ALERT_SMTP_PORT", "587") or "587")
    user = os.environ.get("ARTEX_ALERT_SMTP_USERNAME", "").strip()
    password = os.environ.get("ARTEX_ALERT_SMTP_PASSWORD", "")
    sender = os.environ["ARTEX_ALERT_EMAIL_FROM"].strip()
    recipients = [r.strip() for r in os.environ["ARTEX_ALERT_EMAIL_TO"].split(",") if r.strip()]
    msg = EmailMessage()
    msg["Subject"] = title
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(text)
    with smtplib.SMTP(host, port, timeout=20) as smtp:
        smtp.starttls()
        if user:
            smtp.login(user, password)
        smtp.send_message(msg)


def send_alert(title: str, message: str, status: dict | None = None, severity: str = "error") -> list[str]:
    """Try every configured channel; return names that succeeded. Never raises."""
    text = format_message(title, message, status, severity)
    channels = configured_channels()
    if not channels:
        print("WARN: no alert channels configured "
              "(ARTEX_ALERT_WEBHOOK_URL / ARTEX_NTFY_TOPIC / ARTEX_ALERT_TELEGRAM_* / ARTEX_ALERT_SMTP_*); alert not sent.",
              file=sys.stderr)
        print(text)
        return []
    ok: list[str] = []
    senders = {
        "webhook": lambda: send_webhook(title, text, status),
        "push": lambda: send_push(title, text, severity),
        "telegram": lambda: send_telegram(title, text),
        "email": lambda: send_email(title, text),
    }
    for name in channels:
        try:
            senders[name]()
            ok.append(name)
            print(f"ALERT_SENT channel={name} title={title!r}")
        except Exception as exc:
            print(f"WARN: alert channel {name} failed: {exc}", file=sys.stderr)
    return ok


def load_status(path: str) -> dict | None:
    if not path:
        return None
    try:
        doc = json.loads(Path(path).read_text())
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Send a best-effort ARTEX session alert")
    ap.add_argument("--title", required=True)
    ap.add_argument("--message", required=True)
    ap.add_argument("--severity", default="error", choices=["info", "warning", "error", "critical"])
    ap.add_argument("--status-file", default=os.environ.get("ARTEX_STATUS_FILE", "/tmp/artex-status.json"))
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 when no channel is configured or all deliveries fail")
    args = ap.parse_args()
    ok = send_alert(args.title, args.message, load_status(args.status_file), args.severity)
    if args.strict and not ok:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
