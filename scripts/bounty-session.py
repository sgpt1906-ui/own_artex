#!/usr/bin/env python3
"""Bounty-mode session bootstrap (runs INSIDE the artex container).

What it does, in order:
  1. Verifies full HackerOne connectivity with the h1 tool's ``diagnose``
     action and classifies the token (Hacker token OK / Customer-only /
     no credentials / unreachable). The verdict is written to
     ``/app/data/h1_work/bounty_session_health.json`` (persisted by the
     Drive snapshot) and printed for the GitHub step summary.
  2. For every configured program handle: refreshes the structured-scope
     snapshot (``scope_diff`` -> added/removed/changed assets) and saves a
     trimmed program summary (name, submission requirements, scope count)
     for the agents to read.
  3. Syncs the status of already-submitted reports (``sync_reports``).
  4. Previews the guarded submission queue in dry-run ONLY
     (``auto_submit`` with confirm=false, dry_run=true). Nothing is ever
     submitted by this script.
  5. Optionally creates ONE deduped "Verify -> Triage -> Report Backlog"
     ARTEX task from the power-up task template (skipped if a task with
     today's marker name already exists).

Safety contract:
  * This script is best-effort by design: it always exits 0 and reports
    problems as warnings, so a HackerOne outage can never kill a 6h session
    before the watch loop starts.
  * No credential material is printed or written to the health file.
  * Program handles come from the BOUNTY_H1_PROGRAMS env var (comma/space
    separated) merged with /app/data/h1_work/programs.txt (one handle per
    line, '#' comments allowed). Invalid handles are dropped.
"""
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = os.environ.get("ARTEX_LOCAL_URL", "http://127.0.0.1:8787").rstrip("/")
H1_TOOL = os.environ.get("H1_TOOL_PATH", "/tmp/h1.py")
STATE_DIR = Path(os.environ.get("H1_STATE_DIR", "/app/data/h1_work"))
PROGRAMS_FILE = STATE_DIR / "programs.txt"
HEALTH_FILE = STATE_DIR / "bounty_session_health.json"
HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")
MAX_HANDLES = 10
BACKLOG_TEMPLATE_HINTS = ("verify", "triage", "backlog")


def _clean_handles(raw_items):
    out, bad = [], []
    seen = set()
    for raw in raw_items:
        for part in re.split(r"[\s,;]+", str(raw or "")):
            h = part.strip().strip("/").lower()
            if not h or h.startswith("#"):
                continue
            if not HANDLE_RE.match(h):
                bad.append(part)
                continue
            if h not in seen:
                seen.add(h)
                out.append(h)
    return out, bad


def parse_handles(env_value, file_text):
    """Merge handles from the env var and the programs file (env first)."""
    file_items = []
    for line in (file_text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            file_items.append(line)
    handles, bad = _clean_handles([env_value or ""] + file_items)
    return handles[:MAX_HANDLES], bad


def classify_diagnose(diag):
    """Map an h1 ``diagnose`` result to a short verdict string."""
    if not isinstance(diag, dict):
        return "diagnose_failed"
    if not diag.get("credentials_configured", True):
        return "no_credentials"
    checks = diag.get("checks") or {}
    hacker_ok = bool((checks.get("hacker_me") or {}).get("ok"))
    customer_ok = bool((checks.get("customer_me") or {}).get("ok"))
    if hacker_ok:
        return "hacker_token_ok"
    if customer_ok:
        return "customer_token_only"
    if diag.get("error"):
        return "diagnose_failed"
    return "unreachable_or_unauthorized"


def task_list_contains(tasks, marker):
    """True if any task name/description already carries this marker."""
    for t in tasks or []:
        if not isinstance(t, dict):
            continue
        for key in ("name", "description"):
            if marker and marker in str(t.get(key) or ""):
                return True
    return False


def request(method, path, body=None, token=None, timeout=60, accept_error=False):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if hasattr(exc, "read") else ""
        if accept_error:
            try:
                return exc.code, (json.loads(raw) if raw else {})
            except Exception:
                return exc.code, {}
        raise RuntimeError(f"{method} {path}: HTTP {exc.code}: {raw[:200]}") from None


def login(password):
    _, auth = request("POST", "/api/auth/login", {"username": "ARTEX", "password": password})
    return auth["token"]


def run_h1(payload, timeout=240):
    """Run the h1 custom tool exactly as ARTEX would (JSON in, JSON out)."""
    if not Path(H1_TOOL).is_file():
        return {"error": f"h1 tool not present at {H1_TOOL}"}
    try:
        proc = subprocess.run(
            [sys.executable, H1_TOOL],
            input=json.dumps(payload),
            capture_output=True, text=True, timeout=timeout,
        )
    except Exception as exc:  # subprocess timeout, OSError, ...
        return {"error": f"h1 tool failed to run: {exc}"}
    raw = (proc.stdout or "").strip()
    if not raw:
        return {"error": f"h1 tool produced no output (rc={proc.returncode}): {(proc.stderr or '')[:200]}"}
    try:
        out = json.loads(raw)
        return out if isinstance(out, dict) else {"error": "h1 tool returned non-object JSON"}
    except Exception:
        return {"error": f"h1 tool output was not JSON: {raw[:200]}"}


def _save_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True, default=str)
    os.replace(tmp, path)


def maybe_create_backlog_task(token, health):
    """Create today's Verify->Triage->Report backlog task once (deduped)."""
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    marker = f"H1-Backlog-{today}"
    name = f"H1 Backlog Verify-Triage-Report {marker}"
    try:
        _, resp = request("GET", "/api/tasks", token=token)
        tasks = resp.get("tasks") if isinstance(resp, dict) else resp
        if task_list_contains(tasks, marker):
            health["backlog_task"] = {"created": False, "reason": "already exists today", "marker": marker}
            print(f"BOUNTY backlog task for {today} already exists; skipping")
            return
        _, tpl_resp = request("GET", "/api/task-templates", token=token)
        templates = tpl_resp.get("templates") if isinstance(tpl_resp, dict) else tpl_resp
        tpl = None
        for t in templates or []:
            if isinstance(t, dict) and all(h in str(t.get("name") or "").lower() for h in BACKLOG_TEMPLATE_HINTS):
                tpl = t
                break
        if tpl:
            payload = {
                "name": name,
                "description": tpl.get("description") or name,
                "goal": tpl.get("goal") or "",
            }
        else:
            payload = {
                "name": name,
                "description": name,
                "goal": (
                    "Work the HackerOne backlog for every pending ARTEX finding: "
                    "re-verify with fresh recorded traffic (retester), triage against "
                    "the h1-program-rubric and h1-duplicate-hunter skills, check scope "
                    "with the h1 tool (scope_check), then queue report-ready findings "
                    "with h1 queue_submit (dry-run). Never submit without explicit "
                    "owner confirmation."
                ),
            }
        code, body = request("POST", "/api/tasks", payload, token=token, accept_error=True)
        created = code in (200, 201)
        health["backlog_task"] = {
            "created": created,
            "marker": marker,
            "template": (tpl or {}).get("name"),
            "http_status": code,
            "task_id": (body.get("id") or body.get("task_id")) if isinstance(body, dict) else None,
        }
        print(f"BOUNTY backlog task created={created} http={code} marker={marker}")
    except Exception as exc:
        health["backlog_task"] = {"created": False, "error": str(exc)[:300]}
        print(f"WARN: backlog task step failed: {exc}", file=sys.stderr)


def main():
    health = {
        "mode": "bounty",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "submit_performed": False,
    }
    print("BOUNTY session bootstrap starting (submit_performed=False always)")

    # --- program handles -------------------------------------------------
    file_text = ""
    try:
        file_text = PROGRAMS_FILE.read_text(encoding="utf-8")
    except Exception:
        file_text = ""
    handles, bad = parse_handles(os.environ.get("BOUNTY_H1_PROGRAMS", ""), file_text)
    health["h1_programs"] = handles
    health["invalid_handles_dropped"] = bad[:20]
    if bad:
        print(f"BOUNTY dropped invalid program handle(s): {bad[:5]}")
    print(f"BOUNTY h1_programs={handles or '(none configured)'}")

    # --- 1. HackerOne connectivity --------------------------------------
    diag_payload = {"action": "diagnose"}
    if handles:
        diag_payload["handle"] = handles[0]
    diag = run_h1(diag_payload)
    verdict = classify_diagnose(diag)
    health["h1_verdict"] = verdict
    health["h1_credentials_configured"] = bool(diag.get("credentials_configured")) if isinstance(diag, dict) else False
    checks = diag.get("checks") or {}
    health["h1_checks"] = {
        k: {"status": v.get("status"), "ok": bool(v.get("ok"))}
        for k, v in checks.items() if isinstance(v, dict)
    }
    if isinstance(diag.get("conclusion"), str):
        health["h1_conclusion"] = diag["conclusion"][:400]
    print(f"BOUNTY h1_verdict={verdict}")
    if verdict == "hacker_token_ok":
        me = run_h1({"action": "me"}, timeout=60)
        health["h1_me_status"] = me.get("status")
        print(f"BOUNTY h1 me/status={me.get('status')}")
    elif verdict == "customer_token_only":
        print("WARN: HackerOne token is Customer/program type; hacker actions "
              "(me/my_reports/submit) unavailable. Use a Hacker API token for "
              "full connectivity.", file=sys.stderr)
    elif verdict == "no_credentials":
        print("WARN: HACKERONE_API_USERNAME/TOKEN not set in container env; "
              "HackerOne connectivity unavailable this session.", file=sys.stderr)

    hacker_ok = verdict == "hacker_token_ok"

    # --- 2. per-program scope refresh + saved program summaries ----------
    if hacker_ok and handles:
        health["programs"] = {}
        for handle in handles:
            entry = {}
            diff = run_h1({"action": "scope_diff", "handle": handle}, timeout=180)
            entry["scope_diff_status"] = diff.get("status")
            entry["scope_count"] = diff.get("scope_count")
            entry["scope_changes"] = diff.get("changes_count")
            entry["first_snapshot"] = diff.get("first_snapshot")
            if diff.get("error"):
                entry["scope_diff_error"] = str(diff["error"])[:300]
            prog = run_h1({"action": "program", "handle": handle}, timeout=120)
            if isinstance(prog.get("program"), dict):
                entry["program"] = prog["program"]
                try:
                    _save_json(STATE_DIR / "programs" / f"{handle}.json", {
                        "fetched_at": health["generated_at"],
                        "handle": handle,
                        "program": prog["program"],
                        "scope_count": diff.get("scope_count"),
                        "scope_changes": diff.get("changes_count"),
                    })
                except Exception as exc:
                    entry["program_save_warning"] = str(exc)[:200]
            elif prog.get("error"):
                entry["program_error"] = str(prog["error"])[:300]
            health["programs"][handle] = entry
            print(f"BOUNTY program={handle} scopes={entry.get('scope_count')} "
                  f"scope_changes={entry.get('scope_changes')} status={entry.get('scope_diff_status')}")
    elif handles:
        health["programs_skipped"] = f"scope refresh skipped (h1_verdict={verdict})"

    # --- 3. submitted-report outcome sync --------------------------------
    if hacker_ok:
        sync = run_h1({"action": "sync_reports"}, timeout=180)
        health["sync_reports"] = {
            "status": sync.get("status"),
            "report_count": sync.get("report_count"),
            "new": len(sync.get("new_reports") or []),
            "changed": len(sync.get("changed_reports") or []),
            "missing_from_list": len(sync.get("missing_from_list") or []),
            "state_counts": sync.get("state_counts") or {},
        }
        if sync.get("error"):
            health["sync_reports"]["error"] = str(sync["error"])[:300]
        print(f"BOUNTY sync_reports reports={sync.get('report_count')} "
              f"new={health['sync_reports']['new']} changed={health['sync_reports']['changed']}")

        # --- 4. submission queue dry-run preview (never submits) ----------
        subs = run_h1({"action": "submissions"}, timeout=60)
        pending = subs.get("queue_pending") or []
        health["submit_queue_pending"] = len(pending)
        if pending:
            preview = run_h1({"action": "auto_submit", "confirm": False, "dry_run": True}, timeout=180)
            health["submit_queue_preview"] = {
                "dry_run": preview.get("dry_run"),
                "would_submit": len(preview.get("would_submit") or []),
                "skipped": len(preview.get("skipped") or []),
            }
            print(f"BOUNTY submit queue pending={len(pending)} "
                  f"would_submit(dry-run)={health['submit_queue_preview']['would_submit']}")
        else:
            print("BOUNTY submit queue pending=0")

    # --- 5. optional deduped backlog task ---------------------------------
    want_backlog = os.environ.get("BOUNTY_CREATE_BACKLOG_TASK", "false").strip().lower() == "true"
    password = os.environ.get("ARTEX_ADMIN_PASSWORD", "")
    if want_backlog and password:
        try:
            token = login(password)
            maybe_create_backlog_task(token, health)
        except Exception as exc:
            health["backlog_task"] = {"created": False, "error": f"login failed: {exc}"[:300]}
            print(f"WARN: backlog task login failed: {exc}", file=sys.stderr)
    elif want_backlog:
        health["backlog_task"] = {"created": False, "reason": "ARTEX_ADMIN_PASSWORD not passed to container"}
        print("WARN: backlog task requested but admin password unavailable in container env", file=sys.stderr)

    # --- health file (persisted in Drive snapshot) -------------------------
    try:
        _save_json(HEALTH_FILE, health)
        print(f"BOUNTY_HEALTH_FILE={HEALTH_FILE}")
    except Exception as exc:
        print(f"WARN: could not write health file: {exc}", file=sys.stderr)
    print("BOUNTY session bootstrap done (non-fatal by design)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # last-resort guard: never kill the session here
        print(f"WARN: bounty-session bootstrap error (session continues): {exc}", file=sys.stderr)
        raise SystemExit(0)
