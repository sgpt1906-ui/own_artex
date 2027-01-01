#!/usr/bin/env python3
"""Seed arena.ai session cookies into the bridge Chromium profile over CDP.

The gateway drives a headed Chromium under Xvfb, so there is no interactive
display to click through Arena's magic-link login. Instead, export your
logged-in arena.ai cookies from a normal browser (e.g. the "Get cookies.txt
LOCALLY" extension) and inject them here with CDP Network.setCookies. The
profile then persists them like any other login (and they ride the normal
Drive snapshot because the profile lives under data/).

Usage:
    # inside the sidecar (CDP is loopback-only there; launches Chromium
    # locally through the gateway profile when it is not already running):
    docker compose exec -T arena-bridge python3 /opt/arena-bridge/arena_seed_cookies.py cookies.txt

    # boot-time auto-seed used by the sidecar entrypoint; no-op when absent:
    python3 arena_seed_cookies.py --seed-if-present /app/data/arena-bridge/cookies.txt

--cdp exists for local development against a manually launched Chromium.

Accepts Netscape cookies.txt and JSON cookie exports. Only arena.ai cookies
are injected. Prints counts + a login verdict, never cookie values.
"""
import argparse
import json
import os
import sys
import time
import urllib.request
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import arena_api_server as srv  # noqa: E402

# websockets is imported lazily in CdpClient.connect so the cookie parsers
# (and their tests) work in environments without the package installed.


def parse_cookies_txt(text):
    """Netscape cookies.txt -> list of CDP cookie dicts (values kept verbatim)."""
    out = []
    for line in text.splitlines():
        http_only = line.startswith("#HttpOnly_")
        if http_only:
            line = line[len("#HttpOnly_"):]
        elif not line.strip() or line.startswith("#"):
            continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 7:
            continue
        domain, _flag, path, secure, expires, name = parts[:6]
        value = "\t".join(parts[6:])
        if not name:
            continue
        c = {"name": name, "value": value, "domain": domain, "path": path or "/",
             "secure": secure.strip().upper() == "TRUE", "httpOnly": http_only}
        try:
            exp = int(expires)
            if exp > 0:
                c["expires"] = exp
        except ValueError:
            pass
        out.append(c)
    return out


def parse_cookies_json(text):
    """Browser-extension / CDP JSON export -> list of CDP cookie dicts."""
    data = json.loads(text)
    if isinstance(data, dict):  # tolerate {"cookies": [...]} wrappers
        data = data.get("cookies") or []
    out = []
    for it in data if isinstance(data, list) else []:
        if not isinstance(it, dict) or not it.get("name"):
            continue
        c = {"name": str(it["name"]), "value": str(it.get("value", "")),
             "domain": str(it.get("domain", "")), "path": str(it.get("path") or "/"),
             "secure": bool(it.get("secure", False)), "httpOnly": bool(it.get("httpOnly", False))}
        exp = it.get("expires")
        try:
            if exp is not None and int(exp) > 0:
                c["expires"] = int(exp)
        except (TypeError, ValueError):
            pass
        same = it.get("sameSite")
        if same in ("Lax", "Strict", "None"):
            c["sameSite"] = same
        out.append(c)
    return out


def load_cookies(path):
    text = open(path, encoding="utf-8").read()
    stripped = text.lstrip()
    cookies = parse_cookies_json(text) if stripped[:1] in ("[", "{") else parse_cookies_txt(text)
    keep = [c for c in cookies if (c.get("domain") or "").lower().endswith("arena.ai")]
    return keep, len(cookies)


class CdpClient:
    """Minimal CDP client for cookie injection + login verdict."""

    def __init__(self, cdp_base):
        p = urlparse(cdp_base)
        self.base = f"http://{p.netloc}"
        self.host = p.hostname or "127.0.0.1"
        self.ws = None
        self._id = 0

    def _targets(self):
        with urllib.request.urlopen(self.base + "/json", timeout=5) as r:
            return json.loads(r.read())

    def connect(self):
        last = None
        for _ in range(40):
            try:
                targets = self._targets()
                break
            except Exception as e:  # noqa: BLE001
                last = e
                time.sleep(0.5)
        else:
            raise RuntimeError(f"CDP not reachable at {self.base}: {last}")
        pages = [t for t in targets if t.get("type") == "page" and "arena.ai" in t.get("url", "")]
        if not pages:
            pages = [t for t in targets if t.get("type") == "page"]
        if not pages:
            raise RuntimeError("no page target in Chromium")
        url = pages[0]["webSocketDebuggerUrl"]
        # CDP advertises the in-container bind host (127.0.0.1); rewrite it to
        # the host the operator actually used so cross-container seeding works.
        parsed = urlparse(url)
        url = parsed._replace(netloc=f"{self.host}:{parsed.port}").geturl()
        from websockets.sync.client import connect as ws_connect
        self.ws = ws_connect(url, max_size=50_000_000, ping_timeout=None, close_timeout=3)
        self.send("Page.enable")
        self.send("Network.enable")

    def send(self, method, **params):
        self._id += 1
        mid = self._id
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        deadline = time.time() + 60
        while time.time() < deadline:
            m = json.loads(self.ws.recv(timeout=max(1, deadline - time.time())))
            if m.get("id") == mid:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m.get("result", {})
        raise RuntimeError(f"{method}: timeout")

    def eval(self, expr):
        r = self.send("Runtime.evaluate", expression=expr, awaitPromise=True,
                      returnByValue=True, userGesture=True)
        if "exceptionDetails" in r:
            return None
        return r.get("result", {}).get("value")

    def set_cookies(self, cookies):
        ok = fail = 0
        for c in cookies:
            try:
                r = self.send("Network.setCookie", **c)
                if r.get("success", True):
                    ok += 1
                else:
                    fail += 1
            except Exception:  # noqa: BLE001
                fail += 1
        return ok, fail

    def _auth_cookie_present(self):
        """True/False from the browser cookie store, None when unavailable."""
        try:
            r = self.send("Network.getAllCookies")
        except Exception:  # noqa: BLE001
            return None
        names = {c.get("name") for c in r.get("cookies", [])
                 if "arena.ai" in (c.get("domain") or "")}
        return bool(names & {"arena-auth-prod-v1.1", "arena-auth-prod-v1.0"})

    def logged_in_verdict(self, timeout=25):
        self.send("Page.navigate", url="https://arena.ai/direct")
        end = time.time() + timeout
        verdict = "unknown"
        while time.time() < end:
            time.sleep(1.0)
            body = self.eval("(document.body.innerText||'').slice(0,3000)") or ""
            landing = ("Continue with Google" in body
                       or "Sign up for free" in body)
            if landing:
                # The server strips auth cookies it rejects, so the
                # store is the ground truth: a surviving auth cookie
                # means the session was accepted despite promo copy.
                if self._auth_cookie_present():
                    verdict = "LOGGED IN"
                else:
                    verdict = "NOT logged in (cookies rejected or incomplete)"
                break
            if self.eval("!!document.querySelector('[contenteditable=true]')"):
                auth = self._auth_cookie_present()
                if auth is False:
                    # Anonymous /direct also renders an editor, so its
                    # presence alone proves nothing. Without a surviving
                    # auth cookie the seed did not take; keep polling
                    # until timeout and report unknown (the caller then
                    # keeps cookies.txt for a later retry).
                    continue
                verdict = "LOGGED IN"
                break
        return verdict


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cookies_file", nargs="?")
    ap.add_argument("--cdp", default="http://127.0.0.1:9340",
                    help="Chromium CDP base URL (default localhost:9340)")
    ap.add_argument("--seed-if-present", metavar="PATH",
                    help="seed from PATH when it exists (exit 0 silently otherwise); "
                         "the file is removed after a successful seed")
    ap.add_argument("--chrome-port", type=int, default=9340,
                    help="CDP port for locally launching Chromium (with --cdp localhost)")
    args = ap.parse_args()

    path = args.seed_if_present or args.cookies_file
    if not path:
        ap.error("cookies file required (or --seed-if-present)")
    if args.seed_if_present and not os.path.exists(path):
        print(f"[arena-seed] {path} absent; skipping")
        return 0
    cookies, total = load_cookies(path)
    print(f"[arena-seed] parsed {total} cookies, {len(cookies)} for arena.ai")
    if not cookies:
        print("[arena-seed] ERROR: no arena.ai cookies in file")
        return 2

    parsed = urlparse(args.cdp)
    client = CdpClient(args.cdp)
    try:
        client.connect()
    except Exception:
        if parsed.hostname not in (None, "127.0.0.1", "localhost"):
            raise
        # Local CDP down: launch the gateway browser (same flags/profile).
        print("[arena-seed] Chromium not running; launching it via the gateway profile")
        srv.Chromium(chrome_port=args.chrome_port).launch()
        client.connect()

    ok, fail = client.set_cookies(cookies)
    print(f"[arena-seed] setCookie ok={ok} fail={fail}")
    verdict = client.logged_in_verdict()
    print(f"[arena-seed] arena.ai/direct verdict: {verdict}")
    if verdict.startswith("LOGGED IN") and args.seed_if_present:
        try:
            os.unlink(path)
            print(f"[arena-seed] removed {path} after successful seed")
        except OSError:
            pass
    return 0 if ok and verdict == "LOGGED IN" else 1


if __name__ == "__main__":
    sys.exit(main())
