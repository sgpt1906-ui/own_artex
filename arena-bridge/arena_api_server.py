#!/usr/bin/env python3
"""
ArenPi (Arena.ai web-chat -> local HTTP API wrapper).

Drives a real, logged-in headed Chromium (CDP) on arena.ai's Direct chat:
each POSTed request opens a fresh Direct chat, selects the requested model,
types the prompt, submits it, waits for the streamed answer, extracts it from
the DOM and returns it as an OpenAI-style chat completion. Requests are
run through the pool slots (ARENA_BROWSER_SLOTS, default 5 parallel tabs).

Usage:
    python3 arena_api_server.py [--port 8799] [--chrome-port 9340]

Configuration via environment (all optional):
    ARENA_PROFILE_DIR    Chromium user-data-dir holding the logged-in Arena
                         session (default: ./arena-profile next to this file)
    ARENA_API_KEY_FILE   gateway key file, load-or-created there
                         (default: <profile parent>/arena_api_key.txt)
    ARENA_API_KEY        gateway key directly (wins over the file)
    ARENA_CHROME_BIN     Chromium binary (default: first found of system
                         chromium/google-chrome, then the Playwright cache)
    ARENA_BRIDGE_BIND    HTTP bind address (default 127.0.0.1; the ARTEX
                         compose sidecar sets 0.0.0.0 on its private network)
    ARENA_BRIDGE_PORT    HTTP port when --port is not given (default 8799)
    ARENA_CHAT_TIMEOUT   seconds to wait for one Arena answer (default 600)
    ARENA_API_SUBMIT     submit via Arena's streaming API from page context
                         (create-evaluation / post-to-evaluation with a fresh
                         reCAPTCHA v3 token) instead of the editor; oversized
                         prompts are split into sequential same-thread messages
                         (default 1; 0 = classic editor submit only)
    ARENA_API_MSG_CAP    max chars per API message before chunking (default
                         100000; server rejects ~120k+, frames 211-213)
    ARENA_API_STREAM_WAIT_S  per-chunk stream wait cap in seconds (default 180)
    ARENA_NO_PROGRESS_TIMEOUT  abort when no generating/answer progress is
                         seen for this many seconds (default 60; 0 = off).
                         Actively-generating long answers are unaffected.
    ARENA_CAPTCHA_WAIT   seconds to park a request on a Security
                         Verification check for in-tab solving before
                         failing (default 180; 0 = hold until solved,
                         for manual solving in the ARTEX UI; <0 = fail fast)
    ARENA_CAPTCHA_NOTIFY_TOPIC/_SERVER/_TOKEN  ntfy topic (and optional
                         server/token) pinged when a hold starts, so the
                         operator knows to open ARTEX and solve the check
    ARENA_BRIDGE_NAME    label used in notifications (default arena-bridge)
    ARENA_CAPTCHA_SOLVER_URL/_MODEL/_KEY  optional OpenAI-compatible
                         vision endpoint that suggests captcha click
                         points from screenshots (unset = manual only;
                         reCAPTCHA image challenges are not reliably
                         solvable this way — manual solving is primary)
    ARENA_SLOT_WAIT_TIMEOUT seconds to wait for a free browser slot
                         (default: ARENA_CHAT_TIMEOUT + 120)
    ARENA_BROWSER_SLOTS  parallel tabs in the one Chromium (default 5)
    DISPLAY              X display for the headed browser (default :99)

Endpoints:
    POST /v1/chat/completions   OpenAI-compatible {"model": "...", "messages": [...]} or {"prompt": "..."}
    POST /ask                   {"prompt": "...", "model": "..."} -> {"ok", "response", ...}
    GET  /v1/models             model ids exposed by the Arena model picker
    GET  /health                {"ok": true, ...}
"""
import argparse, base64, hmac, inspect, json, os, queue, re, secrets, subprocess, sys, threading, time, urllib.error, urllib.parse, urllib.request, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# websockets is imported lazily inside ArenaBrowser.ensure: the HTTP layer
# and the pure prompt/tool-protocol functions must stay importable (and
# testable) in environments without the package; only real browser driving
# needs it. The ARTEX image ships websockets==15.0.1 from the hashed lock.

def _find_chrome_bin():
    """Locate a headed-capable Chromium: env override, system browsers, then
    the Playwright cache layout shipped in the ARTEX image (the full chromium
    build, which can run headed under Xvfb, is preferred over the
    headless-only shell)."""
    import glob as _glob
    env = (os.environ.get("ARENA_CHROME_BIN") or "").strip()
    if env:
        return env
    for cand in ("/usr/bin/chromium", "/usr/bin/chromium-browser",
                 "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable"):
        if os.path.exists(cand):
            return cand
    # Playwright cache layouts: PLAYWRIGHT_BROWSERS_PATH wins (the ARTEX image
    # sets it), then the default per-user caches. Newer Playwright uses
    # chrome-linux64/, older used chrome-linux/ — try both, headed first.
    roots = []
    pb = (os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or "").strip()
    if pb:
        roots.append(pb)
    for r in ("/root/.cache/ms-playwright",
              os.path.expanduser("~/.cache/ms-playwright")):
        if r not in roots:
            roots.append(r)
    for root in roots:
        for pat in (f"{root}/chromium-*/chrome-linux64/chrome",
                    f"{root}/chromium-*/chrome-linux/chrome",
                    f"{root}/chromium_headless_shell-*/chrome-linux64/headless_shell",
                    f"{root}/chromium_headless_shell-*/chrome-linux/headless_shell"):
            hits = sorted(_glob.glob(pat))
            if hits:
                return hits[-1]
    return "/usr/bin/chromium"


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROFILE = os.environ.get("ARENA_PROFILE_DIR") or os.path.join(BASE_DIR, "arena-profile")
CHROME_BIN = _find_chrome_bin()
PROFILE_PARENT = os.path.dirname(os.path.abspath(PROFILE))
LOG = os.path.join(PROFILE_PARENT, "arena-chrome.log")
API_KEY_FILE = os.environ.get("ARENA_API_KEY_FILE") or os.path.join(PROFILE_PARENT, "arena_api_key.txt")
def _int_env(name, default):
    try:
        return int(os.environ.get(name) or default)
    except (TypeError, ValueError):
        return int(default)


CHAT_TIMEOUT = _int_env("ARENA_CHAT_TIMEOUT", "600")
# Stuck watchdog: if Arena shows no sign of life (no Stop/generating
# button, no assistant text) for this long after sending, abort instead
# of holding the slot for the full CHAT_TIMEOUT. 60s is loss-free in
# practice: lock/error blocks fail fast in seconds (see chat()), and a
# genuinely generating answer keeps the watchdog fed via the Stop
# button / growing text, so long answers still get CHAT_TIMEOUT.
NO_PROGRESS_TIMEOUT = _int_env("ARENA_NO_PROGRESS_TIMEOUT", "60")
# CAPTCHA hold: when Arena shows a Security Verification check, park the
# request (tab stays open) so the check can be solved in the tab itself —
# primarily by the operator through ARTEX's browser captcha surface
# (GET /captcha/state, GET /captcha/screenshot.jpg, POST /captcha/click;
# proxied by ARTEX at /api/arena-captcha/*), optionally assisted by the
# vision-LLM solver below. >0 bounds the hold to that many seconds;
# 0 holds until the check clears (manual mode: the operator gets an ntfy
# ping via _notify_captcha_hold and solves it in the ARTEX UI, however
# long that takes); <0 disables the hold (fail fast).
CAPTCHA_WAIT = _int_env("ARENA_CAPTCHA_WAIT", "180")
SLOT_WAIT_TIMEOUT = _int_env("ARENA_SLOT_WAIT_TIMEOUT", str(CHAT_TIMEOUT + 120))
# Page-context API submission (see ArenaBrowser._api_submit): the Arena
# editor silently stops committing past ~110-120k chars (frames 194-205)
# and the server rejects single messages above ~120k chars (frames
# 211-213), so prompts are POSTed to Arena's own streaming endpoints and
# oversized ones split into sequential <=CAP-char messages in one thread.
API_SUBMIT = os.environ.get("ARENA_API_SUBMIT", "1") not in ("0", "false", "False", "no")
try:
    API_MSG_CAP = max(10000, int(os.environ.get("ARENA_API_MSG_CAP", "100000")))
except ValueError:
    API_MSG_CAP = 100000
API_STREAM_WAIT_S = _int_env("ARENA_API_STREAM_WAIT_S", "180")
# Hard ceiling for tabs in ONE Chromium process. The compose default of 20
# is honored; beyond ~32 tabs a single Chromium becomes the fragile part,
# so scale-out belongs to extra bridge containers/accounts (see
# docker-compose.arena-fleet.yml), not to ever-more tabs here.
MAX_SLOTS = 32
DISPLAY_VALUE = os.environ.get("DISPLAY") or ":99"

# Process-local counters surfaced at GET /metrics. Deliberately tiny: the
# ARTEX-side llmpool owns routing/breaker decisions; the bridge only needs
# to report enough for an operator (and tests) to see queue/error pressure.
_METRICS = {
    "chat_requests": 0,
    "streaming_requests": 0,
    "tool_requests": 0,
    "errors": 0,
    "captcha_holds": 0,
    "captcha_notifications": 0,
    "captcha_solver_attempts": 0,
    "captcha_solver_clicks": 0,
    "by_error_code": {},
}
_METRICS_LOCK = threading.Lock()


def _metric_inc(name, amount=1):
    with _METRICS_LOCK:
        _METRICS[name] = int(_METRICS.get(name, 0)) + amount


def _notify_captcha_hold(slot_index):
    """Ping the operator's ntfy topic that a captcha hold just started.

    Manual-first flow: reCAPTCHA Enterprise image challenges are not
    reliably solvable by a vision LLM, so the bridge holds the tab open
    and a human solves the check in the ARTEX UI (Function -> Browser ->
    Arena captcha panel). This sends exactly one ntfy message per hold
    (called from the hold-start branch only). Best-effort: every failure
    is swallowed so notification problems can never break a chat.
    Env: ARENA_CAPTCHA_NOTIFY_TOPIC (required), _SERVER (default
    https://ntfy.sh), _TOKEN (optional Bearer), ARENA_BRIDGE_NAME
    (default arena-bridge), ARENA_CAPTCHA_UI_URL (optional "Solve"
    button link in the notification).
    """
    topic = (os.environ.get("ARENA_CAPTCHA_NOTIFY_TOPIC") or "").strip()
    if not topic:
        return False
    bridge = (os.environ.get("ARENA_BRIDGE_NAME") or "arena-bridge").strip()
    server = (os.environ.get("ARENA_CAPTCHA_NOTIFY_SERVER") or "https://ntfy.sh").rstrip("/")
    body = {
        "topic": topic,
        "title": f"ARTEX captcha needed ({bridge})",
        "message": (f"Arena Security Verification is holding {bridge} slot {slot_index}. "
                    "Open ARTEX > Function > Browser > Arena captcha and click through the check."),
        # ntfy JSON publishing expects a NUMERIC priority (4 = high);
        # the string "high" is only valid as an HTTP header and makes
        # ntfy.sh reject the whole body as invalid JSON (400/40024).
        "priority": 4,
        "tags": ["warning"],
    }
    ui_url = (os.environ.get("ARENA_CAPTCHA_UI_URL") or "").strip()
    if ui_url:
        body["actions"] = [{"action": "view", "label": "Solve in ARTEX", "url": ui_url}]
    headers = {"Content-Type": "application/json"}
    token = (os.environ.get("ARENA_CAPTCHA_NOTIFY_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        req = urllib.request.Request(
            server + "/", data=json.dumps(body).encode("utf-8"),
            headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=3) as resp:
            status = getattr(resp, "status", 200)
        if 200 <= int(status) < 300:
            _metric_inc("captcha_notifications")
            print(f"[captcha] ntfy sent: bridge={bridge} slot={slot_index}", flush=True)
            return True
        print(f"[captcha] ntfy status {status} for slot={slot_index}", flush=True)
    except Exception as e:
        print(f"[captcha] ntfy failed slot={slot_index}: {type(e).__name__}: {str(e)[:160]}", flush=True)
    return False


def _metric_error(code):
    with _METRICS_LOCK:
        _METRICS["errors"] = int(_METRICS.get("errors", 0)) + 1
        by_code = _METRICS.setdefault("by_error_code", {})
        by_code[code] = int(by_code.get(code, 0)) + 1


def _metrics_snapshot():
    with _METRICS_LOCK:
        return {
            k: (dict(v) if isinstance(v, dict) else v)
            for k, v in _METRICS.items()
        }


def load_or_create_api_key():
    env = (os.environ.get("ARENA_API_KEY") or "").strip()
    if env:
        return env
    try:
        k = open(API_KEY_FILE).read().strip()
        if k:
            return k
    except FileNotFoundError:
        pass
    k = "arena_sk_" + secrets.token_urlsafe(32)
    parent = os.path.dirname(os.path.abspath(API_KEY_FILE))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(API_KEY_FILE, "w") as f:
        f.write(k + "\n")
    os.chmod(API_KEY_FILE, 0o600)
    return k

MODELS = [
    "Max", "Router",
    "gemini-3.8-flash-high", "gemini-4-hydrogen-high",
    "kimi-k3.1-pro-max", "mimo-v2.6-pro", "mimo-v2.6-flash",
    "gpt-6-luna-max", "minimax-m3",
    "claude-haiku-5.5-high", "grok-4.6-medium",
    "deepseek-v4.1-flash-high", "deepseek-v4.1-flash-max", "ergo-1.0",
    "gpt-6.3-astra-medium", "kimi-k3", "hy4-flash", "gpt-6.1-terra-low",
    "muse-spark-1.3-xhigh", "claude-sonnet-5-5-high", "muse-ember-max",
]


def _uuid7():
    """Random UUIDv7 (time-ordered) as lowercase hyphenated hex.

    Arena's create-evaluation validates id fields as UUIDs (frame 210:
    ULID-shaped strings earn a 400 ZodError), and the UI generates
    v7s, so the bridge does the same.
    """
    ms = int(time.time() * 1000)
    b = bytearray(os.urandom(16))
    b[0] = (ms >> 40) & 0xFF
    b[1] = (ms >> 32) & 0xFF
    b[2] = (ms >> 24) & 0xFF
    b[3] = (ms >> 16) & 0xFF
    b[4] = (ms >> 8) & 0xFF
    b[5] = ms & 0xFF
    b[6] = (b[6] & 0x0F) | 0x70
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


_CX_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _cx20():
    """Random 20-char token like the `cx` field the Arena UI sends."""
    return "".join(secrets.choice(_CX_ALPHABET) for _ in range(20))


_A0_TOKEN_RE = re.compile(r'a0:"((?:\\.|[^"\\])*)"')


def _api_answer_from_stream(raw):
    """Assistant answer text from a captured Arena stream body.

    The stream carries `ag:"..."` reasoning deltas and `a0:"..."`
    answer deltas (JSON-escaped strings, possibly split across reads
    — callers pass the accumulated buffer). Concatenates every
    complete a0 token's unescaped value. An a0-looking fragment
    inside an ag string is escaped (\"a0:..) and cannot match.
    """
    if not raw:
        return ""
    parts = []
    for m in _A0_TOKEN_RE.finditer(raw):
        try:
            parts.append(json.loads('"' + m.group(1) + '"'))
        except Exception:
            pass
    return "".join(parts)


def _split_for_api(text, cap=None):
    """Split `text` into <=cap-char pieces (newline-boundary preferred).

    Single message when it fits under the server's content limit;
    otherwise pieces sized cap-512 so the framing notes added by
    _frame_api_chunks cannot push a piece over the limit.
    """
    cap = API_MSG_CAP if cap is None else cap
    if len(text) <= cap:
        return [text]
    step = max(1000, cap - 512)
    chunks = []
    i = 0
    n = len(text)
    while i < n:
        end = min(n, i + step)
        if end < n:
            nl = text.rfind("\n", i + step // 2, end)
            if nl >= i:
                end = nl + 1
        chunks.append(text[i:end])
        i = end
    return chunks


def _frame_api_chunks(chunks):
    """Add join-up notes to a multi-message prompt (no-op for one chunk)."""
    if len(chunks) <= 1:
        return chunks
    n = len(chunks)
    out = list(chunks)
    out[0] = ("[Note: this prompt exceeds a per-message length limit, so it is "
              "delivered in %d consecutive messages. Treat all %d parts as one "
              "continuous prompt; do not reply until the last part.]\n\n%s"
              % (n, n, out[0]))
    out[-1] = (out[-1] + "\n\n[End of the prompt. The preceding parts form one "
               "complete prompt \u2014 respond to it now.]")
    return out


def _conv_id_from_url(url):
    """Conversation UUID from an Arena thread URL, or None."""
    m = re.search(r"/c/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", url or "")
    return m.group(1).lower() if m else None


class BrowserError(RuntimeError):
    pass


class Chromium:
    """Owns the single headed Chromium process and browser-level CDP.

    One browser process serves every pool slot as its own tab/target, so all
    slots share the one logged-in profile (one cookie jar, one login).
    """

    def __init__(self, chrome_port=9340):
        self.port = chrome_port
        self.proc = None
        self._bws = None
        self._bid = 0
        self._call_lock = threading.RLock()

    # ---------- CDP plumbing (browser level) ----------
    def _http_json(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=3) as r:
            return json.loads(r.read())

    def _chrome_alive(self):
        try:
            self._http_json("/json/version")
            return True
        except Exception:
            return False

    def launch(self):
        env = dict(os.environ)
        env["DISPLAY"] = DISPLAY_VALUE
        os.makedirs(PROFILE, exist_ok=True)
        os.makedirs(PROFILE_PARENT, exist_ok=True)
        # A profile restored from a snapshot can carry stale singleton files
        # that make Chromium refuse the profile; this gateway is the only
        # client of it, so they are always safe to drop before launch.
        for stale in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
            try:
                os.unlink(os.path.join(PROFILE, stale))
            except OSError:
                pass
        self.proc = subprocess.Popen([
            CHROME_BIN,
            f"--remote-debugging-port={self.port}",
            f"--user-data-dir={PROFILE}",
            "--no-first-run", "--no-default-browser-check",
            # The ARTEX deployment runs containers as root, where Chromium
            # refuses to start without --no-sandbox. This profile/browser is
            # reachable only from the private compose network (CDP unpub-
            # lished), and the sandbox is already root-by-design there.
            "--no-sandbox", "--disable-gpu",
            "--disable-dev-shm-usage", "--window-size=1280,900", "--window-position=0,0",
            "https://arena.ai/direct",
        ], env=env, stdout=open(LOG, "ab"), stderr=subprocess.STDOUT, start_new_session=True)

    def _browser_call(self, method, **params):
        with self._call_lock:
            return self._browser_call_locked(method, **params)

    def _browser_call_locked(self, method, **params):
        self._bid += 1
        mid = self._bid
        self._bws.send(json.dumps({"id": mid, "method": method, "params": params}))
        deadline = time.time() + 30
        while time.time() < deadline:
            raw = self._bws.recv(timeout=max(1, deadline - time.time()))
            m = json.loads(raw)
            if m.get("id") == mid:
                if "error" in m:
                    raise BrowserError(f"{method}: {m['error']}")
                return m.get("result", {})
        raise BrowserError(f"{method}: timeout")

    def ensure_browser(self):
        with self._call_lock:
            return self._ensure_browser_locked()

    def _ensure_browser_locked(self):
        """Launch Chromium if needed and connect the browser-level websocket."""
        if not self._chrome_alive():
            self.launch()
            for _ in range(80):
                time.sleep(0.5)
                if self._chrome_alive():
                    break
            if not self._chrome_alive():
                raise BrowserError("Chromium did not start (CDP port not answering)")
        if self._bws is None:
            version = self._http_json("/json/version")
            from websockets.sync.client import connect
            self._bws = connect(version["webSocketDebuggerUrl"], max_size=50_000_000,
                                  ping_timeout=None, close_timeout=3)

    def create_target(self, url):
        self.ensure_browser()
        result = self._browser_call("Target.createTarget", url=url)
        target_id = result.get("targetId")
        if not target_id:
            raise BrowserError(f"Target.createTarget returned no id: {result!r}")
        return target_id

    def close_target(self, target_id):
        """Best-effort close of one tab target (slot recycling)."""
        if not target_id:
            return
        try:
            self._browser_call("Target.closeTarget", targetId=target_id)
        except Exception:
            pass

    def page_ws_url(self, target_id, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            try:
                targets = self._http_json("/json")
            except Exception:
                targets = []
            for t in targets:
                if t.get("id") == target_id and t.get("webSocketDebuggerUrl"):
                    return t["webSocketDebuggerUrl"]
            time.sleep(0.25)
        return None


def _parse_solver_coords(text):
    """Parse {"x":..,"y":..} fractions (or 0..1000) from a solver reply."""
    m = re.search(r'"x"\s*:\s*(-?[0-9]*\.?[0-9]+)\s*,\s*"y"\s*:\s*(-?[0-9]*\.?[0-9]+)', text or "")
    if not m:
        return None
    x, y = float(m.group(1)), float(m.group(2))
    if 0 <= x <= 1 and 0 <= y <= 1:
        return x, y
    if 1 < x <= 1000 and 1 < y <= 1000:
        return x / 1000.0, y / 1000.0
    return None


def _solver_click_point(jpeg_bytes):
    """Ask the configured vision LLM where to click for the captcha.

    ARENA_CAPTCHA_SOLVER_URL is an OpenAI-compatible chat-completions
    endpoint (e.g. a leftover SandBase/TokenHarbor profile's /v1/chat/
    completions URL); ARENA_CAPTCHA_SOLVER_MODEL/_KEY authenticate it.
    Unset URL (the default) disables the solver — holds still work for
    manual operator solving. Returns (fx, fy) fractions or None.
    """
    url = (os.environ.get("ARENA_CAPTCHA_SOLVER_URL") or "").strip()
    if not url or not jpeg_bytes:
        return None
    model = (os.environ.get("ARENA_CAPTCHA_SOLVER_MODEL") or "").strip()
    key = (os.environ.get("ARENA_CAPTCHA_SOLVER_KEY") or "").strip()
    payload = {
        "model": model or "default",
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": (
                "This screenshot shows a web page with a CAPTCHA/security check "
                "(for example an 'I'm not a robot' checkbox or an image challenge). "
                "Reply with JSON only, no other text: {\"x\": <0..1>, \"y\": <0..1>} "
                "giving the center of the element a human should click first "
                "(the checkbox if present), as fractions of the image width/height.")},
            {"type": "image_url", "image_url": {
                "url": "data:image/jpeg;base64," + base64.b64encode(jpeg_bytes).decode()}},
        ]}],
        "stream": False,
    }
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            body = json.loads(r.read().decode(errors="replace"))
        text = body["choices"][0]["message"]["content"]
        return _parse_solver_coords(text if isinstance(text, str) else json.dumps(text))
    except Exception as e:
        print(f"[captcha-solver] failed: {type(e).__name__}: {str(e)[:160]}", flush=True)
        return None


class ArenaBrowser:
    """One pool slot: a single Arena tab driven over its own CDP websocket.

    The page-driving methods below (send/eval/goto/select_model/chat) are
    unchanged from the single-tab design; only connection ownership moved
    to Chromium + per-slot targets.
    """

    # Picker label -> model UUID harvest, shared across slots of this
    # bridge process (same account catalog): harvested once, reused by
    # every slot. Instance caches still win when set (tests, reset()).
    _shared_api_model_ids = None

    def __init__(self, chromium=None, chrome_port=9340):
        self.chromium = chromium or Chromium(chrome_port)
        self.port = self.chromium.port
        self.target_id = None
        self.ws = None
        self._id = 0
        self._cdp_lock = threading.Lock()
        self.slot_index = None
        # CAPTCHA-hold state (surfaced via GET /captcha/state).
        self.captcha_required = False
        self.captcha_since = None
        self.captcha_screenshot_path = None
        self.captcha_viewport = None
        # Live activity for the operator panel (GET /captcha/state):
        # idle | sending | waiting | generating | answering | consent |
        # captcha | login. Updated during chat(), cleared by reset().
        self.activity = "idle"
        self.activity_since = None
        self.current_model = None
        self.current_url = None
        self._captcha_last_shot = 0.0
        self._captcha_last_solver = 0.0
        self._captcha_solver_tries = 0
        # Last completed turn {messages, assistant, url, tools_flow} for
        # same-thread continuation; cleared by reset().
        self._cont = None
        # Picker label -> Arena model UUID cache for page-context API
        # submission (harvested lazily; cleared by reset()).
        self._api_model_ids_cache = None

    def ensure(self):
        if self.ws is not None:
            try:
                self.eval("1 + 1")
                return
            except Exception:
                try:
                    self.ws.close()
                except Exception:
                    pass
                self.ws = None
        self.chromium.ensure_browser()
        ws_url = self.chromium.page_ws_url(self.target_id) if self.target_id else None
        if not ws_url:
            self.target_id = self.chromium.create_target("https://arena.ai/direct")
            ws_url = self.chromium.page_ws_url(self.target_id)
        if not ws_url:
            raise BrowserError("no page target in Chrome")
        from websockets.sync.client import connect
        self.ws = connect(ws_url, max_size=50_000_000,
                          ping_timeout=None, close_timeout=3)
        self.ws.send(json.dumps({"id": 0, "method": "Page.enable", "params": {}}))

    def reset(self):
        """Recycle this slot's tab after a failed chat.

        Drops the page websocket and closes the target so the next chat on
        this slot starts from a clean Direct tab instead of inheriting a
        half-generated page, stuck overlay, or dead CDP connection.
        Best-effort: recycling must never mask the original error.
        """
        ws, self.ws = self.ws, None
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
        target_id, self.target_id = self.target_id, None
        self._id = 0
        self.captcha_required = False
        self.captcha_since = None
        self.captcha_screenshot_path = None
        self.captcha_viewport = None
        self.activity = "idle"
        self.activity_since = None
        self.current_model = None
        self.current_url = None
        self._captcha_last_shot = 0.0
        self._captcha_last_solver = 0.0
        self._captcha_solver_tries = 0
        self._cont = None
        self._api_model_ids_cache = None
        close = getattr(getattr(self, "chromium", None), "close_target", None)
        if callable(close):
            try:
                close(target_id)
            except Exception:
                pass

    def capture_screenshot_bytes(self):
        """JPEG screenshot of this slot's tab; also saved under <profile>/captcha/."""
        r = self.send("Page.captureScreenshot", format="jpeg", quality=90)
        data = r.get("data") if isinstance(r, dict) else None
        if not data:
            raise BrowserError("captureScreenshot returned no data")
        raw = base64.b64decode(data)
        try:
            vp = json.loads(self.eval(
                "JSON.stringify({w: window.innerWidth, h: window.innerHeight})") or "{}")
            if vp.get("w") and vp.get("h"):
                self.captcha_viewport = {"w": int(vp["w"]), "h": int(vp["h"])}
        except Exception:
            pass
        try:
            d = os.path.join(PROFILE_PARENT, "captcha")
            os.makedirs(d, exist_ok=True)
            name = f"slot-{self.slot_index if self.slot_index is not None else 'x'}-{int(time.time())}.jpg"
            with open(os.path.join(d, name), "wb") as f:
                f.write(raw)
            self.captcha_screenshot_path = os.path.join(d, name)
        except Exception:
            pass
        return raw

    def capture_frame_bytes(self):
        """JPEG of this slot's tab for the live stream (no disk/eval).

        Captcha tiles are tiny and mushy at 1x/q55. When the slot
        viewport is known (refreshed by capture_screenshot_bytes),
        capture a 2x-scaled clip at q88 so tiles stay readable in
        the panel. Panel click mapping is ratio-based against the
        CSS viewport, so scaled frames do not affect coordinates.
        """
        params = {"format": "jpeg", "quality": 88}
        vp = getattr(self, "captcha_viewport", None) or {}
        vw, vh = vp.get("w"), vp.get("h")
        if vw and vh:
            params["clip"] = {"x": 0, "y": 0, "width": vw, "height": vh, "scale": 2}
        try:
            r = self.send("Page.captureScreenshot", **params)
        except Exception:
            if "clip" not in params:
                raise
            r = self.send("Page.captureScreenshot", format="jpeg", quality=88)
        data = r.get("data") if isinstance(r, dict) else None
        if not data:
            raise BrowserError("captureScreenshot returned no data")
        return base64.b64decode(data)

    def dispatch_click(self, x, y):
        """Trusted CDP mouse click at CSS pixels in this tab's viewport.

        A bare pressed/released pair with no prior movement reads as
        synthetic to risk-scored challenges (reCAPTCHA Enterprise):
        move first and dwell briefly like a real pointer.
        """
        fx, fy = float(x), float(y)
        self.send("Input.dispatchMouseEvent", type="mouseMoved", x=fx, y=fy)
        time.sleep(0.05)
        self.send("Input.dispatchMouseEvent", type="mousePressed", x=fx, y=fy,
                  button="left", clickCount=1, buttons=1)
        time.sleep(0.08)
        self.send("Input.dispatchMouseEvent", type="mouseReleased", x=fx, y=fy,
                  button="left", clickCount=1, buttons=0)

    def type_text(self, text, enter=False):
        """Type into the tab's focused element (panel full-control).

        insertText goes to the currently focused editable; the
        operator clicks the composer in the panel first, then types.
        """
        self.send("Input.insertText", text=text)
        if enter:
            self.send("Input.dispatchKeyEvent", type="keyDown",
                      key="Enter", code="Enter", windowsVirtualKeyCode=13)
            self.send("Input.dispatchKeyEvent", type="keyUp",
                      key="Enter", code="Enter", windowsVirtualKeyCode=13)

    def _captcha_refresh(self):
        """Screenshot the held tab (+ optional vision-LLM solver click)."""
        self._captcha_last_shot = time.time()
        try:
            raw = self.capture_screenshot_bytes()
        except Exception as e:
            print(f"[captcha] screenshot failed: {type(e).__name__}: {str(e)[:160]}", flush=True)
            return
        now = time.time()
        if now - self._captcha_last_solver >= 20 and self._captcha_solver_tries < 4:
            self._captcha_last_solver = now
            self._captcha_solver_tries += 1
            _metric_inc("captcha_solver_attempts")
            pt = _solver_click_point(raw)
            if pt:
                vp = self.captcha_viewport or {"w": 1280, "h": 900}
                x, y = pt[0] * vp["w"], pt[1] * vp["h"]
                try:
                    self.dispatch_click(x, y)
                    _metric_inc("captcha_solver_clicks")
                    print(f"[captcha-solver] clicked ({x:.0f}, {y:.0f}) on slot {getattr(self, 'slot_index', None)}", flush=True)
                except Exception as e:
                    print(f"[captcha-solver] click failed: {type(e).__name__}: {str(e)[:160]}", flush=True)

    def send(self, method, **params):
        # Serialize the request/response cycle: the chat loop and the
        # live-view/screenshot paths share this one websocket from
        # different threads, and interleaved send/recv pairs steal
        # each other's responses (the busy-slot screenshot hang).
        lock = getattr(self, "_cdp_lock", None)
        if lock is None:
            lock = self._cdp_lock = threading.Lock()
        with lock:
            self._id += 1
            mid = self._id
            self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
            deadline = time.time() + 120
            while time.time() < deadline:
                raw = self.ws.recv(timeout=max(1, deadline - time.time()))
                m = json.loads(raw)
                if m.get("id") == mid:
                    if "error" in m:
                        raise BrowserError(f"{method}: {m['error']}")
                    return m.get("result", {})
            raise BrowserError(f"{method}: timeout")

    def eval(self, expr, await_promise=True):
        r = self.send("Runtime.evaluate", expression=expr, awaitPromise=await_promise,
                      returnByValue=True, userGesture=True)
        if "exceptionDetails" in r:
            desc = r["exceptionDetails"].get("exception", {}).get("description") or r["exceptionDetails"].get("text")
            raise BrowserError(f"JS error: {str(desc)[:400]}")
        return r.get("result", {}).get("value")

    def js(self, expr):
        return self.eval(expr)

    def _on_page(self, url):
        """True when the tab already shows `url`'s path (skip navigation)."""
        try:
            path = url.split("arena.ai", 1)[-1] or "/"
            return self.eval("location.pathname") == path
        except Exception:
            return False

    def _goto_fast(self, url, wait_ready_js, timeout=90):
        """goto() that skips the navigation when already on the page.

        Arena tabs spend seconds re-loading /direct or the same
        thread on every turn; when the tab is already there, just
        wait for the ready marker instead.
        """
        if self._on_page(url):
            end = time.time() + timeout
            while time.time() < end:
                try:
                    if self.eval(wait_ready_js):
                        return True
                except Exception:
                    pass
                time.sleep(0.25)
            raise BrowserError(f"navigation to {url} did not become ready")
        return self.goto(url, wait_ready_js, timeout=timeout)

    def goto(self, url, wait_ready_js, timeout=90):
        self.send("Page.navigate", url=url)
        end = time.time() + timeout
        time.sleep(1.0)
        while time.time() < end:
            try:
                if self.eval("location.href.startsWith(" + json.dumps(url) + ") && (!!(" + wait_ready_js + "))"):
                    return True
            except Exception:
                pass
            time.sleep(0.4)
        raise BrowserError(f"navigation to {url} did not become ready")

    # ---------- page actions ----------
    def _composer_model(self):
        """Return {'label': text, 'has_aria': bool} for the composer model selector."""
        return self.eval("""(() => {
            let b = document.querySelector('button[aria-label="Model"]');
            if (b) return JSON.stringify({label: (b.textContent||'').trim(), has_aria: true});
            const bs = [...document.querySelectorAll('button')].filter(x => (x.textContent||'').trim() === 'Model');
            if (bs.length) return JSON.stringify({label: 'Model', has_aria: false});
            return JSON.stringify({label: null, has_aria: false});
        })()""")

    def _click_composer_model(self):
        ok = self.eval("""(() => {
            let b = document.querySelector('button[aria-label="Model"]');
            if (!b) { const bs = [...document.querySelectorAll('button')].filter(x => (x.textContent||'').trim() === 'Model'); b = bs[bs.length-1]; }
            if (b) { b.click(); return true; }
            return false;
        })()""")
        if not ok:
            raise BrowserError("composer model button not found")

    def _picker_open(self):
        return bool(self.eval("!!document.querySelector('input[placeholder=\"Search models\"]')"))

    def _wait_picker(self, want=True, timeout=6):
        end = time.time() + timeout
        while time.time() < end:
            if self._picker_open() == want:
                return True
            time.sleep(0.25)
        return False

    def select_model(self, model):
        model = (model or "").strip() or "Max"
        if model.lower() in ("default", "max"):
            model = "Max"
        cur = json.loads(self._composer_model())
        if cur.get("label") == model:
            return
        # open picker
        self._click_composer_model()
        if not self._wait_picker(True):
            raise BrowserError("model picker did not open")
        # single-select: clear current selection first (picker closes after Deselect all)
        if model != "Max":
            clicked = self.eval("""(() => {
                const el = [...document.querySelectorAll('button, [role=button], div, span')]
                    .find(x => (x.textContent||'').trim() === 'Deselect all');
                if (!el) return false;
                const btn = el.closest('button') || el;
                btn.click();
                return true;
            })()""")
            if clicked:
                time.sleep(0.5)
                if not self._picker_open():
                    self._click_composer_model()
                    if not self._wait_picker(True):
                        raise BrowserError("model picker did not re-open after deselect")
        # search + click
        self.eval("(() => { const el = document.querySelector('input[placeholder=\"Search models\"]'); if (el) { el.focus(); return true; } return false; })()")
        self.send("Input.insertText", text=model)
        time.sleep(1.0)
        picked = self.eval("""(() => {
            const opts = [...document.querySelectorAll('[role=option]')];
            const o = opts.find(x => (x.textContent||'').includes(%s));
            if (o) { o.click(); return true; }
            return false;
        })()""" % json.dumps(model))
        if not picked:
            opts = self.eval("""JSON.stringify([...document.querySelectorAll('[role=option]')].map(o => (o.textContent||'').trim().slice(0,60)))""")
            raise BrowserError(f"model {model!r} not found in picker; options={opts}")
        time.sleep(1.0)
        now = json.loads(self._composer_model())
        if now.get("label") != model:
            raise BrowserError(f"model selection failed: composer shows {now!r}, wanted {model!r}")

    def _clear_editor(self):
        return self.eval("""(() => {
            const el = document.querySelector('[contenteditable=true]');
            if (!el) return false;
            el.focus();
            const r = document.createRange();
            r.selectNodeContents(el);
            const s = window.getSelection();
            s.removeAllRanges(); s.addRange(r);
            return true;
        })()""")

    def _transcript_state(self):
        raw = self.eval("""(() => {
            const ol = document.querySelector('ol[data-perf-target="transcript"]');
            const items = [];
            if (ol) {
                for (const li of [...ol.children]) {
                    const isUser = !!li.querySelector('[data-evaluation-user-message]');
                    const pros = [...li.querySelectorAll('div.prose')].map(p => (p.innerText || '').trim()).filter(Boolean);
                    if (pros.length) items.push({is_user: isUser, pros, text: (li.innerText || '').trim().slice(0, 300)});
                }
            }
            const stop = [...document.querySelectorAll('button')].some(b => /stop generation/i.test(b.getAttribute('aria-label') || (b.textContent || '')));
            const agree = [...document.querySelectorAll('button')].some(b => (b.textContent || '').trim() === 'Agree');
            const body = document.body ? document.body.innerText : '';
            const err = (body.match(/(?:something went wrong|too many requests|rate limit|an error occurred|not permitted|choose another model)[^\\n]{0,140}/i) || [null])[0];
            const lock = (body.match(/(?:security verification|security check|verify (?:you are|that you're) human|are you a robot)[^\\n]{0,120}/i) || [null])[0];
            const login = /Continue with Google/.test(body) || /Log in|Sign in|Sign up for free/.test(body.slice(0, 3000));
            return JSON.stringify({items, stop, agree, err, lock, login, url: location.href, href: location.pathname});
        })()""")
        return json.loads(raw)

    def _assistant_answer(self, state):
        for it in state.get("items", []):
            if not it.get("is_user") and it.get("pros"):
                return it["pros"][-1], it
        return None, None

    def _dismiss_overlays(self):
        """Click away promo/onboarding overlays that cover the composer.

        Arena intermittently shows a "1 of 4" onboarding carousel /
        sign-up promo / cookie-consent dialog over the Direct chat; the
        editor exists in the DOM
        (nav looks ready) but Send is unreachable and no answer ever
        generates. Dismiss by button text/aria-label, a few rounds for
        multi-step carousels. Best-effort: any failure is swallowed.
        """
        words = ("hide this", "skip", "not now", "maybe later", "dismiss",
                 "get started", "close", "accept cookies", "accept",
                 "got it", "allow all", "i agree", "no thanks", "continue")
        for _ in range(6):
            try:
                clicked = self.eval("""(() => {
                    const words = %s;
                    const els = [...document.querySelectorAll('button, a, [role="button"]')];
                    const hit = els.find(b => {
                        const t = (b.textContent || '').trim().toLowerCase();
                        const a = (b.getAttribute('aria-label') || '').trim().toLowerCase();
                        return words.includes(t) || a.includes('close') || a.includes('dismiss');
                    });
                    if (hit) { hit.click(); return true; }
                    return false;
                })()""" % (json.dumps(list(words)),))
            except Exception:
                return
            if not clicked:
                return
            time.sleep(0.7)

    def _send_button_point(self):
        """Center of the enabled Send button, or None (missing/disabled)."""
        try:
            r = self.eval("""(() => {
                const b = document.querySelector('button[aria-label="Send message"]');
                if (!b || b.disabled) return null;
                b.scrollIntoView({block: 'center', inline: 'center'});
                const rc = b.getBoundingClientRect();
                if (!rc.width || !rc.height) return null;
                return JSON.stringify({x: rc.x + rc.width / 2, y: rc.y + rc.height / 2});
            })()""")
            if not r:
                return None
            d = json.loads(r)
            return float(d["x"]), float(d["y"])
        except Exception:
            return None

    def _submit_landed(self):
        """True once Arena accepted the prompt: the editor cleared or a
        Stop-generation button appeared."""
        try:
            return bool(self.eval("""(() => {
                const ed = document.querySelector('[contenteditable=true]');
                const edEmpty = !ed || !(ed.innerText || '').trim();
                const stop = [...document.querySelectorAll('button')].some(
                    b => /stop generation/i.test(b.getAttribute('aria-label') || (b.textContent || '')));
                return edEmpty || stop;
            })()"""))
        except Exception:
            return False

    def _point_blocked(self, pt):
        """True if an overlay (not the Send button) is topmost at pt."""
        try:
            return bool(self.eval("""(() => {
                const b = document.querySelector('button[aria-label="Send message"]');
                if (!b) return false;
                const top = document.elementFromPoint(%r, %r);
                return !(top === b || b.contains(top));
            })()""" % (pt[0], pt[1])))
        except Exception:
            return False

    def _js_click_send(self):
        """Programmatic Send click (bypasses overlay hit-testing)."""
        try:
            return bool(self.eval("""(() => {
                const b = document.querySelector('button[aria-label="Send message"]');
                if (b && !b.disabled) { b.click(); return true; }
                return false;
            })()"""))
        except Exception:
            return False

    def _insert_text_chunked(self, text, chunk_chars=12000, gap_s=0.25):
        """Insert prompt text in chunks so Lexical commits each piece.

        A single huge Input.insertText (188k chars; live probes
        frames 194-199) leaves Arena's editor state uncommitted:
        the DOM shows the text, but Send stays disabled forever and
        trusted clicks / Enter silently no-op, so every slot burned
        on arena_ui_changed. ~16k-char chunks commit immediately
        (frame 199: enabled right after chunk 0, click submitted).
        Small prompts keep the single-insert fast path.
        """
        if len(text) <= chunk_chars:
            self.send("Input.insertText", text=text)
            return
        for i in range(0, len(text), chunk_chars):
            self.send("Input.insertText", text=text[i:i + chunk_chars])
            if i + chunk_chars < len(text):
                time.sleep(gap_s)

    def _try_submit(self, attempts=5, settle_s=3.0, poll_s=0.4, ready_timeout_s=45.0):
        """Click Send (trusted mouse) until the submit actually lands.

        A JS .click() races React hydration on a cold profile: the
        button exists and is enabled before the root handler is
        attached, so the synthetic click is silently lost and the
        prompt sits in the editor while the no-progress watchdog
        burns its full window (seen live on bridge-3's freshly
        seeded profile). Retrying trusted clicks until the editor
        clears / Stop appears makes the submit independent of
        hydration timing.
        """
        # Wait for Send to be present, enabled and positionally
        # stable before burning click attempts. After a huge insert
        # the button can stay disabled (editor state still
        # committing; frames 194-199) or shift while the composer
        # re-renders; the old fixed attempt count burned all tries
        # in ~2s against a disabled button. Small prompts satisfy
        # this on the first polls, so the fast path is unchanged.
        _ready_start = time.time()
        _ready_deadline = _ready_start + ready_timeout_s
        _last_pt = None
        while time.time() < _ready_deadline:
            pt = self._send_button_point()
            if pt is not None:
                _key = (round(pt[0]), round(pt[1]))
                if _key == _last_pt:
                    break
                _last_pt = _key
            elif self._submit_landed():
                # Editor already cleared / generation running (e.g.
                # a resend during the answer poll): nothing to wait for.
                return True
            else:
                _last_pt = None
            time.sleep(poll_s)
        _waited = time.time() - _ready_start
        if _waited > 2:
            print(f"[chat] send-ready wait {_waited:.1f}s "
                  f"slot={getattr(self, 'slot_index', None)}", flush=True)
        for i in range(attempts):
            pt = self._send_button_point()
            if pt is None:
                time.sleep(poll_s)
                continue
            if self._point_blocked(pt):
                # A modal backdrop (e.g. the cookie-consent dialog,
                # frames 184-186) covers the button, so trusted clicks
                # would land on the backdrop. Dismiss overlays and
                # re-check; if a backdrop still covers Send, fall back
                # to a programmatic click, which bypasses hit-testing
                # (how the bridge submitted before trusted clicks).
                self._dismiss_overlays()
                time.sleep(0.6)
                pt = self._send_button_point() or pt
                if self._point_blocked(pt):
                    self._js_click_send()
                else:
                    self.dispatch_click(pt[0], pt[1])
            else:
                self.dispatch_click(pt[0], pt[1])
            deadline = time.time() + settle_s
            while time.time() < deadline:
                if self._submit_landed():
                    if i:
                        print(f"[chat] submit landed after {i + 1} clicks "
                              f"slot={getattr(self, 'slot_index', None)}", flush=True)
                    return True
                time.sleep(poll_s)
        return self._submit_landed()

    # ---------- page-context API submission ----------
    # Arena's web UI submits through POST /nextjs-api/stream/
    # create-evaluation (fresh) and .../post-to-evaluation/<conv>
    # (continuation), each with a fresh reCAPTCHA v3 token minted at
    # action "chat_submit" (captured frames 207-209). Replaying those
    # calls from page context (fetch with credentials) bypasses the
    # Lexical editor, which stops committing past ~110-120k chars
    # (frames 194-205), and lets us split oversized prompts into
    # sequential same-thread messages under the server's per-message
    # content limit (~120k; 110k proven, frame 213). Chunks are posted
    # strictly sequentially, each stream read to its finish marker
    # before the next post: concurrent posts earn 429 "prompt failed"
    # (frame 213), while sequential 60k chunks all land and the model
    # answers the assembled prompt (frame 212).

    def _snapshot_base_n(self):
        """Count settled transcript items (continuation base for _turn_items)."""
        deadline = time.time() + 10
        last = -1
        while time.time() < deadline:
            try:
                n = len(self._transcript_state().get("items") or [])
            except Exception:
                n = 0
            if n == last and n > 0:
                break
            last = n
            time.sleep(0.7)
        return max(last, 0)

    def _captcha_lock_text(self):
        try:
            return (self._transcript_state() or {}).get("lock")
        except Exception:
            return None

    def _wait_out_captcha(self):
        """Park on a Security Verification lock seen during API submit.

        Mirrors the poll-loop hold in chat(): sets the same panel
        flags, refreshes screenshots, sends the ntfy ping, and waits
        for the operator/solver to clear the check. Returns True when
        cleared; False when no lock is showing; raises BrowserError
        on fail-fast settings or hold expiry.
        """
        lock = self._captcha_lock_text()
        if not lock:
            return False
        if CAPTCHA_WAIT < 0:
            raise BrowserError(f"arena security verification required: {lock}")
        now = time.time()
        deadline = None if CAPTCHA_WAIT == 0 else now + CAPTCHA_WAIT
        self.captcha_required = True
        self.captcha_since = now
        self._captcha_solver_tries = 0
        self._captcha_last_solver = 0.0
        _metric_inc("captcha_holds")
        print(f"[captcha] hold slot={getattr(self, 'slot_index', None)} (api submit) lock={lock!r}", flush=True)
        self._captcha_refresh()
        _notify_captcha_hold(getattr(self, "slot_index", None))
        while True:
            time.sleep(1.0)
            lock = self._captcha_lock_text()
            if not lock:
                self.captcha_required = False
                self.captcha_since = None
                print(f"[captcha] cleared (api submit) slot={getattr(self, 'slot_index', None)}", flush=True)
                try:
                    self._dismiss_overlays()
                except Exception:
                    pass
                return True
            if deadline is not None and time.time() > deadline:
                shot = getattr(self, "captcha_screenshot_path", None) or ""
                self.captcha_required = False
                self.captcha_since = None
                raise BrowserError(
                    f"arena security verification required: {lock} "
                    f"(captcha hold expired after {CAPTCHA_WAIT}s; screenshot={shot})")
            if time.time() - getattr(self, "_captcha_last_shot", 0.0) >= 15:
                self._captcha_refresh()

    def _api_model_ids(self):
        """Harvest picker label -> Arena model UUID (data-model-id attrs).

        Cached per slot; the picker is opened/closed once. Returns {}
        when the harvest is unavailable (caller falls back to the
        editor submit path).
        """
        cached = getattr(self, "_api_model_ids_cache", None)
        if cached:
            return cached
        shared = getattr(type(self), "_shared_api_model_ids", None)
        if shared:
            self._api_model_ids_cache = shared
            return shared
        slot = getattr(self, "slot_index", None)
        for attempt in range(2):
            try:
                self._click_composer_model()
                if not self._wait_picker(True):
                    print(f"[api] model harvest: picker did not open (attempt {attempt}) slot={slot}", flush=True)
                    continue
                raw = self.eval("""JSON.stringify((() => {
                    const out = {};
                    for (const o of document.querySelectorAll('[role="option"]')) {
                        const id = o.getAttribute('data-model-id');
                        const label = ((o.innerText || '').trim().split('\\n')[0] || '').trim();
                        if (id && label) out[label] = id;
                    }
                    return out;
                })())""")
                ids = json.loads(raw) if isinstance(raw, str) else {}
                self.send("Input.dispatchKeyEvent", type="keyDown", key="Escape",
                          code="Escape", windowsVirtualKeyCode=27)
                self.send("Input.dispatchKeyEvent", type="keyUp", key="Escape",
                          code="Escape", windowsVirtualKeyCode=27)
                if isinstance(ids, dict) and ids:
                    self._api_model_ids_cache = ids
                    type(self)._shared_api_model_ids = ids
                    print(f"[api] harvested {len(ids)} model ids slot={slot}", flush=True)
                    return ids
                print(f"[api] model harvest: empty result (attempt {attempt}) slot={slot}", flush=True)
            except Exception as e:
                print(f"[api] model harvest failed (attempt {attempt}): {type(e).__name__}: {str(e)[:160]} slot={slot}", flush=True)
            time.sleep(0.8)
        return {}

    def _api_model_id(self, model):
        """Arena model UUID for a bridge model name, or None."""
        m = (model or "Max").strip() or "Max"
        if m.lower() in ("default", "max"):
            m = "Max"
        ids = self._api_model_ids() or {}
        if m in ids:
            return ids[m]
        if m.lower() == "router" and "Max" in ids:
            return ids["Max"]
        low = m.lower()
        for k, v in ids.items():
            if k.lower() == low:
                return v
        for k, v in ids.items():
            kl = k.lower()
            if kl.startswith(low) or low in kl:
                return v
        return None

    def _thread_model_id(self):
        """Model UUID the current thread page is set to (composer label)."""
        try:
            cur = json.loads(self._composer_model() or "{}")
        except Exception:
            return None
        label = ((cur or {}).get("label") or "").strip()
        if not label or label == "Model":
            return None
        ids = self._api_model_ids() or {}
        if label in ids:
            return ids[label]
        return ids.get(label.split("\n")[0].strip())

    def _api_sitekey(self):
        """reCAPTCHA Enterprise sitekey from the loaded script URL (cached)."""
        cached = getattr(self, "_api_sitekey_cache", None)
        if cached:
            return cached
        try:
            k = self.eval("""(() => {
                const m = [...document.querySelectorAll('script[src*="recaptcha/enterprise.js"]')]
                    .map(s => (s.src || '').match(/render=([A-Za-z0-9_-]+)/)).find(Boolean);
                return m ? m[1] : null;
            })()""")
            if isinstance(k, str) and k:
                self._api_sitekey_cache = k
                return k
        except Exception:
            pass
        return "6LeTGMcsAAAAALuIlkVwIxaAuZA8VledA6d3Nnb0"

    def _api_post_once(self, url, payload, sitekey, on_delta=None):
        """POST one evaluation payload via page fetch; poll its stream.

        The fetch (token mint -> POST -> stream drain) runs as a
        floating async in the page; Python polls until done or
        API_STREAM_WAIT_S, incrementally collecting the raw stream
        body. Returns the state dict {done, status, finished, err,
        head, answer} where `answer` is the a0-concatenated assistant
        text; on_delta(partial_answer) fires as it grows.
        """
        handle = "apipost-%d-%s" % (int(time.time() * 1000), secrets.token_hex(3))
        self.eval("""(() => {
            const handle = %s;
            const url = %s;
            const payload = %s;
            const sitekey = %s;
            window.__artexApiPosts = window.__artexApiPosts || {};
            const st = window.__artexApiPosts[handle] = {done: false, status: null, finished: false, err: null, head: '', raw: ''};
            (async () => {
                try {
                    const token = await window.grecaptcha.enterprise.execute(sitekey, {action: 'chat_submit'});
                    const p = Object.assign({}, payload, {recaptchaV3Token: token});
                    const resp = await fetch(url, {method: 'POST', credentials: 'include', headers: {'Content-Type': 'text/plain;charset=UTF-8'}, body: JSON.stringify(p)});
                    st.status = resp.status;
                    if (resp.body) {
                        const reader = resp.body.getReader();
                        const dec = new TextDecoder();
                        while (true) {
                            const c = await reader.read();
                            if (c.done) break;
                            const txt = dec.decode(c.value, {stream: true});
                            if (txt.includes('finishReason')) st.finished = true;
                            st.head = (st.head + txt).slice(-6000);
                            if (st.raw.length < 8000000) st.raw += txt;
                        }
                    }
                } catch (e) {
                    st.err = String(e && e.message || e).slice(0, 240);
                }
                st.done = true;
            })();
            return handle;
        })()""" % (json.dumps(handle), json.dumps(url), json.dumps(payload), json.dumps(sitekey)))
        deadline = time.time() + API_STREAM_WAIT_S
        rawbuf = ""
        emitted = 0
        state = {}
        while True:
            raw = self.eval("""(() => {
                const st = (window.__artexApiPosts || {})[%s];
                if (!st) return JSON.stringify({done: true, err: 'api post state missing'});
                return JSON.stringify({done: st.done, status: st.status, finished: st.finished, err: st.err, head: (st.head || '').slice(0, 800), chunk: st.raw ? st.raw.slice(%d) : ''});
            })()""" % (json.dumps(handle), len(rawbuf)))
            try:
                state = json.loads(raw) if isinstance(raw, str) else (raw or {})
            except Exception:
                state = {}
            chunk = state.get("chunk") or ""
            if chunk:
                rawbuf += chunk
            if on_delta:
                ans_now = _api_answer_from_stream(rawbuf)
                if len(ans_now) > emitted:
                    emitted = len(ans_now)
                    try:
                        on_delta(ans_now)
                    except Exception:
                        pass
            if state.get("done") or time.time() >= deadline:
                break
            time.sleep(0.25)
        state["answer"] = _api_answer_from_stream(rawbuf)
        if not state.get("done"):
            print(f"[api] stream still running after {API_STREAM_WAIT_S}s status={state.get('status')} url={url[:80]}", flush=True)
        return state

    def _api_post(self, url, payload, sitekey, on_delta=None):
        """POST with one captcha-hold retry; map rejections to BrowserError."""
        state = {}
        for attempt in range(2):
            state = self._api_post_once(url, payload, sitekey, on_delta)
            if state.get("status") == 200:
                return state
            if attempt == 0 and self._captcha_lock_text():
                # A Security Verification is up (token mint or POST was
                # challenged): park like the poll loop does, then retry
                # once with a fresh token.
                if self._wait_out_captcha():
                    continue
            break
        status = state.get("status")
        head = (state.get("head") or "")[:200]
        err = state.get("err") or ""
        low = (head + " " + err).lower()
        if "invalid user message content" in low or "invalid_string" in low:
            raise BrowserError(f"send did not land (arena api rejected message content): {head}")
        if status == 429 or "prompt failed" in low:
            raise BrowserError(f"arena generation error: prompt failed (api submit status={status} {head})")
        if "captcha" in low or "recaptcha" in low or "verification" in low or "challenge" in low:
            raise BrowserError(f"arena security verification required: api submit: {err or head}")
        raise BrowserError(f"arena api submit failed status={status} err={err} head={head}")

    def _api_submit(self, text, model, use_cont, cont_url, cont, on_delta=None):
        """Submit `text` via Arena's streaming API from page context.

        Returns (conv_id, model_id, answer) on success — answer is
        the final chunk's streamed assistant text ("" when the stream
        did not finish cleanly; caller then falls back to DOM
        polling) — or None when the API path is unavailable and the
        caller should use the classic editor submit. Raises
        BrowserError for definite API rejections once posting has
        begun (a silent fallback would double-post). on_delta fires
        with the growing answer of the FINAL chunk only.
        """
        if not API_SUBMIT:
            return None
        posted_any = False
        slot = getattr(self, "slot_index", None)
        try:
            model_id = self._api_model_id(model)
            if not model_id:
                print(f"[api] no model id for {model!r}; editor path slot={slot}", flush=True)
                return None
            # grecaptcha loads async; on a cold tab it can lag the
            # editor by seconds — poll briefly instead of one check.
            _cap_deadline = time.time() + 10
            while not self.eval("!!(window.grecaptcha && window.grecaptcha.enterprise && window.grecaptcha.enterprise.execute)"):
                if time.time() >= _cap_deadline:
                    print(f"[api] grecaptcha unavailable after 10s; editor path slot={slot}", flush=True)
                    return None
                time.sleep(0.5)
            sitekey = self._api_sitekey()
            create_url = None
            if use_cont:
                conv = _conv_id_from_url(cont_url)
                if not conv:
                    print(f"[api] no conv id in cont url {cont_url!r}; editor path slot={slot}", flush=True)
                    return None
                cont_model_id = (cont or {}).get("model_id") or self._thread_model_id()
                if cont_model_id and cont_model_id != model_id:
                    # The API rejects a model switch mid-thread (429
                    # "prompt failed", frame 213); let the editor path
                    # handle model-switch turns exactly as before.
                    print(f"[api] model switch on continuation ({cont_model_id[:8]} -> {model_id[:8]}); editor path slot={slot}", flush=True)
                    return None
            else:
                conv = _uuid7()
                create_url = "https://arena.ai/nextjs-api/stream/create-evaluation"
            post_url = "https://arena.ai/nextjs-api/stream/post-to-evaluation/" + conv
            chunks = _frame_api_chunks(_split_for_api(text))
            last_answer = ""
            last_finished = False
            for idx, chunk in enumerate(chunks):
                posted_any = True
                fresh = idx == 0 and create_url is not None
                payload = {
                    "id": conv,
                    "userMessageId": _uuid7(),
                    "modelAMessageId": _uuid7(),
                    "modelAId": model_id,
                    "userMessage": {"content": chunk,
                                    "experimental_attachments": [], "metadata": {}},
                    "modality": "chat",
                    "cx": _cx20(),
                }
                if fresh:
                    payload["mode"] = "direct-battle"
                st = self._api_post(create_url if fresh else post_url, payload, sitekey,
                                    on_delta if idx == len(chunks) - 1 else None)
                if idx == len(chunks) - 1:
                    last_answer = (st or {}).get("answer") or ""
                    last_finished = bool((st or {}).get("finished"))
            if len(chunks) > 1:
                print(f"[api] submitted {len(chunks)} chunks chars={len(text)} conv={conv[:8]} slot={getattr(self, 'slot_index', None)}", flush=True)
            return conv, model_id, (last_answer if last_finished else "")
        except BrowserError:
            raise
        except Exception as e:
            if posted_any:
                raise BrowserError(f"arena api submit failed mid-send: {e}")
            print(f"[api] submit unavailable ({type(e).__name__}: {str(e)[:160]}); editor path slot={slot}", flush=True)
            return None

    def chat(self, prompt, model="Max", timeout=600, on_event=None,
             messages=None, tools_flow=False):
        """Send one turn and return (answer, chat_url).

        Fresh Direct chat normally; but when `messages` continues this
        slot's last completed turn (ARTEX resends the full transcript
        each call), keep the same Arena thread and send only the new
        turn — a new conversation per call is what trips Arena's rate
        limits / Security Verification.
        """
        self.ensure()
        self.activity = "sending"
        self.activity_since = time.time()
        self.current_model = model
        self.current_url = None
        ready_js = "!!document.querySelector('[contenteditable=true]')"
        cont = getattr(self, "_cont", None)
        suffix = _continuation_suffix(cont, messages) if cont else None
        cont_url = (cont or {}).get("url") or ""
        use_cont = bool(suffix is not None and cont_url)
        send_text = prompt
        if use_cont:
            send_text = _render_delta(
                suffix, bool(tools_flow or (cont or {}).get("tools_flow")))
            if not send_text.strip():
                use_cont = False
                send_text = prompt
        print(f"[chat] {'continuing' if use_cont else 'fresh'} thread "
              f"slot={getattr(self, 'slot_index', None)} "
              f"delta_chars={len(send_text) if use_cont else 0}", flush=True)
        target_url = cont_url if use_cont else "https://arena.ai/direct"
        try:
            self._goto_fast(target_url, ready_js, timeout=30)
        except BrowserError:
            # The onboarding/promo overlay can keep the composer from
            # mounting at all; dismiss it and navigate once more.
            self._dismiss_overlays()
            self._goto_fast(target_url, ready_js)
        time.sleep(0.2)
        self._dismiss_overlays()
        # logged-in check
        body_txt = self.eval("document.body.innerText.slice(0, 2000)") or ""
        if "Continue with Google" in body_txt or "Sign up for free" in body_txt:
            raise BrowserError("Arena session not logged in (login dialog/landing shown)")
        # Snapshot how many transcript items the thread already has
        # (wait for the reload to settle) so polling below only sees
        # THIS turn's answer, not earlier ones in the same thread.
        base_n = self._snapshot_base_n() if use_cont else 0
        # Preferred submit: Arena's own streaming API from page context
        # (see _api_submit). It bypasses the editor (which stops
        # committing past ~120k chars) and chunks oversized prompts
        # under the server's per-message limit. None -> classic editor
        # path below, unchanged.
        def _api_delta(partial):
            if on_event and partial:
                on_event({"items": [{"is_user": False, "pros": [partial]}],
                          "stop": True, "url": cont_url})
        api_res = self._api_submit(send_text, model, use_cont, cont_url, cont,
                                   on_delta=_api_delta if on_event else None)
        api_conv = api_res[0] if api_res else None
        api_model_id = api_res[1] if api_res and len(api_res) > 1 else None
        api_answer = api_res[2] if api_res and len(api_res) > 2 else ""
        if api_conv and api_answer:
            # Fast path: the API stream already delivered the full
            # answer — skip the thread goto and DOM polling entirely.
            thread_url = cont_url if use_cont else "https://arena.ai/c/" + api_conv
            self.current_url = thread_url
            self.activity = "idle"
            self.activity_since = None
            if on_event:
                on_event({"items": [{"is_user": False, "pros": [api_answer]}],
                          "stop": False, "url": thread_url})
            if isinstance(messages, list) and messages:
                try:
                    self._cont = {
                        "messages": _copy_messages(messages),
                        "assistant": api_answer.strip(),
                        "url": thread_url,
                        "tools_flow": bool(tools_flow),
                        "model_id": api_model_id,
                    }
                except Exception:
                    self._cont = None
            return api_answer.strip(), thread_url
        if api_conv:
            thread_url = cont_url if use_cont else "https://arena.ai/c/" + api_conv
            try:
                self._goto_fast(thread_url, ready_js, timeout=30)
            except BrowserError:
                self._dismiss_overlays()
                self._goto_fast(thread_url, ready_js)
            time.sleep(0.2)
            self._dismiss_overlays()
        else:
            self.select_model(model)
            if not self._clear_editor():
                raise BrowserError("chat editor not found")
            self._insert_text_chunked(send_text)
            time.sleep(0.25)
            # Submit with trusted clicks, retried until it lands (see
            # _try_submit: a JS .click() can be lost pre-hydration).
            if not self._try_submit():
                # maybe a consent dialog is eating the clicks; agree, retry
                self.eval("""(() => { const b=[...document.querySelectorAll('button')].find(x=>(x.textContent||'').trim()==='Agree'); if(b) b.click(); return !!b; })()""")
                time.sleep(0.5)
                if not self._try_submit():
                    raise BrowserError("send did not land (prompt still in editor after retries)")
        start = time.time()
        saw_stop = False
        err_streak = 0
        lock_streak = 0
        captcha_until = None
        progress_deadline = (start + NO_PROGRESS_TIMEOUT) if NO_PROGRESS_TIMEOUT > 0 else None
        stable = 0
        last_sig = None
        last_ans_len = 0
        agree_count = 0
        login_streak = 0
        answer = None
        state = None
        while time.time() - start < timeout:
            time.sleep(0.4)
            state = self._transcript_state()
            if base_n:
                # Continued thread: expose only this turn's items so
                # answer extraction / streaming deltas see the new
                # reply, not earlier answers in the same conversation.
                state = {**state, "items": _turn_items(state.get("items"), base_n)}
            self._dismiss_overlays()
            # Operator-panel activity (see BrowserPool.slot_states).
            if state.get("lock"):
                self.activity = "captcha"
            elif state.get("login") and not saw_stop:
                self.activity = "login"
            elif state.get("agree"):
                self.activity = "consent"
            elif state.get("stop"):
                self.activity = "generating"
            elif self._assistant_answer(state)[0]:
                self.activity = "answering"
            elif self.activity != "sending":
                self.activity = "waiting"
            self.current_url = state.get("url") or self.current_url
            if state.get("agree") and not state.get("lock"):
                # Lock takes precedence: a Security Verification modal
                # also shows an Agree button, and consuming polls here
                # would starve the captcha hold below forever.
                agree_count += 1
                if agree_count > 10:
                    raise BrowserError(
                        f"arena no progress for {NO_PROGRESS_TIMEOUT}s "
                        f"(consent/Agree loop x{agree_count}); giving up instead of waiting {timeout}s")
                self.eval("""(() => { const b=[...document.querySelectorAll('button')].find(x=>(x.textContent||'').trim()==='Agree'); if(b){b.click(); return true;} return false; })()""")
                time.sleep(0.4)
                # re-send if the prompt is still sitting in the editor
                try:
                    self._try_submit(attempts=2, ready_timeout_s=3.0)
                except Exception:
                    pass
                start = time.time()
                if NO_PROGRESS_TIMEOUT > 0:
                    progress_deadline = start + NO_PROGRESS_TIMEOUT
                continue
            # Arena-side blocks: a Security Verification (captcha) modal
            # parks the request in a hold (tab stays open) so the check
            # can be solved in-tab — by the operator via ARTEX's browser
            # captcha surface or the vision-LLM solver — instead of
            # discarding the tab; generation-error/rate-limit notices
            # fail fast below (no answer is coming for those).
            if state.get("lock"):
                lock_streak += 1
                if lock_streak >= 2:
                    if CAPTCHA_WAIT < 0:
                        raise BrowserError(f"arena security verification required: {state.get('lock')}")
                    now = time.time()
                    if captcha_until is None:
                        # 0 = hold until solved (manual mode; watchdog is
                        # fed below, only an operator clear ends it).
                        captcha_until = float("inf") if CAPTCHA_WAIT == 0 else now + CAPTCHA_WAIT
                        self.captcha_required = True
                        self.captcha_since = now
                        self._captcha_solver_tries = 0
                        self._captcha_last_solver = 0.0
                        _metric_inc("captcha_holds")
                        bound = "indefinitely (manual)" if CAPTCHA_WAIT == 0 else f"up to {CAPTCHA_WAIT}s"
                        print(f"[captcha] hold slot={getattr(self, 'slot_index', None)} {bound}; lock={state.get('lock')!r}", flush=True)
                        self._captcha_refresh()
                        _notify_captcha_hold(getattr(self, "slot_index", None))
                    if now > captcha_until:
                        shot = getattr(self, "captcha_screenshot_path", None) or ""
                        self.captcha_required = False
                        self.captcha_since = None
                        raise BrowserError(
                            f"arena security verification required: {state.get('lock')} "
                            f"(captcha hold expired after {CAPTCHA_WAIT}s; screenshot={shot})")
                    if now - getattr(self, "_captcha_last_shot", 0.0) >= 15:
                        self._captcha_refresh()
                    # A human/solver may be working on the check: feed the
                    # watchdog so only the hold expiry bounds this wait.
                    if NO_PROGRESS_TIMEOUT > 0:
                        progress_deadline = now + NO_PROGRESS_TIMEOUT
                    time.sleep(1.0)
                    continue
            else:
                lock_streak = 0
                if captcha_until is not None:
                    captcha_until = None
                    self.captcha_required = False
                    self.captcha_since = None
                    print(f"[captcha] cleared on slot={getattr(self, 'slot_index', None)}", flush=True)
                    # Generation gets its own full window after the solve.
                    start = time.time()
                    if NO_PROGRESS_TIMEOUT > 0:
                        progress_deadline = start + NO_PROGRESS_TIMEOUT
                    err_streak = 0
                    # If the prompt is still sitting in the editor (Arena
                    # did not auto-submit after the check), resend it once.
                    try:
                        self._try_submit(attempts=2, ready_timeout_s=3.0)
                    except Exception:
                        pass
            err_txt = state.get("err") or ""
            if err_txt and not self._assistant_answer(state)[0]:
                err_streak += 1
                if err_streak >= 3:
                    low_err = err_txt.lower()
                    if "not permitted" in low_err or "choose another model" in low_err:
                        raise BrowserError(f"arena model not permitted: {err_txt}")
                    if "rate limit" in low_err or "too many requests" in low_err:
                        raise BrowserError(f"arena rate limit: {err_txt}")
                    raise BrowserError(f"arena generation error: {err_txt}")
            else:
                err_streak = 0
            ans, item = self._assistant_answer(state)
            if state.get("stop"):
                saw_stop = True
            if state.get("login") and not saw_stop and not ans:
                login_streak += 1
                if login_streak >= 2:
                    raise BrowserError("Arena session not logged in (login wall shown)")
            else:
                login_streak = 0
            # Stuck watchdog (see NO_PROGRESS_TIMEOUT): feed only on real
            # progress — assistant text growth. A Stop button still up
            # with static text means the generation froze (dropped
            # stream / half-generated page), and no text at all means
            # the send was silently dropped: either way fail fast so
            # the caller can fail over instead of holding the slot for
            # `timeout`. The raise runs *after* the completion check
            # below so a finished (static, Stop-gone) answer always
            # wins over the watchdog.
            cur_len = len(ans) if ans else 0
            if cur_len > last_ans_len:
                last_ans_len = cur_len
                if NO_PROGRESS_TIMEOUT > 0:
                    progress_deadline = time.time() + NO_PROGRESS_TIMEOUT
            elif ans and not state.get("stop"):
                # Generation finished; the stability check below
                # confirms the final answer within a few polls. That
                # is completion progress, not a stall.
                if NO_PROGRESS_TIMEOUT > 0:
                    progress_deadline = time.time() + NO_PROGRESS_TIMEOUT
            sig = (ans, state.get("stop"))
            if ans and not state.get("stop") and (saw_stop or ans):
                if sig == last_sig:
                    stable += 1
                else:
                    stable = 0
                last_sig = sig
                if stable >= 3:
                    answer = ans
                    break
            else:
                stable = 0
                last_sig = sig
            if (progress_deadline is not None and NO_PROGRESS_TIMEOUT > 0
                    and time.time() > progress_deadline):
                raise BrowserError(
                    f"arena no progress for {NO_PROGRESS_TIMEOUT}s "
                    f"(no new assistant text; stop={bool(state.get('stop'))} "
                    f"ans_len={cur_len}); giving up instead of waiting {timeout}s")
            if on_event:
                on_event(state)
        if answer is None:
            tail = ""
            try:
                tail = self.eval("(document.body.innerText||'').slice(-400)") or ""
                if not isinstance(tail, str):
                    tail = ""
            except Exception:
                pass
            raise BrowserError(f"timed out waiting for answer after {timeout}s; stop={state.get('stop') if state else '?'} tail={tail[:200]!r}")
        self.activity = "idle"
        self.activity_since = None
        chat_url = state.get("url") or ""
        if chat_url:
            self.current_url = chat_url
        if isinstance(messages, list) and messages:
            # Remember this turn so the next call for the same ARTEX
            # conversation can continue THIS Arena thread (delta only)
            # instead of opening a new chat.
            try:
                self._cont = {
                    "messages": _copy_messages(messages),
                    "assistant": answer.strip(),
                    "url": chat_url,
                    "tools_flow": bool(tools_flow),
                    "model_id": api_model_id,
                }
            except Exception:
                self._cont = None
        return answer.strip(), chat_url


def _content_text(c):
    if c is None:
        return ""
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        out = []
        for p in c:
            if isinstance(p, dict):
                if isinstance(p.get("text"), str):
                    out.append(p["text"])
            elif isinstance(p, str):
                out.append(p)
        return "".join(out)
    return str(c)


def _format_tools(tools):
    """Normalize OpenAI `tools` ([{type:function,function:{name,description,parameters}}]) to a compact list."""
    specs = []
    seen = set()
    for t in tools or []:
        if not isinstance(t, dict):
            continue
        fn = t.get("function") if isinstance(t.get("function"), dict) else t
        name = fn.get("name")
        if not name or name in seen:
            continue
        seen.add(name)
        specs.append({
            "name": name,
            "description": fn.get("description", "") or "",
            "parameters": fn.get("parameters", {}) if isinstance(fn.get("parameters", {}), dict) else {},
        })
    return specs


def build_arena_prompt(body):
    """Turn an OpenAI chat-completions body into one Arena chat prompt.

    Returns (prompt, tool_specs). With tools, the prompt asks the chat model to answer
    with a single JSON object ({"tool_calls":[...]} or {"content":"..."}) so ARTEX /
    agentcore function calling can run on top of the plain web chat.
    """
    messages = body.get("messages") if isinstance(body.get("messages"), list) else []
    tools = body.get("tools") if isinstance(body.get("tools"), list) else []
    specs = _format_tools(tools)
    sys_parts, convo = [], []
    id2name = {}
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = m.get("role", "user")
        content = _content_text(m.get("content"))
        if role in ("system", "developer"):
            if content.strip():
                sys_parts.append(content)
        elif role == "assistant":
            tcs = m.get("tool_calls") or []
            lines = []
            for tc in tcs:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                nm = fn.get("name") or tc.get("name") or ""
                ar = fn.get("arguments", tc.get("arguments", ""))
                if isinstance(ar, (dict, list)):
                    ar = json.dumps(ar, ensure_ascii=False, separators=(",", ":"))
                if nm and tc.get("id"):
                    id2name[tc["id"]] = nm
                if nm:
                    lines.append(f"{nm}({ar})")
            if lines:
                line = "ASSISTANT (tool call): " + " | ".join(lines)
                if content.strip():
                    line += "\n" + content
                convo.append(line)
            elif content.strip():
                convo.append("ASSISTANT:\n" + content)
        elif role == "tool":
            nm = id2name.get(m.get("tool_call_id", ""), "") or m.get("name", "")
            prefix = f"TOOL RESULT [{nm}]:" if nm else "TOOL RESULT:"
            convo.append(prefix + "\n" + content)
        else:
            convo.append("USER:\n" + content)
    system_text = "\n\n".join(p for p in sys_parts if p.strip()).strip()
    if specs:
        tools_json = json.dumps(specs, ensure_ascii=False, separators=(",", ":"))
        protocol = (
            "You are the language-model backend of an autonomous agent runtime that acts through tools. "
            "Reply to EVERY assistant turn with exactly ONE JSON object and nothing else — no markdown code fences, no text before or after it.\n"
            "The JSON object must be exactly one of:\n"
            "  {\"tool_calls\":[{\"name\":\"<tool_name>\",\"arguments\":{...}}]}   — call one or more tools now\n"
            "  {\"content\":\"<final reply visible to the user>\"}                  — only when no tool call is needed\n"
            "Rules:\n"
            "- Only use tool names from TOOLS. arguments must be a JSON object matching the tool's parameters schema exactly.\n"
            "- Several tool calls may be returned at once if they are independent (parallel tool use is allowed).\n"
            "- After tools run, their results arrive as TOOL RESULT messages in the transcript. Continue the task: emit another single JSON object.\n"
            "- Keep arguments as raw JSON inside the object (not a quoted string).\n"
            "- Never describe a tool call in prose and never wrap the JSON in ``` fences.\n"
            "TOOLS (JSON array of function definitions: name, description, parameters JSON Schema):\n"
            + tools_json +
            "\nEND TOOLS"
        )
        parts = [protocol]
        if system_text:
            parts.append("SYSTEM INSTRUCTIONS (from the runtime):\n" + system_text)
        if convo:
            parts.append("CONVERSATION SO FAR:\n" + "\n\n".join(convo))
        parts.append("Now reply with the single JSON object (tool_calls or content).")
        return "\n\n".join(parts), specs
    parts = []
    if system_text:
        parts.append(system_text)
    parts.extend(convo)
    return "\n\n".join(parts), []


def _normalize_calls(obj, valid_names):
    items = []
    if isinstance(obj, dict):
        if isinstance(obj.get("tool_calls"), list):
            items = obj["tool_calls"]
        elif isinstance(obj.get("tool_calls"), dict):
            items = [obj["tool_calls"]]
        elif isinstance(obj.get("tool_call"), dict):
            items = [obj["tool_call"]]
        elif isinstance(obj.get("function_call"), dict):
            items = [obj["function_call"]]
        elif "name" in obj and any(k in obj for k in ("arguments", "parameters", "input")):
            items = [obj]
    elif isinstance(obj, list):
        items = obj
    calls = []
    for it in items:
        if not isinstance(it, dict):
            continue
        fn = it.get("function") if isinstance(it.get("function"), dict) else it
        name = fn.get("name") or ""
        if not name or (valid_names and name not in valid_names):
            continue
        args = fn.get("arguments", fn.get("parameters", fn.get("input", {})))
        if isinstance(args, str):
            argstr = args.strip() or "{}"
            try:
                json.loads(argstr)
            except Exception:
                argstr = json.dumps(args, ensure_ascii=False)
        elif isinstance(args, (dict, list)):
            argstr = json.dumps(args, ensure_ascii=False, separators=(",", ":"))
        else:
            argstr = "{}"
        calls.append({"id": "call_" + uuid.uuid4().hex[:24], "name": name, "arguments": argstr})
    return calls


def parse_tool_reply(text, specs):
    """Interpret an Arena answer as a tool-protocol JSON object.

    Returns ("tool_calls", [calls]) | ("content", text) | None.
    """
    valid = {t["name"] for t in specs}
    if not valid:
        return None
    stripped = (text or "").strip()
    candidates = []
    for m in re.finditer(r"```(?:json)?\s*(.*?)\s*```", stripped, re.S):
        candidates.append(m.group(1).strip())
    candidates.append(stripped)
    dec = json.JSONDecoder()
    for cand in candidates:
        objs = []
        try:
            objs.append(json.loads(cand))
        except Exception:
            pass
        for i, ch in enumerate(cand):
            if ch == "{":
                try:
                    obj, _ = dec.raw_decode(cand[i:])
                    objs.append(obj)
                except Exception:
                    continue
        for obj in objs:
            if isinstance(obj, dict) and "content" in obj and not obj.get("tool_calls") and isinstance(obj["content"], str):
                calls = _normalize_calls(obj, valid)
                if not calls:
                    return ("content", obj["content"])
            calls = _normalize_calls(obj, valid)
            if calls:
                return ("tool_calls", calls)
    return None


class ApiError(Exception):
    """Typed upstream error mapped to an OpenAI-style HTTP response.

    ARTEX's llmpool decides failover/breaker behavior from the status and
    code, so the bridge must distinguish retryable capacity problems
    (slots busy, upstream still generating, rate limited) from fatal ones
    (dead login session) instead of collapsing everything to a bare 502.
    """

    def __init__(self, status, code, type_, message, retryable=False, retry_after=None):
        super().__init__(message)
        self.status = int(status)
        self.code = code
        self.type = type_
        self.message = message
        self.retryable = bool(retryable)
        self.retry_after = retry_after

    def obj(self):
        return {
            "message": self.message,
            "type": self.type,
            "code": self.code,
            "param": None,
            "retryable": self.retryable,
        }

    def headers(self):
        if self.retry_after is None:
            return None
        return {"Retry-After": str(int(self.retry_after))}


def classify_browser_error(exc):
    """Map a BrowserError (or any exception) from a chat attempt to ApiError."""
    msg = str(exc)
    low = msg.lower()
    if "slots busy" in low or "all arena browser slots" in low:
        return ApiError(503, "slots_busy", "server_overloaded",
                        msg, retryable=True, retry_after=5)
    if "security verification" in low or "security_check" in low or "captcha" in low:
        return ApiError(503, "security_check_required", "upstream_error",
                        msg, retryable=True, retry_after=120)
    if "not permitted" in low or "choose another model" in low:
        return ApiError(502, "arena_model_not_permitted", "upstream_error",
                        msg, retryable=True, retry_after=5)
    if "generation error" in low:
        return ApiError(502, "arena_generation_error", "upstream_error",
                        msg, retryable=True, retry_after=10)
    if "no progress" in low:
        return ApiError(504, "arena_no_progress", "upstream_timeout",
                        msg, retryable=True, retry_after=5)
    if "timed out waiting for answer" in low:
        return ApiError(504, "upstream_timeout", "upstream_timeout",
                        msg, retryable=True, retry_after=10)
    if "too many requests" in low or "rate limit" in low or "rate_limit" in low:
        return ApiError(429, "rate_limit_exceeded", "rate_limit_error",
                        msg, retryable=True, retry_after=30)
    if "not logged in" in low or "login dialog" in low:
        return ApiError(401, "session_expired", "upstream_auth_error",
                        msg, retryable=False)
    if "did not become ready" in low:
        return ApiError(502, "arena_navigation_failed", "upstream_error",
                        msg, retryable=True, retry_after=5)
    if "chat editor not found" in low or ("send button not available" in low or "send did not land" in low or "still in editor" in low):
        return ApiError(502, "arena_ui_changed", "upstream_error",
                        msg, retryable=True, retry_after=5)
    if "chromium did not start" in low or "no page target" in low or "cdp" in low:
        return ApiError(503, "browser_unavailable", "server_error",
                        msg, retryable=True, retry_after=5)
    if isinstance(exc, ApiError):
        return exc
    return ApiError(502, "upstream_error", "upstream_error", msg, retryable=True)


def _assistant_text_from_state(state):
    """Current assistant text from a transcript_state poll (streaming deltas)."""
    if not isinstance(state, dict):
        return ""
    for it in state.get("items", []) or []:
        if isinstance(it, dict) and not it.get("is_user") and it.get("pros"):
            return str(it["pros"][-1])
    return ""


def _supports_on_event(fn):
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    if "on_event" in params:
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


CONTINUE_THREAD = os.environ.get("ARENA_CONTINUE_THREAD", "1") not in ("0", "false", "False", "no")

try:
    RL_COOLDOWN_S = max(0, int(os.environ.get("ARENA_RL_COOLDOWN_S", "1800")))
except ValueError:
    RL_COOLDOWN_S = 1800


def _model_fallbacks(model):
    """Models to retry on when Arena refuses the requested model.

    Arena answers some requests with "This model is not permitted to
    handle this type of question. Please choose another model."
    (seen live on deepseek-v4.1-flash-max for an Auto agent turn;
    frame 188-190 probes: tiny, tools-style and 71k-char prompts all
    pass on the same account, so the gate is per-request content,
    not model tier or prompt length).
    """
    m = (model or "").strip()
    chain = []
    if m != "deepseek-v4.1-flash-high":
        chain.append("deepseek-v4.1-flash-high")
    if m != "Max":
        chain.append("Max")
    return chain



def _supports_kw(fn, name):
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    if name in params:
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def _copy_messages(messages):
    return json.loads(json.dumps(messages, ensure_ascii=False))


def _continuation_suffix(cont, messages):
    """New-turn messages if `messages` continues the completed turn `cont`.

    cont = {"messages": <previous incoming messages>, "url": <arena url>}.
    ARTEX resends the full transcript on every call; a continuation is an
    exact prefix match followed by the assistant reply for that turn
    (positionally OUR reply — ARTEX appends exactly what we returned)
    plus at least one new message. Returns the suffix (new messages after
    that assistant reply) or None.
    """
    if not CONTINUE_THREAD or not isinstance(cont, dict):
        return None
    prev = cont.get("messages")
    if not isinstance(prev, list) or not prev or not isinstance(messages, list):
        return None
    if len(messages) < len(prev) + 2:
        return None
    if messages[:len(prev)] != prev:
        return None
    nxt = messages[len(prev)]
    if not isinstance(nxt, dict) or nxt.get("role") != "assistant":
        return None
    return messages[len(prev) + 1:]


def _turn_items(items, base_n):
    """Items belonging to the current turn of a continued thread.

    Arena renders the transcript newest-first (live dump, frame 180:
    DOM order is [newest answer, newest question, ..., first turn]),
    so after `base_n` pre-existing items were counted at settle
    time, this turn's items are the FRONT len(items)-base_n entries;
    the pre-existing items trail at the end. (base_n=0 -> all items,
    i.e. a fresh thread.)
    """
    items = items or []
    if not base_n:
        return items
    return items[:max(0, len(items) - base_n)]


def _render_delta(suffix, tools_flow):
    """Render just the new turn(s) for appending to a continued Arena thread.

    The thread already contains the protocol/system/transcript from the
    first turn; resending it on every call is what made each call look
    like a brand-new chat. Send only the new message(s), plus a one-line
    protocol reminder for tool-mode flows.
    """
    parts = []
    for m in suffix or []:
        if not isinstance(m, dict):
            continue
        role = m.get("role", "user")
        content = _content_text(m.get("content"))
        if role == "tool":
            parts.append("TOOL RESULT:\n" + content)
        elif role == "assistant":
            if content.strip():
                parts.append("ASSISTANT:\n" + content)
        elif role in ("system", "developer"):
            if content.strip():
                parts.append(content)
        else:
            parts.append(content)
    text = "\n\n".join(p for p in parts if p.strip()).strip()
    if tools_flow and text:
        text += ("\n\nContinue the task. Reply with exactly one JSON object "
                 "({\"tool_calls\":[...]} or {\"content\":...}) and nothing else "
                 "— no markdown fences.")
    return text


def _call_browser_chat(browser, prompt, model, on_event=None,
                       messages=None, tools_flow=False):
    """Call browser.chat, passing optional callbacks/context only if supported."""
    kwargs = {}
    if on_event is not None and _supports_on_event(browser.chat):
        kwargs["on_event"] = on_event
    if messages is not None and _supports_kw(browser.chat, "messages"):
        kwargs["messages"] = messages
    if tools_flow and _supports_kw(browser.chat, "tools_flow"):
        kwargs["tools_flow"] = tools_flow
    return browser.chat(prompt, model, **kwargs)


def finalise_answer(answer, specs):
    """Split a raw Arena answer into (content, tool_calls, finish_reason)."""
    content, tool_calls, finish = answer, [], "stop"
    if specs:
        parsed = parse_tool_reply(answer, specs)
        if parsed:
            kind, val = parsed
            if kind == "tool_calls":
                tool_calls, content, finish = val, "", "tool_calls"
            elif kind == "content":
                content = val
    return content, tool_calls, finish


def usage_for(prompt, answer):
    prompt_tokens = max(1, len(prompt) // 4)
    completion_tokens = max(1, len(answer) // 4)
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    }


def _slot_count():
    try:
        n = int(os.environ.get("ARENA_BROWSER_SLOTS") or "5")
    except ValueError:
        n = 5
    return max(1, min(MAX_SLOTS, n))


class _IdlePool:
    """Idle-slot deque with condition waits and optional preference.

    FIFO by default. get(prefer=fn) returns an idle slot matching fn
    when one is available — BrowserPool.chat uses this to route a
    continuing conversation back to the slot that owns its Arena
    thread, so follow-up turns stay in the same conversation instead
    of opening a new chat on whichever slot frees first.
    """

    def __init__(self):
        self._cond = threading.Condition()
        self._items = []  # left = idle longest

    def put(self, item):
        with self._cond:
            self._items.append(item)
            self._cond.notify_all()

    def qsize(self):
        with self._cond:
            return len(self._items)

    def get(self, timeout=None, prefer=None):
        with self._cond:
            deadline = None if timeout is None else time.time() + timeout
            while True:
                if self._items:
                    if prefer is not None:
                        for i, it in enumerate(self._items):
                            try:
                                if prefer(it):
                                    return self._items.pop(i)
                            except Exception:
                                continue
                    return self._items.pop(0)
                if deadline is not None:
                    remaining = deadline - time.time()
                    if remaining <= 0:
                        raise queue.Empty
                    self._cond.wait(remaining)
                else:
                    self._cond.wait()


class BrowserPool:
    """Fixed pool of Arena tab slots over one Chromium process.

    chat() checks out an idle slot (waiting up to wait_timeout), runs the
    chat on that tab, and returns the slot. This replaces the old
    LockedBrowser, which serialized every request through a single tab;
    with the default 5 slots, independent planner/compactor calls proceed
    in parallel. Arena-side per-account rate limits still apply and remain
    the real ceiling — the pool only removes local serialization.
    """

    def __init__(self, chrome_port=9340, slots=5, slot_factory=None):
        self.chromium = Chromium(chrome_port)
        try:
            n = int(slots)
        except (TypeError, ValueError):
            n = 5
        self.n = max(1, min(MAX_SLOTS, n))
        self._factory = slot_factory or (lambda i: ArenaBrowser(self.chromium))
        self._idle = _IdlePool()
        self._rl_until = 0.0  # account resting until this epoch (rate limit)
        self._slots = []
        self._init_lock = threading.Lock()
        self._ready = False

    def _ensure_slots(self):
        if self._ready:
            return
        with self._init_lock:
            if self._ready:
                return
            for i in range(self.n):
                slot = self._factory(i)
                try:
                    slot.slot_index = i
                except Exception:
                    pass
                self._slots.append(slot)
                self._idle.put(slot)
            self._ready = True

    def _rl_remaining(self):
        return max(0.0, getattr(self, "_rl_until", 0.0) - time.time())

    def _note_rate_limit(self, exc):
        """Rest this account after an Arena rate-limit response.

        Retrying into a rate limit burns quota and raises the risk
        score (more Security Verification walls). Ignoring the account
        for a cooldown window lets the limit reset; ARTEX fails over
        to other accounts meanwhile. 0 disables.
        """
        if RL_COOLDOWN_S <= 0:
            return
        msg = str(exc).lower()
        if "rate limit" in msg or "too many requests" in msg:
            self._rl_until = time.time() + RL_COOLDOWN_S
            print(f"[pool] account rate-limited; ignoring account for "
                  f"{RL_COOLDOWN_S}s", flush=True)

    def chat(self, prompt, model, wait_timeout=None, on_event=None,
             messages=None, tools_flow=False):
        self._ensure_slots()
        remaining = self._rl_remaining()
        if remaining > 0:
            raise BrowserError(
                f"arena rate limit: account resting after rate limit "
                f"({remaining:.0f}s left); ignoring this account until "
                f"cooldown ends")
        wt = SLOT_WAIT_TIMEOUT if wait_timeout is None else wait_timeout
        prefer = None
        if messages is not None:
            def prefer(s):
                return _continuation_suffix(
                    getattr(s, "_cont", None), messages) is not None
        emitted = {"any": False}

        def _on_event(state):
            if not emitted["any"]:
                try:
                    if _assistant_text_from_state(state):
                        emitted["any"] = True
                except Exception:
                    pass
            on_event(state)

        attempts = [model] + _model_fallbacks(model)
        for idx, attempt_model in enumerate(attempts):
            try:
                slot = self._idle.get(timeout=wt, prefer=prefer)
            except queue.Empty:
                raise BrowserError(
                    f"all {self.n} arena browser slots busy (waited {wt:.0f}s); "
                    "raise ARENA_BROWSER_SLOTS or reduce planner concurrency")
            try:
                kwargs = {"timeout": CHAT_TIMEOUT}
                if on_event is not None and _supports_on_event(slot.chat):
                    kwargs["on_event"] = _on_event
                if messages is not None and _supports_kw(slot.chat, "messages"):
                    kwargs["messages"] = messages
                if tools_flow and _supports_kw(slot.chat, "tools_flow"):
                    kwargs["tools_flow"] = tools_flow
                return slot.chat(prompt, attempt_model, **kwargs)
            except Exception as e:
                self._note_rate_limit(e)
                # A failed chat can leave the tab mid-generation / on an error
                # page / with a dead websocket. Recycle it before reuse; the
                # next chat lazily creates a fresh target on this slot.
                reset = getattr(slot, "reset", None)
                if callable(reset):
                    try:
                        reset()
                    except Exception:
                        pass
                low = str(e).lower()
                if (idx < len(attempts) - 1 and not emitted["any"]
                        and ("not permitted" in low
                             or "choose another model" in low)):
                    # Arena refused this model for the request ("This
                    # model is not permitted to handle this type of
                    # question. Please choose another model."): retry
                    # the turn on the next model in the fallback chain
                    # instead of failing the whole agent turn. Only
                    # before any answer text was streamed, so a
                    # fallback can never duplicate a partial reply.
                    print(f"[pool] model {attempt_model!r} not permitted; "
                          f"retrying with {attempts[idx + 1]!r}", flush=True)
                    continue
                raise
            finally:
                try:
                    slot.activity = "idle"
                    slot.activity_since = None
                except Exception:
                    pass
                self._idle.put(slot)

    def stats(self):
        """Non-blocking pool snapshot for /health/deep and /metrics."""
        self._ensure_slots()
        idle = self._idle.qsize()
        return {
            "slots": self.n,
            "idle": idle,
            "busy": max(0, self.n - idle),
            "ready": self._ready,
            "chat_timeout_s": CHAT_TIMEOUT,
            "slot_wait_timeout_s": SLOT_WAIT_TIMEOUT,
            "rate_limit_cooldown_s": int(self._rl_remaining()),
        }

    def _slot_at(self, idx):
        self._ensure_slots()
        try:
            idx = int(idx)
        except (TypeError, ValueError):
            raise BrowserError(f"invalid slot {idx!r}")
        if idx < 0 or idx >= len(self._slots):
            raise BrowserError(f"slot {idx} out of range (0..{len(self._slots) - 1})")
        return self._slots[idx]

    def slot_states(self):
        """Every slot with its live activity, for the operator panel."""
        self._ensure_slots()
        out = []
        for i, slot in enumerate(self._slots):
            cap = bool(getattr(slot, "captcha_required", False))
            act = getattr(slot, "activity", "idle") or "idle"
            if cap:
                act = "captcha"
            out.append({
                "slot": i,
                "activity": act,
                "busy": act != "idle",
                "since": (getattr(slot, "captcha_since", None) if cap
                          else getattr(slot, "activity_since", None)),
                "captcha_required": cap,
                "model": getattr(slot, "current_model", None),
                "url": getattr(slot, "current_url", None),
                "screenshot": getattr(slot, "captcha_screenshot_path", None),
                "viewport": getattr(slot, "captcha_viewport", None),
            })
        return out

    def captcha_states(self):
        """Captcha holds (compat shape) + every slot's live activity."""
        all_slots = self.slot_states()
        held = [s for s in all_slots if s["captcha_required"]]
        return {
            "captcha_required": len(held),
            "slots": held,
            "all_slots": all_slots,
            "busy": sum(1 for s in all_slots if s["busy"]),
            "wait_s": CAPTCHA_WAIT,
            "solver_configured": bool(os.environ.get("ARENA_CAPTCHA_SOLVER_URL")),
        }

    def captcha_screenshot(self, idx):
        return self._slot_at(idx).capture_screenshot_bytes()

    def captcha_click(self, idx, x, y):
        slot = self._slot_at(idx)
        slot.dispatch_click(float(x), float(y))
        return {"slot": int(idx), "x": float(x), "y": float(y)}

    def captcha_type(self, idx, text, enter=False):
        slot = self._slot_at(idx)
        slot.type_text(str(text), bool(enter))
        return {"slot": int(idx), "len": len(str(text))}

    def health(self):
        self._ensure_slots()
        slot = self._idle.get(timeout=30)
        try:
            slot.ensure()
            url = slot.eval("location.href")
            return {"ok": True, "page": url, "slots": self.n,
                    "idle": self._idle.qsize()}
        finally:
            self._idle.put(slot)


UI_HTML_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui.html")


def _load_ui():
    try:
        return open(UI_HTML_PATH, encoding="utf-8").read()
    except Exception:
        return "<h1>arena web api</h1><p>ui.html not found next to the server</p>"


UI_HTML = _load_ui()


def make_handler(browser: BrowserPool, api_key: str):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            sys.stderr.write("[arena-api] " + (fmt % args) + "\n")

        def _send(self, code, obj, extra_headers=None):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self):
            auth = self.headers.get("Authorization") or ""
            supplied = ""
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
            if not supplied:
                supplied = (self.headers.get("X-API-Key") or "").strip()
            if not supplied:
                return False
            return hmac.compare_digest(supplied, api_key)

        def _require_auth(self):
            if self._authorized():
                return True
            self._send(401, {"error": {"message": "Missing or invalid API key. Send 'Authorization: Bearer <key>' or 'X-API-Key: <key>'.",
                                       "type": "invalid_api_key", "code": "invalid_api_key"}},
                       {"WWW-Authenticate": "Bearer"})
            return False

        def _read_json(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b"{}"
            try:
                return json.loads(raw.decode("utf-8", "replace"))
            except Exception as e:
                raise ValueError(f"invalid JSON body: {e}")

        def _send_error(self, api_err):
            _metric_error(api_err.code)
            self._send(api_err.status, {"error": api_err.obj()}, api_err.headers())

        def _sse_start(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.close_connection = True

        def _sse_write(self, obj):
            self.wfile.write(b"data: " + json.dumps(obj, ensure_ascii=False).encode() + b"\n\n")
            self.wfile.flush()

        def _sse_comment(self, text="heartbeat"):
            self.wfile.write((":" + text + "\n\n").encode())
            self.wfile.flush()

        def _handle_streaming_chat(self, prompt, specs, model, include_usage,
                                     messages=None, tools_flow=False):
            """Stream DOM deltas as they appear instead of buffering the answer.

            Non-tool replies stream text increments from transcript polls.
            Tool-mode replies cannot be streamed safely until the JSON
            protocol object is complete, so those send heartbeats during
            generation and a single final tool_calls chunk.
            """
            cid = "chatcmpl-" + uuid.uuid4().hex[:24]
            created = int(time.time())
            base = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": model}
            sent = ""
            last_heartbeat = 0.0
            _metric_inc("streaming_requests")

            def frame(delta, finish=None, extra=None):
                obj = {**base, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
                if extra:
                    obj.update(extra)
                self._sse_write(obj)

            try:
                self._sse_start()
                frame({"role": "assistant", "content": ""})
            except Exception:
                return

            def on_event(state):
                nonlocal sent, last_heartbeat
                now = time.time()
                try:
                    if specs:
                        if now - last_heartbeat >= 5:
                            self._sse_comment()
                            last_heartbeat = now
                        return
                    cur = _assistant_text_from_state(state)
                    if cur.startswith(sent) and len(cur) > len(sent):
                        frame({"content": cur[len(sent):]})
                        sent = cur
                        last_heartbeat = now
                    elif now - last_heartbeat >= 5:
                        self._sse_comment()
                        last_heartbeat = now
                except Exception:
                    pass

            try:
                answer, _chat_url = _call_browser_chat(browser, prompt, model, on_event,
                                                       messages=messages, tools_flow=tools_flow)
            except Exception as e:
                api_err = classify_browser_error(e)
                _metric_error(api_err.code)
                try:
                    payload = json.dumps({"error": api_err.obj()}, ensure_ascii=False).encode()
                    self.wfile.write(b"event: error\ndata: " + payload + b"\n\n")
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                except Exception:
                    pass
                return

            content, tool_calls, finish = finalise_answer(answer, specs)
            usage = usage_for(prompt, answer)
            try:
                if tool_calls:
                    for i, tc in enumerate(tool_calls):
                        frame({"tool_calls": [{"index": i, "id": tc["id"], "type": "function",
                                                "function": {"name": tc["name"], "arguments": tc["arguments"]}}]})
                elif content.startswith(sent):
                    suffix = content[len(sent):]
                    for i in range(0, len(suffix), 800):
                        frame({"content": suffix[i:i + 800]})
                else:
                    for i in range(0, len(content), 800):
                        frame({"content": content[i:i + 800]})
                frame({}, finish)
                if include_usage:
                    self._sse_write({**base, "choices": [], "usage": usage})
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except Exception:
                pass

        def _send_sse(self, model, cid, created, content, tool_calls, finish, usage, include_usage):
            self._sse_start()
            base = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": model}
            self._sse_write({**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]})
            if tool_calls:
                for i, tc in enumerate(tool_calls):
                    self._sse_write({**base, "choices": [{"index": 0, "delta": {"tool_calls": [{"index": i, "id": tc["id"], "type": "function", "function": {"name": tc["name"], "arguments": tc["arguments"]}}]}, "finish_reason": None}]})
            else:
                for i in range(0, len(content), 800):
                    self._sse_write({**base, "choices": [{"index": 0, "delta": {"content": content[i:i + 800]}, "finish_reason": None}]})
            self._sse_write({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]})
            if include_usage:
                self._sse_write({**base, "choices": [], "usage": usage})
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            self.wfile.flush()

        def do_OPTIONS(self):
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/":
                self._send(200, {
                    "name": "arena-web-api",
                    "description": "Arena.ai web chat wrapped as an HTTP API (browser-driven).",
                    "auth": "Bearer token in Authorization header or X-API-Key header",
                    "endpoints": {
                        "POST /v1/chat/completions": "OpenAI-compatible: {\"model\":\"<id>\",\"messages\":[{\"role\":\"user\",\"content\":\"...\"}]} (or {\"prompt\":\"...\"})",
                        "POST /ask": "Simple: {\"model\":\"<id>\",\"prompt\":\"...\"}",
                        "GET /v1/models": "List of model ids",
                        "GET /health": "Liveness (no auth)",
                        "GET /health/deep": "Pool/browser health (auth)",
                        "GET /metrics": "Request/error counters + pool snapshot (auth)",
                        "GET /captcha/live.mjpg": "Live MJPEG view of a slot tab (auth)",
                    },
                })
                return
            if path == "/health":
                self._send(200, {"ok": True, "service": "arena-web-api", "auth_required": True})
                return
            if path == "/health/deep":
                if not self._require_auth():
                    return
                try:
                    self._send(200, browser.health())
                except Exception as e:
                    self._send(500, {"ok": False, "error": str(e)})
                return
            if path == "/metrics":
                if not self._require_auth():
                    return
                snap = _metrics_snapshot()
                stats_fn = getattr(browser, "stats", None)
                if callable(stats_fn):
                    try:
                        snap["pool"] = stats_fn()
                    except Exception as e:
                        snap["pool_error"] = str(e)
                self._send(200, snap)
                return
            if path == "/captcha/state":
                if not self._require_auth():
                    return
                try:
                    self._send(200, browser.captcha_states())
                except AttributeError:
                    self._send(501, {"error": {"message": "captcha endpoints not available on this browser object"}})
                except Exception as e:
                    self._send(500, {"error": {"message": str(e)}})
                return
            if path == "/captcha/screenshot.jpg":
                if not self._require_auth():
                    return
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                try:
                    slot = int((qs.get("slot") or ["0"])[0])
                except Exception:
                    slot = 0
                try:
                    data = browser.captcha_screenshot(slot)
                except Exception as e:
                    self._send(500, {"error": {"message": str(e)}})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
                return
            if path == "/captcha/live.mjpg":
                if not self._require_auth():
                    return
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                try:
                    slot = int((qs.get("slot") or ["0"])[0])
                except Exception:
                    slot = 0
                try:
                    target = browser._slot_at(slot)
                except Exception as e:
                    self._send(500, {"error": {"message": str(e)}})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frameboundary")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                boundary = b"--frameboundary\r\n"
                fails = 0
                while True:
                    try:
                        jpeg = target.capture_frame_bytes()
                        fails = 0
                    except Exception:
                        fails += 1
                        if fails >= 5:
                            break
                        time.sleep(0.3)
                        continue
                    try:
                        self.wfile.write(boundary)
                        self.wfile.write(b"Content-Type: image/jpeg\r\n")
                        self.wfile.write(b"Content-Length: " + str(len(jpeg)).encode() + b"\r\n\r\n")
                        self.wfile.write(jpeg)
                        self.wfile.write(b"\r\n")
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        break
                    time.sleep(0.3)
                return
            if path in ("/v1/models", "/models"):
                if not self._require_auth():
                    return
                data = [{"id": m, "object": "model", "owned_by": "arena"} for m in MODELS]
                self._send(200, {"object": "list", "data": data})
                return
            if path in ("/ui", "/ui/", "/ui.html"):
                data = _load_ui().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
                return
            self._send(404, {"error": {"message": "not found; try POST /v1/chat/completions, POST /ask, GET /v1/models, GET /health"}})

        def do_POST(self):
            path = self.path.split("?")[0]
            if not self._require_auth():
                return
            try:
                body = self._read_json()
            except Exception as e:
                self._send(400, {"error": {"message": str(e)}})
                return
            if path == "/captcha/click":
                try:
                    res = browser.captcha_click(body.get("slot", 0),
                                                  float(body.get("x", 0)),
                                                  float(body.get("y", 0)))
                    self._send(200, {"ok": True, **res})
                except Exception as e:
                    self._send(500, {"error": {"message": str(e)}})
                return
            if path == "/captcha/type":
                text = body.get("text") or ""
                if not isinstance(text, str) or len(text) > 4000:
                    self._send(400, {"error": {"message": "text must be a string of at most 4000 chars"}})
                    return
                try:
                    res = browser.captcha_type(body.get("slot", 0), text,
                                               bool(body.get("enter")))
                    self._send(200, {"ok": True, **res})
                except Exception as e:
                    self._send(500, {"error": {"message": str(e)}})
                return
            if path == "/ask":
                prompt = body.get("prompt")
                if not prompt and isinstance(body.get("messages"), list):
                    prompt, _ = build_arena_prompt(body)
                if not prompt:
                    self._send(400, {"error": {"message": "missing prompt (or user message)"}})
                    return
                model = body.get("model") or "Max"
                _metric_inc("chat_requests")
                try:
                    answer, chat_url = _call_browser_chat(browser, str(prompt), str(model), None)
                except Exception as e:
                    self._send_error(classify_browser_error(e))
                    return
                self._send(200, {"ok": True, "model": model, "response": answer, "chat_url": chat_url})
                return
            if path == "/v1/chat/completions":
                if not isinstance(body.get("messages"), list) and not body.get("prompt"):
                    self._send(400, {"error": {"message": "missing messages"}})
                    return
                if isinstance(body.get("messages"), list):
                    prompt, specs = build_arena_prompt(body)
                else:
                    prompt, specs = str(body.get("prompt")), []
                if not prompt.strip():
                    self._send(400, {"error": {"message": "empty prompt"}})
                    return
                model = body.get("model") or "Max"
                _metric_inc("chat_requests")
                if specs:
                    _metric_inc("tool_requests")
                if body.get("stream"):
                    so = body.get("stream_options")
                    include_usage = bool(isinstance(so, dict) and so.get("include_usage"))
                    self._handle_streaming_chat(prompt, specs, str(model), include_usage,
                                                messages=(body.get("messages") if isinstance(body.get("messages"), list) else None),
                                                tools_flow=bool(specs))
                    return
                try:
                    answer, chat_url = _call_browser_chat(
                        browser, prompt, str(model), None,
                        messages=(body.get("messages") if isinstance(body.get("messages"), list) else None),
                        tools_flow=bool(specs))
                except Exception as e:
                    self._send_error(classify_browser_error(e))
                    return
                content, tool_calls, finish = answer, [], "stop"
                if specs:
                    parsed = parse_tool_reply(answer, specs)
                    if parsed:
                        kind, val = parsed
                        if kind == "tool_calls":
                            tool_calls = val
                            content = ""
                            finish = "tool_calls"
                        elif kind == "content":
                            content = val
                cid = "chatcmpl-" + uuid.uuid4().hex[:24]
                created = int(time.time())
                usage = usage_for(prompt, answer)
                # stream:true is handled before the blocking chat above via
                # _handle_streaming_chat; reaching here means non-streaming.
                msg = {"role": "assistant", "content": content}
                if tool_calls:
                    msg["tool_calls"] = [{"id": tc["id"], "type": "function",
                                          "function": {"name": tc["name"], "arguments": tc["arguments"]}} for tc in tool_calls]
                self._send(200, {
                    "id": cid,
                    "object": "chat.completion",
                    "created": created,
                    "model": model,
                    "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
                    "usage": usage,
                    "arena_chat_url": chat_url,
                })
                return
            self._send(404, {"error": {"message": "not found"}})

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("ARENA_BRIDGE_PORT") or "8799"))
    ap.add_argument("--chrome-port", type=int, default=9340)
    args = ap.parse_args()
    browser = BrowserPool(args.chrome_port, slots=_slot_count())
    api_key = load_or_create_api_key()
    bind = os.environ.get("ARENA_BRIDGE_BIND") or "127.0.0.1"
    server = ThreadingHTTPServer((bind, args.port), make_handler(browser, api_key))
    sys.stderr.write(f"[arena-api] listening on http://{bind}:{args.port} (Chrome CDP {args.chrome_port}, browser {CHROME_BIN}); API key file {API_KEY_FILE}\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
