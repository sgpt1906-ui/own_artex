#!/usr/bin/env python3
"""Tests for arena_api_server: HTTP layer with a stub browser (no Chromium
needed) plus the pure prompt/tool-protocol functions, and the cookie parsers
from arena_seed_cookies. Run: python3 arena-bridge/test_arena_api_server.py
"""
import importlib.util
import json
import os
import re
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


srv = _load("arena_api_server")
seed = _load("arena_seed_cookies")

TOOL_JSON = '{"tool_calls":[{"name":"bash","arguments":{"command":"ls -la"}}]}'
TOOLS_BODY = {
    "model": "deepseek-v4.1-flash-high",
    "messages": [{"role": "user", "content": "list files"}],
    "tools": [{"type": "function", "function": {
        "name": "bash", "description": "run shell",
        "parameters": {"type": "object", "properties": {"command": {"type": "string"}}}}}],
}


class StubBrowser:
    """LockedBrowser stand-in: canned chat answer, records prompts."""

    def __init__(self, answer=TOOL_JSON):
        self.answer = answer
        self.calls = []
        self.error = None
        self.partials = []

    def chat(self, prompt, model, on_event=None):
        self.calls.append((prompt, model))
        if self.error is not None:
            raise self.error
        if on_event is not None:
            for txt in self.partials:
                on_event({"items": [{"is_user": False, "pros": [txt]}], "stop": True})
        return self.answer, "https://arena.ai/c/test-chat"

    def health(self):
        return {"ok": True, "page": "https://arena.ai/direct"}

    def stats(self):
        return {"slots": 5, "idle": 5, "busy": 0}


class HttpLayerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stub = StubBrowser()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), srv.make_handler(cls.stub, "testkey"))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def req(self, method, path, body=None, auth=True, raw=False):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=data, method=method)
        if auth:
            r.add_header("Authorization", "Bearer testkey")
        if data:
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                payload = resp.read()
                return resp.status, payload if raw else json.loads(payload)
        except urllib.error.HTTPError as e:
            payload = e.read()
            return e.code, payload if raw else json.loads(payload)

    def test_health_is_public(self):
        code, body = self.req("GET", "/health", auth=False)
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])

    def test_models_require_auth(self):
        code, _ = self.req("GET", "/v1/models", auth=False)
        self.assertEqual(code, 401)

    def test_models_lists_deepseek_flash(self):
        code, body = self.req("GET", "/v1/models")
        self.assertEqual(code, 200)
        ids = [m["id"] for m in body["data"]]
        self.assertIn("deepseek-v4.1-flash-high", ids)
        self.assertIn("deepseek-v4.1-flash-max", ids)

    def test_ask_passthrough(self):
        code, body = self.req("POST", "/ask", {"model": "deepseek-v4.1-flash-high", "prompt": "hi"})
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(body["response"], TOOL_JSON)
        self.assertEqual(body["chat_url"], "https://arena.ai/c/test-chat")

    def test_no_tools_completion_is_plain_content(self):
        code, body = self.req("POST", "/v1/chat/completions", {
            "model": "deepseek-v4.1-flash-high",
            "messages": [{"role": "user", "content": "hello"}]})
        self.assertEqual(code, 200)
        choice = body["choices"][0]
        self.assertEqual(choice["finish_reason"], "stop")
        self.assertEqual(choice["message"]["content"], TOOL_JSON)

    def test_tools_completion_parses_tool_calls(self):
        code, body = self.req("POST", "/v1/chat/completions", TOOLS_BODY)
        self.assertEqual(code, 200)
        choice = body["choices"][0]
        self.assertEqual(choice["finish_reason"], "tool_calls")
        tcs = choice["message"]["tool_calls"]
        self.assertEqual(len(tcs), 1)
        self.assertEqual(tcs[0]["function"]["name"], "bash")
        self.assertEqual(json.loads(tcs[0]["function"]["arguments"]), {"command": "ls -la"})
        self.assertTrue(tcs[0]["id"].startswith("call_"))

    def test_streaming_tools_sse_frames(self):
        body = dict(TOOLS_BODY, stream=True)
        code, raw = self.req("POST", "/v1/chat/completions", body, raw=True)
        self.assertEqual(code, 200)
        text = raw.decode()
        self.assertIn('"object": "chat.completion.chunk"', text)
        self.assertIn('"finish_reason": "tool_calls"', text)
        self.assertIn('"name": "bash"', text)
        self.assertTrue(text.rstrip().endswith("data: [DONE]"))

    def test_streaming_content_emits_deltas(self):
        self.stub.answer = "Hello world"
        self.stub.partials = ["Hel", "Hello"]
        try:
            code, raw = self.req("POST", "/v1/chat/completions", {
                "model": "deepseek-v4.1-flash-high", "stream": True,
                "messages": [{"role": "user", "content": "hi"}]}, raw=True)
        finally:
            self.stub.answer = TOOL_JSON
            self.stub.partials = []
        self.assertEqual(code, 200)
        text = raw.decode()
        self.assertIn('"content": "Hel"', text)
        self.assertIn('"content": "lo"', text)
        self.assertIn('"content": " world"', text)
        self.assertIn('"finish_reason": "stop"', text)
        self.assertTrue(text.rstrip().endswith("data: [DONE]"))

    def test_error_taxonomy_maps_browser_errors(self):
        cases = [
            ("all 5 arena browser slots busy (waited 720s)", 503, "slots_busy"),
            ("timed out waiting for answer after 600s; stop=True tail=''", 504, "upstream_timeout"),
            ("Arena session not logged in (login dialog/landing shown)", 401, "session_expired"),
            ("navigation to https://arena.ai/direct did not become ready", 502, "arena_navigation_failed"),
            ("arena security verification required: Security Verification", 503, "security_check_required"),
            ("arena generation error: Something went wrong while generating your response.", 502, "arena_generation_error"),
            ("arena rate limit: you've reached a rate limit. Please try again in a moment.", 429, "rate_limit_exceeded"),
            ("arena no progress for 60s (no new assistant text; stop=True ans_len=12); giving up instead of waiting 600s", 504, "arena_no_progress"),
        ]
        try:
            for message, status, code_expected in cases:
                with self.subTest(code=code_expected):
                    self.stub.error = srv.BrowserError(message)
                    code, body = self.req("POST", "/v1/chat/completions", {
                        "model": "deepseek-v4.1-flash-high",
                        "messages": [{"role": "user", "content": "hi"}]})
                    self.assertEqual(code, status)
                    self.assertEqual(body["error"]["code"], code_expected)
                    self.assertIn("message", body["error"])
        finally:
            self.stub.error = None

    def test_metrics_requires_auth_and_reports(self):
        code, _ = self.req("GET", "/metrics", auth=False)
        self.assertEqual(code, 401)
        code, body = self.req("GET", "/metrics")
        self.assertEqual(code, 200)
        self.assertIn("chat_requests", body)
        self.assertIn("by_error_code", body)
        self.assertEqual(body["pool"]["slots"], 5)

    def test_missing_messages_400(self):
        code, _ = self.req("POST", "/v1/chat/completions", {"model": "x"})
        self.assertEqual(code, 400)

    def test_wrong_key_401(self):
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}/v1/models")
        r.add_header("Authorization", "Bearer wrongkey")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(r, timeout=10)
        self.assertEqual(cm.exception.code, 401)


class PromptBuildingTest(unittest.TestCase):
    def test_tools_prompt_includes_protocol_and_specs(self):
        prompt, specs = srv.build_arena_prompt(TOOLS_BODY)
        self.assertIn("exactly ONE JSON object", prompt)
        self.assertIn('"name":"bash"', prompt)
        self.assertIn("USER:", prompt)
        self.assertEqual([s["name"] for s in specs], ["bash"])

    def test_multiturn_flattening(self):
        body = {"messages": [
            {"role": "system", "content": "be helpful"},
            {"role": "user", "content": "run ls"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "bash", "arguments": "{\"command\": \"ls\"}"}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "file.txt"},
        ], "tools": TOOLS_BODY["tools"]}
        prompt, _ = srv.build_arena_prompt(body)
        self.assertIn("SYSTEM INSTRUCTIONS (from the runtime):\nbe helpful", prompt)
        self.assertIn('ASSISTANT (tool call): bash({"command": "ls"})', prompt)
        self.assertIn("TOOL RESULT [bash]:\nfile.txt", prompt)

    def test_no_tools_prompt_is_plain(self):
        prompt, specs = srv.build_arena_prompt(
            {"messages": [{"role": "system", "content": "sys"},
                          {"role": "user", "content": "q"}]})
        self.assertEqual(prompt, "sys\n\nUSER:\nq")
        self.assertEqual(specs, [])


class ToolReplyParsingTest(unittest.TestCase):
    SPECS = [{"name": "bash", "description": "", "parameters": {}}]

    def test_plain_json(self):
        kind, calls = srv.parse_tool_reply(TOOL_JSON, self.SPECS)
        self.assertEqual(kind, "tool_calls")
        self.assertEqual(calls[0]["name"], "bash")

    def test_fenced_json(self):
        kind, _ = srv.parse_tool_reply("```json\n" + TOOL_JSON + "\n```", self.SPECS)
        self.assertEqual(kind, "tool_calls")

    def test_prose_wrapped_json(self):
        kind, _ = srv.parse_tool_reply("Here is the call: " + TOOL_JSON + " done", self.SPECS)
        self.assertEqual(kind, "tool_calls")

    def test_content_object(self):
        kind, val = srv.parse_tool_reply('{"content": "all done"}', self.SPECS)
        self.assertEqual((kind, val), ("content", "all done"))

    def test_unknown_tool_rejected(self):
        bad = '{"tool_calls":[{"name":"rm_rf","arguments":{}}]}'
        self.assertIsNone(srv.parse_tool_reply(bad, self.SPECS))

    def test_plain_text_no_match(self):
        self.assertIsNone(srv.parse_tool_reply("just some text", self.SPECS))

    def test_normalize_stringifies_bad_args(self):
        calls = srv._normalize_calls(
            {"tool_calls": [{"name": "bash", "arguments": "not json"}]}, {"bash"})
        self.assertEqual(len(calls), 1)
        json.loads(calls[0]["arguments"])  # must be valid JSON now


class CookieParserTest(unittest.TestCase):
    def test_netscape_txt(self):
        text = ("# Netscape HTTP Cookie File\n"
                "#HttpOnly_.arena.ai\tTRUE\t/\tTRUE\t1893456000\t_arena_session\tabc123\n"
                ".arena.ai\tTRUE\t/\tFALSE\t0\tprefs\tdark\n"
                ".example.com\tTRUE\t/\tFALSE\t0\tother\tnope\n")
        cookies = seed.parse_cookies_txt(text)
        self.assertEqual(len(cookies), 3)
        first = cookies[0]
        self.assertEqual(first["name"], "_arena_session")
        self.assertTrue(first["httpOnly"])
        self.assertEqual(first["expires"], 1893456000)
        self.assertNotIn("expires", cookies[1])  # session cookie

    def test_json_export(self):
        text = json.dumps([
            {"name": "s", "value": "v", "domain": ".arena.ai", "path": "/",
             "expires": 1893456000.0, "httpOnly": True, "secure": True, "sameSite": "Lax"},
            {"name": "t", "value": "x", "domain": ".arena.ai", "expires": -1},
        ])
        cookies = seed.parse_cookies_json(text)
        self.assertEqual(cookies[0]["sameSite"], "Lax")
        self.assertNotIn("expires", cookies[1])


class _FakeSeedClient(seed.CdpClient):
    def __init__(self, body, editor, auth):
        self._body = body
        self._editor = editor
        self._auth = auth

    def send(self, method, **params):
        if method == "Network.getAllCookies":
            cookies = ([{"name": "arena-auth-prod-v1.1", "domain": "arena.ai"}]
                       if self._auth else [])
            return {"cookies": cookies}
        return {}

    def eval(self, expr):
        if "innerText" in expr:
            return self._body
        if "contenteditable" in expr:
            return self._editor
        return None


class SeedVerdictTest(unittest.TestCase):
    # Anonymous /direct also renders an editor, so editor presence alone
    # must not count as logged in (frame 228: the server strips rejected
    # auth cookies on navigation, and the old verdict still said LOGGED
    # IN and deleted the cookies file).
    def _verdict(self, body, editor, auth, timeout=5):
        client = _FakeSeedClient(body, editor, auth)
        orig_sleep = seed.time.sleep
        seed.time.sleep = lambda s: None
        try:
            return client.logged_in_verdict(timeout=timeout)
        finally:
            seed.time.sleep = orig_sleep

    def test_logged_in_with_auth_cookie(self):
        self.assertEqual(
            self._verdict("New Chat\nLeaderboard\n", True, True), "LOGGED IN")

    def test_rejected_when_server_strips_auth(self):
        body = "Sign up for free to access the world's top AI models\nLog in\n"
        self.assertTrue(
            self._verdict(body, True, False).startswith("NOT logged in"))

    def test_editor_without_auth_cookie_is_not_logged_in(self):
        self.assertNotEqual(
            self._verdict("New Chat\n", True, False, timeout=1), "LOGGED IN")


class _FakeSlot:
    def __init__(self, idx, delay, counter):
        self.idx = idx
        self.delay = delay
        self.counter = counter

    def chat(self, prompt, model, timeout=240):
        c = self.counter
        with c["lock"]:
            c["cur"] += 1
            c["max"] = max(c["max"], c["cur"])
        try:
            import time as _t
            _t.sleep(self.delay)
            return (f"answer-{self.idx}", "https://arena.ai/c/x")
        finally:
            with c["lock"]:
                c["cur"] -= 1


class _FakeSlotStream:
    def __init__(self):
        self.reset_calls = 0
        self.fail = False

    def chat(self, prompt, model, timeout=240, on_event=None):
        if self.fail:
            raise srv.BrowserError("timed out waiting for answer after 600s")
        if on_event is not None:
            on_event({"items": [{"is_user": False, "pros": ["partial"]}], "stop": True})
        return ("streamed-answer", "https://arena.ai/c/x")

    def reset(self):
        self.reset_calls += 1


class BrowserPoolTest(unittest.TestCase):
    def _pool(self, n, delay):
        counter = {"lock": threading.Lock(), "cur": 0, "max": 0}
        pool = srv.BrowserPool(slots=n,
                               slot_factory=lambda i: _FakeSlot(i, delay, counter))
        return pool, counter

    def test_parallel_up_to_slot_count(self):
        import time as _t
        pool, counter = self._pool(5, 0.35)
        results, errors = [], []

        def work(k):
            try:
                results.append(pool.chat(f"p{k}", "Max"))
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=work, args=(k,)) for k in range(10)]
        t0 = _t.time()
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        dt = _t.time() - t0
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 10)
        # ...and never above the slot count, but concurrency must be real:
        # 10 x 0.35s fully serialized would take 3.5s; two waves of 5 ~0.7s.
        self.assertEqual(counter["max"], 5)
        self.assertLess(dt, 1.6)

    def test_busy_slots_timeout(self):
        pool, _ = self._pool(1, 0.8)
        done = threading.Event()

        def hold():
            pool.chat("first", "Max")
            done.set()

        t = threading.Thread(target=hold)
        t.start()
        import time as _t
        _t.sleep(0.15)  # let the single slot get checked out
        with self.assertRaises(srv.BrowserError) as cm:
            pool.chat("second", "Max", wait_timeout=0.15)
        self.assertIn("busy", str(cm.exception))
        t.join(timeout=10)
        self.assertTrue(done.is_set())

    def test_slot_count_clamp(self):
        self.assertEqual(srv.BrowserPool(slots=0).n, 1)
        self.assertEqual(srv.BrowserPool(slots=20).n, 20)
        self.assertEqual(srv.BrowserPool(slots=99).n, srv.MAX_SLOTS)
        self.assertEqual(srv.BrowserPool(slots="bogus").n, 5)
        from unittest import mock
        with mock.patch.dict(os.environ, {"ARENA_BROWSER_SLOTS": "20"}):
            self.assertEqual(srv._slot_count(), 20)
        with mock.patch.dict(os.environ, {"ARENA_BROWSER_SLOTS": "999"}):
            self.assertEqual(srv._slot_count(), srv.MAX_SLOTS)

    def test_pool_passes_on_event_and_recycles_on_error(self):
        slot = _FakeSlotStream()
        pool = srv.BrowserPool(slots=1, slot_factory=lambda i: slot)
        seen = []
        ans, _url = pool.chat("p", "Max", on_event=seen.append)
        self.assertEqual(ans, "streamed-answer")
        self.assertEqual(len(seen), 1)
        self.assertEqual(slot.reset_calls, 0)
        slot.fail = True
        with self.assertRaises(srv.BrowserError):
            pool.chat("p", "Max")
        self.assertEqual(slot.reset_calls, 1)
        self.assertEqual(pool.stats()["idle"], 1)

    def test_pool_prefers_continuation_owner(self):
        class _AffinitySlot:
            def __init__(self, idx):
                self.slot_index = idx
                self._cont = None
                self.calls = []

            def chat(self, prompt, model, timeout=600, on_event=None,
                     messages=None, tools_flow=False):
                self.calls.append(messages)
                return (f"ans{self.slot_index}", "https://arena.ai/c/x")

        made = {}

        def factory(i):
            s = _AffinitySlot(i)
            made[i] = s
            return s

        pool = srv.BrowserPool(slots=2, slot_factory=factory)
        pool._ensure_slots()
        prev = [{"role": "user", "content": "hello"}]
        made[1]._cont = {"messages": prev, "assistant": "ans1",
                         "url": "https://arena.ai/c/x", "tools_flow": False}
        msgs = prev + [{"role": "assistant", "content": "ans1"},
                       {"role": "user", "content": "more"}]
        ans, _url = pool.chat("PROMPT", "Max", messages=msgs)
        # Routed to the continuation owner (slot1), not FIFO slot0.
        self.assertEqual(ans, "ans1")
        self.assertEqual(made[1].calls, [msgs])
        self.assertEqual(made[0].calls, [])
        # No matching continuation -> any idle slot (FIFO: slot0).
        ans, _url = pool.chat(
            "P2", "Max", messages=[{"role": "user", "content": "new"}])
        self.assertEqual(ans, "ans0")

    def test_rate_limit_cooldown_ignores_account(self):
        from unittest import mock

        class _RLSlot:
            def __init__(self):
                self.calls = 0
                self.fail_rl = True

            def chat(self, prompt, model, timeout=600, on_event=None, **kw):
                self.calls += 1
                if self.fail_rl:
                    raise srv.BrowserError(
                        "arena rate limit: rate limit. Please try again "
                        "in a moment.")
                return ("ok", "https://arena.ai/c/x")

        slot = _RLSlot()
        pool = srv.BrowserPool(slots=1, slot_factory=lambda i: slot)
        with mock.patch.object(srv, "RL_COOLDOWN_S", 1800):
            with self.assertRaises(srv.BrowserError):
                pool.chat("p1", "Max")
            self.assertEqual(slot.calls, 1)
            self.assertGreater(pool.stats()["rate_limit_cooldown_s"], 0)
            # During cooldown the pool fails fast WITHOUT touching the
            # slot (i.e. without sending anything to Arena).
            with self.assertRaises(srv.BrowserError) as cm:
                pool.chat("p2", "Max")
            self.assertIn("rate limit", str(cm.exception))
            self.assertIn("resting", str(cm.exception))
            self.assertEqual(slot.calls, 1)
            # Cooldown disabled + cleared -> traffic resumes.
            with mock.patch.object(srv, "RL_COOLDOWN_S", 0):
                pool._rl_until = 0.0
                slot.fail_rl = False
                ans, _url = pool.chat("p3", "Max")
                self.assertEqual(ans, "ok")
                self.assertEqual(slot.calls, 2)


    def test_model_not_permitted_falls_back(self):
        class _RefusingSlot:
            def __init__(self):
                self.models = []

            def chat(self, prompt, model, timeout=600, on_event=None, **kw):
                self.models.append(model)
                if model == "deepseek-v4.1-flash-max":
                    raise srv.BrowserError(
                        "arena model not permitted: This model is not "
                        "permitted to handle this type of question. "
                        "Please choose another model.")
                return ("ok-fallback", "https://arena.ai/c/x")

            def reset(self):
                pass

        slot = _RefusingSlot()
        pool = srv.BrowserPool(slots=1, slot_factory=lambda i: slot)
        ans, _url = pool.chat("p", "deepseek-v4.1-flash-max")
        self.assertEqual(ans, "ok-fallback")
        self.assertEqual(slot.models, ["deepseek-v4.1-flash-max",
                                       "deepseek-v4.1-flash-high"])

    def test_no_fallback_after_streamed_text(self):
        class _StreamRefuseSlot:
            def __init__(self):
                self.models = []

            def chat(self, prompt, model, timeout=600, on_event=None, **kw):
                self.models.append(model)
                if on_event:
                    on_event({"items": [{"is_user": False,
                                         "pros": ["partial"]}],
                              "stop": True})
                raise srv.BrowserError(
                    "arena model not permitted: choose another model")

            def reset(self):
                pass

        slot = _StreamRefuseSlot()
        pool = srv.BrowserPool(slots=1, slot_factory=lambda i: slot)
        seen = []
        with self.assertRaises(srv.BrowserError):
            pool.chat("p", "deepseek-v4.1-flash-max", on_event=seen.append)
        self.assertEqual(slot.models, ["deepseek-v4.1-flash-max"])
        self.assertEqual(len(seen), 1)


class SlotStatesTest(unittest.TestCase):
    """slot_states()/captcha_states() feed the operator panel."""

    def _pool_with_slots(self, specs):
        def factory(i):
            slot = _FakeSlotStream()
            for k, v in specs[i].items():
                setattr(slot, k, v)
            return slot
        return srv.BrowserPool(slots=len(specs), slot_factory=factory)

    def test_slot_states_reports_all_phases(self):
        pool = self._pool_with_slots([
            {},  # idle defaults (no activity attr -> idle)
            {"activity": "generating", "activity_since": 100.0,
             "current_model": "Max", "current_url": "https://arena.ai/chat/abc"},
            {"activity": "generating", "captcha_required": True,
             "captcha_since": 90.0, "captcha_screenshot_path": "/tmp/x.jpg",
             "captcha_viewport": {"w": 1280, "h": 900}},
        ])
        states = pool.slot_states()
        self.assertEqual([s["activity"] for s in states],
                         ["idle", "generating", "captcha"])
        self.assertEqual([s["busy"] for s in states], [False, True, True])
        self.assertEqual(states[1]["since"], 100.0)
        # captcha_since wins while the slot is held.
        self.assertEqual(states[2]["since"], 90.0)
        self.assertTrue(states[2]["captcha_required"])
        self.assertFalse(states[0]["captcha_required"])
        self.assertEqual(states[1]["model"], "Max")
        self.assertEqual(states[1]["url"], "https://arena.ai/chat/abc")

    def test_captcha_states_shape_compat_and_all_slots(self):
        pool = self._pool_with_slots([
            {"captcha_required": True, "captcha_since": 5.0},
            {"activity": "answering"},
            {},
        ])
        st = pool.captcha_states()
        self.assertEqual(st["captcha_required"], 1)
        self.assertEqual(len(st["slots"]), 1)
        self.assertEqual(st["slots"][0]["slot"], 0)
        self.assertEqual(len(st["all_slots"]), 3)
        self.assertEqual(st["busy"], 2)
        self.assertIn("wait_s", st)

    def test_chat_sets_activity_and_clears_on_success(self):
        def gen(text):
            return {"items": ([{"is_user": False, "pros": [text]}] if text else []),
                    "stop": True, "agree": False, "err": None, "lock": None,
                    "url": "https://arena.ai/direct"}
        answered = {"items": [{"is_user": False, "pros": ["done-answer"]}],
                    "stop": False, "agree": False, "err": None, "lock": None,
                    "url": "https://arena.ai/direct"}
        browser = srv.ArenaBrowser.__new__(srv.ArenaBrowser)
        browser.ensure = lambda: None
        browser.goto = lambda *a, **k: None
        browser._dismiss_overlays = lambda: None
        browser.select_model = lambda model="Max": None
        browser._clear_editor = lambda: True
        browser.send = lambda *a, **k: None

        def fake_eval(expr, await_promise=True):
            if "document.body.innerText.slice(0, 2000)" in expr:
                return "logged in home"
            if "slice(-400)" in expr:
                return ""
            return True

        browser.eval = fake_eval
        seq = [gen(""), gen("par"), gen("partial"), answered]
        seen = []

        def fake_state():
            seen.append(getattr(browser, "activity", None))
            if len(seq) > 1:
                return seq.pop(0)
            return seq[0]

        browser._transcript_state = fake_state
        answer, _url = browser.chat("hi", model="Max", timeout=30)
        self.assertEqual(answer, "done-answer")
        self.assertIn("sending", seen)
        self.assertIn("generating", seen)
        self.assertEqual(browser.activity, "idle")
        self.assertEqual(browser.current_model, "Max")
        self.assertIsNone(browser.activity_since)


class ContinuationTest(unittest.TestCase):
    """Same-thread continuation: suffix detection + delta rendering."""

    def _cont(self, messages):
        return {"messages": messages, "assistant": "OK42",
                "url": "https://arena.ai/c/abc", "tools_flow": True}

    def test_turn_items_newest_first(self):
        # Arena renders the transcript newest-first; after 2
        # pre-existing items, this turn's items are the front slice.
        a2 = {"is_user": False, "pros": ["7319"]}
        u2 = {"is_user": True, "pros": ["what number?"]}
        a1 = {"is_user": False, "pros": ["READY"]}
        u1 = {"is_user": True, "pros": ["remember 7319"]}
        items = [a2, u2, a1, u1]
        self.assertEqual(srv._turn_items(items, 2), [a2, u2])
        self.assertEqual(srv._turn_items(items, 0), items)
        self.assertEqual(srv._turn_items(items, 9), [])
        self.assertEqual(srv._turn_items(None, 2), [])
        # ...and first-assistant extraction on the slice sees a2,
        # not the replayed a1 (frame 180 live regression).
        self.assertEqual(srv.ArenaBrowser._assistant_answer(
            srv.ArenaBrowser.__new__(srv.ArenaBrowser),
            {"items": srv._turn_items(items, 2)})[0], "7319")

    def test_suffix_match_tool_result(self):
        prev = [{"role": "system", "content": "sys"},
                {"role": "user", "content": "do it"}]
        msgs = prev + [{"role": "assistant", "content": "OK42"},
                       {"role": "tool", "content": "result-1"}]
        suffix = srv._continuation_suffix(self._cont(prev), msgs)
        self.assertEqual(suffix, [{"role": "tool", "content": "result-1"}])

    def test_suffix_match_user_followup(self):
        prev = [{"role": "user", "content": "hello"}]
        msgs = prev + [{"role": "assistant", "content": "OK42"},
                       {"role": "user", "content": "again"}]
        suffix = srv._continuation_suffix(self._cont(prev), msgs)
        self.assertEqual(suffix, [{"role": "user", "content": "again"}])

    def test_suffix_prefix_mismatch(self):
        prev = [{"role": "user", "content": "hello"}]
        msgs = [{"role": "user", "content": "different"},
                {"role": "assistant", "content": "OK42"},
                {"role": "user", "content": "again"}]
        self.assertIsNone(srv._continuation_suffix(self._cont(prev), msgs))

    def test_suffix_no_new_message(self):
        prev = [{"role": "user", "content": "hello"}]
        msgs = prev + [{"role": "assistant", "content": "OK42"}]
        self.assertIsNone(srv._continuation_suffix(self._cont(prev), msgs))

    def test_suffix_wrong_next_role(self):
        prev = [{"role": "user", "content": "hello"}]
        msgs = prev + [{"role": "user", "content": "skip"},
                       {"role": "user", "content": "again"}]
        self.assertIsNone(srv._continuation_suffix(self._cont(prev), msgs))

    def test_suffix_no_cont(self):
        self.assertIsNone(srv._continuation_suffix(None, [{"role": "user", "content": "x"}]))
        self.assertIsNone(srv._continuation_suffix(self._cont([]), [{"role": "user", "content": "x"}]))

    def test_render_delta_tool_with_reminder(self):
        text = srv._render_delta([{"role": "tool", "content": "result-1"}], True)
        self.assertIn("TOOL RESULT:", text)
        self.assertIn("result-1", text)
        self.assertIn("exactly one JSON object", text)

    def test_render_delta_user_raw_no_reminder(self):
        text = srv._render_delta([{"role": "user", "content": "just this"}], False)
        self.assertEqual(text, "just this")

    def test_supports_kw(self):
        def with_messages(prompt, messages=None):
            pass

        def without(prompt):
            pass

        def varkw(prompt, **kw):
            pass

        self.assertTrue(srv._supports_kw(with_messages, "messages"))
        self.assertFalse(srv._supports_kw(without, "messages"))
        self.assertTrue(srv._supports_kw(varkw, "messages"))


class LiveCaptureTest(unittest.TestCase):
    """capture_frame_bytes + per-slot CDP send serialization."""

    def _bare_browser(self):
        return srv.ArenaBrowser.__new__(srv.ArenaBrowser)

    def test_capture_frame_bytes_decodes(self):
        import base64 as _b64
        browser = self._bare_browser()
        seen = {}

        def fake_send(method, **params):
            seen["method"] = method
            seen["params"] = params
            return {"data": _b64.b64encode(b"jpeg-bytes").decode()}

        browser.send = fake_send
        self.assertEqual(browser.capture_frame_bytes(), b"jpeg-bytes")
        self.assertEqual(seen["method"], "Page.captureScreenshot")
        self.assertEqual(seen["params"].get("format"), "jpeg")

    def test_capture_frame_bytes_no_data_raises(self):
        browser = self._bare_browser()
        browser.send = lambda *a, **k: {}
        with self.assertRaises(srv.BrowserError):
            browser.capture_frame_bytes()

    def test_capture_frame_bytes_scaled_clip_when_viewport_known(self):
        import base64 as _b64
        browser = self._bare_browser()
        browser.captcha_viewport = {"w": 1279, "h": 756}
        seen = {}

        def fake_send(method, **params):
            seen["params"] = params
            return {"data": _b64.b64encode(b"jpeg-bytes").decode()}

        browser.send = fake_send
        self.assertEqual(browser.capture_frame_bytes(), b"jpeg-bytes")
        self.assertEqual(seen["params"].get("quality"), 88)
        self.assertEqual(seen["params"].get("clip"),
                         {"x": 0, "y": 0, "width": 1279, "height": 756, "scale": 2})

    def test_capture_frame_bytes_clip_fallback(self):
        import base64 as _b64
        browser = self._bare_browser()
        browser.captcha_viewport = {"w": 1279, "h": 756}
        calls = []

        def fake_send(method, **params):
            calls.append(params)
            if "clip" in params:
                raise RuntimeError("clip not supported")
            return {"data": _b64.b64encode(b"plain-jpeg").decode()}

        browser.send = fake_send
        self.assertEqual(browser.capture_frame_bytes(), b"plain-jpeg")
        self.assertEqual(len(calls), 2)
        self.assertNotIn("clip", calls[1])

    def test_dispatch_click_moves_then_presses(self):
        browser = self._bare_browser()
        events = []

        def fake_send(method, **params):
            events.append((method, params))
            return {}

        browser.send = fake_send
        browser.dispatch_click(120, 45)
        kinds = [p.get("type") for _, p in events]
        self.assertEqual(kinds, ["mouseMoved", "mousePressed", "mouseReleased"])
        self.assertEqual(events[1][1].get("buttons"), 1)
        self.assertEqual(events[2][1].get("buttons"), 0)
        self.assertEqual(events[0][1].get("x"), 120.0)
        self.assertEqual(events[0][1].get("y"), 45.0)

    def test_type_text_dispatches_insert_and_enter(self):
        browser = self._bare_browser()
        events = []

        def fake_send(method, **params):
            events.append((method, params))
            return {}

        browser.send = fake_send
        browser.type_text("hello", enter=True)
        kinds = [m for m, _ in events]
        self.assertEqual(
            kinds,
            ["Input.insertText", "Input.dispatchKeyEvent",
             "Input.dispatchKeyEvent"])
        self.assertEqual(events[0][1].get("text"), "hello")
        self.assertEqual(events[1][1].get("type"), "keyDown")
        self.assertEqual(events[1][1].get("key"), "Enter")
        self.assertEqual(events[2][1].get("type"), "keyUp")
        browser.type_text("x")
        # Without enter: insert only, no key events.
        self.assertEqual(len(events), 4)
        self.assertEqual(events[3][0], "Input.insertText")

    def test_send_serializes_concurrent_calls(self):
        import json as _json
        import threading as _t
        import time as _time
        browser = self._bare_browser()
        browser._id = 0
        release = _t.Event()
        sent = []

        class _WS:
            def __init__(self):
                self.first = True

            def send(self, payload):
                sent.append(_json.loads(payload))

            def recv(self, timeout=None):
                if self.first:
                    self.first = False
                    release.wait(5)
                return _json.dumps({"id": sent[-1]["id"], "result": {"ok": True}})

        browser.ws = _WS()
        results = []

        def call():
            results.append(browser.send("Page.captureScreenshot"))

        t1 = _t.Thread(target=call)
        t1.start()
        _time.sleep(0.3)
        t2 = _t.Thread(target=call)
        t2.start()
        _time.sleep(0.3)
        # The second call must be blocked on the CDP lock: its payload
        # has not been written to the shared websocket yet.
        self.assertEqual(len(sent), 1, sent)
        release.set()
        t1.join(5)
        t2.join(5)
        self.assertEqual(len(sent), 2)
        self.assertEqual(results, [{"ok": True}, {"ok": True}])


class SubmitRetryTest(unittest.TestCase):
    """_try_submit must retry trusted clicks until the submit lands.

    Regression: a JS .click() on Send is silently lost when it races
    React hydration on a cold profile; the prompt then sits in the
    editor until the no-progress watchdog fires. Trusted clicks can
    also be eaten by a modal backdrop (cookie-consent dialog,
    frames 184-186): _try_submit must then dismiss overlays and, if
    a backdrop persists, fall back to a programmatic click."""

    def _browser(self, land_after_clicks, blocked=False, dismissible=True):
        b = srv.ArenaBrowser.__new__(srv.ArenaBrowser)
        b.slot_index = 0
        state = {"clicks": 0, "points": [], "js_clicks": 0,
                 "blocked": blocked, "dismissible": dismissible,
                 "dismissed": False}

        def fake_eval(expr, await_promise=True):
            if "getBoundingClientRect" in expr:
                return json.dumps({"x": 100, "y": 200})
            if "elementFromPoint" in expr:
                return state["blocked"]
            if "stop generation" in expr:
                return (state["clicks"] + state["js_clicks"]) >= land_after_clicks
            if ".click()" in expr:
                state["js_clicks"] += 1
                return True
            return None

        def fake_click(x, y):
            state["clicks"] += 1
            state["points"].append((x, y))

        def fake_dismiss():
            state["dismissed"] = True
            if state["dismissible"]:
                state["blocked"] = False

        b.eval = fake_eval
        b.dispatch_click = fake_click
        b._dismiss_overlays = fake_dismiss
        return b, state

    def test_lands_on_second_click(self):
        b, st = self._browser(2)
        self.assertTrue(b._try_submit(attempts=3, settle_s=0.05, poll_s=0.01))
        self.assertEqual(st["clicks"], 2)
        self.assertEqual(st["points"][0], (100.0, 200.0))

    def test_never_lands(self):
        b, st = self._browser(99)
        self.assertFalse(b._try_submit(attempts=3, settle_s=0.05, poll_s=0.01))
        self.assertEqual(st["clicks"], 3)

    def test_missing_button_then_appears(self):
        b, st = self._browser(1)
        calls = {"n": 0}
        orig_eval = b.eval

        def flaky_eval(expr, await_promise=True):
            if "getBoundingClientRect" in expr:
                calls["n"] += 1
                if calls["n"] <= 2:
                    return None
            return orig_eval(expr)

        b.eval = flaky_eval
        self.assertTrue(b._try_submit(attempts=5, settle_s=0.05, poll_s=0.01))
        self.assertEqual(st["clicks"], 1)

    def test_blocked_then_dismissed_uses_trusted_click(self):
        b, st = self._browser(1, blocked=True, dismissible=True)
        self.assertTrue(b._try_submit(attempts=3, settle_s=0.05, poll_s=0.01))
        self.assertTrue(st["dismissed"])
        self.assertEqual(st["js_clicks"], 0)
        self.assertEqual(st["clicks"], 1)

    def test_persistent_block_falls_back_to_js_click(self):
        b, st = self._browser(1, blocked=True, dismissible=False)
        self.assertTrue(b._try_submit(attempts=3, settle_s=0.05, poll_s=0.01))
        self.assertEqual(st["js_clicks"], 1)
        self.assertEqual(st["clicks"], 0)

    def test_waits_for_ready_beyond_attempt_count(self):
        # Frames 194-199: after a huge insert Send can stay disabled
        # longer than the old fixed attempt budget; the ready-wait
        # must keep polling past `attempts` Nones and still land.
        b, st = self._browser(1)
        calls = {"n": 0}
        orig_eval = b.eval

        def flaky_eval(expr, await_promise=True):
            if "getBoundingClientRect" in expr:
                calls["n"] += 1
                if calls["n"] <= 6:
                    return None
            return orig_eval(expr)

        b.eval = flaky_eval
        self.assertTrue(b._try_submit(attempts=3, settle_s=0.05, poll_s=0.01))
        self.assertEqual(st["clicks"], 1)
        self.assertGreaterEqual(calls["n"], 7)

    def test_insert_text_chunked(self):
        b = srv.ArenaBrowser.__new__(srv.ArenaBrowser)
        sent = []
        b.send = lambda method, **params: sent.append((method, params.get("text")))
        b._insert_text_chunked("hello")
        self.assertEqual(sent, [("Input.insertText", "hello")])
        sent.clear()
        text = "x" * 30000
        b._insert_text_chunked(text)
        parts = [t for m, t in sent if m == "Input.insertText"]
        self.assertEqual([len(p) for p in parts], [12000, 12000, 6000])
        self.assertEqual("".join(parts), text)


class ChatFailFastTest(unittest.TestCase):
    """chat() must fail fast on Arena-side blocks, not burn the full timeout."""

    def _fake_browser(self, states):
        browser = srv.ArenaBrowser.__new__(srv.ArenaBrowser)
        browser.ensure = lambda: None
        browser.goto = lambda *a, **k: None
        browser._dismiss_overlays = lambda: None
        browser.select_model = lambda model="Max": None
        browser._clear_editor = lambda: True
        browser.send = lambda *a, **k: None

        def fake_eval(expr, await_promise=True):
            if "document.body.innerText.slice(0, 2000)" in expr:
                return "logged in home"
            if "slice(-400)" in expr:
                return ""
            return True

        browser.eval = fake_eval
        seq = list(states)

        def fake_state():
            if len(seq) > 1:
                return seq.pop(0)
            return seq[0]

        browser._transcript_state = fake_state
        return browser

    def test_security_verification_fails_fast(self):
        # With the captcha hold disabled (ARENA_CAPTCHA_WAIT<0), a lock
        # fails fast exactly as before.
        state = {"items": [], "stop": True, "agree": False, "err": None,
                 "lock": "Security Verification", "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        old = srv.CAPTCHA_WAIT
        srv.CAPTCHA_WAIT = -1
        try:
            with self.assertRaises(srv.BrowserError) as cm:
                browser.chat("hi", timeout=30)
        finally:
            srv.CAPTCHA_WAIT = old
        self.assertIn("security verification", str(cm.exception).lower())
        api_err = srv.classify_browser_error(cm.exception)
        self.assertEqual((api_err.status, api_err.code), (503, "security_check_required"))

    def test_captcha_hold_expires(self):
        # Lock never clears: the hold parks, then expires into the typed
        # security_check_required error instead of burning the timeout.
        state = {"items": [], "stop": True, "agree": False, "err": None,
                 "lock": "Security Verification", "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        old = srv.CAPTCHA_WAIT
        srv.CAPTCHA_WAIT = 2
        try:
            with self.assertRaises(srv.BrowserError) as cm:
                browser.chat("hi", timeout=60)
        finally:
            srv.CAPTCHA_WAIT = old
        self.assertIn("captcha hold expired", str(cm.exception).lower())

    def test_captcha_hold_clears_then_answer(self):
        # Lock shows for a few polls, clears (operator/solver solved it
        # in-tab), generation runs to a normal answer.
        lock = {"items": [], "stop": True, "agree": False, "err": None,
                "lock": "Security Verification", "url": "https://arena.ai/direct"}
        generating = {"items": [], "stop": True, "agree": False, "err": None,
                      "lock": None, "url": "https://arena.ai/direct"}
        answered = {"items": [{"is_user": False, "pros": ["hello-from-arena"]}],
                    "stop": False, "agree": False, "err": None, "lock": None,
                    "url": "https://arena.ai/direct"}
        browser = self._fake_browser([lock, lock, lock, generating, answered])
        old = srv.CAPTCHA_WAIT
        srv.CAPTCHA_WAIT = 30
        try:
            answer, _url = browser.chat("hi", timeout=30)
        finally:
            srv.CAPTCHA_WAIT = old
        self.assertEqual(answer, "hello-from-arena")
        self.assertFalse(browser.captcha_required)

    def test_captcha_hold_indefinite_when_wait_zero(self):
        # ARENA_CAPTCHA_WAIT=0 is manual mode: the hold never expires on
        # its own; it ends only when the check clears (operator solved
        # it in the ARTEX UI), however many polls that takes.
        lock = {"items": [], "stop": True, "agree": False, "err": None,
                "lock": "Security Verification", "url": "https://arena.ai/direct"}
        generating = {"items": [], "stop": True, "agree": False, "err": None,
                      "lock": None, "url": "https://arena.ai/direct"}
        answered = {"items": [{"is_user": False, "pros": ["hello-from-arena"]}],
                    "stop": False, "agree": False, "err": None, "lock": None,
                    "url": "https://arena.ai/direct"}
        browser = self._fake_browser([lock, lock, lock, lock, lock, lock,
                                      generating, answered])
        old = srv.CAPTCHA_WAIT
        srv.CAPTCHA_WAIT = 0
        try:
            answer, _url = browser.chat("hi", timeout=60)
        finally:
            srv.CAPTCHA_WAIT = old
        self.assertEqual(answer, "hello-from-arena")
        self.assertFalse(browser.captcha_required)

    def test_captcha_notify_sent_once_on_hold(self):
        # With a notify topic configured, hold start sends exactly one
        # ntfy POST (even across several lock polls); failures never
        # break the chat.
        import json as _json
        import os as _os

        lock = {"items": [], "stop": True, "agree": False, "err": None,
                "lock": "Security Verification", "url": "https://arena.ai/direct"}
        generating = {"items": [], "stop": True, "agree": False, "err": None,
                      "lock": None, "url": "https://arena.ai/direct"}
        answered = {"items": [{"is_user": False, "pros": ["hello-from-arena"]}],
                    "stop": False, "agree": False, "err": None, "lock": None,
                    "url": "https://arena.ai/direct"}
        browser = self._fake_browser([lock, lock, lock, lock, generating, answered])
        calls = []

        class _Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=None):
            calls.append((req, timeout))
            return _Resp()

        old_wait = srv.CAPTCHA_WAIT
        old_topic = _os.environ.get("ARENA_CAPTCHA_NOTIFY_TOPIC")
        old_urlopen = srv.urllib.request.urlopen
        srv.CAPTCHA_WAIT = 30
        _os.environ["ARENA_CAPTCHA_NOTIFY_TOPIC"] = "artex-cap-test"
        srv.urllib.request.urlopen = fake_urlopen
        try:
            answer, _url = browser.chat("hi", timeout=60)
        finally:
            srv.CAPTCHA_WAIT = old_wait
            srv.urllib.request.urlopen = old_urlopen
            if old_topic is None:
                _os.environ.pop("ARENA_CAPTCHA_NOTIFY_TOPIC", None)
            else:
                _os.environ["ARENA_CAPTCHA_NOTIFY_TOPIC"] = old_topic
        self.assertEqual(answer, "hello-from-arena")
        self.assertEqual(len(calls), 1, calls)
        req, _timeout = calls[0]
        body = _json.loads(req.data.decode("utf-8"))
        self.assertEqual(body["topic"], "artex-cap-test")
        # ntfy JSON API: numeric priority (4 = high); the string form
        # is rejected by ntfy.sh as invalid JSON (400/40024).
        self.assertEqual(body["priority"], 4)
        self.assertIn("captcha needed", body["title"])

    def test_parse_solver_coords(self):
        self.assertEqual(srv._parse_solver_coords('{"x": 0.25, "y": 0.5}'), (0.25, 0.5))
        self.assertEqual(srv._parse_solver_coords('click at {"x": 250, "y": 500}'), (0.25, 0.5))
        self.assertIsNone(srv._parse_solver_coords("no coords here"))
        self.assertIsNone(srv._parse_solver_coords('{"x": 2, "y": 0.5}'))

    def test_generation_error_fails_fast_after_streak(self):
        state = {"items": [], "stop": False, "agree": False,
                 "err": "Something went wrong while generating your response.",
                 "lock": None, "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        with self.assertRaises(srv.BrowserError) as cm:
            browser.chat("hi", timeout=30)
        self.assertIn("generation error", str(cm.exception).lower())
        api_err = srv.classify_browser_error(cm.exception)
        self.assertEqual((api_err.status, api_err.code), (502, "arena_generation_error"))

    def test_no_progress_watchdog_fails_fast(self):
        # Arena silently drops the send: no Stop button, no answer text,
        # no error/lock. chat() must give up at the no-progress deadline
        # instead of waiting out the full answer timeout.
        state = {"items": [], "stop": False, "agree": False, "err": None,
                 "lock": None, "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        old = srv.NO_PROGRESS_TIMEOUT
        srv.NO_PROGRESS_TIMEOUT = 1
        try:
            with self.assertRaises(srv.BrowserError) as cm:
                browser.chat("hi", timeout=30)
        finally:
            srv.NO_PROGRESS_TIMEOUT = old
        self.assertIn("no progress", str(cm.exception).lower())
        api_err = srv.classify_browser_error(cm.exception)
        self.assertEqual((api_err.status, api_err.code), (504, "arena_no_progress"))

    def test_generating_growth_feeds_watchdog(self):
        # While the Stop button is shown AND the assistant text keeps
        # growing, Arena IS generating: even if the answer outlasts
        # the no-progress window, chat() must not abort (growth feeds
        # the watchdog every poll).
        def gen(text):
            return {"items": [{"is_user": False, "pros": [text]}],
                    "stop": True, "agree": False, "err": None,
                    "lock": None, "url": "https://arena.ai/direct"}
        answered = {"items": [{"is_user": False, "pros": ["hello-from-arena"]}],
                    "stop": False, "agree": False, "err": None,
                    "lock": None, "url": "https://arena.ai/direct"}
        states = [gen("h"), gen("hel"), gen("hello-fr"),
                  gen("hello-from-are"), gen("hello-from-arena"), answered]
        browser = self._fake_browser(states)
        old = srv.NO_PROGRESS_TIMEOUT
        srv.NO_PROGRESS_TIMEOUT = 1
        try:
            answer, _url = browser.chat("hi", timeout=30)
        finally:
            srv.NO_PROGRESS_TIMEOUT = old
        self.assertEqual(answer, "hello-from-arena")

    def test_stalled_generation_fails_fast(self):
        # Stop button up but the assistant text never grows: the
        # generation froze (dropped stream). chat() must fail fast at
        # the no-progress deadline instead of riding out `timeout`.
        state = {"items": [{"is_user": False, "pros": ["partial answer"]}],
                 "stop": True, "agree": False, "err": None,
                 "lock": None, "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        old = srv.NO_PROGRESS_TIMEOUT
        srv.NO_PROGRESS_TIMEOUT = 1
        try:
            with self.assertRaises(srv.BrowserError) as cm:
                browser.chat("hi", timeout=30)
        finally:
            srv.NO_PROGRESS_TIMEOUT = old
        self.assertIn("no progress", str(cm.exception).lower())
        api_err = srv.classify_browser_error(cm.exception)
        self.assertEqual((api_err.status, api_err.code), (504, "arena_no_progress"))

    def test_agree_and_lock_prefers_lock(self):
        # A Security Verification modal also shows an Agree button.
        # The lock must win: with the hold disabled the chat fails
        # fast as security-verification instead of looping Agree.
        state = {"items": [], "stop": False, "agree": True, "err": None,
                 "lock": "Security Verification", "login": False,
                 "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        old = srv.CAPTCHA_WAIT
        srv.CAPTCHA_WAIT = -1
        try:
            with self.assertRaises(srv.BrowserError) as cm:
                browser.chat("hi", timeout=10)
        finally:
            srv.CAPTCHA_WAIT = old
        self.assertIn("security verification required", str(cm.exception).lower())

    def test_agree_loop_is_bounded(self):
        # A page that forever shows Agree (no lock, no progress) must
        # not loop until the outer timeout resets itself each poll.
        state = {"items": [], "stop": False, "agree": True, "err": None,
                 "lock": None, "login": False,
                 "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        with self.assertRaises(srv.BrowserError) as cm:
            browser.chat("hi", timeout=60)
        self.assertIn("no progress", str(cm.exception).lower())

    def test_login_wall_fails_fast(self):
        state = {"items": [], "stop": False, "agree": False, "err": None,
                 "lock": None, "login": True,
                 "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        with self.assertRaises(srv.BrowserError) as cm:
            browser.chat("hi", timeout=30)
        self.assertIn("not logged in", str(cm.exception).lower())
        api_err = srv.classify_browser_error(cm.exception)
        self.assertEqual((api_err.status, api_err.code), (401, "session_expired"))


    def test_model_not_permitted_fails_fast(self):
        # Arena's per-model refusal must fail fast (not burn the
        # no-progress watchdog): err_streak>=3 raises, and the error
        # classifies to arena_model_not_permitted for pool failover.
        err = ("This model is not permitted to handle this type of "
               "question. Please choose another model.")
        state = {"items": [], "stop": False, "agree": False, "err": err,
                 "lock": None, "url": "https://arena.ai/direct"}
        browser = self._fake_browser([state])
        with self.assertRaises(srv.BrowserError) as cm:
            browser.chat("hi", timeout=30)
        self.assertIn("not permitted", str(cm.exception).lower())
        api_err = srv.classify_browser_error(cm.exception)
        self.assertEqual((api_err.status, api_err.code),
                         (502, "arena_model_not_permitted"))


class ChromeDiscoveryTest(unittest.TestCase):
    def test_find_chrome_bin_returns_path(self):
        # In CI/dev the binary may not exist; the function must still return
        # the configured fallback chain head without raising.
        path = srv._find_chrome_bin()
        self.assertIsInstance(path, str)
        self.assertTrue(path)

    def test_find_chrome_bin_playwright_browsers_path(self):
        # The ARTEX image sets PLAYWRIGHT_BROWSERS_PATH and ships Chromium
        # under chrome-linux64/ (newer Playwright layout). Discovery must
        # honor both, ahead of the /usr/bin/chromium fallback.
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            chrome = os.path.join(td, "chromium-9999", "chrome-linux64", "chrome")
            os.makedirs(os.path.dirname(chrome))
            open(chrome, "w").close()
            env = {k: v for k, v in os.environ.items() if k != "ARENA_CHROME_BIN"}
            env["PLAYWRIGHT_BROWSERS_PATH"] = td
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch("os.path.exists", return_value=False):
                self.assertEqual(srv._find_chrome_bin(), chrome)


class ApiSubmitTest(unittest.TestCase):
    """Page-context API submission: uuid7/cx, chunking, model-id
    resolution, submit sequencing and error mapping (frames 207-213)."""

    def setUp(self):
        srv.ArenaBrowser._shared_api_model_ids = None

    def _bare(self, cache=None):
        b = srv.ArenaBrowser.__new__(srv.ArenaBrowser)
        b.slot_index = 0
        if cache is not None:
            b._api_model_ids_cache = cache
        return b

    def test_uuid7_format_and_uniqueness(self):
        pat = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        seen = set()
        for _ in range(200):
            u = srv._uuid7()
            self.assertTrue(pat.match(u), u)
            seen.add(u)
        self.assertEqual(len(seen), 200)
        # timestamp-ordered: prefix decodes to ~now in ms
        ms = int(srv._uuid7().replace("-", "")[:12], 16)
        self.assertAlmostEqual(ms / 1000.0, time.time(), delta=5)

    def test_cx20_charset(self):
        for _ in range(50):
            c = srv._cx20()
            self.assertEqual(len(c), 20)
            self.assertTrue(set(c) <= set(srv._CX_ALPHABET))

    def test_split_under_cap_single(self):
        self.assertEqual(srv._split_for_api("hello"), ["hello"])
        at_cap = "x" * srv.API_MSG_CAP
        self.assertEqual(srv._split_for_api(at_cap), [at_cap])

    def test_split_over_cap_rejoins_and_respects_cap(self):
        text = "a" * 250000
        chunks = srv._split_for_api(text)
        self.assertEqual("".join(chunks), text)
        self.assertTrue(all(len(c) <= srv.API_MSG_CAP for c in chunks))
        self.assertGreater(len(chunks), 1)

    def test_split_prefers_newline_boundary(self):
        text = ("x" * 60000 + "\n") * 3 + "tail"
        chunks = srv._split_for_api(text)
        self.assertEqual("".join(chunks), text)
        self.assertTrue(chunks[0].endswith("\n"))
        self.assertGreater(len(chunks[0]), srv.API_MSG_CAP // 2)

    def test_frame_chunks(self):
        self.assertEqual(srv._frame_api_chunks(["only"]), ["only"])
        framed = srv._frame_api_chunks(["one", "two", "three"])
        self.assertTrue(framed[0].startswith("[Note: this prompt exceeds"))
        self.assertIn("3 consecutive messages", framed[0])
        self.assertTrue(framed[0].endswith("\n\none"))
        self.assertEqual(framed[1], "two")
        self.assertTrue(framed[2].startswith("three\n\n[End of the prompt."))

    def test_conv_id_from_url(self):
        u = "01a2d10f-0b6c-79e4-998c-887922282d89"
        self.assertEqual(srv._conv_id_from_url("https://arena.ai/c/" + u), u)
        self.assertEqual(srv._conv_id_from_url("https://arena.ai/c/" + u.upper()), u)
        self.assertIsNone(srv._conv_id_from_url("https://arena.ai/direct"))
        self.assertIsNone(srv._conv_id_from_url(""))
        self.assertIsNone(srv._conv_id_from_url(None))

    def test_api_model_id_resolution(self):
        b = self._bare({"Max": "id-max", "deepseek-v4.1-flash-high": "id-fh"})
        self.assertEqual(b._api_model_id("deepseek-v4.1-flash-high"), "id-fh")
        self.assertEqual(b._api_model_id("Max"), "id-max")
        self.assertEqual(b._api_model_id("default"), "id-max")
        self.assertEqual(b._api_model_id("max"), "id-max")
        self.assertEqual(b._api_model_id("Router"), "id-max")
        self.assertEqual(b._api_model_id("DeepSeek-V4.1-Flash-High"), "id-fh")
        self.assertEqual(b._api_model_id("deepseek-v4.1-flash"), "id-fh")
        self.assertIsNone(b._api_model_id("nope-model-xyz"))

    def test_harvest_js_escape_intact(self):
        # Regression (frame 218): the harvest JS contains split('\\n');
        # if the Python literal in arena_api_server.py holds a single
        # backslash, the string handed to the page contains a literal
        # newline inside the JS string -> SyntaxError in-page and the
        # harvest silently falls back to the editor path forever.
        b = self._bare()
        b._click_composer_model = lambda: None
        b._wait_picker = lambda want=True, timeout=6: True
        captured = []

        def fake_eval(expr, await_promise=True):
            captured.append(expr)
            return "{}"

        b.eval = fake_eval
        b.send = lambda *a, **k: None
        b._api_model_ids()
        self.assertTrue(captured)
        self.assertIn("split('" + chr(92) + "n')", captured[0])
        self.assertNotIn("split('" + chr(10) + "')", captured[0])

    def test_api_submit_unavailable_without_grecaptcha(self):
        b = self._bare({"Max": "id-max"})
        b.eval = lambda expr, await_promise=True: False
        b._api_post = lambda *a, **k: self.fail("must not post")
        self.assertIsNone(b._api_submit("hi", "Max", False, "", None))

    def test_api_submit_chunked_sequence(self):
        b = self._bare({"deepseek-v4.1-flash-high": "id-fh"})
        b.eval = lambda expr, await_promise=True: True
        calls = []

        def fake_post(url, payload, sitekey, on_delta=None):
            calls.append((url, payload))
            return {"status": 200, "done": True, "finished": True,
                    "answer": "ANS%d" % len(calls)}

        b._api_post = fake_post
        conv, model_id, answer = b._api_submit("a" * 250000, "deepseek-v4.1-flash-high",
                                       False, "", None)
        self.assertEqual(answer, "ANS%d" % len(calls))  # final chunk's answer
        self.assertEqual(model_id, "id-fh")
        self.assertGreaterEqual(len(calls), 3)
        url0, p0 = calls[0]
        self.assertTrue(url0.endswith("/stream/create-evaluation"))
        self.assertEqual(p0["mode"], "direct-battle")
        self.assertEqual(p0["id"], conv)
        self.assertEqual(p0["modelAId"], "id-fh")
        for url, p in calls[1:]:
            self.assertEqual(url, "https://arena.ai/nextjs-api/stream/post-to-evaluation/" + conv)
            self.assertNotIn("mode", p)
            self.assertEqual(p["id"], conv)
        contents = [p["userMessage"]["content"] for _u, p in calls]
        self.assertTrue(all(len(c) <= srv.API_MSG_CAP for c in contents))
        self.assertTrue(contents[0].startswith("[Note: this prompt exceeds"))
        self.assertTrue(contents[-1].endswith("respond to it now.]"))
        joined = "".join(contents)
        self.assertIn("a" * 1000, joined)

    def test_api_submit_continuation_same_model(self):
        conv = "01a2d10f-0b6c-79e4-998c-887922282d89"
        b = self._bare({"deepseek-v4.1-flash-high": "id-fh"})
        b.eval = lambda expr, await_promise=True: True
        calls = []
        b._api_post = lambda url, payload, sitekey, on_delta=None: calls.append((url, payload)) or {"status": 200, "finished": True, "answer": "ok"}
        cont = {"model_id": "id-fh", "url": "https://arena.ai/c/" + conv}
        got, mid, ans = b._api_submit("delta text", "deepseek-v4.1-flash-high",
                                 True, cont["url"], cont)
        self.assertEqual(ans, "ok")
        self.assertEqual((got, mid), (conv, "id-fh"))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0],
                         "https://arena.ai/nextjs-api/stream/post-to-evaluation/" + conv)
        self.assertNotIn("mode", calls[0][1])

    def test_api_submit_model_switch_falls_back(self):
        conv = "01a2d10f-0b6c-79e4-998c-887922282d89"
        b = self._bare({"deepseek-v4.1-flash-high": "id-fh", "Max": "id-max"})
        b.eval = lambda expr, await_promise=True: True
        b._api_post = lambda *a, **k: self.fail("must not post on model switch")
        cont = {"model_id": "id-fh", "url": "https://arena.ai/c/" + conv}
        self.assertIsNone(b._api_submit("delta", "Max", True, cont["url"], cont))

    def test_api_post_error_mapping(self):
        b = self._bare()
        b._captcha_lock_text = lambda: None
        b._api_post_once = lambda url, payload, sitekey, on_delta=None: {
            "status": 400, "done": True, "finished": False, "err": None,
            "head": '{"error":"Invalid user message content"}'}
        with self.assertRaises(srv.BrowserError) as cm:
            b._api_post("https://arena.ai/x", {}, "k")
        self.assertIn("send did not land", str(cm.exception))

        b._api_post_once = lambda url, payload, sitekey, on_delta=None: {
            "status": 429, "done": True, "finished": False, "err": None,
            "head": '{"error":"prompt failed"}'}
        with self.assertRaises(srv.BrowserError) as cm:
            b._api_post("https://arena.ai/x", {}, "k")
        self.assertIn("generation error", str(cm.exception))

    def test_api_post_captcha_retry(self):
        b = self._bare()
        states = [{"status": 403, "done": True, "err": "mint blocked", "head": ""},
                  {"status": 200, "done": True, "finished": True, "err": None, "head": "ok"}]
        b._api_post_once = lambda url, payload, sitekey, on_delta=None: states.pop(0)
        locks = ["security verification shown"]

        def fake_lock():
            return locks.pop(0) if locks else None

        b._captcha_lock_text = fake_lock
        waits = []
        b._wait_out_captcha = lambda: waits.append(1) or True
        st = b._api_post("https://arena.ai/x", {}, "k")
        self.assertEqual(st["status"], 200)
        self.assertEqual(len(waits), 1)

    def test_api_answer_from_stream(self):
        # ag reasoning (may contain escaped a0-looking text) is ignored;
        # a0 answer tokens concatenate, JSON escapes resolved.
        raw = ('ag:"thinking about a0:\\"fake\\" here"'
               'a0:"PO"'
               'ag:"more"'
               'a0:"NG\\n!"'
               'a0:" tail\\t"')
        self.assertEqual(srv._api_answer_from_stream(raw), "PONG\n! tail\t")
        # split token (incomplete) yields nothing yet
        self.assertEqual(srv._api_answer_from_stream('a0:"PONG'), "")
        self.assertEqual(srv._api_answer_from_stream(""), "")
        self.assertEqual(srv._api_answer_from_stream('{"ad":{"finishReason":"stop"}}'), "")

    def test_chat_api_fast_path_returns_stream_answer(self):
        conv = "01a2d10f-0b6c-79e4-998c-887922282d89"
        browser = srv.ArenaBrowser.__new__(srv.ArenaBrowser)
        browser.ensure = lambda: None
        browser.slot_index = 0
        gotos = []
        browser.goto = lambda url, *a, **k: gotos.append(url)
        browser._dismiss_overlays = lambda: None
        browser._api_submit = lambda *a, **k: (conv, "mid-xyz", "PONG")

        def boom(*a, **k):
            raise AssertionError("DOM/editor path must be skipped on api fast path")

        browser._transcript_state = boom
        browser.select_model = boom
        browser._clear_editor = boom

        def fake_eval(expr, await_promise=True):
            if "location.pathname" in expr:
                return "/direct"  # already on the fresh-chat page: no nav
            if "document.body.innerText.slice(0, 2000)" in expr:
                return "logged in home"
            return True

        browser.eval = fake_eval
        browser._on_page = srv.ArenaBrowser._on_page.__get__(browser, srv.ArenaBrowser)
        browser._goto_fast = srv.ArenaBrowser._goto_fast.__get__(browser, srv.ArenaBrowser)
        msgs = [{"role": "user", "content": "hi"}]
        answer, url = browser.chat("hi", model="Max", messages=msgs)
        self.assertEqual(answer, "PONG")
        self.assertEqual(url, "https://arena.ai/c/" + conv)
        self.assertEqual(gotos, [])  # no navigation at all
        self.assertEqual(browser._cont["url"], url)
        self.assertEqual(browser._cont["model_id"], "mid-xyz")
        self.assertEqual(browser._cont["assistant"], "PONG")

    def test_chat_api_path_skips_editor(self):
        conv = "01a2d10f-0b6c-79e4-998c-887922282d89"
        browser = srv.ArenaBrowser.__new__(srv.ArenaBrowser)
        browser.ensure = lambda: None
        gotos = []
        browser.goto = lambda url, *a, **k: gotos.append(url)
        browser._dismiss_overlays = lambda: None
        browser._api_submit = lambda *a, **k: (conv, "mid-xyz")

        def boom(*a, **k):
            raise AssertionError("editor path must be skipped in api mode")

        browser.select_model = boom
        browser._clear_editor = boom
        browser._insert_text_chunked = boom

        def fake_eval(expr, await_promise=True):
            if "document.body.innerText.slice(0, 2000)" in expr:
                return "logged in home"
            return True

        browser.eval = fake_eval
        seq = [{"items": [], "stop": True, "agree": False, "err": None,
                "lock": None, "url": "https://arena.ai/c/" + conv},
               {"items": [{"is_user": False, "pros": ["api-answer"]}],
                "stop": False, "agree": False, "err": None, "lock": None,
                "url": "https://arena.ai/c/" + conv}]
        browser._transcript_state = lambda: seq.pop(0) if len(seq) > 1 else seq[0]
        msgs = [{"role": "user", "content": "remember 7319"}]
        answer, url = browser.chat("hi", model="Max", timeout=30, messages=msgs)
        self.assertEqual(answer, "api-answer")
        self.assertTrue(gotos and gotos[-1].endswith("/c/" + conv))
        self.assertEqual(browser._cont["model_id"], "mid-xyz")
        self.assertEqual(browser._cont["url"], "https://arena.ai/c/" + conv)


if __name__ == "__main__":
    unittest.main(verbosity=2)
