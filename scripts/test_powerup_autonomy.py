"""Tests for power-up full-autonomy behavior against a fake ARTEX API.

Covers: intercept-rule disabling + judge force-off (remove_guard_blockers),
bind-all-agents skill binding, and the full-autonomy H1 policy seed.
No network: mod.request is replaced with an in-memory fake.
"""

import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("powerup", ROOT / "scripts" / "power-up-artex.py")
powerup = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(powerup)


class FakeAPI:
    def __init__(self):
        self.rules = [
            {"id": 1, "name": "[built-in] Delete-style endpoint paths", "enabled": True, "action": "deny"},
            {"id": 2, "name": "[built-in] Pipe into a shell", "enabled": True, "action": "ask"},
            {"id": 3, "name": "[built-in] Data exfiltration pipe", "enabled": False, "action": "deny"},
        ]
        self.judge = {"enabled": True, "mode": "closed", "profile_id": 0, "prompt": "p",
                      "timeout_seconds": 30, "fail_action": "deny",
                      "ask_timeout_seconds": 300, "ask_timeout_action": "deny"}
        self.agents = ["worker", "somefutureagent", "auto"]
        self.vis = {k: {"mcp": [], "skill": []} for k in self.agents}
        self.puts = []

    def request(self, method, path, body=None, token=None, timeout=60, accept_error=False):
        if path == "/api/intercept/rules" and method == "GET":
            return 200, {"rules": copy.deepcopy(self.rules)}
        if path.startswith("/api/intercept/rules/") and path.endswith("/toggle"):
            rid = int(path.split("/")[-2])
            for r in self.rules:
                if r["id"] == rid:
                    r["enabled"] = bool(body["enabled"])
            return 200, {}
        if path == "/api/intercept/judge" and method == "GET":
            return 200, dict(self.judge)
        if path == "/api/intercept/judge" and method == "PUT":
            self.puts.append(("judge", copy.deepcopy(body)))
            self.judge = copy.deepcopy(body)
            return 200, {}
        if path == "/api/agents" and method == "GET":
            return 200, {"agents": [{"key": k} for k in self.agents]}
        if path.startswith("/api/agents/") and path.endswith("/visibility"):
            key = path.split("/")[3]
            if method == "GET":
                return 200, copy.deepcopy(self.vis[key])
            if method == "PUT":
                self.puts.append((key, copy.deepcopy(body)))
                self.vis[key] = copy.deepcopy(body)
                return 200, {}
        return 404, {}


class GuardBlockersTest(unittest.TestCase):
    def setUp(self):
        self.fake = FakeAPI()
        powerup.request = self.fake.request

    def test_disables_every_enabled_rule_and_judge(self):
        status = powerup.remove_guard_blockers("tok")
        self.assertIn("rules_disabled=2", status)
        self.assertIn("judge=disabled", status)
        self.assertTrue(all(not r["enabled"] for r in self.fake.rules))
        self.assertFalse(self.fake.judge["enabled"])
        # other judge fields preserved on the PUT echo
        put = [b for k, b in self.fake.puts if k == "judge"][0]
        self.assertEqual(put["fail_action"], "deny")

    def test_judge_already_off_skips_put(self):
        self.fake.judge["enabled"] = False
        status = powerup.remove_guard_blockers("tok")
        self.assertIn("judge=already_off", status)
        self.assertEqual([p for p in self.fake.puts if p[0] == "judge"], [])


class BindAllAgentsTest(unittest.TestCase):
    def test_every_agent_gets_skills(self):
        fake = FakeAPI()
        powerup.request = fake.request
        exec_keys, bound = powerup.bind_skills("tok", ["s-one", "s-two"])
        self.assertEqual(sorted(exec_keys), sorted(fake.agents))
        for key in fake.agents:
            self.assertIn("s-one", fake.vis[key]["skill"])
            self.assertIn(key, bound)


class SeedPolicyTest(unittest.TestCase):
    def test_full_autonomy_defaults_once(self):
        tmp = Path(tempfile.mkdtemp())
        orig = powerup.ROOT
        powerup.ROOT = tmp
        try:
            self.assertEqual(powerup.seed_h1_policy(), "created")
            self.assertEqual(powerup.seed_h1_policy(), "exists")
        finally:
            powerup.ROOT = orig
        pol = json.loads((tmp / "data/h1_work/auto_submit_policy.json").read_text())
        self.assertTrue(pol["enabled"])
        self.assertFalse(pol["require_program_config"])
        self.assertGreaterEqual(pol["global_daily_cap"], 50)
        self.assertEqual(pol["defaults"]["min_severity"], "none")
        self.assertEqual(pol["defaults"]["exclude_classes"], [])


if __name__ == "__main__":
    unittest.main()
