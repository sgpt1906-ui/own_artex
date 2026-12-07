#!/usr/bin/env python3
"""Headless bootstrap & verification for ARTEX on private loopback before exposing Tailscale.

Actions:
1. Wait for GET /api/health and GET /api/ready.
2. Check GET /api/auth/status:
   - If uninitialized: read setup token from `docker compose ... logs artex` (never printed)
     and call POST /api/auth/init with ARTEX_ADMIN_PASSWORD.
   - If already initialized (restored snapshot): verify login with ARTEX_ADMIN_PASSWORD
     via POST /api/auth/login.
3. Verify authenticated access (GET /api/llm/profiles, GET /api/settings) works and
   confirm unauthenticated profile access returns HTTP 401.
4. Optionally (when APPLY_NUMES_CONFIG=true or when no profile exists yet and NUMES_API_KEY
   is provided), upsert the tuned Numes profile + settings and activate it.
   Also supports EXTRA_API_KEYS_JSON (optional JSON array of {name, api_key, model?, base_url?, priority?})
   to seed multiple failover keys cleanly without touching Git.

Never prints passwords, setup tokens, JWTs, or API keys.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PHASE = 'startup'
LAST_REQUEST = None
BASE = os.environ.get("ARTEX_LOCAL_URL", "http://127.0.0.1:8787").rstrip("/")
COMPOSE_FILE = os.environ.get("ARTEX_COMPOSE_FILE", "docker-compose.deploy.yml")


def request(method: str, path: str, body=None, token: str | None = None, timeout: int = 30):
    global LAST_REQUEST
    LAST_REQUEST = (method, path)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"{method} {path}: HTTP {exc.code}") from None


def wait_for_ready(deadline_sec: int = 180) -> None:
    deadline = time.monotonic() + deadline_sec
    while time.monotonic() < deadline:
        try:
            code, body = request("GET", "/api/ready", timeout=5)
            if code == 200 and body.get("ready") is True:
                return
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError(f"ARTEX did not become ready at {BASE}/api/ready within {deadline_sec}s")


def read_setup_token(container_name: str = "") -> str:
    if container_name:
        cmd = ["docker", "logs", container_name]
    else:
        cmd = ["docker", "compose", "-f", COMPOSE_FILE, "logs", "--no-color", "artex"]
    logs = subprocess.check_output(cmd, cwd=ROOT, text=True, stderr=subprocess.STDOUT)
    matches = re.findall(r"Setup token for the /setup page:\s*(\S+)", logs)
    if not matches:
        raise RuntimeError("No setup token found in artex logs; cannot initialize fresh instance")
    return matches[-1]


def verify_unauthenticated_blocked() -> None:
    try:
        request("GET", "/api/llm/profiles")
    except RuntimeError as exc:
        if "HTTP 401" not in str(exc):
            raise
    else:
        raise RuntimeError("Security check failed: /api/llm/profiles allowed unauthenticated access")


def ensure_auth(password: str, container_name: str = "") -> tuple[str, bool]:
    if len(password) < 12 or len(password.encode("utf-8")) > 72:
        raise RuntimeError("ARTEX_ADMIN_PASSWORD must be 12..72 bytes (required by ARTEX server/auth.go)")

    _, status = request("GET", "/api/auth/status")
    initialized = bool(status.get("initialized"))
    if not initialized:
        setup_token = read_setup_token(container_name)
        _, auth = request("POST", "/api/auth/init", {
            "setup_token": setup_token,
            "password": password,
        })
        return auth["token"], True

    _, auth = request("POST", "/api/auth/login", {
        "username": "ARTEX",
        "password": password,
    })
    return auth["token"], False


def numes_profile_template() -> dict:
    """Owner-provided model/limit metadata; no discovery or provider request."""
    template = json.loads((ROOT / "config/numes-optimized-profile.json").read_text())
    model = os.environ.get("NUMES_MODEL", "").strip()
    if model:
        if len(model) > 256 or any(character.isspace() for character in model):
            raise RuntimeError("Invalid NUMES_MODEL identifier; value withheld")
        template["model"] = model
    for variable, field, minimum, maximum in (
        ("NUMES_CONTEXT_WINDOW_K", "context_window_k", 8, 2048),
        ("NUMES_MAX_TOKENS", "max_tokens", 256, 131072),
        ("NUMES_RATE_PER_SECOND", "rate_per_second", 1, 10000),
        ("NUMES_RATE_PER_MINUTE", "rate_per_minute", 1, 100000),
    ):
        raw = os.environ.get(variable, "").strip()
        if raw:
            if not raw.isdecimal() or not minimum <= int(raw) <= maximum:
                raise RuntimeError("Invalid owner-supplied Numes limit: " + variable)
            template[field] = int(raw)
    if template["max_tokens"] >= template["context_window_k"] * 1000:
        raise RuntimeError("Numes output limit must leave room inside the context window")
    return template


def upsert_profile(token: str, profile_data: dict, api_key: str, activate: bool) -> str:
    _, existing = request("GET", "/api/llm/profiles", token=token)
    profiles = existing.get("profiles") or []
    match = next((p for p in profiles if p.get("name") == profile_data["name"]), None)
    payload = dict(profile_data)
    if match:
        payload["id"] = int(match["id"])
    if api_key:
        payload["api_key"] = api_key
    _, saved = request("POST", "/api/llm/profiles", payload, token=token)
    pid = str(saved["id"])
    if activate:
        request("POST", "/api/llm/profiles/active", {"id": int(pid)}, token=token)
    return pid


def main() -> int:
    global BASE
    ap = argparse.ArgumentParser(description="Bootstrap ARTEX auth and LLM profiles")
    ap.add_argument("--base-url", default=BASE)
    ap.add_argument("--container-name", default="")
    ap.add_argument("--apply-numes", action="store_true")
    ap.add_argument("--enable-lab-preflight", action="store_true",
                    help="Register the four caller-only lab preflight tools after verified broker bootstrap")
    ap.add_argument("--enable-analysis-lab", action="store_true",
                    help="Explicit experimental analysis MCP registration; requires separately provisioned private controller")
    ap.add_argument("--install-analysis-agent", action="store_true",
                    help="Explicitly install a capability-gated dedicated analysis agent after private-controller provisioning")
    ap.add_argument("--refresh-analysis-tools", action="store_true",
                    help="Refresh an existing enabled analysis integration without changing agent visibility or owner prompts")
    args = ap.parse_args()
    BASE = args.base_url.rstrip("/")

    password = os.environ.get("ARTEX_ADMIN_PASSWORD", "")
    if not password:
        raise RuntimeError("ARTEX_ADMIN_PASSWORD is required")

    global PHASE
    PHASE='application-readiness'
    wait_for_ready()
    PHASE='unauthenticated-policy'
    verify_unauthenticated_blocked()
    PHASE='owner-login'
    token, fresh_init = ensure_auth(password, container_name=args.container_name)

    _, existing = request("GET", "/api/llm/profiles", token=token)
    profiles = existing.get("profiles") or []
    # Bootstrap-only secrets: never place provider keys in runner/tool environments.
    legacy_numes_key = os.environ.pop("NUMES_API_KEY", "").strip()
    numes_keys = [os.environ.pop(f"NUMES_API_KEY_{slot}", "").strip() for slot in range(1, 5)]
    if legacy_numes_key and not numes_keys[0]:
        numes_keys[0] = legacy_numes_key
    configured_numes = [(slot, key) for slot, key in enumerate(numes_keys, 1) if key]
    if len({key for _, key in configured_numes}) != len(configured_numes):
        raise RuntimeError("Numes pool slots must use distinct credentials; values withheld")
    if any(len(key) > 4096 or any(character.isspace() for character in key) for _, key in configured_numes):
        raise RuntimeError("Invalid Numes credential format; values withheld")
    numes_key = numes_keys[0] or next((key for _, key in configured_numes), "")
    apply_cfg = args.apply_numes or os.environ.get("APPLY_NUMES_CONFIG", "false").lower() == "true"

    triage_pid: int | None = None
    numes_profile_ids: dict[int, int] = {}
    bind_numes_roles = os.environ.get("NUMES_BIND_ROLE_KEYS", "false").lower() == "true"
    if bind_numes_roles and (not (fresh_init or apply_cfg or len(profiles) == 0)
                             or {slot for slot, _ in configured_numes} != {1, 2, 3, 4}):
        raise RuntimeError("Role-key binding requires apply_numes_config and all four Numes credential slots")
    if (fresh_init or apply_cfg or len(profiles) == 0) and numes_key:
        profile_tpl = numes_profile_template()
        # Stable profile names make reapplying keys update rather than duplicate slots.
        # The first configured slot remains the active head; the existing pool
        # handles rate-limit cooldown/failover before output, never mid-tool replay.
        for index, (slot, key) in enumerate(configured_numes):
            slot_profile = dict(profile_tpl)
            if slot != 1:
                slot_profile["name"] = f"Numes DeepSeek v4.1 Flash (Key {slot})"
            pid = upsert_profile(token, slot_profile, key, activate=index == 0)
            numes_profile_ids[slot] = int(pid)
            if index == 0:
                triage_pid = int(pid)
        print(f"Applied {len(configured_numes)} Numes pool profile(s); credential values withheld")
    elif profiles:
        active = next((p for p in profiles if p.get("is_default") or p.get("active")), profiles[0])
        if active and active.get("id") is not None:
            triage_pid = int(active["id"])

    if bind_numes_roles:
        # Explicit owner opt-in only; ordinary bootstrap preserves role bindings.
        for agent_key, slot in (("auto", 1), ("planner", 2), ("worker", 3), ("pentest", 4)):
            request("PUT", f"/api/agents/{agent_key}/config",
                    {"llm_profile_id": numes_profile_ids[slot]}, token=token)
        print("Applied explicit four-slot role bindings; pooled fallback remains policy-controlled")

    if fresh_init or apply_cfg:
        settings_tpl = json.loads((ROOT / "config/numes-settings.json").read_text())
        if triage_pid is not None and "triage_profile_id" not in settings_tpl:
            settings_tpl["triage_profile_id"] = triage_pid
        request("PUT", "/api/settings", settings_tpl, token=token)

        ws_enabled = bool(settings_tpl.get("web_search_enabled", False))
        for agent_key in ["auto", "mainagent"]:
            request("PUT", f"/api/agents/{agent_key}/config", {"web_search": ws_enabled}, token=token)
        exec_agents = ["pentest", "planner", "worker"]
        for agent_key in exec_agents:
            request(
                "PUT",
                f"/api/agents/{agent_key}/config",
                {"web_search": ws_enabled, "interactive_shell": True},
                token=token,
            )

        # Enable the built-in Playwright browser MCP (disabled by default in db/db.go)
        # after PUT /api/settings so syncBrowserMCPProxy() has already injected proxy args if needed.
        _, mcp_resp = request("GET", "/api/mcp", token=token)
        mcp_servers = mcp_resp.get("servers") or []
        browser_srv = next((s for s in mcp_servers if s.get("name") == "browser"), None)
        browser_id: int | None = None
        if browser_srv and browser_srv.get("id"):
            browser_id = int(browser_srv["id"])
            if not browser_srv.get("enabled"):
                payload = {
                    "id": browser_id,
                    "name": browser_srv.get("name", "browser"),
                    "transport": browser_srv.get("transport", "stdio"),
                    "command": browser_srv.get("command") or "",
                    "args": browser_srv.get("args") or [],
                    "env": browser_srv.get("env") or {},
                    "url": browser_srv.get("url") or "",
                    "enabled": True,
                    "insecure": bool(browser_srv.get("insecure", False)),
                    "timeout_seconds": int(browser_srv.get("timeout_seconds") or 120),
                }
                request("POST", "/api/mcp", payload, token=token)
            try:
                request("POST", f"/api/mcp/{browser_id}/refresh", {}, token=token, timeout=60)
            except Exception as exc:
                print(f"WARN: browser MCP refresh skipped: {exc}", file=sys.stderr)

        # Bind browser MCP + all self-contained skills to execution agents (Auto is orchestrator-only).
        _, skills_resp = request("GET", "/api/skills", token=token)
        skill_nodes = skills_resp if isinstance(skills_resp, list) else (skills_resp.get("skills") or [])
        sidecar_only_skills = {"scopesentry", "ghidra", "rea"}
        ready_skills = sorted({
            str(n.get("name", "")).strip()
            for n in skill_nodes
            if str(n.get("name", "")).strip() and str(n.get("name", "")).strip() not in sidecar_only_skills
        })
        for agent_key in exec_agents:
            _, vis = request("GET", f"/api/agents/{agent_key}/visibility", token=token)
            cur_mcp = [int(x) for x in (vis.get("mcp") or [])]
            if browser_id is not None and browser_id not in cur_mcp:
                cur_mcp.append(browser_id)
            cur_skills = list(dict.fromkeys(list(vis.get("skill") or []) + ready_skills))
            request(
                "PUT",
                f"/api/agents/{agent_key}/visibility",
                {"mcp": cur_mcp, "skill": cur_skills},
                token=token,
            )

        _, verified = request("GET", "/api/settings", token=token)
        print(
            "Applied ARTEX settings: "
            f"web_search={verified.get('web_search_enabled')}/{verified.get('web_search_backend')}, "
            f"traffic_capture={verified.get('traffic_capture')}, "
            f"llm_record={verified.get('llm_record')}, "
            f"noa_compaction={verified.get('noa_compaction')}, "
            f"noise_profile={verified.get('noise_profile')}, "
            f"triage_profile_id={verified.get('triage_profile_id')}, "
            f"agents_web_search={ws_enabled}, "
            f"browser_mcp_id={browser_id}, "
            f"skills={len(ready_skills)}"
        )

    extra_raw = os.environ.get("EXTRA_API_KEYS_JSON", "").strip()
    if extra_raw:
        extra_items = json.loads(extra_raw)
        base_tpl = numes_profile_template()
        for idx, item in enumerate(extra_items, start=1):
            if isinstance(item, str):
                item = {"api_key": item}
            key_val = (item.get("api_key") or "").strip()
            if not key_val:
                continue
            prof = dict(base_tpl)
            prof["name"] = item.get("name") or f"Backup Key #{idx}"
            prof["base_url"] = item.get("base_url") or base_tpl["base_url"]
            prof["model"] = item.get("model") or base_tpl["model"]
            prof["format"] = item.get("format") or base_tpl["format"]
            prof["priority"] = int(item.get("priority", max(10, 100 - idx * 10)))
            if "reasoning_effort" in item:
                prof["reasoning_effort"] = item["reasoning_effort"]
            upsert_profile(token, prof, key_val, activate=False)
        print(f"Seeded {len(extra_items)} additional profile entry/entries")

    github_models_token = os.environ.pop("GITHUB_MODELS_TOKEN", "").strip()
    if github_models_token:
        fallback = json.loads((ROOT / "config/github-models-profile.json").read_text())
        upsert_profile(token, fallback, github_models_token, activate=not bool(profiles) and not bool(numes_key))
        del github_models_token
        request("PUT", "/api/settings", {"llm_pool_enabled": True, "llm_pool_bind_fallback": True}, token=token)
        print("Session-lived GitHub Models fallback configured; quota and token expiry still apply")

    PHASE='dedicated-analysis-agent'
    if args.install_analysis_agent:
        from lab.install_analysis_agent import install as install_analysis_agent
        installed = install_analysis_agent(request, token, agent_key='binary_mobile_performance' if os.environ.get('ARTEX_PERFORMANCE_MODE')=='true' else 'binary_mobile')
        print(f"Dedicated analysis agent configured (created={installed['created']}, unknown_file_execution=False)")

    PHASE='analysis-tool-refresh'
    if args.refresh_analysis_tools:
        from lab.register_analysis import refresh_existing as refresh_analysis_tools
        refreshed = refresh_analysis_tools(request, token,server_name='analysis_lab_performance' if os.environ.get('ARTEX_PERFORMANCE_MODE')=='true' else 'analysis_lab')
        print(f"Existing analysis tool discovery refreshed (tools={refreshed['tools']}); owner agent configuration preserved")

    if args.enable_analysis_lab:
        from lab.register_analysis import register as register_analysis
        analysis = register_analysis(request, token)
        print(f"Experimental analysis MCP registered (tools={analysis['tools']}, unknown_file_execution=False)")

    if args.enable_lab_preflight:
        from lab.register_mcp import register
        result = register(request, token)
        print(f"Lab preflight MCP registered and verified (tools={result['tools']}, sample_execution=False)")

    _, check_profiles = request("GET", "/api/llm/profiles", token=token)
    count = len(check_profiles.get("profiles") or [])
    print(f"ARTEX bootstrap & auth verification OK (fresh_init={fresh_init}, stored_profiles={count})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        text=str(exc)
        match=re.search(r'HTTP ([0-9]{3})',text)
        diagnosis={'phase':PHASE,'category':type(exc).__name__,'http_status':int(match.group(1)) if match else None,
            'owner_config_conflict':any(marker in text.lower() for marker in ('owner review','owner-disabled','conflicting','ambiguous')),
            'catalog_mismatch':'discovery mismatch' in text.lower(),'provisioning_incomplete':'bootstrap incomplete' in text.lower()}
        if LAST_REQUEST and re.fullmatch(r'/api/[a-zA-Z0-9_/-]+',LAST_REQUEST[1]):diagnosis['last_api_method']=LAST_REQUEST[0];diagnosis['last_api_path']=LAST_REQUEST[1]
        print('::error title=Trusted application bootstrap::'+json.dumps(diagnosis,sort_keys=True),file=sys.stderr)
        print('ERROR: trusted bootstrap failed; private details withheld', file=sys.stderr)
        raise SystemExit(1)
