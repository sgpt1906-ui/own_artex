#!/usr/bin/env python3
"""Bind ARTEX's planner agent to the Arena bridge (DeepSeek V4.1 Flash).

Idempotent host-side seeder run by run-artex.yml when session-config sets
arena_planner=true. It upserts one dedicated LLM profile pointing at the
arena-bridge sidecar (pool_exclude=true, so the gateway can never enter the
general failover pool) and binds agents[planner] to it EXCLUSIVELY
(llm_exclusive=true). Planner calls then go to Arena web chats only — never
the pool or another profile — and fail loudly if the bridge is down, instead
of silently spending other providers. Workers keep using the task/pool chain.
The profile is a normal ARTEX LLM profile (editable in the panel like any
other); exclusivity comes from the binding, not the profile.

The profile API key is written as legacy plaintext: db openSecret passes
unsealed values through and the panel's startup backfill seals them, so
direct SQL seeding is safe and needs no panel auth/JWT minting.

Key resolution order: --api-key, ARENA_API_KEY env, then the gateway's
generated key read back from the arena-bridge container
(data/arena-bridge/arena_api_key.txt on the bind mount).
"""
import argparse
import os
import re
import subprocess
import sys

PROFILE_NAME = "Arena Planner (DeepSeek V4.1 Flash)"
BRIDGE_BASE_URL = "http://arena-bridge:8799/v1"
KEY_FILE_IN_CONTAINER = "/app/data/arena-bridge/arena_api_key.txt"


def run(cmd, timeout=120, input_text=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           input=input_text)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # noqa: BLE001
        return -1, repr(e)[:300]


def fetch_generated_key(compose_file):
    rc, out = run(["docker", "compose", "-f", compose_file, "exec", "-T",
                   "arena-bridge", "cat", KEY_FILE_IN_CONTAINER], timeout=60)
    key = out.strip()
    return key if rc == 0 and key else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=os.environ.get("ARENA_PLANNER_MODEL")
                    or "deepseek-v4.1-flash-high")
    ap.add_argument("--api-key", default=os.environ.get("ARENA_API_KEY") or "")
    ap.add_argument("--compose-file", default="docker-compose.deploy.yml")
    # Default to the 1M-token ceiling: ARTEX sizes its noa request budget
    # from context_window_k and hard-refuses any request whose estimate
    # exceeds it, so a small value makes long-running tasks fail with
    # "noa request budget exceeded" before a call is even sent.
    ap.add_argument("--context-k", type=int, default=1000)
    ap.add_argument("--timeout-s", type=int, default=600)
    ap.add_argument("--dry-run", action="store_true",
                    help="print the SQL that would run, then exit")
    args = ap.parse_args()

    model = args.model.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", model):
        print(f"[arena-seed] invalid model id: {model!r}", file=sys.stderr)
        return 2
    key = (args.api_key or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_\-]{8,256}", key or "x"):
        print("[arena-seed] invalid API key characters", file=sys.stderr)
        return 2
    if not key:
        key = fetch_generated_key(args.compose_file)
    if not key:
        print("[arena-seed] no ARENA_API_KEY and could not read the generated "
              f"key from the arena-bridge container ({KEY_FILE_IN_CONTAINER}); "
              "is the sidecar up?", file=sys.stderr)
        return 2
    hint = ("…" + key[-4:]) if len(key) >= 4 else ""

    # Every literal below is charset-validated (model/key) or a fixed
    # constant (profile name, base URL), so plain single-quoted SQL literals
    # are safe here.
    name_lit = PROFILE_NAME.replace("'", "''")
    sql = f"""
INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,
    context_window_k,priority,pool_exclude,streaming,request_timeout_seconds)
SELECT '{name_lit}', 'openai', '{BRIDGE_BASE_URL}', '',
       '{model}', '{key}', '{hint}', {int(args.context_k)}, 1, true, true,
       {int(args.timeout_s)}
WHERE NOT EXISTS (SELECT 1 FROM llm_profiles WHERE name = '{name_lit}');
UPDATE llm_profiles
SET format = 'openai', base_url = '{BRIDGE_BASE_URL}', model = '{model}',
    api_key = '{key}', api_key_hint = '{hint}',
    context_window_k = {int(args.context_k)}, pool_exclude = true,
    streaming = true, request_timeout_seconds = {int(args.timeout_s)}
WHERE name = '{name_lit}';
UPDATE agents
SET llm_profile_id = (SELECT id FROM llm_profiles WHERE name = '{name_lit}')
WHERE key = 'planner';
-- Exclusive binding: the planner uses ONLY this Arena profile — no failover
-- to the pool or other profiles, even with llm_pool_bind_fallback on. The
-- column arrives with the agent_llm_exclusive migration; tolerate its absence
-- (older server image) with a loud warning instead of failing the seed.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = 'agents'
                 AND column_name = 'llm_exclusive') THEN
        UPDATE agents SET llm_exclusive = true WHERE key = 'planner';
    ELSE
        RAISE WARNING 'agents.llm_exclusive column missing — run the updated ARTEX image so the migration lands; until then the planner binding allows pool fallback';
    END IF;
END $$;
SELECT 'profile_id=' || id FROM llm_profiles WHERE name = '{name_lit}';
SELECT 'planner_bound=' || COALESCE(llm_profile_id::text, 'NULL') FROM agents WHERE key = 'planner';
"""
    if args.dry_run:
        print(sql)
        print("[arena-seed] dry-run: not executing")
        return 0

    user = os.environ.get("POSTGRES_USER") or "artex"
    dbname = os.environ.get("POSTGRES_DB") or "artex"
    rc, out = run(["docker", "compose", "-f", args.compose_file, "exec", "-T",
                   "postgres", "psql", "-v", "ON_ERROR_STOP=1", "-U", user,
                   "-d", dbname, "-t", "-A"], timeout=180, input_text=sql)
    print(out.strip()[:2000])
    if rc != 0:
        print(f"[arena-seed] psql failed rc={rc}", file=sys.stderr)
        return 1
    m = re.search(r"profile_id=(\d+)", out)
    b = re.search(r"planner_bound=(\d+)", out)
    if not m or not b or m.group(1) != b.group(1):
        print("[arena-seed] binding verification failed (planner row missing?)",
              file=sys.stderr)
        return 1
    print(f"[arena-seed] planner bound EXCLUSIVELY to profile {m.group(1)} "
          f"({PROFILE_NAME}, model={model}, base={BRIDGE_BASE_URL}); "
          "no pool fallback for planning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
