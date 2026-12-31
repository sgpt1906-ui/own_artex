-- Per-agent LLM exclusivity. An exclusive binding uses ONLY its bound profile:
-- the failover pool (llm_pool_bind_fallback included) never substitutes another
-- profile for it. Used by the Arena planner binding so planning stays on the
-- Arena gateway and fails loudly if the gateway is down, instead of silently
-- spending other providers behind the operator's back.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS llm_exclusive boolean NOT NULL DEFAULT false;
