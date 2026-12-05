#!/usr/bin/env python3
"""Validate tuned Numes profile and runtime settings against measured limits."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PROFILE_PATH = ROOT / "config/numes-optimized-profile.json"
SETTINGS_PATH = ROOT / "config/numes-settings.json"


def main() -> int:
    profile = json.loads(PROFILE_PATH.read_text())
    settings = json.loads(SETTINGS_PATH.read_text())

    assert profile["format"] == "openai", "Numes only implements /chat/completions"
    assert profile["reasoning_effort"] == "none", "Omitted effort defaults to high and stalls content"
    assert profile["thinking_type"] == "", "thinking_type should stay unset for OpenAI-compatible Numes"
    assert profile["streaming"] is True, "Streaming works cleanly with reasoning_effort='none'"
    assert 2048 < profile["max_tokens"] <= 3250, (
        f"max_tokens={profile['max_tokens']} should exceed 2048 smoke default while staying <= ~3250 (125s @ 26 tok/s)"
    )
    assert profile["max_tokens_field"] == "", "Use standard max_tokens field"
    assert profile["context_window_k"] <= 896, "Stay within measured 917k input token ceiling"
    assert 0 < profile["rate_per_second"] <= 3, "Stay within measured 3 req/s zero-429 pace"
    assert 0 < profile["rate_per_minute"] <= 200, "Stay within measured 150-230 rpm sustained ceiling"

    assert 1 <= settings["workers"] <= 6, "Keep active workers within <= 6 zero-429 zone"
    assert settings["task_concurrency_enabled"] is True
    assert 1 <= settings["task_concurrency_limit"] <= 2
    assert settings["llm_pool_enabled"] is True
    assert settings["llm_pool_bind_fallback"] is True
    assert settings["web_search_enabled"] is True
    assert settings["web_search_backend"] == "ddgs"
    assert settings["traffic_capture"] is True
    assert settings["agent_traffic_binding"] is True
    assert settings["llm_record"] is True
    assert settings["noa_compaction"] is True
    assert settings["noise_profile"] == "balanced"
    assert settings["constraints_inject_planner"] is True
    assert settings["constraints_inject_worker"] is True
    assert 0 <= settings["triage_min_confidence"] <= 1

    print("PASS: numes-optimized-profile.json and numes-settings.json match measured constraints")
    return 0


if __name__ == "__main__":
    sys.exit(main())
