# Numes (`deepseek/deepseek-v4.1-flash:free`) Performance Tuning

This configuration was derived directly from the raw measurement dataset in the
uploaded Numes test report (~180 live requests against `https://api.numes.ai/api/v1`),
without copying suggestions blindly.

## Measured Raw Constraints

1. **API compatibility:**
   - Only `/chat/completions`, `/models`, and `/key` exist.
   - `/responses`, `/messages`, `/completions`, and `/embeddings` fail with `404` / `503`.
   - `format` must therefore be `"openai"` (plain Chat Completions).
   - `tool_choice=required`, `parallel_tool_calls`, JSON object/schema, and multi-turn tool loops succeeded (`10/10` valid `finish_reason=tool_calls`, `1.3–4.8 s` per call).

2. **Reasoning vs. Latency & Empty-Answer Failure:**
   - Omitting `reasoning_effort` triggers the gateway default (`high`).
   - Measured with `reasoning_effort="none"`:
     - `p50` `0.88 s`, `p95` `1.88 s`, streaming TTFT `0.55–4.2 s` at `~26 tok/s`.
     - Code-gen (`16k` cap): `1.8 s`, valid code output.
     - Long-code: `24.0 s`, valid output.
   - Measured with gateway default `reasoning_effort="high"` / `"max"`:
     - Streaming (`1200 max_tokens`): `0` content tokens (all budget burned in `5.1–5.3k` chars of reasoning).
     - Code-gen (`16k` cap): `93.3 s`, `3,828` reasoning tokens.
     - Long-code (`4k` cap): `104.6 s`, `4,000` reasoning tokens, `0` content tokens.
     - `max`: `125.1 s`, `0` content tokens, upstream `HTTP 524`.
   - **Decision:** Set `"reasoning_effort": "none"` explicitly, and keep `"thinking_type": ""`. We also patched `web/src/app/(main)/system/llm/page.tsx` (`UNSET` sentinel) so editing a profile in the UI preserves `"none"` instead of converting it back to omitted (`""`).

3. **Real Per-Request Output Ceiling (`max_tokens = 3072`):**
   - Although the endpoint schema accepts `max_tokens` up to `131,072`, upstream terminates long-running streams at `~125 s` (`HTTP 524`).
   - At `~26 tok/s`, the physical single-turn deliverable ceiling before `524` is `~3,250` tokens (`26 * 125`).
   - **Decision:** `max_tokens: 3072` (`max_tokens_field: ""` so `max_tokens` is sent) gives `50%` more headroom than the old `2,048` baseline for code, PoCs, and structured tool calls while staying safely under the `125 s` timeout wall (`3072 / 26 ≈ 118 s`).

4. **Context Window (`context_window_k = 896`):**
   - Measured `max_input_tokens = 917,504` (`~896 Ki`), with degradation near the `917k` boundary.
   - **Decision:** `context_window_k: 896` lets ARTEX trigger compaction cleanly before hitting the gateway input ceiling.

5. **Concurrency & Rate Limits (`rate_per_second = 3`, `rate_per_minute = 180`, `workers = 4`, `task_concurrency_limit = 2`):**
   - Measured sustained throughput:
     - Paced `3 req/s` (`90 s`): `77/77 OK`, `0` `429`s (`231 req/min`).
     - `6` concurrent workers (`60 s`): `158 OK`, `0` errors (`150 req/min`).
     - `10` concurrent workers (`90 s`): `8,263 × 429` (`100 req/min` net — severe retry storm).
     - Bursts: `25` (`0` errors), `50` (`1 × 429`), `60` cold (`34 × 429`), `100` (`70 × 429`).
     - `429` (`provider_overloaded`) returns **no `Retry-After`** and **no `X-RateLimit-*` headers**, behaving like a shared free pool.
   - **Decision:**
     - `workers: 4` (so `1` planner + `4` workers + occasional triage/side calls stays inside the `<= 6` zero-429 concurrency zone).
     - `task_concurrency_enabled: true`, `task_concurrency_limit: 2` (caps multi-task overlap so parallel tasks do not push total concurrent requests into the `10`-worker storm zone).
     - `rate_per_second: 3`, `rate_per_minute: 180` (smoothly inside the `150–230 rpm` measured ceiling).
     - Retry backoff (`connect`: `4 × 2500 ms`, `stream`: `3 × 2500 ms`, `empty`: `2 × 2000 ms`) absorbs transient shared-pool `429`/`502`/`503` responses without immediate retry storms.
     - `llm_pool_enabled: true` and `llm_pool_bind_fallback: true` so additional API keys/profiles you add later in the UI automatically act as failover capacity.
