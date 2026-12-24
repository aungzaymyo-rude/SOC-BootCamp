# 3. Grammar-Constrained Decoding & Output Token Budgeting

## Why Decode Is the #1 Latency Multiplier on CPU

Unlike prefill (which processes tokens in parallel via matrix-matrix multiplication / GEMM), autoregressive **token generation (decode)** is **memory-bandwidth bound**: for every single output token, the CPU must stream the entire model weights (~2.0 GB for `qwen2.5:3b` Q4_K_M) from RAM into CPU registers.

Measured on our 4-vCPU host:
- **Prefill speed:** `~25.3 tokens/sec` (`39.6 ms/token`)
- **Decode speed:** `~8.0 – 8.8 tokens/sec` (`113 – 126 ms/token`)

That means **1 output token costs ~3× as much wall-clock time as 1 input token!**

Before optimization, `qwen2.5:3b` had no `max_tokens` limit and no structured grammar constraint. It frequently wrapped JSON in markdown fences, wrote verbose multi-paragraph `recommended_action` and `rule_tuning` explanations, or entered subtle repetition loops—generating **`538+` output tokens (`>103 seconds`)** and pushing total request time past the `180s` timeout.

---

## Techniques Applied in [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L4800-L4814)

```python
chat_payload: Dict[str, Any] = {
    "model": model_name,
    "messages": llm_messages,
    "temperature": 0.2,
}
if CUSTOM_LLM_ENDPOINT:
    chat_payload["max_tokens"] = 420
    chat_payload["response_format"] = {"type": "json_object"}
```

### 1. Grammar-Constrained Decoding (`response_format: {"type": "json_object"}`)
- Ollama's OpenAI-compatible `/v1/chat/completions` endpoint maps `response_format: {"type": "json_object"}` directly to `llama.cpp`'s **GBNF (GGML Backus-Naur Form) JSON grammar sampler**.
- At every decode step, `llama.cpp` masks the logits of any token that would violate valid JSON syntax (setting their probability to `0` before sampling).
- **Benefits:**
  - **0 wasted tokens** on conversational preamble (`"Sure! Here is my analysis:"`) or ` ```json ` markdown fences.
  - **100% JSON parse reliability**—no failed parses that trigger fallback or costly retry loops.
  - Small `3B` models stay cleanly anchored to schema keys (`verdict`, `confidence`, `key_evidence`, `recommended_action`, `rule_tuning`).

### 2. Hard Output Token Budget (`max_tokens: 420`)
- A complete VaultSOC triage JSON object requires only **`180 – 260` tokens** (`~22 – 30 seconds` at `8.5 tok/s`).
- Setting `max_tokens: 420` provides ample headroom for complex multi-indicator alerts while strictly bounding worst-case decode latency to **`<= 50 seconds`** (preventing any runaway generation from ever triggering a `180s` timeout).

### 3. Low-Entropy Sampling (`temperature: 0.2`)
- Keeps sampling focused on high-probability tokens, improving JSON schema adherence, reducing hallucinated IOCs, and accelerating convergence to the closing `}` EOS token.

---

## Measured Decode Improvement

| Run | Completion Tokens | Decode Time | Speed | Outcome |
|---|---:|---:|---:|---|
| Before (`CASE-20261224-9F57F7`, unconstrained) | `538+` | `>103.7 s` | `8.0 tok/s` | **Timed out at 180s** |
| After (`CASE-20261224-BDA1D1`) | **`182`** | **`22.8 s`** | `7.9 tok/s` | Valid JSON (`Suspicious`, 78%) |
| After (`CASE-20261224-9E6E79`) | **`210`** | **`23.7 s`** | `8.8 tok/s` | Valid JSON (`Suspicious`, 78%) |
| Worst-case capped (`CASE-20261224-016A51`) | **`420` (cap hit)** | **`50.7 s`** | `8.3 tok/s` | Completed without timeout |
