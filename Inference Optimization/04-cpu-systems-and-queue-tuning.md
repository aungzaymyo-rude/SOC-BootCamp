# 4. CPU Systems Tuning, Queue Decoupling & Optimization Roadmap

Prompt and decoding optimizations only solve half the problem—the surrounding serving architecture must also match CPU hardware limits.

---

## Systems-Level Optimizations Already Applied in VaultSOC

### 1. Async Queue Decoupling (`<50 ms` Forward Latency)
- In [splunk/app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/splunk/app.py), per-alert forwarding calls `POST /triage/enqueue` (`async_mode=true`), returning in **30–40 ms** instead of holding an HTTP connection open for `60+` seconds while the LLM reasons.
- Prevents SIEM webhook timeouts and allows operators to pause/resume or clear the queue independently of Splunk-Light.

### 2. Right-Sized Worker Concurrency for Local CPU (`workers = 1`)
- On cloud APIs (OpenRouter), setting `workers = 5..10` multiplies throughput because inference runs on remote GPU clusters.
- On a **4-vCPU local host**, `llama.cpp` already saturates all 4 CPU cores on a **single** request. Running `workers > 1` locally creates CPU context-switching overhead and evicts the KV cache between slots, making **every** alert slower.
- Keeping `workers = 1` for Local Ollama maximizes single-alert responsiveness (`~66s`) and preserves `100%` KV-cache prefix hits across consecutive alerts.

### 3. Provider-Aware Timeout & Host Networking
- Local endpoints automatically receive `eff_llm_timeout = max(LLM_REQUEST_TIMEOUT_SECONDS, 180.0)` ([app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L4752)) so cold model loads or complex multi-tool alerts never prematurely abort.
- Ollama is bound to `OLLAMA_HOST=0.0.0.0:11434` on the host and reached from Docker via `http://host.docker.internal:11434/v1` (avoiding container-level CPU cgroup throttling and redundant model copies inside Docker images).

### 4. Deterministic LLM Replay Cache (`_llm_replay_get` / `_llm_replay_put`)
- VaultSOC caches `(model_name, llm_messages) -> response` for reproducible research runs (`TRIAGE_REPLAY_CACHE`), turning repeat experiment evaluations into **0 ms** lookups with identical outputs.

---

## Further Inference Optimizations (Next-Step Roadmap)

If you want to push local CPU latency even lower (from **`~66s` down to `~15–30s`**) or run larger benchmarks on this machine, here are the highest-leverage next steps:

| Optimization | How to Apply | Expected Impact | Trade-off |
|---|---|---|---|
| **1. Smaller Model (`qwen2.5:1.5b`)** | `ollama pull qwen2.5:1.5b` and select in Settings | **~2× faster** (`~30–35s/alert`, `~16 tok/s` decode, ~1.1 GB RAM) | Slightly lower nuance on ambiguous alerts (mitigated by VaultSOC's Step-5 guardrail) |
| **2. Tighter Context Window (`num_ctx: 2048`)** | Pass `"options": {"num_ctx": 2048}` or create a Modelfile with `PARAMETER num_ctx 2048` | Halves KV-cache memory (~400 MB → ~200 MB) and speeds attention | Truncates if a prompt ever exceeds 2,048 tokens (safe with our compacted ~1,400-token prompts) |
| **3. Flash Attention + Quantized KV Cache (GPU only)** | On GPU hosts only: `OLLAMA_FLASH_ATTENTION=1 OLLAMA_KV_CACHE_TYPE=q8_0` | **10–20% faster** prefill & lower VRAM usage on CUDA/Metal GPUs | **Avoid on CPU-only Ollama `0.40.x`** — can deadlock CPU-only `llama.cpp` runners |
| **4. SSE Streaming (`stream: true`)** | Enabled automatically in VaultSOC for `CUSTOM_LLM_ENDPOINT` | Eliminates `HTTP 504` timeouts on reverse proxies & GitHub Codespaces tunnels (`100s` idle first-byte cutoff) | Zero quality impact; returns exact same JSON + `usage` metrics |
| **4. Keep Model Pinned in RAM** | `OLLAMA_KEEP_ALIVE=30m` | Eliminates `~3–5s` cold model reload delay between manual single-alert tests | Keeps ~2.2 GB RAM resident for 30 min |
| **5. Strict JSON Schema Grammar** | Upgrade `json_object` to `json_schema` (OpenAI structured outputs) | Guarantees exact field names & enum values (`verdict`, `0–99` integer `confidence`), even shorter outputs | Slightly stricter grammar compilation overhead (~50 ms) |
| **6. Hybrid Tiered Routing** | Route low/medium routine alerts to local `qwen2.5:1.5b` and high/critical or ambiguous alerts (`PB-012` ARTEX, `PB-005` LSASS) to `qwen2.5:3b` or cloud LLM | Cuts average fleet latency by **>50%** while preserving peak accuracy on critical alerts | Requires two-tier routing policy |
| **7. GPU / NPU Offloading** | Run Ollama on any 6–8 GB VRAM GPU (e.g., RTX 3060/4060, T4, L4) | **20–40× speedup** (`66s → 1.5–3.0s/alert`, `100+ tok/s`) | Requires GPU hardware |

---

## Real-World CPU & Remote Tunnel Pitfalls (Empirical Findings on Ollama `0.40.25`)

During live cross-Codespace testing (`triage-agent` calling a separate 4-vCPU / 16 GB RAM Codespace hosting Ollama `0.40.25` over HTTPS), we uncovered **4 critical CPU-inference pitfalls** that can silently cause `3–5×` slowdowns or complete runner deadlocks:

### 1. Physical Cores vs. Hyperthreads (`PARAMETER num_thread` Over-Subscription)
- A cloud **4-vCPU** container (such as a 4-core GitHub Codespace) typically exposes **2 physical CPU cores × 2 SMT hyperthreads**.
- Hardcoding `PARAMETER num_thread 4` inside a custom Modelfile forces 4 matrix-multiplication threads to compete for 2 physical FPU/AVX2 execution units, causing severe cache/thread contention (**3–5× slower** prefill; 300-token prompts timed out at `45s`).
- **Rule:** Leave `num_thread` **unset** on CPU VMs so Ollama automatically matches the physical core count.

### 2. Ollama `0.40.x` Runner Engine Fallback (`ggml` vs. Legacy `llamacpp`)
- Inspecting `GET /api/tags` on Ollama `0.40.25` showed:
  - Base pulled models (`qwen2.5:1.5b`, `qwen2.5:3b`) execute on Ollama's newer native **`"runner": "ggml"`** engine.
  - Custom Modelfile aliases created with `ollama create <name>-soc -f Modelfile` fell back to the legacy **`"runner": "llamacpp"`** engine.
- **Rule:** Prefer base models (`qwen2.5:1.5b`, `qwen2.5:3b`) and pass runtime parameters (`temperature`, `max_tokens`, `stream`) from the API client rather than creating custom Modelfile wrappers that trigger legacy runner fallback.

### 3. GPU-Only Environment Flags Deadlocking CPU Runners
- Setting `OLLAMA_FLASH_ATTENTION=1` + `OLLAMA_KV_CACHE_TYPE=q8_0` (or sending `response_format: {"type": "json_object"}` GBNF grammar) on a CPU-only (`size_vram: 0`) Ollama `0.40.25` `llamacpp` runner caused the runner process to **deadlock indefinitely** (`expires_at` passed while still stuck in `/api/ps`, blocking all subsequent calls behind `OLLAMA_NUM_PARALLEL=1`).
- **Safe CPU-only server startup command:**
  ```bash
  OLLAMA_HOST=0.0.0.0:11434 \
  OLLAMA_ORIGINS="*" \
  OLLAMA_NUM_PARALLEL=1 \
  OLLAMA_MAX_LOADED_MODELS=1 \
  OLLAMA_KEEP_ALIVE=60m \
  setsid ollama serve </dev/null >/tmp/ollama.log 2>&1 &
  ```

### 4. Reverse-Proxy & Codespaces Tunnel `100s` First-Byte Timeout (`HTTP 504`)
- GitHub Codespaces' port-forwarding relay (`tunnels-prod-rel-*-cluster` / Kestrel) enforces a hard **100-second idle timeout** waiting for the first response byte.
- With `"stream": false`, Ollama buffers the entire prefill + generation before sending byte #1, causing `HTTP 504 Gateway Timeout` at `100.0s`.
- Enabling **SSE Streaming (`"stream": true`)** in [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L4995-L5065) streams tokens as soon as prefill finishes, eliminating `HTTP 504` errors over remote tunnels (verified live at **`62.6 s`** end-to-end across two separate Codespaces on `qwen2.5:1.5b`).

---

## Hardware & Measurement Summary

- **Local Host CPU:** 4 vCPUs (AMD EPYC 7763, AVX2), no GPU, 15 GiB RAM
  - `qwen2.5:3b` (Q4_K_M): Prefill `25.2–26.8 tok/s`, Decode `7.9–8.8 tok/s`, End-to-end **`66.6 s`**
- **Remote Codespace CPU (`expert-waddle`):** 4 vCPUs (2 physical cores × 2 SMT), 16 GiB RAM, Ollama `0.40.25` (`runner: "ggml"`)
  - `qwen2.5:1.5b` (Q4_K_M, no `num_thread` override, SSE streaming): Prefill **`15.0 tok/s`**, Decode **`10.2 tok/s`**, End-to-end cross-Codespace **`62.6 s`** (`0%` `HTTP 504`)
- **Verification Sources:** `/tmp/ollama.log`, `GET /api/tags`, `GET /api/ps`, `POST /api/chat` (`prompt_eval_duration`, `eval_duration`), and `GET /cases/{case_id}` (`duration_ms`, `model_used`).
