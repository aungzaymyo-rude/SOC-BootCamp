# Inference Optimization for Agentic SOC Alert Triage

This folder documents the **LLM inference optimization techniques** applied in **VaultSOC** to run structured, playbook-driven SOC alert triage reliably on **CPU-only local hardware** (Ollama / `llama.cpp` running `qwen2.5:3b` on 4 vCPUs, 0 GPUs, 15 GiB RAM) without degrading triage quality or confidence calibration.

---

## Real Before vs. After Benchmark

Measured live on `soc-bootcamp-triage-agent-1` calling host Ollama (`qwen2.5:3b`, Q4_K_M, `n_ctx = 4096`) on **4 vCPU AMD EPYC 7763 (AVX2, CPU-only)**:

| Metric | Before Optimization | After Optimization (`CASE-20261224-9E6E79`) | Improvement |
|---|---:|---:|---:|
| Total prompt tokens | `2,050` | `1,394` | **−32.0%** |
| KV-cached prefix tokens | `0` | **`325`** | **+325 reused** |
| Newly evaluated prompt tokens | `2,050` | **`1,069`** | **−47.9%** |
| Prompt prefill time (`~25.3 tok/s`) | `76.3 s` | **`42.3 s`** | **−44.6%** |
| Completion tokens | `538+` (unbounded) | **`210`** (capped at `420`) | **−61.0%+** |
| Token generation time (`~8.8 tok/s`) | `>103.7 s` | **`23.7 s`** | **−77.1%+** |
| **Total end-to-end case time** | **`180.0 s` (Timeout)** | **`66.6 s` (`READY_FOR_REVIEW`)** | **~2.7× faster, 0% timeout** |
| Resulting model / verdict | `null` (fallback) | `qwen2.5:3b` (`Suspicious`, `78%`) | **100% valid JSON** |
| Remote cross-Codespace (`qwen2.5:1.5b`, SSE stream) | `100.0 s` (`HTTP 504` tunnel timeout) | **`62.6 s` (`READY_FOR_REVIEW`)** | **0% `504` via SSE streaming** |

---

## End-to-End Optimized Inference Pipeline

```mermaid
flowchart LR
    A["SIEM Alert & Tool Evidence"] --> B["1. Structural Deduplication & Compaction"]
    B --> C["2. Immutable System Prompt (KV-Cached Prefix)"]
    B --> D["Compact User Evidence JSON"]
    C --> E["3. Replay Cache Lookup"]
    D --> E
    E -- "Cache Hit" --> H["0 ms Instant Replay"]
    E -- "Cache Miss" --> F["4. Ollama / llama.cpp (SSE stream=true + max_tokens=420)"]
    F --> G["5. Resilient JSON Parser & Step-5 Confidence Guardrail"]
```

---

## Techniques Covered

| # | Document | Technique | Primary Bottleneck Solved |
|---|---|---|---|
| 1 | [01-kv-cache-prefix-reuse.md](file:///workspaces/SOC-BootCamp/Inference%20Optimization/01-kv-cache-prefix-reuse.md) | **System Prompt Separation & KV-Cache Prefix Reuse** | Redundant prompt prefill of static rubric & schema across alerts |
| 2 | [02-payload-compaction-deduplication.md](file:///workspaces/SOC-BootCamp/Inference%20Optimization/02-payload-compaction-deduplication.md) | **Structural Deduplication, Context Pruning & Compact JSON** | Bloated prompt tokens (`2,050–2,549` → `1,394`) from duplicated SIEM context & noise |
| 3 | [03-constrained-decoding-and-output-budgeting.md](file:///workspaces/SOC-BootCamp/Inference%20Optimization/03-constrained-decoding-and-output-budgeting.md) | **Grammar-Constrained JSON Decoding & Output Token Budgeting** | Slow CPU decode (`8–9 tok/s`), rambling outputs, markdown wrappers & parse failures |
| 4 | [04-cpu-systems-and-queue-tuning.md](file:///workspaces/SOC-BootCamp/Inference%20Optimization/04-cpu-systems-and-queue-tuning.md) | **CPU Concurrency, Async Decoupling, Replay Caching & Future Optimizations** | Queue head-of-line blocking, CPU thrashing, timeout sizing & next-step `llama.cpp` flags |

---

## Primary Code Locations

- Compact rubric (`CONFIDENCE_PROMPT_RUBRIC_COMPACT`): [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L1035-L1041)
- Deduplication & payload compaction (`_compact_event_for_llm`, `_compact_bundle_for_llm`): [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L2763-L2842)
- System/User split, KV-cache friendly prompt, constrained JSON & `max_tokens`: [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L4720-L4815)
- Async alert forwarding (`/api/forward-alert/{alert_id}?async_mode=true`): [splunk/app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/splunk/app.py)
