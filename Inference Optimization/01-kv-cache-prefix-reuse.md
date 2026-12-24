# 1. KV-Cache Prefix Reuse (Prompt Caching)

## Why Prompt Prefill Is Expensive on CPU

During transformer inference, generating a response happens in two distinct phases:

1. **Prefill (Prompt Evaluation):** The model computes Key ($K$) and Value ($V$) attention tensors for every token in the input prompt. On our 4-vCPU AMD EPYC host running `qwen2.5:3b`, prefill runs at **~25.3 tokens/sec (~39.6 ms/token)**.
2. **Decode (Token Generation):** The model generates one output token at a time while attending to all previously computed $(K, V)$ tensors stored in the **KV Cache**.

If two consecutive alerts share the exact same **leading token prefix**, an inference engine like `llama.cpp` (used under the hood by Ollama) does **not** need to recompute the $K$ and $V$ matrices for those leading tokens—it keeps them in memory and starts prefill at the **first diverging token**.

---

## What Broke KV-Cache Reuse Before

In the original implementation of [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py), the `system` message only held 2 short sentences (~25 tokens), while the long static role instruction, the full `CONFIDENCE_PROMPT_RUBRIC` (~350 tokens), the JSON schema, and the per-alert `Evidence:` JSON were all concatenated inside the `user` message.

Worse, any small variation near the start of the prompt—or cache eviction caused by oversized `2,500+` token prompts—caused `llama.cpp` to log:

```text
slot   operator(): id  0 | task 779 | new prompt, n_ctx_slot = 4096, n_keep = 4, task.n_tokens = 2050
slot   operator(): id  0 | task 779 | cached n_tokens = 3, memory_seq_rm [3, end)
slot print_timing: id  0 | task 779 | prompt eval time = 80333.91 ms / 2047 tokens
```

Only `3` tokens (`<|im_start|>system\n`) were reused; the remaining `2,047` tokens were recomputed from scratch on every single alert!

---

## The Optimization Applied

In [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L4726-L4796), we split the prompt strictly into:

1. **Immutable `system` message (100% static across all alerts):**
   - Role & untrusted-data security boundary
   - `CONFIDENCE_PROMPT_RUBRIC_COMPACT` (for local endpoints) or `CONFIDENCE_PROMPT_RUBRIC` (for cloud)
   - Strict JSON output schema
2. **Dynamic `user` message (only per-alert data):**
   - `Evidence:\n{compact_json}`

```mermaid
flowchart TD
    subgraph Static["Static Prefix (Identical Across All Alerts -> KV-Cached)"]
        S1["System Role + Prompt Injection Guardrail"]
        S2["Confidence Calibration Rubric"]
        S3["Exact JSON Output Schema"]
        S1 --> S2 --> S3
    end
    subgraph Dynamic["Dynamic Suffix (Evaluated Per Alert)"]
        U1["Alert 1 Evidence JSON"]
        U2["Alert 2 Evidence JSON"]
    end
    S3 --> U1
    S3 --> U2
```

---

## Live Verification from Ollama Logs

Immediately after deploying the change, `/tmp/ollama.log` confirmed consistent prefix cache hits across consecutive alerts:

```text
slot   operator(): id  0 | task 1390 | new prompt, n_ctx_slot = 4096, n_keep = 4, task.n_tokens = 1394
slot   operator(): id  0 | task 1390 | cached n_tokens = 325, memory_seq_rm [325, end)
slot print_timing: id  0 | task 1390 | prompt eval time = 42298.56 ms / 1069 tokens (39.57 ms/tok, 25.27 tok/s)

slot   operator(): id  0 | task 1603 | new prompt, n_ctx_slot = 4096, n_keep = 4, task.n_tokens = 1710
slot   operator(): id  0 | task 1603 | cached n_tokens = 323, memory_seq_rm [323, end)
```

- **325 tokens cached automatically** on every subsequent alert (`~12.8 seconds` saved per alert on CPU with zero accuracy loss).
- **Zero code changes needed on the Ollama server**—prefix matching happens natively inside `llama.cpp`'s slot cache whenever the leading token sequence is byte-identical.

---

## Best Practices & Pitfalls to Avoid

| Do | Avoid |
|---|---|
| Put all instructions, rubrics, few-shot examples, and JSON schemas in the `system` message. | Putting `case_id`, `timestamp`, or `playbook_id` inside the `system` message (even 1 changed token at position 10 invalidates the entire remaining KV cache!). |
| Keep key ordering deterministic (`json.dumps` in consistent key order). | Randomizing dictionary keys or injecting volatile metadata before static sections. |
| Use a single active worker (`workers = 1`) on CPU-only hosts so slot `0` stays warm with the same system prefix. | Running multiple concurrent requests against a single CPU slot, which causes slot thrashing. |
