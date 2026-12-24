# 2. Structural Deduplication, Context Pruning & Payload Compaction

## Why Input Token Count Dominates Latency

On a 4-vCPU machine without GPU acceleration, every **100 extra prompt tokens** adds **~4.0 seconds** of pure prefill wait time (at `~25.3 tok/s`). In agentic SOC pipelines, tool outputs are JSON-heavy and frequently contain redundant copies of raw logs, rule catalogs, and empty/skipped tool statuses that carry **zero triage signal** yet cost tens of seconds of compute.

---

## Bottlenecks Found in the Raw Triage Bundle

Inspecting a live case payload (`CASE-20261224-BDA1D1` / `CASE-20261224-016A51`) revealed four major sources of prompt bloat:

1. **Hidden Full Duplication of `siem_context`:**
   - Line 4512 of [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L4512) stored `content_out["siem_context"] = siem_context`.
   - Line 4700 then constructed `llm_bundle = {"content_and_process": content_out, "siem_context": siem_context, ...}`—sending the **entire `~15 KB` SIEM context twice** in every prompt!
2. **Oversized `siem_context.active_rules` Array:**
   - Each SIEM query response included the list of active Splunk-Light rules (`~14 KB`), even though the alert already carries `rule_name`, `rule_id`, `mitre_tactic`, and `mitre_technique`.
3. **Skipped / Empty Tool Stubs:**
   - When a playbook did not invoke PhishTool, VirusTotal, or Custom IOC (or returned `status: "not_in_playbook"` / `"skipped_*"`), the stub JSON objects were still serialized into the prompt.
4. **Verbose Raw Windows `Message` Blobs & Pretty-Printed Whitespace:**
   - Multi-line Windows Security `Message` strings repeat fields (`SubjectUserName`, `ObjectName`, `AccessMask`, `ProcessName`) that are already extracted as structured keys.
   - Default `json.dumps(...)` adds a space after every `:` and `,`, inflating JSON token counts by ~10–15%.

---

## Optimizations Implemented in [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L2763-L2842)

### 1. Universal Deduplication (Cloud & Local)
Inside `_compact_bundle_for_llm`:
- Always strip `"siem_context"` from `compact["content_and_process"]`, eliminating the double-serialization bug for **both** cloud OpenRouter and local Ollama models.

### 2. Local CPU Compaction (`local_compact=CUSTOM_LLM_ENDPOINT`)
When running against a local endpoint (`CUSTOM_LLM_ENDPOINT=True`), `_compact_bundle_for_llm` applies signal-preserving pruning:

| Section | Compaction Rule | Signal Preserved |
|---|---|---|
| `siem_context` | Drop `active_rules`; keep `{status, total, events[:2]}` with `max_str=220`, `max_list=3`. | Historical host/user/process context & event counts |
| `phishtool_context`, `vt_context`, `custom_ioc_context`, `enrichment` | Drop completely if empty or `status` is `skipped_*` / `not_in_playbook`; otherwise compact with `max_str=220`, `max_list=3`. | All active threat intel verdicts, VT ratios, and IOC hits |
| `playbook_context` | Drop skipped tool sub-entries; cap nested lists (`events`, `processes`, `logons`, `matches`) to `2` items (`max_str=200`). | Command risk score, decoded base64 payloads, prevalence, tempo score, CMDB/IdP/ITSM context |
| `alert` & `content_and_process` | Omit `None`, `""`, `[]`, `{}`; drop `Message` fields `>240` chars; cap other strings at `280` chars. | All structured IOCs, command lines, parent/child images, MITRE tags |
| JSON serialization | `json.dumps(..., separators=(",", ":"))` | Identical semantic JSON with ~10–15% fewer punctuation/whitespace tokens |

### 3. Compact Confidence Rubric (`CONFIDENCE_PROMPT_RUBRIC_COMPACT`)
In [app.py](file:///workspaces/SOC-BootCamp/triage-agent-workflow/app.py#L1035-L1041), we added a 4-line dense rubric specifically for local endpoints (`~100` tokens instead of `~350` tokens) that retains **100% of the exact band boundaries** (`BENIGN`: `0-69`, `70-89`, `90-94`, `95-97`, `98-99`; `SUSPICIOUS`: `0-74`, `75-84`, `85-94`, `95-99`; plus `STEPS_COMPLETED: x/y`). Moreover, VaultSOC's deterministic **Step-5 Confidence Guardrail** enforces all band caps programmatically after the LLM responds, so tightening the rubric prose has **zero calibration penalty**.

---

## Measured Impact

| Case | Prompt Tokens | Prefill Time |
|---|---:|---:|
| Before compaction (`CASE-20261224-BDA1D1` / uncompacted) | `2,050 – 2,549` | `76.3 – 101.0 s` |
| After compaction + KV cache (`CASE-20261224-9E6E79`) | `1,394` total (`1,069` new) | **`42.3 s`** |
