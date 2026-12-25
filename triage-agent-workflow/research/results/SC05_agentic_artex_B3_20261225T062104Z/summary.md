# Isolated Scenario Run Summary — `SC05_agentic_artex` (B3)

- **Timestamp (UTC):** `20261225T062104Z`
- **Model / Endpoint:** `qwen2.5:3b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Runs:** `1` · **Alerts Processed:** `15` · **Wall Time:** `1104.8s`
- **Research Snapshot Tag:** `SC05_agentic_artex-B3-r1-20261225T062104Z`
- **LLM Coverage (Fair Metric):** `11/15` (`73.3%`) · Fallback Excluded: `4`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `11` (TP=1, FP=0, FN=10, TN=0) |
| Precision / Recall / F1 | `1.0` / `0.0909` / `0.1667` |
| Brier (Raw → Final) | `0.5575` → `0.4372` |
| ECE (Raw → Final) | `0.7291` → `0.6473` |
| Mean Latency / Avg Tokens | `70625.0 ms` / `1465.5` |
