# Isolated Scenario Run Summary — `SC05_agentic_artex` (B3)

- **Timestamp (UTC):** `20261225T061334Z`
- **Model / Endpoint:** `qwen2.5:3b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Runs:** `1` · **Alerts Processed:** `15` · **Wall Time:** `217.8s`
- **Research Snapshot Tag:** `SC05_agentic_artex-B3-r1-20261225T061334Z`
- **LLM Coverage (Fair Metric):** `2/15` (`13.3%`) · Fallback Excluded: `13`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `2` (TP=1, FP=0, FN=1, TN=0) |
| Precision / Recall / F1 | `1.0` / `0.5` / `0.6667` |
| Brier (Raw → Final) | `0.3155` → `0.2493` |
| ECE (Raw → Final) | `0.465` → `0.42` |
| Mean Latency / Avg Tokens | `85834.7 ms` / `1532.0` |
