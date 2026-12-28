# Isolated Scenario Run Summary — `SC01_windows_endpoint` (B3)

- **Timestamp (UTC):** `20261228T070519Z`
- **Model / Endpoint:** `qwen2.5:1.5b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `74` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `1263.2s`
- **Research Snapshot Tag:** `SC01_windows_endpoint-B3-r1-20261228T070519Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=4, FP=1, TN=7, FN=12) |
| Accuracy / Balanced Accuracy | `0.4583` / `0.5625` |
| Precision / Recall / F1 | `0.8` / `0.25` / `0.381` |
| Specificity (TNR) / FPR / FNR | `0.875` / `0.125` / `0.75` |
| MCC / Macro-F1 | `0.1451` / `0.4497` |
| Brier (Raw → Final, Δ) | `0.4824` → `0.3885` (`0.0939`) |
| ECE (Raw → Final, Δ) | `0.5033` → `0.3746` (`0.1287`) |
| Step-5 Calibration Caps (Helped / Hurt) | `21` (`0.875`) · Helped `13` / Hurt `8` |
| Mean Latency / Avg Tokens | `51626.7 ms` / `2113.9` |
