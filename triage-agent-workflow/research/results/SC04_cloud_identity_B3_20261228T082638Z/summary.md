# Isolated Scenario Run Summary — `SC04_cloud_identity` (B3)

- **Timestamp (UTC):** `20261228T082638Z`
- **Model / Endpoint:** `qwen2.5:1.5b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `25` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `837.9s`
- **Research Snapshot Tag:** `SC04_cloud_identity-B3-r1-20261228T082638Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=1, FP=3, TN=5, FN=15) |
| Accuracy / Balanced Accuracy | `0.25` / `0.3438` |
| Precision / Recall / F1 | `0.25` / `0.0625` / `0.1` |
| Specificity (TNR) / FPR / FNR | `0.625` / `0.375` / `0.9375` |
| MCC / Macro-F1 | `-0.3953` / `0.2285` |
| Brier (Raw → Final, Δ) | `0.6222` → `0.3461` (`0.2761`) |
| ECE (Raw → Final, Δ) | `0.6742` → `0.5358` (`0.1383`) |
| Step-5 Calibration Caps (Helped / Hurt) | `21` (`0.875`) · Helped `15` / Hurt `6` |
| Mean Latency / Avg Tokens | `33802.2 ms` / `1464.5` |
