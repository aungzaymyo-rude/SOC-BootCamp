# Isolated Scenario Run Summary — `SC04_cloud_identity` (B3)

- **Timestamp (UTC):** `20261228T080758Z`
- **Model / Endpoint:** `qwen2.5:1.5b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `25` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `667.4s`
- **Research Snapshot Tag:** `SC04_cloud_identity-B3-r1-20261228T080758Z`
- **LLM Coverage (Fair Metric):** `18/24` (`75.0%`) · Fallback Excluded: `6`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `18` (TP=1, FP=1, TN=1, FN=15) |
| Accuracy / Balanced Accuracy | `0.1111` / `0.2812` |
| Precision / Recall / F1 | `0.5` / `0.0625` / `0.1111` |
| Specificity (TNR) / FPR / FNR | `0.5` / `0.5` / `0.9375` |
| MCC / Macro-F1 | `-0.4375` / `0.1111` |
| Brier (Raw → Final, Δ) | `0.7936` → `0.4188` (`0.3747`) |
| ECE (Raw → Final, Δ) | `0.8417` → `0.6233` (`0.2183`) |
| Step-5 Calibration Caps (Helped / Hurt) | `17` (`0.9444`) · Helped `15` / Hurt `2` |
| Mean Latency / Avg Tokens | `34165.6 ms` / `1405.1` |
