# Isolated Scenario Run Summary — `SC03_email_phishing` (B3)

- **Timestamp (UTC):** `20261228T074719Z`
- **Model / Endpoint:** `qwen2.5:1.5b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `78` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `1238.3s`
- **Research Snapshot Tag:** `SC03_email_phishing-B3-r1-20261228T074719Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=3, FP=2, TN=6, FN=13) |
| Accuracy / Balanced Accuracy | `0.375` / `0.4688` |
| Precision / Recall / F1 | `0.6` / `0.1875` / `0.2857` |
| Specificity (TNR) / FPR / FNR | `0.75` / `0.25` / `0.8125` |
| MCC / Macro-F1 | `-0.0725` / `0.365` |
| Brier (Raw → Final, Δ) | `0.5631` → `0.4903` (`0.0727`) |
| ECE (Raw → Final, Δ) | `0.6046` → `0.4929` (`0.1117`) |
| Step-5 Calibration Caps (Helped / Hurt) | `23` (`0.9583`) · Helped `14` / Hurt `9` |
| Mean Latency / Avg Tokens | `50722.5 ms` / `2245.0` |
