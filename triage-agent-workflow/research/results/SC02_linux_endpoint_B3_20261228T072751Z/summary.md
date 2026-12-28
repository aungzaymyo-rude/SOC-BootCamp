# Isolated Scenario Run Summary — `SC02_linux_endpoint` (B3)

- **Timestamp (UTC):** `20261228T072751Z`
- **Model / Endpoint:** `qwen2.5:1.5b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `27` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `1168.5s`
- **Research Snapshot Tag:** `SC02_linux_endpoint-B3-r1-20261228T072751Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=3, FP=1, TN=7, FN=13) |
| Accuracy / Balanced Accuracy | `0.4167` / `0.5312` |
| Precision / Recall / F1 | `0.75` / `0.1875` / `0.3` |
| Specificity (TNR) / FPR / FNR | `0.875` / `0.125` / `0.8125` |
| MCC / Macro-F1 | `0.0791` / `0.4` |
| Brier (Raw → Final, Δ) | `0.5393` → `0.3553` (`0.184`) |
| ECE (Raw → Final, Δ) | `0.5642` → `0.36` (`0.2042`) |
| Step-5 Calibration Caps (Helped / Hurt) | `21` (`0.875`) · Helped `14` / Hurt `7` |
| Mean Latency / Avg Tokens | `47413.4 ms` / `1883.4` |
