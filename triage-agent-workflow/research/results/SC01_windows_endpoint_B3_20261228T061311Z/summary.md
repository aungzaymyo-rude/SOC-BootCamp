# Isolated Scenario Run Summary — `SC01_windows_endpoint` (B3)

- **Timestamp (UTC):** `20261228T061311Z`
- **Model / Endpoint:** `qwen2.5:3b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `74` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `1729.7s`
- **Research Snapshot Tag:** `SC01_windows_endpoint-B3-r1-20261228T061311Z`
- **LLM Coverage (Fair Metric):** `14/24` (`58.3%`) · Fallback Excluded: `10`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `14` (TP=13, FP=1, TN=0, FN=0) |
| Accuracy / Balanced Accuracy | `0.9286` / `0.5` |
| Precision / Recall / F1 | `0.9286` / `1.0` / `0.963` |
| Specificity (TNR) / FPR / FNR | `0.0` / `1.0` / `0.0` |
| MCC / Macro-F1 | `—` / `0.4815` |
| Brier (Raw → Final, Δ) | `0.0918` → `0.1062` (`-0.0145`) |
| ECE (Raw → Final, Δ) | `0.1121` → `0.1507` (`-0.0386`) |
| Step-5 Calibration Caps (Helped / Hurt) | `6` (`0.4286`) · Helped `1` / Hurt `5` |
| Mean Latency / Avg Tokens | `94349.2 ms` / `2079.6` |
