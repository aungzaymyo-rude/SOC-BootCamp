# Isolated Scenario Run Summary — `SC05_agentic_artex` (B3)

- **Timestamp (UTC):** `20261228T084200Z`
- **Model / Endpoint:** `qwen2.5:1.5b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `25` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `1056.6s`
- **Research Snapshot Tag:** `SC05_agentic_artex-B3-r1-20261228T084200Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=5, FP=3, TN=5, FN=11) |
| Accuracy / Balanced Accuracy | `0.4167` / `0.4688` |
| Precision / Recall / F1 | `0.625` / `0.3125` / `0.4167` |
| Specificity (TNR) / FPR / FNR | `0.625` / `0.375` / `0.6875` |
| MCC / Macro-F1 | `-0.0625` / `0.4167` |
| Brier (Raw → Final, Δ) | `0.5101` → `0.2981` (`0.212`) |
| ECE (Raw → Final, Δ) | `0.5108` → `0.3779` (`0.1329`) |
| Step-5 Calibration Caps (Helped / Hurt) | `19` (`0.7917`) · Helped `13` / Hurt `6` |
| Mean Latency / Avg Tokens | `42902.2 ms` / `1574.0` |
