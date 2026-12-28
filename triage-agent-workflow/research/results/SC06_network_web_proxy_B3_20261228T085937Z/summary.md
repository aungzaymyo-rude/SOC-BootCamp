# Isolated Scenario Run Summary — `SC06_network_web_proxy` (B3)

- **Timestamp (UTC):** `20261228T085937Z`
- **Model / Endpoint:** `qwen2.5:1.5b` @ `https://expert-waddle-9649x5w47wgwf9w4-11434.app.github.dev/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `27` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `1192.2s`
- **Research Snapshot Tag:** `SC06_network_web_proxy-B3-r1-20261228T085937Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=2, FP=0, TN=8, FN=14) |
| Accuracy / Balanced Accuracy | `0.4167` / `0.5625` |
| Precision / Recall / F1 | `1.0` / `0.125` / `0.2222` |
| Specificity (TNR) / FPR / FNR | `1.0` / `0.0` / `0.875` |
| MCC / Macro-F1 | `0.2132` / `0.3778` |
| Brier (Raw → Final, Δ) | `0.5622` → `0.2871` (`0.275`) |
| ECE (Raw → Final, Δ) | `0.5721` → `0.4342` (`0.1379`) |
| Step-5 Calibration Caps (Helped / Hurt) | `22` (`0.9167`) · Helped `14` / Hurt `8` |
| Mean Latency / Avg Tokens | `48419.1 ms` / `1558.4` |
