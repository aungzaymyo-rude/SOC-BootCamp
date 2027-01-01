# Isolated Scenario Run Summary — `SC03_email_phishing` (B3)

- **Timestamp (UTC):** `20270101T112333Z`
- **Model / Endpoint:** `nvidia/nemotron-3.5-lightning:free` @ `https://openrouter.ai/api/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `78` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `1592.0s`
- **Research Snapshot Tag:** `SC03_email_phishing-B3-r1-20270101T112333Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=16, FP=2, TN=6, FN=0) |
| Accuracy / Balanced Accuracy | `0.9167` / `0.875` |
| Precision / Recall / F1 | `0.8889` / `1.0` / `0.9412` |
| Specificity (TNR) / FPR / FNR | `0.75` / `0.25` / `0.0` |
| MCC / Macro-F1 | `0.8165` / `0.8992` |
| Brier (Raw → Final, Δ) | `0.0722` → `0.0922` (`-0.02`) |
| ECE (Raw → Final, Δ) | `0.1554` → `0.2088` (`-0.0533`) |
| Step-5 Calibration Caps (Helped / Hurt) | `14` (`0.5833`) · Helped `0` / Hurt `14` |
| Mean Latency / Avg Tokens | `65065.4 ms` / `9766.6` |
