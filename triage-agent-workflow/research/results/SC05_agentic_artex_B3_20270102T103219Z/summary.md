# Isolated Scenario Run Summary — `SC05_agentic_artex` (B3)

- **Timestamp (UTC):** `20270102T103219Z`
- **Model / Endpoint:** `nvidia/nemotron-3.5-lightning:free` @ `https://openrouter.ai/api/v1`
- **Selection Mode:** `one-per-event (balanced)` (`24` selected from `25` raw fired alerts)
- **Runs:** `1` · **Alerts Processed:** `24` · **Wall Time:** `2431.1s`
- **Research Snapshot Tag:** `SC05_agentic_artex-B3-r1-20270102T103219Z`
- **LLM Coverage (Fair Metric):** `24/24` (`100.0%`) · Fallback Excluded: `0`

## Fair Agentic Metrics (`engine=llm_only`)

| Metric | Value |
|---|---|
| Labeled Binary Cases (`n`) | `24` (TP=16, FP=0, TN=8, FN=0) |
| Accuracy / Balanced Accuracy | `1.0` / `1.0` |
| Precision / Recall / F1 | `1.0` / `1.0` / `1.0` |
| Specificity (TNR) / FPR / FNR | `1.0` / `0.0` / `0.0` |
| MCC / Macro-F1 | `1.0` / `1.0` |
| Brier (Raw → Final, Δ) | `0.0184` → `0.0306` (`-0.0122`) |
| ECE (Raw → Final, Δ) | `0.1292` → `0.1567` (`-0.0275`) |
| Step-5 Calibration Caps (Helped / Hurt) | `5` (`0.2083`) · Helped `0` / Hurt `5` |
| Mean Latency / Avg Tokens | `100039.5 ms` / `10681.9` |
