# Datasets — Agentic-Shield / `chef`

## 1. Curated Multi-Axis Evaluation Pack (`chef_eval_pack.ndjson`)
Generated reproducibly by [`build_eval_pack.py`](build_eval_pack.py) (`41` labelled cases, zero live malware execution):
- **`obfuscated_soc` (`21`):** PowerShell (`-enc` UTF-16LE, `[char]`, `-f` format + backticks), BAT carets (`^`), VBScript `Chr()`, JS `fromCharCode` + JS Packer, PHP `gzinflate(base64_decode)`, Gzip/BZip2/LZMA + Base64, URL + Base64, Hex + single-byte XOR, Base64 + multi-byte XOR, ROT13, Reverse, Base32, Base85, HTML entities, triple-layer B64+B64+Gzip, and keyed RC4 recipe replay.
- **`hidden_ipi_inc` (`10`):** Indirect prompt injections and spoofed `INC\d{5,}` ticket IDs hidden inside encoded/obfuscated layers (`RQ3`).
- **`dos_safety` (`5`):** 5 MiB gzip bomb, depth-18 nested Base64, malformed input, 300 KiB oversized input, caret ReDoS burst (`RQ3`).
- **`pii_privacy` (`5`):** Encoded payloads containing internal RFC1918 IPs, corporate emails, bearer JWTs, API keys, and OS username paths (`RQ2`).

## 2. External Public Benchmark (`external/JsDeObsBench/`)
- Cloned cleanly (`--depth 1`) from **`https://github.com/Ch3nYe/JsDeObsBench`** (`632 MB`, ACM CCS JavaScript deobfuscation benchmark — **static analysis only, never execute untrusted samples!**).
- Note on **`ScriptIOC-bench`** (`arXiv:2609.06149`): authors list release pending formal acceptance; track via `https://arxiv.org/abs/2609.06149`.
