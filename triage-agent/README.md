# Triage Agent

This service currently provides a FastAPI triage endpoint, an in-memory human-review queue, optional OpenAI-compatible LLM calls, basic email DNS/WHOIS enrichment, and a browser-based analyst console. The console is for a development/demo deployment; the service is not production-ready for connection to a live SIEM.

## Run locally

```bash
cd triage-agent
python -m pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open `http://localhost:8000`. The **Configuration** tab reports the active endpoint/model and connector status without exposing secrets. For local inference, set `LLM_BASE_URL` and `LLM_MODEL`; `LLM_API_KEY` is optional when the local endpoint does not require authentication. OpenRouter uses `OPENROUTER_API_KEY` (or `LLM_API_KEY`) and can use `OPENROUTER_BASE_URL` / `OPENROUTER_MODELS`; `LLM_BASE_URL` / `LLM_MODEL` are aliases. The UI can generate a local inference environment snippet, but changes are applied only after setting the triage host environment and recreating the container. Keep credentials in an untracked environment file or a secrets manager; do not commit them.

The connector status page currently reports SIEM ingestion, search, and write-back as `NOT_CONFIGURED`. It does not accept or store connector credentials because no vendor adapters are implemented. An analyst decision is recorded only in the process-local case store; no alert is closed and no detection rule is changed. The case trace and `print_trace.py` report this explicitly.

Run the focused API regression tests with:

```bash
python -m unittest discover -s . -p 'test_*.py'
```

## Architecture fit and gaps

| Diagram component / flow | Current state | Work needed on the triage host |
| --- | --- | --- |
| Webhook ingestion (1) | `POST /triage` accepts an alert directly. | Add a dedicated SIEM webhook adapter with authentication/signature verification, schema normalization, request-size limits, and idempotency. |
| Work dispatch / orchestration (2) | Triage steps run inline in one FastAPI request. | Move slow enrichment and model work to a durable queue with retry/backoff, job status, and bounded worker concurrency. Keep the API responsive under bursts. |
| SIEM search connector (3–4) | No SIEM client or investigation-query interface is implemented. | Define a connector contract and normalized event/query models first; add vendor-specific adapters separately. Use read-only credentials for investigation. |
| DNS/WHOIS enrichment (5) | Email sender-domain lookups use system `dig`/`whois` commands. | Put lookups behind an enrichment adapter with strict timeouts, output limits, caching, and an explicit egress policy. |
| Local inference (6) | The Configuration tab can generate `LLM_BASE_URL` / `LLM_MODEL` settings; explicit OpenAI-compatible endpoints can run without an API key. The default remains OpenRouter. | Enforce a local-only egress policy when required and add endpoint/model integration tests against the selected inference server. |
| Analyst review (7) | The console supports verdict and tuning decisions. | Add analyst authentication/roles, durable case history, audit retention, and concurrency-safe review updates before exposing it beyond a trusted development network. |
| SIEM write-back (8) | Review currently changes only the in-memory case; it does not close alerts or publish rules. | Add a separate, least-privilege write-back adapter. Require explicit human approval, validate generated rule changes, use an outbox/idempotency key, and record SIEM responses. |
| Queue and case data | Cases live in the process-local `CASES_DB` dictionary. | Replace with durable storage and a shared queue before running multiple workers or containers. Cases and audit history currently disappear on restart. |
| Container/runtime | Dockerfile runs the API as root; no connector integration or browser automation tests are present. | Run as a non-root user, add readiness/liveness checks and structured logs/metrics, then add connector contract and end-to-end tests. |

## Connector boundary to preserve

Keep vendor-specific APIs out of triage decisions and routes. A connector should expose a small, typed interface for:

1. validating its configuration and reporting health without returning secrets;
2. fetching normalized alert context using bounded, read-only queries; and
3. performing separately authorized write-back only after an approved analyst action.

Pass normalized data between the triage pipeline and adapters, not vendor SDK response objects. Give each adapter its own credentials, timeout/retry policy, audit fields, and tests. Do not enable write-back as part of alert ingestion.

## Before connecting a live environment

- Add authentication and authorization to ingestion, case access, health details, and review routes.
- Persist cases and immutable review/audit events; define retention and backup behavior.
- Validate all incoming alert shapes and impose payload, field, and execution-time limits.
- Treat alert text and model output as untrusted. Keep rule proposals inert until reviewed and validated.
- Decide whether inference is local-only; the current defaults may send alert content to OpenRouter.
- Remove broad network privileges from the container and make enrichment egress configurable.
- Add connector contract tests, queue/retry tests, and an end-to-end test that proves no write-back occurs without approval.

The SIEM, GPU, and endpoint hosts are external deployment dependencies; this repository currently implements no connector to them.
