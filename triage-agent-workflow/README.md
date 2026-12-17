# Triage Agent

This service provides a FastAPI triage endpoint, an in-memory human-review queue, optional OpenAI-compatible LLM calls, PhishTool enrichment through a Redis-backed queue, and a browser-based analyst console. The root Compose stack adds a SQLite-backed Splunk-Light connector for pre-LLM investigation and HITL-approved write-back. The console remains a development/demo deployment and is not production-ready for an untrusted network.

## Project layout

- `app.py`, `requirements.txt`, and `test_app.py` implement and test the triage API.
- [`phishtool/`](./phishtool/) contains the deterministic phishing analysis gateway, Redis queue client, and its [run and test guide](./phishtool/README.md).
- [`splunk/`](./splunk/) contains the Splunk-Light service and its [integration guide](./splunk/README.md).
- The Compose file remains at the repository root; run its commands from there.

## Start the complete workflow

Run from the repository root; the recommended workflow is Docker Compose, not starting `app.py` directly on the host:

```bash
docker compose up --build -d
docker compose ps
```

Compose starts Redis, PhishTool, Splunk-Light, and the triage agent together. Wait for all four services to report healthy. Locally, open the triage UI at `http://localhost:8000`; in Codespaces, open the **Ports** tab and visit forwarded port `8000`. PhishTool is available at port `8010`, and Splunk-Light's API at port `8089`.

To connect OpenRouter, open **Configuration** in the triage UI, enter your OpenRouter API key and a model ID available to your account, then click **Save & verify OpenRouter**. The app verifies the key and model with OpenRouter before saving; the selected model is used immediately and the key is kept in the persistent `triage-agent-data` Docker volume, not shown again. The triage container has outbound network access for OpenRouter. Alert evidence will be sent to OpenRouter when configured. Without an API key the deterministic triage path still runs.

To protect the configuration form, optionally set `TRIAGE_CONFIG_TOKEN` in the environment before starting Compose and enter the same token in the form. Keep this token and your OpenRouter key private. The demo UI and case API are intended for a trusted/local environment, not direct exposure to an untrusted network.

Stop the stack with `docker compose down`; named volumes (including saved OpenRouter settings and Splunk-Light events) are retained. `docker compose down -v` deletes the persistent data.

When run outside Compose without `SPLUNK_BASE_URL` or `PHISHTOOL_URL`, those connectors report `NOT_CONFIGURED`. The health route probes configured service `/health` endpoints, so a present URL reports `CONNECTED` only when the service actually responds; otherwise it reports `DISCONNECTED`. With the root Compose stack, the Host & Process step queries Splunk-Light, then email/IOC alerts enqueue deterministic PhishTool jobs and poll for findings before LLM reasoning. Both results and failures are recorded in the case trace. `approved_all` can apply supported deterministic rule tuning and update a linked alert; `approved_verdict_only` never changes rules or alerts. Set `TRIAGE_REVIEW_TOKEN` to require Bearer authentication on case listing and HITL review; the console accepts it in its header.

Run the focused API regression tests with:

```bash
python -m unittest discover -s . -p 'test_*.py'
```

## Architecture fit and gaps

| Diagram component / flow | Current state | Work needed on the triage host |
| --- | --- | --- |
| Webhook ingestion (1) | `POST /triage` accepts an alert directly. | Add a dedicated SIEM webhook adapter with authentication/signature verification, schema normalization, request-size limits, and idempotency. |
| Work dispatch / orchestration (2) | Triage steps run inline in one FastAPI request. | Move slow enrichment and model work to a durable queue with retry/backoff, job status, and bounded worker concurrency. Keep the API responsive under bursts. |
| SIEM search connector (3–4) | Splunk-Light queries host, sender, process and parent-process history before LLM reasoning. | Keep responses bounded, report failures in trace, and treat SIEM records as untrusted evidence. |
| PhishTool enrichment | Redis-backed PhishTool queue handles EML, email JSON and IOC enrichment before LLM reasoning. The queue page and `/queue/stats`/`/queue/history` expose counts, recent jobs, deterministic stages/tools, and durations; interrupted processing-list jobs are requeued on worker restart. | Keep one integrated worker per queue unless adding explicit distributed leases; add queue backpressure and durable case/job orchestration before production. |
| DNS/WHOIS enrichment (5) | PhishTool runs DNS/WHOIS and safe URL inspection; the triage image no longer includes those tools or performs direct lookups. | Keep lookups behind strict egress policy, timeouts, output limits and caching. |
| OpenRouter inference (6) | The Configuration tab verifies and saves an OpenRouter API key/model for immediate use; settings persist in a Docker volume. | Enforce billing/usage limits at OpenRouter and add provider-level inference tests. |
| Analyst review (7) | Optional `TRIAGE_REVIEW_TOKEN` protects case listing and review; same-process reviews are serialized. | Replace shared bearer token with analyst authentication/roles and persist cases/audit events before production. |
| SIEM write-back (8) | Only `approved_all` can send a reviewed rule condition and optional linked-alert update to Splunk-Light; responses are saved in case trace and audit log. | Add reviewer authentication, durable case state, idempotency, and vendor-specific controls before production use. |
| Queue and case data | Cases live in the process-local `CASES_DB` dictionary. | Replace with durable storage and a shared queue before running multiple workers or containers. Cases and audit history currently disappear on restart. |
| Container/runtime | The triage API runs as a non-root user with Docker health checks; browser automation tests are not present. | Add structured logs/metrics and end-to-end browser tests. |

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
- Decide whether inference is local-only; configuring OpenRouter sends alert content to that provider.
- Restrict and monitor outbound network access; the triage container has egress so it can reach OpenRouter.
- Add connector contract tests, queue/retry tests, and an end-to-end test that proves no write-back occurs without approval.

Splunk-Light and triage-agent share `internal_net`; triage also joins the egress network to reach OpenRouter. PhishTool and Splunk-Light remain available in the default Compose stack without any host-side Python installation. See the [PhishTool guide](./phishtool/README.md) for queue visibility/lifecycle commands and the [Splunk-Light guide](./splunk/README.md) for the API, optional real-Splunk profile, and end-to-end verification.
