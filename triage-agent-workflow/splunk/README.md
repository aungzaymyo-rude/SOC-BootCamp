# Splunk-Light + triage-agent integration

The root Compose stack adds a small FastAPI/SQLite service that implements HEC event ingestion, saved-search listing, event search, deterministic detections, rule tuning, alert status updates, audit records, and triage forwarding. `triage-agent` queries its host/process baseline before it builds the LLM evidence bundle. Its `2.1 Host & Process SIEM Investigation` trace entry records the query, returned events/rules, and any failure.

## Run and inspect

```sh
docker compose up --build -d
curl -sS http://127.0.0.1:8089/health
curl -sS http://127.0.0.1:8000/health
curl -sS 'http://127.0.0.1:8089/api/events/search?host=win-3459&process_name=svchost.exe'
curl -sS http://127.0.0.1:8089/api/rules
```

Services share the existing `internal_net` bridge, which is declared `internal: true`: Splunk-Light and triage-agent can reach each other by Docker DNS (`http://splunk-light:8089` and `http://triage-agent:8000`) but the triage agent has no direct WAN route. Host ports 8000 and 8089 are forwarded through `phish-gateway`, the only service attached to both the internal and egress networks; they bind to host loopback for Codespaces forwarding/local inspection. This preserves agent isolation while making the APIs inspectable. Splunk-Light is limited to 256 MiB and 0.5 CPU, runs non-root, and stores its SQLite database in the `splunk-light-data` volume. Sample email and Sysmon records are seeded only when the database contains no events.

Set `SPLUNK_HEC_TOKEN` before starting Compose to require `Authorization: Splunk <token>` on HEC, search, rule, alert, audit, and forwarder APIs. Leave it unset for local-only testing. Set `INTERNAL_EMAIL_DOMAINS` to a comma-separated list appropriate for your environment. Keep the triage case store's current in-memory limitation in mind.

The triage agent's default `SPLUNK_BASE_URL` is `http://splunk-light:8089`. For local inference, set `LLM_BASE_URL` and `LLM_MODEL`; `host.docker.internal` is mapped for a GPU service on the Docker host. OpenRouter cannot be reached from the default internal-only network. Do not attach the triage agent directly to WAN egress.

## API summary

* `POST /services/collector/event` accepts a Splunk HEC JSON event; detections run immediately and created alert IDs are returned.
* `POST /services/collector/raw?host=...&sourcetype=...` ingests raw text.
* `GET /api/events/search` filters historical events by `host`, `sender`, `process_name`, `parent_process`, and `since_hours`; response includes active rule definitions for baseline context.
* `GET /services/saved/searches`, `GET /api/rules`, `GET /api/alerts`, `GET /api/audit`.
* `POST /api/rules/{rule_name}/tune` and `POST /api/alerts/{alert_id}/close` require `decision: "approved_all"` to mutate state. `approved_verdict_only` is recorded but never changes a rule or alert.
* `POST /api/forward-alert/{alert_id}` sends a normalized alert to `TRIAGE_AGENT_URL` and records the result.

The email rule matches an external sender with an uncommon TLD. Approved tuning can require at least one of link, attachment, or SPF/DMARC failure. The Sysmon rule identifies a small explicit set of uncommon parent-child pairs and unexpected parents for `svchost.exe`; the example `svchost.exe`/`-k wsappx` exclusion is parsed into a fixed matcher. Arbitrary proposed SPL is stored as descriptive text only and is never executed.

## End-to-end HITL verification

Start the services, then run:

```sh
bash triage-agent-workflow/splunk/verify.sh
```

The script sends an HEC event, forwards its resulting alert, lets triage query Splunk-Light before LLM reasoning, approves the draft via `approved_all`, and prints the persisted rule tuning. When `SPLUNK_HEC_TOKEN` is configured, export the same token before running it.

## Optional official Splunk Enterprise

The resource-heavy official image is opt-in:

```sh
export SPLUNK_PASSWORD='use-a-strong-local-test-password'
docker compose --profile real-splunk up -d splunk
```

It uses `splunk/splunk:latest` with the requested license/terms variables and exposes its web/management ports through `phish-gateway` on host ports 18000/18089. The default triage connector remains pointed at Splunk-Light's compatibility API.

Run tests with:

```sh
python -m unittest discover -s triage-agent-workflow/splunk -p 'test_*.py'
python -m unittest discover -s triage-agent-workflow -p 'test_*.py'
```
