# Splunk-Light + triage-agent integration

The root Compose stack adds a small FastAPI/SQLite service that implements HEC event ingestion, saved-search listing, event search, deterministic detections, rule tuning, alert status updates, audit records, and triage forwarding. `triage-agent` queries its host/process baseline and queues relevant email/IOC data to PhishTool before it builds the LLM evidence bundle. These query/enrichment steps and their results are recorded in the case trace.

## Run and inspect

```sh
docker compose up --build -d
curl -sS http://127.0.0.1:8089/health
curl -sS http://127.0.0.1:8000/health
curl -sS http://127.0.0.1:8010/health
curl -sS 'http://127.0.0.1:8089/api/events/search?host=win-3459&process_name=svchost.exe'
curl -sS http://127.0.0.1:8089/api/rules
```

In a browser, open `http://localhost:8089/` for the Splunk-Light SOC console or `http://localhost:8089/docs` for the API docs. The console provides event filters, recent event evidence, open-alert counts, detection-alert inspection, active rule/tuning inspection, and a token-aware refresh. Port 8089 is the compatibility REST API, not the official Splunk Web UI. The official Splunk Web UI uses port 8000; the optional real instance is exposed at host port 18000, while its management API is on 18089.

Services share the `internal_net` bridge, declared `internal: true`: Splunk-Light and triage-agent communicate over Docker DNS (`http://splunk:8089`, `http://triage-agent:8000`) and triage has no direct WAN route. PhishTool is the only service attached to both internal and egress networks. Fixed, loopback-bound forwards on PhishTool make host ports 8000, 8089, 18000, and 18089 inspectable without attaching the other services to WAN. In Codespaces, use the Ports panel to forward port 8089 (and set it to Private); for the real Splunk UI also forward 18000. Splunk-Light is limited to 256 MiB and 0.5 CPU, runs non-root, and stores SQLite in the `splunk-light-data` volume. Sample records are seeded only when its DB contains no events.

Set `SPLUNK_HEC_TOKEN` to require `Authorization: Splunk <token>` on the Splunk-Light APIs. Set `PHISHTOOL_API_KEY` to require Bearer auth for PhishTool and its triage connector. Set `TRIAGE_REVIEW_TOKEN` to protect case-list/review APIs; enter it in the console header. These credentials are optional only for local testing. Set `INTERNAL_EMAIL_DOMAINS` to a comma-separated list appropriate for your environment. Triage cases currently remain in memory.

The triage defaults are `SPLUNK_BASE_URL=http://splunk:8089` and `PHISHTOOL_URL=http://phishtool:8010`. For local inference, set `LLM_BASE_URL` and `LLM_MODEL`; `host.docker.internal` is mapped for a GPU service on the Docker host. OpenRouter cannot be reached from the default internal-only network, so use a local endpoint or explicitly change the network policy. Do not attach triage directly to WAN egress.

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
docker compose --profile real-splunk up -d splunk-enterprise
```

It uses `splunk/splunk:latest` with the requested license/terms variables and exposes its web/management ports through PhishTool on host ports 18000/18089. The default triage connector remains pointed at Splunk-Light's compatibility API.

## Browser and end-to-end checks

In GitHub Codespaces, open the **Ports** tab, choose **Forward a Port**, enter `8089`, and keep the visibility **Private**. Open the forwarded URL and add `/` for the lightweight console or `/docs` for Swagger. If Docker has started the optional real Splunk profile, forward `18000` separately and open that URL for the actual Splunk Web UI. Forwarding `8089` alone will not display the official Splunk UI.

Queue a sample message directly through PhishTool:

```sh
curl -sS -F 'file=@triage-agent-workflow/phishtool/sample_test.eml' \
  http://127.0.0.1:8010/queue/submit
curl -sS http://127.0.0.1:8010/queue/result/<job_id>
```

For the complete HEC → alert forward → Splunk/PhishTool pre-LLM context → HITL approval → rule/alert write-back flow:

```sh
bash triage-agent-workflow/splunk/verify.sh
```

The script uses the `.invalid` test domain so it exercises queue wiring without performing live DNS/WHOIS for the sample. In an enabled production configuration, PhishTool performs external lookups only inside its egress-attached service. If `SPLUNK_HEC_TOKEN` or `TRIAGE_REVIEW_TOKEN` is configured, export the same values before running the script.

Run tests with:

```sh
python -m unittest discover -s triage-agent-workflow/splunk -p 'test_*.py'
python -m unittest discover -s triage-agent-workflow -p 'test_*.py'
```
