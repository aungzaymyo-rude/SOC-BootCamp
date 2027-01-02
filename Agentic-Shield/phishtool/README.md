# PhishTool Gateway

> **Standalone Copy Notice (`Agentic-Chef/phishtool/`):** This is a clean copy of the live `triage-agent-workflow/phishtool/` microservice for reuse in general agentic-defence stacks. To run this copy standalone with Docker:
> ```sh
> cd /workspaces/SOC-BootCamp/Agentic-Chef/phishtool
> docker network create phishtool-net
> docker run -d --name pt-redis --network phishtool-net redis:7-alpine
> docker build -t phishtool:latest .
> docker run -d --name pt-app --network phishtool-net -p 8010:8010 -e REDIS_URL=redis://pt-redis:6379/0 phishtool:latest
> curl -fsS http://127.0.0.1:8010/health
> ```
> Or run locally: `pip install -r requirements.txt && REDIS_URL=redis://127.0.0.1:6379/0 uvicorn app.main:app --host 0.0.0.0 --port 8010`

Deterministic email and observable analysis with a FastAPI sync API and Redis-backed queue. No language model runs in this service. PhishTool performs external reputation and DNS/WHOIS lookups; triage-agent also has egress for OpenRouter when configured. Redis, Splunk-Light, and the example agent remain on the internal network only.

Run commands from the repository root.

## Start, verify, and stop

Build and start all services:

```sh
docker compose up --build -d
docker compose ps
curl -fsS http://127.0.0.1:8010/health
curl -fsS http://127.0.0.1:8089/health
curl -fsS http://127.0.0.1:8000/health
```

Open the PhishTool queue/analysis console at `http://localhost:8010/` and its API docs at `http://localhost:8010/docs`. In GitHub Codespaces, forward port `8010` from the **Ports** tab and keep it Private. The Splunk-Light console is on port `8089`; triage/HITL is on port `8000`.

Stop containers without deleting data:

```sh
docker compose stop
```

To remove containers and the default network while preserving named Redis/Splunk data volumes:

```sh
docker compose down
```

Restart with `docker compose up -d`. **Do not use `docker compose down -v`** unless you intentionally want to permanently delete queued state, queue counters/history, Splunk events, and optional Splunk data. `docker compose logs -f phishtool redis` shows service logs; use Ctrl-C to stop following logs.

## Queue monitoring and job history

The SOC workbench at `/` supports drag-and-drop `.eml` intake for immediate analysis or asynchronous queue submission. Its queue dashboard refreshes metrics every 10 seconds, shows queued and processing counts, completed/failed totals and up to 100 recent job records, and filters jobs by ID/type/status. Selecting a job opens a readable risk summary, stage-by-stage timings, tools, network/reputation status, and the complete report; raw JSON is available on demand. It explicitly reports that no shell commands or subprocesses were executed.

The same information is available to scripts and agents:

```sh
curl -fsS http://127.0.0.1:8010/queue/stats
curl -fsS 'http://127.0.0.1:8010/queue/history?limit=20'
curl -fsS http://127.0.0.1:8010/queue/result/JOB_ID
```

Submit an email, then poll its result:

```sh
JOB_ID=$(curl -fsS -F 'file=@triage-agent-workflow/phishtool/sample_test.eml' \
  http://127.0.0.1:8010/queue/submit | python -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')
echo "$JOB_ID"
curl -fsS "http://127.0.0.1:8010/queue/result/$JOB_ID"
curl -fsS http://127.0.0.1:8010/queue/stats
```

For JSON email/observable data:

```sh
curl -fsS -H 'Content-Type: application/json' \
  -d '{"from":"sender@example.invalid","subject":"Review this","body_text":"Visit https://example.invalid/login"}' \
  http://127.0.0.1:8010/queue/submit
```

Queue jobs use `phish_enrichment_queue` for ready IDs and `phish_enrichment_processing` for in-progress IDs. Results and payloads are stored at `phish_result:<job_id>` and `phish_job:<job_id>`. The integrated consumer uses Redis `BLMOVE`; on gateway restart, interrupted jobs are requeued, and completed/failed results are not processed again. Queue counters persist in Redis. On first instrumented startup, retained legacy result keys are indexed and terminal counts are reconciled once; expired results cannot be counted retroactively, and legacy reports cannot gain execution details that were not recorded at the time. Job results expire after `RESULT_TTL_SECONDS` (default 24 hours); the sorted history index is capped at 5,000 IDs, and expired result entries are shown as `expired`.

Execution records list deterministic analysis stages, durations, in-process tools/libraries, DNS/WHOIS and URL probe counts, and configured reputation providers. Network lookups are not shell commands. `commands_executed` is always empty because the worker does not launch a shell or subprocess. A failed stage/job and its error are visible; a missing result after expiry is not represented as a successful analysis.

To enqueue from the isolated agent-side Redis client example (no HTTP/WAN access):

```sh
docker compose --profile examples run --rm ai-agent-client
```

## API reference

* `GET /health`
* `POST /analyze/eml` — multipart field `file`, `.eml`, maximum 10 MiB.
* `POST /analyze/json` — JSON email data (`from`, `to`, `reply_to`, `return_path`, `subject`, `body_text`, `body_html`, `attachments`, `urls`, `ips`, `domains`) or `raw_eml_base64`.
* `POST /queue/submit` — multipart `.eml` or JSON; returns `job_id`.
* `GET /queue/result/{job_id}` — `queued`, `processing`, `completed`, or `failed`, with the full report on completion.
* `GET /queue/stats` — ready/processing counts, terminal totals, worker state, and history retention.
* `GET /queue/history?limit=20` — recent job summaries and execution metadata; `limit` is 1–100.

`/health` is unauthenticated and reports dependency readiness. If `PHISH_GATEWAY_API_KEY` is configured, the analysis and queue endpoints require `Authorization: Bearer <key>`. The root Compose file maps `PHISHTOOL_API_KEY` from its `.env` into the container's `PHISH_GATEWAY_API_KEY`. For a protected gateway, keep that value in an untracked Compose `.env` file or secrets manager and use the same key in the browser's Bearer-key field. The root Compose file binds published ports to host loopback; do not expose them directly to an untrusted network.

## Network and analysis safety

Compose places Redis and the example agent on `internal_net` (`internal: true`); PhishTool is the only service on both `internal_net` and `egress_net`. The triage agent does not have direct WAN access. Only the PhishTool gateway performs DNS, WHOIS, URL HEAD, or optional threat-feed requests. The gateway also provides fixed TCP forwards for browser inspection; these are not general-purpose proxies.

The parser uses Python's email package and never renders HTML or executes attachment content. EML and JSON payloads, attachments, candidate URLs, redirect probes (10 per message), domain lookups (5 per message), and per-provider reputation targets are bounded. Redirect targets are pinned to a validated public IP; private, loopback, link-local, reserved, and non-global destinations are blocked. Only standard HTTP(S) ports are permitted. Requests use HEAD, do not automatically follow redirects, and stop after three redirects.

Untrusted email strings are control/bidi cleaned and HTML-escaped. Body content is analyzed for indicators but omitted from reports; URLs and IPs are defanged. Treat report values as untrusted evidence in downstream prompts and interfaces. DNS and WHOIS are time-varying external data; the scoring rules are deterministic for the same inputs, and lookup failures are reported explicitly rather than treated as clean results.

Optional reputation adapters use `VT_API_KEY`, `ABUSEIPDB_API_KEY`, or `URLHAUS_ENABLED=true` (and `URLHAUS_AUTH_KEY` where required). Unconfigured providers are marked `skipped_unconfigured`.

## SIEM connector status and end-to-end check

The triage console's connector panel now probes the actual `/health` endpoint of configured Splunk-Light and PhishTool URLs. `CONNECTED` means the service responded successfully, `DISCONNECTED` means a configured service failed its probe, and `NOT_CONFIGURED` means its base URL is empty. The SIEM ingestion row is `AVAILABLE` because the internal Splunk-Light forwarder can POST to `/triage`; it is not a separate vendor webhook adapter.

Check all connector statuses directly:

```sh
curl -fsS http://127.0.0.1:8000/health
docker compose logs --tail=100 triage-agent splunk-light phishtool
```

For end-to-end HEC ingestion → SIEM alert forwarding → pre-LLM SIEM/PhishTool context → HITL approval → rule write-back:

```sh
bash triage-agent-workflow/splunk/verify.sh
```

Set the same `SPLUNK_HEC_TOKEN`, `PHISHTOOL_API_KEY`, and `TRIAGE_REVIEW_TOKEN` in the shell when those protections are enabled. The script's test domain is `.invalid`, so it verifies queue wiring without performing live DNS/WHOIS for the sample.

## Tests

```sh
python -m unittest discover -s triage-agent-workflow/phishtool/tests -p 'test_*.py'
python -m unittest discover -s triage-agent-workflow -p 'test_*.py'
```
