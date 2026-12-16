# phish-gateway

Deterministic email and observable analysis with a FastAPI sync API and Redis-backed queue. No language model runs in this service. The gateway is the only container attached to both networks; Redis and the example agent have no WAN route.

Run the following commands from the repository root.

## Run

```sh
docker compose up --build -d
curl -sS http://127.0.0.1:8010/health
curl -sS -F 'file=@triage-agent-workflow/phishtool/sample_test.eml' http://127.0.0.1:8010/analyze/eml
```

For a protected deployment, set `PHISH_GATEWAY_API_KEY` in the environment (or a protected Compose env file); use `Authorization: Bearer <key>` on analysis and queue API requests. Published ports bind to host loopback only. Do not expose them directly to an untrusted network. `/health` and the UI shell are unauthenticated and expose no report data.

Compose starts Redis on `internal_net`, and `phish-gateway` on both `internal_net` and `egress_net`. The network is declared `internal: true`, so containers such as the example agent have no external route. Only the gateway performs DNS, WHOIS, URL HEAD, or optional threat-feed requests. It also provides fixed TCP forwards for the internal triage and Splunk-Light APIs on host ports 8000 and 8089; these are not general-purpose proxies, and the backend services remain on the internal network. The gateway uses explicit public DNS resolvers (default `1.1.1.1,8.8.8.8`; configure via `DNS_NAMESERVERS` if required by policy). Pin DNS answers to the checked public IP when probing redirect targets; private, loopback, link-local, reserved, and non-global destinations are blocked. Only standard HTTP(S) ports are permitted. Requests use HEAD, do not automatically follow redirects, and stop after three redirects.

## Interfaces

* `GET /health`
* `POST /analyze/eml` — multipart field `file`, `.eml`, maximum 10 MiB.
* `POST /analyze/json` — JSON email data (`from`, `to`, `reply_to`, `return_path`, `subject`, `body_text`, `body_html`, `attachments`, `urls`, `ips`, `domains`) or `raw_eml_base64`.
* `POST /queue/submit` — multipart `.eml` upload or JSON; returns `job_id`.
* `GET /queue/result/{job_id}` — `queued`, `processing`, `completed`, or `failed`, with the full report on completion.

Queued jobs are stored under `phish_job:<job_id>`, queued as IDs on `phish_enrichment_queue`, and reported at `phish_result:<job_id>`. The integrated consumer runs in the gateway process. Results expire after `RESULT_TTL_SECONDS` (default 24 hours). Redis is not published to the host.

For an HTTP queue submission:

```sh
curl -sS -F 'file=@triage-agent-workflow/phishtool/sample_test.eml' http://127.0.0.1:8010/queue/submit
curl -sS http://127.0.0.1:8010/queue/result/<job_id>
```

To run the internal-only Redis client example (no HTTP/WAN access):

```sh
docker compose --profile examples run --rm ai-agent-client
```

It enqueues the sample EML directly into Redis and polls `phish_result:<job_id>`. Adapt [client/queue_example.py](./client/queue_example.py) for an agent in the same isolated network.

Optional deterministic reputation adapters are enabled with `VT_API_KEY`, `ABUSEIPDB_API_KEY`, or `URLHAUS_ENABLED=true` (and `URLHAUS_AUTH_KEY` where required). Unconfigured sources are reported as `skipped_unconfigured`; provider failures are reported explicitly and do not erase local analysis.

## Safety and output

The parser uses Python's email package and never renders HTML or executes attachment content. EML and JSON payloads, individual attachments, total attachment bytes, candidate URL count, redirect probes (10 per message), domain lookups (5 per message), and per-provider reputation targets (10 per indicator type) are bounded. All extracted URLs are reported; probes omitted by a cap are marked `skipped_limit`. Redirect connections are made to validated public IPs directly to mitigate DNS rebinding. Untrusted email strings are control/bidi cleaned and HTML-escaped. Body content is analyzed for indicators but omitted from reports; URLs and IPs are defanged. These transforms help preserve the data boundary but are not a substitute for treating all report values as untrusted in downstream prompts and interfaces.

DNS and WHOIS are time-varying external data, so results can change between runs. The scoring algorithm and rule weights are deterministic for the same report inputs; DNS/WHOIS/enrichment status is included in each report. A lookup error is visible as a per-stage or per-record error, not interpreted as a clean result.

The API key is optional for local bring-up; configure it before using the gateway in a shared environment. Keep API keys in a secrets manager or untracked environment file. Do not commit credentials.

## Tests

```sh
cd triage-agent-workflow/phishtool
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p 'test_*.py'
```
