#!/usr/bin/env bash
set -euo pipefail

SPLUNK_URL="${SPLUNK_URL:-http://127.0.0.1:8089}"
TRIAGE_URL="${TRIAGE_URL:-http://127.0.0.1:8000}"
AUTH_ARGS=()
if [[ -n "${SPLUNK_HEC_TOKEN:-}" ]]; then
  AUTH_ARGS=(-H "Authorization: Splunk ${SPLUNK_HEC_TOKEN}")
fi
TRIAGE_AUTH_ARGS=()
if [[ -n "${TRIAGE_REVIEW_TOKEN:-}" ]]; then
  TRIAGE_AUTH_ARGS=(-H "Authorization: Bearer ${TRIAGE_REVIEW_TOKEN}")
fi

echo "1. Send an inbound email event through HEC"
HEC_RESPONSE="$(
  curl -fsS "${AUTH_ARGS[@]}" \
    -H 'Content-Type: application/json' \
    "${SPLUNK_URL}/services/collector/event" \
    -d '{"host":"mail-gateway-02","source":"mail","sourcetype":"email","event":{"datasource":"email","direction":"inbound","sender":"invoice@external.invalid","recipient":"analyst@example.com","subject":"Invoice review","has_link":false,"has_attachment":false,"auth_result":"spf=fail; dmarc=fail"}}'
)"
printf '%s\n' "$HEC_RESPONSE"

ALERT_ID="$(
  printf '%s' "$HEC_RESPONSE" |
    python -c 'import json,sys; print(json.load(sys.stdin)["alerts"][0]["alert_id"])'
)"

echo "2. Forward alert; triage-agent queries Splunk-Light before LLM reasoning"
FORWARD_RESPONSE="$(
  curl -fsS "${AUTH_ARGS[@]}" -X POST "${SPLUNK_URL}/api/forward-alert/${ALERT_ID}"
)"
CASE_ID="$(
  printf '%s' "$FORWARD_RESPONSE" |
    python -c 'import json,sys; print(json.load(sys.stdin)["triage"]["case_id"])'
)"
printf 'Created triage case %s\n' "$CASE_ID"

echo "3. Verify the pre-LLM SIEM search is present in the case trace"
curl -fsS "${TRIAGE_AUTH_ARGS[@]}" "${TRIAGE_URL}/cases" |
  CASE_ID="$CASE_ID" python -c 'import json,os,sys; cases=json.load(sys.stdin)["cases"]; case=next(c for c in cases if c["case_id"]==os.environ["CASE_ID"]); siem=next(s for s in case["trace"] if s["agent"]=="2.1 Host & Process SIEM Investigation"); phish=next(s for s in case["trace"] if s["agent"]=="3. PhishTool Queue Sub-Agent"); print(json.dumps({"siem":{"status":siem["status"],"events":len(siem["output"].get("events",[]))},"phishtool":{"status":phish["status"],"job_id":phish["output"].get("job_id"),"risk":(phish["output"].get("report") or {}).get("risk")}},indent=2)); assert siem["status"]=="ok" and phish["status"]=="ok"'

echo "4. Approve verdict and tuning in the HITL review API"
curl -fsS "${TRIAGE_AUTH_ARGS[@]}" -X POST "${TRIAGE_URL}/cases/${CASE_ID}/review" \
  -H 'Content-Type: application/json' \
  -d '{"reviewer":"SOC Analyst","decision":"approved_all","analyst_notes":"Verified the sample event and approved the narrower signal requirement.","edited_rule_tuning":"Require has_link OR has_attachment OR spf_dmarc_fail in addition to the unusual sender TLD."}' |
  python -c 'import json,sys; r=json.load(sys.stdin); print(json.dumps({"hitl_status":r["hitl_status"],"writeback":r["writeback"]},indent=2))'

echo "5. Verify the rule is active with the approved tuning"
curl -fsS "${AUTH_ARGS[@]}" "${SPLUNK_URL}/api/rules" |
  python -c 'import json,sys; rules=json.load(sys.stdin)["rules"]; r=next(x for x in rules if x["name"]=="External Sender + Unusual TLD"); print(json.dumps({"name":r["name"],"tuning":r["tuning"],"proposed_condition":r["proposed_condition"]},indent=2))'
