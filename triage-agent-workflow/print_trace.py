import json
import sys

raw = sys.stdin.read().strip()
if not raw:
    print("No data received on stdin.")
    sys.exit(1)

data = json.loads(raw)

print("LLM USED:", data.get("llm_used"), "| MODEL:", data.get("model_used"))
print("\n--- AGENT FLOW TRACE ---")
for step in data.get("trace", []):
    agent = step.get("agent")
    status = step.get("status")
    print(f"\n[{agent}] -> status: {status}")
    print("  process:", step.get("process"))
    inp = step.get("input")
    if isinstance(inp, dict):
        print("  input keys:", list(inp.keys()))
    else:
        print("  input:", inp)
    out = step.get("output") or {}
    if "attempts" in out:
        print("  model attempts:", out["attempts"])
    elif "report" in out:
        report = out.get("report") or {}
        risk = report.get("risk") or {}
        print("  PhishTool job:", out.get("job_id"), "| status:", out.get("status"))
        print(
            "  risk:",
            risk.get("score"),
            risk.get("severity"),
            "| triggered rules:",
            [rule.get("rule") for rule in risk.get("triggered_rules", [])],
        )
    elif "active_rules" in out and "events" in out:
        print(
            "  SIEM events:",
            len(out.get("events", [])),
            "| matching rules:",
            len(out.get("active_rules", [])),
        )
    elif isinstance(out, dict):
        print("  output keys:", list(out.keys()))

print("\n--- FINAL TRIAGE ---")
triage = data.get("triage") or data.get("structured_result") or data.get("final_triage")
print(json.dumps(triage, indent=2, ensure_ascii=False))

human_review = data.get("human_review")
print("\n--- HUMAN REVIEW ---")
if human_review:
    print("Decision:", human_review.get("decision"))
    print("Reviewer:", human_review.get("reviewer"))
    print("Reviewed at:", human_review.get("reviewed_at"))
    if human_review.get("analyst_notes"):
        print("Notes:", human_review["analyst_notes"])
else:
    print("No analyst decision recorded.")

writeback = data.get("writeback")
print("\n--- SIEM WRITE-BACK ---")
if writeback:
    print("Status:", writeback.get("status", "unknown"))
    print("Message:", writeback.get("message", ""))
else:
    print("Not configured; no external SIEM action was performed.")
