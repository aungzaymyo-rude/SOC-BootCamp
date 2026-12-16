import argparse
import os

import httpx


def main() -> None:
    parser = argparse.ArgumentParser(description="Forward a Splunk-Light alert to triage-agent")
    parser.add_argument("alert_id", help="Alert UUID from GET /api/alerts")
    parser.add_argument("--base-url", default="http://127.0.0.1:8089")
    parser.add_argument("--token", default=os.getenv("SPLUNK_HEC_TOKEN", ""))
    args = parser.parse_args()
    headers = {"Authorization": f"Splunk {args.token}"} if args.token else {}
    response = httpx.post(
        f"{args.base_url.rstrip('/')}/api/forward-alert/{args.alert_id}",
        headers=headers,
        timeout=40,
        follow_redirects=False,
        trust_env=False,
    )
    response.raise_for_status()
    print(response.text)


if __name__ == "__main__":
    main()
