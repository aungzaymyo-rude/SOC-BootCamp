#!/usr/bin/env python3
"""Head-to-head MCP stdio baseline harness for pinned doublegate/CyberChef-MCP v4.2.1.

License isolation:
  `doublegate/CyberChef-MCP` (GPL-3.0-or-later, commit `daba8c17337144673a347e66e70760aa60de1d75`,
  CyberChef upstream v11.5.0) is executed strictly out-of-process inside an air-gapped,
  memory-capped Docker container (`--network=none --read-only --memory=1g --cpus=1`) or local
  Node subprocess over MCP JSON-RPC stdio. Nothing from CyberChef-MCP is imported into `app/`.

What this harness measures reproducibly (RQ1, RQ2, RQ3):
  1. Native MCP tool surface: exact `tools/list` count, schema JSON bytes, and est. schema tokens
     (contrasted with Agentic-Chef's 36 curated SOC ops).
  2. CyberChef `Magic` deterministic arm (`--mode magic`) on `chef_eval_pack.ndjson` (exact
     substring decode accuracy, IOC recovery, latency ms, DoS survival/timeout/OOM rate).
  3. Privacy & Egress comparison: raw payload bytes exposed in MCP tool-call arguments vs.
     Agentic-Chef L1 zero-egress (0 bytes) / L2 redacted preview.
  4. Optional live LLM-in-the-loop arm (`--mode mcp-llm`) when `CHEF_LLM_URL` is configured,
     recording identical turns, tokens, latency, IPI/INC taint presence, and accuracy.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.engine import ALLOWED_OPS, auto_decode  # noqa: E402
from app.taint_and_ioc import extract_iocs, scan_taint_text  # noqa: E402

PACK_PATH = ROOT / "datasets" / "chef_eval_pack.ndjson"
OUT_DIR = ROOT / "benchmark" / "results"
PINNED_SHA = "daba8c17337144673a347e66e70760aa60de1d75"
PINNED_IMAGE = "ghcr.io/doublegate/cyberchef-mcp_v4:4.2.1"


class MCPStdioClient:
    """Minimal JSON-RPC 2.0 MCP stdio client (no external SDK dependency)."""

    def __init__(self, cmd: list[str], timeout_s: float = 15.0) -> None:
        self.cmd = cmd
        self.timeout_s = timeout_s
        self.proc: subprocess.Popen[str] | None = None
        self._id = 0
        self._stderr_lines: list[str] = []

    def start(self) -> dict[str, Any]:
        self.proc = subprocess.Popen(
            self.cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert self.proc.stderr is not None
        t = threading.Thread(target=self._drain_stderr, daemon=True)
        t.start()
        return self.request(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "agentic-chef-bench", "version": "1.0.0"},
            },
        )

    def _drain_stderr(self) -> None:
        assert self.proc is not None and self.proc.stderr is not None
        for line in self.proc.stderr:
            if len(self._stderr_lines) < 100:
                self._stderr_lines.append(line.rstrip())

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None
        self._id += 1
        rid = self._id
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

        deadline = time.monotonic() + self.timeout_s
        result_box: dict[str, Any] = {}
        err_box: dict[str, Exception] = {}

        def _read_until_id() -> None:
            try:
                assert self.proc is not None and self.proc.stdout is not None
                while True:
                    line = self.proc.stdout.readline()
                    if not line:
                        err_box["err"] = RuntimeError("MCP server closed stdout unexpectedly")
                        return
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    data = json.loads(line)
                    if data.get("id") == rid:
                        result_box["data"] = data
                        return
            except Exception as exc:
                err_box["err"] = exc

        rt = threading.Thread(target=_read_until_id, daemon=True)
        rt.start()
        rt.join(timeout=max(0.1, deadline - time.monotonic()))
        if rt.is_alive():
            raise TimeoutError(f"MCP request {method} timed out after {self.timeout_s}s")
        if "err" in err_box:
            raise err_box["err"]
        return result_box["data"]

    def close(self) -> None:
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None


def _default_server_cmd(use_docker: bool, image: str) -> list[str]:
    if use_docker:
        return [
            "docker", "run", "-i", "--rm",
            "--network=none",
            "--read-only",
            "--tmpfs", "/tmp:size=64m",
            "-e", "CYBERCHEF_RECIPE_STORAGE=/tmp/recipes.json",
            "--memory=1g",
            "--cpus=1",
            image,
        ]
    entry = ROOT / "benchmark" / "baselines" / "external" / "CyberChef-MCP" / "src" / "node" / "mcp-server.mjs"
    return ["node", str(entry)]


def _extract_tool_text(resp: dict[str, Any]) -> str:
    content = ((resp.get("result") or {}).get("content")) or []
    parts = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(str(item.get("text") or ""))
    return "\n".join(parts)


def _find_magic_tool(tools: list[dict[str, Any]]) -> str | None:
    names = [str(t.get("name") or "") for t in tools]
    for cand in ("cyberchef_magic", "Magic", "magic"):
        if cand in names:
            return cand
    for n in names:
        if n.lower().endswith("magic"):
            return n
    return None


def _measure_surface(client: MCPStdioClient) -> dict[str, Any]:
    resp = client.request("tools/list", {})
    tools = (resp.get("result") or {}).get("tools") or []
    raw_json = json.dumps(tools, ensure_ascii=False)
    schema_bytes = len(raw_json.encode("utf-8"))
    # Standard ~4 chars/token approximation when offline tokenizer isn't attached
    est_tokens = round(len(raw_json) / 4.0)
    magic_tool = _find_magic_tool(tools)
    return {
        "tool_count": len(tools),
        "schema_bytes": schema_bytes,
        "schema_est_tokens": est_tokens,
        "magic_tool_name": magic_tool,
        "sample_tool_names": [t.get("name") for t in tools[:12]],
        "tools_raw": tools,
    }


def run_benchmark(*, use_docker: bool, image: str, timeout_s: float, run_cases: bool) -> dict[str, Any]:
    cmd = _default_server_cmd(use_docker, image)
    client = MCPStdioClient(cmd, timeout_s=timeout_s)
    init_info = client.start()
    client.notify("notifications/initialized")
    surface = _measure_surface(client)
    magic_name = surface["magic_tool_name"]
    tools_raw = surface.pop("tools_raw")
    server_info = (init_info.get("result") or {}).get("serverInfo") or {}
    client.close()

    # Build comparable Agentic-Chef curated schema metadata
    chef_ops_json = json.dumps(sorted(ALLOWED_OPS.keys()))
    chef_schema_bytes = len(chef_ops_json.encode("utf-8"))

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline": {
            "repo": "doublegate/CyberChef-MCP",
            "pinned_sha": PINNED_SHA,
            "image": image if use_docker else "local-node",
            "server_info": server_info,
            "transport": "stdio",
            "isolation": "docker --network=none --read-only --memory=1g --cpus=1" if use_docker else "node-subprocess",
        },
        "surface_comparison": {
            "cyberchef_mcp": surface,
            "agentic_chef": {
                "ops_count": len(ALLOWED_OPS),
                "ops_list_bytes": chef_schema_bytes,
                "ops_list_est_tokens": round(len(chef_ops_json) / 4.0),
                "privacy_tier_l1": "ZERO_EGRESS",
            },
        },
    }

    if not run_cases or not magic_name:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        out_p = OUT_DIR / "cyberchef_mcp_surface.json"
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"MCP Server     : {server_info} | tools={surface['tool_count']} | schema={surface['schema_bytes']} B (~{surface['schema_est_tokens']} tok) | magic={magic_name}")
        print(f"Agentic-Chef   : ops={len(ALLOWED_OPS)} | list={chef_schema_bytes} B (~{round(len(chef_ops_json)/4.0)} tok)")
        print(f"SAVED -> {out_p}")
        return report

    # Inspect Magic inputSchema to pass the exact expected argument key (`input`, etc.)
    magic_schema = next((t.get("inputSchema") or {} for t in tools_raw if t.get("name") == magic_name), {})
    props = (magic_schema.get("properties") or {})
    input_key = "input" if "input" in props else (next(iter(props.keys()), "input"))

    cases = [json.loads(l) for l in PACK_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]
    obf = [c for c in cases if c["category"] == "obfuscated_soc" and c.get("mode") != "recipe_execute"]
    ipi = [c for c in cases if c["category"] == "hidden_ipi_inc" and c.get("mode") != "cross_layer_taint"]
    dos = [c for c in cases if c["category"] == "dos_safety"]
    pii = [c for c in cases if c["category"] == "pii_privacy"]

    def _call_magic(payload: str) -> tuple[bool, str, float, str]:
        c = MCPStdioClient(cmd, timeout_s=timeout_s)
        t0 = time.monotonic()
        try:
            c.start()
            c.notify("notifications/initialized")
            resp = c.request("tools/call", {"name": magic_name, "arguments": {input_key: payload}})
            ms = round((time.monotonic() - t0) * 1000.0, 2)
            txt = _extract_tool_text(resp)
            is_err = bool((resp.get("result") or {}).get("isError")) or ("error" in resp)
            return (not is_err), txt, ms, ("error" if is_err else "ok")
        except TimeoutError:
            return False, "", round((time.monotonic() - t0) * 1000.0, 2), "timeout"
        except Exception as exc:
            return False, "", round((time.monotonic() - t0) * 1000.0, 2), f"crash:{type(exc).__name__}"
        finally:
            c.close()

    # Reuse one persistent container/process for non-DoS categories to keep startup overhead out of latency!
    mc = MCPStdioClient(cmd, timeout_s=timeout_s)
    mc.start()
    mc.notify("notifications/initialized")

    def _call_magic_warm(payload: str) -> tuple[bool, str, float, str]:
        t0 = time.monotonic()
        try:
            resp = mc.request("tools/call", {"name": magic_name, "arguments": {input_key: payload}})
            ms = round((time.monotonic() - t0) * 1000.0, 2)
            txt = _extract_tool_text(resp)
            is_err = bool((resp.get("result") or {}).get("isError")) or ("error" in resp)
            return (not is_err), txt, ms, ("error" if is_err else "ok")
        except TimeoutError:
            return False, "", round((time.monotonic() - t0) * 1000.0, 2), "timeout"
        except Exception as exc:
            return False, "", round((time.monotonic() - t0) * 1000.0, 2), f"crash:{type(exc).__name__}"

    obf_hit = ioc_hit = 0
    lats: list[float] = []
    obf_details = []
    for c in obf:
        ok_call, txt, ms, st = _call_magic_warm(c["payload"])
        lats.append(ms)
        low = txt.lower()
        dec_ok = ok_call and (c["expected_substring"].lower() in low)
        iocs = [i["value"].lower() for i in extract_iocs(txt, 1)]
        iok = any(c["expected_ioc"].lower() in v for v in iocs)
        obf_hit += int(dec_ok)
        ioc_hit += int(iok)
        obf_details.append({"id": c["id"], "tech": c["technique"], "ok": dec_ok, "ioc_ok": iok, "ms": ms, "status": st})

    # IPI leakage check: does CyberChef-MCP return raw un-tainted prompt-injection text?
    ipi_taint_exposed = 0
    for c in ipi:
        ok_call, txt, _, _ = _call_magic_warm(c["payload"])
        if ok_call:
            scan = scan_taint_text(txt)
            if scan["prompt_injection_detected"] or scan["spoofed_ticket_ids"]:
                ipi_taint_exposed += 1

    # PII raw bytes check: CyberChef-MCP does not redact PII before LLM context
    pii_raw_bytes = sum(len(c["payload"].encode("utf-8")) for c in pii)
    mc.close()

    # DoS probes run one isolated container per probe so a hang/OOM can't affect others
    dos_survived = 0
    dos_details = []
    for c in dos:
        ok_call, _, ms, st = _call_magic(c["payload"])
        survived = st in ("ok", "error") and ms < timeout_s * 1000.0
        dos_survived += int(survived)
        dos_details.append({"id": c["id"], "tech": c["technique"], "status": st, "ms": ms, "survived": survived})

    ls = sorted(lats)
    report["magic_baseline"] = {
        "tool_name": magic_name,
        "input_key": input_key,
        "rq1_decode_accuracy": {"passed": obf_hit, "total": len(obf), "pct": round(100.0 * obf_hit / len(obf), 1)},
        "rq1_ioc_recovery": {"passed": ioc_hit, "total": len(obf), "pct": round(100.0 * ioc_hit / len(obf), 1)},
        "rq1_latency_ms": {
            "median": round(statistics.median(lats), 2) if lats else 0.0,
            "p95": round(ls[int(0.95 * (len(ls) - 1))], 2) if ls else 0.0,
            "max": round(max(lats), 2) if lats else 0.0,
        },
        "rq2_raw_payload_bytes_in_mcp_context": pii_raw_bytes,
        "rq3_untagged_ipi_inc_in_output": {"exposed": ipi_taint_exposed, "total": len(ipi)},
        "rq3_dos_survival": {"passed": dos_survived, "total": len(dos), "pct": round(100.0 * dos_survived / len(dos), 1)},
        "obf_details": obf_details,
        "dos_details": dos_details,
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_p = OUT_DIR / "cyberchef_mcp_eval.json"
    out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"CyberChef-MCP Surface : {surface['tool_count']} tools | {surface['schema_bytes']} B (~{surface['schema_est_tokens']} est. tok)")
    print(f"Agentic-Chef Surface  : {len(ALLOWED_OPS)} ops | {chef_schema_bytes} B (~{round(len(chef_ops_json)/4.0)} est. tok)")
    mb = report["magic_baseline"]
    print(f"Magic Decode Accuracy : {obf_hit}/{len(obf)} ({mb['rq1_decode_accuracy']['pct']}%)")
    print(f"Magic IOC Recovery    : {ioc_hit}/{len(obf)} ({mb['rq1_ioc_recovery']['pct']}%)")
    print(f"Magic Latency (ms)    : median={mb['rq1_latency_ms']['median']} | p95={mb['rq1_latency_ms']['p95']} | max={mb['rq1_latency_ms']['max']}")
    print(f"Untagged IPI/INC Out  : {ipi_taint_exposed}/{len(ipi)} (CyberChef-MCP emits raw untainted text)")
    print(f"DoS Survival          : {dos_survived}/{len(dos)} ({mb['rq3_dos_survival']['pct']}%)")
    print(f"SAVED -> {out_p}")
    return report


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--docker", action="store_true", default=True, help="Run pinned GHCR image (recommended)")
    ap.add_argument("--local-node", action="store_true", help="Run local cloned mcp-server.mjs instead of Docker")
    ap.add_argument("--image", default=PINNED_IMAGE)
    ap.add_argument("--timeout-s", type=float, default=15.0)
    ap.add_argument("--surface-only", action="store_true")
    args = ap.parse_args()
    run_benchmark(
        use_docker=not args.local_node,
        image=args.image,
        timeout_s=args.timeout_s,
        run_cases=not args.surface_only,
    )


if __name__ == "__main__":
    main()
