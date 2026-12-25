"""VaultSOC M4.5: Telemetry-Backed Digital Twin Adapter Store (SQLite, pure stdlib).

Provides deterministic, reproducible, offline-safe enterprise context for
offline public datasets (CMDB assets, IdP user directory, ITSM tickets,
signed-binary allowlist, and stateful EDR/IdP containment state).
All data sits behind the exact same PBAC-enforced Tool Vault Gateway contract
as live CrowdStrike/Okta/ServiceNow/Wazuh adapters.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


SEED_ASSETS = [
    ("nashua.dmevals.local", "windows", "corp", "tier2_server", "IT Ops", "Infrastructure", "powershell.exe,python.exe,wmiprvse.exe"),
    ("scranton.dmevals.local", "windows", "corp", "tier3_workstation", "pbeesly", "Sales", "outlook.exe,winword.exe,excel.exe"),
    ("newyork.dmevals.local", "windows", "prod", "tier0_dc", "SecOps", "Identity", "lsass.exe,ntds,kerberos"),
    ("win-exec-01", "windows", "corp", "tier3_workstation", "frank", "Executive", "outlook.exe,teams.exe"),
    ("win-srv-04", "windows", "prod", "tier1_prod", "PlatformOps", "Engineering", "svchost.exe,w3wp.exe,sqlservr.exe"),
    ("win-3459", "windows", "corp", "tier3_workstation", "river", "Finance", "excel.exe,winword.exe"),
    ("mail-gw-01", "linux", "prod", "tier1_prod", "MailOps", "Infrastructure", "postfix,dovecot,rspamd"),
    ("ubuntu-prod-01", "linux", "prod", "tier1_prod", "WebOps", "Engineering", "nginx,systemd,sshd"),
    ("ubuntu-prod-02", "linux", "staging", "tier2_server", "DevOps", "Engineering", "python3,dockerd,sshd"),
    ("sysmonlinux-ctus-attack-range-5501", "linux", "prod", "tier2_server", "SecOps", "Security", "splunkd,sshd,systemd"),
    # SC01-SC06 authorized admin/CI/MLOps/AppSec/QA hosts (Part 2 balanced benign-FP context)
    ("win-admin-01.corp.local", "windows", "corp", "tier2_server", "IT Ops", "Infrastructure", "powershell.exe,schtasks.exe,sc.exe,bitsadmin.exe,wmic.exe,whoami.exe,msiexec.exe"),
    ("win-ci-01.corp.local", "windows", "staging", "tier2_server", "DevOps", "Engineering", "powershell.exe,msbuild.exe,certutil.exe,bitsadmin.exe,git.exe,python.exe"),
    ("win-patch-01.corp.local", "windows", "prod", "tier2_server", "PatchOps", "Infrastructure", "powershell.exe,wusa.exe,bitsadmin.exe,sc.exe,reg.exe,schtasks.exe"),
    ("ci-runner-linux-01", "linux", "staging", "tier2_server", "DevOps", "Engineering", "bash,sh,curl,python3,base64,tar,chmod,crontab,git,docker"),
    ("ansible-ctrl-01", "linux", "corp", "tier2_server", "SRE", "Infrastructure", "ansible,ssh,python3,systemctl,sudo,uname,whoami,id,cat,find"),
    ("backup-linux-01", "linux", "prod", "tier2_server", "InfraOps", "Infrastructure", "bash,tar,gzip,rsync,systemctl,crontab,rm,find,base64"),
    ("cloud-aws-prod-01", "cloud_aws", "prod", "tier1_prod", "CloudSec", "Infrastructure", "cloudtrail,guardduty,kms"),
    ("cloud-mlops-01", "cloud_aws", "staging", "tier2_server", "MLOps", "AI Platform", "bedrock,iam,sts,s3,cloudwatch,terraform,aws-cli"),
    ("cloud-iac-runner-01", "cloud_azure", "staging", "tier2_server", "CloudOps", "Infrastructure", "az-cli,terraform,arm-deploy,nsg-update,keyvault,ec2-dryrun"),
    ("linux-app-01", "linux", "prod", "tier1_prod", "WebOps", "Engineering", "nginx,java,systemd,sshd"),
    ("linux-app-02", "linux", "prod", "tier1_prod", "WebOps", "Engineering", "nginx,python3,systemd,sshd"),
    ("appsec-scanner-01", "linux", "security_lab", "tier2_server", "AppSec", "Security", "pentestgpt,cai,ollama,python3,nuclei,burp-ai-agent,mcp-server"),
    ("dev-ai-sandbox-01", "linux", "dev", "tier3_workstation", "AI-Eng", "Engineering", "ollama,llama-server,cursor,code,python3,gguf,huggingface-cli"),
    ("dns-gw-01", "linux", "prod", "tier1_prod", "NetOps", "Infrastructure", "unbound,named,zeek"),
    ("qa-dast-01", "linux", "staging", "tier2_server", "AppSec", "Security", "nuclei,dalfox,curl,python3,interactsh,oast-client,webhook-tester"),
    ("mon-synth-01", "linux", "prod", "tier2_server", "SRE", "Infrastructure", "curl,dig,http-probe,zeek-sensor,prometheus-blackbox"),
]

SEED_USERS = [
    ("pbeesly", "Pam Beesly", "standard", "Sales", 1, 0, "low"),
    ("dmitri", "Dmitri Volkov", "domain_admin", "IT Ops", 1, 1, "medium"),
    ("frank", "Frank Mercer", "standard", "Executive", 1, 1, "medium"),
    ("river", "River Chen", "standard", "Finance", 1, 0, "low"),
    ("grace", "Grace Lin", "standard", "Operations", 1, 0, "low"),
    ("administrator", "Built-in Administrator", "domain_admin", "IT Ops", 1, 1, "high"),
    ("system", "NT AUTHORITY\\SYSTEM", "system", "OS", 0, 0, "low"),
    ("root", "root", "local_admin", "OS", 1, 1, "high"),
    ("www-data", "www-data", "service_account", "WebOps", 0, 0, "low"),
    ("devuser", "Dev User", "standard", "Engineering", 1, 0, "low"),
    ("svc_sccm_patch", "SCCM Patch Service", "service_account", "IT Ops", 1, 0, "low"),
    ("svc_ci_runner", "GitHub Actions CI Runner", "service_account", "Engineering", 1, 0, "low"),
    ("svc_ansible", "Ansible Automation Controller", "service_account", "Infrastructure", 1, 0, "low"),
    ("svc_terraform_iac", "Terraform Cloud IaC Role", "service_account", "Infrastructure", 1, 0, "low"),
    ("svc_mlops_bedrock", "Bedrock Eval Pipeline", "service_account", "AI Platform", 1, 0, "low"),
    ("appsec_lead", "Maya Patel (AppSec Lead)", "security_engineer", "Security", 1, 0, "low"),
    ("ml_engineer", "Kenji Sato (ML Engineer)", "engineer", "Engineering", 1, 0, "low"),
    ("sre_oncall", "Elena Novak (SRE)", "sre_admin", "Infrastructure", 1, 0, "low"),
]

SEED_TICKETS = [
    ("INC0048291", "INC", "OPEN", "Confirmed compromised executive laptop (win-exec-01) — isolate pending IR", "win-exec-01", "IR-Team", "", ""),
    ("CHG0012045", "CHG", "APPROVED", "Scheduled nginx & OS patching on ubuntu-prod-02", "ubuntu-prod-02", "DevOps", "2026-12-18T00:00:00Z", "2026-12-19T00:00:00Z"),
    ("CHG0012099", "CHG", "APPROVED", "Planned Windows Defender signature update on win-3459", "win-3459", "IT Ops", "2026-12-17T00:00:00Z", "2026-12-18T23:59:59Z"),
    ("CHG0015011", "CHG", "APPROVED", "Approved IT Ops PowerShell & scheduled task maintenance window (inventory, services, patching)", "win-admin-01.corp.local", "IT Ops", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015012", "CHG", "APPROVED", "Approved CI/CD build & signed artifact staging via PowerShell and BITSAdmin", "win-ci-01.corp.local", "DevOps", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015013", "CHG", "APPROVED", "Approved monthly Windows OS patch deployment and Defender/service verification", "win-patch-01.corp.local", "PatchOps", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015021", "CHG", "APPROVED", "Approved CI/CD Linux build, package download, base64 artifact decode, and staging deployment", "ci-runner-linux-01", "DevOps", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015022", "CHG", "APPROVED", "Approved Ansible fleet configuration audit, sudoers/account compliance check, and service reload", "ansible-ctrl-01", "SRE", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015023", "CHG", "APPROVED", "Approved nightly backup rotation, temp script cleanup, and cron schedule update", "backup-linux-01", "InfraOps", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015041", "CHG", "APPROVED", "Approved AWS Bedrock model evaluation & quota listing by MLOps staging pipeline", "cloud-mlops-01", "MLOps", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015042", "CHG", "APPROVED", "Approved Terraform / Azure ARM validation, EC2 DryRun preflight, and staging NSG update", "cloud-iac-runner-01", "CloudOps", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015051", "CHG", "APPROVED", "Approved Q4 Purple-Team & AppSec authorized scanner / AI pentest lab validation (scoped to security_lab)", "appsec-scanner-01", "AppSec", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015052", "CHG", "APPROVED", "Approved local LLM model weights download (GGUF), Ollama server startup, and AI IDE plugin configuration", "dev-ai-sandbox-01", "AI-Eng", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015061", "CHG", "APPROVED", "Approved QA & AppSec DAST staging webhook / OOB callback connectivity and API proxy verification", "qa-dast-01", "AppSec", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
    ("CHG0015062", "CHG", "APPROVED", "Approved SRE synthetic DNS/HTTP canary probe and internal service health monitoring", "mon-synth-01", "SRE", "2026-12-01T00:00:00Z", "2027-01-31T23:59:59Z"),
]

TRUSTED_SIGNATURES = {
    "microsoft windows",
    "microsoft corporation",
    "microsoft windows publisher",
    "microsoft windows component publisher",
    "ubuntu",
    "canonical ltd.",
    "debian",
    "red hat, inc.",
}

TRUSTED_OS_PATHS = (
    "c:\\windows\\system32\\svchost.exe",
    "c:\\windows\\system32\\services.exe",
    "c:\\windows\\system32\\csrss.exe",
    "c:\\windows\\system32\\lsass.exe",
    "c:\\windows\\system32\\conhost.exe",
    "c:\\windows\\explorer.exe",
    "/usr/bin/ls",
    "/usr/bin/date",
    "/usr/bin/true",
    "/usr/lib/systemd/systemd",
    "/sbin/init",
)


class DigitalTwinStore:
    """SQLite-backed CMDB, IdP, ITSM, allowlist, and stateful containment store."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _utcnow(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    @contextmanager
    def _conn(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        try:
            with self._conn() as conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS cmdb_assets (
                        host TEXT PRIMARY KEY,
                        os TEXT NOT NULL DEFAULT 'unknown',
                        environment TEXT NOT NULL DEFAULT 'corp',
                        criticality TEXT NOT NULL DEFAULT 'tier3_workstation',
                        owner TEXT NOT NULL DEFAULT '',
                        department TEXT NOT NULL DEFAULT '',
                        expected_tools TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS idp_directory (
                        username TEXT PRIMARY KEY,
                        display_name TEXT NOT NULL DEFAULT '',
                        role TEXT NOT NULL DEFAULT 'standard',
                        department TEXT NOT NULL DEFAULT '',
                        mfa_enabled INTEGER NOT NULL DEFAULT 1,
                        is_vip INTEGER NOT NULL DEFAULT 0,
                        risk_level TEXT NOT NULL DEFAULT 'low'
                    );
                    CREATE TABLE IF NOT EXISTS itsm_tickets (
                        ticket_id TEXT PRIMARY KEY,
                        ticket_type TEXT NOT NULL DEFAULT 'INC',
                        status TEXT NOT NULL DEFAULT 'OPEN',
                        summary TEXT NOT NULL DEFAULT '',
                        affected_host TEXT NOT NULL DEFAULT '',
                        owner TEXT NOT NULL DEFAULT '',
                        window_start TEXT NOT NULL DEFAULT '',
                        window_end TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS containment_state (
                        target_type TEXT NOT NULL,
                        target_val TEXT NOT NULL,
                        action TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'ACTIVE',
                        reason TEXT NOT NULL DEFAULT '',
                        case_id TEXT NOT NULL DEFAULT '',
                        actor TEXT NOT NULL DEFAULT 'SOC Analyst',
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY (target_type, target_val)
                    );
                    """
                )
                conn.executemany(
                    "INSERT OR IGNORE INTO cmdb_assets VALUES (?,?,?,?,?,?,?)",
                    SEED_ASSETS,
                )
                conn.executemany(
                    "INSERT OR IGNORE INTO idp_directory VALUES (?,?,?,?,?,?,?)",
                    SEED_USERS,
                )
                conn.executemany(
                    "INSERT OR IGNORE INTO itsm_tickets VALUES (?,?,?,?,?,?,?,?)",
                    SEED_TICKETS,
                )
        except (sqlite3.Error, OSError):
            pass

    def get_asset(self, host: str) -> Dict[str, Any]:
        hl = str(host or "").strip().lower()
        short = hl.split(".", 1)[0] if hl else ""
        try:
            with self._conn() as conn:
                r = conn.execute(
                    "SELECT * FROM cmdb_assets WHERE lower(host)=? OR lower(host)=? LIMIT 1",
                    (hl, short),
                ).fetchone()
                cont = conn.execute(
                    "SELECT * FROM containment_state WHERE target_type='host' AND lower(target_val)=? AND status='ACTIVE'",
                    (hl,),
                ).fetchone()
                chg = conn.execute(
                    "SELECT ticket_id, summary, window_start, window_end FROM itsm_tickets WHERE ticket_type='CHG' AND status='APPROVED' AND (lower(affected_host)=? OR lower(affected_host)=?) LIMIT 3",
                    (hl, short),
                ).fetchall()
            if r:
                d = dict(r)
                d["expected_tools"] = [x.strip() for x in d["expected_tools"].split(",") if x.strip()]
                d["found"] = True
            else:
                d = {"host": host, "found": False, "os": "unknown", "environment": "unknown", "criticality": "unknown", "owner": "", "department": "", "expected_tools": []}
            d["containment"] = dict(cont) if cont else None
            d["approved_changes"] = [dict(x) for x in chg]
            return d
        except (sqlite3.Error, OSError):
            return {"host": host, "found": False, "containment": None, "approved_changes": []}

    def get_user(self, username: str) -> Dict[str, Any]:
        raw = str(username or "").strip()
        short = raw.rsplit("\\", 1)[-1].split("@", 1)[0].strip().lower()
        if not short:
            return {"username": raw, "found": False}
        try:
            with self._conn() as conn:
                r = conn.execute("SELECT * FROM idp_directory WHERE lower(username)=? LIMIT 1", (short,)).fetchone()
                cont = conn.execute(
                    "SELECT * FROM containment_state WHERE target_type='user' AND lower(target_val)=? AND status='ACTIVE'",
                    (short,),
                ).fetchone()
            if r:
                d = dict(r)
                d["mfa_enabled"] = bool(d["mfa_enabled"])
                d["is_vip"] = bool(d["is_vip"])
                d["found"] = True
            else:
                d = {"username": raw, "found": False, "role": "unknown", "mfa_enabled": None, "is_vip": False, "risk_level": "unknown"}
            d["containment"] = dict(cont) if cont else None
            return d
        except (sqlite3.Error, OSError):
            return {"username": raw, "found": False}

    def lookup_ticket(self, ticket_id: str) -> Dict[str, Any]:
        tid = str(ticket_id or "").strip().upper()
        if not tid:
            return {"ticket_id": "", "verified": False, "found": False}
        try:
            with self._conn() as conn:
                r = conn.execute("SELECT * FROM itsm_tickets WHERE upper(ticket_id)=? LIMIT 1", (tid,)).fetchone()
            if r:
                d = dict(r)
                d["found"] = True
                d["verified"] = True
                return d
            return {"ticket_id": tid, "found": False, "verified": False, "detail": "Ticket ID not found in authoritative ITSM store (possible spoof)."}
        except (sqlite3.Error, OSError):
            return {"ticket_id": tid, "found": False, "verified": False}

    def check_signed_allowlist(self, *, image_path: str = "", signature: str = "", signed: Any = None, sha256: str = "") -> Dict[str, Any]:
        img = str(image_path or "").strip().lower()
        sig = str(signature or "").strip().lower()
        is_signed = signed is True or str(signed or "").strip().lower() == "true"
        reasons: List[str] = []
        if img in TRUSTED_OS_PATHS:
            reasons.append(f"Standard OS binary path: {img}")
        if is_signed and sig in TRUSTED_SIGNATURES:
            reasons.append(f"Trusted OS publisher signature: {signature}")
        allowlisted = bool(reasons)
        return {
            "allowlisted": allowlisted,
            "skip_vt_recommended": allowlisted,
            "image_path": image_path,
            "signature": signature,
            "signed": is_signed,
            "sha256": sha256,
            "reasons": reasons,
        }

    def set_containment(self, *, target_type: str, target_val: str, action: str, reason: str, case_id: str = "", actor: str = "SOC Analyst") -> Dict[str, Any]:
        tt = target_type.strip().lower()
        tv = target_val.strip().lower()
        if tt not in {"host", "user"} or not tv:
            raise ValueError("target_type must be host|user and target_val required")
        now = self._utcnow()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO containment_state(target_type, target_val, action, status, reason, case_id, actor, updated_at)
                   VALUES (?, ?, ?, 'ACTIVE', ?, ?, ?, ?)
                   ON CONFLICT(target_type, target_val) DO UPDATE SET
                     action=excluded.action, status='ACTIVE', reason=excluded.reason,
                     case_id=excluded.case_id, actor=excluded.actor, updated_at=excluded.updated_at""",
                (tt, tv, action.upper(), reason[:500], case_id[:120], actor[:120], now),
            )
            r = conn.execute("SELECT * FROM containment_state WHERE target_type=? AND target_val=?", (tt, tv)).fetchone()
        return dict(r) if r else {}

    def release_containment(self, *, target_type: str, target_val: str, actor: str = "SOC Analyst") -> Optional[Dict[str, Any]]:
        tt = target_type.strip().lower()
        tv = target_val.strip().lower()
        now = self._utcnow()
        with self._conn() as conn:
            r = conn.execute("SELECT * FROM containment_state WHERE target_type=? AND target_val=?", (tt, tv)).fetchone()
            if not r:
                return None
            conn.execute(
                "UPDATE containment_state SET status='RELEASED', actor=?, updated_at=? WHERE target_type=? AND target_val=?",
                (actor[:120], now, tt, tv),
            )
            u = conn.execute("SELECT * FROM containment_state WHERE target_type=? AND target_val=?", (tt, tv)).fetchone()
        return dict(u) if u else None

    def list_containment(self) -> List[Dict[str, Any]]:
        try:
            with self._conn() as conn:
                rows = conn.execute("SELECT * FROM containment_state ORDER BY updated_at DESC LIMIT 100").fetchall()
            return [dict(r) for r in rows]
        except (sqlite3.Error, OSError):
            return []

    def stats(self) -> Dict[str, int]:
        try:
            with self._conn() as conn:
                return {
                    "assets": int(conn.execute("SELECT COUNT(*) FROM cmdb_assets").fetchone()[0]),
                    "users": int(conn.execute("SELECT COUNT(*) FROM idp_directory").fetchone()[0]),
                    "tickets": int(conn.execute("SELECT COUNT(*) FROM itsm_tickets").fetchone()[0]),
                    "active_containments": int(conn.execute("SELECT COUNT(*) FROM containment_state WHERE status='ACTIVE'").fetchone()[0]),
                }
        except (sqlite3.Error, OSError):
            return {"assets": 0, "users": 0, "tickets": 0, "active_containments": 0}
