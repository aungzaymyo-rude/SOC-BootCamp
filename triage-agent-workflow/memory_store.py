"""VaultSOC N10: 4-Tier Trust-Aware Memory Store (SQLite, pure stdlib).

Tiers:
  1. Working Memory   — ephemeral in-RAM per-case bundle (taint-tagged, never auto-promoted).
  2. Episodic Memory  — persistent closed cases, HITL decisions & overrides (`episodic_decisions`).
  3. Semantic Memory  — entity/host/user/process baselines & rule FP-rate profiles
                        (`entity_profiles`, `rule_profiles`; paired with gateway `custom_iocs.db`).
  4. Procedural Memory — versioned read-only playbooks & PBAC policies (managed in code/repo).

Supports `MEMORY_MODE` ablation flag:
  - `M0`: Stateless (no retrieval, no training rows).
  - `M1`: Naive self-memory (unverified records allowed — for paper poisoning ablation only).
  - `M2`: VaultSOC default trust-gated memory (only HITL-verified closures enter retrieval/training).
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class MemoryStore:
    """SQLite-backed trust-gated memory for VaultSOC."""

    def __init__(self, db_path: str | Path, mode: str = "M2") -> None:
        self.db_path = Path(db_path)
        m = str(mode or "M2").strip().upper()
        self.mode = m if m in {"M0", "M1", "M2"} else "M2"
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
                    CREATE TABLE IF NOT EXISTS cases (
                        case_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        hitl_status TEXT NOT NULL DEFAULT '',
                        pipeline_status TEXT NOT NULL DEFAULT '',
                        rule_name TEXT NOT NULL DEFAULT '',
                        datasource TEXT NOT NULL DEFAULT '',
                        host TEXT NOT NULL DEFAULT '',
                        case_json TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_at DESC);

                    CREATE TABLE IF NOT EXISTS episodic_decisions (
                        case_id TEXT PRIMARY KEY,
                        recorded_at TEXT NOT NULL,
                        rule_name TEXT NOT NULL DEFAULT '',
                        datasource TEXT NOT NULL DEFAULT '',
                        playbook_id TEXT NOT NULL DEFAULT '',
                        host TEXT NOT NULL DEFAULT '',
                        user_name TEXT NOT NULL DEFAULT '',
                        process_name TEXT NOT NULL DEFAULT '',
                        parent_process TEXT NOT NULL DEFAULT '',
                        ai_verdict TEXT NOT NULL DEFAULT '',
                        ai_scale TEXT NOT NULL DEFAULT '',
                        ai_confidence INTEGER NOT NULL DEFAULT 50,
                        ai_scores_json TEXT NOT NULL DEFAULT '{}',
                        ai_top_action TEXT NOT NULL DEFAULT '',
                        hitl_decision TEXT NOT NULL DEFAULT '',
                        hitl_actions_json TEXT NOT NULL DEFAULT '{}',
                        is_override INTEGER NOT NULL DEFAULT 0,
                        override_rationale TEXT NOT NULL DEFAULT '',
                        verified INTEGER NOT NULL DEFAULT 0,
                        source TEXT NOT NULL DEFAULT 'hitl',
                        features_json TEXT NOT NULL DEFAULT '{}',
                        summary_text TEXT NOT NULL DEFAULT ''
                    );
                    CREATE INDEX IF NOT EXISTS idx_ep_verified ON episodic_decisions(verified, recorded_at DESC);
                    CREATE INDEX IF NOT EXISTS idx_ep_rule ON episodic_decisions(rule_name, verified);

                    CREATE TABLE IF NOT EXISTS entity_profiles (
                        entity_type TEXT NOT NULL,
                        entity_val TEXT NOT NULL,
                        tp_count INTEGER NOT NULL DEFAULT 0,
                        fp_count INTEGER NOT NULL DEFAULT 0,
                        total_count INTEGER NOT NULL DEFAULT 0,
                        last_seen TEXT NOT NULL,
                        PRIMARY KEY (entity_type, entity_val)
                    );

                    CREATE TABLE IF NOT EXISTS rule_profiles (
                        rule_name TEXT PRIMARY KEY,
                        tp_count INTEGER NOT NULL DEFAULT 0,
                        fp_count INTEGER NOT NULL DEFAULT 0,
                        tune_count INTEGER NOT NULL DEFAULT 0,
                        override_count INTEGER NOT NULL DEFAULT 0,
                        total_reviewed INTEGER NOT NULL DEFAULT 0,
                        last_seen TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS model_state (
                        key TEXT PRIMARY KEY,
                        state_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
        except (sqlite3.Error, OSError):
            pass

    # ------------------------------------------------------------------
    # Case Persistence (replaces RAM-only CASES_DB / N8)
    # ------------------------------------------------------------------
    def save_case(self, case: Dict[str, Any]) -> None:
        cid = str(case.get("case_id") or "")
        if not cid:
            return
        now = self._utcnow()
        alert = case.get("alert") or {}
        det = alert.get("details") if isinstance(alert, dict) else {}
        host = str((det or {}).get("host.name") or (det or {}).get("host") or (det or {}).get("Computer") or "")[:255]
        try:
            blob = json.dumps(case, default=str, ensure_ascii=False)
            with self._conn() as conn:
                conn.execute(
                    """INSERT INTO cases(case_id, created_at, updated_at, hitl_status, pipeline_status, rule_name, datasource, host, case_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(case_id) DO UPDATE SET
                         updated_at=excluded.updated_at,
                         hitl_status=excluded.hitl_status,
                         pipeline_status=excluded.pipeline_status,
                         case_json=excluded.case_json""",
                    (
                        cid,
                        str(case.get("created_at") or now),
                        now,
                        str(case.get("hitl_status") or ""),
                        str(case.get("pipeline_status") or ""),
                        str(case.get("rule_name") or "")[:300],
                        str(case.get("datasource") or "")[:100],
                        host,
                        blob,
                    ),
                )
        except (sqlite3.Error, OSError, TypeError):
            pass

    def load_all_cases(self, limit: int = 500) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        try:
            with self._conn() as conn:
                rows = conn.execute(
                    "SELECT case_id, case_json FROM cases ORDER BY created_at DESC LIMIT ?",
                    (max(1, min(2000, limit)),),
                ).fetchall()
            for r in rows:
                try:
                    c = json.loads(r["case_json"])
                    if isinstance(c, dict):
                        out[r["case_id"]] = c
                except Exception:
                    continue
        except (sqlite3.Error, OSError):
            pass
        return out

    def delete_case(self, case_id: str) -> None:
        try:
            with self._conn() as conn:
                conn.execute("DELETE FROM cases WHERE case_id=?", (case_id,))
        except (sqlite3.Error, OSError):
            pass

    def clear_cases(self, *, scope: str = "all", include_memory: bool = False) -> int:
        try:
            with self._conn() as conn:
                if scope == "queued":
                    cur = conn.execute("DELETE FROM cases WHERE pipeline_status IN ('QUEUED', 'FAILED')")
                else:
                    cur = conn.execute("DELETE FROM cases")
                deleted = int(cur.rowcount or 0)
                if include_memory:
                    conn.execute("DELETE FROM episodic_decisions")
                    conn.execute("DELETE FROM entity_profiles")
                    conn.execute("DELETE FROM rule_profiles")
                    conn.execute("DELETE FROM model_state")
                return deleted
        except (sqlite3.Error, OSError):
            return 0

    # ------------------------------------------------------------------
    # Tier 2: Episodic Memory + Tier 3: Semantic Profiles
    # ------------------------------------------------------------------
    def record_decision(
        self,
        *,
        case_id: str,
        rule_name: str,
        datasource: str,
        playbook_id: str,
        host: str,
        user_name: str,
        process_name: str,
        parent_process: str,
        ai_verdict: str,
        ai_scale: str,
        ai_confidence: int,
        ai_scores: Dict[str, int],
        ai_top_action: str,
        hitl_decision: str,
        hitl_actions: Dict[str, int],
        is_override: bool,
        override_rationale: str,
        verified: bool,
        features: Dict[str, float],
        source: str = "hitl",
    ) -> bool:
        """Store an episodic decision and update Tier 3 profiles if trust gate allows."""
        now = self._utcnow()
        summary = f"{rule_name} | {host} | {user_name} | {parent_process} -> {process_name} | AI:{ai_verdict}({ai_confidence}%) | HITL:{hitl_decision}"
        # Trust gate: in M2, only verified=True enters semantic profiles & training
        allow_semantic = bool(verified) if self.mode == "M2" else (self.mode == "M1")
        try:
            with self._conn() as conn:
                conn.execute(
                    """INSERT INTO episodic_decisions(
                           case_id, recorded_at, rule_name, datasource, playbook_id,
                           host, user_name, process_name, parent_process,
                           ai_verdict, ai_scale, ai_confidence, ai_scores_json, ai_top_action,
                           hitl_decision, hitl_actions_json, is_override, override_rationale,
                           verified, source, features_json, summary_text
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(case_id) DO UPDATE SET
                           recorded_at=excluded.recorded_at,
                           hitl_decision=excluded.hitl_decision,
                           hitl_actions_json=excluded.hitl_actions_json,
                           is_override=excluded.is_override,
                           override_rationale=excluded.override_rationale,
                           verified=excluded.verified,
                           source=excluded.source,
                           features_json=excluded.features_json""",
                    (
                        case_id, now, rule_name[:300], datasource[:80], playbook_id[:40],
                        host[:200], user_name[:200], process_name[:200], parent_process[:200],
                        ai_verdict[:120], ai_scale[:40], int(ai_confidence),
                        json.dumps(ai_scores), ai_top_action[:60],
                        hitl_decision[:80], json.dumps(hitl_actions),
                        1 if is_override else 0, override_rationale[:1000],
                        1 if verified else 0, source[:40],
                        json.dumps(features), summary[:1000],
                    ),
                )
                if allow_semantic:
                    is_tp = 1 if (hitl_actions.get("ESCALATE_IR") == 1 or hitl_decision == "escalated_override" or (ai_scale == "SUSPICIOUS" and hitl_decision != "escalated_override")) else 0
                    is_fp = 1 - is_tp
                    is_tune = 1 if hitl_actions.get("TUNE_RULE") == 1 else 0
                    if rule_name:
                        conn.execute(
                            """INSERT INTO rule_profiles(rule_name, tp_count, fp_count, tune_count, override_count, total_reviewed, last_seen)
                               VALUES (?, ?, ?, ?, ?, 1, ?)
                               ON CONFLICT(rule_name) DO UPDATE SET
                                 tp_count=tp_count+excluded.tp_count,
                                 fp_count=fp_count+excluded.fp_count,
                                 tune_count=tune_count+excluded.tune_count,
                                 override_count=override_count+excluded.override_count,
                                 total_reviewed=total_reviewed+1,
                                 last_seen=excluded.last_seen""",
                            (rule_name[:300], is_tp, is_fp, is_tune, 1 if is_override else 0, now),
                        )
                    for etype, eval_ in (("host", host), ("user", user_name), ("process", process_name)):
                        ev_clean = str(eval_ or "").strip().lower()
                        if ev_clean:
                            conn.execute(
                                """INSERT INTO entity_profiles(entity_type, entity_val, tp_count, fp_count, total_count, last_seen)
                                   VALUES (?, ?, ?, ?, 1, ?)
                                   ON CONFLICT(entity_type, entity_val) DO UPDATE SET
                                     tp_count=tp_count+excluded.tp_count,
                                     fp_count=fp_count+excluded.fp_count,
                                     total_count=total_count+1,
                                     last_seen=excluded.last_seen""",
                                (etype, ev_clean[:200], is_tp, is_fp, now),
                            )
            return True
        except (sqlite3.Error, OSError):
            return False

    def retrieve_similar_episodes(
        self,
        *,
        rule_name: str,
        host: str = "",
        user_name: str = "",
        process_name: str = "",
        k: int = 5,
    ) -> List[Dict[str, Any]]:
        """Retrieve top-k similar past episodes (boosting past overrides)."""
        if self.mode == "M0":
            return []
        try:
            where = "WHERE verified=1" if self.mode == "M2" else ""
            with self._conn() as conn:
                rows = conn.execute(
                    f"""SELECT case_id, recorded_at, rule_name, host, user_name, process_name,
                               ai_verdict, ai_confidence, ai_top_action, hitl_decision,
                               is_override, override_rationale, verified
                        FROM episodic_decisions {where}
                        ORDER BY recorded_at DESC LIMIT 400"""
                ).fetchall()
        except (sqlite3.Error, OSError):
            return []

        rn = rule_name.strip().lower()
        hl = host.strip().lower()
        ul = user_name.strip().lower()
        pl = process_name.strip().lower()
        scored: list[tuple[float, Dict[str, Any]]] = []
        for r in rows:
            score = 0.0
            if rn and str(r["rule_name"]).lower() == rn:
                score += 3.0
            if hl and str(r["host"]).lower() == hl:
                score += 2.0
            if ul and str(r["user_name"]).lower() == ul:
                score += 1.5
            if pl and str(r["process_name"]).lower() == pl:
                score += 2.0
            if score <= 0:
                continue
            if r["is_override"]:
                score += 2.5  # Prioritize past AI mistakes for self-correction
            item = dict(r)
            item["similarity_score"] = round(score, 2)
            scored.append((score, item))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [item for _, item in scored[:k]]

    def get_rule_profile(self, rule_name: str) -> Dict[str, Any]:
        if self.mode == "M0" or not rule_name:
            return {"tp_count": 0, "fp_count": 0, "tune_count": 0, "override_count": 0, "total_reviewed": 0, "fp_rate": 0.0}
        try:
            with self._conn() as conn:
                r = conn.execute("SELECT * FROM rule_profiles WHERE rule_name=?", (rule_name[:300],)).fetchone()
            if r:
                d = dict(r)
                tot = max(1, int(d["total_reviewed"]))
                d["fp_rate"] = round(int(d["fp_count"]) / tot, 4)
                return d
        except (sqlite3.Error, OSError):
            pass
        return {"tp_count": 0, "fp_count": 0, "tune_count": 0, "override_count": 0, "total_reviewed": 0, "fp_rate": 0.0}

    def get_entity_fp_rate(self, *, host: str = "", user_name: str = "", process_name: str = "") -> Dict[str, Any]:
        if self.mode == "M0":
            return {"tp_count": 0, "fp_count": 0, "total_count": 0, "fp_rate": 0.0}
        tp = fp = tot = 0
        try:
            with self._conn() as conn:
                for etype, eval_ in (("host", host), ("user", user_name), ("process", process_name)):
                    ev_clean = str(eval_ or "").strip().lower()
                    if not ev_clean:
                        continue
                    r = conn.execute(
                        "SELECT tp_count, fp_count, total_count FROM entity_profiles WHERE entity_type=? AND entity_val=?",
                        (etype, ev_clean[:200]),
                    ).fetchone()
                    if r:
                        tp += int(r["tp_count"])
                        fp += int(r["fp_count"])
                        tot += int(r["total_count"])
        except (sqlite3.Error, OSError):
            pass
        return {"tp_count": tp, "fp_count": fp, "total_count": tot, "fp_rate": round(fp / tot, 4) if tot else 0.0}

    def get_training_rows(self, limit: int = 1000) -> List[Dict[str, Any]]:
        if self.mode == "M0":
            return []
        where = "WHERE verified=1" if self.mode == "M2" else ""
        try:
            with self._conn() as conn:
                rows = conn.execute(
                    f"""SELECT case_id, features_json, hitl_actions_json, recorded_at
                        FROM episodic_decisions {where}
                        ORDER BY recorded_at ASC LIMIT ?""",
                    (limit,),
                ).fetchall()
            out = []
            for r in rows:
                try:
                    out.append({
                        "case_id": r["case_id"],
                        "features": json.loads(r["features_json"]),
                        "targets": json.loads(r["hitl_actions_json"]),
                    })
                except Exception:
                    continue
            return out
        except (sqlite3.Error, OSError):
            return []

    def save_model_state(self, key: str, state: Dict[str, Any]) -> None:
        try:
            with self._conn() as conn:
                conn.execute(
                    """INSERT INTO model_state(key, state_json, updated_at) VALUES (?, ?, ?)
                       ON CONFLICT(key) DO UPDATE SET state_json=excluded.state_json, updated_at=excluded.updated_at""",
                    (key, json.dumps(state), self._utcnow()),
                )
        except (sqlite3.Error, OSError):
            pass

    def load_model_state(self, key: str) -> Optional[Dict[str, Any]]:
        try:
            with self._conn() as conn:
                r = conn.execute("SELECT state_json FROM model_state WHERE key=?", (key,)).fetchone()
            return json.loads(r["state_json"]) if r else None
        except (sqlite3.Error, OSError, ValueError):
            return None

    def stats(self) -> Dict[str, Any]:
        try:
            with self._conn() as conn:
                cases_n = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
                ep_tot = conn.execute("SELECT COUNT(*) FROM episodic_decisions").fetchone()[0]
                ep_ver = conn.execute("SELECT COUNT(*) FROM episodic_decisions WHERE verified=1").fetchone()[0]
                ov_ver = conn.execute("SELECT COUNT(*) FROM episodic_decisions WHERE verified=1 AND is_override=1").fetchone()[0]
                ent_n = conn.execute("SELECT COUNT(*) FROM entity_profiles").fetchone()[0]
                rule_n = conn.execute("SELECT COUNT(*) FROM rule_profiles").fetchone()[0]
            return {
                "memory_mode": self.mode,
                "db_path": str(self.db_path),
                "persisted_cases": int(cases_n),
                "episodic_total": int(ep_tot),
                "episodic_verified": int(ep_ver),
                "overrides_verified": int(ov_ver),
                "override_rate_pct": round(100.0 * ov_ver / ep_ver, 1) if ep_ver else None,
                "entity_profiles": int(ent_n),
                "rule_profiles": int(rule_n),
            }
        except (sqlite3.Error, OSError):
            return {"memory_mode": self.mode, "persisted_cases": 0, "episodic_total": 0, "episodic_verified": 0}
