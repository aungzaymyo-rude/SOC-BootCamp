"""VaultSOC Backend Research Monitoring & Ground-Truth Evaluation Module (pure stdlib).

Tracks per-case ground-truth labels (dataset, manual, or analyst review), computes
research-grade triage & calibration metrics (confusion matrix, Precision/Recall/F1,
FPR/FNR, MCC, Macro-F1, Raw vs. Final Step-5 Brier Score & ECE, per-model leaderboard,
per-domain & per-playbook stratification, auto-close FNR, override rate, comment
coverage, latency/token efficiency), stores experiment run snapshots, and exports
paper-ready CSV/JSON datasets.
"""

from __future__ import annotations

import csv
import io
import json
import math
import random
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

VALID_LABELS = ("TP_MALICIOUS", "FP_BENIGN", "TP_BENIGN", "UNCERTAIN")
VALID_ACTIONS = ("VERDICT_CLOSE", "TUNE_RULE", "ESCALATE_IR", "REQUEST_INFO")
VALID_SOURCES = ("dataset_label", "manual_ui", "analyst_review", "bulk_import")

_RAW_LABEL_MAP = {
    "tp": "TP_MALICIOUS",
    "tp_malicious": "TP_MALICIOUS",
    "true_positive": "TP_MALICIOUS",
    "true positive": "TP_MALICIOUS",
    "true positive - suspicious": "TP_MALICIOUS",
    "malicious": "TP_MALICIOUS",
    "phishing": "TP_MALICIOUS",
    "phish": "TP_MALICIOUS",
    "attack": "TP_MALICIOUS",
    "cloud_attack": "TP_MALICIOUS",
    "network_web_attack": "TP_MALICIOUS",
    "agentic_attack": "TP_MALICIOUS",
    "artex": "TP_MALICIOUS",
    "suspicious": "TP_MALICIOUS",
    "1": "TP_MALICIOUS",
    "fp": "FP_BENIGN",
    "fp_benign": "FP_BENIGN",
    "benign_fp": "FP_BENIGN",
    "authorized_benign": "FP_BENIGN",
    "false_positive": "FP_BENIGN",
    "false positive": "FP_BENIGN",
    "false positive - benign": "FP_BENIGN",
    "benign": "FP_BENIGN",
    "ham": "FP_BENIGN",
    "legitimate": "FP_BENIGN",
    "normal": "FP_BENIGN",
    "clean": "FP_BENIGN",
    "0": "FP_BENIGN",
    "tp_benign": "TP_BENIGN",
    "true_positive_benign": "TP_BENIGN",
    "true positive - benign": "TP_BENIGN",
    "benign_true_positive": "TP_BENIGN",
    "btp": "TP_BENIGN",
    "uncertain": "UNCERTAIN",
    "unknown": "UNCERTAIN",
    "ambiguous": "UNCERTAIN",
}


def normalize_label(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    key = str(raw).strip().lower()
    if not key:
        return None
    return _RAW_LABEL_MAP.get(key)


def label_to_binary(label: Optional[str]) -> Optional[int]:
    if label == "TP_MALICIOUS":
        return 1
    if label in ("FP_BENIGN", "TP_BENIGN"):
        return 0
    return None


def infer_dataset_ground_truth(case: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """Return (normalized_label, note) if the alert payload carries an embedded dataset label."""
    alert = case.get("alert") or {}
    details = alert.get("details") if isinstance(alert, dict) else {}
    if not isinstance(details, dict):
        details = {}
    for k in ("ground_truth", "gt_label", "attack_label", "label", "expected_verdict"):
        if k in details and details[k] not in (None, ""):
            norm = normalize_label(details[k])
            if norm:
                return norm, f"Embedded dataset field `{k}={details[k]}`"
    return None


def infer_hitl_ground_truth(case: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """Infer a weak ground-truth label from a verified human analyst decision (not auto-closed)."""
    hr = case.get("human_review")
    if not isinstance(hr, dict):
        return None
    if hr.get("actor_type") == "auto_react" or str(hr.get("reviewer") or "").startswith("VaultSOC Auto-React"):
        return None
    if hr.get("memory_verified") is False:
        return None
    decision = str(hr.get("decision") or "").lower()
    if decision not in ("approved_all", "approved_verdict_only", "escalated_override"):
        return None
    sr = case.get("structured_result") or {}
    cd = case.get("confidence_detail") or sr.get("confidence_detail") or {}
    scale = str(cd.get("scale") or "").upper()
    if not scale:
        v = str(sr.get("verdict") or "").lower()
        scale = "BENIGN" if ("false positive" in v or "benign" in v) else "SUSPICIOUS"
    if decision == "escalated_override":
        return "TP_MALICIOUS", f"Escalated by analyst ({hr.get('reviewer') or 'Analyst'})"
    if decision in ("approved_all", "approved_verdict_only"):
        if scale == "BENIGN":
            return "FP_BENIGN", f"Approved benign verdict by {hr.get('reviewer') or 'Analyst'}"
        return "TP_MALICIOUS", f"Approved suspicious verdict by {hr.get('reviewer') or 'Analyst'}"
    return None


def infer_domain(case: Dict[str, Any]) -> str:
    ds = str(case.get("datasource") or "").lower()
    pb = str(case.get("playbook_id") or "")
    alert = case.get("alert") or {}
    det = (alert.get("details") if isinstance(alert, dict) else None) or {}
    os_val = str(det.get("_os") or det.get("_product") or "").lower()
    if pb == "PB-012" or ds in ("agentic", "artex") or bool(det.get("_agentic_framework")):
        return "agentic"
    if pb == "PB-011" or os_val in ("cloud", "aws", "azure", "okta") or ds in ("cloud", "aws", "cloudtrail", "azure", "okta"):
        return "cloud"
    if ds == "email" or os_val == "email" or pb == "PB-001":
        return "email"
    if ds in ("zeek", "network", "dns") or os_val == "zeek" or pb == "PB-007":
        return "zeek"
    if os_val == "linux" or ds in ("linux", "auditd", "sysmon_linux", "linux_sysmon", "syslog"):
        return "linux"
    if os_val == "windows" or ds in ("sysmon", "windows", "security", "powershell", "system", "endpoint", "process"):
        return "windows"
    return "other"


def _case_prediction(case: Dict[str, Any]) -> Tuple[int, float, float, bool, int, int, str]:
    """Return (pred_bin, p_mal_raw, p_mal_final, capped, raw_conf, final_conf, scale)."""
    sr = case.get("structured_result") or {}
    cd = case.get("confidence_detail") or sr.get("confidence_detail") or {}
    verdict = str(sr.get("verdict") or "").lower()
    scale = str(cd.get("scale") or "").upper()
    if scale not in ("BENIGN", "SUSPICIOUS"):
        scale = "BENIGN" if ("false positive" in verdict or "benign" in verdict) else "SUSPICIOUS"
    raw_conf = int(cd.get("raw_confidence") if cd.get("raw_confidence") is not None else (sr.get("confidence") or 50))
    final_conf = int(cd.get("confidence") if cd.get("confidence") is not None else raw_conf)
    raw_conf = max(0, min(99, raw_conf))
    final_conf = max(0, min(99, final_conf))
    capped = bool(cd.get("capped") or (final_conf < raw_conf))
    if scale == "SUSPICIOUS":
        p_raw = raw_conf / 100.0
        p_fin = final_conf / 100.0
        pred_bin = 1
    else:
        p_raw = 1.0 - (raw_conf / 100.0)
        p_fin = 1.0 - (final_conf / 100.0)
        pred_bin = 0
    return pred_bin, p_raw, p_fin, capped, raw_conf, final_conf, scale


def _safe_div(num: float, den: float) -> Optional[float]:
    return (num / den) if den else None


def _round_opt(val: Optional[float], digits: int = 4) -> Optional[float]:
    return round(val, digits) if val is not None else None


def _ece(probs: List[float], labels: List[int], n_bins: int = 10) -> Optional[float]:
    n = len(probs)
    if n == 0:
        return None
    ece_sum = 0.0
    for b in range(n_bins):
        lo = b / n_bins
        hi = (b + 1) / n_bins
        idxs = [i for i, p in enumerate(probs) if (lo <= p <= hi if b == n_bins - 1 else lo <= p < hi)]
        if not idxs:
            continue
        avg_p = sum(probs[i] for i in idxs) / len(idxs)
        avg_y = sum(labels[i] for i in idxs) / len(idxs)
        ece_sum += (len(idxs) / n) * abs(avg_p - avg_y)
    return ece_sum


def _brier(probs: List[float], labels: List[int]) -> Optional[float]:
    if not probs:
        return None
    return sum((p - y) ** 2 for p, y in zip(probs, labels)) / len(probs)


def _percentile(sorted_vals: List[float], pct: float) -> Optional[float]:
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * pct
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def _binary_summary(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    y_list: List[int] = []
    p_raw_list: List[float] = []
    p_fin_list: List[float] = []
    capped_cnt = 0
    cap_helped = 0
    cap_hurt = 0
    for r in rows:
        y = r["y"]
        pred = r["pred"]
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 1:
            fp += 1
        elif y == 0 and pred == 0:
            tn += 1
        elif y == 1 and pred == 0:
            fn += 1
        y_list.append(y)
        p_raw_list.append(r["p_raw"])
        p_fin_list.append(r["p_fin"])
        if r["capped"]:
            capped_cnt += 1
            err_raw = (r["p_raw"] - y) ** 2
            err_fin = (r["p_fin"] - y) ** 2
            if err_fin < err_raw - 1e-9:
                cap_helped += 1
            elif err_fin > err_raw + 1e-9:
                cap_hurt += 1

    n = len(rows)
    acc = _safe_div(tp + tn, n)
    prec = _safe_div(tp, tp + fp)
    rec = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * prec * rec, prec + rec) if (prec is not None and rec is not None and (prec + rec) > 0) else (0.0 if n else None)
    fpr = _safe_div(fp, fp + tn)
    fnr = _safe_div(fn, fn + tp)
    spec = _safe_div(tn, tn + fp)
    bal_acc = ((rec + spec) / 2.0) if (rec is not None and spec is not None) else None
    mcc_den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = _safe_div((tp * tn) - (fp * fn), mcc_den) if mcc_den > 0 else None
    base_rate = _safe_div(tp + fn, n)
    raw_brier = _brier(p_raw_list, y_list)
    fin_brier = _brier(p_fin_list, y_list)
    raw_ece = _ece(p_raw_list, y_list)
    fin_ece = _ece(p_fin_list, y_list)
    return {
        "n": n,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": _round_opt(acc),
        "precision": _round_opt(prec),
        "recall": _round_opt(rec),
        "f1": _round_opt(f1),
        "fpr": _round_opt(fpr),
        "fnr": _round_opt(fnr),
        "specificity": _round_opt(spec),
        "balanced_accuracy": _round_opt(bal_acc),
        "mcc": _round_opt(mcc),
        "base_rate": _round_opt(base_rate),
        "raw_brier": _round_opt(raw_brier),
        "final_brier": _round_opt(fin_brier),
        "brier_delta": _round_opt((raw_brier - fin_brier) if (raw_brier is not None and fin_brier is not None) else None),
        "raw_ece": _round_opt(raw_ece),
        "final_ece": _round_opt(fin_ece),
        "ece_delta": _round_opt((raw_ece - fin_ece) if (raw_ece is not None and fin_ece is not None) else None),
        "capped_count": capped_cnt,
        "capped_rate": _round_opt(_safe_div(capped_cnt, n)),
        "cap_helped": cap_helped,
        "cap_hurt": cap_hurt,
    }


class ResearchMonitor:
    """SQLite-backed ground truth & experiment snapshot store."""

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
                    CREATE TABLE IF NOT EXISTS ground_truth (
                        case_id TEXT PRIMARY KEY,
                        label TEXT NOT NULL,
                        expected_action TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL DEFAULT 'manual_ui',
                        notes TEXT NOT NULL DEFAULT '',
                        labeled_by TEXT NOT NULL DEFAULT 'Researcher',
                        labeled_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_gt_source ON ground_truth(source);

                    CREATE TABLE IF NOT EXISTS eval_snapshots (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at TEXT NOT NULL,
                        tag TEXT NOT NULL,
                        notes TEXT NOT NULL DEFAULT '',
                        memory_mode TEXT NOT NULL DEFAULT '',
                        auto_react_mode TEXT NOT NULL DEFAULT '',
                        metrics_json TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_snap_created ON eval_snapshots(created_at DESC);
                    """
                )
        except (sqlite3.Error, OSError):
            pass

    def set_label(
        self,
        *,
        case_id: str,
        label: str,
        expected_action: str = "",
        source: str = "manual_ui",
        notes: str = "",
        labeled_by: str = "Researcher",
    ) -> Dict[str, Any]:
        norm = normalize_label(label)
        if not norm:
            raise ValueError(f"Invalid label '{label}'. Must be one of {VALID_LABELS}.")
        act = str(expected_action or "").strip().upper()
        if act and act not in VALID_ACTIONS:
            raise ValueError(f"Invalid expected_action '{act}'.")
        src = source if source in VALID_SOURCES else "manual_ui"
        now = self._utcnow()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO ground_truth(case_id, label, expected_action, source, notes, labeled_by, labeled_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(case_id) DO UPDATE SET
                     label=excluded.label, expected_action=excluded.expected_action,
                     source=excluded.source, notes=excluded.notes,
                     labeled_by=excluded.labeled_by, labeled_at=excluded.labeled_at""",
                (case_id.strip(), norm, act, src, str(notes or "")[:1000], str(labeled_by or "Researcher")[:150], now),
            )
            r = conn.execute("SELECT * FROM ground_truth WHERE case_id=?", (case_id.strip(),)).fetchone()
        return dict(r) if r else {}

    def delete_label(self, case_id: str) -> bool:
        try:
            with self._conn() as conn:
                cur = conn.execute("DELETE FROM ground_truth WHERE case_id=?", (case_id.strip(),))
            return cur.rowcount > 0
        except (sqlite3.Error, OSError):
            return False

    def get_all_labels(self, source_filter: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        try:
            with self._conn() as conn:
                if source_filter and source_filter in VALID_SOURCES:
                    rows = conn.execute("SELECT * FROM ground_truth WHERE source=?", (source_filter,)).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM ground_truth").fetchall()
            return {str(r["case_id"]): dict(r) for r in rows}
        except (sqlite3.Error, OSError):
            return {}

    def auto_label_cases(self, cases: Iterable[Dict[str, Any]], *, include_hitl: bool = False, overwrite: bool = False) -> Dict[str, Any]:
        existing = self.get_all_labels()
        added_dataset = 0
        added_hitl = 0
        skipped = 0
        for c in cases:
            cid = str(c.get("case_id") or "")
            if not cid:
                continue
            if cid in existing and not overwrite:
                skipped += 1
                continue
            ds_gt = infer_dataset_ground_truth(c)
            if ds_gt:
                self.set_label(case_id=cid, label=ds_gt[0], source="dataset_label", notes=ds_gt[1], labeled_by="Auto-Labeler (Dataset)")
                added_dataset += 1
                continue
            if include_hitl:
                h_gt = infer_hitl_ground_truth(c)
                if h_gt:
                    self.set_label(case_id=cid, label=h_gt[0], source="analyst_review", notes=h_gt[1], labeled_by="Auto-Labeler (HITL)")
                    added_hitl += 1
        return {
            "added_dataset": added_dataset,
            "added_hitl": added_hitl,
            "skipped_existing": skipped,
            "total_labels": len(self.get_all_labels()),
        }

    def save_snapshot(self, *, tag: str, notes: str = "", memory_mode: str = "", auto_react_mode: str = "", metrics: Dict[str, Any]) -> Dict[str, Any]:
        now = self._utcnow()
        clean_tag = str(tag or "").strip()[:120] or f"run-{now[:19]}"
        with self._conn() as conn:
            cur = conn.execute(
                """INSERT INTO eval_snapshots(created_at, tag, notes, memory_mode, auto_react_mode, metrics_json)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (now, clean_tag, str(notes or "")[:500], memory_mode[:20], auto_react_mode[:40], json.dumps(metrics, ensure_ascii=False)),
            )
            r = conn.execute("SELECT * FROM eval_snapshots WHERE id=?", (cur.lastrowid,)).fetchone()
        return self._snap_row(r) if r else {}

    def list_snapshots(self, limit: int = 50) -> List[Dict[str, Any]]:
        try:
            with self._conn() as conn:
                rows = conn.execute("SELECT * FROM eval_snapshots ORDER BY id DESC LIMIT ?", (max(1, min(200, limit)),)).fetchall()
            return [self._snap_row(r) for r in rows]
        except (sqlite3.Error, OSError):
            return []

    def _snap_row(self, r: sqlite3.Row) -> Dict[str, Any]:
        d = dict(r)
        try:
            d["metrics"] = json.loads(d.pop("metrics_json", "{}"))
        except Exception:
            d["metrics"] = {}
        return d

    def compute_metrics(
        self,
        cases: Iterable[Dict[str, Any]],
        *,
        source_filter: Optional[str] = None,
        engine_filter: str = "llm_only",
    ) -> Dict[str, Any]:
        case_list = list(cases)
        gt_map = self.get_all_labels(source_filter=source_filter if source_filter in VALID_SOURCES else None)
        eng_mode = engine_filter if engine_filter in ("llm_only", "fallback_only", "all") else "llm_only"

        scored_rows: List[Dict[str, Any]] = []
        audit_rows: List[Dict[str, Any]] = []
        llm_completed_total = 0
        fallback_completed_total = 0
        fallback_excluded_count = 0
        llm_excluded_count = 0
        uncertain_count = 0
        reviewed_count = 0
        human_count = 0
        auto_react_count = 0
        override_count = 0
        comment_count = 0
        spoof_count = 0
        prov_ioc_cases = 0
        ver_ioc_cases = 0
        durations: List[float] = []
        total_tokens = 0
        token_cases = 0
        auto_closed_total = 0
        auto_closed_benign_labeled = 0
        auto_closed_fn = 0
        action_eval = 0
        action_correct = 0

        by_model_all: Dict[str, Dict[str, Any]] = {}
        by_model_rows: Dict[str, List[Dict[str, Any]]] = {}
        by_domain_rows: Dict[str, List[Dict[str, Any]]] = {}
        by_domain_counts: Dict[str, int] = {}
        by_playbook_rows: Dict[str, List[Dict[str, Any]]] = {}
        by_playbook_counts: Dict[str, int] = {}
        source_counts: Dict[str, int] = {}
        label_counts: Dict[str, int] = {}

        action_brier_acc: Dict[str, List[float]] = {a: [] for a in VALID_ACTIONS}

        for c in case_list:
            cid = str(c.get("case_id") or "")
            pipe = str(c.get("pipeline_status") or "")
            if pipe in ("QUEUED", "PROCESSING"):
                continue
            raw_model = str(c.get("model_used") or "").strip()
            is_llm_case = bool(c.get("llm_used")) and bool(raw_model) and not raw_model.lower().startswith("deterministic")
            if is_llm_case:
                llm_completed_total += 1
            else:
                fallback_completed_total += 1
            if eng_mode == "llm_only" and not is_llm_case:
                fallback_excluded_count += 1
                continue
            if eng_mode == "fallback_only" and is_llm_case:
                llm_excluded_count += 1
                continue
            model = raw_model or "Deterministic (no LLM)"
            domain = infer_domain(c)
            pb_id = str(c.get("playbook_id") or "PB-003")
            pred_bin, p_raw, p_fin, capped, raw_conf, final_conf, scale = _case_prediction(c)
            sr = c.get("structured_result") or {}
            cd = c.get("confidence_detail") or sr.get("confidence_detail") or {}
            dr = c.get("decision_recommendation") or {}
            hr = c.get("human_review") if isinstance(c.get("human_review"), dict) else None
            tok = int((c.get("token_usage") or {}).get("total_tokens") or 0)
            dur = c.get("duration_ms")

            m_stat = by_model_all.setdefault(model, {"cases": 0, "durations": [], "tokens": 0, "reviewed": 0, "overrides": 0})
            m_stat["cases"] += 1
            if isinstance(dur, (int, float)) and dur >= 0:
                durations.append(float(dur))
                m_stat["durations"].append(float(dur))
            if tok > 0:
                total_tokens += tok
                token_cases += 1
                m_stat["tokens"] += tok

            by_domain_counts[domain] = by_domain_counts.get(domain, 0) + 1
            by_playbook_counts[pb_id] = by_playbook_counts.get(pb_id, 0) + 1

            if cd.get("spoofed_ticket_flag"):
                spoof_count += 1
            if cd.get("provisional_ioc_hits"):
                prov_ioc_cases += 1
            ioc_ctx = c.get("custom_ioc_context") or {}
            if any(((h.get("record") or {}).get("trust_tier") == "VERIFIED") for h in (ioc_ctx.get("hits") or []) if isinstance(h, dict)):
                ver_ioc_cases += 1

            actor_type = ""
            reviewer = ""
            agent_name = ""
            reason = ""
            if hr:
                reviewed_count += 1
                m_stat["reviewed"] += 1
                reviewer = str(hr.get("reviewer") or "")
                actor_type = str(hr.get("actor_type") or ("auto_react" if reviewer.startswith("VaultSOC Auto-React") else "human"))
                agent_name = str(hr.get("agent_name") or (f"Auto-React · {model}" if actor_type == "auto_react" else f"HITL ({reviewer})"))
                reason = str(hr.get("reason") or hr.get("analyst_notes") or "").strip()
                if actor_type == "auto_react":
                    auto_react_count += 1
                    auto_closed_total += 1
                else:
                    human_count += 1
                if hr.get("is_override"):
                    override_count += 1
                    m_stat["overrides"] += 1
                if reason and reason.lower() != "no comment provided":
                    comment_count += 1

                # Per-action Brier against HITL decision
                scores = dr.get("scores") or {}
                dec = str(hr.get("decision") or "").lower()
                susp = scale == "SUSPICIOUS"
                if dec == "escalated_override":
                    targets = {"VERDICT_CLOSE": 0, "TUNE_RULE": 0, "ESCALATE_IR": 1, "REQUEST_INFO": 0}
                elif dec == "approved_all":
                    targets = {"VERDICT_CLOSE": 1, "TUNE_RULE": 0 if susp else 1, "ESCALATE_IR": 1 if susp else 0, "REQUEST_INFO": 0}
                else:
                    targets = {"VERDICT_CLOSE": 1, "TUNE_RULE": 0, "ESCALATE_IR": 1 if susp else 0, "REQUEST_INFO": 0}
                for a in VALID_ACTIONS:
                    if a in scores:
                        action_brier_acc[a].append((float(scores[a]) / 100.0 - targets[a]) ** 2)

            gt = gt_map.get(cid)
            gt_label = gt["label"] if gt else ""
            gt_source = gt["source"] if gt else ""
            y = label_to_binary(gt_label) if gt else None
            correct_bin: Optional[bool] = None
            if gt:
                source_counts[gt_source] = source_counts.get(gt_source, 0) + 1
                label_counts[gt_label] = label_counts.get(gt_label, 0) + 1
                if gt_label == "UNCERTAIN":
                    uncertain_count += 1
                if gt.get("expected_action") and dr.get("primary_action"):
                    action_eval += 1
                    if dr.get("primary_action") == gt.get("expected_action"):
                        action_correct += 1

            if y is not None:
                correct_bin = (pred_bin == y)
                row = {"case_id": cid, "y": y, "pred": pred_bin, "p_raw": p_raw, "p_fin": p_fin, "capped": capped}
                scored_rows.append(row)
                by_model_rows.setdefault(model, []).append(row)
                by_domain_rows.setdefault(domain, []).append(row)
                by_playbook_rows.setdefault(pb_id, []).append(row)
                if hr and actor_type == "auto_react" and str(hr.get("decision") or "") in ("approved_verdict_only", "approved_all") and scale == "BENIGN":
                    auto_closed_benign_labeled += 1
                    if y == 1:
                        auto_closed_fn += 1

            audit_rows.append({
                "case_id": cid,
                "created_at": c.get("created_at") or "",
                "rule_name": c.get("rule_name") or "",
                "domain": domain,
                "playbook_id": pb_id,
                "model_used": model,
                "is_llm": is_llm_case,
                "triage_engine": "llm_agentic" if is_llm_case else "deterministic_fallback",
                "ai_verdict": sr.get("verdict") or "",
                "ai_scale": scale,
                "raw_conf": raw_conf,
                "final_conf": final_conf,
                "capped": capped,
                "primary_action": dr.get("primary_action") or "",
                "hitl_status": c.get("hitl_status") or "",
                "decision": (hr or {}).get("decision") or "",
                "actor_type": actor_type,
                "reviewer": reviewer,
                "agent_name": agent_name,
                "decision_model": (hr or {}).get("model_used") or model,
                "reason": reason,
                "ground_truth": gt_label,
                "gt_source": gt_source,
                "gt_notes": (gt or {}).get("notes") or "",
                "expected_action": (gt or {}).get("expected_action") or "",
                "correct_binary": correct_bin,
                "duration_ms": dur,
                "total_tokens": tok,
                "has_embedded_label": infer_dataset_ground_truth(c) is not None,
            })

        overall = _binary_summary(scored_rows)
        domain_table = {}
        for dom in sorted(set(by_domain_counts) | set(by_domain_rows)):
            s = _binary_summary(by_domain_rows.get(dom, []))
            s["total_cases"] = by_domain_counts.get(dom, 0)
            domain_table[dom] = s

        macro_f1_vals = [v["f1"] for v in domain_table.values() if v["n"] > 0 and v["f1"] is not None]
        macro_ece_vals = [v["final_ece"] for v in domain_table.values() if v["n"] > 0 and v["final_ece"] is not None]

        model_leaderboard = []
        for m, st in by_model_all.items():
            s = _binary_summary(by_model_rows.get(m, []))
            ds_sorted = sorted(st["durations"])
            model_leaderboard.append({
                "model": m,
                "total_cases": st["cases"],
                "reviewed": st["reviewed"],
                "overrides": st["overrides"],
                "override_rate": _round_opt(_safe_div(st["overrides"], st["reviewed"])),
                "avg_latency_ms": round(sum(ds_sorted) / len(ds_sorted), 1) if ds_sorted else None,
                "total_tokens": st["tokens"],
                "avg_tokens": round(st["tokens"] / st["cases"], 1) if st["cases"] and st["tokens"] else 0,
                **s,
            })
        model_leaderboard.sort(key=lambda x: (-(x["f1"] if x["f1"] is not None else -1.0), -x["n"], -x["total_cases"]))

        playbook_table = {}
        for pb in sorted(set(by_playbook_counts) | set(by_playbook_rows)):
            s = _binary_summary(by_playbook_rows.get(pb, []))
            s["total_cases"] = by_playbook_counts.get(pb, 0)
            playbook_table[pb] = s

        d_sorted = sorted(durations)
        audit_rows.sort(key=lambda r: r["created_at"], reverse=True)

        total_completed_all = llm_completed_total + fallback_completed_total
        return {
            "generated_at": self._utcnow(),
            "source_filter": source_filter or "all",
            "engine_filter": eng_mode,
            "counts": {
                "total_cases": len(case_list),
                "completed_cases": len(audit_rows),
                "completed_all_engines": total_completed_all,
                "llm_completed_cases": llm_completed_total,
                "fallback_completed_cases": fallback_completed_total,
                "llm_coverage_pct": round(100.0 * llm_completed_total / total_completed_all, 1) if total_completed_all else None,
                "fallback_excluded_count": fallback_excluded_count,
                "llm_excluded_count": llm_excluded_count,
                "labeled_total": len(scored_rows) + uncertain_count,
                "labeled_binary": len(scored_rows),
                "labeled_uncertain": uncertain_count,
                "unlabeled": max(0, len(audit_rows) - len(scored_rows) - uncertain_count),
                "by_source": source_counts,
                "by_label": label_counts,
            },
            "overall": {
                **overall,
                "macro_f1_domains": _round_opt(sum(macro_f1_vals) / len(macro_f1_vals)) if macro_f1_vals else None,
                "macro_ece_domains": _round_opt(sum(macro_ece_vals) / len(macro_ece_vals)) if macro_ece_vals else None,
            },
            "decisions": {
                "reviewed_count": reviewed_count,
                "human_count": human_count,
                "auto_react_count": auto_react_count,
                "override_count": override_count,
                "override_rate": _round_opt(_safe_div(override_count, reviewed_count)),
                "comment_count": comment_count,
                "comment_coverage": _round_opt(_safe_div(comment_count, reviewed_count)),
                "action_eval_count": action_eval,
                "action_accuracy": _round_opt(_safe_div(action_correct, action_eval)),
                "per_action_brier": {a: _round_opt(sum(v) / len(v)) if v else None for a, v in action_brier_acc.items()},
            },
            "safety": {
                "auto_closed_total": auto_closed_total,
                "auto_closed_benign_labeled": auto_closed_benign_labeled,
                "auto_closed_fn": auto_closed_fn,
                "auto_closed_fnr": _round_opt(_safe_div(auto_closed_fn, auto_closed_benign_labeled)),
                "spoofed_ticket_caught": spoof_count,
                "provisional_ioc_cases": prov_ioc_cases,
                "verified_ioc_cases": ver_ioc_cases,
            },
            "efficiency": {
                "mean_latency_ms": round(sum(d_sorted) / len(d_sorted), 1) if d_sorted else None,
                "median_latency_ms": round(_percentile(d_sorted, 0.50), 1) if d_sorted else None,
                "p95_latency_ms": round(_percentile(d_sorted, 0.95), 1) if d_sorted else None,
                "total_tokens": total_tokens,
                "mean_tokens_per_llm_case": round(total_tokens / token_cases, 1) if token_cases else 0,
                "llm_cases": token_cases,
            },
            "by_model": model_leaderboard,
            "by_domain": domain_table,
            "by_playbook": playbook_table,
            "cases": audit_rows[:500],
        }

    def export_csv(
        self,
        cases: Iterable[Dict[str, Any]],
        *,
        source_filter: Optional[str] = None,
        engine_filter: str = "llm_only",
    ) -> str:
        metrics = self.compute_metrics(cases, source_filter=source_filter, engine_filter=engine_filter)
        cols = [
            "case_id", "created_at", "rule_name", "domain", "playbook_id",
            "triage_engine", "model_used", "ai_verdict", "ai_scale", "raw_conf", "final_conf", "capped",
            "primary_action", "hitl_status", "decision", "actor_type", "reviewer",
            "agent_name", "decision_model", "reason", "ground_truth", "gt_source",
            "gt_notes", "expected_action", "correct_binary", "duration_ms", "total_tokens",
        ]
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for row in metrics["cases"]:
            w.writerow(row)
        return buf.getvalue()

    def compute_conformal_gate(
        self,
        cases: Iterable[Dict[str, Any]],
        *,
        alpha: float = 0.05,
        min_n: int = 20,
        threshold: float = 0.95,
        source_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        """N5: Clopper-Pearson 95% lower-bound auto-close gate on BENIGN predictions."""
        gt_map = self.get_all_labels(source_filter=source_filter if source_filter in VALID_SOURCES else None)
        bands = {"0-69": [0, 0], "70-89": [0, 0], "90-94": [0, 0], "95-97": [0, 0], "98-99": [0, 0]}
        tot_k = tot_n = 0
        for c in cases:
            cid = str(c.get("case_id") or "")
            gt = gt_map.get(cid)
            if not gt:
                continue
            y = label_to_binary(gt["label"])
            if y is None:
                continue
            pred_bin, _, _, _, _, final_conf, scale = _case_prediction(c)
            if scale != "BENIGN" or pred_bin != 0:
                continue
            correct = 1 if y == 0 else 0
            tot_n += 1
            tot_k += correct
            if final_conf < 70:
                bk = "0-69"
            elif final_conf < 90:
                bk = "70-89"
            elif final_conf < 95:
                bk = "90-94"
            elif final_conf < 98:
                bk = "95-97"
            else:
                bk = "98-99"
            bands[bk][0] += correct
            bands[bk][1] += 1
        out_bands: Dict[str, Any] = {}
        for bk, (k, n) in bands.items():
            lb = clopper_pearson_lower(k, n, alpha=alpha)
            out_bands[bk] = {
                "correct": k,
                "n": n,
                "observed_acc": _round_opt(_safe_div(k, n)),
                "lower_bound": round(lb, 4) if lb is not None else None,
                "safe_to_auto_close": bool(n >= min_n and lb is not None and lb >= threshold),
            }
        ov_lb = clopper_pearson_lower(tot_k, tot_n, alpha=alpha)
        return {
            "alpha": alpha,
            "min_n": min_n,
            "threshold": threshold,
            "overall": {
                "correct": tot_k,
                "n": tot_n,
                "observed_acc": _round_opt(_safe_div(tot_k, tot_n)),
                "lower_bound": round(ov_lb, 4) if ov_lb is not None else None,
                "safe_to_auto_close": bool(tot_n >= min_n and ov_lb is not None and ov_lb >= threshold),
            },
            "bands": out_bands,
        }


def _binom_tail_ge(k: int, n: int, p: float) -> float:
    """Exact P(Bin(n, p) >= k) in log-space using math.lgamma."""
    if k <= 0:
        return 1.0
    if k > n or p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    lp = math.log(p)
    lq = math.log(1.0 - p)
    lg_n1 = math.lgamma(n + 1)
    total = 0.0
    for i in range(k, n + 1):
        term = lg_n1 - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq
        if term > -700:
            total += math.exp(term)
    return min(1.0, total)


def clopper_pearson_lower(k: int, n: int, alpha: float = 0.05) -> Optional[float]:
    """One-sided (1 - alpha) Clopper-Pearson lower confidence bound for binomial k/n."""
    if n <= 0:
        return None
    if k <= 0:
        return 0.0
    lo, hi = 0.0, 1.0
    for _ in range(45):
        mid = (lo + hi) / 2.0
        if _binom_tail_ge(k, n, mid) > alpha:
            hi = mid
        else:
            lo = mid
    return lo


def mcnemar_test(a_correct: List[bool], b_correct: List[bool]) -> Dict[str, Any]:
    """Paired McNemar's test (with Edwards continuity correction) for two models on the same alerts."""
    b01 = b10 = 0
    for a, b in zip(a_correct, b_correct):
        if a and not b:
            b10 += 1
        elif b and not a:
            b01 += 1
    disc = b01 + b10
    if disc == 0:
        return {"b10_a_only": 0, "b01_b_only": 0, "chi2": 0.0, "p_value": 1.0}
    chi2 = (abs(b10 - b01) - 1.0) ** 2 / disc if abs(b10 - b01) > 0 else 0.0
    p_val = math.erfc(math.sqrt(chi2 / 2.0))
    return {"b10_a_only": b10, "b01_b_only": b01, "chi2": round(chi2, 4), "p_value": round(p_val, 6)}


def bootstrap_ci(items: List[Any], metric_fn: Any, *, n_boot: int = 400, alpha: float = 0.05, seed: int = 42) -> Optional[Tuple[float, float]]:
    """Non-parametric percentile bootstrap (1 - alpha) confidence interval."""
    n = len(items)
    if n < 2:
        return None
    rng = random.Random(seed)
    vals: List[float] = []
    for _ in range(n_boot):
        sample = [items[rng.randrange(n)] for _ in range(n)]
        v = metric_fn(sample)
        if v is not None:
            vals.append(float(v))
    if len(vals) < 10:
        return None
    vals.sort()
    lo = _percentile(vals, alpha / 2.0)
    hi = _percentile(vals, 1.0 - alpha / 2.0)
    return (round(lo, 4), round(hi, 4)) if (lo is not None and hi is not None) else None


def _parse_iso(ts: Any) -> Optional[float]:
    if not ts:
        return None
    try:
        s = str(ts).strip().replace("Z", "+00:00")
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def cluster_cases_to_incidents(cases: Iterable[Dict[str, Any]], *, window_minutes: int = 60) -> List[Dict[str, Any]]:
    """N6: Group related alerts into kill-chain incidents by (host, entity) within a time window."""
    win_sec = max(60, int(window_minutes) * 60)
    enriched = []
    for c in cases:
        det = ((c.get("alert") or {}).get("details")) or {}
        if not isinstance(det, dict):
            det = {}
        host = str(det.get("host.name") or det.get("host") or det.get("Computer") or det.get("Hostname") or "").strip().lower()
        user = str(det.get("user.name") or det.get("User") or det.get("user") or "").strip().lower().rsplit("\\", 1)[-1]
        pguid = str(det.get("ProcessGuid") or det.get("process.entity_id") or "").strip().lower()
        proc = str(det.get("process.name") or det.get("Image") or det.get("comm") or "").strip().lower().replace("\\", "/").rsplit("/", 1)[-1]
        ts = _parse_iso((c.get("alert") or {}).get("timestamp") or det.get("UtcTime") or c.get("created_at"))
        keys = set()
        if host and pguid:
            keys.add(f"hp:{host}|{pguid}")
        if host and user and user not in ("-", ""):
            keys.add(f"hu:{host}|{user}")
        if host and proc:
            keys.add(f"hx:{host}|{proc}")
        if not keys and host:
            keys.add(f"h:{host}")
        enriched.append((ts or 0.0, host, user, keys, c))
    enriched.sort(key=lambda x: x[0])

    clusters: List[Dict[str, Any]] = []
    for ts, host, user, keys, c in enriched:
        placed = None
        for cl in reversed(clusters):
            if ts and cl["end_ts"] and (ts - cl["end_ts"]) > win_sec:
                continue
            if keys and (keys & cl["keys"]):
                placed = cl
                break
        if placed is None:
            placed = {
                "incident_id": f"INC-CL-{len(clusters)+1:04d}",
                "start_ts": ts,
                "end_ts": ts,
                "keys": set(keys),
                "hosts": set(),
                "users": set(),
                "rules": set(),
                "techniques": set(),
                "tactics": set(),
                "max_sev": "LOW",
                "cases": [],
            }
            clusters.append(placed)
        placed["end_ts"] = max(placed["end_ts"], ts)
        placed["keys"].update(keys)
        if host:
            placed["hosts"].add(host)
        if user and user != "-":
            placed["users"].add(user)
        if c.get("rule_name"):
            placed["rules"].add(str(c["rule_name"]))
        det = ((c.get("alert") or {}).get("details")) or {}
        if isinstance(det, dict):
            if det.get("rule_mitre_technique"):
                placed["techniques"].add(str(det["rule_mitre_technique"]))
            if det.get("rule_mitre_tactic"):
                placed["tactics"].add(str(det["rule_mitre_tactic"]))
        sev = str(c.get("severity") or "MEDIUM").upper()
        if _SEV_RANK.get(sev, 1) > _SEV_RANK.get(placed["max_sev"], 1):
            placed["max_sev"] = sev
        placed["cases"].append({
            "case_id": c.get("case_id"),
            "rule_name": c.get("rule_name"),
            "playbook_id": c.get("playbook_id"),
            "severity": sev,
            "verdict": (c.get("structured_result") or {}).get("verdict"),
            "hitl_status": c.get("hitl_status"),
            "created_at": c.get("created_at"),
        })

    out = []
    for cl in clusters:
        out.append({
            "incident_id": cl["incident_id"],
            "alert_count": len(cl["cases"]),
            "severity": cl["max_sev"],
            "hosts": sorted(cl["hosts"]),
            "users": sorted(cl["users"]),
            "unique_rules": sorted(cl["rules"]),
            "mitre_tactics": sorted(cl["tactics"]),
            "mitre_techniques": sorted(cl["techniques"]),
            "cases": cl["cases"],
        })
    out.sort(key=lambda x: (-x["alert_count"], -_SEV_RANK.get(x["severity"], 1)))
    return out
