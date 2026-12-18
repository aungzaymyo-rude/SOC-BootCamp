"""VaultSOC N9: Step 5.5 Self-Learning Multi-Action Decision Agent (pure stdlib).

Separates *state belief* (verdict + capped confidence from Step 5) from
*multi-label action recommendations* (independent 0–99% probabilities — NOT
forced to sum to 100%, because an analyst can both Close as FP AND Tune):
  - `VERDICT_CLOSE`  : Close alert with verdict only
  - `TUNE_RULE`      : Propose/apply rule exclusion (guarded by N3 dry-run)
  - `ESCALATE_IR`    : Escalate to Tier 2/3 IR or isolate/contain
  - `REQUEST_INFO`   : Defer / ask user / gather more telemetry (conformal abstention)

Safe closed-loop learning:
  - Cold start (`n < 30`): transparent cost-sensitive expected-utility prior.
  - Online learned (`n >= 30`): 4 L2-regularized binary logistic regression heads
    trained strictly on `MemoryStore.get_training_rows()` (HITL-verified only in `M2`),
    blended with the prior via shrinkage `w = n / (n + 50)`.
  - Shadow rollback: before committing updated weights, checks rolling Brier score
    on the latest 20% holdout slice; rolls back if calibration degrades by > 0.03.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple

try:
    from memory_store import MemoryStore
except ImportError:  # pragma: no cover
    from .memory_store import MemoryStore  # type: ignore

ACTIONS: Tuple[Tuple[str, str], ...] = (
    ("VERDICT_CLOSE", "Verdict Only"),
    ("TUNE_RULE", "Approve & Tune"),
    ("ESCALATE_IR", "Escalate"),
    ("REQUEST_INFO", "Gather More Info"),
)

FEATURE_NAMES: Tuple[str, ...] = (
    "conf_norm",
    "is_suspicious",
    "is_benign",
    "steps_ratio",
    "ind_count_norm",
    "vt_mal",
    "vt_clean",
    "ioc_verified",
    "ioc_provisional",
    "is_rare",
    "is_common",
    "rule_fp_rate",
    "entity_fp_rate",
    "prior_override_flag",
    "spoofed_ticket",
    "has_proposed_tuning",
)

MIN_TRAIN_SAMPLES = 30
MODEL_STATE_KEY = "decision_agent_logreg_v1"


def _sigmoid(z: float) -> float:
    z = max(-20.0, min(20.0, z))
    return 1.0 / (1.0 + math.exp(-z))


def _clamp_prob(p: float) -> float:
    return max(0.01, min(0.99, float(p)))


def hitl_to_action_targets(hitl_decision: str, ai_scale: str) -> Dict[str, int]:
    """Map an analyst HITL decision + AI verdict scale to 4 binary action targets."""
    dec = (hitl_decision or "").strip().lower()
    susp = (ai_scale or "").strip().upper() == "SUSPICIOUS"
    if dec == "escalated_override":
        return {"VERDICT_CLOSE": 0, "TUNE_RULE": 0, "ESCALATE_IR": 1, "REQUEST_INFO": 0}
    if dec == "approved_all":
        if susp:
            return {"VERDICT_CLOSE": 1, "TUNE_RULE": 0, "ESCALATE_IR": 1, "REQUEST_INFO": 0}
        return {"VERDICT_CLOSE": 1, "TUNE_RULE": 1, "ESCALATE_IR": 0, "REQUEST_INFO": 0}
    # approved_verdict_only
    if susp:
        return {"VERDICT_CLOSE": 1, "TUNE_RULE": 0, "ESCALATE_IR": 1, "REQUEST_INFO": 0}
    return {"VERDICT_CLOSE": 1, "TUNE_RULE": 0, "ESCALATE_IR": 0, "REQUEST_INFO": 0}


def extract_features(
    *,
    confidence_detail: Dict[str, Any],
    vt_context: Dict[str, Any],
    playbook_context: Dict[str, Any],
    custom_ioc_context: Optional[Dict[str, Any]],
    rule_tuning: Optional[Dict[str, Any]],
    rule_profile: Dict[str, Any],
    entity_profile: Dict[str, Any],
    similar_episodes: List[Dict[str, Any]],
) -> Dict[str, float]:
    conf = float(confidence_detail.get("confidence") or 50) / 100.0
    scale = str(confidence_detail.get("scale") or "SUSPICIOUS").upper()
    s_done = float(confidence_detail.get("steps_completed") or 0)
    s_tot = max(1.0, float(confidence_detail.get("steps_total") or 1))
    inds = confidence_detail.get("malicious_indicators") or []
    prov_hits = confidence_detail.get("provisional_ioc_hits") or []
    ver_ioc = 0.0
    if isinstance(custom_ioc_context, dict):
        for h in custom_ioc_context.get("hits") or []:
            rec = (h.get("record") or {}) if isinstance(h, dict) else {}
            if str(rec.get("trust_tier") or "").upper() == "VERIFIED" and str(rec.get("verdict") or "").upper() in {"MALICIOUS", "SUSPICIOUS"}:
                ver_ioc = 1.0
                break
    vt_mal = 1.0 if int((vt_context or {}).get("malicious_count") or 0) > 0 else 0.0
    vt_clean = 1.0 if (vt_context or {}).get("status") == "ok" and int((vt_context or {}).get("checked_count") or 0) > 0 and vt_mal == 0.0 else 0.0
    prev = (playbook_context or {}).get("prevalence") or {}
    rarity = str(prev.get("rarity") or "").upper()
    has_override = 1.0 if any(e.get("is_override") for e in similar_episodes) else 0.0
    proposed = str((rule_tuning or {}).get("proposed_condition") or "").strip()
    has_tune = 1.0 if (proposed and proposed.lower() not in {"none", "n/a", "no change", "no tuning required"}) else 0.0

    return {
        "conf_norm": round(conf, 4),
        "is_suspicious": 1.0 if scale == "SUSPICIOUS" else 0.0,
        "is_benign": 1.0 if scale == "BENIGN" else 0.0,
        "steps_ratio": round(s_done / s_tot, 4),
        "ind_count_norm": round(min(1.0, len(inds) / 4.0), 4),
        "vt_mal": vt_mal,
        "vt_clean": vt_clean,
        "ioc_verified": ver_ioc,
        "ioc_provisional": 1.0 if len(prov_hits) > 0 else 0.0,
        "is_rare": 1.0 if "RARE" in rarity else 0.0,
        "is_common": 1.0 if rarity == "COMMON" else 0.0,
        "rule_fp_rate": float(rule_profile.get("fp_rate") or 0.0),
        "entity_fp_rate": float(entity_profile.get("fp_rate") or 0.0),
        "prior_override_flag": has_override,
        "spoofed_ticket": 1.0 if confidence_detail.get("spoofed_ticket_flag") else 0.0,
        "has_proposed_tuning": has_tune,
    }


def _prior_probabilities(
    f: Dict[str, float],
    rule_profile: Dict[str, Any],
    similar_episodes: List[Dict[str, Any]],
) -> Tuple[Dict[str, float], Dict[str, List[str]]]:
    """Transparent cost-sensitive expected-utility prior (cold start)."""
    reasons: Dict[str, List[str]] = {aid: [] for aid, _ in ACTIONS}

    # 1. VERDICT_CLOSE
    if f["is_benign"] > 0.5:
        p_close = 0.25 + 0.65 * f["conf_norm"] + 0.08 * f["steps_ratio"] - 0.25 * f["ind_count_norm"] - 0.20 * f["prior_override_flag"]
        if f["conf_norm"] >= 0.85:
            reasons["VERDICT_CLOSE"].append(f"High calibrated benign confidence ({int(f['conf_norm']*100)}%)")
        if f["entity_fp_rate"] >= 0.6:
            p_close += 0.06
            reasons["VERDICT_CLOSE"].append(f"Entity prior FP rate {int(f['entity_fp_rate']*100)}%")
    else:
        p_close = 0.15 + 0.20 * f["conf_norm"] - 0.20 * f["ind_count_norm"] - 0.20 * f["vt_mal"]
        if f["vt_mal"] > 0.5 or f["ind_count_norm"] >= 0.5:
            reasons["VERDICT_CLOSE"].append("Active malicious indicators — do not close without escalation")

    # 2. TUNE_RULE
    if f["is_benign"] > 0.5 and f["ind_count_norm"] == 0.0 and f["spoofed_ticket"] == 0.0:
        p_tune = 0.15 + 0.35 * f["has_proposed_tuning"] + 0.35 * f["rule_fp_rate"] + 0.15 * f["is_common"]
        if f["has_proposed_tuning"] > 0.5:
            reasons["TUNE_RULE"].append("Draft exclusion ready for dry-run verification")
        if int(rule_profile.get("total_reviewed") or 0) >= 2 and f["rule_fp_rate"] >= 0.5:
            reasons["TUNE_RULE"].append(f"Rule FP rate {int(f['rule_fp_rate']*100)}% ({rule_profile['fp_count']}/{rule_profile['total_reviewed']} verified)")
        if f["is_common"] > 0.5:
            reasons["TUNE_RULE"].append("COMMON 30-day fleet prevalence")
    else:
        p_tune = 0.05 + 0.08 * f["rule_fp_rate"]
        reasons["TUNE_RULE"].append("Suspicious alert — avoid tuning unless confirmed FP")

    # 3. ESCALATE_IR (asymmetric FN cost -> elevated floor whenever suspicious)
    if f["is_suspicious"] > 0.5:
        p_esc = 0.40 + 0.45 * f["conf_norm"] + 0.18 * f["vt_mal"] + 0.15 * f["ioc_verified"] + 0.12 * f["ind_count_norm"] + 0.08 * f["is_rare"]
        if f["vt_mal"] > 0.5:
            reasons["ESCALATE_IR"].append("VirusTotal malicious verdict")
        if f["ioc_verified"] > 0.5:
            reasons["ESCALATE_IR"].append("Matched VERIFIED Custom IOC")
        if f["ind_count_norm"] >= 0.5:
            reasons["ESCALATE_IR"].append("Multiple independent malicious indicators")
        if f["is_rare"] > 0.5:
            reasons["ESCALATE_IR"].append("RARE_FIRST_SEEN in 30d fleet prevalence")
    else:
        p_esc = 0.06 + 0.30 * f["ind_count_norm"] + 0.25 * f["prior_override_flag"] + 0.20 * f["spoofed_ticket"]
        if f["prior_override_flag"] > 0.5:
            reasons["ESCALATE_IR"].append("Similar past case was overridden by an analyst")

    # 4. REQUEST_INFO / DEFER (uncertainty & taint abstention)
    uncertainty = 1.0 - abs(2.0 * f["conf_norm"] - 1.0)
    p_req = 0.12 + 0.35 * (1.0 - f["steps_ratio"]) + 0.25 * uncertainty + 0.25 * f["spoofed_ticket"] + 0.20 * f["ioc_provisional"]
    if f["steps_ratio"] < 0.99:
        reasons["REQUEST_INFO"].append(f"Incomplete playbook steps ({int(f['steps_ratio']*100)}%)")
    if f["spoofed_ticket"] > 0.5:
        reasons["REQUEST_INFO"].append("Possible spoofed ticket ID found inside raw log text")
    if f["ioc_provisional"] > 0.5:
        reasons["REQUEST_INFO"].append("Unverified IOC hit — run deeper check or verify in Tool Vault")

    # Apply past override adjustment
    for ep in similar_episodes[:2]:
        if ep.get("is_override") and ep.get("ai_top_action") == "VERDICT_CLOSE":
            p_close -= 0.15
            p_esc += 0.18
            reasons["VERDICT_CLOSE"].append(f"Penalized: prior override on {ep['case_id']}")

    probs = {
        "VERDICT_CLOSE": _clamp_prob(p_close),
        "TUNE_RULE": _clamp_prob(p_tune),
        "ESCALATE_IR": _clamp_prob(p_esc),
        "REQUEST_INFO": _clamp_prob(p_req),
    }
    for aid in reasons:
        if not reasons[aid]:
            reasons[aid].append("Baseline cost-sensitive triage policy")
    return probs, reasons


def _fit_logreg(xs: List[List[float]], ys: List[int], *, lr: float = 0.25, l2: float = 0.1, epochs: int = 120) -> Tuple[List[float], float]:
    d = len(FEATURE_NAMES)
    w = [0.0] * d
    b = 0.0
    n = max(1, len(xs))
    for _ in range(epochs):
        gw = [0.0] * d
        gb = 0.0
        for x, y in zip(xs, ys):
            z = b + sum(wi * xi for wi, xi in zip(w, x))
            err = _sigmoid(z) - float(y)
            gb += err
            for j in range(d):
                gw[j] += err * x[j]
        for j in range(d):
            w[j] -= lr * ((gw[j] / n) + l2 * w[j])
        b -= lr * (gb / n)
    return w, b


def _brier_score(weights: Dict[str, Any], rows: List[Dict[str, Any]]) -> float:
    if not rows:
        return 0.0
    total = 0.0
    cnt = 0
    for r in rows:
        x = [float(r["features"].get(fn, 0.0)) for fn in FEATURE_NAMES]
        for aid, _ in ACTIONS:
            head = weights.get(aid)
            if not head:
                continue
            z = float(head["b"]) + sum(float(wi) * xi for wi, xi in zip(head["w"], x))
            p = _sigmoid(z)
            y = float(r["targets"].get(aid, 0))
            total += (p - y) ** 2
            cnt += 1
    return total / max(1, cnt)


class DecisionAgent:
    """Step 5.5 self-learning multi-action decision recommender."""

    def __init__(self, memory: MemoryStore) -> None:
        self.memory = memory
        self.state: Dict[str, Any] = self.memory.load_model_state(MODEL_STATE_KEY) or {
            "weights": {},
            "trained_on": 0,
            "holdout_brier": None,
            "rollback_count": 0,
            "updates": 0,
        }

    def recommend(
        self,
        *,
        rule_name: str,
        host: str,
        user_name: str,
        process_name: str,
        confidence_detail: Dict[str, Any],
        vt_context: Dict[str, Any],
        playbook_context: Dict[str, Any],
        custom_ioc_context: Optional[Dict[str, Any]] = None,
        rule_tuning: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        rule_prof = self.memory.get_rule_profile(rule_name)
        ent_prof = self.memory.get_entity_fp_rate(host=host, user_name=user_name, process_name=process_name)
        similar = self.memory.retrieve_similar_episodes(
            rule_name=rule_name, host=host, user_name=user_name, process_name=process_name, k=5
        )
        feats = extract_features(
            confidence_detail=confidence_detail,
            vt_context=vt_context,
            playbook_context=playbook_context,
            custom_ioc_context=custom_ioc_context,
            rule_tuning=rule_tuning,
            rule_profile=rule_prof,
            entity_profile=ent_prof,
            similar_episodes=similar,
        )
        prior_p, reasons = _prior_probabilities(feats, rule_prof, similar)

        n_trained = int(self.state.get("trained_on") or 0)
        weights = self.state.get("weights") or {}
        blend_w = (n_trained / (n_trained + 50.0)) if (n_trained >= MIN_TRAIN_SAMPLES and weights and self.memory.mode != "M0") else 0.0

        final_p: Dict[str, float] = {}
        x_vec = [feats[fn] for fn in FEATURE_NAMES]
        for aid, _ in ACTIONS:
            if blend_w > 0.0 and aid in weights:
                head = weights[aid]
                z = float(head["b"]) + sum(float(wi) * xi for wi, xi in zip(head["w"], x_vec))
                learned = _clamp_prob(_sigmoid(z))
                final_p[aid] = _clamp_prob((1.0 - blend_w) * prior_p[aid] + blend_w * learned)
            else:
                final_p[aid] = prior_p[aid]

        # Conformal-style abstention check when Close & Escalate are both high/ambiguous
        conformal_defer = (abs(final_p["VERDICT_CLOSE"] - final_p["ESCALATE_IR"]) < 0.12 and final_p["ESCALATE_IR"] >= 0.35) or feats["spoofed_ticket"] > 0.5
        if conformal_defer and final_p["REQUEST_INFO"] < 0.55:
            final_p["REQUEST_INFO"] = 0.55

        action_list = [
            {
                "id": aid,
                "label": label,
                "score": max(1, min(99, int(round(final_p[aid] * 100)))),
                "reasons": reasons[aid][:3],
            }
            for aid, label in ACTIONS
        ]
        action_list_sorted = sorted(action_list, key=lambda a: a["score"], reverse=True)
        primary = action_list_sorted[0]["id"]

        cited_overrides = [
            {
                "case_id": e["case_id"],
                "ai_verdict": e["ai_verdict"],
                "ai_confidence": e["ai_confidence"],
                "hitl_decision": e["hitl_decision"],
                "rationale": e.get("override_rationale") or "",
            }
            for e in similar
            if e.get("is_override")
        ][:3]

        missing_steps = [
            str(sc.get("step") or "")
            for sc in (confidence_detail.get("step_checks") or [])
            if isinstance(sc, dict) and not sc.get("completed")
        ]
        scores_map = {a["id"]: a["score"] for a in action_list}
        target_ctx = f"{host or 'this host'}" + (f" ({process_name})" if process_name else "")
        details_bits: List[str] = []
        if feats["vt_mal"] > 0.5:
            details_bits.append("a malicious VirusTotal hit")
        if feats["ioc_verified"] > 0.5:
            details_bits.append("a verified Custom IOC match")
        if feats["ioc_provisional"] > 0.5:
            details_bits.append("an unverified IOC match")
        if feats["is_rare"] > 0.5:
            details_bits.append("first-seen/rare process prevalence")
        if feats["spoofed_ticket"] > 0.5:
            details_bits.append("a suspected spoofed ticket ID in raw telemetry")
        if cited_overrides:
            details_bits.append(f"a prior analyst override ({cited_overrides[0]['case_id']})")
        if missing_steps:
            details_bits.append(f"incomplete step(s): {', '.join(missing_steps[:2])}")
        if int(rule_prof.get("total_reviewed") or 0) >= 2 and feats["rule_fp_rate"] >= 0.5:
            details_bits.append(f"a {int(feats['rule_fp_rate']*100)}% historical FP rate on this rule")
        ev_phrase = ", ".join(details_bits[:3]) if details_bits else f"{int(feats['conf_norm']*100)}% calibrated verdict confidence"

        if primary == "ESCALATE_IR":
            opinion = f"Recommend escalating ({scores_map['ESCALATE_IR']}%). Activity on {target_ctx} shows {ev_phrase}. Do not close or suppress the rule without Tier 2/3 review."
        elif primary == "TUNE_RULE":
            opinion = f"Recommend approving & tuning ({scores_map['TUNE_RULE']}%). Alert on {target_ctx} appears benign with {ev_phrase}; confirm dry-run shows 0 TPs blinded before applying."
        elif primary == "VERDICT_CLOSE":
            opinion = f"Recommend closing with verdict only ({scores_map['VERDICT_CLOSE']}%). Evidence on {target_ctx} points to benign activity ({ev_phrase}) without enough FP volume to justify tuning yet."
        else:
            opinion = f"Recommend gathering more info ({scores_map['REQUEST_INFO']}%). Current evidence on {target_ctx} is inconclusive due to {ev_phrase}. Click 'Gather More Info' to pull wider SIEM & tool context."

        if scores_map["REQUEST_INFO"] >= 40 and primary != "REQUEST_INFO" and (missing_steps or feats["ioc_provisional"] > 0.5):
            opinion += " Optional: click 'Gather More Info' first to close remaining telemetry gaps."

        return {
            "actions": action_list,
            "scores": scores_map,
            "primary_action": primary,
            "opinion": opinion,
            "missing_steps": missing_steps,
            "conformal_defer": conformal_defer,
            "regime": "blended_online" if blend_w > 0.0 else "cold_start_prior",
            "blend_weight": round(blend_w, 3),
            "verified_samples": n_trained,
            "holdout_brier": self.state.get("holdout_brier"),
            "rollback_count": int(self.state.get("rollback_count") or 0),
            "memory_mode": self.memory.mode,
            "cited_overrides": cited_overrides,
            "similar_cases_count": len(similar),
            "features": feats,
        }

    def maybe_retrain(self) -> Dict[str, Any]:
        """Safely retrain 4 binary heads on verified episodes with shadow Brier rollback."""
        if self.memory.mode == "M0":
            return {"status": "skipped_stateless"}
        rows = self.memory.get_training_rows(limit=1000)
        n = len(rows)
        if n < MIN_TRAIN_SAMPLES:
            return {"status": "cold_start", "samples": n, "required": MIN_TRAIN_SAMPLES}

        split = max(1, int(n * 0.8))
        train_rows = rows[:split]
        val_rows = rows[split:] or rows[-max(5, n // 5):]

        xs = [[float(r["features"].get(fn, 0.0)) for fn in FEATURE_NAMES] for r in train_rows]
        cand_weights: Dict[str, Any] = {}
        for aid, _ in ACTIONS:
            ys = [int(r["targets"].get(aid, 0)) for r in train_rows]
            w, b = _fit_logreg(xs, ys)
            cand_weights[aid] = {"w": [round(v, 5) for v in w], "b": round(b, 5)}

        new_brier = round(_brier_score(cand_weights, val_rows), 4)
        old_weights = self.state.get("weights") or {}
        old_brier = _brier_score(old_weights, val_rows) if old_weights else None

        if old_brier is not None and new_brier > old_brier + 0.03:
            self.state["rollback_count"] = int(self.state.get("rollback_count") or 0) + 1
            self.memory.save_model_state(MODEL_STATE_KEY, self.state)
            return {
                "status": "rolled_back",
                "samples": n,
                "old_brier": round(old_brier, 4),
                "new_brier": new_brier,
                "rollback_count": self.state["rollback_count"],
            }

        self.state = {
            "weights": cand_weights,
            "trained_on": n,
            "holdout_brier": new_brier,
            "rollback_count": int(self.state.get("rollback_count") or 0),
            "updates": int(self.state.get("updates") or 0) + 1,
        }
        self.memory.save_model_state(MODEL_STATE_KEY, self.state)
        return {"status": "updated", "samples": n, "holdout_brier": new_brier}

    def status(self) -> Dict[str, Any]:
        n = int(self.state.get("trained_on") or 0)
        return {
            "regime": "blended_online" if n >= MIN_TRAIN_SAMPLES and self.state.get("weights") else "cold_start_prior",
            "trained_on": n,
            "min_samples": MIN_TRAIN_SAMPLES,
            "blend_weight": round(n / (n + 50.0), 3) if n >= MIN_TRAIN_SAMPLES else 0.0,
            "holdout_brier": self.state.get("holdout_brier"),
            "updates": int(self.state.get("updates") or 0),
            "rollback_count": int(self.state.get("rollback_count") or 0),
        }
