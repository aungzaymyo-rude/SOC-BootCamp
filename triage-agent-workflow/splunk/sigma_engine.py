"""Fast, EventID-indexed Sigma YAML rule evaluator for VaultSOC.

Supports single-event Sigma detection logic and the modifiers present across
SigmaHQ's corpus (`contains`, `endswith`, `startswith`, `all`, `re`, `windash`,
`cidr`, `base64`, `base64offset`, `cased`, `exists`, and wildcard `*`/`?`).
Rules requiring unsupported stateful features (`fieldref`, pipe aggregations,
`near`, or `correlation`) are skipped cleanly and counted in `skipped_reasons`.
"""

from __future__ import annotations

import base64
import fnmatch
import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

try:
    from log_normalizer import dispatch_buckets
except ImportError:
    from splunk.log_normalizer import dispatch_buckets  # type: ignore


UNSUPPORTED_MODIFIERS = {"fieldref", "utf16le", "utf16be", "utf16", "wide", "expand", "gt", "gte", "lt", "lte"}
WINDASH_CHARS = ("-", "/", "\u2013", "\u2014", "\u2015")
COND_TOKEN_RE = re.compile(
    r"\s*(\(|\)|\ball\s+of\s+them\b|\b1\s+of\s+them\b|\ball\s+of\s+[A-Za-z0-9_*]+|\b1\s+of\s+[A-Za-z0-9_*]+|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_]+)",
    re.I,
)


def _expand_windash(text: str) -> list[str]:
    """Expand Sigma `|windash` hyphens to `-`, `/`, en-dash, em-dash, horizontal bar."""
    if "-" not in text:
        return [text]
    return [text.replace("-", ch) for ch in WINDASH_CHARS]


def _base64offset_variants(text: str) -> list[str]:
    """Compute the 3 byte-offset Base64 substrings for Sigma `|base64offset`."""
    raw = text.encode("utf-8", errors="ignore")
    variants: list[str] = []
    for pad in (0, 1, 2):
        enc = base64.b64encode((b"\x00" * pad) + raw).decode("ascii")
        start = (0, 2, 3)[pad]
        trimmed = enc[start:].rstrip("=")
        if trimmed:
            variants.append(trimmed.lower())
    return variants


def _has_wildcard(s: str) -> bool:
    return "*" in s or "?" in s


def _wildcard_to_regex(pattern: str, *, mode: str, cased: bool) -> re.Pattern[str]:
    """Translate a Sigma wildcard string into a compiled regex."""
    # Escape everything except * and ?
    parts: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n and pattern[i + 1] in ("*", "?", "\\"):
            parts.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
        i += 1
    body = "".join(parts)
    if mode == "exact":
        rx = f"^{body}$"
    elif mode == "startswith":
        rx = f"^{body}"
    elif mode == "endswith":
        rx = f"{body}$"
    else:  # contains
        rx = body
    flags = re.DOTALL if cased else (re.IGNORECASE | re.DOTALL)
    return re.compile(rx, flags)


class _EventView:
    """Lazy lowercase/string view over an event dict to avoid copying every field."""

    __slots__ = ("raw", "_lower_keys", "_str_cache", "_low_cache")

    def __init__(self, raw: dict[str, Any]) -> None:
        self.raw = raw
        self._lower_keys: dict[str, Any] | None = None
        self._str_cache: dict[str, str | None] = {}
        self._low_cache: dict[str, str | None] = {}

    def get_raw(self, field_name: str, field_lower: str) -> Any:
        if field_name in self.raw:
            return self.raw[field_name]
        if self._lower_keys is None:
            self._lower_keys = {k.lower(): v for k, v in self.raw.items()}
        return self._lower_keys.get(field_lower)

    def get_str(self, field_name: str, field_lower: str) -> str | None:
        if field_lower in self._str_cache:
            return self._str_cache[field_lower]
        val = self.get_raw(field_name, field_lower)
        if val is None:
            self._str_cache[field_lower] = None
            return None
        s = val if isinstance(val, str) else str(val)
        self._str_cache[field_lower] = s
        return s

    def get_lower(self, field_name: str, field_lower: str) -> str | None:
        if field_lower in self._low_cache:
            return self._low_cache[field_lower]
        s = self.get_str(field_name, field_lower)
        low = s.lower() if s is not None else None
        self._low_cache[field_lower] = low
        return low


MatcherFn = Callable[[_EventView], bool]


def _compile_field_predicate(raw_key: str, raw_val: Any) -> MatcherFn:
    """Compile a single `Field|mod1|mod2: value` Sigma predicate into a fast closure."""
    parts = raw_key.split("|")
    field_name = parts[0]
    field_lower = field_name.lower()
    mods = [m.lower() for m in parts[1:]]

    for m in mods:
        if m in UNSUPPORTED_MODIFIERS:
            raise ValueError(f"unsupported_modifier:{m}")

    require_all = "all" in mods
    cased = "cased" in mods
    windash = "windash" in mods

    if "exists" in mods:
        want = bool(raw_val)

        def _exists(ev: _EventView) -> bool:
            return (ev.get_raw(field_name, field_lower) is not None) is want

        return _exists

    # Normalize value to list
    values = raw_val if isinstance(raw_val, list) else [raw_val]

    # Null check (`Field: null`)
    if len(values) == 1 and values[0] is None:
        def _is_null(ev: _EventView) -> bool:
            v = ev.get_raw(field_name, field_lower)
            return v is None or v == ""

        return _is_null

    if "cidr" in mods:
        nets = []
        for v in values:
            if v is not None:
                nets.append(ipaddress.ip_network(str(v), strict=False))

        def _cidr(ev: _EventView) -> bool:
            s = ev.get_str(field_name, field_lower)
            if not s:
                return False
            try:
                ip = ipaddress.ip_address(s.strip())
            except ValueError:
                return False
            if require_all:
                return all(ip in n for n in nets)
            return any(ip in n for n in nets)

        return _cidr

    if "re" in mods:
        regexes: list[re.Pattern[str]] = []
        flags = 0 if cased else re.IGNORECASE
        for v in values:
            if v is not None:
                try:
                    regexes.append(re.compile(str(v), flags))
                except re.error as exc:
                    raise ValueError(f"invalid_regex:{exc}") from exc

        def _re_match(ev: _EventView) -> bool:
            s = ev.get_str(field_name, field_lower)
            if s is None:
                return False
            if require_all:
                return all(rx.search(s) is not None for rx in regexes)
            return any(rx.search(s) is not None for rx in regexes)

        return _re_match

    # Determine string comparison mode
    if "contains" in mods:
        mode = "contains"
    elif "startswith" in mods:
        mode = "startswith"
    elif "endswith" in mods:
        mode = "endswith"
    else:
        mode = "exact"

    # Build expanded string list (or list-of-groups when require_all + windash/base64offset)
    allow_null = any(v is None for v in values)
    use_groups = require_all and (windash or "base64offset" in mods)
    groups: list[list[str]] = []
    str_vals: list[str] = []
    for v in values:
        if v is None:
            continue
        sv = str(v)
        if "base64offset" in mods:
            expanded = _base64offset_variants(sv)
            mode = "contains"
        elif "base64" in mods:
            expanded = [base64.b64encode(sv.encode("utf-8", errors="ignore")).decode("ascii")]
        elif windash:
            expanded = _expand_windash(sv)
        else:
            expanded = [sv]
        if use_groups:
            groups.append([x if cased else x.lower() for x in expanded])
        else:
            str_vals.extend(expanded)

    if use_groups:
        compiled_groups = [tuple(g) for g in groups if g]

        def _all_groups(ev: _EventView) -> bool:
            s = ev.get_str(field_name, field_lower) if cased else ev.get_lower(field_name, field_lower)
            if s is None or s == "":
                return allow_null
            if mode == "startswith":
                return all(s.startswith(g) for g in compiled_groups)
            if mode == "endswith":
                return all(s.endswith(g) for g in compiled_groups)
            if mode == "exact":
                return all(s in g for g in compiled_groups)
            return all(any(n in s for n in g) for g in compiled_groups)

        return _all_groups

    if not cased:
        str_vals = [x.lower() for x in str_vals]

    # Split plain literals from wildcard patterns (only in non-base64 modes)
    plain: list[str] = []
    wild: list[re.Pattern[str]] = []
    for sv in str_vals:
        if mode == "exact" and _has_wildcard(sv):
            wild.append(_wildcard_to_regex(sv, mode="exact", cased=cased))
        elif mode in ("contains", "startswith", "endswith") and _has_wildcard(sv):
            wild.append(_wildcard_to_regex(sv, mode=mode, cased=cased))
        else:
            plain.append(sv)

    # Fast C-speed paths for the 95% case (no wildcards, no require_all, no null)
    if not wild and not require_all and not allow_null and not cased:
        if mode == "exact":
            if len(plain) == 1:
                target = plain[0]
                return lambda ev: ev.get_lower(field_name, field_lower) == target
            target_set = frozenset(plain)
            return lambda ev: ev.get_lower(field_name, field_lower) in target_set
        if mode == "endswith":
            target_tup = tuple(plain)
            return lambda ev: (s := ev.get_lower(field_name, field_lower)) is not None and s.endswith(target_tup)
        if mode == "startswith":
            target_tup = tuple(plain)
            return lambda ev: (s := ev.get_lower(field_name, field_lower)) is not None and s.startswith(target_tup)
        if mode == "contains":
            if len(plain) == 1:
                needle = plain[0]
                return lambda ev: (s := ev.get_lower(field_name, field_lower)) is not None and needle in s
            needles = tuple(plain)
            return lambda ev: (s := ev.get_lower(field_name, field_lower)) is not None and any(n in s for n in needles)

    plain_tup = tuple(plain)
    plain_set = frozenset(plain)

    def _general(ev: _EventView) -> bool:
        s = ev.get_str(field_name, field_lower) if cased else ev.get_lower(field_name, field_lower)
        if s is None or s == "":
            return allow_null
        if require_all:
            # All items must match
            if mode == "contains":
                ok_p = all(n in s for n in plain_tup)
            elif mode == "startswith":
                ok_p = all(s.startswith(n) for n in plain_tup)
            elif mode == "endswith":
                ok_p = all(s.endswith(n) for n in plain_tup)
            else:
                ok_p = all(s == n for n in plain_tup)
            if not ok_p:
                return False
            return all(rx.search(s) is not None for rx in wild)
        # Any item matches
        if plain_tup:
            if mode == "contains":
                if any(n in s for n in plain_tup):
                    return True
            elif mode == "startswith":
                if s.startswith(plain_tup):
                    return True
            elif mode == "endswith":
                if s.endswith(plain_tup):
                    return True
            else:
                if s in plain_set:
                    return True
        if wild and any(rx.search(s) is not None for rx in wild):
            return True
        return False

    return _general


def _compile_selection(node: Any) -> MatcherFn:
    """Compile a Sigma selection/filter block (dict, list of dicts, or list of keywords)."""
    if isinstance(node, dict):
        preds = [_compile_field_predicate(k, v) for k, v in node.items()]
        if len(preds) == 1:
            return preds[0]
        return lambda ev: all(p(ev) for p in preds)
    if isinstance(node, list):
        if not node:
            return lambda ev: False
        if all(isinstance(x, dict) for x in node):
            branches = [_compile_selection(x) for x in node]
            return lambda ev: any(b(ev) for b in branches)
        # Keyword list (matches if any keyword appears in any string value)
        kws = tuple(str(x).lower() for x in node if x is not None)
        if not kws:
            return lambda ev: False

        def _kw_match(ev: _EventView) -> bool:
            for k, v in ev.raw.items():
                if k.startswith("_") or v is None:
                    continue
                sv = (v if isinstance(v, str) else str(v)).lower()
                if any(kw in sv for kw in kws):
                    return True
            return False

        return _kw_match
    raise ValueError(f"unsupported_selection_type:{type(node).__name__}")


# ---------------------------------------------------------------------------
# Recursive-descent Sigma condition parser
# ---------------------------------------------------------------------------
def _compile_condition(cond_str: str, selections: dict[str, MatcherFn]) -> MatcherFn:
    s = cond_str.strip()
    if "|" in s:
        raise ValueError("unsupported_condition:aggregation_pipe")
    if re.search(r"\bnear\b", s, re.I):
        raise ValueError("unsupported_condition:near")

    tokens: list[str] = []
    pos = 0
    while pos < len(s):
        m = COND_TOKEN_RE.match(s, pos)
        if not m:
            if s[pos:].strip() == "":
                break
            raise ValueError(f"unsupported_condition_token:{s[pos:pos+16]}")
        tokens.append(m.group(1))
        pos = m.end()

    if not tokens:
        raise ValueError("empty_condition")

    idx = 0

    def peek() -> str | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> str:
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def parse_or() -> MatcherFn:
        left = parse_and()
        while (t := peek()) is not None and t.lower() == "or":
            consume()
            right = parse_and()
            l_fn, r_fn = left, right
            left = lambda ev, a=l_fn, b=r_fn: a(ev) or b(ev)
        return left

    def parse_and() -> MatcherFn:
        left = parse_not()
        while (t := peek()) is not None and t.lower() == "and":
            consume()
            right = parse_not()
            l_fn, r_fn = left, right
            left = lambda ev, a=l_fn, b=r_fn: a(ev) and b(ev)
        return left

    def parse_not() -> MatcherFn:
        if (t := peek()) is not None and t.lower() == "not":
            consume()
            inner = parse_not()
            return lambda ev, f=inner: not f(ev)
        return parse_atom()

    def parse_atom() -> MatcherFn:
        t = peek()
        if t is None:
            raise ValueError("unexpected_eof_in_condition")
        if t == "(":
            consume()
            expr = parse_or()
            if peek() != ")":
                raise ValueError("missing_closing_paren")
            consume()
            return expr
        consume()
        tl = re.sub(r"\s+", " ", t.lower()).strip()
        if tl == "1 of them":
            fns = tuple(selections.values())
            return lambda ev, fs=fns: any(f(ev) for f in fs)
        if tl == "all of them":
            fns = tuple(selections.values())
            return lambda ev, fs=fns: all(f(ev) for f in fs)
        if tl.startswith("1 of "):
            pat = t.split()[-1]
            fns = tuple(v for k, v in selections.items() if fnmatch.fnmatchcase(k, pat))
            if not fns:
                raise ValueError(f"unknown_selection_pattern:{pat}")
            return lambda ev, fs=fns: any(f(ev) for f in fs)
        if tl.startswith("all of "):
            pat = t.split()[-1]
            fns = tuple(v for k, v in selections.items() if fnmatch.fnmatchcase(k, pat))
            if not fns:
                raise ValueError(f"unknown_selection_pattern:{pat}")
            return lambda ev, fs=fns: all(f(ev) for f in fs)
        if t not in selections:
            raise ValueError(f"unknown_selection:{t}")
        return selections[t]

    fn = parse_or()
    if idx != len(tokens):
        raise ValueError(f"trailing_condition_token:{tokens[idx]}")
    return fn


def _extract_required_subkeys(detection: dict[str, Any], cond_str: str, key_name: str) -> set[str] | None:
    """If the rule clearly requires a specific `EventID` or auditd `type`, return those values (lowercased)."""
    cl = cond_str.lower()
    if " or " in cl or "1 of" in cl or "not " in cl:
        return None
    found: set[str] = set()
    for name, node in detection.items():
        if name == "condition" or not isinstance(node, dict):
            continue
        for k, v in node.items():
            if k.lower() == key_name.lower():
                vals = v if isinstance(v, list) else [v]
                if any(x is None for x in vals):
                    return None
                for x in vals:
                    found.add(str(x).strip().lower())
    return found or None


@dataclass(slots=True)
class CompiledSigmaRule:
    rule_id: str
    title: str
    level: str
    status: str
    product: str
    category: str
    service: str
    tactic: str
    techniques: tuple[str, ...]
    description: str
    matcher: MatcherFn
    raw_yaml: str = ""
    bucket: tuple[str, str] = field(default=("", ""))


class SigmaEngine:
    """Indexed collection of compiled Sigma rules."""

    def __init__(self) -> None:
        self.rules: list[CompiledSigmaRule] = []
        # bucket -> {"*": [rules], subkey: [rules]}
        self._index: dict[tuple[str, str], dict[str, list[CompiledSigmaRule]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.skipped_reasons: Counter[str] = Counter()

    def _index_rule(self, rule: CompiledSigmaRule, subkeys: set[str] | None) -> None:
        b = rule.bucket
        if subkeys:
            for sk in subkeys:
                self._index[b][sk].append(rule)
        else:
            self._index[b]["*"].append(rule)
        self.rules.append(rule)

    def add_yaml(
        self,
        raw_yaml: str,
        *,
        allowed_products: set[str] | None = None,
        allowed_levels: set[str] | None = None,
        tactic_hint: str = "",
        keep_raw: bool = False,
    ) -> CompiledSigmaRule | None:
        try:
            doc = yaml.safe_load(raw_yaml)
        except Exception:
            self.skipped_reasons["yaml_parse_error"] += 1
            return None
        if not isinstance(doc, dict):
            self.skipped_reasons["not_a_dict"] += 1
            return None
        if "correlation" in doc:
            self.skipped_reasons["correlation_rule"] += 1
            return None

        ls = doc.get("logsource") or {}
        if not isinstance(ls, dict):
            self.skipped_reasons["missing_logsource"] += 1
            return None
        product = str(ls.get("product") or "").strip().lower()
        category = str(ls.get("category") or "").strip().lower()
        service = str(ls.get("service") or "").strip().lower()
        if not product:
            if category or service:
                product = "any"
            else:
                self.skipped_reasons["missing_product"] += 1
                return None
        if allowed_products and product not in allowed_products:
            self.skipped_reasons["filtered_product"] += 1
            return None

        level = str(doc.get("level") or "medium").strip().lower()
        if allowed_levels and level not in allowed_levels:
            self.skipped_reasons["filtered_level"] += 1
            return None

        if category:
            bucket = (product, f"cat:{category}")
        elif service:
            bucket = (product, f"svc:{service}")
        else:
            self.skipped_reasons["missing_category_and_service"] += 1
            return None

        detection = doc.get("detection")
        if not isinstance(detection, dict) or "condition" not in detection:
            self.skipped_reasons["missing_detection"] += 1
            return None

        cond = detection["condition"]
        if isinstance(cond, list):
            cond = " or ".join(f"({c})" for c in cond)
        if not isinstance(cond, str):
            self.skipped_reasons["invalid_condition_type"] += 1
            return None

        try:
            selections: dict[str, MatcherFn] = {}
            for k, v in detection.items():
                if k in ("condition", "timeframe"):
                    continue
                selections[k] = _compile_selection(v)
            matcher = _compile_condition(cond, selections)
        except ValueError as exc:
            reason = str(exc).split(":", 1)[0]
            self.skipped_reasons[reason] += 1
            return None
        except Exception:
            self.skipped_reasons["compile_error"] += 1
            return None

        tags = doc.get("tags") or []
        techs: list[str] = []
        tactic = tactic_hint
        for t in tags:
            ts = str(t).lower()
            if ts.startswith("attack.t") and len(ts) >= 12 and ts[8].isdigit():
                techs.append(ts[7:].upper())
            elif ts.startswith("attack.") and not tactic:
                tactic = ts[7:].replace("_", " ").title()

        subkeys: set[str] | None = None
        if service == "auditd":
            subkeys = _extract_required_subkeys(detection, cond, "type")
        elif service in ("security", "system", "application", "powershell", "powershell-classic", "windefend", "taskscheduler"):
            subkeys = _extract_required_subkeys(detection, cond, "EventID")

        rule = CompiledSigmaRule(
            rule_id=str(doc.get("id") or doc.get("title") or "unknown"),
            title=str(doc.get("title") or "Untitled Sigma Rule"),
            level=level,
            status=str(doc.get("status") or "unknown").lower(),
            product=product,
            category=category,
            service=service,
            tactic=tactic or "Unmapped",
            techniques=tuple(sorted(set(techs))),
            description=str(doc.get("description") or ""),
            matcher=matcher,
            raw_yaml=raw_yaml if keep_raw else "",
            bucket=bucket,
        )
        self._index_rule(rule, subkeys)
        return rule

    def load_corpus_jsonl(
        self,
        path: Path,
        *,
        allowed_products: set[str] | None = None,
        allowed_levels: set[str] | None = None,
        keep_raw: bool = False,
        max_rules: int | None = None,
    ) -> int:
        loaded = 0
        seen_ids: set[str] = set()
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec.get("schema_type", "sigma") != "sigma":
                    continue
                rid = str(rec.get("rule_id") or "")
                if rid and rid in seen_ids:
                    continue
                raw = rec.get("raw_rule") or rec.get("raw_yaml") or ""
                if not raw:
                    continue
                rule = self.add_yaml(
                    raw,
                    allowed_products=allowed_products,
                    allowed_levels=allowed_levels,
                    tactic_hint=str(rec.get("mitre_tactic_sheet") or ""),
                    keep_raw=keep_raw,
                )
                if rule is not None:
                    seen_ids.add(rid or rule.rule_id)
                    loaded += 1
                    if max_rules is not None and loaded >= max_rules:
                        break
        return loaded

    def match_event(self, event: dict[str, Any]) -> list[CompiledSigmaRule]:
        """Return all compiled Sigma rules matching a normalized event."""
        buckets, subkey = dispatch_buckets(event)
        if not buckets:
            return []

        ev_view: _EventView | None = None
        hits: list[CompiledSigmaRule] = []
        seen_rule_ids: set[str] | None = None

        for b in buckets:
            submap = self._index.get(b)
            if not submap:
                continue
            candidates: Iterable[CompiledSigmaRule]
            wild_rules = submap.get("*")
            exact_rules = submap.get(subkey) if subkey else None
            if wild_rules and exact_rules:
                candidates = (*wild_rules, *exact_rules)
            elif wild_rules:
                candidates = wild_rules
            elif exact_rules:
                candidates = exact_rules
            else:
                continue

            if ev_view is None:
                ev_view = _EventView(event)
            for rule in candidates:
                if rule.matcher(ev_view):
                    if len(buckets) > 1:
                        if seen_rule_ids is None:
                            seen_rule_ids = set()
                        if rule.rule_id in seen_rule_ids:
                            continue
                        seen_rule_ids.add(rule.rule_id)
                    hits.append(rule)
        return hits

    def stats(self) -> dict[str, Any]:
        by_product = Counter(r.product for r in self.rules)
        by_level = Counter(r.level for r in self.rules)
        by_bucket = Counter(f"{r.bucket[0]}:{r.bucket[1]}" for r in self.rules)
        return {
            "loaded_rules": len(self.rules),
            "by_product": dict(by_product),
            "by_level": dict(by_level),
            "bucket_count": len(self._index),
            "top_buckets": dict(by_bucket.most_common(15)),
            "skipped_reasons": dict(self.skipped_reasons.most_common()),
        }
