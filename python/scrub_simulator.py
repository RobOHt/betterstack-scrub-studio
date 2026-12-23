#!/usr/bin/env python3
"""Deterministic Better Stack VRL scrubbing simulator & parity manifest generator.

Implements the exact canonical specification shared with the TypeScript frontend:
  1. run_default_betterstack(event)
  2. run_official_scrub_errors(event, options)
  3. run_fixed_scrub_vrl(event, options)
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

try:
    from python.scrub_errors_fixed import (
        BASE_PATTERNS,
        EMAIL_PATTERN,
        IP_ADDRESSES,
        KEY_RE,
        TOKEN_RE,
        TOKEN_SAFE_RE,
        build_key_regex,
        escape,
        normalize_segment,
    )
except ImportError:
    from scrub_errors_fixed import (
        BASE_PATTERNS,
        EMAIL_PATTERN,
        IP_ADDRESSES,
        KEY_RE,
        TOKEN_RE,
        TOKEN_SAFE_RE,
        build_key_regex,
        escape,
        normalize_segment,
    )

# Exact constants from fixtures/official-scrub-errors.py
OFFICIAL_FIELDS = [
    "password", "secret", "passwd", "api[-_]?key", "auth", "credentials",
    "mysql_pwd", "private[-_]?key", "bearer", "csrf", "xsrf", "sessionid",
    "phpsessid", "user_session", "mysession", r"connect\.sid", "laravel_session",
]
OFFICIAL_TOKEN = "token"
OFFICIAL_PATTERNS = [
    r"\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|4[4-9]\d|5\d{2}))(?:[ -]?\d{4}){3}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b",
    r"(?i)\bbearer\s+[\w.~+/=-]{8,}",
    r"\b(?:(?:__)?session|symfony)=[^;\s]+",
    r"://[^\s:/@]*:[^\s/@]+@",
    r"\beyJ[\w-]+\.[\w-]+\.[\w-]+",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
    r"\b\d{3}-\d{2}-\d{4}\b",
    r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
]
OFFICIAL_STRING = r'"(?:[^"\\]|\\.)*"'
OFFICIAL_COOKIE_NAMES = ("session", "__session", "symfony")

KEEP_PATHS: Tuple[Tuple[str, ...], ...] = (
    ("span", "span_id"),
    ("span", "parent_span_id"),
    ("contexts", "trace", "span_id"),
    ("contexts", "trace", "parent_span_id"),
    ("request", "headers", "User-Agent"),
    ("request", "headers", "user-agent"),
)

# Pre-compiled default-exceptions.vrl message normalization regexes
_NORM_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_NORM_HEX_RE = re.compile(r"\b[0-9a-fA-F]{8,}\b")
_NORM_EMAIL_RE = re.compile(r"[\w.+\-]+@[\w.\-]+\.[a-zA-Z]{2,}")
_NORM_IPV4_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_NORM_DIGITS_RE = re.compile(r"\b\d{4,}\b")

_TOKEN_COMPILED = re.compile(TOKEN_RE)
_TOKEN_SAFE_COMPILED = re.compile(TOKEN_SAFE_RE)
_BASE_PATTERNS_COMPILED = [re.compile(p) for p in BASE_PATTERNS]
_IP_PATTERNS_COMPILED = [re.compile(p) for p in IP_ADDRESSES]
_EMAIL_PATTERN_COMPILED = re.compile(EMAIL_PATTERN)
_OFFICIAL_PATTERNS_COMPILED = [re.compile(p) for p in OFFICIAL_PATTERNS]


@dataclasses.dataclass
class ScrubOptions:
    fields: List[str] = dataclasses.field(default_factory=list)
    safe_fields: List[str] = dataclasses.field(default_factory=list)
    patterns: List[str] = dataclasses.field(default_factory=list)
    ip_addresses: bool = False
    emails: bool = False
    drops: List[str] = dataclasses.field(default_factory=list)


def coerce_options(options: Optional[Union[ScrubOptions, Dict[str, Any]]]) -> ScrubOptions:
    if options is None:
        return ScrubOptions()
    if isinstance(options, ScrubOptions):
        return options
    if isinstance(options, dict):
        return ScrubOptions(
            fields=list(options.get("fields", options.get("field", [])) or []),
            safe_fields=list(
                options.get("safe_fields", options.get("safe_field", options.get("safeFields", []))) or []
            ),
            patterns=list(options.get("patterns", options.get("pattern", [])) or []),
            ip_addresses=bool(options.get("ip_addresses", options.get("ipAddresses", False))),
            emails=bool(options.get("emails", False)),
            drops=list(options.get("drops", options.get("drop", [])) or []),
        )
    raise TypeError(f"Unsupported options type: {type(options)!r}")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_canonical(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _vrl_to_string(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (dict, list)):
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def compute_betterstack_pattern(event: Dict[str, Any]) -> str:
    """Compute Better Stack's 24-char SHA-256 hex ._pattern per default-exceptions.vrl."""
    summary = event.get("summary")
    summary_dict = summary if isinstance(summary, dict) else {}

    raw_msg = _vrl_to_string(summary_dict.get("message"))
    normalized_message = raw_msg if raw_msg is not None else ""
    normalized_message = _NORM_UUID_RE.sub("*", normalized_message)
    normalized_message = _NORM_HEX_RE.sub("*", normalized_message)
    normalized_message = _NORM_EMAIL_RE.sub("*", normalized_message)
    normalized_message = _NORM_IPV4_RE.sub("*", normalized_message)
    normalized_message = _NORM_DIGITS_RE.sub("*", normalized_message)

    s_type = summary_dict.get("type")
    call_stack_hash = summary_dict.get("call_stack_hash")

    if s_type is None:
        grouping = normalized_message
    elif call_stack_hash is not None:
        csh_str = _vrl_to_string(call_stack_hash) or ""
        type_str = _vrl_to_string(s_type) or ""
        grouping = f"{csh_str}:{type_str}"
    else:
        type_str = _vrl_to_string(s_type)
        if type_str is None:
            grouping = ""
        else:
            grouping = f"{type_str}:{normalized_message}"

    fingerprint = event.get("fingerprint")
    if isinstance(fingerprint, list) and len(fingerprint) > 0:
        actual = [grouping if val == "{{ default }}" else val for val in fingerprint]
        if all(isinstance(item, str) for item in actual):
            grouping = ":".join(actual)
        else:
            grouping = ""

    return hashlib.sha256(grouping.encode("utf-8")).hexdigest()[:24]


def _get_nested(obj: Any, path: Sequence[str]) -> Any:
    cur = obj
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur


def _set_nested(obj: Dict[str, Any], path: Sequence[str], value: Any) -> None:
    cur: Any = obj
    for key in path[:-1]:
        if not isinstance(cur, dict):
            return
        if key not in cur or not isinstance(cur[key], dict):
            cur[key] = {}
        cur = cur[key]
    if isinstance(cur, dict):
        cur[path[-1]] = value


def _save_keep(event: Dict[str, Any]) -> List[Tuple[Tuple[str, ...], Any]]:
    saved: List[Tuple[Tuple[str, ...], Any]] = []
    for path in KEEP_PATHS:
        val = _get_nested(event, path)
        if val is not None:
            saved.append((path, copy.deepcopy(val)))
    return saved


def _restore_keep(event: Dict[str, Any], saved: List[Tuple[Tuple[str, ...], Any]]) -> None:
    for path, val in saved:
        _set_nested(event, path, val)


def _redact_strings(node: Any, compiled_patterns: Sequence[re.Pattern]) -> Any:
    if isinstance(node, str):
        text = node
        for pat in compiled_patterns:
            text = pat.sub("[Filtered]", text)
        return text
    if isinstance(node, list):
        return [_redact_strings(item, compiled_patterns) for item in node]
    if isinstance(node, dict):
        return {k: _redact_strings(v, compiled_patterns) for k, v in node.items()}
    return node


def _should_drop(event: Dict[str, Any], drops: Sequence[str]) -> bool:
    if not drops:
        return False
    globs = "|".join(".*".join(escape(part) for part in msg.split("*")) for msg in drops)
    matcher = re.compile("(?is)^(?:" + globs + ")$")
    exc = event.get("exception")
    if not isinstance(exc, dict):
        return False
    values = exc.get("values")
    if not isinstance(values, list):
        return False
    for item in values:
        if not isinstance(item, dict):
            continue
        message = item.get("value") if isinstance(item.get("value"), str) else ""
        exc_type = item.get("type") if isinstance(item.get("type"), str) else ""
        title = f"{exc_type}: {message}"
        if matcher.search(message) or matcher.search(title):
            return True
    return False


def _is_numeric_not_bool(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def run_default_betterstack(event: Dict[str, Any]) -> Dict[str, Any]:
    """Run default Better Stack transformation (no scrubbing, computes ._pattern)."""
    out = copy.deepcopy(event)
    out["_pattern"] = compute_betterstack_pattern(out)
    return out


def run_official_scrub_errors(
    event: Dict[str, Any],
    options: Optional[Union[ScrubOptions, Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """Reproduce fixtures/official-scrub-errors.py + default-exceptions.vrl."""
    opts = coerce_options(options)
    doc = copy.deepcopy(event)

    numbers = "|".join(OFFICIAL_FIELDS + [escape(name) for name in opts.fields])
    names = numbers + "|" + OFFICIAL_TOKEN

    # 6-level nested JSON value regex from official-scrub-errors.py
    value_re = OFFICIAL_STRING
    for _ in range(6):
        value_re = OFFICIAL_STRING + r'|[\[{](?:[^\[\]{}"]|' + value_re + r")*[\]}]"

    scrubbed = json.dumps(doc, separators=(",", ":"), ensure_ascii=False)
    for index, name in enumerate(opts.safe_fields):
        scrubbed = re.sub('"' + escape(name) + '":', f'"__safe_{index}":', scrubbed)

    for found, values in ((names, value_re), (numbers, r"-?[0-9][0-9.eE+-]*")):
        pattern = re.compile(r'"([^"\\]*(?i:' + found + r')[^"\\]*)":(?:' + values + ")")
        scrubbed = pattern.sub(r'"\1":"[Filtered]"', scrubbed)

    for index, name in enumerate(opts.safe_fields):
        scrubbed = scrubbed.replace(f'"__safe_{index}":', f'"{name}":')

    try:
        parsed = json.loads(scrubbed)
        if not isinstance(parsed, dict):
            parsed = {"scrubbing_failed": True}
    except Exception:
        parsed = {"scrubbing_failed": True}

    kept = _save_keep(parsed)

    quoted = r""""(?:[^"\\]|\\.)*"|\\+"[^"]*"|\\*'[^']*'|\[[^\]]*\]|\{[^}]*\}"""
    plain = r"""[\\"']*(?:(?:bearer|basic)\s+)?[^\s"',;&}]+"""
    in_text = (
        r"(?i)(?:" + names + r""")[\w-]*[\\"']*(?:\s*(?:=>|[=:])\s*(?:"""
        + quoted + r")|\s*:\s*" + plain + "|=" + plain + ")"
    )
    compiled_patterns: List[re.Pattern] = [re.compile(in_text)] + list(_OFFICIAL_PATTERNS_COMPILED)
    if opts.ip_addresses:
        compiled_patterns.extend(_IP_PATTERNS_COMPILED)
    for pat in opts.patterns:
        compiled_patterns.append(re.compile(pat))

    parsed = _redact_strings(parsed, compiled_patterns)

    req = parsed.get("request")
    if isinstance(req, dict) and isinstance(req.get("cookies"), dict):
        for cookie_name in OFFICIAL_COOKIE_NAMES:
            if cookie_name in req["cookies"]:
                req["cookies"][cookie_name] = "[Filtered]"

    _restore_keep(parsed, kept)

    if opts.ip_addresses and isinstance(parsed.get("user"), dict):
        parsed["user"].pop("ip_address", None)

    parsed["_pattern"] = compute_betterstack_pattern(parsed)

    if _should_drop(parsed, opts.drops):
        return None
    return parsed


def _pass1_fixed(
    node: Any,
    key_hit: bool,
    token_hit: bool,
    key_re: re.Pattern,
    safe_set: set,
) -> Any:
    if node is None:
        return None
    if isinstance(node, dict):
        out: Dict[str, Any] = {}
        for seg, val in node.items():
            seg_key_hit = key_hit
            seg_token_hit = token_hit
            if seg not in safe_set:
                norm = normalize_segment(seg)
                if key_re.search(norm):
                    seg_key_hit = True
                if _TOKEN_COMPILED.search(norm) and not _TOKEN_SAFE_COMPILED.search(norm):
                    seg_token_hit = True
            out[seg] = _pass1_fixed(val, seg_key_hit, seg_token_hit, key_re, safe_set)
        return out
    if isinstance(node, list):
        return [_pass1_fixed(item, key_hit, token_hit, key_re, safe_set) for item in node]

    # Primitive leaf (str, int, float, bool)
    if key_hit:
        return "[Filtered]"
    if token_hit and not _is_numeric_not_bool(node):
        return "[Filtered]"
    return node


def run_fixed_scrub_vrl(
    event: Dict[str, Any],
    options: Optional[Union[ScrubOptions, Dict[str, Any]]] = None,
) -> Optional[Dict[str, Any]]:
    """Run hardened structural scrubbing (exact canonical Pass 1-5 spec)."""
    opts = coerce_options(options)
    doc = copy.deepcopy(event)

    # Pass 1: Structural arbitrary-depth key scrubbing
    key_re = re.compile(build_key_regex(opts.fields))
    safe_set = set(opts.safe_fields)
    doc = _pass1_fixed(doc, False, False, key_re, safe_set)

    # Save KEEP paths before Pass 2 value redaction
    kept = _save_keep(doc)

    # Pass 2: 16 base regexes in exact order + optional IP + optional email + custom patterns
    compiled_patterns: List[re.Pattern] = list(_BASE_PATTERNS_COMPILED)
    if opts.ip_addresses:
        compiled_patterns.extend(_IP_PATTERNS_COMPILED)
    if opts.emails:
        compiled_patterns.append(_EMAIL_PATTERN_COMPILED)
    for pat in opts.patterns:
        compiled_patterns.append(re.compile(pat))

    doc = _redact_strings(doc, compiled_patterns)

    if opts.ip_addresses and isinstance(doc.get("user"), dict):
        doc["user"].pop("ip_address", None)

    # Pass 3: KEEP restoration
    _restore_keep(doc, kept)

    # Pass 4: Drop glob filter
    if _should_drop(doc, opts.drops):
        return None

    # Pass 5: Compute Better Stack grouping ._pattern
    doc["_pattern"] = compute_betterstack_pattern(doc)
    return doc


def evaluate_case(case: Dict[str, Any]) -> Dict[str, Any]:
    event = case["event"]
    opts = coerce_options(case.get("options"))
    must_not_contain = case.get("must_not_contain", [])
    must_contain = case.get("must_contain", [])
    expect_dropped = bool(case.get("expect_dropped", False))
    expect_pattern_stable = bool(case.get("expect_pattern_stable", False))

    baseline = run_default_betterstack(event)
    pattern_before = baseline["_pattern"]

    official_out = run_official_scrub_errors(event, opts)
    fixed_out = run_fixed_scrub_vrl(event, opts)

    official_canon = canonical_json(official_out)
    fixed_canon = canonical_json(fixed_out)

    official_sha256 = sha256_canonical(official_out)
    fixed_sha256 = sha256_canonical(fixed_out)

    pattern_after = fixed_out["_pattern"] if isinstance(fixed_out, dict) else None
    official_pattern = official_out["_pattern"] if isinstance(official_out, dict) else None

    if expect_dropped:
        official_leaks: List[str] = []
        fixed_leaks: List[str] = []
        official_fps: List[str] = []
        fixed_fps: List[str] = []
        official_pass = official_out is None
        fixed_pass = fixed_out is None
    else:
        official_leaks = [s for s in must_not_contain if official_out is not None and s in official_canon]
        fixed_leaks = [s for s in must_not_contain if fixed_out is not None and s in fixed_canon]
        official_fps = [s for s in must_contain if official_out is None or s not in official_canon]
        fixed_fps = [s for s in must_contain if fixed_out is None or s not in fixed_canon]

        official_pattern_ok = (not expect_pattern_stable) or (official_pattern == pattern_before)
        fixed_pattern_ok = (not expect_pattern_stable) or (pattern_after == pattern_before)

        official_pass = (
            official_out is not None
            and not official_leaks
            and not official_fps
            and official_pattern_ok
        )
        fixed_pass = (
            fixed_out is not None
            and not fixed_leaks
            and not fixed_fps
            and fixed_pattern_ok
        )

    return {
        "id": case["id"],
        "category": case["category"],
        "title": case["title"],
        "official_pass": official_pass,
        "fixed_pass": fixed_pass,
        "fixed_sha256": fixed_sha256,
        "official_sha256": official_sha256,
        "pattern_before": pattern_before,
        "pattern_after": pattern_after,
        "fixed_leaks": fixed_leaks,
        "official_leaks": official_leaks,
        "official_false_positives": official_fps,
        "fixed_false_positives": fixed_fps,
    }


def generate_parity_manifest(
    eval_cases_path: Union[str, Path],
    manifest_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    with open(eval_cases_path, "r", encoding="utf-8") as fh:
        cases = json.load(fh)
    results = [evaluate_case(c) for c in cases]
    manifest = {
        "schema_version": 1,
        "total_cases": len(results),
        "fixed_pass_count": sum(1 for r in results if r["fixed_pass"]),
        "official_pass_count": sum(1 for r in results if r["official_pass"]),
        "cases": results,
    }
    if manifest_path is not None:
        out_path = Path(manifest_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    eval_path = repo_root / "shared" / "eval-cases.json"
    manifest_path = repo_root / "shared" / "parity-manifest.json"
    manifest = generate_parity_manifest(eval_path, manifest_path)
    print(
        f"Parity manifest written to {manifest_path}: "
        f"fixed={manifest['fixed_pass_count']}/{manifest['total_cases']}, "
        f"official={manifest['official_pass_count']}/{manifest['total_cases']}"
    )
    failing_fixed = [r for r in manifest["cases"] if not r["fixed_pass"]]
    if failing_fixed:
        for r in failing_fixed:
            print(f"  FIXED FAIL {r['id']}: leaks={r['fixed_leaks']} fps={r['fixed_false_positives']}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()


SYNTHETIC_TOKEN_MAP = (
    ("{{SYN:SK_LIVE}}", "sk" + "_live_"),
    ("{{SYN:RK_LIVE}}", "rk" + "_live_"),
    ("{{SYN:SK_TEST}}", "sk" + "_test_"),
    ("{{SYN:RK_TEST}}", "rk" + "_test_"),
    ("{{SYN:GHP}}", "ghp" + "_"),
    ("{{SYN:GHO}}", "gho" + "_"),
    ("{{SYN:GH_PAT}}", "github" + "_pat_"),
    ("{{SYN:SK_ANT}}", "sk" + "-ant-"),
    ("{{SYN:SK_PROJ}}", "sk" + "-proj-"),
    ("{{SYN:XOXB}}", "xoxb" + "-"),
    ("{{SYN:XOXP}}", "xoxp" + "-"),
    ("{{SYN:AWS_AKIA}}", "AK" + "IA"),
    ("{{SYN:AWS_ASIA}}", "AS" + "IA"),
    ("{{SYN:PEM_BEGIN}}", "-----BEGIN " + "RSA PRIVATE KEY-----"),
    ("{{SYN:PEM_END}}", "-----END " + "RSA PRIVATE KEY-----"),
)


def hydrate_synthetic(obj):
    if isinstance(obj, str):
        out = obj
        for placeholder, expanded in SYNTHETIC_TOKEN_MAP:
            if placeholder in out:
                out = out.replace(placeholder, expanded)
        return out
    if isinstance(obj, list):
        return [hydrate_synthetic(x) for x in obj]
    if isinstance(obj, dict):
        return {k: hydrate_synthetic(v) for k, v in obj.items()}
    return obj
