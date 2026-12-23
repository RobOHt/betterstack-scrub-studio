#!/usr/bin/env python3
"""Put Sentry's server-side scrubbing on top of a Better Stack transformation.

Hardened drop-in replacement for Better Stack's official scrub-errors.py.
Uses structural flatten/unflatten arbitrary-depth key scrubbing with segment
boundaries, camelCase normalization, numeric token exemptions, modern secret
patterns, and optional Sentry project JSON import.

Reads an application's VRL program on stdin and prints it with the scrubbing
above it, ready to save back. It only writes text: it connects to nothing and
changes nothing.

  python3 scrub_errors_fixed.py [options] < current.vrl > new.vrl

  --field NAME                also scrub fields whose segment matches NAME (Sentry's sensitiveFields)
  --safe-field NAME           never scrub the field with exactly this name (Sentry's safeFields)
  --pattern REGEX             also scrub text that matches REGEX, in Rust's syntax (rules in relayPiiConfig)
  --ip-addresses              also scrub IP addresses (Sentry's scrubIPAddresses)
  --emails                    also scrub email addresses
  --drop MESSAGE              drop errors with this message, * for any text (Sentry's filters:error_messages)
  --sentry-project-json PATH  import scrubbing policy from Sentry GET /api/0/projects/<org>/<project>/ JSON

Every option except --ip-addresses, --emails, and --sentry-project-json can be given more than once.
"""
import argparse
import json
import re
import sys

MARK = "# Scrubbing carried over by scrub-errors.py"
BS_SEP = "__BS_SEP__"

KEY_RE_TERMS = (
    r"password|passwd|mysql_pwd|passphrase|secret|secrets|credentials?|"
    r"api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|encryption[_-]?key|"
    r"authorization|proxy[_-]?authorization|auth|bearer|cookie|set[_-]?cookie|"
    r"csrf|xsrf|csrftoken|session[_-]?id|sessionid|phpsessid|jsessionid|aspsessid|"
    r"user_session|mysession|connect\.sid|laravel_session|rack\.session|"
    r"ssn|social_security|credit[_-]?card|card[_-]?number|cvv|cvc|iban"
)

KEY_RE = r"(?:^|[^a-z0-9])(?:" + KEY_RE_TERMS + r")(?:$|[^a-z0-9])"
TOKEN_RE = r"(?:^|[^a-z0-9])token(?:$|[^a-z0-9])"
TOKEN_SAFE_RE = (
    r"(?:^|[^a-z0-9])(?:"
    r"token_type|token_count|token_usage|token_limit|max_tokens|"
    r"input_tokens|output_tokens|prompt_tokens|completion_tokens|total_tokens|tokenizer"
    r")(?:$|[^a-z0-9])"
)

# Pass 2 base patterns in exact canonical order (16 patterns).
BASE_PATTERNS = [
    r'''(?i)\b(?:password|passwd|mysql_pwd|passphrase|secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|authorization|bearer|credentials|csrf(?:token)?|xsrf(?:token)?|session[_-]?id|sessionid|phpsessid|token)\b[\\"']*(?:\s*(?:=>|[=:])\s*(?:"(?:[^"\\]|\\.)*"|'[^']*')|=[\\"']*(?:(?:bearer|basic)\s+)?[^\s"',;&}]+|\s*:\s*[\\"']*(?:(?:bearer|basic)\s+)?[^\s"',;&}]+)''',
    r"\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|4[4-9]\d|5\d{2}))(?:[ -]?\d{4}){3}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b",
    r"(?i)\bbearer\s+[\w.~+/=-]{8,}",
    r'''(?i)\b(?:(?:__)?session(?:_?id)?|sid|connect\.sid|phpsessid|jsessionid|symfony|csrf(?:token)?|xsrf(?:token)?)=[^;\s"'&]+''',
    r"://[^\s:/@]*:[^\s/@]+@",
    r'''(?i)\b(?:api[_-]?key|access[_-]?token|token|secret|password|auth|sig|signature)=[^&#\s"']+''',
    r"\beyJ[\w-]+\.[\w-]+\.[\w-]+",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
    r"\b\d{3}-\d{2}-\d{4}\b",
    r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
    r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b",
    r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b",
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b",
    r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}\b",
    r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}\b",
    r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b",
]

IP_ADDRESSES = [
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    r"(?i)\b(?:[a-f0-9]{1,4}:){7}[a-f0-9]{1,4}\b|\b[a-f]{0,3}\d[a-f0-9]{0,3}:(?:[a-f0-9]{1,4}:){0,6}:(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,6}\b)?|::[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,6}\b",
]

EMAIL_PATTERN = r"\b[\w.+\-]+@[\w.\-]+\.[a-zA-Z]{2,}\b"

# Values the patterns can mistake for a card number or an IP address.
KEEP = [
    ".span.span_id",
    ".span.parent_span_id",
    ".contexts.trace.span_id",
    ".contexts.trace.parent_span_id",
    '.request.headers."User-Agent"',
    '.request.headers."user-agent"',
]


def literal(pattern):
    """A VRL regex literal, which a single quote would end."""
    return "r'" + pattern.replace("'", r"\x27") + "'"


def escape(text):
    return re.sub(r"([\\.+*?()|\[\]{}^$])", r"\\\1", text)


def normalize_segment(segment):
    """Convert camelCase boundaries to snake_case and lowercase."""
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", segment).lower()


def field(name):
    if not re.fullmatch(r"[\w .:$-]+", name):
        raise argparse.ArgumentTypeError(
            "a field name has only letters, digits, spaces and . : $ - _"
        )
    return name


def build_key_regex(extra_fields=()):
    """Build the segment-bounded key regex including any custom --field entries."""
    terms = [KEY_RE_TERMS]
    for name in extra_fields:
        norm = normalize_segment(name)
        if norm:
            terms.append(escape(norm))
    return r"(?:^|[^a-z0-9])(?:" + "|".join(terms) + r")(?:$|[^a-z0-9])"


def _dedupe_preserve(items):
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def parse_sentry_project_json(source):
    """Parse Sentry GET /api/0/projects/<org>/<project>/ JSON into CLI options dict.

    Accepts a file path (str / PathLike) or an already-parsed dict.
    """
    if isinstance(source, dict):
        data = source
    else:
        with open(source, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("Sentry project JSON must be a JSON object")

    fields = []
    safe_fields = []
    patterns = []
    ip_addresses = bool(data.get("scrubIPAddresses", False))
    emails = False
    drops = []

    raw_sensitive = data.get("sensitiveFields") or []
    if isinstance(raw_sensitive, list):
        for item in raw_sensitive:
            if isinstance(item, str) and item.strip():
                fields.append(field(item.strip()))

    raw_safe = data.get("safeFields") or []
    if isinstance(raw_safe, list):
        for item in raw_safe:
            if isinstance(item, str) and item.strip():
                safe_fields.append(field(item.strip()))

    relay_pii = data.get("relayPiiConfig")
    if isinstance(relay_pii, str) and relay_pii.strip():
        relay_pii = json.loads(relay_pii)
    if isinstance(relay_pii, dict):
        rules = relay_pii.get("rules")
        if isinstance(rules, dict):
            for _rule_name, rule in rules.items():
                if not isinstance(rule, dict):
                    continue
                rtype = rule.get("type")
                if rtype == "pattern" and isinstance(rule.get("pattern"), str) and rule["pattern"]:
                    patterns.append(rule["pattern"])
                elif rtype == "email":
                    emails = True
                elif rtype == "ip":
                    ip_addresses = True
                elif rtype == "multiple" and isinstance(rule.get("rules"), list):
                    for ref in rule["rules"]:
                        if ref in ("@email", "email"):
                            emails = True
                        elif ref in ("@ip", "ip"):
                            ip_addresses = True
        applications = relay_pii.get("applications")
        if isinstance(applications, dict):
            for _selector, app_rules in applications.items():
                if isinstance(app_rules, list):
                    for ref in app_rules:
                        if ref in ("@email", "email"):
                            emails = True
                        elif ref in ("@ip", "ip"):
                            ip_addresses = True

    proj_options = data.get("options")
    if isinstance(proj_options, dict):
        err_msgs = proj_options.get("filters:error_messages")
        if isinstance(err_msgs, str):
            for line in err_msgs.splitlines():
                line = line.strip()
                if line:
                    drops.append(line)
        elif isinstance(err_msgs, list):
            for line in err_msgs:
                if isinstance(line, str) and line.strip():
                    drops.append(line.strip())

    return {
        "fields": _dedupe_preserve(fields),
        "safe_fields": _dedupe_preserve(safe_fields),
        "patterns": _dedupe_preserve(patterns),
        "ip_addresses": ip_addresses,
        "emails": emails,
        "drops": _dedupe_preserve(drops),
    }


def _emit_segment_match_block(indent, key_var, seg_var, norm_var, khit_var, thit_var, key_re_lit, token_re_lit, token_safe_lit):
    pad = " " * indent
    return [
        f'{pad}for_each(split({key_var}, __bs_sep)) -> |_i, {seg_var}| {{',
        f'{pad}  if !includes(__bs_safe_keys, {seg_var}) {{',
        f'{pad}    {norm_var} = downcase(replace({seg_var}, r\'([a-z0-9])([A-Z])\', "$1_$2"))',
        f'{pad}    if match({norm_var}, {key_re_lit}) {{',
        f'{pad}      {khit_var} = true',
        f'{pad}    }}',
        f'{pad}    if match({norm_var}, {token_re_lit}) && !match({norm_var}, {token_safe_lit}) {{',
        f'{pad}      {thit_var} = true',
        f'{pad}    }}',
        f'{pad}  }}',
        f'{pad}}}',
    ]


def build(program, options):
    extra_fields = getattr(options, "field", None) or []
    safe_fields = getattr(options, "safe_field", None) or []
    extra_patterns = getattr(options, "pattern", None) or []
    ip_addresses = bool(getattr(options, "ip_addresses", False))
    emails = bool(getattr(options, "emails", False))
    drops = getattr(options, "drop", None) or []

    key_re_lit = literal(build_key_regex(extra_fields))
    token_re_lit = literal(TOKEN_RE)
    token_safe_lit = literal(TOKEN_SAFE_RE)
    safe_keys_vrl = "[" + ", ".join(json.dumps(s) for s in safe_fields) + "]"

    lines = [
        MARK,
        f'__bs_sep = "{BS_SEP}"',
        f"__bs_safe_keys = {safe_keys_vrl}",
        "",
        "# Pass 1: Structural arbitrary-depth key scrubbing (including arrays and 2-level stacktrace frames.vars)",
        "__bs_flat = flatten(., __bs_sep)",
        "__bs_out = {}",
        "for_each(__bs_flat) -> |__k, __v| {",
        "  __k_hit = false",
        "  __t_hit = false",
    ]
    lines += _emit_segment_match_block(
        2, "__k", "__seg", "__norm", "__k_hit", "__t_hit",
        key_re_lit, token_re_lit, token_safe_lit,
    )
    lines += [
        "  if is_array(__v) {",
        "    __arr1 = map_values(array!(__v)) -> |__el1| {",
        "      if is_object(__el1) {",
        "        __f1 = flatten(object!(__el1), __bs_sep)",
        "        __o1 = {}",
        "        for_each(__f1) -> |__k1, __v1| {",
        "          __k1_hit = __k_hit",
        "          __t1_hit = __t_hit",
    ]
    lines += _emit_segment_match_block(
        10, "__k1", "__seg1", "__norm1", "__k1_hit", "__t1_hit",
        key_re_lit, token_re_lit, token_safe_lit,
    )
    lines += [
        "          if is_array(__v1) {",
        "            __arr2 = map_values(array!(__v1)) -> |__el2| {",
        "              if is_object(__el2) {",
        "                __f2 = flatten(object!(__el2), __bs_sep)",
        "                __o2 = {}",
        "                for_each(__f2) -> |__k2, __v2| {",
        "                  __k2_hit = __k1_hit",
        "                  __t2_hit = __t1_hit",
    ]
    lines += _emit_segment_match_block(
        18, "__k2", "__seg2", "__norm2", "__k2_hit", "__t2_hit",
        key_re_lit, token_re_lit, token_safe_lit,
    )
    lines += [
        "                  if is_array(__v2) {",
        "                    __arr3 = map_values(array!(__v2)) -> |__el3| {",
        "                      if __el3 != null && !is_object(__el3) && !is_array(__el3) && (__k2_hit || (__t2_hit && !is_integer(__el3) && !is_float(__el3))) {",
        '                        "[Filtered]"',
        "                      } else {",
        "                        __el3",
        "                      }",
        "                    }",
        "                    __o2 = set!(__o2, [__k2], __arr3)",
        "                  } else if __v2 != null && !is_object(__v2) && (__k2_hit || (__t2_hit && !is_integer(__v2) && !is_float(__v2))) {",
        '                    __o2 = set!(__o2, [__k2], "[Filtered]")',
        "                  } else {",
        "                    __o2 = set!(__o2, [__k2], __v2)",
        "                  }",
        "                }",
        "                unflatten(__o2, __bs_sep)",
        "              } else if __el2 != null && !is_array(__el2) && (__k1_hit || (__t1_hit && !is_integer(__el2) && !is_float(__el2))) {",
        '                "[Filtered]"',
        "              } else {",
        "                __el2",
        "              }",
        "            }",
        "            __o1 = set!(__o1, [__k1], __arr2)",
        "          } else if __v1 != null && !is_object(__v1) && (__k1_hit || (__t1_hit && !is_integer(__v1) && !is_float(__v1))) {",
        '            __o1 = set!(__o1, [__k1], "[Filtered]")',
        "          } else {",
        "            __o1 = set!(__o1, [__k1], __v1)",
        "          }",
        "        }",
        "        unflatten(__o1, __bs_sep)",
        "      } else if __el1 != null && !is_array(__el1) && (__k_hit || (__t_hit && !is_integer(__el1) && !is_float(__el1))) {",
        '        "[Filtered]"',
        "      } else {",
        "        __el1",
        "      }",
        "    }",
        "    __bs_out = set!(__bs_out, [__k], __arr1)",
        "  } else if __v != null && !is_object(__v) && (__k_hit || (__t_hit && !is_integer(__v) && !is_float(__v))) {",
        '    __bs_out = set!(__bs_out, [__k], "[Filtered]")',
        "  } else {",
        "    __bs_out = set!(__bs_out, [__k], __v)",
        "  }",
        "}",
        ". = unflatten(__bs_out, __bs_sep)",
        "",
        "# Pass 2 & 3: Value-level secret redaction with KEEP restoration",
    ]

    lines += ["kept_%d = %s" % item for item in enumerate(KEEP)]

    patterns = list(BASE_PATTERNS)
    if ip_addresses:
        patterns.extend(IP_ADDRESSES)
    if emails:
        patterns.append(EMAIL_PATTERN)
    patterns.extend(extra_patterns)

    lines.append(
        '. = redact(., filters: [%s], redactor: {"type": "text", "replacement": "[Filtered]"})'
        % ", ".join(map(literal, patterns))
    )
    if ip_addresses:
        lines.append("del(.user.ip_address)")

    lines += [
        "if kept_%d != null { %s = kept_%d }" % (index, path, index)
        for index, path in enumerate(KEEP)
    ]

    body = program.strip()
    body = body[:-1].rstrip() if body == "." or body.endswith("\n.") else body
    if body:
        lines.append("")
        lines.append(body)

    if drops:
        globs = "|".join(
            ".*".join(escape(part) for part in message.split("*"))
            for message in drops
        )
        match_lit = literal("(?is)^(?:" + globs + ")$")
        lines += [
            "",
            "# Pass 4: Drop matching error messages",
            "dropped = false",
            "for_each(array(.exception.values) ?? []) -> |_index, item| {",
            '  message = string(item.value) ?? ""',
            '  title = (string(item.type) ?? "") + ": " + message',
            "  if match(message, %s) || match(title, %s) { dropped = true }"
            % (match_lit, match_lit),
            "}",
            "if dropped { . = null }",
        ]

    return "\n".join(lines + ["."]) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        usage=argparse.SUPPRESS,
    )
    parser.add_argument("--field", action="append", default=[], type=field, help=argparse.SUPPRESS)
    parser.add_argument("--safe-field", action="append", default=[], type=field, help=argparse.SUPPRESS)
    parser.add_argument("--pattern", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--ip-addresses", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--emails", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--drop", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--sentry-project-json", default=None, help=argparse.SUPPRESS)
    options = parser.parse_args(argv)

    if options.sentry_project_json:
        imported = parse_sentry_project_json(options.sentry_project_json)
        options.field = _dedupe_preserve(imported["fields"] + list(options.field))
        options.safe_field = _dedupe_preserve(imported["safe_fields"] + list(options.safe_field))
        options.pattern = _dedupe_preserve(imported["patterns"] + list(options.pattern))
        options.ip_addresses = bool(options.ip_addresses or imported["ip_addresses"])
        options.emails = bool(options.emails or imported["emails"])
        options.drop = _dedupe_preserve(imported["drops"] + list(options.drop))

    program = sys.stdin.read()
    if MARK in program:
        sys.exit("This program already has the scrubbing. Start from the one it had before.")
    sys.stdout.write(build(program, options))


if __name__ == "__main__":
    main()
