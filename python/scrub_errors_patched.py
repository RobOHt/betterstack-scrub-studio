#!/usr/bin/env python3
"""Put Sentry's server-side scrubbing on top of a Better Stack transformation.

Reads an application's VRL program on stdin and prints it with the scrubbing above it, ready to save back.
It only writes text: it connects to nothing and changes nothing.

  python3 scrub-errors.py [options] < current.vrl > new.vrl

  --field NAME       also scrub fields whose name contains NAME (Sentry's sensitiveFields)
  --safe-field NAME  never scrub the field with exactly this name (Sentry's safeFields)
  --pattern REGEX    also scrub text that matches REGEX, in Rust's syntax (rules in relayPiiConfig)
  --ip-addresses     also scrub IP addresses (Sentry's scrubIPAddresses)
  --drop MESSAGE     drop errors with this message, * for any text (Sentry's filters:error_messages)

Every option but --ip-addresses can be given more than once.
"""
import argparse
import re
import sys

MARK = "# Scrubbing carried over by scrub-errors.py"
FIELDS = ["password", "secret", "passwd", "api[-_]?key", "auth", "credentials", "mysql_pwd", "private[-_]?key", "bearer",
          "csrf", "xsrf", "sessionid", "phpsessid", "user_session", "mysession", r"connect\.sid", "laravel_session"]
TOKEN = "token"  # apart, because a number under it is a count, such as an LLM's input tokens
CODES = "otp|two[-_]factor"  # only with 4 to 10 digits, because a tag or a setting can have these names too
# "auth" in text, but not at the start of author, authorized, authenticated or AuthError
AUTH = r"auth(?:enticat(?:ion|or)|ori[sz]ation|encryption)?(?:(?-u:\b)|[0-9a-df-np-z_-]|o[a-qs-z])"
PATTERNS = [
    r"\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|4[4-9]\d|5\d{2}))(?:[ -]?\d{4}){3}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b",  # card numbers
    r"(?i)\bbearer\s+[\w.~+/=-]{8,}",
    r"\b(?:(?:__)?session|symfony)=[^;\s]+",  # cookies whose names mean something else as a field
    r"://[^\s:/@]*:[^\s/@]+@",  # logins in URLs
    r"\beyJ[\w-]+\.[\w-]+\.[\w-]+",  # JWTs
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
    r"\b\d{3}-\d{2}-\d{4}\b",  # US social security numbers
    r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",  # IBANs
]
HEX = "[a-f0-9]{1,4}"
DIGIT_HEX = r"[a-f]{0,3}\d[a-f0-9]{0,3}"  # with a digit, so a class name such as Cart::Add stays
IP_ADDRESSES = [
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    r"(?i)\b(?:%s:){7}%s\b|\b%s:(?:%s:){0,6}:(?:%s(?::%s){0,6}\b)?|::%s(?::%s){0,6}\b" % (HEX, HEX, DIGIT_HEX, HEX, HEX, HEX, DIGIT_HEX, HEX),
]
# Values the patterns can mistake for a card number or an IP address.
KEEP = [".span.span_id", ".span.parent_span_id", ".contexts.trace.span_id", ".contexts.trace.parent_span_id",
        '.request.headers."User-Agent"', '.request.headers."user-agent"']
STRING = r'"(?:[^"\\]|\\.)*"'


def literal(pattern):
    """A VRL regex literal, which a single quote would end."""
    return "r'" + pattern.replace("'", r"\x27") + "'"


def escape(text):
    return re.sub(r"([\\.+*?()|\[\]{}^$])", r"\\\1", text)


def field(name):
    if not re.fullmatch(r"[\w .:$-]+", name):
        raise argparse.ArgumentTypeError("a field name has only letters, digits, spaces and . : $ - _")
    return name


def build(program, options):
    numbers = "|".join(FIELDS + [escape(name) for name in options.field])
    names = numbers + "|" + TOKEN
    # An object or a list under a scrubbed name goes as a whole. They nest up to six deep here.
    value = STRING
    for _ in range(6):
        value = STRING + r'|[\[{](?:[^\[\]{}"]|' + value + r")*[\]}]"

    # Installed packages keep their versions, because google-auth is a package and not a field.
    lines = [MARK, r"""versions = filter(object(.modules) ?? {}) -> |_name, version| { match(string(version) ?? "", r'^[v^~]?\d+(?:\.\d+)+[\w.+-]*$') }""",
             "scrubbed = encode_json(.)"]
    for index, name in enumerate(options.safe_field):
        lines.append('scrubbed = replace(scrubbed, %s, "\\"__safe_%d\\":")' % (literal('"' + escape(name) + '":'), index))
    for found, values in ((names, value), (numbers, r"-?[0-9][0-9.eE+-]*")):
        key = r'"([^"\\]*(?i:' + found + r')[^"\\]*)":(?:'
        lines.append('scrubbed = replace(scrubbed, %s, "\\"$1\\":\\"[Filtered]\\"")' % literal(key + values + ")"))
    code = r'"((?i:' + CODES + r"""))":(?:"(?:'|\\")?\d{4,10}(?:'|\\")?"|\d{4,10}\b)"""
    lines.append('scrubbed = replace(scrubbed, %s, "\\"$1\\":\\"[Filtered]\\"")' % literal(code))
    for index, name in enumerate(options.safe_field):
        lines.append('scrubbed = replace(scrubbed, "\\"__safe_%d\\":", "\\"%s\\":")' % (index, name.replace("$", "$$")))
    lines.append('. = object(parse_json(scrubbed) ?? {"scrubbing_failed": true}) ?? {"scrubbing_failed": true}')

    lines += ["kept_%d = %s" % item for item in enumerate(KEEP)]
    # Unquoted, a value needs "name: value" or "name=value", so a source line such as token = params[:token] stays.
    quoted = r""""(?:[^"\\]|\\.)*"|\\+"[^"]*"|\\*'[^']*'|\[[^\]]*\]|\{[^}]*\}"""
    plain = r"""[\\"']*(?:(?:bearer|basic)\s+)?[^\s"',;&}]+"""
    # Without a space after it, a colon can also be the :: in OAuth2::Error or the end of signIn(password:).
    after_colon = r"""[\\"']*(?:(?:bearer|basic)\s+)?(?:[^\s"',;&}:)\]]|[)\]][^\s"',;&}])[^\s"',;&}]*"""
    in_text = r"(?i)(?:" + names.replace("|auth|", "|" + AUTH + "|") + r""")[\w-]*[\\"']*(?:\s*(?:=>|[=:])\s*(?:""" + quoted + r")|\s*:\s+" + plain + r"|\s*:" + after_colon + "|=" + plain + ")"
    code_in_text = r"(?i)(?-u:\b)(?:" + CODES + r""")[\\"']*\s*(?:=>|[=:])\s*[\\"']*\d{4,10}(?-u:\b)"""
    patterns = [in_text, code_in_text] + PATTERNS + (IP_ADDRESSES if options.ip_addresses else []) + options.pattern
    lines.append('. = redact(., filters: [%s], redactor: {"type": "text", "replacement": "[Filtered]"})' % ", ".join(map(literal, patterns)))
    lines += ['if exists(.request.cookies.%s) { .request.cookies.%s = "[Filtered]" }' % (name, name) for name in ("session", "__session", "symfony")]
    lines += ["if kept_%d != null { %s = kept_%d }" % (index, path, index) for index, path in enumerate(KEEP)]
    if options.ip_addresses:
        lines.append("del(.user.ip_address)")
    lines.append("if versions != {} { .modules = merge(.modules, versions) ?? .modules }")

    body = program.strip()
    body = body[:-1].rstrip() if body == "." or body.endswith("\n.") else body
    if body:
        lines.append(body)
    if options.drop:
        globs = "|".join(".*".join(escape(part) for part in message.split("*")) for message in options.drop)
        match = literal("(?is)^(?:" + globs + ")$")
        lines += [
            "dropped = false",
            "for_each(array(.exception.values) ?? []) -> |_index, item| {",
            '  message = string(item.value) ?? ""',
            '  title = (string(item.type) ?? "") + ": " + message',
            "  if match(message, %s) || match(title, %s) { dropped = true }" % (match, match),
            "}",
            "if dropped { . = null }",
        ]
    return "\n".join(lines + ["."]) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS)
    parser.add_argument("--field", action="append", default=[], type=field, help=argparse.SUPPRESS)
    parser.add_argument("--safe-field", action="append", default=[], type=field, help=argparse.SUPPRESS)
    parser.add_argument("--pattern", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--ip-addresses", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--drop", action="append", default=[], help=argparse.SUPPRESS)
    options = parser.parse_args()
    program = sys.stdin.read()
    if MARK in program:
        sys.exit("This program already has the scrubbing. Start from the one it had before.")
    sys.stdout.write(build(program, options))


if __name__ == "__main__":
    main()
