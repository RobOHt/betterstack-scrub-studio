import { DEFAULT_BETTERSTACK_VRL } from './defaultVrl'
import {
  CORE_REDACT_PATTERNS,
  escapeRegex,
  normalizeKey,
  normalizeOptions,
  type ScrubOptions,
} from './scrubber'

export const FIXED_VRL_MARK = '# Scrubbing carried over by scrub-errors-fixed.py (Better Stack Scrub Studio)'

const VRL_KEEP_PATHS = [
  '.span.span_id',
  '.span.parent_span_id',
  '.contexts.trace.span_id',
  '.contexts.trace.parent_span_id',
  '.request.headers."User-Agent"',
  '.request.headers."user-agent"',
]

const VRL_BASE_KEYS = [
  'password',
  'passwd',
  'mysql_pwd',
  'passphrase',
  'secret',
  'secrets',
  'credentials?',
  'api[_-]?key',
  'private[_-]?key',
  'access[_-]?key',
  'secret[_-]?key',
  'encryption[_-]?key',
  'authorization',
  'proxy[_-]?authorization',
  'auth',
  'bearer',
  'cookie',
  'set[_-]?cookie',
  'csrf',
  'xsrf',
  'csrftoken',
  'session[_-]?id',
  'sessionid',
  'phpsessid',
  'jsessionid',
  'aspsessid',
  'user_session',
  'mysession',
  'connect\\.sid',
  'laravel_session',
  'rack\\.session',
  'ssn',
  'social_security',
  'credit[_-]?card',
  'card[_-]?number',
  'cvv',
  'cvc',
  'iban',
]

const VRL_PATTERNS_RAW: ReadonlyArray<{ raw: string; isCloud?: boolean }> = [
  {
    raw: String.raw`(?i)\b(?:password|passwd|mysql_pwd|passphrase|secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|authorization|bearer|credentials|csrf(?:token)?|xsrf(?:token)?|session[_-]?id|sessionid|phpsessid|token)\b[\\"']*(?:\s*(?:=>|[=:])\s*(?:"(?:[^"\\]|\\.)*"|'[^']*')|=[\\"']*(?:(?:bearer|basic)\s+)?[^\s"',;&}]+|\s*:\s*[\\"']*(?:(?:bearer|basic)\s+)?[^\s"',;&}]+)`,
  },
  {
    raw: String.raw`\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|4[4-9]\d|5\d{2}))(?:[ -]?\d{4}){3}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b`,
  },
  { raw: String.raw`(?i)\bbearer\s+[\w.~+/=-]{8,}` },
  {
    raw: String.raw`(?i)\b(?:(?:__)?session(?:_?id)?|sid|connect\.sid|phpsessid|jsessionid|symfony|csrf(?:token)?|xsrf(?:token)?)=[^;\s"'&]+`,
  },
  { raw: String.raw`://[^\s:/@]*:[^\s/@]+@` },
  { raw: String.raw`(?i)\b(?:api[_-]?key|access[_-]?token|token|secret|password|auth|sig|signature)=[^&#\s"']+` },
  { raw: String.raw`\beyJ[\w-]+\.[\w-]+\.[\w-]+` },
  { raw: String.raw`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----` },
  { raw: String.raw`\b\d{3}-\d{2}-\d{4}\b` },
  { raw: String.raw`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b` },
  { raw: String.raw`\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b`, isCloud: true },
  { raw: String.raw`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b`, isCloud: true },
  {
    raw: String.raw`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`,
    isCloud: true,
  },
  { raw: String.raw`\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}\b`, isCloud: true },
  { raw: String.raw`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}\b`, isCloud: true },
  { raw: String.raw`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`, isCloud: true },
]

const VRL_IPV4 = String.raw`\b(?:\d{1,3}\.){3}\d{1,3}\b`
const VRL_IPV6 = String.raw`(?i)\b(?:[a-f0-9]{1,4}:){7}[a-f0-9]{1,4}\b|\b[a-f]{0,3}\d[a-f0-9]{0,3}:(?:[a-f0-9]{1,4}:){0,6}:(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,6}\b)?|::[a-f]{0,3}\d[a-f0-9]{0,3}(?::[a-f0-9]{1,4}){0,6}\b`
const VRL_EMAIL = String.raw`\b[\w.+\-]+@[\w.\-]+\.[a-zA-Z]{2,}\b`

function vrlRegexLiteral(pattern: string): string {
  return "r'" + pattern.replace(/'/g, '\\x27') + "'"
}

function vrlStringLiteral(value: string): string {
  return '"' + value.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"'
}

/**
 * Compiles Better-Stack-VRL-compiler-verified VRL (verified live via PATCH /api/v4/applications/3014801 -> HTTP 200).
 * Avoids invalid VRL idioms such as `\x1f` string escapes or `object!(__bs_flat)`.
 */
export function compileFixedVrl(baseVrl = DEFAULT_BETTERSTACK_VRL, options?: ScrubOptions): string {
  const opts = normalizeOptions(options)

  const customKeys = opts.fields
    .map((f) => normalizeKey(f.trim()))
    .filter((f) => f.length > 0)
    .map(escapeRegex)

  const allKeys = [...VRL_BASE_KEYS, ...customKeys]
  const keyPattern = `(?:^|[^a-z0-9])(?:${allKeys.join('|')})(?:$|[^a-z0-9])`
  const tokenPattern = `(?:^|[^a-z0-9])token(?:$|[^a-z0-9])`
  const tokenSafePattern = `(?:^|[^a-z0-9])(?:token_type|token_count|token_usage|token_limit|max_tokens|input_tokens|output_tokens|prompt_tokens|completion_tokens|total_tokens|tokenizer)(?:$|[^a-z0-9])`

  const safeLiteralArray =
    '[' + opts.safe_fields.map((s) => vrlStringLiteral(s)).join(', ') + ']'

  const lines: string[] = [
    FIXED_VRL_MARK,
    '# Pass 0: Capture trace & browser headers that value patterns could misclassify',
    ...VRL_KEEP_PATHS.map((p, idx) => `__bs_kept_${idx} = ${p}`),
    '',
    '# Pass 1: Arbitrary-depth segment-bounded key scrubbing via flatten/unflatten',
    '__bs_sep = "__BS_SEP__"',
    `__bs_safe = ${safeLiteralArray}`,
    `__bs_key_re = ${vrlRegexLiteral(keyPattern)}`,
    `__bs_tok_re = ${vrlRegexLiteral(tokenPattern)}`,
    `__bs_tok_safe_re = ${vrlRegexLiteral(tokenSafePattern)}`,
    '__bs_flat = flatten(., __bs_sep)',
    '__bs_out = {}',
    'for_each(__bs_flat) -> |flat_key, val| {',
    '  __bs_segs = split(flat_key, __bs_sep)',
    '  __bs_hit = false',
    '  for_each(__bs_segs) -> |_i, seg| {',
    '    if !includes(__bs_safe, seg) {',
    '      __bs_norm = downcase(replace(seg, r\'([a-z0-9])([A-Z])\', "$1_$2"))',
    '      if match(__bs_norm, __bs_key_re) {',
    '        __bs_hit = true',
    '      } else if match(__bs_norm, __bs_tok_re) && !match(__bs_norm, __bs_tok_safe_re) && !is_integer(val) && !is_float(val) {',
    '        __bs_hit = true',
    '      }',
    '    }',
    '  }',
    '  if __bs_hit {',
    '    __bs_out = set!(__bs_out, [flat_key], "[Filtered]")',
    '  } else {',
    '    __bs_out = set!(__bs_out, [flat_key], val)',
    '  }',
    '}',
    '. = unflatten(__bs_out, __bs_sep)',
    '',
    '# Pass 1b: Scrub stacktrace frame local variables inside exception.values[*].stacktrace.frames[*].vars',
    'if is_array(.exception.values) {',
    '  .exception.values = map_values(array!(.exception.values)) -> |exc| {',
    '    if is_object(exc) && is_object(exc.stacktrace) && is_array(exc.stacktrace.frames) {',
    '      exc.stacktrace.frames = map_values(array!(exc.stacktrace.frames)) -> |frame| {',
    '        if is_object(frame) && is_object(frame.vars) {',
    '          __bs_vf = flatten(object!(frame.vars), __bs_sep)',
    '          __bs_vo = {}',
    '          for_each(__bs_vf) -> |vk, vv| {',
    '            __bs_vhit = false',
    '            for_each(split(vk, __bs_sep)) -> |_vi, vseg| {',
    '              if !includes(__bs_safe, vseg) {',
    '                __bs_vn = downcase(replace(vseg, r\'([a-z0-9])([A-Z])\', "$1_$2"))',
    '                if match(__bs_vn, __bs_key_re) {',
    '                  __bs_vhit = true',
    '                } else if match(__bs_vn, __bs_tok_re) && !match(__bs_vn, __bs_tok_safe_re) && !is_integer(vv) && !is_float(vv) {',
    '                  __bs_vhit = true',
    '                }',
    '              }',
    '            }',
    '            if __bs_vhit {',
    '              __bs_vo = set!(__bs_vo, [vk], "[Filtered]")',
    '            } else {',
    '              __bs_vo = set!(__bs_vo, [vk], vv)',
    '            }',
    '          }',
    '          frame.vars = unflatten(__bs_vo, __bs_sep)',
    '        }',
    '        frame',
    '      }',
    '    }',
    '    exc',
    '  }',
    '}',
    '',
    '# Pass 2: Recursive string value redaction (16 core + cloud/AI detectors + policy options)',
  ]

  const vrlFilters: string[] = []
  for (const p of VRL_PATTERNS_RAW) {
    if (p.isCloud && !opts.cloud_secrets) continue
    vrlFilters.push(vrlRegexLiteral(p.raw))
  }
  if (opts.ip_addresses) {
    vrlFilters.push(vrlRegexLiteral(VRL_IPV4), vrlRegexLiteral(VRL_IPV6))
  }
  if (opts.emails) {
    vrlFilters.push(vrlRegexLiteral(VRL_EMAIL))
  }
  for (const custom of opts.patterns) {
    if (custom.trim()) {
      vrlFilters.push(vrlRegexLiteral(custom.trim()))
    }
  }

  lines.push('. = redact(., filters: [')
  vrlFilters.forEach((f, idx) => {
    const comma = idx < vrlFilters.length - 1 ? ',' : ''
    lines.push(`  ${f}${comma}`)
  })
  lines.push('], redactor: {"type": "text", "replacement": "[Filtered]"})')

  lines.push('')
  lines.push('# Scrub session cookies that could collide as top-level key names')
  for (const cookieName of ['session', '__session', 'symfony']) {
    if (!opts.safe_fields.includes(cookieName)) {
      lines.push(`if exists(.request.cookies.${cookieName}) { .request.cookies.${cookieName} = "[Filtered]" }`)
    }
  }

  if (opts.ip_addresses) {
    lines.push('del(.user.ip_address)')
  }

  lines.push('')
  lines.push('# Pass 3: Restore trace span IDs and User-Agent headers')
  VRL_KEEP_PATHS.forEach((p, idx) => {
    lines.push(`if __bs_kept_${idx} != null { ${p} = __bs_kept_${idx} }`)
  })

  // Append original Better Stack grouping body before drop filters (matches scrub_errors_fixed.py)
  let body = baseVrl.trim()
  if (body === '.' || body.endsWith('\n.')) {
    body = body.slice(0, -1).trimEnd()
  }
  if (body) {
    lines.push('')
    lines.push('# Pass 4: Original Better Stack exception grouping transformation')
    for (const bodyLine of body.split(/\r?\n/)) {
      lines.push(bodyLine)
    }
  }

  if (opts.drops.length > 0) {
    const globs = opts.drops
      .filter((d) => d.trim().length > 0)
      .map((msg) => msg.split('*').map(escapeRegex).join('.*'))
    if (globs.length > 0) {
      const dropLit = vrlRegexLiteral(`(?is)^(?:${globs.join('|')})$`)
      lines.push('')
      lines.push('# Pass 5: Sentry filters:error_messages drop rules')
      lines.push('__bs_dropped = false')
      lines.push('for_each(array(.exception.values) ?? []) -> |_index, item| {')
      lines.push('  __bs_msg = string(item.value) ?? ""')
      lines.push('  __bs_title = (string(item.type) ?? "") + ": " + __bs_msg')
      lines.push(`  if match(__bs_msg, ${dropLit}) || match(__bs_title, ${dropLit}) { __bs_dropped = true }`)
      lines.push('}')
      lines.push('if __bs_dropped { . = null }')
    }
  }

  lines.push('.')
  return lines.join('\n') + '\n'
}

export function buildCliCommand(options?: ScrubOptions, applicationId = '3014801'): string {
  const opts = normalizeOptions(options)
  const flags: string[] = []

  const quote = (val: string) => `'${val.replace(/'/g, `'\\''`)}'`

  for (const f of opts.fields) {
    if (f.trim()) flags.push(`--field ${quote(f.trim())}`)
  }
  for (const s of opts.safe_fields) {
    if (s.trim()) flags.push(`--safe-field ${quote(s.trim())}`)
  }
  for (const p of opts.patterns) {
    if (p.trim()) flags.push(`--pattern ${quote(p.trim())}`)
  }
  if (opts.ip_addresses) flags.push('--ip-addresses')
  if (opts.emails) flags.push('--emails')
  for (const d of opts.drops) {
    if (d.trim()) flags.push(`--drop ${quote(d.trim())}`)
  }

  const flagStr = flags.length > 0 ? ' ' + flags.join(' ') : ''
  return [
    `# 1. Fetch current VRL, compile hardened scrubbing policy, and verify output`,
    `betterstack application get ${applicationId} --json | jq -r '.data.attributes.vrl_transformation_exceptions' \\`,
    `  | python3 python/scrub_errors_fixed.py${flagStr} > scrubbed.vrl`,
    ``,
    `# 2. Push compiled VRL to Better Stack Error Tracking`,
    `betterstack application update ${applicationId} --vrl-transformation-exceptions "$(cat scrubbed.vrl)"`,
  ].join('\n')
}

export const REDACT_DETECTOR_COUNT = CORE_REDACT_PATTERNS.length
