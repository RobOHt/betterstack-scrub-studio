import { sha256Hex } from './sha256'

export type JsonPrimitive = string | number | boolean | null
export type JsonValue = JsonPrimitive | JsonObject | JsonArray
export interface JsonObject {
  [key: string]: JsonValue
}
export type JsonArray = JsonValue[]

export interface ScrubOptions {
  fields?: string[]
  safe_fields?: string[]
  patterns?: string[]
  ip_addresses?: boolean
  emails?: boolean
  drops?: string[]
  /** When false, disables cloud/AI/SaaS secret detectors (patterns 11-16). Defaults to true. */
  cloud_secrets?: boolean
}

export interface NormalizedScrubOptions {
  fields: string[]
  safe_fields: string[]
  patterns: string[]
  ip_addresses: boolean
  emails: boolean
  drops: string[]
  cloud_secrets: boolean
}

export function normalizeOptions(options?: ScrubOptions): NormalizedScrubOptions {
  const raw = (options ?? {}) as Record<string, unknown>
  return {
    fields: Array.isArray(raw.fields)
      ? (raw.fields as string[])
      : Array.isArray(raw.field)
        ? (raw.field as string[])
        : [],
    safe_fields: Array.isArray(raw.safe_fields)
      ? (raw.safe_fields as string[])
      : Array.isArray(raw.safe_field)
        ? (raw.safe_field as string[])
        : Array.isArray(raw.safeFields)
          ? (raw.safeFields as string[])
          : [],
    patterns: Array.isArray(raw.patterns)
      ? (raw.patterns as string[])
      : Array.isArray(raw.pattern)
        ? (raw.pattern as string[])
        : [],
    ip_addresses: Boolean(raw.ip_addresses ?? raw.ipAddresses ?? false),
    emails: Boolean(raw.emails ?? false),
    drops: Array.isArray(raw.drops)
      ? (raw.drops as string[])
      : Array.isArray(raw.drop)
        ? (raw.drop as string[])
        : [],
    cloud_secrets: raw.cloud_secrets === undefined ? true : Boolean(raw.cloud_secrets),
  }
}

export function normalizeKey(seg: string): string {
  return seg.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()
}

export function escapeRegex(text: string): string {
  return text.replace(/[\\.+*?()|[\]{}^$]/g, '\\$&')
}

export const KEY_RE =
  /(?:^|[^a-z0-9])(?:password|passwd|mysql_pwd|passphrase|secret|secrets|credentials?|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|encryption[_-]?key|authorization|proxy[_-]?authorization|auth|bearer|cookie|set[_-]?cookie|csrf|xsrf|csrftoken|session[_-]?id|sessionid|phpsessid|jsessionid|aspsessid|user_session|mysession|connect\.sid|laravel_session|rack\.session|ssn|social_security|credit[_-]?card|card[_-]?number|cvv|cvc|iban)(?:$|[^a-z0-9])/

export const TOKEN_RE = /(?:^|[^a-z0-9])token(?:$|[^a-z0-9])/

export const TOKEN_SAFE_RE =
  /(?:^|[^a-z0-9])(?:token_type|token_count|token_usage|token_limit|max_tokens|input_tokens|output_tokens|prompt_tokens|completion_tokens|total_tokens|tokenizer)(?:$|[^a-z0-9])/

export const CORE_REDACT_PATTERNS: ReadonlyArray<{ name: string; regex: RegExp; isCloud?: boolean }> = [
  {
    name: 'Key-Value Secret in Text',
    regex:
      /\b(?:password|passwd|mysql_pwd|passphrase|secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|authorization|bearer|credentials|csrf(?:token)?|xsrf(?:token)?|session[_-]?id|sessionid|phpsessid|token)\b[\\"']*(?:\s*(?:=>|[=:])\s*(?:"(?:[^"\\]|\\.)*"|'[^']*')|=[\\"']*(?:(?:bearer|basic)\s+)?[^\s"',;&}]+|\s*:\s*[\\"']*(?:(?:bearer|basic)\s+)?[^\s"',;&}]+)/gi,
  },
  {
    name: 'Credit Card (PAN)',
    regex:
      /\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|4[4-9]\d|5\d{2}))(?:[ -]?\d{4}){3}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b/g,
  },
  {
    name: 'Bearer Token',
    regex: /\bbearer\s+[\w.~+/=-]{8,}/gi,
  },
  {
    name: 'Session / CSRF Cookie',
    regex:
      /\b(?:(?:__)?session(?:_?id)?|sid|connect\.sid|phpsessid|jsessionid|symfony|csrf(?:token)?|xsrf(?:token)?)=[^;\s"'&]+/gi,
  },
  {
    name: 'URL Basic Auth Credentials',
    regex: /:\/\/[^\s:/@]*:[^\s/@]+@/g,
  },
  {
    name: 'URL Query String Secret',
    regex: /\b(?:api[_-]?key|access[_-]?token|token|secret|password|auth|sig|signature)=[^&#\s"']+/gi,
  },
  {
    name: 'JWT (JSON Web Token)',
    regex: /\beyJ[\w-]+\.[\w-]+\.[\w-]+/g,
  },
  {
    name: 'PEM Private Key',
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  {
    name: 'US SSN',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    name: 'IBAN',
    regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
  },
  {
    name: 'Stripe Secret / Restricted Key',
    regex: /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
    isCloud: true,
  },
  {
    name: 'AWS Access Key ID',
    regex: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g,
    isCloud: true,
  },
  {
    name: 'GitHub Token',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
    isCloud: true,
  },
  {
    name: 'Anthropic API Key',
    regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}\b/g,
    isCloud: true,
  },
  {
    name: 'OpenAI Project / Admin Key',
    regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}\b/g,
    isCloud: true,
  },
  {
    name: 'Slack Token',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    isCloud: true,
  },
]

export const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g
export const IPV6_RE =
  /\b(?:[a-f0-9]{1,4}:){7}[a-f0-9]{1,4}\b|\b[a-f]{0,3}\d[a-f0-9]{0,3}:(?:[a-f0-9]{1,4}:){0,6}:(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,6}\b)?|::[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,6}\b/gi
export const EMAIL_RE = /\b[\w.+\-]+@[\w.\-]+\.[a-zA-Z]{2,}\b/g

export const KEEP_PATHS: ReadonlyArray<ReadonlyArray<string>> = [
  ['span', 'span_id'],
  ['span', 'parent_span_id'],
  ['contexts', 'trace', 'span_id'],
  ['contexts', 'trace', 'parent_span_id'],
  ['request', 'headers', 'User-Agent'],
  ['request', 'headers', 'user-agent'],
]

const OFFICIAL_COOKIE_NAMES = ['session', '__session', 'symfony'] as const

function isPlainObject(v: unknown): v is JsonObject {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function deepClone<T extends JsonValue>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T
}

function getNested(obj: JsonObject, path: ReadonlyArray<string>): JsonValue | undefined {
  let curr: JsonValue = obj
  for (const key of path) {
    if (!isPlainObject(curr) || !(key in curr)) return undefined
    curr = curr[key]
  }
  return curr
}

function setNested(obj: JsonObject, path: ReadonlyArray<string>, value: JsonValue): void {
  let curr: JsonObject = obj
  for (let i = 0; i < path.length - 1; i++) {
    const key = path[i]
    const next = curr[key]
    if (!isPlainObject(next)) {
      curr[key] = {}
    }
    curr = curr[key] as JsonObject
  }
  curr[path[path.length - 1]] = value
}

/**
 * Compile a Rust/PCRE-style regex string (supporting leading (?i), (?m), (?s) inline flags)
 * into a global JavaScript RegExp.
 */
export function compileUserPattern(pattern: string): RegExp | null {
  if (!pattern || !pattern.trim()) return null
  let source = pattern
  const flags = new Set<string>(['g'])

  const flagPrefix = source.match(/^\(\?([ims]+)\)/)
  if (flagPrefix) {
    for (const ch of flagPrefix[1]) {
      flags.add(ch)
    }
    source = source.slice(flagPrefix[0].length)
  }

  try {
    return new RegExp(source, Array.from(flags).join(''))
  } catch {
    return null
  }
}

function cloneRegex(re: RegExp): RegExp {
  const flags = re.flags.includes('g') ? re.flags : re.flags + 'g'
  return new RegExp(re.source, flags)
}

function buildCustomFieldRegex(fields: string[]): RegExp | null {
  const cleaned = fields
    .map((f) => normalizeKey(f.trim()))
    .filter((f) => f.length > 0)
  if (cleaned.length === 0) return null
  const body = cleaned.map((f) => escapeRegex(f)).join('|')
  return new RegExp(`(?:^|[^a-z0-9])(?:${body})(?:$|[^a-z0-9])`)
}

function pass1Fixed(
  node: JsonValue,
  keyHit: boolean,
  tokenHit: boolean,
  customFieldRe: RegExp | null,
  safeSet: Set<string>,
): JsonValue {
  if (node === null) {
    return null
  }
  if (isPlainObject(node)) {
    const out: JsonObject = {}
    for (const seg of Object.keys(node)) {
      let segKeyHit = keyHit
      let segTokenHit = tokenHit
      if (!safeSet.has(seg)) {
        const norm = normalizeKey(seg)
        if (KEY_RE.test(norm) || (customFieldRe !== null && customFieldRe.test(norm))) {
          segKeyHit = true
        }
        if (TOKEN_RE.test(norm) && !TOKEN_SAFE_RE.test(norm)) {
          segTokenHit = true
        }
      }
      out[seg] = pass1Fixed(node[seg], segKeyHit, segTokenHit, customFieldRe, safeSet)
    }
    return out
  }
  if (Array.isArray(node)) {
    return node.map((item) => pass1Fixed(item, keyHit, tokenHit, customFieldRe, safeSet))
  }

  // Primitive leaf (string, number, boolean)
  if (keyHit) {
    return '[Filtered]'
  }
  if (tokenHit && typeof node !== 'number') {
    return '[Filtered]'
  }
  return node
}

function redactString(text: string, regexes: RegExp[]): string {
  let out = text
  for (const re of regexes) {
    re.lastIndex = 0
    out = out.replace(re, '[Filtered]')
  }
  return out
}

function pass2RedactValues(value: JsonValue, regexes: RegExp[]): JsonValue {
  if (typeof value === 'string') {
    return redactString(value, regexes)
  }
  if (Array.isArray(value)) {
    return value.map((item) => pass2RedactValues(item, regexes))
  }
  if (isPlainObject(value)) {
    const out: JsonObject = {}
    for (const k of Object.keys(value)) {
      out[k] = pass2RedactValues(value[k], regexes)
    }
    return out
  }
  return value
}

function matchesDropRules(event: JsonObject, drops: string[]): boolean {
  if (drops.length === 0) return false
  const exc = event.exception
  if (!isPlainObject(exc) || !Array.isArray(exc.values)) return false

  const globs = drops
    .filter((d) => d.length > 0)
    .map((msg) => msg.split('*').map(escapeRegex).join('.*'))
  if (globs.length === 0) return false

  const dropRe = new RegExp(`^(?:${globs.join('|')})$`, 'is')
  for (const item of exc.values) {
    if (!isPlainObject(item)) continue
    const message = typeof item.value === 'string' ? item.value : ''
    const type = typeof item.type === 'string' ? item.type : ''
    const title = `${type}: ${message}`
    if (dropRe.test(message) || dropRe.test(title)) {
      return true
    }
  }
  return false
}

function vrlToString(value: JsonValue | undefined): string | null {
  if (value === undefined || value === null || typeof value === 'object') {
    return null
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false'
  }
  return String(value)
}

/**
 * Exact Better Stack default VRL SHA-256 grouping hash (`._pattern`)
 * matching `fixtures/default-exceptions.vrl` and `python/scrub_simulator.py`.
 */
export function computeBetterStackPattern(event: JsonObject): string {
  const summaryDict = isPlainObject(event.summary) ? event.summary : {}

  const rawMsg = vrlToString(summaryDict.message)
  let normalized = rawMsg !== null ? rawMsg : ''
  normalized = normalized.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g, '*')
  normalized = normalized.replace(/\b[0-9a-fA-F]{8,}\b/g, '*')
  normalized = normalized.replace(/[\w.+\-]+@[\w.\-]+\.[a-zA-Z]{2,}/g, '*')
  normalized = normalized.replace(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g, '*')
  normalized = normalized.replace(/\b\d{4,}\b/g, '*')

  const sType = summaryDict.type
  const callStackHash = summaryDict.call_stack_hash

  let grouping: string
  if (sType === undefined || sType === null) {
    grouping = normalized
  } else if (callStackHash !== undefined && callStackHash !== null) {
    const cshStr = vrlToString(callStackHash) ?? ''
    const typeStr = vrlToString(sType) ?? ''
    grouping = `${cshStr}:${typeStr}`
  } else {
    const typeStr = vrlToString(sType)
    grouping = typeStr === null ? '' : `${typeStr}:${normalized}`
  }

  if (Array.isArray(event.fingerprint) && event.fingerprint.length > 0) {
    const actual = event.fingerprint.map((val) => (val === '{{ default }}' ? grouping : val))
    if (actual.every((item) => typeof item === 'string')) {
      grouping = (actual as string[]).join(':')
    } else {
      grouping = ''
    }
  }

  return sha256Hex(grouping).slice(0, 24)
}

/**
 * Default Better Stack ingestion (no scrubbing at all, only computes ._pattern).
 */
export function runDefaultBetterStack(inputEvent: JsonObject): JsonObject {
  const out = deepClone(inputEvent)
  out._pattern = computeBetterStackPattern(out)
  return out
}

/**
 * Fixed Better Stack server-side VRL scrubber — 100% deterministic byte-for-byte parity
 * with `python/scrub_simulator.py`.
 */
export function runFixedScrubber(inputEvent: JsonObject, options?: ScrubOptions): JsonObject | null {
  const opts = normalizeOptions(options)
  const cloned = deepClone(inputEvent)

  const safeSet = new Set<string>(opts.safe_fields)
  const customFieldRe = buildCustomFieldRegex(opts.fields)

  // Pass 1: Structural arbitrary-depth key scrubbing
  let result = pass1Fixed(cloned, false, false, customFieldRe, safeSet) as JsonObject

  // Save KEEP paths right before Pass 2 value redaction (matching VRL & Python)
  const kept: Array<{ path: ReadonlyArray<string>; value: JsonValue }> = []
  for (const path of KEEP_PATHS) {
    const val = getNested(result, path)
    if (val !== undefined && val !== null) {
      kept.push({ path, value: deepClone(val) })
    }
  }

  // Pass 2: 16 base regexes in exact order + optional IP + optional email + custom patterns
  const regexes: RegExp[] = []
  for (const entry of CORE_REDACT_PATTERNS) {
    if (entry.isCloud && !opts.cloud_secrets) continue
    regexes.push(cloneRegex(entry.regex))
  }
  if (opts.ip_addresses) {
    regexes.push(cloneRegex(IPV4_RE), cloneRegex(IPV6_RE))
  }
  if (opts.emails) {
    regexes.push(cloneRegex(EMAIL_RE))
  }
  for (const raw of opts.patterns) {
    const compiled = compileUserPattern(raw)
    if (compiled) regexes.push(compiled)
  }

  result = pass2RedactValues(result, regexes) as JsonObject

  if (opts.ip_addresses && isPlainObject(result.user) && 'ip_address' in result.user) {
    delete result.user.ip_address
  }

  // Pass 3: KEEP restoration
  for (const item of kept) {
    setNested(result, item.path, item.value)
  }

  // Pass 4: Drop rules
  if (matchesDropRules(result, opts.drops)) {
    return null
  }

  // Pass 5: Better Stack grouping hash ._pattern
  result._pattern = computeBetterStackPattern(result)
  return result
}

// ============================================================================
// Official scrub-errors.py accurate simulator (to prove exact regressions!)
// ============================================================================

const OFFICIAL_FIELDS = [
  'password',
  'secret',
  'passwd',
  'api[-_]?key',
  'auth',
  'credentials',
  'mysql_pwd',
  'private[-_]?key',
  'bearer',
  'csrf',
  'xsrf',
  'sessionid',
  'phpsessid',
  'user_session',
  'mysession',
  'connect\\.sid',
  'laravel_session',
]

const OFFICIAL_PATTERNS: ReadonlyArray<RegExp> = [
  /\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|4[4-9]\d|5\d{2}))(?:[ -]?\d{4}){3}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b/g,
  /\bbearer\s+[\w.~+/=-]{8,}/gi,
  /\b(?:(?:__)?session|symfony)=[^;\s]+/g,
  /:\/\/[^\s:/@]*:[^\s/@]+@/g,
  /\beyJ[\w-]+\.[\w-]+\.[\w-]+/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /\b\d{3}-\d{2}-\d{4}\b/g,
  /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
]

const JSON_STRING_RE_PART = '"(?:[^"\\\\]|\\\\.)*"'

function buildOfficialNestedJsonValuePattern(depth = 6): string {
  let value = JSON_STRING_RE_PART
  for (let i = 0; i < depth; i++) {
    value = `${JSON_STRING_RE_PART}|[\\[{](?:[^\\[\\]{}"]|${value})*[\\]}]`
  }
  return value
}

const OFFICIAL_NESTED_VALUE_6 = buildOfficialNestedJsonValuePattern(6)

/**
 * Faithful simulator of `fixtures/official-scrub-errors.py`.
 */
export function runOfficialScrubErrors(inputEvent: JsonObject, options?: ScrubOptions): JsonObject | null {
  const opts = normalizeOptions(options)
  const numbersList = [...OFFICIAL_FIELDS, ...opts.fields.map(escapeRegex)]
  const numbers = numbersList.join('|')
  const names = `${numbers}|token`

  let scrubbed = JSON.stringify(inputEvent)

  opts.safe_fields.forEach((name, idx) => {
    const re = new RegExp(`"${escapeRegex(name)}":`, 'g')
    scrubbed = scrubbed.replace(re, `"__safe_${idx}":`)
  })

  try {
    const keyValRe = new RegExp(
      `"([^"\\\\]*(?:${names})[^"\\\\]*)":(?:${OFFICIAL_NESTED_VALUE_6})`,
      'gi',
    )
    scrubbed = scrubbed.replace(keyValRe, '"$1":"[Filtered]"')
  } catch {
    // Fallback if engine limits exceeded
  }

  const keyNumRe = new RegExp(
    `"([^"\\\\]*(?:${numbers})[^"\\\\]*)":(?:-?[0-9][0-9.eE+-]*)`,
    'gi',
  )
  scrubbed = scrubbed.replace(keyNumRe, '"$1":"[Filtered]"')

  opts.safe_fields.forEach((name, idx) => {
    const re = new RegExp(`"__safe_${idx}":`, 'g')
    scrubbed = scrubbed.replace(re, `"${name.replace(/\$/g, '$$$')}"` + ':')
  })

  let parsed: JsonObject
  try {
    const tmp = JSON.parse(scrubbed) as JsonValue
    parsed = isPlainObject(tmp) ? tmp : { scrubbing_failed: true }
  } catch {
    parsed = { scrubbing_failed: true }
  }

  const kept: Array<{ path: ReadonlyArray<string>; value: JsonValue }> = []
  for (const path of KEEP_PATHS) {
    const val = getNested(parsed, path)
    if (val !== undefined && val !== null) {
      kept.push({ path, value: deepClone(val) })
    }
  }

  const quoted = `"(?:[^"\\\\]|\\\\.)*"|\\\\+"[^"]*"|\\\\*'[^']*'|\\[[^\\]]*\\]|\\{[^}]*\\}`
  const plain = `[\\\\"']*(?:(?:bearer|basic)\\s+)?[^\\s"',;&}]+`
  const inTextRe = new RegExp(
    `(?:${names})[\\w-]*[\\\\"']*(?:\\s*(?:=>|[=:])\\s*(?:${quoted})|\\s*:\\s*${plain}|=${plain})`,
    'gi',
  )

  const regexes: RegExp[] = [inTextRe, ...OFFICIAL_PATTERNS.map(cloneRegex)]
  if (opts.ip_addresses) {
    regexes.push(cloneRegex(IPV4_RE), cloneRegex(IPV6_RE))
  }
  for (const raw of opts.patterns) {
    const compiled = compileUserPattern(raw)
    if (compiled) regexes.push(compiled)
  }

  let result = pass2RedactValues(parsed, regexes) as JsonObject

  if (isPlainObject(result.request) && isPlainObject(result.request.cookies)) {
    for (const cookieName of OFFICIAL_COOKIE_NAMES) {
      if (cookieName in result.request.cookies) {
        result.request.cookies[cookieName] = '[Filtered]'
      }
    }
  }

  for (const item of kept) {
    setNested(result, item.path, item.value)
  }

  if (opts.ip_addresses && isPlainObject(result.user) && 'ip_address' in result.user) {
    delete result.user.ip_address
  }

  result._pattern = computeBetterStackPattern(result)

  if (matchesDropRules(result, opts.drops)) {
    return null
  }

  return result
}

// ============================================================================
// Canonical JSON serialization for byte-for-byte Python SHA-256 parity
// ============================================================================

function sortKeysDeep(value: JsonValue): JsonValue {
  if (Array.isArray(value)) {
    return value.map(sortKeysDeep)
  }
  if (isPlainObject(value)) {
    const sorted: JsonObject = {}
    const keys = Object.keys(value).sort()
    for (const k of keys) {
      sorted[k] = sortKeysDeep(value[k])
    }
    return sorted
  }
  return value
}

/**
 * Matches Python's `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)`.
 */
export function canonicalJson(value: JsonValue): string {
  return JSON.stringify(sortKeysDeep(value))
}

export function canonicalSha256(value: JsonValue): string {
  return sha256Hex(canonicalJson(value))
}

// ============================================================================
// Diff / leaf-inspection helpers for UI diagnostics
// ============================================================================

export interface LeafEntry {
  path: string
  value: JsonValue
}

export function flattenLeaves(value: JsonValue, prefix = ''): LeafEntry[] {
  if (Array.isArray(value)) {
    if (value.length === 0) return [{ path: prefix || '$', value }]
    const entries: LeafEntry[] = []
    value.forEach((item, idx) => {
      entries.push(...flattenLeaves(item, `${prefix}[${idx}]`))
    })
    return entries
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value)
    if (keys.length === 0) return [{ path: prefix || '$', value }]
    const entries: LeafEntry[] = []
    for (const k of keys) {
      const next = prefix ? `${prefix}.${k}` : k
      entries.push(...flattenLeaves(value[k], next))
    }
    return entries
  }
  return [{ path: prefix || '$', value }]
}

/**
 * Check whether any string or sensitive field in `event` still contains raw secret patterns.
 */
export function detectExposedSecrets(
  event: JsonObject | null,
  options?: ScrubOptions,
): Array<{ path: string; rule: string; snippet: string }> {
  if (!event) return []
  const opts = normalizeOptions(options)
  const safeSet = new Set<string>(opts.safe_fields)
  const customFieldRe = buildCustomFieldRegex(opts.fields)
  const findings: Array<{ path: string; rule: string; snippet: string }> = []

  const regexEntries: Array<{ name: string; regex: RegExp }> = []
  for (const entry of CORE_REDACT_PATTERNS) {
    if (entry.isCloud && !opts.cloud_secrets) continue
    regexEntries.push({ name: entry.name, regex: cloneRegex(entry.regex) })
  }
  if (opts.ip_addresses) {
    regexEntries.push({ name: 'IPv4 Address', regex: cloneRegex(IPV4_RE) })
    regexEntries.push({ name: 'IPv6 Address', regex: cloneRegex(IPV6_RE) })
  }
  if (opts.emails) {
    regexEntries.push({ name: 'Email Address', regex: cloneRegex(EMAIL_RE) })
  }
  for (const raw of opts.patterns) {
    const compiled = compileUserPattern(raw)
    if (compiled) regexEntries.push({ name: 'Custom Pattern', regex: compiled })
  }

  const keepSet = new Set(KEEP_PATHS.map((p) => p.join('.')))

  const walk = (
    val: JsonValue,
    keyHit: boolean,
    tokenHit: boolean,
    displayPath: string,
  ): void => {
    if (val === null) return
    if (isPlainObject(val)) {
      for (const k of Object.keys(val)) {
        let nextKeyHit = keyHit
        let nextTokenHit = tokenHit
        if (!safeSet.has(k)) {
          const norm = normalizeKey(k)
          if (KEY_RE.test(norm) || (customFieldRe !== null && customFieldRe.test(norm))) {
            nextKeyHit = true
          }
          if (TOKEN_RE.test(norm) && !TOKEN_SAFE_RE.test(norm)) {
            nextTokenHit = true
          }
        }
        const nextPath = displayPath ? `${displayPath}.${k}` : k
        walk(val[k], nextKeyHit, nextTokenHit, nextPath)
      }
      return
    }
    if (Array.isArray(val)) {
      val.forEach((item, idx) => walk(item, keyHit, tokenHit, `${displayPath}[${idx}]`))
      return
    }
    if (keepSet.has(displayPath)) return
    if (val === '[Filtered]') return

    if (keyHit || (tokenHit && typeof val !== 'number')) {
      findings.push({
        path: displayPath,
        rule: 'Sensitive Key Exposed',
        snippet: String(val).slice(0, 64),
      })
      return
    }

    if (typeof val === 'string') {
      for (const entry of regexEntries) {
        entry.regex.lastIndex = 0
        const m = entry.regex.exec(val)
        if (m) {
          findings.push({
            path: displayPath,
            rule: entry.name,
            snippet: m[0].slice(0, 64),
          })
          break
        }
      }
    }
  }

  walk(event, false, false, '')
  return findings
}
