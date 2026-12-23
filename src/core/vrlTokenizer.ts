export type VrlTokenKind = 'comment' | 'keyword' | 'fn' | 'regex' | 'string' | 'path' | 'number' | 'plain'

export interface VrlToken {
  kind: VrlTokenKind
  text: string
}

const KEYWORDS = new Set(['if', 'else', 'true', 'false', 'null'])
const BUILTINS = new Set([
  'flatten',
  'unflatten',
  'for_each',
  'map_values',
  'redact',
  'replace',
  'match',
  'split',
  'downcase',
  'includes',
  'exists',
  'del',
  'set!',
  'array',
  'array!',
  'is_array',
  'is_object',
  'is_integer',
  'is_float',
  'string',
  'to_string',
  'length!',
  'join',
  'slice!',
  'sha2',
])

const TOKEN_RE =
  /(r'(?:\\.|[^'])*'|"(?:\\.|[^"])*"|\.[a-zA-Z_][a-zA-Z0-9_."'-]*|\b[a-zA-Z_][a-zA-Z0-9_]*!?|\b\d+\b)/g

/**
 * Pure-data VRL line tokenizer for safe Vue text-only rendering.
 */
export function tokenizeVrlLine(line: string): VrlToken[] {
  const trimmed = line.trimStart()
  if (trimmed.startsWith('#')) {
    return [{ kind: 'comment', text: line }]
  }

  const tokens: VrlToken[] = []
  let lastIdx = 0
  TOKEN_RE.lastIndex = 0
  let m: RegExpExecArray | null

  while ((m = TOKEN_RE.exec(line)) !== null) {
    if (m.index > lastIdx) {
      tokens.push({ kind: 'plain', text: line.slice(lastIdx, m.index) })
    }
    const raw = m[0]
    let kind: VrlTokenKind = 'plain'
    if (raw.startsWith("r'")) {
      kind = 'regex'
    } else if (raw.startsWith('"')) {
      kind = 'string'
    } else if (raw.startsWith('.')) {
      kind = 'path'
    } else if (/^\d+$/.test(raw)) {
      kind = 'number'
    } else if (KEYWORDS.has(raw)) {
      kind = 'keyword'
    } else if (BUILTINS.has(raw)) {
      kind = 'fn'
    }
    tokens.push({ kind, text: raw })
    lastIdx = m.index + raw.length
  }

  if (lastIdx < line.length) {
    tokens.push({ kind: 'plain', text: line.slice(lastIdx) })
  }

  return tokens.length > 0 ? tokens : [{ kind: 'plain', text: '' }]
}
