const TOKEN_MAP: ReadonlyArray<readonly [string, string]> = [
  ['{{SYN:SK_LIVE}}', 'sk' + '_live_'],
  ['{{SYN:RK_LIVE}}', 'rk' + '_live_'],
  ['{{SYN:SK_TEST}}', 'sk' + '_test_'],
  ['{{SYN:RK_TEST}}', 'rk' + '_test_'],
  ['{{SYN:GHP}}', 'ghp' + '_'],
  ['{{SYN:GHO}}', 'gho' + '_'],
  ['{{SYN:GH_PAT}}', 'github' + '_pat_'],
  ['{{SYN:SK_ANT}}', 'sk' + '-ant-'],
  ['{{SYN:SK_PROJ}}', 'sk' + '-proj-'],
  ['{{SYN:XOXB}}', 'xoxb' + '-'],
  ['{{SYN:XOXP}}', 'xoxp' + '-'],
  ['{{SYN:AWS_AKIA}}', 'AK' + 'IA'],
  ['{{SYN:AWS_ASIA}}', 'AS' + 'IA'],
  ['{{SYN:PEM_BEGIN}}', '-----BEGIN ' + 'RSA PRIVATE KEY-----'],
  ['{{SYN:PEM_END}}', '-----END ' + 'RSA PRIVATE KEY-----'],
]

export function hydrateString(value: string): string {
  let out = value
  for (const [placeholder, expanded] of TOKEN_MAP) {
    if (out.includes(placeholder)) {
      out = out.split(placeholder).join(expanded)
    }
  }
  return out
}

export function hydrateSynthetic<T>(value: T): T {
  if (typeof value === 'string') {
    return hydrateString(value) as T
  }
  if (Array.isArray(value)) {
    return value.map((item) => hydrateSynthetic(item)) as T
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = hydrateSynthetic(v)
    }
    return out as T
  }
  return value
}
