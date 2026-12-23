import {
  canonicalJson,
  canonicalSha256,
  runDefaultBetterStack,
  runFixedScrubber,
  runOfficialScrubErrors,
  type JsonObject,
  type JsonValue,
} from './scrubber'
import type { EvalCase } from './evalLoader'

export interface AssertionCheck {
  kind: 'must_not_contain' | 'must_contain' | 'must_equal' | 'expect_dropped' | 'pattern_stable'
  label: string
  passed: boolean
  detail: string
}

export interface EngineEvalOutcome {
  passed: boolean
  dropped: boolean
  output: JsonObject | null
  checks: AssertionCheck[]
  sha256: string
}

export interface CaseEvalResult {
  evalCase: EvalCase
  fixed: EngineEvalOutcome
  official: EngineEvalOutcome
  expectedSha256: string | null
  parityMatches: boolean | null
}

export interface EvalSuiteSummary {
  total: number
  fixedPassed: number
  officialPassed: number
  parityChecked: number
  parityMatched: number
  durationMs: number
  results: CaseEvalResult[]
}

function getByDotPath(obj: JsonValue | null, path: string): unknown {
  if (obj === null || typeof obj !== 'object') return undefined
  const segments: string[] = []
  const tokenRe = /([^.[\]]+)|\[(\d+)\]/g
  let m: RegExpExecArray | null
  while ((m = tokenRe.exec(path)) !== null) {
    segments.push(m[1] ?? m[2])
  }

  let curr: unknown = obj
  for (const seg of segments) {
    if (curr === null || curr === undefined) return undefined
    if (Array.isArray(curr)) {
      const idx = Number(seg)
      if (!Number.isInteger(idx) || idx < 0 || idx >= curr.length) return undefined
      curr = curr[idx]
    } else if (typeof curr === 'object') {
      const rec = curr as Record<string, unknown>
      if (!(seg in rec)) return undefined
      curr = rec[seg]
    } else {
      return undefined
    }
  }
  return curr
}

function deepEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b)
}

function evaluateOutput(
  evalCase: EvalCase,
  output: JsonObject | null,
  patternBefore: string,
): EngineEvalOutcome {
  const checks: AssertionCheck[] = []
  const dropped = output === null
  const sha = canonicalSha256(output)

  if (evalCase.expect_dropped) {
    const ok = dropped
    checks.push({
      kind: 'expect_dropped',
      label: 'Event dropped (null)',
      passed: ok,
      detail: ok ? 'Event returned null as expected' : 'Expected event to be dropped, but it was kept',
    })
    return { passed: ok, dropped, output, checks, sha256: sha }
  }

  if (dropped) {
    checks.push({
      kind: 'expect_dropped',
      label: 'Event preserved (not dropped)',
      passed: false,
      detail: 'Event was unexpectedly dropped (returned null)',
    })
    return { passed: false, dropped, output, checks, sha256: sha }
  }

  // Canonical JSON string matching python/scrub_simulator.py evaluate_case
  const serialized = canonicalJson(output)

  if (evalCase.must_not_contain) {
    for (const needle of evalCase.must_not_contain) {
      const ok = !serialized.includes(needle)
      checks.push({
        kind: 'must_not_contain',
        label: `Redacted: ${needle.slice(0, 36)}`,
        passed: ok,
        detail: ok ? `Not present in scrubbed payload` : `LEAKED raw substring "${needle}"`,
      })
    }
  }

  if (evalCase.must_contain) {
    for (const needle of evalCase.must_contain) {
      const ok = serialized.includes(needle)
      checks.push({
        kind: 'must_contain',
        label: `Preserved: ${needle.slice(0, 36)}`,
        passed: ok,
        detail: ok ? `Present in output` : `Missing expected substring "${needle}"`,
      })
    }
  }

  if (evalCase.expect_pattern_stable) {
    const actualPattern = typeof output._pattern === 'string' ? output._pattern : null
    const ok = actualPattern === patternBefore
    checks.push({
      kind: 'pattern_stable',
      label: `._pattern == ${patternBefore}`,
      passed: ok,
      detail: ok
        ? `Grouping hash unchanged (${actualPattern})`
        : `Grouping hash drifted: expected ${patternBefore}, got ${String(actualPattern)}`,
    })
  }

  if (evalCase.must_equal) {
    for (const [dotPath, expected] of Object.entries(evalCase.must_equal)) {
      const actual = getByDotPath(output, dotPath)
      const ok = deepEqual(actual, expected)
      checks.push({
        kind: 'must_equal',
        label: `${dotPath} == ${JSON.stringify(expected)}`,
        passed: ok,
        detail: ok
          ? `Matched ${JSON.stringify(actual)}`
          : `Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
      })
    }
  }

  const passed = checks.every((c) => c.passed)
  return { passed, dropped, output, checks, sha256: sha }
}

export function runEvalSuite(
  cases: EvalCase[],
  hashesById: Record<string, string> = {},
): EvalSuiteSummary {
  const start = typeof performance !== 'undefined' ? performance.now() : Date.now()
  const results: CaseEvalResult[] = []
  let fixedPassed = 0
  let officialPassed = 0
  let parityChecked = 0
  let parityMatched = 0

  for (const evalCase of cases) {
    const baseline = runDefaultBetterStack(evalCase.event)
    const patternBefore = String(baseline._pattern ?? '')

    const fixedOut = runFixedScrubber(evalCase.event, evalCase.options)
    const officialOut = runOfficialScrubErrors(evalCase.event, evalCase.options)

    const fixed = evaluateOutput(evalCase, fixedOut, patternBefore)
    const official = evaluateOutput(evalCase, officialOut, patternBefore)

    if (fixed.passed) fixedPassed++
    if (official.passed) officialPassed++

    const expectedSha256 = hashesById[evalCase.id] ?? null
    let parityMatches: boolean | null = null
    if (expectedSha256) {
      parityChecked++
      parityMatches = fixed.sha256 === expectedSha256
      if (parityMatches) parityMatched++
    }

    results.push({
      evalCase,
      fixed,
      official,
      expectedSha256,
      parityMatches,
    })
  }

  const end = typeof performance !== 'undefined' ? performance.now() : Date.now()

  return {
    total: cases.length,
    fixedPassed,
    officialPassed,
    parityChecked,
    parityMatched,
    durationMs: Math.max(0.1, Number((end - start).toFixed(2))),
    results,
  }
}
