import type { JsonObject, ScrubOptions } from './scrubber'
import { hydrateSynthetic } from './syntheticTokens'

export interface EvalCase {
  id: string
  category: string
  name: string
  description?: string
  options?: ScrubOptions
  event: JsonObject
  must_not_contain?: string[]
  must_contain?: string[]
  must_equal?: Record<string, unknown>
  expect_dropped?: boolean
  expect_pattern_stable?: boolean
}

export interface ParityManifest {
  schema_version?: number
  total_cases?: number
  fixed_pass_count?: number
  official_pass_count?: number
  cases?: Array<{
    id: string
    fixed_sha256: string
    official_sha256?: string
    fixed_pass?: boolean
    official_pass?: boolean
  }>
}

interface RawModule {
  default?: unknown
}

// Eagerly bundle shared JSON artifacts if present at build time (zero network requests on GitHub Pages)
const sharedJsonModules = import.meta.glob<RawModule>('../../shared/*.json', { eager: true })

function extractModule(suffix: string): unknown | null {
  for (const [path, mod] of Object.entries(sharedJsonModules)) {
    if (path.endsWith(suffix)) {
      return mod.default ?? mod
    }
  }
  return null
}

function normalizeEvalCases(raw: unknown): EvalCase[] {
  if (!raw) return []
  const arr = Array.isArray(raw)
    ? raw
    : typeof raw === 'object' && raw !== null && Array.isArray((raw as Record<string, unknown>).cases)
      ? ((raw as Record<string, unknown>).cases as unknown[])
      : []

  return arr
    .filter((item): item is Record<string, unknown> => typeof item === 'object' && item !== null)
    .map((item, idx) => {
      const ev = (item.event ?? item.input ?? item.payload ?? {}) as JsonObject
      const opts = (item.options ?? {}) as ScrubOptions
      return {
        id: String(item.id ?? `case-${idx + 1}`),
        category: String(item.category ?? 'General'),
        name: String(item.title ?? item.name ?? item.id ?? `Case ${idx + 1}`),
        description: typeof item.description === 'string' ? item.description : undefined,
        options: opts,
        event: ev,
        must_not_contain: Array.isArray(item.must_not_contain)
          ? (item.must_not_contain as string[])
          : undefined,
        must_contain: Array.isArray(item.must_contain)
          ? (item.must_contain as string[])
          : undefined,
        must_equal:
          item.must_equal && typeof item.must_equal === 'object' && !Array.isArray(item.must_equal)
            ? (item.must_equal as Record<string, unknown>)
            : undefined,
        expect_dropped: Boolean(item.expect_dropped ?? false),
        expect_pattern_stable: Boolean(item.expect_pattern_stable ?? false),
      }
    })
}

export function loadEvalCases(): { cases: EvalCase[]; source: 'shared' | 'empty' } {
  const raw = extractModule('eval-cases.json')
  if (raw) {
    return { cases: hydrateSynthetic(normalizeEvalCases(raw)), source: 'shared' }
  }
  return { cases: [], source: 'empty' }
}

export function loadParityManifest(): {
  manifest: ParityManifest | null
  hashesById: Record<string, string>
} {
  const raw = extractModule('parity-manifest.json')
  if (!raw || typeof raw !== 'object') {
    return { manifest: null, hashesById: {} }
  }

  const manifest = hydrateSynthetic(raw as ParityManifest)
  const hashesById: Record<string, string> = {}

  if (Array.isArray(manifest.cases)) {
    for (const entry of manifest.cases) {
      if (entry && typeof entry.id === 'string' && typeof entry.fixed_sha256 === 'string') {
        hashesById[entry.id] = entry.fixed_sha256
      }
    }
  } else {
    const rec = raw as Record<string, unknown>
    if (rec.hashes && typeof rec.hashes === 'object') {
      for (const [k, v] of Object.entries(rec.hashes as Record<string, unknown>)) {
        if (typeof v === 'string') hashesById[k] = v
      }
    }
  }

  return { manifest, hashesById }
}
