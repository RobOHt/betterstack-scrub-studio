<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Fingerprint,
  Play,
  Search,
  ShieldCheck,
  XCircle,
} from 'lucide-vue-next'
import { loadEvalCases, loadParityManifest } from '@/core/evalLoader'
import { runEvalSuite, type EvalSuiteSummary } from '@/core/evalRunner'
import { SIMULATOR_PRESETS } from '@/core/presets'
import type { EvalCase } from '@/core/evalLoader'

const loadedCases = loadEvalCases()
const loadedManifest = loadParityManifest()

// Fallback synthetic preview cases ONLY if shared/eval-cases.json has not yet been generated
const fallbackCases: EvalCase[] = SIMULATOR_PRESETS.map((p) => ({
  id: p.id,
  category: 'Preset Preview',
  name: p.label,
  description: p.description,
  options: p.options,
  event: p.payload,
}))

const activeCases = computed(() =>
  loadedCases.cases.length > 0 ? loadedCases.cases : fallbackCases,
)
const isSharedSuiteLoaded = computed(() => loadedCases.source === 'shared' && loadedCases.cases.length > 0)

const summary = ref<EvalSuiteSummary | null>(
  runEvalSuite(activeCases.value, loadedManifest.hashesById),
)
const selectedCategory = ref<string>('All')
const statusFilter = ref<'all' | 'official-failed' | 'fixed-failed'>('all')
const searchQuery = ref<string>('')
const expandedIds = ref<Set<string>>(new Set())

function executeSuite() {
  summary.value = runEvalSuite(activeCases.value, loadedManifest.hashesById)
}

const categories = computed<string[]>(() => {
  const set = new Set<string>(['All'])
  for (const c of activeCases.value) {
    set.add(c.category)
  }
  return Array.from(set)
})

const filteredResults = computed(() => {
  if (!summary.value) return []
  const q = searchQuery.value.trim().toLowerCase()
  return summary.value.results.filter((res) => {
    if (selectedCategory.value !== 'All' && res.evalCase.category !== selectedCategory.value) {
      return false
    }
    if (statusFilter.value === 'official-failed' && res.official.passed) {
      return false
    }
    if (statusFilter.value === 'fixed-failed' && res.fixed.passed) {
      return false
    }
    if (q) {
      const hay = `${res.evalCase.id} ${res.evalCase.name} ${res.evalCase.category} ${res.evalCase.description ?? ''}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

function toggleExpand(id: string) {
  const next = new Set(expandedIds.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  expandedIds.value = next
}

function formatCategory(cat: string): string {
  if (cat === 'All') return 'All'
  const acronyms: Record<string, string> = {
    urls: 'URLs',
    xss: 'XSS',
    and: '&',
    vrl: 'VRL',
    pii: 'PII',
  }
  return cat
    .split('_')
    .map((w) => {
      const lower = w.toLowerCase()
      if (acronyms[lower]) return acronyms[lower]
      return w ? w[0].toUpperCase() + w.slice(1) : ''
    })
    .join(' ')
}

const fixedPct = computed(() => {
  if (!summary.value || summary.value.total === 0) return 0
  return Math.round((summary.value.fixedPassed / summary.value.total) * 100)
})

const officialPct = computed(() => {
  if (!summary.value || summary.value.total === 0) return 0
  return Math.round((summary.value.officialPassed / summary.value.total) * 100)
})
</script>

<template>
  <div class="space-y-6">
    <!-- Action Header -->
    <section class="rounded-xl border border-[#232B42] bg-[#121624] p-4 sm:p-5">
      <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 class="text-base font-semibold text-white">
            Browser-Native Scrubbing Verification Suite
          </h2>
          <p class="mt-1 text-xs text-[#94A3B8]">
            Runs the exact TypeScript scrubbing engine in-browser against every adversarial case and verifies SHA-256 canonical JSON parity with Python.
          </p>
          <p
            v-if="!isSharedSuiteLoaded"
            class="mt-2 inline-flex items-center gap-1.5 rounded-md border border-[#F59E0B]/40 bg-[#F59E0B]/12 px-2.5 py-1 text-[11px] text-[#FDE68A]"
          >
            Shared 50-case suite (shared/eval-cases.json) not yet present — showing built-in presets until rebuild.
          </p>
        </div>

        <button
          type="button"
          class="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-[#6366F1] px-4 py-2.5 text-xs font-semibold text-white shadow-sm shadow-[#6366F1]/25 transition hover:bg-[#4F46E5]"
          @click="executeSuite"
        >
          <Play class="h-3.5 w-3.5 fill-current" />
          <span>Run {{ activeCases.length }}-Case Verification Suite</span>
        </button>
      </div>
    </section>

    <!-- 4 KPI Cards -->
    <section v-if="summary" class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <div class="rounded-xl border border-[#10B981]/35 bg-[#121624] p-4">
        <div class="text-xs font-medium text-[#94A3B8]">Fixed VRL Pass Rate</div>
        <div class="mt-2 flex items-baseline gap-2 tabular-nums">
          <span class="text-2xl font-bold text-[#10B981]">
            {{ summary.fixedPassed }}/{{ summary.total }}
          </span>
          <span class="text-xs font-semibold text-[#6EE7B7]">{{ fixedPct }}%</span>
        </div>
        <p class="mt-1.5 text-[11px] text-[#64748B] tabular-nums">
          Executed in {{ summary.durationMs }} ms in-browser
        </p>
      </div>

      <div class="rounded-xl border border-[#F43F5E]/35 bg-[#121624] p-4">
        <div class="text-xs font-medium text-[#94A3B8]">Official scrub-errors.py</div>
        <div class="mt-2 flex items-baseline gap-2 tabular-nums">
          <span class="text-2xl font-bold text-[#FB7185]">
            {{ summary.officialPassed }}/{{ summary.total }}
          </span>
          <span class="text-xs font-semibold text-[#FDA4AF]">{{ officialPct }}%</span>
        </div>
        <p class="mt-1.5 text-[11px] text-[#64748B] tabular-nums">
          {{ summary.total - summary.officialPassed }} case(s) leak secrets or over-scrub benign fields
        </p>
      </div>

      <div class="rounded-xl border border-[#232B42] bg-[#121624] p-4">
        <div class="flex items-center justify-between">
          <span class="text-xs font-medium text-[#94A3B8]">Python SHA-256 Parity</span>
          <Fingerprint class="h-4 w-4 text-[#818CF8]" />
        </div>
        <div class="mt-2 flex items-baseline gap-2 tabular-nums">
          <span
            class="text-2xl font-bold"
            :class="
              summary.parityChecked > 0 && summary.parityMatched === summary.parityChecked
                ? 'text-[#10B981]'
                : summary.parityChecked === 0
                  ? 'text-[#CBD5E1]'
                  : 'text-[#F43F5E]'
            "
          >
            {{
              summary.parityChecked > 0
                ? `${summary.parityMatched}/${summary.parityChecked}`
                : 'Pending'
            }}
          </span>
          <span class="text-xs text-[#94A3B8]">
            {{
              summary.parityChecked > 0 && summary.parityMatched === summary.parityChecked
                ? 'Byte-for-byte match'
                : summary.parityChecked === 0
                  ? 'Awaiting manifest'
                  : 'Mismatch detected'
            }}
          </span>
        </div>
        <p class="mt-1.5 text-[11px] text-[#64748B]">
          Canonical sorted-key JSON SHA-256 vs Python engine
        </p>
      </div>

      <div class="rounded-xl border border-[#232B42] bg-[#121624] p-4">
        <div class="flex items-center justify-between">
          <span class="text-xs font-medium text-[#94A3B8]">XSS DOM Safety</span>
          <ShieldCheck class="h-4 w-4 text-[#10B981]" />
        </div>
        <div class="mt-2 flex items-baseline gap-2">
          <span class="text-2xl font-bold text-[#10B981]">Inert Text</span>
        </div>
        <p class="mt-1.5 text-[11px] text-[#64748B]">
          All payloads rendered via Vue text interpolation (zero raw HTML)
        </p>
      </div>
    </section>

    <!-- Filters Bar -->
    <section class="flex flex-col gap-3 rounded-xl border border-[#232B42] bg-[#121624] p-4">
      <div class="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div class="flex flex-wrap gap-1.5">
          <button
            v-for="cat in categories"
            :key="cat"
            type="button"
            class="rounded-lg border px-2.5 py-1 text-xs font-medium transition"
            :class="
              selectedCategory === cat
                ? 'border-[#6366F1] bg-[#6366F1]/20 text-white'
                : 'border-[#232B42] bg-[#0B0E17] text-[#94A3B8] hover:text-white'
            "
            @click="selectedCategory = cat"
          >
            {{ formatCategory(cat) }}
          </button>
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <div class="relative flex-1 sm:w-56 sm:flex-none">
            <Search class="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#64748B]" />
            <input
              v-model="searchQuery"
              type="text"
              placeholder="Filter cases..."
              class="w-full rounded-lg border border-[#232B42] bg-[#0B0E17] py-1.5 pr-3 pl-8 text-xs text-[#E6EAF2] placeholder-[#475569] focus:border-[#6366F1] focus:outline-none"
            />
          </div>

          <select
            v-model="statusFilter"
            aria-label="Filter by test status"
            class="rounded-lg border border-[#232B42] bg-[#0B0E17] px-2.5 py-1.5 text-xs text-[#CBD5E1] focus:border-[#6366F1] focus:outline-none"
          >
            <option value="all">All Statuses</option>
            <option value="official-failed">Official Failed Only</option>
            <option value="fixed-failed">Fixed Failed Only</option>
          </select>
        </div>
      </div>
    </section>

    <!-- Expandable Case List -->
    <section class="space-y-2">
      <div
        v-for="res in filteredResults"
        :key="res.evalCase.id"
        class="rounded-xl border border-[#232B42] bg-[#121624] transition hover:border-[#334066]"
      >
        <button
          type="button"
          class="flex w-full items-center justify-between gap-3 px-4 py-3 text-left"
          @click="toggleExpand(res.evalCase.id)"
        >
          <div class="flex min-w-0 items-center gap-3">
            <ChevronDown
              v-if="expandedIds.has(res.evalCase.id)"
              class="h-4 w-4 shrink-0 text-[#818CF8]"
            />
            <ChevronRight v-else class="h-4 w-4 shrink-0 text-[#64748B]" />

            <div class="min-w-0">
              <div class="flex flex-wrap items-center gap-2">
                <span class="font-mono text-[11px] text-[#818CF8]">{{ res.evalCase.id }}</span>
                <span class="truncate text-xs font-semibold text-white">{{ res.evalCase.name }}</span>
                <span class="rounded border border-[#232B42] bg-[#0B0E17] px-1.5 py-0.5 text-[10px] text-[#94A3B8]">
                  {{ res.evalCase.category }}
                </span>
              </div>
              <p v-if="res.evalCase.description" class="mt-0.5 truncate text-[11px] text-[#64748B]">
                {{ res.evalCase.description }}
              </p>
            </div>
          </div>

          <div class="flex shrink-0 items-center gap-2">
            <!-- Official Badge -->
            <span
              class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold"
              :class="
                res.official.passed
                  ? 'border-[#10B981]/30 bg-[#10B981]/10 text-[#6EE7B7]'
                  : 'border-[#F43F5E]/40 bg-[#F43F5E]/15 text-[#FDA4AF]'
              "
            >
              <CheckCircle2 v-if="res.official.passed" class="h-3 w-3" />
              <XCircle v-else class="h-3 w-3" />
              <span>Official</span>
            </span>

            <!-- Fixed Badge -->
            <span
              class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold"
              :class="
                res.fixed.passed
                  ? 'border-[#10B981]/40 bg-[#10B981]/15 text-[#6EE7B7]'
                  : 'border-[#F43F5E]/40 bg-[#F43F5E]/15 text-[#FDA4AF]'
              "
            >
              <CheckCircle2 v-if="res.fixed.passed" class="h-3 w-3" />
              <XCircle v-else class="h-3 w-3" />
              <span>Fixed</span>
            </span>

            <!-- Parity Badge -->
            <span
              v-if="res.parityMatches !== null"
              class="hidden rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold sm:inline-flex"
              :class="
                res.parityMatches
                  ? 'border-[#6366F1]/40 bg-[#6366F1]/15 text-[#C7D2FE]'
                  : 'border-[#F43F5E]/40 bg-[#F43F5E]/15 text-[#FDA4AF]'
              "
            >
              {{ res.parityMatches ? 'SHA256 OK' : 'SHA256 DIFF' }}
            </span>
          </div>
        </button>

        <!-- Expanded Diagnostics -->
        <div
          v-if="expandedIds.has(res.evalCase.id)"
          class="space-y-4 border-t border-[#232B42] bg-[#0B0E17]/70 p-4"
        >
          <!-- Parity SHA-256 row -->
          <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#232B42] bg-[#121624] px-3 py-2 font-mono text-[11px]">
            <span class="text-[#94A3B8]">
              TS SHA-256: <span class="text-[#E6EAF2]">{{ res.fixed.sha256.slice(0, 24) }}...</span>
            </span>
            <span v-if="res.expectedSha256" class="text-[#94A3B8]">
              Python SHA-256:
              <span :class="res.parityMatches ? 'text-[#6EE7B7]' : 'text-[#FDA4AF]'">
                {{ res.expectedSha256.slice(0, 24) }}...
              </span>
            </span>
          </div>

          <!-- Assertion Breakdown -->
          <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div class="space-y-2">
              <h4 class="text-xs font-semibold text-[#FDA4AF]">Official scrub-errors.py Assertions</h4>
              <div
                v-for="(chk, cIdx) in res.official.checks"
                :key="`off-chk-${cIdx}`"
                class="flex items-start gap-2 rounded-lg border px-2.5 py-1.5 text-[11px]"
                :class="
                  chk.passed
                    ? 'border-[#232B42] bg-[#121624] text-[#CBD5E1]'
                    : 'border-[#F43F5E]/40 bg-[#F43F5E]/10 text-[#FDA4AF]'
                "
              >
                <CheckCircle2 v-if="chk.passed" class="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#10B981]" />
                <XCircle v-else class="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#F43F5E]" />
                <div class="min-w-0">
                  <div class="font-mono break-all">{{ chk.label }}</div>
                  <div class="text-[10px] opacity-80">{{ chk.detail }}</div>
                </div>
              </div>
            </div>

            <div class="space-y-2">
              <h4 class="text-xs font-semibold text-[#6EE7B7]">Fixed Hardened VRL Assertions</h4>
              <div
                v-for="(chk, cIdx) in res.fixed.checks"
                :key="`fix-chk-${cIdx}`"
                class="flex items-start gap-2 rounded-lg border px-2.5 py-1.5 text-[11px]"
                :class="
                  chk.passed
                    ? 'border-[#232B42] bg-[#121624] text-[#CBD5E1]'
                    : 'border-[#F43F5E]/40 bg-[#F43F5E]/10 text-[#FDA4AF]'
                "
              >
                <CheckCircle2 v-if="chk.passed" class="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#10B981]" />
                <XCircle v-else class="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#F43F5E]" />
                <div class="min-w-0">
                  <div class="font-mono break-all">{{ chk.label }}</div>
                  <div class="text-[10px] opacity-80">{{ chk.detail }}</div>
                </div>
              </div>
            </div>
          </div>

          <!-- Side-by-side Output JSON -->
          <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div class="min-w-0">
              <div class="mb-1 text-[11px] font-medium text-[#94A3B8]">Official Output JSON</div>
              <pre class="max-h-60 overflow-auto rounded-lg border border-[#232B42] bg-[#0B0E17] p-3 font-mono text-[11px] text-[#CBD5E1] whitespace-pre-wrap break-all">{{ JSON.stringify(res.official.output, null, 2) }}</pre>
            </div>
            <div class="min-w-0">
              <div class="mb-1 text-[11px] font-medium text-[#94A3B8]">Fixed Output JSON</div>
              <pre class="max-h-60 overflow-auto rounded-lg border border-[#6366F1]/40 bg-[#0B0E17] p-3 font-mono text-[11px] text-[#E6EAF2] whitespace-pre-wrap break-all">{{ JSON.stringify(res.fixed.output, null, 2) }}</pre>
            </div>
          </div>
        </div>
      </div>

      <div
        v-if="filteredResults.length === 0"
        class="rounded-xl border border-[#232B42] bg-[#121624] p-8 text-center text-xs text-[#94A3B8]"
      >
        No test cases match the current filter criteria.
      </div>
    </section>
  </div>
</template>
