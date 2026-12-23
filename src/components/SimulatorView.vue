<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Code2,
  Columns3,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-vue-next'
import { SIMULATOR_PRESETS, type SimulatorPreset } from '@/core/presets'
import {
  detectExposedSecrets,
  flattenLeaves,
  runDefaultBetterStack,
  runFixedScrubber,
  runOfficialScrubErrors,
  type JsonObject,
  type ScrubOptions,
} from '@/core/scrubber'
import { buildBetterStackAiPrompt } from '@/core/aiPrompt'
import TagChipInput from './TagChipInput.vue'

const activePresetId = ref<string>(SIMULATOR_PRESETS[0].id)
const rawJsonText = ref<string>(JSON.stringify(SIMULATOR_PRESETS[0].payload, null, 2))
const parseError = ref<string | null>(null)
const showJsonEditor = ref<boolean>(true)
const outputMode = ref<'diff' | 'ai-prompt'>('diff')
const mobilePanel = ref<'default' | 'official' | 'fixed'>('fixed')

// Interactive policy options
const ipAddresses = ref<boolean>(Boolean(SIMULATOR_PRESETS[0].options.ip_addresses))
const emails = ref<boolean>(Boolean(SIMULATOR_PRESETS[0].options.emails))
const cloudSecrets = ref<boolean>(SIMULATOR_PRESETS[0].options.cloud_secrets ?? true)
const safeFields = ref<string[]>([...(SIMULATOR_PRESETS[0].options.safe_fields ?? [])])
const customFields = ref<string[]>([...(SIMULATOR_PRESETS[0].options.fields ?? [])])
const customPatterns = ref<string[]>([...(SIMULATOR_PRESETS[0].options.patterns ?? [])])
const dropRules = ref<string[]>([...(SIMULATOR_PRESETS[0].options.drops ?? [])])

const activePreset = computed<SimulatorPreset>(
  () => SIMULATOR_PRESETS.find((p) => p.id === activePresetId.value) ?? SIMULATOR_PRESETS[0],
)

function applyPreset(preset: SimulatorPreset) {
  activePresetId.value = preset.id
  rawJsonText.value = JSON.stringify(preset.payload, null, 2)
  parseError.value = null
  ipAddresses.value = Boolean(preset.options.ip_addresses)
  emails.value = Boolean(preset.options.emails)
  cloudSecrets.value = preset.options.cloud_secrets ?? true
  safeFields.value = [...(preset.options.safe_fields ?? [])]
  customFields.value = [...(preset.options.fields ?? [])]
  customPatterns.value = [...(preset.options.patterns ?? [])]
  dropRules.value = [...(preset.options.drops ?? [])]
}

function formatInputJson() {
  try {
    const parsed = JSON.parse(rawJsonText.value)
    rawJsonText.value = JSON.stringify(parsed, null, 2)
    parseError.value = null
  } catch (err) {
    parseError.value = err instanceof Error ? err.message : 'Invalid JSON'
  }
}

const parsedPayload = ref<JsonObject>(SIMULATOR_PRESETS[0].payload)

watch(
  rawJsonText,
  (val) => {
    try {
      const obj = JSON.parse(val)
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        parseError.value = 'Root payload must be a JSON object.'
        return
      }
      parsedPayload.value = obj as JsonObject
      parseError.value = null
    } catch (err) {
      parseError.value = err instanceof Error ? err.message : 'Invalid JSON syntax'
    }
  },
  { immediate: true },
)

const activeOptions = computed<ScrubOptions>(() => ({
  ip_addresses: ipAddresses.value,
  emails: emails.value,
  cloud_secrets: cloudSecrets.value,
  safe_fields: safeFields.value,
  fields: customFields.value,
  patterns: customPatterns.value,
  drops: dropRules.value,
}))

const defaultOutput = computed(() => runDefaultBetterStack(parsedPayload.value))
const officialOutput = computed(() => runOfficialScrubErrors(parsedPayload.value, activeOptions.value))
const fixedOutput = computed(() => runFixedScrubber(parsedPayload.value, activeOptions.value))

const defaultFindings = computed(() => detectExposedSecrets(defaultOutput.value, activeOptions.value))
const officialFindings = computed(() => detectExposedSecrets(officialOutput.value, activeOptions.value))
const fixedFindings = computed(() => detectExposedSecrets(fixedOutput.value, activeOptions.value))

// Detect benign fields rescued in Fixed VRL that Official over-scrubbed or failed on
const rescuedPaths = computed<string[]>(() => {
  if (!fixedOutput.value || !officialOutput.value) return []
  const origLeaves = new Map(flattenLeaves(parsedPayload.value).map((e) => [e.path, e.value]))
  const officialLeaves = new Map(flattenLeaves(officialOutput.value).map((e) => [e.path, e.value]))
  const fixedLeaves = new Map(flattenLeaves(fixedOutput.value).map((e) => [e.path, e.value]))

  const rescued: string[] = []
  for (const [path, origVal] of origLeaves.entries()) {
    if (path === '_pattern') continue
    const fixedVal = fixedLeaves.get(path)
    const offVal = officialLeaves.get(path)
    const fixedPreserved = JSON.stringify(fixedVal) === JSON.stringify(origVal)
    const officialBroke =
      offVal === '[Filtered]' ||
      offVal === undefined ||
      JSON.stringify(offVal) !== JSON.stringify(origVal)
    if (fixedPreserved && officialBroke && origVal !== '[Filtered]') {
      rescued.push(path)
    }
  }
  return rescued
})

const officialFailedJson = computed(
  () => Boolean(officialOutput.value && 'scrubbing_failed' in officialOutput.value),
)

const patternStable = computed(() => {
  if (!fixedOutput.value) return 'dropped'
  return fixedOutput.value._pattern === defaultOutput.value._pattern ? 'stable' : 'changed'
})

interface AnnotatedLine {
  num: number
  text: string
  tone: 'normal' | 'leaked' | 'scrubbed' | 'rescued' | 'overscrubbed'
  badge?: string
}

function annotateJsonLines(
  obj: JsonObject | null,
  mode: 'default' | 'official' | 'fixed',
): AnnotatedLine[] {
  if (!obj) {
    return [{ num: 1, text: 'null  // Event dropped by --drop rule', tone: 'scrubbed', badge: 'DROPPED' }]
  }

  const lines = JSON.stringify(obj, null, 2).split('\n')
  const findings =
    mode === 'default'
      ? defaultFindings.value
      : mode === 'official'
        ? officialFindings.value
        : fixedFindings.value

  const leakedSnippets = findings.map((f) => f.snippet).filter((s) => s.length >= 4)
  const leakedKeys = findings.map((f) => f.path.split('.').pop()?.replace(/\[\d+\]$/, '') ?? '')
  const rescuedKeys = rescuedPaths.value.map((p) => p.split('.').pop()?.replace(/\[\d+\]$/, '') ?? '')

  return lines.map((text, idx) => {
    const trimmed = text.trim()
    let tone: AnnotatedLine['tone'] = 'normal'
    let badge: string | undefined

    if (mode === 'official' && trimmed.includes('"scrubbing_failed": true')) {
      tone = 'overscrubbed'
      badge = 'JSON BROKEN'
    } else if (trimmed.includes('[Filtered]')) {
      if (mode === 'official' && rescuedKeys.some((k) => k && trimmed.startsWith(`"${k}":`))) {
        tone = 'overscrubbed'
        badge = 'OVER-SCRUBBED'
      } else {
        tone = 'scrubbed'
        badge = 'SCRUBBED'
      }
    } else if (
      mode === 'fixed' &&
      rescuedKeys.some((k) => k && trimmed.startsWith(`"${k}":`))
    ) {
      tone = 'rescued'
      badge = 'RESCUED'
    } else if (
      findings.length > 0 &&
      (leakedSnippets.some((s) => text.includes(s)) ||
        leakedKeys.some((k) => k && trimmed.startsWith(`"${k}":`) && !trimmed.includes('[Filtered]')))
    ) {
      tone = 'leaked'
      badge = 'LEAKED'
    }

    return { num: idx + 1, text, tone, badge }
  })
}

const defaultLines = computed(() => annotateJsonLines(defaultOutput.value, 'default'))
const officialLines = computed(() => annotateJsonLines(officialOutput.value, 'official'))
const fixedLines = computed(() => annotateJsonLines(fixedOutput.value, 'fixed'))

const aiPromptBefore = computed(() => buildBetterStackAiPrompt(defaultOutput.value, 'Default Better Stack VRL'))
const aiPromptAfter = computed(() => buildBetterStackAiPrompt(fixedOutput.value, 'Fixed Hardened VRL'))

function lineRowClass(tone: AnnotatedLine['tone']): string {
  switch (tone) {
    case 'leaked':
      return 'bg-[#F43F5E]/12 border-l-2 border-[#F43F5E]'
    case 'scrubbed':
      return 'bg-[#6366F1]/12 border-l-2 border-[#6366F1]'
    case 'rescued':
      return 'bg-[#10B981]/12 border-l-2 border-[#10B981]'
    case 'overscrubbed':
      return 'bg-[#F59E0B]/12 border-l-2 border-[#F59E0B]'
    default:
      return 'border-l-2 border-transparent'
  }
}

function lineBadgeClass(tone: AnnotatedLine['tone']): string {
  switch (tone) {
    case 'leaked':
      return 'bg-[#F43F5E]/20 text-[#FDA4AF] border-[#F43F5E]/40'
    case 'scrubbed':
      return 'bg-[#6366F1]/20 text-[#C7D2FE] border-[#6366F1]/40'
    case 'rescued':
      return 'bg-[#10B981]/20 text-[#6EE7B7] border-[#10B981]/40'
    case 'overscrubbed':
      return 'bg-[#F59E0B]/20 text-[#FDE68A] border-[#F59E0B]/40'
    default:
      return ''
  }
}
</script>

<template>
  <div class="space-y-6">
    <!-- Preset Selector Strip -->
    <section class="rounded-xl border border-[#232B42] bg-[#121624] p-4 sm:p-5">
      <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 class="text-sm font-semibold tracking-tight text-white">Sentry Payload Presets</h2>
          <p class="mt-0.5 text-xs text-[#94A3B8]">
            Select a real-world failure mode or edit the raw Sentry event JSON below to compare all three ingestion pipelines.
          </p>
        </div>
        <button
          type="button"
          class="inline-flex shrink-0 items-center gap-1.5 self-start rounded-lg border border-[#232B42] bg-[#1A2033] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] transition hover:border-[#6366F1]/60 hover:text-white"
          @click="applyPreset(activePreset)"
        >
          <RotateCcw class="h-3.5 w-3.5 text-[#818CF8]" />
          <span>Reset Preset</span>
        </button>
      </div>

      <div class="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
        <button
          v-for="preset in SIMULATOR_PRESETS"
          :key="preset.id"
          type="button"
          class="group flex flex-col items-start rounded-lg border p-3 text-left transition"
          :class="
            activePresetId === preset.id
              ? 'border-[#6366F1] bg-[#6366F1]/12 shadow-sm shadow-[#6366F1]/10'
              : 'border-[#232B42] bg-[#0B0E17]/70 hover:border-[#334066] hover:bg-[#1A2033]/70'
          "
          @click="applyPreset(preset)"
        >
          <div class="flex w-full items-center justify-between gap-2">
            <span
              class="text-xs font-semibold"
              :class="activePresetId === preset.id ? 'text-white' : 'text-[#CBD5E1] group-hover:text-white'"
            >
              {{ preset.shortLabel }}
            </span>
            <span
              class="shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-medium"
              :class="
                activePresetId === preset.id
                  ? 'border-[#6366F1]/50 bg-[#6366F1]/20 text-[#C7D2FE]'
                  : 'border-[#232B42] bg-[#121624] text-[#94A3B8]'
              "
            >
              {{ preset.badge }}
            </span>
          </div>
          <p class="mt-1.5 line-clamp-2 text-[11px] leading-relaxed text-[#94A3B8]">
            {{ preset.description }}
          </p>
        </button>
      </div>

      <!-- Quick Policy Toggles -->
      <div class="mt-4 grid grid-cols-1 gap-4 border-t border-[#232B42] pt-4 lg:grid-cols-12">
        <div class="flex flex-wrap items-center gap-3 lg:col-span-6">
          <label class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-1.5 text-xs text-[#CBD5E1]">
            <input
              v-model="ipAddresses"
              type="checkbox"
              class="h-3.5 w-3.5 rounded border-[#334066] bg-[#121624] accent-[#6366F1]"
            />
            <span class="font-mono">--ip-addresses</span>
          </label>
          <label class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-1.5 text-xs text-[#CBD5E1]">
            <input
              v-model="emails"
              type="checkbox"
              class="h-3.5 w-3.5 rounded border-[#334066] bg-[#121624] accent-[#6366F1]"
            />
            <span class="font-mono">--emails</span>
          </label>
          <label class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-1.5 text-xs text-[#CBD5E1]">
            <input
              v-model="cloudSecrets"
              type="checkbox"
              class="h-3.5 w-3.5 rounded border-[#334066] bg-[#121624] accent-[#6366F1]"
            />
            <span>Cloud / AI Keys</span>
          </label>
        </div>

        <div class="lg:col-span-6">
          <TagChipInput
            v-model="safeFields"
            label="--safe-field"
            hint="Exempt exact keys from scrubbing"
            placeholder="e.g. authorization, user_token"
            tone="emerald"
          />
        </div>
      </div>
    </section>

    <!-- 4-Card KPI Strip -->
    <section class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <!-- KPI 1: Secrets Caught -->
      <div class="rounded-xl border border-[#232B42] bg-[#121624] p-4">
        <div class="flex items-center justify-between">
          <span class="text-xs font-medium text-[#94A3B8]">Secrets Caught (Fixed)</span>
          <ShieldCheck
            v-if="fixedFindings.length === 0"
            class="h-4 w-4 text-[#10B981]"
          />
          <ShieldAlert v-else class="h-4 w-4 text-[#F43F5E]" />
        </div>
        <div class="mt-2 flex items-baseline gap-2 tabular-nums">
          <span
            class="text-2xl font-bold"
            :class="fixedFindings.length === 0 ? 'text-[#10B981]' : 'text-[#F43F5E]'"
          >
            {{ Math.max(0, defaultFindings.length - fixedFindings.length) }}/{{ defaultFindings.length }}
          </span>
          <span class="text-xs text-[#94A3B8]">
            ({{ fixedFindings.length }} leaked)
          </span>
        </div>
        <p class="mt-1.5 text-[11px] text-[#64748B] tabular-nums">
          Default leaks <span class="text-[#FB7185] font-medium">{{ defaultFindings.length }}</span> ·
          Official leaks <span class="text-[#FBBF24] font-medium">{{ officialFindings.length }}</span>
        </p>
      </div>

      <!-- KPI 2: Benign Fields Rescued -->
      <div class="rounded-xl border border-[#232B42] bg-[#121624] p-4">
        <div class="flex items-center justify-between">
          <span class="text-xs font-medium text-[#94A3B8]">Benign Fields Rescued</span>
          <Sparkles class="h-4 w-4 text-[#818CF8]" />
        </div>
        <div class="mt-2 flex items-baseline gap-2 tabular-nums">
          <span class="text-2xl font-bold text-white">{{ rescuedPaths.length }}</span>
          <span class="text-xs text-[#10B981]">preserved vs official</span>
        </div>
        <p class="mt-1.5 truncate text-[11px] font-mono text-[#64748B]">
          {{
            officialFailedJson
              ? 'Official crashed to scrubbing_failed: true'
              : rescuedPaths.length > 0
                ? rescuedPaths.slice(0, 3).map((p) => p.split('.').pop()).join(', ')
                : 'No false-positive collisions in payload'
          }}
        </p>
      </div>

      <!-- KPI 3: Grouping ._pattern Stable -->
      <div class="rounded-xl border border-[#232B42] bg-[#121624] p-4">
        <div class="flex items-center justify-between">
          <span class="text-xs font-medium text-[#94A3B8]">Grouping ._pattern</span>
          <CheckCircle2
            v-if="patternStable === 'stable'"
            class="h-4 w-4 text-[#10B981]"
          />
          <AlertTriangle v-else class="h-4 w-4 text-[#F59E0B]" />
        </div>
        <div class="mt-2 flex items-center gap-2">
          <span
            class="text-base font-bold font-mono tabular-nums truncate"
            :class="patternStable === 'stable' ? 'text-[#E6EAF2]' : 'text-[#FBBF24]'"
          >
            {{ fixedOutput ? String(fixedOutput._pattern ?? 'n/a') : 'DROPPED' }}
          </span>
        </div>
        <p class="mt-1.5 text-[11px] text-[#64748B]">
          {{
            patternStable === 'stable'
              ? 'Exact match with Better Stack default SHA-256 hash'
              : patternStable === 'dropped'
                ? 'Matched --drop filter (discarded prior to grouping)'
                : 'Message text scrubbed -> normalized hash updated'
          }}
        </p>
      </div>

      <!-- KPI 4: AI Prompt Safe -->
      <div class="rounded-xl border border-[#232B42] bg-[#121624] p-4">
        <div class="flex items-center justify-between">
          <span class="text-xs font-medium text-[#94A3B8]">AI SRE Prompt Safety</span>
          <Bot
            class="h-4 w-4"
            :class="fixedFindings.length === 0 ? 'text-[#10B981]' : 'text-[#F43F5E]'"
          />
        </div>
        <div class="mt-2 flex items-baseline gap-2">
          <span
            class="text-2xl font-bold"
            :class="fixedFindings.length === 0 ? 'text-[#10B981]' : 'text-[#F43F5E]'"
          >
            {{ fixedFindings.length === 0 ? 'Safe' : 'Exposed' }}
          </span>
          <span class="text-xs text-[#94A3B8] tabular-nums">
            {{ fixedFindings.length === 0 ? '0 raw secrets' : `${fixedFindings.length} exposed` }}
          </span>
        </div>
        <p class="mt-1.5 text-[11px] text-[#64748B]">
          Default sends <span class="text-[#FB7185] font-medium tabular-nums">{{ defaultFindings.length }}</span> raw secret(s) to AI explanation
        </p>
      </div>
    </section>

    <!-- Editable Raw Sentry Event JSON -->
    <section class="rounded-xl border border-[#232B42] bg-[#121624]">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-[#232B42] px-4 py-3">
        <div class="flex items-center gap-2">
          <Code2 class="h-4 w-4 text-[#818CF8]" />
          <h3 class="text-xs font-semibold uppercase tracking-wider text-[#CBD5E1]">
            Raw Sentry Event Payload (Editable)
          </h3>
          <span
            v-if="parseError"
            class="rounded-md border border-[#F43F5E]/40 bg-[#F43F5E]/15 px-2 py-0.5 text-[11px] font-medium text-[#FDA4AF]"
          >
            Invalid JSON
          </span>
          <span
            v-else
            class="rounded-md border border-[#10B981]/30 bg-[#10B981]/10 px-2 py-0.5 text-[11px] font-medium text-[#6EE7B7]"
          >
            Valid JSON
          </span>
        </div>
        <div class="flex items-center gap-2">
          <button
            type="button"
            class="rounded-md border border-[#232B42] bg-[#1A2033] px-2.5 py-1 text-xs font-medium text-[#CBD5E1] transition hover:border-[#6366F1]/60 hover:text-white"
            @click="formatInputJson"
          >
            Format
          </button>
          <button
            type="button"
            class="rounded-md border border-[#232B42] bg-[#1A2033] px-2.5 py-1 text-xs font-medium text-[#CBD5E1] transition hover:border-[#6366F1]/60 hover:text-white"
            @click="showJsonEditor = !showJsonEditor"
          >
            {{ showJsonEditor ? 'Collapse' : 'Expand' }}
          </button>
        </div>
      </div>

      <div v-if="showJsonEditor" class="p-4">
        <textarea
          v-model="rawJsonText"
          spellcheck="false"
          rows="10"
          aria-label="Raw Sentry event JSON payload"
          class="w-full rounded-lg border bg-[#0B0E17] p-3 font-mono text-xs leading-relaxed text-[#E6EAF2] focus:outline-none focus:ring-1"
          :class="
            parseError
              ? 'border-[#F43F5E] focus:border-[#F43F5E] focus:ring-[#F43F5E]/50'
              : 'border-[#232B42] focus:border-[#6366F1] focus:ring-[#6366F1]/50'
          "
        />
        <p v-if="parseError" class="mt-2 font-mono text-xs text-[#FDA4AF]">
          {{ parseError }}
        </p>
      </div>
    </section>

    <!-- View Mode Bar (3-Way Diff vs AI SRE Prompt Preview) -->
    <section class="space-y-4">
      <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div class="inline-flex rounded-lg border border-[#232B42] bg-[#121624] p-1">
          <button
            type="button"
            class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition"
            :class="
              outputMode === 'diff'
                ? 'bg-[#6366F1] text-white shadow-sm'
                : 'text-[#94A3B8] hover:text-white'
            "
            @click="outputMode = 'diff'"
          >
            <Columns3 class="h-3.5 w-3.5" />
            <span>3-Pipeline JSON Diff</span>
          </button>
          <button
            type="button"
            class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition"
            :class="
              outputMode === 'ai-prompt'
                ? 'bg-[#6366F1] text-white shadow-sm'
                : 'text-[#94A3B8] hover:text-white'
            "
            @click="outputMode = 'ai-prompt'"
          >
            <Bot class="h-3.5 w-3.5" />
            <span>AI SRE Prompt Preview</span>
          </button>
        </div>

        <!-- Legend -->
        <div class="flex flex-wrap items-center gap-2 text-[11px]">
          <span class="inline-flex items-center gap-1.5 rounded border border-[#F43F5E]/40 bg-[#F43F5E]/15 px-2 py-0.5 text-[#FDA4AF]">
            Leaked Secret
          </span>
          <span class="inline-flex items-center gap-1.5 rounded border border-[#F59E0B]/40 bg-[#F59E0B]/15 px-2 py-0.5 text-[#FDE68A]">
            Over-Scrubbed / Broken
          </span>
          <span class="inline-flex items-center gap-1.5 rounded border border-[#6366F1]/40 bg-[#6366F1]/15 px-2 py-0.5 text-[#C7D2FE]">
            [Filtered]
          </span>
          <span class="inline-flex items-center gap-1.5 rounded border border-[#10B981]/40 bg-[#10B981]/15 px-2 py-0.5 text-[#6EE7B7]">
            Benign Rescued
          </span>
        </div>
      </div>

      <!-- Mode A: 3-Way JSON Diff -->
      <template v-if="outputMode === 'diff'">
        <!-- Mobile/Tablet Panel Switcher (< xl) -->
        <div class="grid grid-cols-3 gap-1.5 rounded-lg border border-[#232B42] bg-[#121624] p-1 xl:hidden">
          <button
            type="button"
            class="rounded-md px-2 py-1.5 text-xs font-medium transition"
            :class="mobilePanel === 'default' ? 'bg-[#F43F5E]/20 text-[#FDA4AF]' : 'text-[#94A3B8]'"
            @click="mobilePanel = 'default'"
          >
            Default ({{ defaultFindings.length }})
          </button>
          <button
            type="button"
            class="rounded-md px-2 py-1.5 text-xs font-medium transition"
            :class="mobilePanel === 'official' ? 'bg-[#F59E0B]/20 text-[#FDE68A]' : 'text-[#94A3B8]'"
            @click="mobilePanel = 'official'"
          >
            Official ({{ officialFindings.length }})
          </button>
          <button
            type="button"
            class="rounded-md px-2 py-1.5 text-xs font-medium transition"
            :class="mobilePanel === 'fixed' ? 'bg-[#10B981]/20 text-[#6EE7B7]' : 'text-[#94A3B8]'"
            @click="mobilePanel = 'fixed'"
          >
            Fixed ({{ fixedFindings.length }})
          </button>
        </div>

        <div class="grid grid-cols-1 gap-4 xl:grid-cols-3">
          <!-- Column 1: Default Better Stack -->
          <div
            class="flex min-w-0 flex-col rounded-xl border border-[#232B42] bg-[#121624]"
            :class="mobilePanel === 'default' ? 'flex' : 'hidden xl:flex'"
          >
            <div class="flex items-center justify-between gap-2 border-b border-[#232B42] px-4 py-3">
              <div class="min-w-0">
                <h4 class="truncate text-xs font-semibold text-white">Default Better Stack</h4>
                <p class="text-[11px] text-[#94A3B8]">No server-side scrubbing</p>
              </div>
              <span class="shrink-0 rounded-full border border-[#F43F5E]/40 bg-[#F43F5E]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[#FDA4AF] tabular-nums">
                {{ defaultFindings.length }} leaked
              </span>
            </div>
            <div class="max-h-[540px] overflow-auto bg-[#0B0E17]/80 py-2 font-mono text-[11.5px] leading-5">
              <div
                v-for="line in defaultLines"
                :key="`def-${line.num}`"
                class="flex items-start gap-2 px-3 py-0.5"
                :class="lineRowClass(line.tone)"
              >
                <span class="w-6 shrink-0 select-none text-right text-[10px] text-[#475569] tabular-nums">
                  {{ line.num }}
                </span>
                <span class="min-w-0 flex-1 whitespace-pre-wrap break-all text-[#CBD5E1]">{{ line.text }}</span>
                <span
                  v-if="line.badge"
                  class="shrink-0 rounded border px-1.5 py-0.2 text-[9px] font-semibold uppercase"
                  :class="lineBadgeClass(line.tone)"
                >
                  {{ line.badge }}
                </span>
              </div>
            </div>
          </div>

          <!-- Column 2: Official scrub-errors.py -->
          <div
            class="flex min-w-0 flex-col rounded-xl border border-[#232B42] bg-[#121624]"
            :class="mobilePanel === 'official' ? 'flex' : 'hidden xl:flex'"
          >
            <div class="flex items-center justify-between gap-2 border-b border-[#232B42] px-4 py-3">
              <div class="min-w-0">
                <h4 class="truncate text-xs font-semibold text-white">Official scrub-errors.py</h4>
                <p class="text-[11px] text-[#94A3B8]">6-level JSON regex · substring match</p>
              </div>
              <span
                class="shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tabular-nums"
                :class="
                  officialFindings.length > 0 || rescuedPaths.length > 0 || officialFailedJson
                    ? 'border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#FDE68A]'
                    : 'border-[#10B981]/40 bg-[#10B981]/15 text-[#6EE7B7]'
                "
              >
                {{ officialFindings.length }} leak · {{ rescuedPaths.length }} FP
              </span>
            </div>
            <div class="max-h-[540px] overflow-auto bg-[#0B0E17]/80 py-2 font-mono text-[11.5px] leading-5">
              <div
                v-for="line in officialLines"
                :key="`off-${line.num}`"
                class="flex items-start gap-2 px-3 py-0.5"
                :class="lineRowClass(line.tone)"
              >
                <span class="w-6 shrink-0 select-none text-right text-[10px] text-[#475569] tabular-nums">
                  {{ line.num }}
                </span>
                <span class="min-w-0 flex-1 whitespace-pre-wrap break-all text-[#CBD5E1]">{{ line.text }}</span>
                <span
                  v-if="line.badge"
                  class="shrink-0 rounded border px-1.5 py-0.2 text-[9px] font-semibold uppercase"
                  :class="lineBadgeClass(line.tone)"
                >
                  {{ line.badge }}
                </span>
              </div>
            </div>
          </div>

          <!-- Column 3: Fixed Hardened VRL -->
          <div
            class="flex min-w-0 flex-col rounded-xl border border-[#6366F1]/50 bg-[#121624] shadow-lg shadow-[#6366F1]/5"
            :class="mobilePanel === 'fixed' ? 'flex' : 'hidden xl:flex'"
          >
            <div class="flex items-center justify-between gap-2 border-b border-[#232B42] px-4 py-3">
              <div class="min-w-0">
                <h4 class="truncate text-xs font-semibold text-white">Fixed Hardened VRL</h4>
                <p class="text-[11px] text-[#94A3B8]">Flatten/unflatten · word-bounded · 16+ rules</p>
              </div>
              <span
                class="shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tabular-nums"
                :class="
                  fixedFindings.length === 0
                    ? 'border-[#10B981]/40 bg-[#10B981]/15 text-[#6EE7B7]'
                    : 'border-[#F43F5E]/40 bg-[#F43F5E]/15 text-[#FDA4AF]'
                "
              >
                {{ fixedFindings.length === 0 ? '0 leaks · Clean' : `${fixedFindings.length} leaked` }}
              </span>
            </div>
            <div class="max-h-[540px] overflow-auto bg-[#0B0E17]/80 py-2 font-mono text-[11.5px] leading-5">
              <div
                v-for="line in fixedLines"
                :key="`fix-${line.num}`"
                class="flex items-start gap-2 px-3 py-0.5"
                :class="lineRowClass(line.tone)"
              >
                <span class="w-6 shrink-0 select-none text-right text-[10px] text-[#475569] tabular-nums">
                  {{ line.num }}
                </span>
                <span class="min-w-0 flex-1 whitespace-pre-wrap break-all text-[#CBD5E1]">{{ line.text }}</span>
                <span
                  v-if="line.badge"
                  class="shrink-0 rounded border px-1.5 py-0.2 text-[9px] font-semibold uppercase"
                  :class="lineBadgeClass(line.tone)"
                >
                  {{ line.badge }}
                </span>
              </div>
            </div>
          </div>
        </div>
      </template>

      <!-- Mode B: AI SRE Prompt Preview (Before vs After) -->
      <div v-else class="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div class="min-w-0 rounded-xl border border-[#F43F5E]/40 bg-[#121624]">
          <div class="flex items-center justify-between gap-2 border-b border-[#232B42] px-4 py-3">
            <div>
              <h4 class="text-xs font-semibold text-white">Before — AI Prompt with Default Better Stack</h4>
              <p class="text-[11px] text-[#FDA4AF]">
                {{ defaultFindings.length }} raw secret(s) injected directly into LLM context
              </p>
            </div>
            <span class="rounded-full border border-[#F43F5E]/40 bg-[#F43F5E]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[#FDA4AF]">
              Unsafe
            </span>
          </div>
          <pre class="max-h-[520px] overflow-auto bg-[#0B0E17] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0] whitespace-pre-wrap break-words">{{ aiPromptBefore }}</pre>
        </div>

        <div class="min-w-0 rounded-xl border border-[#10B981]/40 bg-[#121624]">
          <div class="flex items-center justify-between gap-2 border-b border-[#232B42] px-4 py-3">
            <div>
              <h4 class="text-xs font-semibold text-white">After — AI Prompt with Fixed Hardened VRL</h4>
              <p class="text-[11px] text-[#6EE7B7]">
                All credentials replaced with [Filtered] before storage &amp; AI explanation
              </p>
            </div>
            <span class="rounded-full border border-[#10B981]/40 bg-[#10B981]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[#6EE7B7]">
              AI Safe
            </span>
          </div>
          <pre class="max-h-[520px] overflow-auto bg-[#0B0E17] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0] whitespace-pre-wrap break-words">{{ aiPromptAfter }}</pre>
        </div>
      </div>
    </section>
  </div>
</template>
