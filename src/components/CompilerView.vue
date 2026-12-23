<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileJson,
  Terminal,
  Wand2,
} from 'lucide-vue-next'
import { DEFAULT_BETTERSTACK_VRL } from '@/core/defaultVrl'
import { buildCliCommand, compileFixedVrl } from '@/core/vrlCompiler'
import {
  parseSentryProjectConfig,
  SAMPLE_SENTRY_PROJECT_JSON,
} from '@/core/sentryImporter'
import { tokenizeVrlLine, type VrlTokenKind } from '@/core/vrlTokenizer'
import type { ScrubOptions } from '@/core/scrubber'
import TagChipInput from './TagChipInput.vue'

const sentryJsonInput = ref<string>('')
const importNotes = ref<string[]>([])
const importError = ref<string | null>(null)
const importedSlug = ref<string | null>(null)

const ipAddresses = ref<boolean>(false)
const emails = ref<boolean>(false)
const cloudSecrets = ref<boolean>(true)
const fields = ref<string[]>([])
const safeFields = ref<string[]>(['author', 'tokenizer', 'oauth_provider'])
const patterns = ref<string[]>([])
const drops = ref<string[]>([])
const applicationId = ref<string>('3014801')

const copiedVrl = ref(false)
const copiedCli = ref(false)

function loadSampleSentry() {
  sentryJsonInput.value = SAMPLE_SENTRY_PROJECT_JSON
  importSentryConfig()
}

function importSentryConfig() {
  importError.value = null
  importNotes.value = []
  if (!sentryJsonInput.value.trim()) {
    importError.value = 'Paste a Sentry GET /api/0/projects/<org>/<project>/ JSON response first.'
    return
  }
  try {
    const parsed = parseSentryProjectConfig(sentryJsonInput.value)
    ipAddresses.value = Boolean(parsed.options.ip_addresses)
    emails.value = Boolean(parsed.options.emails)
    cloudSecrets.value = parsed.options.cloud_secrets ?? true
    fields.value = [...(parsed.options.fields ?? [])]
    safeFields.value = [...(parsed.options.safe_fields ?? [])]
    patterns.value = [...(parsed.options.patterns ?? [])]
    drops.value = [...(parsed.options.drops ?? [])]
    importNotes.value = parsed.notes
    importedSlug.value = parsed.organizationSlug && parsed.projectSlug
      ? `${parsed.organizationSlug}/${parsed.projectSlug}`
      : parsed.projectSlug
  } catch (err) {
    importError.value = err instanceof Error ? err.message : 'Failed to parse Sentry JSON'
  }
}

const compilerOptions = computed<ScrubOptions>(() => ({
  fields: fields.value,
  safe_fields: safeFields.value,
  patterns: patterns.value,
  ip_addresses: ipAddresses.value,
  emails: emails.value,
  drops: drops.value,
  cloud_secrets: cloudSecrets.value,
}))

const compiledVrl = computed(() => compileFixedVrl(DEFAULT_BETTERSTACK_VRL, compilerOptions.value))
const vrlLines = computed(() => compiledVrl.value.split('\n').map((line) => tokenizeVrlLine(line)))
const cliCommand = computed(() => buildCliCommand(compilerOptions.value, applicationId.value || '3014801'))

const activePatternCount = computed(() => {
  let count = cloudSecrets.value ? 16 : 10
  if (ipAddresses.value) count += 2
  if (emails.value) count += 1
  count += patterns.value.filter((p) => p.trim().length > 0).length
  return count
})

function tokenClass(kind: VrlTokenKind): string {
  switch (kind) {
    case 'comment':
      return 'text-[#64748B] italic'
    case 'keyword':
      return 'text-[#C084FC] font-medium'
    case 'fn':
      return 'text-[#818CF8]'
    case 'regex':
      return 'text-[#34D399]'
    case 'string':
      return 'text-[#FBBF24]'
    case 'path':
      return 'text-[#38BDF8]'
    case 'number':
      return 'text-[#FB7185]'
    default:
      return 'text-[#CBD5E1]'
  }
}

async function copyText(text: string, target: 'vrl' | 'cli') {
  try {
    await navigator.clipboard.writeText(text)
    if (target === 'vrl') {
      copiedVrl.value = true
      setTimeout(() => (copiedVrl.value = false), 1800)
    } else {
      copiedCli.value = true
      setTimeout(() => (copiedCli.value = false), 1800)
    }
  } catch {
    // Fallback ignored when clipboard unavailable
  }
}

function downloadVrl() {
  const blob = new Blob([compiledVrl.value], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `betterstack-scrubbed-${applicationId.value || 'app'}.vrl`
  a.click()
  URL.revokeObjectURL(url)
}
</script>

<template>
  <div class="grid grid-cols-1 gap-6 lg:grid-cols-12">
    <!-- Left Column: Sentry Importer & Policy Controls -->
    <div class="space-y-5 lg:col-span-5">
      <!-- Sentry Project JSON Importer -->
      <section class="rounded-xl border border-[#232B42] bg-[#121624] p-4 sm:p-5">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2">
            <FileJson class="h-4 w-4 text-[#818CF8]" />
            <h2 class="text-sm font-semibold text-white">Sentry Project Config Importer</h2>
          </div>
          <button
            type="button"
            class="inline-flex items-center gap-1.5 rounded-lg border border-[#6366F1]/40 bg-[#6366F1]/15 px-2.5 py-1 text-xs font-medium text-[#C7D2FE] transition hover:bg-[#6366F1]/25"
            @click="loadSampleSentry"
          >
            <Wand2 class="h-3.5 w-3.5" />
            <span>Load sample Sentry project JSON</span>
          </button>
        </div>

        <p class="mt-2 text-xs text-[#94A3B8]">
          Paste the response from
          <code class="rounded bg-[#0B0E17] px-1.5 py-0.5 text-[11px] text-[#CBD5E1]">GET /api/0/projects/&lt;org&gt;/&lt;project&gt;/</code>
          to auto-map <code class="text-[#CBD5E1]">sensitiveFields</code>, <code class="text-[#CBD5E1]">safeFields</code>,
          <code class="text-[#CBD5E1]">scrubIPAddresses</code>, <code class="text-[#CBD5E1]">relayPiiConfig</code>, and
          <code class="text-[#CBD5E1]">filters:error_messages</code>.
        </p>

        <textarea
          v-model="sentryJsonInput"
          rows="6"
          spellcheck="false"
          placeholder='{"slug": "my-api", "scrubIPAddresses": true, "sensitiveFields": ["tax_id"], ...}'
          class="mt-3 w-full rounded-lg border border-[#232B42] bg-[#0B0E17] p-3 font-mono text-xs text-[#E6EAF2] placeholder-[#475569] focus:border-[#6366F1] focus:outline-none focus:ring-1 focus:ring-[#6366F1]/50"
        />

        <div class="mt-3 flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            class="rounded-lg bg-[#6366F1] px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-[#4F46E5]"
            @click="importSentryConfig"
          >
            Parse &amp; Apply Policy
          </button>
          <span v-if="importedSlug" class="font-mono text-xs text-[#6EE7B7]">
            Imported: {{ importedSlug }}
          </span>
        </div>

        <p v-if="importError" class="mt-2.5 rounded-lg border border-[#F43F5E]/40 bg-[#F43F5E]/10 px-3 py-2 text-xs text-[#FDA4AF]">
          {{ importError }}
        </p>

        <ul v-if="importNotes.length > 0" class="mt-3 space-y-1 rounded-lg border border-[#10B981]/30 bg-[#10B981]/8 p-3">
          <li
            v-for="(note, idx) in importNotes"
            :key="idx"
            class="flex items-start gap-2 text-[11px] text-[#A7F3D0]"
          >
            <CheckCircle2 class="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#10B981]" />
            <span>{{ note }}</span>
          </li>
        </ul>
      </section>

      <!-- Policy Controls -->
      <section class="space-y-4 rounded-xl border border-[#232B42] bg-[#121624] p-4 sm:p-5">
        <h3 class="text-sm font-semibold text-white">Scrubbing Policy Options</h3>

        <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <label class="flex cursor-pointer items-start gap-2.5 rounded-lg border border-[#232B42] bg-[#0B0E17] p-3">
            <input
              v-model="ipAddresses"
              type="checkbox"
              class="mt-0.5 h-4 w-4 rounded accent-[#6366F1]"
            />
            <div>
              <div class="font-mono text-xs font-medium text-white">--ip-addresses</div>
              <div class="text-[11px] text-[#64748B]">IPv4, IPv6 &amp; del(.user.ip_address)</div>
            </div>
          </label>

          <label class="flex cursor-pointer items-start gap-2.5 rounded-lg border border-[#232B42] bg-[#0B0E17] p-3">
            <input
              v-model="emails"
              type="checkbox"
              class="mt-0.5 h-4 w-4 rounded accent-[#6366F1]"
            />
            <div>
              <div class="font-mono text-xs font-medium text-white">--emails</div>
              <div class="text-[11px] text-[#64748B]">Redact email addresses globally</div>
            </div>
          </label>

          <label class="flex cursor-pointer items-start gap-2.5 rounded-lg border border-[#232B42] bg-[#0B0E17] p-3 sm:col-span-2">
            <input
              v-model="cloudSecrets"
              type="checkbox"
              class="mt-0.5 h-4 w-4 rounded accent-[#6366F1]"
            />
            <div>
              <div class="text-xs font-medium text-white">Cloud &amp; AI Secret Detectors (6 families)</div>
              <div class="text-[11px] text-[#64748B]">
                Stripe (sk_live_/rk_), AWS (AKIA/ASIA), GitHub (ghp_/github_pat_), Anthropic (sk-ant-), OpenAI (sk-proj-), Slack (xox[baprs]-)
              </div>
            </div>
          </label>
        </div>

        <TagChipInput
          v-model="fields"
          label="--field"
          hint="Sentry sensitiveFields"
          placeholder="e.g. tax_id, bank_routing_number"
          tone="indigo"
        />

        <TagChipInput
          v-model="safeFields"
          label="--safe-field"
          hint="Sentry safeFields"
          placeholder="e.g. author, tokenizer"
          tone="emerald"
        />

        <TagChipInput
          v-model="patterns"
          label="--pattern"
          hint="Custom Rust / VRL regex"
          placeholder="e.g. ACME-CUST-[0-9]{8}"
          tone="amber"
        />

        <TagChipInput
          v-model="drops"
          label="--drop"
          hint="Error message glob (*)"
          placeholder="e.g. ResizeObserver loop*"
          tone="rose"
        />

        <div class="space-y-1.5 border-t border-[#232B42] pt-3">
          <label class="text-xs font-medium text-[#CBD5E1]">Target Better Stack Application ID</label>
          <input
            v-model="applicationId"
            type="text"
            placeholder="3014801"
            class="w-full rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-1.5 font-mono text-xs text-[#E6EAF2] focus:border-[#6366F1] focus:outline-none focus:ring-1 focus:ring-[#6366F1]/50"
          />
        </div>
      </section>
    </div>

    <!-- Right Column: Compiled VRL + CLI Command -->
    <div class="space-y-5 lg:col-span-7">
      <!-- Compiled VRL Output -->
      <section class="flex flex-col rounded-xl border border-[#232B42] bg-[#121624]">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-[#232B42] px-4 py-3">
          <div class="space-y-0.5">
            <div class="flex flex-wrap items-center gap-2">
              <h2 class="text-sm font-semibold text-white">Compiled Better Stack VRL</h2>
              <span class="rounded-full border border-[#10B981]/35 bg-[#10B981]/12 px-2 py-0.5 text-[10px] font-semibold text-[#6EE7B7]">
                Compiler-Verified VRL
              </span>
            </div>
            <p class="text-[11px] text-[#94A3B8] tabular-nums">
              {{ vrlLines.length }} lines · {{ activePatternCount }} value regex detectors · flatten/unflatten arbitrary depth
            </p>
          </div>

          <div class="flex items-center gap-2">
            <button
              type="button"
              class="inline-flex items-center gap-1.5 rounded-lg border border-[#232B42] bg-[#1A2033] px-3 py-1.5 text-xs font-medium text-[#E6EAF2] transition hover:border-[#6366F1]/60"
              @click="copyText(compiledVrl, 'vrl')"
            >
              <Check v-if="copiedVrl" class="h-3.5 w-3.5 text-[#10B981]" />
              <Copy v-else class="h-3.5 w-3.5 text-[#818CF8]" />
              <span>{{ copiedVrl ? 'Copied' : 'Copy VRL' }}</span>
            </button>
            <button
              type="button"
              class="inline-flex items-center gap-1.5 rounded-lg bg-[#6366F1] px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-[#4F46E5]"
              @click="downloadVrl"
            >
              <Download class="h-3.5 w-3.5" />
              <span>Download .vrl</span>
            </button>
          </div>
        </div>

        <div class="max-h-[540px] overflow-auto bg-[#0B0E17] py-3 font-mono text-[11.5px] leading-5">
          <div
            v-for="(tokens, lineIdx) in vrlLines"
            :key="lineIdx"
            class="flex px-3 hover:bg-[#1A2033]/50"
          >
            <span class="w-8 shrink-0 select-none pr-3 text-right text-[10px] text-[#475569] tabular-nums">
              {{ lineIdx + 1 }}
            </span>
            <span class="min-w-0 flex-1 whitespace-pre">
              <span
                v-for="(tok, tIdx) in tokens"
                :key="tIdx"
                :class="tokenClass(tok.kind)"
              >{{ tok.text }}</span>
            </span>
          </div>
        </div>
      </section>

      <!-- CLI Deployment Snippet -->
      <section class="rounded-xl border border-[#232B42] bg-[#121624]">
        <div class="flex items-center justify-between gap-2 border-b border-[#232B42] px-4 py-3">
          <div class="flex items-center gap-2">
            <Terminal class="h-4 w-4 text-[#818CF8]" />
            <h3 class="text-xs font-semibold uppercase tracking-wider text-[#CBD5E1]">
              Deploy via Better Stack CLI
            </h3>
          </div>
          <button
            type="button"
            class="inline-flex items-center gap-1.5 rounded-lg border border-[#232B42] bg-[#1A2033] px-2.5 py-1 text-xs font-medium text-[#E6EAF2] transition hover:border-[#6366F1]/60"
            @click="copyText(cliCommand, 'cli')"
          >
            <Check v-if="copiedCli" class="h-3.5 w-3.5 text-[#10B981]" />
            <Copy v-else class="h-3.5 w-3.5 text-[#818CF8]" />
            <span>{{ copiedCli ? 'Copied' : 'Copy CLI' }}</span>
          </button>
        </div>
        <pre class="overflow-x-auto bg-[#0B0E17] p-4 font-mono text-xs leading-relaxed text-[#CBD5E1]">{{ cliCommand }}</pre>
      </section>
    </div>
  </div>
</template>
