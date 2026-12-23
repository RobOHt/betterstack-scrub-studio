<script setup lang="ts">
import { computed, ref } from 'vue'
import {
  AlertOctagon,
  Bug,
  CheckCircle2,
  Database,
  FileDiff,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-vue-next'
import {
  BEFORE_LEAKS,
  BONUS_LIVE_FINDINGS,
  LIVE_18_ASSERTIONS,
  LIVE_METADATA,
  UNIFIED_DIFF_LINES,
  type UnifiedDiffLine,
} from '@/core/liveProofData'

const filterKind = ref<'all' | 'scrubbed' | 'preserved'>('all')
const baseUrl = import.meta.env.BASE_URL
const beforeScreenshotUrl = `${baseUrl}evidence/before-leaked-pii.png`
const afterScreenshotUrl = `${baseUrl}evidence/after-fixed-vrl.png`

const filteredAssertions = computed(() => {
  if (filterKind.value === 'all') return LIVE_18_ASSERTIONS
  return LIVE_18_ASSERTIONS.filter((row) => row.kind === filterKind.value)
})

function diffLineClass(type: UnifiedDiffLine['type']): string {
  switch (type) {
    case 'add':
      return 'bg-[#10B981]/12 text-[#6EE7B7]'
    case 'remove':
      return 'bg-[#F43F5E]/12 text-[#FDA4AF]'
    case 'hunk':
      return 'bg-[#6366F1]/12 text-[#A5B4FC] font-semibold'
    case 'header':
      return 'text-white font-semibold'
    default:
      return 'text-[#94A3B8]'
  }
}
</script>

<template>
  <div class="space-y-6">
    <!-- Live Verification Environment Header -->
    <section class="rounded-xl border border-[#232B42] bg-[#121624] p-4 sm:p-6">
      <div class="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <div class="inline-flex items-center gap-2 rounded-full border border-[#10B981]/35 bg-[#10B981]/12 px-3 py-1 text-[11px] font-semibold text-[#6EE7B7]">
            <CheckCircle2 class="h-3.5 w-3.5" />
            <span>Verified End-to-End Against Live Better Stack Production Ingestion</span>
          </div>
          <h2 class="mt-3 text-lg font-semibold tracking-tight text-white">
            Live ClickHouse &amp; AI SRE Reproduction Report
          </h2>
          <p class="mt-1 text-xs leading-relaxed text-[#94A3B8]">
            Executed against real Better Stack Python Error Tracking application
            <code class="rounded bg-[#0B0E17] px-1.5 py-0.5 text-[#E6EAF2]">{{ LIVE_METADATA.applicationId }}</code>
            on team
            <code class="rounded bg-[#0B0E17] px-1.5 py-0.5 text-[#E6EAF2]">{{ LIVE_METADATA.team }}</code>
            (<code class="text-[#CBD5E1]">{{ LIVE_METADATA.ingestHost }}</code>).
          </p>
        </div>

        <div class="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:shrink-0">
          <div class="rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-2">
            <div class="text-[10px] uppercase tracking-wider text-[#64748B]">VRL Compile API</div>
            <div class="mt-0.5 font-mono text-xs font-semibold text-[#10B981]">{{ LIVE_METADATA.patchStatus }}</div>
          </div>
          <div class="rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-2">
            <div class="text-[10px] uppercase tracking-wider text-[#64748B]">Live Assertions</div>
            <div class="mt-0.5 font-mono text-xs font-semibold text-white tabular-nums">18 / 18 PASS</div>
          </div>
          <div class="col-span-2 rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-2 sm:col-span-1">
            <div class="text-[10px] uppercase tracking-wider text-[#64748B]">Target App</div>
            <div class="mt-0.5 font-mono text-xs font-semibold text-[#818CF8]">
              {{ LIVE_METADATA.team }} / {{ LIVE_METADATA.applicationId }}
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Before vs After Live Capture Comparison -->
    <section class="grid grid-cols-1 gap-5 lg:grid-cols-2">
      <!-- Before Card -->
      <div class="rounded-xl border border-[#F43F5E]/40 bg-[#121624] p-5">
        <div class="flex items-start justify-between gap-3">
          <div class="flex items-center gap-2.5">
            <div class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#F43F5E]/15 text-[#FB7185]">
              <ShieldAlert class="h-5 w-5" />
            </div>
            <div>
              <h3 class="text-sm font-semibold text-white">Before — Default Better Stack VRL</h3>
              <p class="font-mono text-[11px] text-[#FDA4AF]">
                {{ LIVE_METADATA.beforeEventName }} · {{ LIVE_METADATA.beforeEventId }}
              </p>
            </div>
          </div>
          <span class="shrink-0 rounded-full border border-[#F43F5E]/40 bg-[#F43F5E]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[#FDA4AF] tabular-nums">
            7 / 7 Leaked
          </span>
        </div>

        <p class="mt-3 text-xs leading-relaxed text-[#CBD5E1]">
          With Better Stack’s default Error Tracking VRL, all 7 injected credentials were stored raw in ClickHouse,
          displayed in the Request tab, and forwarded verbatim into Better Stack’s
          <strong class="text-white">AI prompt</strong> and <strong class="text-white">AI explanation</strong> panels.
        </p>

        <div class="mt-4 space-y-2">
          <div
            v-for="item in BEFORE_LEAKS"
            :key="item.field"
            class="rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-2"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="font-mono text-xs font-medium text-[#FDA4AF]">{{ item.field }}</span>
              <span class="rounded bg-[#F43F5E]/15 px-1.5 py-0.5 text-[10px] font-semibold text-[#FDA4AF]">
                STORED RAW
              </span>
            </div>
            <div class="mt-1 truncate font-mono text-[11px] text-[#E6EAF2]">{{ item.sample }}</div>
            <div class="mt-0.5 text-[10px] text-[#64748B]">Observed in: {{ item.location }}</div>
          </div>
        </div>
      </div>

      <!-- After Card -->
      <div class="rounded-xl border border-[#10B981]/40 bg-[#121624] p-5">
        <div class="flex items-start justify-between gap-3">
          <div class="flex items-center gap-2.5">
            <div class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[#10B981]/15 text-[#34D399]">
              <ShieldCheck class="h-5 w-5" />
            </div>
            <div>
              <h3 class="text-sm font-semibold text-white">After — Fixed VRL Deployed Live</h3>
              <p class="font-mono text-[11px] text-[#6EE7B7]">
                {{ LIVE_METADATA.afterEventName }} · {{ LIVE_METADATA.afterEventId }}
              </p>
            </div>
          </div>
          <span class="shrink-0 rounded-full border border-[#10B981]/40 bg-[#10B981]/15 px-2.5 py-0.5 text-[11px] font-semibold text-[#6EE7B7] tabular-nums">
            18 / 18 Passed
          </span>
        </div>

        <p class="mt-3 text-xs leading-relaxed text-[#CBD5E1]">
          Pushed via
          <code class="rounded bg-[#0B0E17] px-1.5 py-0.5 text-[#E6EAF2]">{{ LIVE_METADATA.patchEndpoint }}</code>
          (<strong class="text-[#6EE7B7]">{{ LIVE_METADATA.patchStatus }}</strong>).
          Live ClickHouse query confirmed <strong class="text-white">12/12 secrets scrubbed to [Filtered]</strong>
          (including depth-8 <code class="text-[#CBD5E1]">api_key</code>, stack frame
          <code class="text-[#CBD5E1]">vars.customer_password</code>, <code class="text-[#CBD5E1]">session_id</code>,
          Stripe, AWS, GitHub, Anthropic keys) while <strong class="text-white">6/6 benign &amp; trace fields stayed intact</strong>.
        </p>

        <div class="mt-4 grid grid-cols-2 gap-3">
          <div class="rounded-lg border border-[#10B981]/30 bg-[#10B981]/8 p-3">
            <div class="text-[11px] font-medium text-[#6EE7B7]">Secrets Scrubbed</div>
            <div class="mt-1 text-2xl font-bold text-white tabular-nums">12 / 12</div>
            <div class="mt-1 text-[11px] text-[#94A3B8]">Zero raw PII in ClickHouse or AI prompt</div>
          </div>
          <div class="rounded-lg border border-[#6366F1]/35 bg-[#6366F1]/10 p-3">
            <div class="text-[11px] font-medium text-[#A5B4FC]">Benign &amp; Trace Kept</div>
            <div class="mt-1 text-2xl font-bold text-white tabular-nums">6 / 6</div>
            <div class="mt-1 text-[11px] text-[#94A3B8]">author, tokenizer, oauth_provider, depth-8, span_id, UA</div>
          </div>
        </div>

        <div class="mt-4 rounded-lg border border-[#232B42] bg-[#0B0E17] p-3.5 space-y-2">
          <div class="flex items-center gap-2 text-xs font-semibold text-white">
            <Server class="h-3.5 w-3.5 text-[#818CF8]" />
            <span>Production Compiler Proof</span>
          </div>
          <ul class="space-y-1.5 text-[11px] text-[#94A3B8]">
            <li>
              • Verified against Better Stack’s live VRL compiler — zero forbidden escapes (<code class="text-[#CBD5E1]">\x1f</code>) or invalid casts (<code class="text-[#CBD5E1]">object!(__bs_flat)</code>).
            </li>
            <li>
              • Uses deterministic <code class="text-[#CBD5E1]">__bs_sep = "__BS_SEP__"</code> with <code class="text-[#CBD5E1]">flatten</code>/<code class="text-[#CBD5E1]">unflatten</code> to defeat the official 6-level JSON regex cap.
            </li>
            <li>
              • Scrubs nested <code class="text-[#CBD5E1]">exception.values[*].stacktrace.frames[*].vars</code> locals that flat top-level walks miss inside array elements.
            </li>
          </ul>
        </div>
      </div>
    </section>

    <!-- Live Better Stack UI Screenshots (Before vs After) -->
    <section class="grid grid-cols-1 gap-5 lg:grid-cols-2">
      <figure class="overflow-hidden rounded-xl border border-[#F43F5E]/35 bg-[#121624]">
        <div class="flex items-center justify-between border-b border-[#232B42] px-4 py-2.5">
          <span class="text-xs font-semibold text-white">Better Stack UI — Before (Default VRL)</span>
          <span class="rounded bg-[#F43F5E]/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FDA4AF]">
            7/7 raw secrets visible
          </span>
        </div>
        <img
          :src="beforeScreenshotUrl"
          alt="Better Stack Error Tracking Request tab displaying raw password, card_number, ssn, Authorization JWT, Cookie session_id, and api_key before VRL scrubbing"
          class="w-full border-b border-[#232B42] object-cover"
          loading="lazy"
        />
        <figcaption class="px-4 py-2.5 text-[11px] text-[#94A3B8]">
          Captured live on <code class="text-[#CBD5E1]">errors.betterstack.com</code> (app 3014801) right after creating a Python app and sending a standard Sentry envelope.
        </figcaption>
      </figure>

      <figure class="overflow-hidden rounded-xl border border-[#10B981]/35 bg-[#121624]">
        <div class="flex items-center justify-between border-b border-[#232B42] px-4 py-2.5">
          <span class="text-xs font-semibold text-white">Better Stack UI — After (Fixed VRL Live)</span>
          <span class="rounded bg-[#10B981]/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#6EE7B7]">
            18/18 live checks passed
          </span>
        </div>
        <img
          :src="afterScreenshotUrl"
          alt="Better Stack Error Tracking Request tab showing card_number, password, ssn, Cookie, Authorization, and query api_key scrubbed to [Filtered] while author and User-Agent are preserved"
          class="w-full border-b border-[#232B42] object-cover"
          loading="lazy"
        />
        <figcaption class="px-4 py-2.5 text-[11px] text-[#94A3B8]">
          Captured live on <code class="text-[#CBD5E1]">errors.betterstack.com</code> after pushing the compiled VRL via <code class="text-[#CBD5E1]">PATCH /api/v4/applications/3014801</code>. Notice <code class="text-[#6EE7B7]">author: Jane Doe</code> and <code class="text-[#6EE7B7]">User-Agent</code> stayed intact.
        </figcaption>
      </figure>
    </section>

    <!-- 18/18 Live ClickHouse Assertion Matrix -->
    <section class="rounded-xl border border-[#232B42] bg-[#121624]">
      <div class="flex flex-col gap-3 border-b border-[#232B42] px-4 py-3.5 sm:flex-row sm:items-center sm:justify-between">
        <div class="flex items-center gap-2">
          <Database class="h-4 w-4 text-[#818CF8]" />
          <h3 class="text-sm font-semibold text-white">18/18 Live ClickHouse Assertions</h3>
        </div>
        <div class="inline-flex rounded-lg border border-[#232B42] bg-[#0B0E17] p-0.5 text-xs">
          <button
            type="button"
            class="rounded-md px-2.5 py-1 font-medium transition"
            :class="filterKind === 'all' ? 'bg-[#6366F1] text-white' : 'text-[#94A3B8] hover:text-white'"
            @click="filterKind = 'all'"
          >
            All (18)
          </button>
          <button
            type="button"
            class="rounded-md px-2.5 py-1 font-medium transition"
            :class="filterKind === 'scrubbed' ? 'bg-[#6366F1] text-white' : 'text-[#94A3B8] hover:text-white'"
            @click="filterKind = 'scrubbed'"
          >
            Scrubbed (12)
          </button>
          <button
            type="button"
            class="rounded-md px-2.5 py-1 font-medium transition"
            :class="filterKind === 'preserved' ? 'bg-[#10B981]/25 text-[#6EE7B7]' : 'text-[#94A3B8] hover:text-white'"
            @click="filterKind = 'preserved'"
          >
            Preserved (6)
          </button>
        </div>
      </div>

      <div class="overflow-x-auto">
        <table class="w-full min-w-[680px] text-left text-xs">
          <thead>
            <tr class="border-b border-[#232B42] bg-[#0B0E17]/60 text-[11px] uppercase tracking-wider text-[#64748B]">
              <th class="px-4 py-2.5 font-medium">#</th>
              <th class="px-4 py-2.5 font-medium">Field Path</th>
              <th class="px-4 py-2.5 font-medium">Category</th>
              <th class="px-4 py-2.5 font-medium">Sent Payload</th>
              <th class="px-4 py-2.5 font-medium">Stored in ClickHouse</th>
              <th class="px-4 py-2.5 text-right font-medium">Result</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-[#232B42]/70">
            <tr
              v-for="row in filteredAssertions"
              :key="row.id"
              class="hover:bg-[#1A2033]/50"
            >
              <td class="px-4 py-2.5 font-mono text-[#64748B] tabular-nums">{{ row.id }}</td>
              <td class="px-4 py-2.5 font-mono text-[#E6EAF2]">{{ row.field }}</td>
              <td class="px-4 py-2.5">
                <span
                  class="rounded border px-2 py-0.5 text-[10px] font-medium"
                  :class="
                    row.kind === 'scrubbed'
                      ? 'border-[#6366F1]/40 bg-[#6366F1]/12 text-[#C7D2FE]'
                      : 'border-[#10B981]/40 bg-[#10B981]/12 text-[#6EE7B7]'
                  "
                >
                  {{ row.category }}
                </span>
              </td>
              <td class="max-w-[200px] truncate px-4 py-2.5 font-mono text-[11px] text-[#94A3B8]">
                {{ row.beforeValue }}
              </td>
              <td class="px-4 py-2.5 font-mono text-[11px]">
                <span :class="row.kind === 'scrubbed' ? 'text-[#818CF8]' : 'text-[#34D399]'">
                  {{ row.afterValue }}
                </span>
              </td>
              <td class="px-4 py-2.5 text-right">
                <span class="inline-flex items-center gap-1 rounded-full bg-[#10B981]/15 px-2 py-0.5 text-[10px] font-semibold text-[#6EE7B7]">
                  <CheckCircle2 class="h-3 w-3" />
                  {{ row.status }}
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- Bonus Hands-On Live Product Findings -->
    <section class="space-y-3">
      <div class="flex items-center gap-2">
        <Bug class="h-4 w-4 text-[#F59E0B]" />
        <h3 class="text-sm font-semibold text-white">Bonus Findings from Live Better Stack Product Testing</h3>
      </div>

      <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div
          v-for="finding in BONUS_LIVE_FINDINGS"
          :key="finding.id"
          class="rounded-xl border border-[#F59E0B]/35 bg-[#121624] p-4 sm:p-5"
        >
          <div class="flex items-start justify-between gap-2">
            <div class="flex items-center gap-2">
              <AlertOctagon class="h-4 w-4 shrink-0 text-[#F59E0B]" />
              <span class="font-mono text-[11px] text-[#FBBF24]">{{ finding.endpoint }}</span>
            </div>
            <span class="rounded border border-[#F59E0B]/40 bg-[#F59E0B]/15 px-2 py-0.5 text-[10px] font-semibold text-[#FDE68A]">
              {{ finding.severity }}
            </span>
          </div>
          <h4 class="mt-2 text-sm font-semibold text-white">{{ finding.title }}</h4>
          <p class="mt-1.5 text-xs leading-relaxed text-[#CBD5E1]">{{ finding.summary }}</p>
          <div class="mt-3 rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-2 font-mono text-[11px] text-[#94A3B8]">
            {{ finding.evidence }}
          </div>
        </div>
      </div>
    </section>

    <!-- Unified Diff Summary vs scrub-errors-cc2c08f7474a.py -->
    <section class="rounded-xl border border-[#232B42] bg-[#121624]">
      <div class="flex items-center justify-between gap-2 border-b border-[#232B42] px-4 py-3">
        <div class="flex items-center gap-2">
          <FileDiff class="h-4 w-4 text-[#818CF8]" />
          <h3 class="text-sm font-semibold text-white">
            Unified Diff Summary vs scrub-errors-cc2c08f7474a.py
          </h3>
        </div>
        <span class="font-mono text-[11px] text-[#64748B]">Key Architectural Fixes</span>
      </div>
      <div class="overflow-x-auto bg-[#0B0E17] py-3 font-mono text-xs leading-6">
        <div
          v-for="(line, idx) in UNIFIED_DIFF_LINES"
          :key="idx"
          class="px-4 whitespace-pre"
          :class="diffLineClass(line.type)"
        >
          {{ line.text }}
        </div>
      </div>
    </section>
  </div>
</template>
