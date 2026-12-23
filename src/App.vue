<script setup lang="ts">
import { ref } from 'vue'
import {
  Activity,
  CheckSquare,
  FileCode2,
  Shield,
  Sliders,
} from 'lucide-vue-next'
import SimulatorView from './components/SimulatorView.vue'
import CompilerView from './components/CompilerView.vue'
import LiveProofView from './components/LiveProofView.vue'
import EvalSuiteView from './components/EvalSuiteView.vue'

type TabId = 'simulator' | 'compiler' | 'live-proof' | 'eval-suite'

const activeTab = ref<TabId>('simulator')

const tabs: Array<{ id: TabId; label: string; shortLabel: string; icon: typeof Sliders }> = [
  { id: 'simulator', label: 'Scrub Simulator', shortLabel: 'Simulator', icon: Sliders },
  { id: 'compiler', label: 'Sentry -> VRL Compiler', shortLabel: 'Compiler', icon: FileCode2 },
  { id: 'live-proof', label: 'Live ClickHouse Proof', shortLabel: 'Live Proof', icon: Activity },
  { id: 'eval-suite', label: '50-Case Eval Suite', shortLabel: 'Eval Suite', icon: CheckSquare },
]
</script>

<template>
  <div class="min-h-screen bg-[#0B0E17] text-[#E6EAF2] flex flex-col">
    <!-- Top Header -->
    <header class="sticky top-0 z-30 border-b border-[#232B42] bg-[#0B0E17]/90 backdrop-blur-md">
      <div class="mx-auto flex max-w-7xl flex-col gap-3 px-4 py-3 sm:px-6 lg:flex-row lg:items-center lg:justify-between lg:px-8">
        <!-- Brand -->
        <div class="flex items-center justify-between gap-3">
          <div class="flex items-center gap-2.5">
            <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#6366F1]/20 ring-1 ring-[#6366F1]/50">
              <Shield class="h-4 w-4 text-[#818CF8]" />
            </div>
            <div>
              <div class="flex items-center gap-2">
                <h1 class="text-sm font-semibold tracking-tight text-white">
                  Better Stack Scrub Studio
                </h1>
                <span class="hidden rounded-full border border-[#6366F1]/40 bg-[#6366F1]/15 px-2 py-0.5 text-[10px] font-medium text-[#C7D2FE] sm:inline-block">
                  VRL Hardening Workbench
                </span>
              </div>
              <p class="text-[11px] text-[#64748B]">
                Server-side Sentry PII scrubbing · Inert Text Rendering · Deterministic Python Parity
              </p>
            </div>
          </div>
        </div>

        <!-- Navigation Tabs (2x2 on 390px mobile -> zero horizontal overflow; inline flex on sm+) -->
        <nav
          aria-label="Primary sections"
          class="grid grid-cols-2 gap-1.5 rounded-xl border border-[#232B42] bg-[#121624] p-1 sm:flex sm:items-center"
        >
          <button
            v-for="tab in tabs"
            :key="tab.id"
            type="button"
            class="inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition"
            :class="
              activeTab === tab.id
                ? 'bg-[#6366F1] text-white shadow-sm shadow-[#6366F1]/25'
                : 'text-[#94A3B8] hover:bg-[#1A2033] hover:text-white'
            "
            @click="activeTab = tab.id"
          >
            <component :is="tab.icon" class="h-3.5 w-3.5 shrink-0" />
            <span class="hidden md:inline">{{ tab.label }}</span>
            <span class="md:hidden">{{ tab.shortLabel }}</span>
          </button>
        </nav>
      </div>
    </header>

    <!-- Main Content -->
    <main class="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 sm:py-8 lg:px-8">
      <SimulatorView v-if="activeTab === 'simulator'" />
      <CompilerView v-else-if="activeTab === 'compiler'" />
      <LiveProofView v-else-if="activeTab === 'live-proof'" />
      <EvalSuiteView v-else />
    </main>

    <!-- Footer -->
    <footer class="border-t border-[#232B42] bg-[#0B0E17]">
      <div class="mx-auto flex max-w-7xl flex-col gap-2 px-4 py-4 text-[11px] text-[#64748B] sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
        <div>
          Built with Vue 3.5 + Tailwind CSS v4 · Pure client-side VRL simulation (no network calls, no secrets leave your browser).
        </div>
        <div class="font-mono text-[#94A3B8]">
          Live verified: team t659595 · app 3014801 · PATCH /api/v4 -&gt; HTTP 200
        </div>
      </div>
    </footer>
  </div>
</template>
