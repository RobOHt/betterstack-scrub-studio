<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { compare, type Row } from '../lib/compare.ts'
import type { Program } from '../lib/engine.ts'
import { load, samples } from '../samples.ts'
import ResultTable from './ResultTable.vue'

const props = defineProps<{ programs: { today: Program; patched: Program } | null }>()

const picked = ref(samples[0].id)
const rows = shallowRef<Row[]>([])
const cost = ref<{ today: number; patched: number } | null>(null)
const failed = ref('')

const group = (name: Row['group']) => computed(() => rows.value.filter((row) => row.group === name))
const names = group('names')
const secrets = group('secrets')
const open = group('open')
const count = (list: Row[], tag: boolean) => list.filter((row) => row.label.startsWith('Tag ') === tag).reduce((sum, row) => sum + row.count, 0)

const middle = (list: number[]) => [...list].sort((a, b) => a - b)[Math.floor(list.length / 2)]

watch(
  [picked, () => props.programs],
  async ([id, programs]) => {
    if (!programs) return
    try {
      const { stored, sentry } = await load(id)
      if (id !== picked.value) return
      const today = programs.today.run(stored)
      const patched = programs.patched.run(stored)
      rows.value = compare(stored, today.event, patched.event, sentry)
      const time = (program: Program) => middle(Array.from({ length: 9 }, () => program.run(stored).ms))
      cost.value = { today: time(programs.today), patched: time(programs.patched) }
      failed.value = ''
    } catch (error) {
      failed.value = error instanceof Error ? error.message : String(error)
    }
  },
  { immediate: true },
)

const summary = computed(() => {
  const parts = []
  const tags = count(open.value, true)
  const lines = open.value.filter((row) => row.label === 'Line of source code').reduce((sum, row) => sum + row.count, 0)
  if (tags) parts.push(tags === 1 ? 'one tag' : `${tags} tags`)
  if (lines) parts.push(lines === 1 ? 'one line of source code' : `${lines} lines of source code`)
  const rest = count(open.value, false) - lines
  if (rest) parts.push(rest === 1 ? 'one other value' : `${rest} other values`)
  return parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}` : parts[0]
})
</script>

<template>
  <section aria-labelledby="errors-title">
    <h2 id="errors-title">The same error, three ways</h2>
    <p class="mt-2 max-w-2xl">
      Pick an error. Sentry's column was recorded with the scrubber Sentry publishes. The other two run right now in your browser, on Better Stack's
      own VRL engine. Red marks a choice Sentry doesn't make.
    </p>

    <div class="mt-5 flex flex-wrap gap-2" role="group" aria-label="Errors">
      <button
        v-for="sample in samples"
        :key="sample.id"
        type="button"
        class="min-h-11 rounded-md border px-3 py-1.5 text-left text-sm leading-tight"
        :class="picked === sample.id ? 'border-ink bg-ink text-paper' : 'border-line hover:border-dim'"
        :aria-pressed="picked === sample.id"
        @click="picked = sample.id"
      >
        <span class="block font-medium">{{ sample.title }}</span>
        <span class="block text-xs" :class="picked === sample.id ? 'opacity-75' : 'text-dim'">{{ sample.from }}</span>
      </button>
    </div>

    <p v-if="failed" class="mt-6 text-bad">The engine stopped with this message. {{ failed }}</p>
    <p v-else-if="!rows.length" class="mt-6 text-dim">Loading the VRL engine, about 0.7 MB.</p>

    <template v-else>
      <template v-if="names.length">
        <h3 class="mt-7 mb-2 font-semibold">Names and messages</h3>
        <ResultTable :rows="names" sentry />
      </template>
      <template v-if="secrets.length">
        <h3 class="mt-7 mb-2 font-semibold">Values Sentry hides</h3>
        <ResultTable :rows="secrets" sentry />
      </template>
      <details v-if="open.length" class="mt-5 text-sm">
        <summary class="cursor-pointer py-2">The patch leaves {{ summary }} as today's script has them, although Sentry keeps them. A secret can sit in either.</summary>
        <ResultTable class="mt-2" :rows="open" sentry />
      </details>
      <p v-if="cost" class="mt-4 text-sm text-dim">
        In this browser, today's script needs {{ cost.today.toFixed(1) }} ms for this error and the patched one {{ cost.patched.toFixed(1) }} ms.
      </p>
    </template>
  </section>
</template>
