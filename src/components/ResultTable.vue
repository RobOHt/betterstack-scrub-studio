<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { Cell, Row } from '../lib/compare.ts'

const props = defineProps<{ rows: Row[]; sentry: boolean }>()

const SHORT = 6
const all = ref(false)
watch(() => props.rows, () => (all.value = false))
const visible = computed(() => (all.value || props.rows.length <= SHORT + 1 ? props.rows : props.rows.slice(0, SHORT)))

const columns = () => [
  ...(props.sentry ? [{ key: 'sentry' as const, name: 'Sentry' }] : []),
  { key: 'today' as const, name: 'Today' },
  { key: 'patched' as const, name: 'Patched' },
]

function wrong(row: Row, cell: Cell | undefined): boolean {
  if (!cell) return false
  if (cell.likeSentry !== undefined) return !cell.likeSentry
  // Without Sentry's result, only a rewritten name counts as wrong.
  return row.group === 'names' && cell.changed
}

function words(row: Row, cell: Cell | undefined): { text: string; mono: boolean } {
  if (!cell) return { text: 'not recorded', mono: false }
  if (!cell.changed) return row.group === 'secrets' ? { text: row.original, mono: true } : { text: 'kept', mono: false }
  return cell.text === null ? { text: 'removed', mono: false } : { text: cell.text, mono: true }
}
</script>

<template>
  <div role="table" class="border-t border-line text-sm">
    <div role="row" class="hidden gap-4 border-b border-line py-2 text-dim md:grid" :class="sentry ? 'md:grid-cols-[1.5fr_1fr_1.2fr_1fr]' : 'md:grid-cols-[1.5fr_1.2fr_1.2fr]'">
      <span role="columnheader">Field and original value</span>
      <span v-for="column in columns()" :key="column.key" role="columnheader">{{ column.name }}</span>
    </div>
    <div
      v-for="row in visible"
      :key="row.path + row.group"
      role="row"
      class="grid gap-x-4 gap-y-1 border-b border-line py-3"
      :class="sentry ? 'md:grid-cols-[1.5fr_1fr_1.2fr_1fr]' : 'md:grid-cols-[1.5fr_1.2fr_1.2fr]'"
      :title="row.path"
    >
      <div role="cell" class="mb-1 min-w-0 md:mb-0">
        <div class="font-medium">
          {{ row.label }}<span v-if="row.count > 1" class="font-normal text-dim">, {{ row.count }} times</span>
        </div>
        <div class="line-clamp-3 font-mono text-[13px] break-words text-dim">{{ row.original }}</div>
      </div>
      <div v-for="column in columns()" :key="column.key" role="cell" class="flex min-w-0 gap-3 md:block">
        <span class="w-16 shrink-0 text-dim md:hidden">{{ column.name }}</span>
        <span
          class="line-clamp-3 w-fit max-w-full min-w-0 break-words"
          :class="[words(row, row[column.key]).mono ? 'font-mono text-[13px]' : '', wrong(row, row[column.key]) ? 'rounded-sm bg-bad-wash px-1 text-bad' : words(row, row[column.key]).mono ? 'rounded-sm bg-good-wash px-1 text-good' : 'text-dim']"
          >{{ words(row, row[column.key]).text }}</span
        >
      </div>
    </div>
    <button v-if="visible.length < rows.length" type="button" class="min-h-11 text-sm underline decoration-dim underline-offset-3" @click="all = true">
      Show {{ rows.length - visible.length }} more
    </button>
  </div>
</template>
