<script setup lang="ts">
import { ref } from 'vue'
import { Plus, X } from 'lucide-vue-next'

const props = defineProps<{
  label: string
  hint?: string
  placeholder: string
  modelValue: string[]
  tone?: 'indigo' | 'emerald' | 'amber' | 'rose'
}>()

const emit = defineEmits<{
  'update:modelValue': [value: string[]]
}>()

const draft = ref('')

function addItem() {
  const cleaned = draft.value.trim()
  if (!cleaned) return
  if (!props.modelValue.includes(cleaned)) {
    emit('update:modelValue', [...props.modelValue, cleaned])
  }
  draft.value = ''
}

function removeItem(idx: number) {
  const next = [...props.modelValue]
  next.splice(idx, 1)
  emit('update:modelValue', next)
}

function chipClasses(): string {
  switch (props.tone) {
    case 'emerald':
      return 'bg-[#10B981]/10 text-[#34D399] border-[#10B981]/30'
    case 'amber':
      return 'bg-[#F59E0B]/10 text-[#FBBF24] border-[#F59E0B]/30'
    case 'rose':
      return 'bg-[#F43F5E]/10 text-[#FB7185] border-[#F43F5E]/30'
    default:
      return 'bg-[#6366F1]/15 text-[#A5B4FC] border-[#6366F1]/35'
  }
}
</script>

<template>
  <div class="space-y-2">
    <div class="flex items-baseline justify-between gap-2">
      <label class="text-xs font-medium text-[#CBD5E1] font-mono">{{ label }}</label>
      <span v-if="hint" class="text-[11px] text-[#64748B]">{{ hint }}</span>
    </div>

    <div class="flex gap-2">
      <input
        v-model="draft"
        type="text"
        :placeholder="placeholder"
        class="min-w-0 flex-1 rounded-lg border border-[#232B42] bg-[#0B0E17] px-3 py-1.5 text-xs font-mono text-[#E6EAF2] placeholder-[#475569] focus:border-[#6366F1] focus:outline-none focus:ring-1 focus:ring-[#6366F1]/50"
        @keydown.enter.prevent="addItem"
      />
      <button
        type="button"
        class="inline-flex shrink-0 items-center gap-1 rounded-lg border border-[#232B42] bg-[#1A2033] px-2.5 py-1.5 text-xs font-medium text-[#E6EAF2] transition hover:border-[#6366F1]/60 hover:bg-[#232B42]"
        @click="addItem"
      >
        <Plus class="h-3.5 w-3.5 text-[#818CF8]" />
        <span>Add</span>
      </button>
    </div>

    <div v-if="modelValue.length > 0" class="flex flex-wrap gap-1.5 pt-0.5">
      <span
        v-for="(item, idx) in modelValue"
        :key="`${item}-${idx}`"
        class="inline-flex max-w-full items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-mono"
        :class="chipClasses()"
      >
        <span class="truncate">{{ item }}</span>
        <button
          type="button"
          class="rounded p-0.5 opacity-75 transition hover:opacity-100"
          :aria-label="`Remove ${item}`"
          @click="removeItem(idx)"
        >
          <X class="h-3 w-3" />
        </button>
      </span>
    </div>
  </div>
</template>
