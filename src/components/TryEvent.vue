<script setup lang="ts">
import { computed, ref } from 'vue'
import { compare, type Row } from '../lib/compare.ts'
import type { Json, Program } from '../lib/engine.ts'
import ResultTable from './ResultTable.vue'

const props = defineProps<{ programs: { today: Program; patched: Program } | null; broken?: boolean }>()

const text = ref(`{
  "exception": {
    "values": [
      { "type": "Auth::SessionError", "value": "Unauthorized: session has expired" }
    ]
  },
  "request": {
    "data": { "email": "a@example.com", "password": "hunter2", "otp": "123456" }
  },
  "modules": { "google-auth": "2.63.7", "tiktoken": "0.14.0" }
}`)

const result = computed<{ rows: Row[]; problem: string }>(() => {
  let event: Json
  try {
    event = JSON.parse(text.value)
  } catch (error) {
    return { rows: [], problem: `This isn't valid JSON yet. ${error instanceof Error ? error.message : ''}` }
  }
  if (!event || typeof event !== 'object' || Array.isArray(event)) return { rows: [], problem: 'An event is a JSON object, with braces around it.' }
  if (!props.programs) return { rows: [], problem: props.broken ? "This needs the VRL engine, which didn't load." : 'Loading the VRL engine.' }
  try {
    return { rows: compare(event, props.programs.today.run(event), props.programs.patched.run(event)), problem: '' }
  } catch (error) {
    return { rows: [], problem: `The engine stopped with this message. ${error instanceof Error ? error.message : String(error)}` }
  }
})
</script>

<template>
  <section aria-labelledby="try-title">
    <h2 id="try-title">Try your own event</h2>
    <p class="mt-2 max-w-2xl">
      Paste any error event or edit this one. It runs in this tab and isn't sent anywhere. Sentry's column is missing here because its scrubber doesn't
      run in the browser, so nothing is marked right or wrong.
    </p>
    <label for="event" class="sr-only">Error event as JSON</label>
    <textarea
      id="event"
      v-model="text"
      rows="13"
      spellcheck="false"
      autocapitalize="off"
      autocomplete="off"
      class="mt-4 block w-full rounded-md border border-line bg-wash p-3 font-mono text-base leading-snug sm:text-[13px]"
    ></textarea>
    <p v-if="result.problem" class="mt-4 text-sm" role="status">{{ result.problem }}</p>
    <p v-else-if="!result.rows.length" class="mt-4 text-sm" role="status">Neither version changes anything in this event.</p>
    <ResultTable v-else class="mt-5" :rows="result.rows" :sentry="false" name="Your event with today's script and with the patch" />
  </section>
</template>
