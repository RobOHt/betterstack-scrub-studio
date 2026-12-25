<script setup lang="ts">
import { ref } from 'vue'
import diff from '../../python/scrub-errors.diff?raw'

const lines = diff.trimEnd().split('\n').slice(2)
const copied = ref(false)

async function copy() {
  await navigator.clipboard.writeText(diff)
  copied.value = true
  setTimeout(() => (copied.value = false), 2000)
}

const tone = (line: string) => (line.startsWith('+') ? 'bg-good-wash text-good' : line.startsWith('-') ? 'bg-bad-wash text-bad' : line.startsWith('@@') ? 'text-dim' : '')
</script>

<template>
  <section id="patch" aria-labelledby="patch-title">
    <h2 id="patch-title">The patch</h2>
    <ul class="mt-3 max-w-2xl list-disc space-y-1.5 pl-5">
      <li>In text, "auth" no longer counts at the start of words such as author, authorized, authenticated and AuthError.</li>
      <li>In text, the <code class="font-mono text-[0.9em]">::</code> of a class name no longer counts as a colon between a name and its value.</li>
      <li>The list of installed packages keeps its version numbers.</li>
      <li>
        Fields named <code class="font-mono text-[0.9em]">otp</code> or <code class="font-mono text-[0.9em]">two_factor</code> are hidden, as they are in Sentry. In text that
        only happens when a value clearly follows, as in <code class="font-mono text-[0.9em]">otp=123456</code>.
      </li>
    </ul>
    <div class="mt-4 flex flex-wrap gap-x-5 gap-y-2 text-sm">
      <button type="button" class="min-h-11 rounded-md border border-line px-3 hover:border-dim" @click="copy">{{ copied ? 'Copied' : 'Copy the patch' }}</button>
      <a class="flex min-h-11 items-center" href="https://github.com/RobOHt/betterstack-scrub-studio/blob/main/python/scrub-errors.diff">The patch on GitHub</a>
      <a class="flex min-h-11 items-center" href="https://github.com/RobOHt/betterstack-scrub-studio/blob/main/python/scrub_errors_patched.py">The patched script</a>
    </div>
    <div class="mt-3 overflow-x-auto rounded-md border border-line" tabindex="0" role="region" aria-label="Patch for scrub-errors.py">
      <pre class="w-max min-w-full py-2 font-mono text-[12.5px] leading-relaxed"><span v-for="(line, i) in lines" :key="i" class="block px-3" :class="tone(line)">{{ line || ' ' }}</span></pre>
    </div>
  </section>
</template>
