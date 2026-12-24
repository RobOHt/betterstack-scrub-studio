<script setup lang="ts">
import { onMounted, shallowRef, ref } from 'vue'
import results from '../data/results.json'
import sentry from '../data/sentry-strings.json'
import patchedSource from '../programs/patched.vrl?raw'
import todaySource from '../programs/today.vrl?raw'
import PatchDiff from './components/PatchDiff.vue'
import RealErrors from './components/RealErrors.vue'
import TryEvent from './components/TryEvent.vue'
import { createEngine, type Program } from './lib/engine.ts'

const programs = shallowRef<{ today: Program; patched: Program } | null>(null)
const failed = ref('')
const base = import.meta.env.BASE_URL
const number = (value: number) => value.toLocaleString('en-CA')

onMounted(async () => {
  try {
    const response = await fetch(`${base}engine.wasm`)
    if (!response.ok) throw new Error(`HTTP ${response.status}`)
    const engine = await createEngine(await response.arrayBuffer())
    programs.value = { today: engine.compile(todaySource), patched: engine.compile(patchedSource) }
  } catch (error) {
    failed.value = error instanceof Error ? error.message : String(error)
  }
})
</script>

<template>
  <main class="mx-auto max-w-5xl px-4 pt-10 pb-16 sm:px-6 sm:pt-16">
    <header class="max-w-2xl">
      <h1 class="text-3xl leading-tight font-bold tracking-tight sm:text-4xl">scrub-errors.py, checked against Sentry</h1>
      <p class="mt-5 text-lg">
        Better Stack's
        <a href="https://betterstack.sh/releases/latest/agent-setup/from-error-tracking.md">guide for moving off Sentry</a>
        runs scrub-errors.py so that whatever Sentry was hiding stays hidden. I made small Ruby, Python, Node and Laravel apps fail and sent the same errors
        through Sentry's own scrubber and through the script to see where they disagree.
      </p>
      <p class="mt-3 text-lg">
        The passwords, tokens and headers in them come out the same. The script also rewrites error names and messages, which Sentry leaves alone, and
        it lets one time codes through. A <a href="#patch">small patch</a> fixes both and lets go of nothing the script hides today.
      </p>
    </header>

    <figure class="mt-10">
      <div class="grid gap-4 sm:grid-cols-2">
        <div>
          <p class="mb-2 font-medium">After following the guide</p>
          <img
            :src="`${base}list-today.png`"
            width="440"
            height="534"
            class="w-full rounded-md border border-line"
            alt="Better Stack's error list after the migration guide. One error is named O[Filtered], another says 401 Un[Filtered] server could not verify, another says Un[Filtered] expired."
          />
        </div>
        <div>
          <p class="mb-2 font-medium">With the patch</p>
          <img
            :src="`${base}list-patched.png`"
            width="440"
            height="534"
            class="w-full rounded-md border border-line"
            alt="The same errors with the patched script. They are named OAuth2::Error, 401 Unauthorized and Unauthorized: session expired."
          />
        </div>
      </div>
      <figcaption class="mt-3 max-w-2xl text-sm text-dim">
        Better Stack's own error list for the same seven errors, sent on December 23, 2026 to two apps in my account. The rewrite happens before anything
        is stored, so the original name can't be brought back later.
      </figcaption>
    </figure>

    <p v-if="failed" class="mt-10 text-bad">Better Stack's VRL engine didn't load ({{ failed }}), so the comparisons below stay empty. Reloading the page usually helps.</p>

    <RealErrors class="mt-14" :programs="programs" />
    <TryEvent class="mt-16" :programs="programs" />
    <PatchDiff class="mt-16" />

    <section class="mt-16" aria-labelledby="numbers-title">
      <h2 id="numbers-title">What I checked</h2>
      <div class="mt-4 overflow-x-auto">
        <table class="w-full min-w-[34rem] text-left text-sm">
          <thead class="border-b border-line text-dim">
            <tr>
              <th class="py-2 pr-4 font-normal">Test</th>
              <th class="py-2 pr-4 font-normal">Sentry</th>
              <th class="py-2 pr-4 font-normal">Today</th>
              <th class="py-2 font-normal">Patched</th>
            </tr>
          </thead>
          <tbody class="align-top">
            <tr class="border-b border-line">
              <td class="py-3 pr-4">Method names rewritten, out of {{ number(results.names.laravel12.total) }} in a new Laravel 12 app and its packages</td>
              <td class="py-3 pr-4">{{ sentry.names.laravel12 }}</td>
              <td class="py-3 pr-4 text-bad">{{ results.names.laravel12.today }}</td>
              <td class="py-3">{{ results.names.laravel12.patched }}</td>
            </tr>
            <tr class="border-b border-line">
              <td class="py-3 pr-4">Module names rewritten, out of {{ number(results.names.ruby.total) }} loaded with the oauth2, jwt, faraday, rack and sentry-ruby gems</td>
              <td class="py-3 pr-4">{{ sentry.names.ruby }}</td>
              <td class="py-3 pr-4 text-bad">{{ results.names.ruby.today }}</td>
              <td class="py-3">{{ results.names.ruby.patched }}</td>
            </tr>
            <tr class="border-b border-line">
              <td class="py-3 pr-4">Secrets hidden, out of {{ number(results.spellings.strings) }} strings that spell {{ number(results.spellings.names) }} secret names in every common style</td>
              <td class="py-3 pr-4 text-dim">not run</td>
              <td class="py-3 pr-4">{{ number(results.spellings.today) }}</td>
              <td class="py-3">{{ number(results.spellings.patched) }}, the same ones</td>
            </tr>
            <tr class="border-b border-line">
              <td class="py-3 pr-4">Secrets hidden in {{ results.blind.secrets }} strings from an AI agent that never saw the rules</td>
              <td class="py-3 pr-4">{{ sentry.hidden }}</td>
              <td class="py-3 pr-4">{{ results.blind.today.hidden }}</td>
              <td class="py-3">{{ results.blind.patched.hidden }}</td>
            </tr>
            <tr class="border-b border-line">
              <td class="py-3 pr-4">Harmless strings left alone, out of {{ results.blind.harmless }} from the same agent</td>
              <td class="py-3 pr-4">{{ sentry.intact }}</td>
              <td class="py-3 pr-4">{{ results.blind.today.intact }}</td>
              <td class="py-3">{{ results.blind.patched.intact }}</td>
            </tr>
            <tr class="border-b border-line">
              <td class="py-3 pr-4">Time per error on an M6 Mac mini, native engine, for the large Laravel error and the small Flask one</td>
              <td class="py-3 pr-4 text-dim">not run</td>
              <td class="py-3 pr-4">0.88 and 0.14 ms</td>
              <td class="py-3">0.89 and 0.14 ms</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="mt-4 max-w-2xl">
        All seven errors also went through production, and every value Better Stack stored for them is the value this page computes. For the two rows about
        the agent's strings, Sentry's numbers are for text in extra data, where Sentry blanks the whole string as soon as it sees a word such as password.
        That hides more secrets than the script does and ruins far more text.
      </p>
    </section>

    <section class="mt-14 grid gap-10 md:grid-cols-2" aria-label="Limits and corrections">
      <div>
        <h2>What the patch doesn't fix</h2>
        <ul class="mt-3 list-disc space-y-2 pl-5">
          <li>Names with a single colon still lose their end, such as the module <code class="font-mono text-[0.9em]">jsonwebtoken:verify</code> in Node and the selector <code class="font-mono text-[0.9em]">signInWithEmail:password:completion:</code> on iOS.</li>
          <li>A logged line such as <code class="font-mono text-[0.9em]">InvalidTokenError: Signature has expired</code> still loses its start.</li>
          <li>Sentry leaves tags and source code alone and the script doesn't. That looks like a choice, so I kept it.</li>
        </ul>
      </div>
      <div>
        <h2>What the first version of this page got wrong</h2>
        <p class="mt-3">I put a different version here on December 22, and I never compared it with Sentry. These claims were wrong.</p>
        <ul class="mt-2 list-disc space-y-2 pl-5">
          <li>It called <code class="font-mono text-[0.9em]">session_id</code> cookies and Stripe keys a miss. Sentry's defaults let both through as well.</li>
          <li>It called <code class="font-mono text-[0.9em]">author</code> a false alarm everywhere. Sentry hides it in request bodies and local variables too.</li>
          <li>It said secrets more than six levels deep get through. A <code class="font-mono text-[0.9em]">password</code> field is hidden at any depth.</li>
          <li>It ran an imitation of VRL that I had written in TypeScript, and its 421 line rewrite was 5 to 11 times slower than the script.</li>
        </ul>
      </div>
    </section>

    <footer class="mt-16 border-t border-line pt-5 text-sm text-dim">
      <p>
        Made by Robin Zhong in Waterloo, Ontario. <a href="https://github.com/RobOHt/betterstack-scrub-studio">Code, data and tests</a>. I don't work at Better
        Stack or Sentry.
      </p>
    </footer>
  </main>
</template>
