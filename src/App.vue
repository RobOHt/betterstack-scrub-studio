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

const { names, spellings } = results
const { second: agent, first: earlier } = results.agent
const checks = [
  {
    test: `Method names rewritten, out of ${number(names.laravel12.total)} in a new Laravel 12 app and its packages`,
    sentry: sentry.names.laravel12,
    today: names.laravel12.today,
    patched: names.laravel12.patched,
    bad: true,
  },
  {
    test: `Module names rewritten, out of ${number(names.ruby.total)} loaded with the oauth2, jwt, faraday, rack and sentry-ruby gems`,
    sentry: sentry.names.ruby,
    today: names.ruby.today,
    patched: names.ruby.patched,
    bad: true,
  },
  {
    test: `Secrets hidden, out of ${number(spellings.strings)} strings that spell ${number(spellings.names)} secret names in every common style`,
    sentry: 'not run',
    today: number(spellings.today),
    patched: `${number(spellings.patched)}, the same ones`,
  },
  {
    test: `Secrets hidden in ${agent.secrets} strings from an AI agent that never saw the rules`,
    sentry: sentry.second.hidden,
    today: agent.today.hidden,
    patched: agent.patched.hidden,
  },
  { test: `Harmless strings left alone, out of ${agent.harmless} from the same agent`, sentry: sentry.second.intact, today: agent.today.intact, patched: agent.patched.intact },
  {
    test: 'Time on an M6 Mac mini, native engine, for the large Laravel error, and for the same one with Czech comments in the code',
    sentry: 'not run',
    today: '0.86 and 1.41 ms',
    patched: '0.99 and 1.58 ms',
  },
]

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
        it lets one time codes through. With a <a href="#patch">small patch</a> those names and messages stay whole, the codes are hidden, and so is every one of
        the {{ number(spellings.today) }} test secrets that today's script hides.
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
        Better Stack's own error list for the same seven errors, sent to two apps in my account on December 23 and 24, 2026. The rewrite happens before anything
        is stored, so the original name can't be brought back later.
      </figcaption>
    </figure>

    <p v-if="failed" class="mt-10 text-bad">Better Stack's VRL engine didn't load ({{ failed }}), so the comparisons below stay empty. Reloading the page usually helps.</p>

    <RealErrors class="mt-14" :programs="programs" :broken="failed !== ''" />
    <TryEvent class="mt-16" :programs="programs" :broken="failed !== ''" />
    <PatchDiff class="mt-16" />

    <section class="mt-16" aria-labelledby="numbers-title">
      <h2 id="numbers-title">What I checked</h2>
      <div role="table" aria-labelledby="numbers-title" class="mt-4 border-t border-line text-sm">
        <div role="row" class="hidden gap-4 border-b border-line py-2 text-dim md:grid md:grid-cols-[1fr_5rem_9rem_12rem]">
          <span v-for="name in ['Test', 'Sentry', 'Today', 'Patched']" :key="name" role="columnheader">{{ name }}</span>
        </div>
        <div
          v-for="check in checks"
          :key="check.test"
          role="row"
          class="grid grid-cols-3 gap-x-4 border-b border-line py-3 md:grid-cols-[1fr_5rem_9rem_12rem]"
        >
          <span role="cell" class="col-span-3 mb-2 md:col-span-1 md:mb-0">{{ check.test }}</span>
          <span role="cell" :class="check.sentry === 'not run' ? 'text-dim' : ''"><span class="block text-xs text-dim md:hidden">Sentry</span>{{ check.sentry }}</span>
          <span role="cell" :class="check.bad ? 'font-medium text-bad' : ''"><span class="block text-xs text-dim md:hidden">Today</span>{{ check.today }}</span>
          <span role="cell"><span class="block text-xs text-dim md:hidden">Patched</span>{{ check.patched }}</span>
        </div>
      </div>
      <p class="mt-4 max-w-2xl">
        All seven errors also went through production, and every value Better Stack stored for them is the value this page computes.
      </p>
      <p class="mt-3 max-w-2xl">
        The patch was final before I scored the agent's strings, once. An earlier set that I used while changing the patch gave {{ earlier.patched.hidden }} secrets
        hidden and {{ earlier.patched.intact }} harmless strings left alone, against {{ earlier.today.hidden }} and {{ earlier.today.intact }} today. Sentry's numbers are for text in extra data, where it blanks the whole
        string as soon as it sees a word such as password. That hides more secrets than the script does and ruins far more text.
      </p>
    </section>

    <section class="mt-14 grid gap-10 md:grid-cols-2" aria-label="Limits and corrections">
      <div class="min-w-0">
        <h2>What the patch doesn't fix</h2>
        <ul class="mt-3 list-disc space-y-2 pl-5">
          <li>Some ordinary text is still cut. <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">(using password: YES)</code> from MySQL becomes <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">(using [Filtered]</code>, and a logged <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">InvalidTokenError: Signature has expired</code> becomes <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">Invalid[Filtered] has expired</code>.</li>
          <li>Names with a single colon still lose their end, such as the module <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">jsonwebtoken:verify</code> in Node and the selector <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">signInWithEmail:password:completion:</code> on iOS.</li>
          <li>Some names no longer count in text, although today's script hides what follows them. They are words such as author, authority, authorized, authorizer and authenticate, also inside longer names such as <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">authorized_key</code>, and names where a word with an e follows auth, such as <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">authEmail</code>. A value that starts with a colon right after its name, as in <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">password::x</code>, gets through too.</li>
          <li><code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">otp_code</code>, <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">otp_attempt</code> and "OTP code: 482913" get through, as they do today and in Sentry.</li>
          <li>A package version without a dot, such as <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">^5</code> or <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">dev-main</code>, is still replaced when the package has a name such as google-auth.</li>
          <li>Sentry leaves tags and source code alone and the script doesn't. That looks like a choice, so I kept it.</li>
        </ul>
      </div>
      <div class="min-w-0">
        <h2>What earlier versions of this page got wrong</h2>
        <p class="mt-3">The patch I put here on December 23 let some secrets through that the script hides, such as the one in <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">Authentication: Basic YWRt</code>, cut messages such as <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">Invalid OTP: code expired</code>, and was up to seven times slower on text with any accented or special character.</p>
        <p class="mt-3">The version from December 22 was never compared with Sentry, and these claims in it were wrong.</p>
        <ul class="mt-2 list-disc space-y-2 pl-5">
          <li>It called <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">session_id</code> cookies and Stripe keys a miss. Sentry's defaults let both through as well.</li>
          <li>It called <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">author</code> a false alarm everywhere. Sentry hides it in request bodies and local variables too.</li>
          <li>It said secrets more than six levels deep get through. A <code class="font-mono text-[0.9em] [overflow-wrap:anywhere]">password</code> string is hidden at any depth.</li>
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
