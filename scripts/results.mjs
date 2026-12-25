// Produces data/results.json, the numbers on the page. Same engine, same programs as the browser.
//   node scripts/results.mjs          write the file
//   node scripts/results.mjs --check  fail if the file is out of date
import { readFileSync, writeFileSync } from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { createEngine } from '../src/lib/engine.ts'

const root = new URL('../', import.meta.url)
const read = (path) => readFileSync(new URL(path, root))
const engine = await createEngine(read('public/engine.wasm'))
const programs = { today: engine.compile(read('programs/today.vrl').toString()), patched: engine.compile(read('programs/patched.vrl').toString()) }

/** Runs many strings through one field, a few hundred per event. */
function each(program, texts, wrap, unwrap, size = 400) {
  const out = []
  for (let i = 0; i < texts.length; i += size) out.push(...unwrap(program.run(wrap(texts.slice(i, i + size)))))
  return out
}
const extra = [(texts) => ({ extra: Object.fromEntries(texts.map((t, i) => [`v${i}`, t])) }), (event) => Object.values(event.extra)]
const frames = (field) => [
  (texts) => ({ exception: { values: [{ type: 'E', stacktrace: { frames: texts.map((t) => ({ [field]: t })) } }] } }),
  (event) => event.exception.values[0].stacktrace.frames.map((f) => f[field]),
]

// 1. Real function and module names. Sentry changes none of these.
const names = {}
for (const [file, field] of [['laravel12', 'function'], ['laravel13', 'function'], ['ruby', 'module']]) {
  const list = gunzipSync(read(`data/names/${file}.txt.gz`)).toString().split('\n').filter(Boolean)
  names[file] = { total: list.length }
  for (const [key, program] of Object.entries(programs)) names[file][key] = each(program, list, ...frames(field)).filter((t, i) => t !== list[i]).length
}

// 2. Strings written by an AI agent that hadn't seen the rules. I changed the patch after scoring the first set.
// The second set was written later and scored once, after the patch was final.
const agent = {}
for (const [set, file] of [['first', 'data/strings-1.json'], ['second', 'data/strings-2.json']]) {
  const cases = JSON.parse(read(file))
  agent[set] = { secrets: cases.filter((c) => c.kind === 'secret').length, harmless: cases.filter((c) => c.kind === 'benign').length }
  for (const [key, program] of Object.entries(programs)) {
    const out = each(program, cases.map((c) => c.text), ...extra)
    agent[set][key] = {
      hidden: cases.filter((c, i) => c.kind === 'secret' && !out[i].includes(c.secret)).length,
      intact: cases.filter((c, i) => c.kind === 'benign' && out[i] === c.text).length,
    }
  }
}

// 3. Every secret name in every common spelling, with every common separator. Does the patch lose anything?
const bases = ['password', 'passwd', 'secret', 'token', 'api_key', 'auth', 'authorization', 'credentials', 'private_key', 'bearer', 'csrf', 'xsrf',
  'sessionid', 'mysql_pwd', 'auth_key', 'auth_code', 'auth_token', 'secret_access_key', 'authentication', 'authenticator', 'authorisation',
  'authentication_string', 'authenticator_code', 'authentication_key', 'auth_header', 'auth_options', 'auth_otp', 'auth_encryption_key']
const spell = (words) => {
  const pascal = words.map((w) => w[0].toUpperCase() + w.slice(1)).join('')
  return [words.join('_'), words.join('-'), pascal[0].toLowerCase() + pascal.slice(1), pascal, words.join('_').toUpperCase(), words.join('')]
}
const spelled = new Set()
for (const before of ['', 'user', 'db', 'client', 'x', 'my'])
  for (const base of bases) for (const after of ['', 'confirmation', 'value', 'hash', 'id', '2']) spell([before, ...base.split('_'), after].filter(Boolean)).forEach((n) => spelled.add(n))
const SECRET = 'hunter7xyz'
const shapes = [(n) => `${n}=${SECRET}`, (n) => `${n}:${SECRET}`, (n) => `${n}: ${SECRET}`, (n) => `${n} = ${SECRET}`, (n) => `${n} : ${SECRET}`, (n) => `${n}=>${SECRET}`,
  (n) => `${n}="${SECRET}"`, (n) => `${n}: "${SECRET}"`, (n) => `${n}: '${SECRET}'`, (n) => `"${n}":"${SECRET}"`, (n) => `{Id:7 ${n}:${SECRET} Plan:pro}`, (n) => `?a=1&${n}=${SECRET}&b=2`, (n) => `${n}: )${SECRET}`, (n) => `${n}:]${SECRET}`]
const texts = [...spelled].flatMap((n) => shapes.map((shape) => shape(n)))
const hidden = Object.fromEntries(Object.entries(programs).map(([key, program]) => [key, each(program, texts, ...extra).map((t) => !t.includes(SECRET))]))
const spellings = {
  names: spelled.size,
  strings: texts.length,
  today: hidden.today.filter(Boolean).length,
  patched: hidden.patched.filter(Boolean).length,
  lost: hidden.today.filter((h, i) => h && !hidden.patched[i]).length,
}

const results = JSON.stringify({ names, agent, spellings }, null, 1) + '\n'
if (process.argv.includes('--check')) {
  if (read('data/results.json').toString() !== results) throw new Error('data/results.json is out of date')
  console.log('data/results.json is up to date')
} else writeFileSync(new URL('data/results.json', root), results)
console.log(results)
