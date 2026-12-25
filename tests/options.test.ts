import { execFileSync } from 'node:child_process'
import { describe, expect, it } from 'vitest'
import type { Json } from '../src/lib/engine.ts'
import { engine, text } from './helpers.ts'

const build = (...options: string[]) =>
  engine.compile(execFileSync('python3', ['python/scrub_errors_patched.py', ...options], { input: text('fixtures/default.vrl'), encoding: 'utf8' }))
const run = (event: Json, ...options: string[]) => build(...options).run(event) as { [key: string]: Json }

describe('every option of the script still works with the patch', () => {
  it('--field', () => {
    expect(run({ extra: { tax_id: '99', note: 'tax_id: 42' } }, '--field', 'tax_id')).toMatchObject({ extra: { tax_id: '[Filtered]', note: '[Filtered]' } })
  })
  it('--safe-field', () => {
    expect(run({ extra: { author: 'Jane', auth: 'x' } }, '--safe-field', 'author')).toMatchObject({ extra: { author: 'Jane', auth: '[Filtered]' } })
  })
  it('--pattern', () => {
    expect(run({ extra: { note: 'order ZX-1234 failed' } }, '--pattern', 'ZX-\\d+')).toMatchObject({ extra: { note: 'order [Filtered] failed' } })
  })
  it('--ip-addresses, without touching four part version numbers', () => {
    const event = { user: { ip_address: '203.0.113.9' }, extra: { from: 'via 203.0.113.9' }, modules: { pillow: '10.0.0.1' } }
    expect(run(event, '--ip-addresses')).toMatchObject({ user: {}, extra: { from: 'via [Filtered]' }, modules: { pillow: '10.0.0.1' } })
  })
  it('--drop', () => {
    expect(build('--drop', 'Division*').run({ exception: { values: [{ type: 'E', value: 'Division by zero' }] } })).toBeNull()
  })
  it('refuses a program that is scrubbed already', () => {
    expect(() => execFileSync('python3', ['python/scrub_errors_patched.py'], { input: text('programs/patched.vrl'), stdio: ['pipe', 'pipe', 'pipe'] })).toThrow(/already has the scrubbing/)
  })
})

describe('odd events', () => {
  const program = build()
  it.each<[string, Json]>([
    ['an empty event', {}],
    ['no exception', { message: 'hello' }],
    ['nulls', { exception: null, modules: null, request: { data: null } }],
    ['an exception without a stack trace', { exception: { values: [{ type: 'Auth::Error', value: null }] } }],
    ['quotes, backslashes and emoji', { extra: { a: 'say "hi" \\ 👋', 'odd"key': 1 } }],
  ])('leaves %s alone', (_, event) => {
    const { _pattern, ...rest } = program.run(event) as { [key: string]: Json }
    expect(rest).toEqual(event)
  })
  it('keeps words that only contain otp', () => {
    const event = { extra: { footprint: 3, hotpath: 'a.rb', note: 'footprint: 3, hotpath=a.rb' }, tags: { spotprice: '12' } }
    expect(program.run(event)).toMatchObject(event)
  })
  it('hides fields at any depth', () => {
    const deep = JSON.parse('{"extra":' + '{"a":'.repeat(12) + '{"password":"x"}' + '}'.repeat(12) + '}')
    expect(JSON.stringify(program.run(deep))).toContain('"password":"[Filtered]"')
  })
})
