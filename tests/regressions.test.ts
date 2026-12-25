// Things an earlier version of the patch got wrong. Each was found by a reviewer, not by the tests of that time.
import { execFileSync } from 'node:child_process'
import { describe, expect, it } from 'vitest'
import type { Json } from '../src/lib/engine.ts'
import { engine, json, patched, text, today } from './helpers.ts'

const note = (value: string) => (patched.run({ extra: { note: value } }) as { extra: { note: string } }).extra.note

describe('secrets that got through', () => {
  it.each([
    'upstream refused Authentication: Basic YWRtaW46aHVudGVyMg==',
    'authenticator_code=482913',
    "authentication_string='*94BDCE'",
    'X-Authorisation: hunter7xyz',
    'password: )hunter7xyz',
    '{ClientSecret:hunter7xyz AuthOptions:hunter7xyz}',
    '{"otp":"482913"}',
    'otp=482913&plan=pro',
    '{otp: "482913", plan: "pro"}',
    'two_factor: 482913',
  ])('%s', (value) => {
    expect(note(value)).toContain('[Filtered]')
    expect(note(value)).not.toMatch(/hunter7xyz|482913|94BDCE|YWRtaW46/)
  })
})

describe('messages that were cut', () => {
  it.each([
    'Invalid OTP: code expired',
    'otp-service: connection refused',
    'Your OTP: 3 attempts left',
    '422 {"message":"The otp field is required.","errors":{"otp":["The otp field is required."]}}',
    '{"errors":{"otp":"Invalid or expired code"}}',
    'two_factor=true otp=enabled',
    'AuthenticationError: Incorrect API key provided',
    'AuthorizationException: Access denied',
    'unauthorized: authentication required',
    'Rack::OAuth2::Client::Error',
    'App\\Services\\TokenStore::refresh',
    'AuthService.signIn(email:password:)',
    '-[LoginViewController loginWithUsername:password:]',
  ])('%s', (value) => expect(note(value)).toBe(value))
})

it('tags and settings about two factor login stay', () => {
  const event = { tags: { two_factor: 'enabled', otp: 'sms' }, extra: { otp: ['email', 'sms'], errors: { otp: ['The otp field is required.'] } } }
  expect(patched.run(event)).toMatchObject(event)
})

describe('package versions', () => {
  const modules = (value: Json) => (patched.run({ modules: value }) as { modules: Json }).modules
  it('stay when they are versions', () => {
    const versions = { 'google-auth': '2.63.7', 'laravel/tokens': 'v13.49.0', jsonwebtoken: '^9.0.3', 'auth-local': '1.0.0+no-version-set', tiktoken: '0.14.0-rc.1' }
    expect(modules(versions)).toEqual(versions)
  })
  it('go when a secret sits in their place', () => {
    expect(JSON.stringify(modules({ 'private-lib': 'git+https://x-access-token:ghp_hunter7xyz@github.com/acme/x.git' }))).not.toContain('hunter7xyz')
    expect(JSON.stringify(modules({ payment: { password: 'hunter7xyz' }, auth: 'hunter7xyz' }))).not.toContain('hunter7xyz')
  })
  it.each([null, [], 'text', 3, {}])('survive an odd list, %j', (value) => expect(modules(value as Json)).toEqual(value))
})

it.each(['User-Agent', 'modules', 'headers'])('--field %s does what it does today', (field) => {
  const build = (script: string) => engine.compile(execFileSync('python3', [script, '--field', field], { input: text('fixtures/default.vrl'), encoding: 'utf8' }))
  const event = { request: { headers: { 'User-Agent': 'Mozilla/5.0' } }, modules: { 'acme-auth': '1.2.3' } }
  const expected = build('fixtures/scrub-errors-cc2c08f7474a.py').run(event) as { modules: Json }
  if (field !== 'modules') expected.modules = event.modules
  expect(build('python/scrub_errors_patched.py').run(event)).toEqual(expected)
})

it('text that is not English costs about what it costs today', () => {
  const event = json('data/stored/laravel12-account.json') as { [key: string]: Json }
  event.request = { data: 'Příliš žluťoučký kůň úpěl ďábelské ódy, heslo nebylo zadáno. '.repeat(800) }
  const time = (program: typeof patched) => {
    const runs = Array.from({ length: 9 }, () => {
      const start = performance.now()
      program.run(event)
      return performance.now() - start
    })
    return runs.sort((a, b) => a - b)[4]
  }
  time(patched)
  expect(time(patched) / time(today)).toBeLessThan(2)
})
