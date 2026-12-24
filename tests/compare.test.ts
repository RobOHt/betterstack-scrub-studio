import { describe, expect, it } from 'vitest'
import { compare, leaves, type Sentry } from '../src/lib/compare.ts'
import { events, json, patched, today } from './helpers.ts'

function rows(name: string) {
  const stored = json(`data/stored/${name}.json`)
  return compare(stored, today.run(stored).event, patched.run(stored).event, json<Sentry>(`data/sentry/${name}.json`))
}
const row = (name: string, label: string) => rows(name).find((r) => r.label === label)!

describe('names and messages', () => {
  it.each([
    ['ruby-oauth2', 'Error name', 'O[Filtered]'],
    ['express-401', 'Error message', 'Un[Filtered] expired'],
    ['laravel12-account', 'Version of theseer/tokenizer', '[Filtered]'],
    ['express-401', 'Version of jsonwebtoken', '[Filtered]'],
  ])('%s, %s', (name, label, now) => {
    const found = row(name, label)
    expect(found.group).toBe('names')
    expect(found.sentry).toMatchObject({ changed: false })
    expect(found.today).toMatchObject({ text: now, changed: true, likeSentry: false })
    expect(found.patched).toMatchObject({ changed: false, likeSentry: true })
  })

  it('shows the CSRF and login checks of a Laravel 12 page', () => {
    const functions = rows('laravel12-account').filter((r) => r.label === 'Function in the stack trace')
    expect(functions.map((r) => r.original.split('\\').pop())).toEqual(['VerifyCsrfToken::handle', 'Authenticate::handle'])
    expect(functions.every((r) => r.today.changed && !r.patched.changed)).toBe(true)
  })
})

describe('values Sentry hides', () => {
  it('hides one time codes only with the patch', () => {
    const found = row('flask-otp', 'Request body, otp')
    expect(found).toMatchObject({ group: 'secrets', original: '123456', sentry: { changed: true }, today: { changed: false }, patched: { text: '[Filtered]' } })
  })
  it('hides them in a body that the SDK sent as text', () => {
    const found = row('express-jwt', 'Request body')
    expect(found.today.text).toContain('"otp":"123456"')
    expect(found.patched.text).not.toContain('123456')
    expect(found.sentry?.text).not.toContain('123456')
  })
  it('never shows a field that Sentry only moved', () => {
    for (const name of events) for (const r of rows(name)) expect(['server_name', 'message', 'Tag environment', 'Tag release']).not.toContain(r.label)
  })
  it('leaves none of the secrets I sent in the request or the local variables', () => {
    const SECRETS = ['hunter2', '123456', '998877', 'not.a.jwt', 'abcdefgh12345678']
    for (const name of events) {
      const { event } = patched.run(json(`data/stored/${name}.json`))
      for (const [path, value] of leaves(event)) {
        if (path[0] !== 'request' && !path.includes('vars')) continue
        for (const secret of SECRETS) expect(String(value), `${name} ${path.join('.')}`).not.toContain(secret)
      }
    }
  })
})
