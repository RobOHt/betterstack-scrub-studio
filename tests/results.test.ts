import { execFileSync } from 'node:child_process'
import { expect, it } from 'vitest'
import { json } from './helpers.ts'

interface Results {
  names: Record<string, { total: number; today: number; patched: number }>
  agent: Record<'first' | 'second', Record<'today' | 'patched', { hidden: number; intact: number }>>
  spellings: { today: number; patched: number; lost: number }
}

it('the numbers on the page are the numbers the engine gives', () => {
  expect(() => execFileSync('node', ['scripts/results.mjs', '--check'], { stdio: 'pipe' })).not.toThrow()
})

it('the patch hides everything today’s script hides and rewrites no real name', () => {
  const { names, agent, spellings } = json<Results>('data/results.json')
  expect(spellings.lost).toBe(0)
  for (const set of Object.values(agent)) {
    expect(set.patched.hidden).toBeGreaterThanOrEqual(set.today.hidden)
    expect(set.patched.intact).toBeGreaterThan(set.today.intact)
  }
  for (const list of Object.values(names)) expect(list.patched).toBe(0)
})
