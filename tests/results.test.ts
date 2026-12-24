import { execFileSync } from 'node:child_process'
import { expect, it } from 'vitest'
import { json } from './helpers.ts'

interface Results {
  names: Record<string, { total: number; today: number; patched: number }>
  blind: Record<'today' | 'patched', { hidden: number; intact: number }>
  spellings: { today: number; patched: number; lost: number }
}

it('the numbers on the page are the numbers the engine gives', () => {
  expect(() => execFileSync('node', ['scripts/results.mjs', '--check'], { stdio: 'pipe' })).not.toThrow()
})

it('the patch hides everything today’s script hides and rewrites no real name', () => {
  const { names, blind, spellings } = json<Results>('data/results.json')
  expect(spellings.lost).toBe(0)
  expect(blind.patched.hidden).toBeGreaterThanOrEqual(blind.today.hidden)
  for (const list of Object.values(names)) expect(list.patched).toBe(0)
})
