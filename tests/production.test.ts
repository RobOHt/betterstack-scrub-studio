import { describe, expect, it } from 'vitest'
import { events, json, patched, text, today, withoutGroup } from './helpers.ts'

interface Listed {
  group: string
  type: string
  message: string
}
const lists = json<Record<string, Listed[]>>('data/production/error-lists.json')

describe('the engine on the page gives what Better Stack stored', () => {
  for (const name of events) {
    it(`${name} with today's script`, () => {
      const result = withoutGroup(today.run(json(`data/stored/${name}.json`)).event)
      expect(result.event).toEqual(json(`data/production/today/${name}.json`))
      expect(lists.today.map((row) => row.group)).toContain(result.group)
    })
    it(`${name} with the patch`, () => {
      const result = withoutGroup(patched.run(json(`data/stored/${name}.json`)).event)
      expect(result.event).toEqual(json(`data/production/patched/${name}.json`))
      expect(lists.patched.map((row) => row.group)).toContain(result.group)
    })
  }

  it('groups errors as if nothing had been scrubbed, which today it does not', () => {
    const groups = (app: string) => lists[app].map((row) => row.group).sort()
    expect(groups('patched')).toEqual(groups('untouched'))
    expect(groups('today')).not.toEqual(groups('untouched'))
  })

  it('has events with nothing of mine left in them', () => {
    for (const name of events) expect(text(`data/events/${name}.json`)).not.toMatch(/\/Users\/|\/private\/|\.local\b/)
  })
})
