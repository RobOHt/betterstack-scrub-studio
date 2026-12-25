// @vitest-environment jsdom
import { mount } from '@vue/test-utils'
import { expect, it } from 'vitest'
import TryEvent from '../src/components/TryEvent.vue'
import { patched, today } from './helpers.ts'

const mounted = () => mount(TryEvent, { props: { programs: { today, patched } } })

it('starts with an example that shows both problems', () => {
  const text = mounted().text()
  expect(text).toContain('[Filtered]')
  expect(text).toContain('Error name')
  expect(text).toContain('Request body, otp')
})

it.each([
  ['{ "a": ', 'valid JSON'],
  ['[1, 2]', 'An event is a JSON object'],
  ['"text"', 'An event is a JSON object'],
  ['{ "extra": { "page": 2 } }', 'Neither version changes anything'],
])('answers %s', async (input, answer) => {
  const page = mounted()
  await page.find('textarea').setValue(input)
  expect(page.text()).toContain(answer)
})

it('shows pasted HTML as text', async () => {
  const page = mounted()
  await page.find('textarea').setValue(JSON.stringify({ extra: { 'my password': '<img src=x onerror=alert(1)>', '<script>password</script>': 'x' } }))
  expect(page.text()).toContain('<img src=x onerror=alert(1)>')
  expect(page.findAll('img, script')).toHaveLength(0)
})
