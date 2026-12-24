import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createEngine, type Json } from '../src/lib/engine.ts'

// Tests run from the repo's folder.
const at = (path: string) => join(process.cwd(), path)
export const text = (path: string) => readFileSync(at(path), 'utf8')
export const json = <T = Json>(path: string) => JSON.parse(text(path)) as T
export const events = readdirSync(at('data/events')).map((name) => name.replace('.json', ''))
export const engine = await createEngine(readFileSync(at('public/engine.wasm')))
export const today = engine.compile(text('programs/today.vrl'))
export const patched = engine.compile(text('programs/patched.vrl'))

/** The program adds the group ID. Better Stack lists it apart from the stored event. */
export function withoutGroup(event: Json) {
  const { _pattern, ...rest } = event as { [key: string]: Json }
  return { group: _pattern, event: rest }
}
