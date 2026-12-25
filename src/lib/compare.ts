// Lines up what each scrubber did to every value of one event.
import type { Json } from './engine.ts'

export type Path = string[]
export type Group = 'names' | 'secrets' | 'open'

export interface Cell {
  /** What gets stored, null when the field is gone or emptied. */
  text: string | null
  changed: boolean
  /** Whether it made the same choice as Sentry, hide or keep. Undefined when Sentry's result isn't known. */
  likeSentry?: boolean
}
/** One file of data/sentry: the values Sentry's scrubber changed, and the event it left. */
export interface Sentry {
  changed: { [path: string]: Json }
  event: Json
}
export interface Row {
  label: string
  path: string
  original: string
  count: number
  group: Group
  sentry?: Cell
  today: Cell
  patched: Cell
}

const SOURCE = /\.(pre_context|context_line|post_context)(\.|$)/

export function leaves(value: Json | undefined, path: Path = [], out: Array<[Path, Json]> = []): Array<[Path, Json]> {
  if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) leaves(child, [...path, key], out)
  } else if (value !== undefined) out.push([path, value])
  return out
}

function at(value: Json | undefined, path: Path): Json | undefined {
  let here: Json | undefined = value
  for (const key of path) {
    if (!here || typeof here !== 'object') return here === undefined ? undefined : null
    here = (here as { [key: string]: Json })[key]
  }
  return here
}

const show = (value: Json) => (typeof value === 'string' ? value : JSON.stringify(value))

export function label(path: Path): string {
  const last = path[path.length - 1]
  const frames = path.indexOf('frames')
  if (frames > 0) {
    const vars = path.indexOf('vars')
    if (vars > 0) return `Local variable ${path.slice(vars + 1).join('.')}`
    if (last === 'function' || last === 'raw_function') return 'Function in the stack trace'
    if (last === 'module') return 'Module in the stack trace'
    return 'Line of source code'
  }
  if (path[0] === 'exception') return last === 'type' ? 'Error name' : last === 'value' ? 'Error message' : last
  if (path[0] === 'summary') return last === 'type' ? 'Error name' : last === 'message' ? 'Error message' : last
  if (path[0] === 'modules') return `Version of ${path.slice(1).join('.')}`
  if (path[0] === 'tags') return `Tag ${path.slice(1).join('.')}`
  if (path[0] === 'request' && path[1] === 'data') return path.length > 2 ? `Request body, ${path.slice(2).join('.')}` : 'Request body'
  if (path[0] === 'request' && path[1] === 'headers') return `Header ${path.slice(2).join('.')}`
  if (path[0] === 'request' && path[1] === 'cookies') return `Cookie ${path.slice(2).join('.')}`
  return path.join('.')
}

/** What Sentry's scrubber did to one value, or undefined when Sentry's normalizer had already moved or dropped it. */
function sentryCell(sentry: Sentry, path: Path, original: string): Cell | undefined {
  const dotted = path.join('.')
  if (dotted in sentry.changed) {
    const now = sentry.changed[dotted]
    return { text: now === null ? null : show(now), changed: true }
  }
  // Sentry reads a JSON body that the SDK sent as text, so its fields sit one level deeper.
  const inside = Object.keys(sentry.changed).filter((key) => key.startsWith(`${dotted}.`))
  const now = at(sentry.event, path)
  if (inside.length) return { text: show(now ?? null), changed: true }
  return now === undefined ? undefined : { text: original, changed: false }
}

export function compare(stored: Json, today: Json, patched: Json, sentry?: Sentry): Row[] {
  const rows = new Map<string, Row>()
  for (const [path, value] of leaves(stored)) {
    if (value === null || path[0] === '_pattern') continue
    const dotted = path.join('.')
    // Better Stack copies the error's name and message to summary. One row for each is enough.
    if (path[0] === 'summary' && at(stored, ['exception']) !== undefined) continue
    const original = show(value)
    const cell = (event: Json): Cell => {
      const now = at(event, path)
      return { text: now === undefined || now === null ? null : show(now), changed: now === undefined || now === null || show(now) !== original }
    }
    const cells = { today: cell(today), patched: cell(patched) } as { sentry?: Cell; today: Cell; patched: Cell }
    if (sentry) {
      const seen = sentryCell(sentry, path, original)
      if (seen) {
        cells.sentry = seen
        cells.today.likeSentry = cells.today.changed === seen.changed
        cells.patched.likeSentry = cells.patched.changed === seen.changed
      }
    }
    if (!cells.today.changed && !cells.patched.changed && !cells.sentry?.changed) continue

    let group: Group
    if (cells.sentry?.changed) group = 'secrets'
    else if (cells.patched.changed && (path[0] === 'tags' || SOURCE.test(dotted) || cells.sentry)) group = 'open'
    else if (cells.today.changed && cells.patched.changed) group = 'secrets'
    else if (cells.today.changed) group = 'names'
    else group = 'secrets'

    const text = label(path)
    const key = JSON.stringify([group, text, original, cells])
    const known = rows.get(key)
    if (known) known.count++
    else rows.set(key, { label: text, path: dotted, original, count: 1, group, ...cells })
  }
  const order = ['Error name', 'Error message']
  const rank = (row: Row) => (order.includes(row.label) ? order.indexOf(row.label) : row.label === 'Line of source code' ? 3 : 2)
  return [...rows.values()].sort((a, b) => rank(a) - rank(b))
}
