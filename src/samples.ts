import type { Sentry } from './lib/compare.ts'
import type { Json } from './lib/engine.ts'

const stored = import.meta.glob<{ default: Json }>('../data/stored/*.json')
const sentry = import.meta.glob<{ default: Sentry }>('../data/sentry/*.json')

export interface Sample {
  id: string
  title: string
  from: string
}

export const samples: Sample[] = [
  { id: 'ruby-oauth2', title: 'OAuth2::Error', from: 'Ruby, the oauth2 gem' },
  { id: 'flask-401', title: '401 Unauthorized', from: 'Python, Flask' },
  { id: 'laravel12-account', title: 'Page behind a login', from: 'PHP, Laravel 12' },
  { id: 'flask-otp', title: 'One time code', from: 'Python, Flask' },
  { id: 'express-401', title: 'Session expired', from: 'Node, Express' },
  { id: 'express-jwt', title: 'Invalid JWT', from: 'Node, jsonwebtoken' },
  { id: 'laravel13-checkout', title: 'Plain page', from: 'PHP, Laravel 13' },
]

export async function load(id: string): Promise<{ stored: Json; sentry: Sentry }> {
  const [a, b] = await Promise.all([stored[`../data/stored/${id}.json`](), sentry[`../data/sentry/${id}.json`]()])
  return { stored: a.default, sentry: b.default }
}
