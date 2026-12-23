import { hydrateString } from '../syntheticTokens'
import { describe, expect, it } from 'vitest'
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { mount } from '@vue/test-utils'
import { sha256Hex } from '../sha256'
import {
  canonicalJson,
  canonicalSha256,
  computeBetterStackPattern,
  runDefaultBetterStack,
  runFixedScrubber,
  runOfficialScrubErrors,
  type JsonObject,
} from '../scrubber'
import { compileFixedVrl } from '../vrlCompiler'
import { parseSentryProjectConfig, SAMPLE_SENTRY_PROJECT_JSON } from '../sentryImporter'
import { DEFAULT_BETTERSTACK_VRL } from '../defaultVrl'
import { loadEvalCases, loadParityManifest } from '../evalLoader'
import { runEvalSuite } from '../evalRunner'
import SimulatorView from '../../components/SimulatorView.vue'
import CompilerView from '../../components/CompilerView.vue'
import LiveProofView from '../../components/LiveProofView.vue'
import EvalSuiteView from '../../components/EvalSuiteView.vue'
import App from '../../App.vue'

describe('Pure synchronous SHA-256', () => {
  it('matches Node crypto sha256 across ASCII, empty, long, and UTF-8 strings', () => {
    const samples = [
      '',
      'abc',
      'PaymentDeclinedError:Charge failed for card *',
      'a'.repeat(1024),
      'Unicode café 日本語 🔐 test payload',
    ]
    for (const s of samples) {
      const expected = createHash('sha256').update(s, 'utf8').digest('hex')
      expect(sha256Hex(s)).toBe(expected)
    }
  })
})

describe('Fixed Scrubber Engine (Passes 1-5)', () => {
  it('scrubs depth-8 nested keys and camelCase keys while preserving benign keys', () => {
    const event: JsonObject = {
      tags: {
        author: 'jane.doe',
        tokenizer: 'cl100k_base',
        oauth_provider: 'google',
        secretary: 'ops-bot',
        token_type: 'bpe',
      },
      extra: {
        input_tokens: 1200,
        max_tokens: 4096,
        token: 2048,
        session_token: 'tok_secret_value',
        l1: {
          l2: {
            l3: {
              l4: {
                l5: {
                  l6: {
                    l7: {
                      l8: {
                        api_key: 'deep_secret_key_8',
                        userPassword: 'deep_camel_password',
                        kept_at_level_8: 'still_here',
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
    }

    const out = runFixedScrubber(event)!
    expect(out).not.toBeNull()

    const tags = out.tags as JsonObject
    expect(tags.author).toBe('jane.doe')
    expect(tags.tokenizer).toBe('cl100k_base')
    expect(tags.oauth_provider).toBe('google')
    expect(tags.secretary).toBe('ops-bot')
    expect(tags.token_type).toBe('bpe')

    const extra = out.extra as JsonObject
    expect(extra.input_tokens).toBe(1200)
    expect(extra.max_tokens).toBe(4096)
    expect(extra.token).toBe(2048)
    expect(extra.session_token).toBe('[Filtered]')

    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const l8 = (extra as any).l1.l2.l3.l4.l5.l6.l7.l8
    expect(l8.api_key).toBe('[Filtered]')
    expect(l8.userPassword).toBe('[Filtered]')
    expect(l8.kept_at_level_8).toBe('still_here')
  })

  it('scrubs all 16 core/cloud value patterns, optional IPs, optional emails, and custom patterns', () => {
    const event: JsonObject = {
      summary: {
        type: 'SyncError',
        message: [
          hydrateString('stripe={{SYN:SK_LIVE}}51TestKeyABCDEF1234567890'),
          hydrateString('aws={{SYN:AWS_AKIA}}IOSFODNN7EXAMPLE'),
          hydrateString('gh={{SYN:GHP}}1234567890abcdefghij1234567890abcd'),
          hydrateString('ghpat={{SYN:GH_PAT}}1234567890abcdefghijkl123456'),
          hydrateString('ant={{SYN:SK_ANT}}api03-AbCdEfGhIjKlMnOpQrStUvWx'),
          hydrateString('oai={{SYN:SK_PROJ}}ZzYyXxWwVvUuTtSsRrQqPpOo'),
          hydrateString('slack={{SYN:XOXB}}123456789012-123456789012-AbCdEfGhIj'),
          'jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345',
          'ssn=123-45-6789',
          'iban=DE89370400440532013000',
          'ip=198.51.100.77',
          'email=ops@acme.example',
          'ref=ACME-CUST-12345678',
        ].join(' '),
      },
      request: {
        url: 'https://user:superpass@db.acme.test/v1?api_key=query_secret_99&ok=1',
        headers: {
          Cookie: 'session_id=sid_998877; theme=dark',
          Authorization: 'Bearer my_bearer_token_12345678',
        },
      },
      user: {
        id: 'u1',
        ip_address: '198.51.100.77',
      },
      extra: {
        pem: hydrateString('{{SYN:PEM_BEGIN}}\nMIIEowIBAAKCAQEA\n{{SYN:PEM_END}}'),
      },
    }

    const out = runFixedScrubber(event, {
      ip_addresses: true,
      emails: true,
      patterns: ['ACME-CUST-[0-9]{8}'],
    })!

    const serialized = JSON.stringify(out)
    for (const secret of [
      hydrateString('{{SYN:SK_LIVE}}51TestKeyABCDEF1234567890'),
      hydrateString('{{SYN:AWS_AKIA}}IOSFODNN7EXAMPLE'),
      hydrateString('{{SYN:GHP}}1234567890abcdefghij1234567890abcd'),
      hydrateString('{{SYN:GH_PAT}}1234567890abcdefghijkl123456'),
      hydrateString('{{SYN:SK_ANT}}api03-AbCdEfGhIjKlMnOpQrStUvWx'),
      hydrateString('{{SYN:SK_PROJ}}ZzYyXxWwVvUuTtSsRrQqPpOo'),
      hydrateString('{{SYN:XOXB}}123456789012-123456789012-AbCdEfGhIj'),
      'eyJhbGciOiJIUzI1NiJ9',
      '123-45-6789',
      'DE89370400440532013000',
      '198.51.100.77',
      'ops@acme.example',
      'ACME-CUST-12345678',
      'superpass',
      'query_secret_99',
      'sid_998877',
      'my_bearer_token_12345678',
      'MIIEowIBAAKCAQEA',
    ]) {
      expect(serialized).not.toContain(secret)
    }

    expect((out.user as JsonObject).ip_address).toBeUndefined()
    expect((out.user as JsonObject).id).toBe('u1')
  })

  it('restores KEEP paths (trace span_ids and User-Agent) even when matching PAN or IP rules', () => {
    const event: JsonObject = {
      span: {
        span_id: '4532111122223333',
        parent_span_id: '4532999988887777',
      },
      contexts: {
        trace: {
          span_id: '4111111111111111',
          parent_span_id: '4222222222222222',
        },
      },
      request: {
        headers: {
          'User-Agent': 'Mozilla/5.0 (10.0.0.1) AppleWebKit/537.36',
          'user-agent': 'curl/8.7.1',
        },
      },
    }

    const out = runFixedScrubber(event, { ip_addresses: true })!
    expect((out.span as JsonObject).span_id).toBe('4532111122223333')
    expect((out.span as JsonObject).parent_span_id).toBe('4532999988887777')
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((out.contexts as any).trace.span_id).toBe('4111111111111111')
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((out.contexts as any).trace.parent_span_id).toBe('4222222222222222')
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((out.request as any).headers['User-Agent']).toBe(
      'Mozilla/5.0 (10.0.0.1) AppleWebKit/537.36',
    )
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((out.request as any).headers['user-agent']).toBe('curl/8.7.1')
  })

  it('respects --safe-field, --field, and --drop globs', () => {
    const event: JsonObject = {
      exception: {
        values: [{ type: 'ResizeObserverError', value: 'ResizeObserver loop limit exceeded' }],
      },
      extra: {
        authorization: 'kept-because-safe',
        tax_id: 'secret-tax-99',
      },
    }

    const kept = runFixedScrubber(event, {
      safe_fields: ['authorization'],
      fields: ['tax_id'],
    })!
    expect((kept.extra as JsonObject).authorization).toBe('kept-because-safe')
    expect((kept.extra as JsonObject).tax_id).toBe('[Filtered]')

    const dropped = runFixedScrubber(event, {
      drops: ['ResizeObserver loop*'],
    })
    expect(dropped).toBeNull()
  })

  it('computes exact Better Stack ._pattern grouping hash with normalization and fingerprint override', () => {
    const e1: JsonObject = {
      summary: {
        type: 'PermissionError',
        message: 'User 78901 from 10.0.0.4 (alice@acme.test) failed request 550e8400-e29b-41d4-a716-446655440000',
      },
    }
    const e2: JsonObject = {
      summary: {
        type: 'PermissionError',
        message: 'User 15678 from 10.0.0.9 (bob@acme.test) failed request 11111111-2222-3333-4444-555555555555',
      },
    }
    expect(computeBetterStackPattern(e1)).toBe(computeBetterStackPattern(e2))
    expect(computeBetterStackPattern(e1)).toHaveLength(24)

    const fpEvent: JsonObject = {
      summary: { type: 'DbError', message: 'Timeout', call_stack_hash: 'deadbeef' },
      fingerprint: ['{{ default }}', 'shard-3'],
    }
    const expectedGrouping = 'deadbeef:DbError:shard-3'
    expect(computeBetterStackPattern(fpEvent)).toBe(sha256Hex(expectedGrouping).slice(0, 24))
  })

  it('reproduces official scrub-errors.py false positives and cloud-secret leaks', () => {
    const payload: JsonObject = {
      tags: {
        author: 'jane.doe',
        tokenizer: 'cl100k_base',
        oauth_provider: 'google',
      },
      extra: {
        msg: hydrateString('stripe key {{SYN:SK_LIVE}}51TestKeyABCDEF1234567890 and {{SYN:AWS_AKIA}}IOSFODNN7EXAMPLE'),
      },
    }

    const official = runOfficialScrubErrors(payload)!
    expect((official.tags as JsonObject).author).toBe('[Filtered]')
    expect((official.tags as JsonObject).tokenizer).toBe('[Filtered]')
    expect((official.tags as JsonObject).oauth_provider).toBe('[Filtered]')
    expect((official.extra as JsonObject).msg).toContain(hydrateString('{{SYN:SK_LIVE}}51TestKeyABCDEF1234567890'))
    expect((official.extra as JsonObject).msg).toContain(hydrateString('{{SYN:AWS_AKIA}}IOSFODNN7EXAMPLE'))

    const fixed = runFixedScrubber(payload)!
    expect((fixed.tags as JsonObject).author).toBe('jane.doe')
    expect((fixed.tags as JsonObject).tokenizer).toBe('cl100k_base')
    expect((fixed.tags as JsonObject).oauth_provider).toBe('google')
    expect((fixed.extra as JsonObject).msg).not.toContain(hydrateString('{{SYN:SK_LIVE}}51TestKeyABCDEF1234567890'))
    expect((fixed.extra as JsonObject).msg).not.toContain(hydrateString('{{SYN:AWS_AKIA}}IOSFODNN7EXAMPLE'))
  })

  it('canonicalJson sorts keys recursively for deterministic SHA-256 parity', () => {
    const a: JsonObject = { z: 1, a: { d: 2, b: [3, { y: 1, x: 2 }] } }
    const b: JsonObject = { a: { b: [3, { x: 2, y: 1 }], d: 2 }, z: 1 }
    expect(canonicalJson(a)).toBe('{"a":{"b":[3,{"x":2,"y":1}],"d":2},"z":1}')
    expect(canonicalSha256(a)).toBe(canonicalSha256(b))
    expect(runDefaultBetterStack(a)._pattern).toBe(runDefaultBetterStack(b)._pattern)
  })
})

describe('Sentry Importer & VRL Compiler', () => {
  it('parses Sentry GET /api/0/projects/<org>/<project>/ JSON cleanly', () => {
    const parsed = parseSentryProjectConfig(SAMPLE_SENTRY_PROJECT_JSON)
    expect(parsed.organizationSlug).toBe('acme-commerce')
    expect(parsed.projectSlug).toBe('checkout-api-prod')
    expect(parsed.options.ip_addresses).toBe(true)
    expect(parsed.options.emails).toBe(true)
    expect(parsed.options.fields).toContain('tax_id')
    expect(parsed.options.fields).toContain('national_id')
    expect(parsed.options.safe_fields).toContain('author')
    expect(parsed.options.safe_fields).toContain('tokenizer')
    expect(parsed.options.patterns).toContain('ACME-CUST-[0-9]{8}')
    expect(parsed.options.drops).toContain('ResizeObserver loop*')
  })

  it('compiles Better-Stack-verified VRL with zero forbidden VRL syntax', () => {
    const vrl = compileFixedVrl(DEFAULT_BETTERSTACK_VRL, {
      fields: ['tax_id'],
      safe_fields: ['author'],
      patterns: ['ACME-CUST-[0-9]{8}'],
      ip_addresses: true,
      emails: true,
      drops: ['ResizeObserver loop*'],
    })

    // Must contain verified VRL constructs
    expect(vrl).toContain('__bs_sep = "__BS_SEP__"')
    expect(vrl).toContain('__bs_flat = flatten(., __bs_sep)')
    expect(vrl).toContain('for_each(__bs_flat)')
    expect(vrl).toContain('. = unflatten(__bs_out, __bs_sep)')
    expect(vrl).toContain('frame.vars')
    expect(vrl).toContain('del(.user.ip_address)')
    expect(vrl).toContain('._pattern = slice!(sha2(grouping), 0, 24)')

    // Must NOT contain invalid VRL idioms rejected by Better Stack compiler
    expect(vrl).not.toContain('\\x1f')
    expect(vrl).not.toContain('object!(__bs_flat)')
  })
})

describe('XSS DOM Safety (Zero v-html Guarantee)', () => {
  function collectSourceFiles(dir: string): string[] {
    const out: string[] = []
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (entry.name === '__tests__') continue
        out.push(...collectSourceFiles(full))
      } else if (entry.name.endsWith('.vue') || entry.name.endsWith('.ts')) {
        out.push(full)
      }
    }
    return out
  }

  it('contains zero occurrences of v-html or innerHTML anywhere in src/', () => {
    const srcRoot = resolve(__dirname, '../..')
    const files = collectSourceFiles(srcRoot)
    expect(files.length).toBeGreaterThan(5)
    for (const file of files) {
      const content = readFileSync(file, 'utf8')
      expect(content, `Forbidden v-html found in ${file}`).not.toMatch(/\bv-html\b/)
      expect(content, `Forbidden innerHTML found in ${file}`).not.toMatch(/\binnerHTML\b/)
    }
  })

  it('renders XSS payload safely as inert text in SimulatorView without executing or injecting DOM nodes', async () => {
    const wrapper = mount(SimulatorView)
    const xssBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('XSS Safety Test'))
    expect(xssBtn).toBeDefined()
    await xssBtn!.trigger('click')

    // Zero <script>, <img>, or <iframe> elements injected into rendered component DOM
    expect(wrapper.findAll('script').length).toBe(0)
    expect(wrapper.findAll('img').length).toBe(0)
    expect(wrapper.findAll('iframe').length).toBe(0)

    // Literal text is preserved visibly in text content, while embedded secrets are scrubbed in Fixed output
    const text = wrapper.text()
    expect(text).toContain('<script>window.__xss_pwned=true</script>')
    expect(text).toContain('[Filtered]')
  })
})

describe('Shared 50-Case Eval & Python SHA-256 Parity', () => {
  it('verifies all 50 shared eval cases and 50/50 byte-for-byte Python SHA-256 parity', () => {
    const repoRoot = resolve(__dirname, '../../..')
    const evalPath = join(repoRoot, 'shared', 'eval-cases.json')
    const manifestPath = join(repoRoot, 'shared', 'parity-manifest.json')

    expect(existsSync(evalPath)).toBe(true)
    expect(existsSync(manifestPath)).toBe(true)

    const { cases, source } = loadEvalCases()
    expect(source).toBe('shared')
    expect(cases.length).toBe(50)

    const { manifest, hashesById } = loadParityManifest()
    expect(manifest).not.toBeNull()
    expect(Object.keys(hashesById).length).toBe(50)

    const summary = runEvalSuite(cases, hashesById)
    expect(summary.total).toBe(50)
    expect(summary.fixedPassed).toBe(50)
    expect(summary.officialPassed).toBe(manifest!.official_pass_count)
    expect(summary.parityChecked).toBe(50)

    const mismatches = summary.results
      .filter((r) => r.parityMatches !== true)
      .map((r) => `${r.evalCase.id}: ts=${r.fixed.sha256} py=${r.expectedSha256}`)
    expect(mismatches, `SHA-256 parity mismatches:\n${mismatches.join('\n')}`).toEqual([])
    expect(summary.parityMatched).toBe(50)
  })
})

describe('Vue 3 Views Smoke Tests', () => {
  it('renders App navigation and switches cleanly across all 4 views', async () => {
    const wrapper = mount(App)
    expect(wrapper.text()).toContain('Better Stack Scrub Studio')
    expect(wrapper.text()).toContain('Sentry Payload Presets')

    const navButtons = wrapper.findAll('nav button')
    expect(navButtons.length).toBe(4)

    await navButtons[1].trigger('click')
    expect(wrapper.text()).toContain('Sentry Project Config Importer')
    expect(wrapper.text()).toContain('Compiled Better Stack VRL')

    await navButtons[2].trigger('click')
    expect(wrapper.text()).toContain('Live ClickHouse & AI SRE Reproduction Report')
    expect(wrapper.text()).toContain('18 / 18 PASS')

    await navButtons[3].trigger('click')
    expect(wrapper.text()).toContain('Browser-Native Scrubbing Verification Suite')
    expect(wrapper.text()).toContain('50/50')
  })

  it('imports sample Sentry JSON in CompilerView and updates compiled VRL', async () => {
    const wrapper = mount(CompilerView)
    const sampleBtn = wrapper
      .findAll('button')
      .find((b) => b.text().includes('Load sample Sentry project JSON'))
    expect(sampleBtn).toBeDefined()
    await sampleBtn!.trigger('click')

    expect(wrapper.text()).toContain('Imported: acme-commerce/checkout-api-prod')
    expect(wrapper.text()).toContain('del(.user.ip_address)')
    expect(wrapper.text()).toContain('ACME-CUST-[0-9]{8}')
  })

  it('filters 18/18 assertions in LiveProofView and runs 50-case EvalSuiteView cleanly', async () => {
    const live = mount(LiveProofView)
    expect(live.findAll('tbody tr').length).toBe(18)
    const preservedBtn = live
      .findAll('button')
      .find((b) => b.text().includes('Preserved (6)'))
    expect(preservedBtn).toBeDefined()
    await preservedBtn!.trigger('click')
    expect(live.findAll('tbody tr').length).toBe(6)

    const evalView = mount(EvalSuiteView)
    expect(evalView.text()).toContain('50/50')
    expect(evalView.text()).toContain('Byte-for-byte match')
  })
})
