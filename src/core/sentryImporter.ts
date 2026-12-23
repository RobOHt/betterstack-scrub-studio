import type { ScrubOptions } from './scrubber'

export interface ParsedSentryConfig {
  projectSlug: string | null
  organizationSlug: string | null
  dataScrubber: boolean
  dataScrubberDefaults: boolean
  options: ScrubOptions
  notes: string[]
}

interface RelayPiiRule {
  type?: string
  pattern?: string
  redaction?: { method?: string }
}

interface RelayPiiConfig {
  rules?: Record<string, RelayPiiRule>
  applications?: Record<string, string[]>
}

function asStringArray(val: unknown): string[] {
  if (!Array.isArray(val)) return []
  return val
    .map((v) => (typeof v === 'string' ? v.trim() : ''))
    .filter((v) => v.length > 0)
}

/**
 * Parses Sentry `GET /api/0/projects/<org>/<project>/` JSON into Better Stack Scrub Studio policy options.
 */
export function parseSentryProjectConfig(jsonText: string): ParsedSentryConfig {
  const raw = JSON.parse(jsonText) as Record<string, unknown>
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Expected a JSON object matching Sentry GET /api/0/projects/<org>/<project>/')
  }

  const notes: string[] = []
  const fields = new Set<string>(asStringArray(raw.sensitiveFields))
  const safeFields = new Set<string>(asStringArray(raw.safeFields))
  const patterns = new Set<string>()
  const drops = new Set<string>()

  const dataScrubber = Boolean(raw.dataScrubber ?? true)
  const dataScrubberDefaults = Boolean(raw.dataScrubberDefaults ?? true)
  let ipAddresses = Boolean(raw.scrubIPAddresses ?? false)
  let emails = false

  if (raw.sensitiveFields && fields.size > 0) {
    notes.push(`Imported ${fields.size} sensitiveFields -> --field`)
  }
  if (raw.safeFields && safeFields.size > 0) {
    notes.push(`Imported ${safeFields.size} safeFields -> --safe-field`)
  }
  if (ipAddresses) {
    notes.push('Imported scrubIPAddresses: true -> --ip-addresses')
  }

  // Parse options['filters:error_messages']
  const projOptions = raw.options
  if (projOptions && typeof projOptions === 'object' && !Array.isArray(projOptions)) {
    const optRec = projOptions as Record<string, unknown>
    const errFilters = optRec['filters:error_messages']
    if (typeof errFilters === 'string') {
      for (const line of errFilters.split(/\r?\n/)) {
        const trimmed = line.trim()
        if (trimmed) drops.add(trimmed)
      }
    } else if (Array.isArray(errFilters)) {
      for (const entry of asStringArray(errFilters)) {
        drops.add(entry)
      }
    }
    if (drops.size > 0) {
      notes.push(`Imported ${drops.size} filters:error_messages rule(s) -> --drop`)
    }
  }

  // Parse relayPiiConfig (stringified JSON or object)
  if (raw.relayPiiConfig) {
    let pii: RelayPiiConfig | null = null
    if (typeof raw.relayPiiConfig === 'string') {
      const trimmed = raw.relayPiiConfig.trim()
      if (trimmed) {
        try {
          pii = JSON.parse(trimmed) as RelayPiiConfig
        } catch {
          notes.push('Warning: relayPiiConfig string was not valid JSON; skipped custom Relay rules.')
        }
      }
    } else if (typeof raw.relayPiiConfig === 'object' && !Array.isArray(raw.relayPiiConfig)) {
      pii = raw.relayPiiConfig as RelayPiiConfig
    }

    if (pii) {
      if (pii.rules && typeof pii.rules === 'object') {
        for (const [ruleName, rule] of Object.entries(pii.rules)) {
          if (!rule || typeof rule !== 'object') continue
          if (rule.type === 'pattern' && typeof rule.pattern === 'string' && rule.pattern.trim()) {
            patterns.add(rule.pattern.trim())
            notes.push(`Imported relayPiiConfig regex rule "${ruleName}" -> --pattern`)
          } else if (rule.type === 'email') {
            emails = true
            notes.push(`Imported relayPiiConfig email rule "${ruleName}" -> --emails`)
          } else if (rule.type === 'ip') {
            ipAddresses = true
            notes.push(`Imported relayPiiConfig IP rule "${ruleName}" -> --ip-addresses`)
          }
        }
      }
      if (pii.applications && typeof pii.applications === 'object') {
        for (const [selector, ruleIds] of Object.entries(pii.applications)) {
          if (!Array.isArray(ruleIds)) continue
          for (const id of ruleIds) {
            if (id === '@email' || id === '@email:mask' || id === '@email:remove') {
              emails = true
              notes.push(`Imported relayPiiConfig application ${selector} -> ${id} (--emails)`)
            } else if (id === '@ip' || id === '@ip:remove' || id === '@ip:mask') {
              ipAddresses = true
              notes.push(`Imported relayPiiConfig application ${selector} -> ${id} (--ip-addresses)`)
            }
          }
          // Extract targeted field selector like "$object.customer_ssn" or "extra.tax_id"
          const cleanSel = selector.replace(/^\$[a-z]+\./i, '').trim()
          if (
            cleanSel &&
            cleanSel !== '$freeform' &&
            cleanSel !== '$string' &&
            !cleanSel.startsWith('$') &&
            !cleanSel.includes('*')
          ) {
            const leafField = cleanSel.split('.').pop()
            if (leafField && /^[a-zA-Z0-9_.-]+$/.test(leafField)) {
              const usesReplace = ruleIds.some((r) => r === '@anything' || r === '@anything:remove' || r === '@anything:replace')
              if (usesReplace) {
                fields.add(leafField)
                notes.push(`Imported relayPiiConfig selector "${selector}" -> --field ${leafField}`)
              }
            }
          }
        }
      }
    }
  }

  const org = raw.organization as Record<string, unknown> | undefined
  return {
    projectSlug: typeof raw.slug === 'string' ? raw.slug : null,
    organizationSlug: org && typeof org.slug === 'string' ? org.slug : null,
    dataScrubber,
    dataScrubberDefaults,
    options: {
      fields: Array.from(fields),
      safe_fields: Array.from(safeFields),
      patterns: Array.from(patterns),
      ip_addresses: ipAddresses,
      emails,
      drops: Array.from(drops),
      cloud_secrets: true,
    },
    notes,
  }
}

export const SAMPLE_SENTRY_PROJECT_JSON = JSON.stringify(
  {
    id: '4508192736451001',
    slug: 'checkout-api-prod',
    name: 'Checkout API (Production)',
    organization: {
      slug: 'acme-commerce',
      name: 'Acme Commerce',
    },
    dataScrubber: true,
    dataScrubberDefaults: true,
    scrubIPAddresses: true,
    sensitiveFields: ['tax_id', 'bank_routing_number', 'internal_pin'],
    safeFields: ['author', 'tokenizer', 'oauth_provider', 'request_id'],
    relayPiiConfig: JSON.stringify(
      {
        rules: {
          acme_customer_ref: {
            type: 'pattern',
            pattern: 'ACME-CUST-[0-9]{8}',
            redaction: { method: 'replace', text: '[Filtered]' },
          },
          internal_bearer_header: {
            type: 'pattern',
            pattern: 'X-Acme-Sig:[ ]*[A-Za-z0-9_-]{16,}',
            redaction: { method: 'replace', text: '[Filtered]' },
          },
        },
        applications: {
          $freeform: ['acme_customer_ref', 'internal_bearer_header', '@email:remove'],
          'extra.national_id': ['@anything:replace'],
        },
      },
      null,
      2,
    ),
    options: {
      'filters:error_messages':
        'ResizeObserver loop*\n*Non-Error promise rejection captured*\nChunkLoadError: Loading chunk * failed*',
    },
  },
  null,
  2,
)
