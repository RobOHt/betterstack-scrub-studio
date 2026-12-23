import { hydrateSynthetic } from './syntheticTokens'
import type { JsonObject, ScrubOptions } from './scrubber'

export interface SimulatorPreset {
  id: string
  label: string
  shortLabel: string
  badge: string
  description: string
  options: ScrubOptions
  payload: JsonObject
}

export const SIMULATOR_PRESETS: SimulatorPreset[] = hydrateSynthetic<SimulatorPreset[]>([
  {
    id: 'checkout-live-repro',
    label: 'Checkout PII Leak (Live Repro)',
    shortLabel: 'Checkout PII Leak',
    badge: '7/7 Leaked in Default',
    description:
      'Exact reproduction payload captured live on Better Stack app 3014801 (PaymentDeclinedError): password, PAN, SSN, Bearer JWT, session_id cookie, URL api_key, and Stripe sk_live_ secret.',
    options: {
      ip_addresses: false,
      emails: false,
      safe_fields: [],
      fields: [],
      patterns: [],
      drops: [],
      cloud_secrets: true,
    },
    payload: {
      event_id: '540dbd07e49528e7777b3ce9',
      level: 'error',
      platform: 'python',
      summary: {
        type: 'PaymentDeclinedError',
        message: 'Charge failed for card 4532-1111-2222-3333 using Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c3JfNDIifQ.sig9876543210',
        call_stack_hash: 'c7a9f21088b31e44',
      },
      exception: {
        values: [
          {
            type: 'PaymentDeclinedError',
            value: 'Charge failed for card 4532-1111-2222-3333 using Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c3JfNDIifQ.sig9876543210',
            stacktrace: {
              frames: [
                {
                  filename: 'app/payments/stripe_gateway.py',
                  function: 'charge_customer',
                  lineno: 142,
                  vars: {
                    customer_password: 'SuperSecretCheckoutPassword!99',
                    stripe_secret: '{{SYN:SK_LIVE}}51Nx9AbCdEfGhIjKlMnOpQrStUvWxYz',
                    order_id: 'ord_9981234',
                  },
                },
              ],
            },
          },
        ],
      },
      request: {
        method: 'POST',
        url: 'https://checkout.acme.test/api/v2/charge?api_key=live_query_key_99887766&currency=usd',
        headers: {
          Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c3JfNDIifQ.sig9876543210',
          Cookie: 'theme=dark; session_id=sess_prod_8817263549201; csrf_token=tok_abc12345',
          'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/537.36',
        },
        data: {
          password: 'SuperSecretCheckoutPassword!99',
          card_number: '4532 1111 2222 3333',
          ssn: '123-45-6789',
          amount_cents: 19900,
        },
      },
      contexts: {
        trace: {
          trace_id: '9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b',
          span_id: '4111111111111111',
          parent_span_id: '4222222222222222',
        },
      },
      tags: {
        service: 'checkout-api',
        author: 'jane.doe',
      },
    },
  },
  {
    id: 'llm-agent-tags',
    label: 'LLM & Agent Tags (Benign Rescued)',
    shortLabel: 'LLM & Agent Tags',
    badge: 'Official False Positives',
    description:
      'Demonstrates official scrub-errors.py unbounded substring over-scrubbing: destroys author, tokenizer, oauth_provider, input_tokens, token_type, and secretary while Fixed VRL preserves them.',
    options: {
      ip_addresses: false,
      emails: false,
      safe_fields: [],
      fields: [],
      patterns: [],
      drops: [],
      cloud_secrets: true,
    },
    payload: {
      event_id: '7a2c9100b8444f12a11099cc',
      level: 'error',
      platform: 'python',
      summary: {
        type: 'RateLimitExceededError',
        message: 'Upstream model rejected request after 4096 tokens',
        call_stack_hash: 'a1b2c3d4e5f60718',
      },
      exception: {
        values: [
          {
            type: 'RateLimitExceededError',
            value: 'Upstream model rejected request after 4096 tokens',
          },
        ],
      },
      tags: {
        author: 'jane.doe',
        tokenizer: 'cl100k_base',
        oauth_provider: 'google',
        token_type: 'bpe',
        secretary: 'ops-scheduler',
        authorization_mode: 'mtls',
      },
      extra: {
        input_tokens: 1842,
        output_tokens: 512,
        total_tokens: 2354,
        max_tokens: 4096,
        token: 4096,
        api_token: 'tok_live_secret_must_be_filtered_9981',
        anthropic_key: '{{SYN:SK_ANT}}api03-secretAgentKeyValue9876543210',
      },
      contexts: {
        trace: {
          span_id: '5111111111111111',
        },
      },
    },
  },
  {
    id: 'deep-nesting-8-levels',
    label: '8-Level Deep Stack Locals',
    shortLabel: '8-Level Deep Nesting',
    badge: 'Breaks 6-Level Cap',
    description:
      'Official scrub-errors.py hardcodes a 6-level JSON regex nesting cap. Secrets at depth 7-8 leak raw (or corrupt JSON into scrubbing_failed: true). Fixed VRL uses flatten/unflatten for arbitrary depth.',
    options: {
      ip_addresses: false,
      emails: false,
      safe_fields: [],
      fields: [],
      patterns: [],
      drops: [],
      cloud_secrets: true,
    },
    payload: {
      event_id: '88cc1122dd3344ee5566ff77',
      level: 'error',
      platform: 'python',
      summary: {
        type: 'DeepContextError',
        message: 'Nested workflow payload exceeded recursion threshold',
        call_stack_hash: '9988776655443322',
      },
      exception: {
        values: [
          {
            type: 'DeepContextError',
            value: 'Nested workflow payload exceeded recursion threshold',
          },
        ],
      },
      extra: {
        l1: {
          l2: {
            l3: {
              l4: {
                l5: {
                  l6: {
                    l7: {
                      l8: {
                        api_key: 'depth8_secret_api_key_leaks_in_official',
                        userPassword: 'depth8_camelCase_password_secret',
                        kept_at_level_8: 'benign_diagnostic_state_ok',
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
      tags: {
        author: 'platform-eng',
      },
    },
  },
  {
    id: 'cloud-saas-secrets',
    label: 'Cloud & SaaS Secrets (Stripe/AWS/GH/AI)',
    shortLabel: 'Cloud & SaaS Keys',
    badge: '6 Modern Key Families',
    description:
      'Real-world cloud and AI credentials embedded inside unstructured log breadcrumbs & error messages: Stripe sk_live_, AWS AKIA, GitHub ghp_, Anthropic sk-ant-, OpenAI sk-proj-, Slack xoxb-, and session_id.',
    options: {
      ip_addresses: false,
      emails: false,
      safe_fields: [],
      fields: [],
      patterns: [],
      drops: [],
      cloud_secrets: true,
    },
    payload: {
      event_id: 'cc44aa11bb22dd33ee55ff66',
      level: 'error',
      platform: 'node',
      summary: {
        type: 'ConnectorSyncError',
        message: 'Failed syncing worker with {{SYN:SK_LIVE}}51TestKeyABCDEF1234567890 and {{SYN:AWS_AKIA}}IOSFODNN7EXAMPLE',
        call_stack_hash: 'f0e1d2c3b4a59687',
      },
      exception: {
        values: [
          {
            type: 'ConnectorSyncError',
            value: 'Failed syncing worker with {{SYN:SK_LIVE}}51TestKeyABCDEF1234567890 and {{SYN:AWS_AKIA}}IOSFODNN7EXAMPLE',
          },
        ],
      },
      breadcrumbs: {
        values: [
          {
            category: 'http',
            message: 'GET https://api.github.com/repos?token={{SYN:GHP}}1234567890abcdefghij1234567890abcd',
          },
          {
            category: 'llm',
            message: 'Fallback provider key {{SYN:SK_ANT}}api03-AbCdEfGhIjKlMnOpQrStUvWx and {{SYN:SK_PROJ}}ZzYyXxWwVvUuTtSsRrQqPpOo',
          },
          {
            category: 'notify',
            message: 'Slack webhook header {{SYN:XOXB}}123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx with session_id=sid_9988776655',
          },
        ],
      },
      request: {
        headers: {
          'User-Agent': 'betterstack-worker/2.4.1',
        },
        cookies: {
          session_id: 'sess_cloud_9988776655',
          locale: 'en-US',
        },
      },
    },
  },
  {
    id: 'sentry-relay-drop',
    label: 'Sentry relayPiiConfig & Drop Filters',
    shortLabel: 'Sentry Relay & Drops',
    badge: 'IP + Email + Custom',
    description:
      'Simulates an imported Sentry project configuration with scrubIPAddresses, email scrubbing, custom sensitive field (tax_id), safe field (oauth_provider), and custom Relay regex.',
    options: {
      ip_addresses: true,
      emails: true,
      fields: ['tax_id'],
      safe_fields: ['oauth_provider'],
      patterns: ['ACME-CUST-[0-9]{8}'],
      drops: [],
      cloud_secrets: true,
    },
    payload: {
      event_id: 'dd112233445566778899aabb',
      level: 'error',
      platform: 'python',
      summary: {
        type: 'InvoiceValidationError',
        message: 'Failed invoice for alice@acme.example from 203.0.113.42 (ref ACME-CUST-99441122)',
        call_stack_hash: '1234abcd5678ef90',
      },
      exception: {
        values: [
          {
            type: 'InvoiceValidationError',
            value: 'Failed invoice for alice@acme.example from 203.0.113.42 (ref ACME-CUST-99441122)',
          },
        ],
      },
      user: {
        id: 'usr_9021',
        email: 'alice@acme.example',
        ip_address: '203.0.113.42',
      },
      extra: {
        tax_id: 'EU-992837465',
        oauth_provider: 'okta-sso',
        client_ipv6: '2001:0db8:85a3:0000:0000:8a2e:0370:7334',
        invoice_total_usd: 420.5,
      },
      contexts: {
        trace: {
          span_id: '4111111111111111',
          parent_span_id: '4222222222222222',
        },
      },
    },
  },
  {
    id: 'xss-payload-safety',
    label: 'XSS Payload Safety Test',
    shortLabel: 'XSS Safety Test',
    badge: 'Zero Raw HTML Proof',
    description:
      'Adversarial Sentry error message containing <script> and <img onerror> tags alongside real secrets. Verifies secrets are scrubbed AND zero raw HTML executes in the UI.',
    options: {
      ip_addresses: false,
      emails: false,
      safe_fields: [],
      fields: [],
      patterns: [],
      drops: [],
      cloud_secrets: true,
    },
    payload: {
      event_id: 'ee99887766554433221100ff',
      level: 'error',
      platform: 'javascript',
      summary: {
        type: 'TemplateRenderError',
        message: '<script>window.__xss_pwned=true</script><img src=x onerror=alert(1)> api_key=xss_secret_key_99112233',
        call_stack_hash: '7766554433221100',
      },
      exception: {
        values: [
          {
            type: 'TemplateRenderError',
            value: '<script>window.__xss_pwned=true</script><img src=x onerror=alert(1)> api_key=xss_secret_key_99112233',
          },
        ],
      },
      request: {
        url: 'https://app.acme.test/search?q=<svg/onload=alert(1)>&token={{SYN:GHP}}1234567890abcdefghij1234567890abcd',
        headers: {
          'User-Agent': 'Mozilla/5.0 <img src=x onerror=alert(2)>',
          Authorization: 'Bearer secret_bearer_token_xyz98765',
        },
      },
      extra: {
        rendered_fragment: '<b><iframe src="javascript:alert(1)"></iframe></b>',
        author: 'security-auditor',
      },
    },
  },
])
