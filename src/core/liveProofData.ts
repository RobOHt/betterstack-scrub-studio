import { hydrateSynthetic } from './syntheticTokens'
export interface LiveAssertionRow {
  id: number
  kind: 'scrubbed' | 'preserved'
  field: string
  category: string
  beforeValue: string
  afterValue: string
  status: 'PASS'
}

export interface LiveFinding {
  id: string
  severity: 'High' | 'Medium'
  title: string
  endpoint: string
  summary: string
  evidence: string
}

export interface UnifiedDiffLine {
  type: 'header' | 'hunk' | 'add' | 'remove' | 'context'
  text: string
}

export const LIVE_METADATA = {
  team: 't659595',
  applicationId: '3014801',
  platform: 'Python',
  ingestHost: 's3014801.us-west-2a.betterstackdata.com',
  patchEndpoint: 'PATCH /api/v4/applications/3014801',
  patchStatus: 'HTTP 200 OK',
  beforeEventName: 'PaymentDeclinedError',
  beforeEventId: '540dbd07e49528e7777b3ce9',
  afterEventName: 'FixedVrlVerificationError',
  afterEventId: 'fbaf3ae9f7b44164bae9bd13504650fa',
}

export const BEFORE_LEAKS = hydrateSynthetic([
  {
    field: 'request.data.password',
    sample: 'SuperSecretPassword123!',
    location: 'ClickHouse raw JSON, Request tab',
  },
  {
    field: 'request.data.card_number',
    sample: '4111-1111-1111-1111',
    location: 'ClickHouse raw JSON, Request tab',
  },
  {
    field: 'request.data.ssn',
    sample: '123-45-6789',
    location: 'ClickHouse raw JSON, Request tab',
  },
  {
    field: 'request.headers.Authorization',
    sample: 'Bearer eyJhbGciOiJIUzI1NiJ9.fake_jwt_payload.sig',
    location: 'ClickHouse raw JSON, Request tab',
  },
  {
    field: 'request.headers.Cookie',
    sample: 'session_id=sess_fake_99887766; csrf=abc',
    location: 'ClickHouse raw JSON, Request tab',
  },
  {
    field: 'request.url (query param)',
    sample: 'https://api.example.com/v1/checkout?api_key={{SYN:SK_TEST}}fake999111222&email=alice@example.com',
    location: 'ClickHouse raw JSON, Request tab, Error header link',
  },
  {
    field: 'extra.stripe_secret + message/breadcrumbs',
    sample: '{{SYN:SK_LIVE}}FAKE000111222333444555 · alice.tester@example.com · tok_ff22dd00',
    location: 'ClickHouse raw JSON, AI prompt, AI explanation',
  },
])

export const LIVE_18_ASSERTIONS: LiveAssertionRow[] = hydrateSynthetic([
  {
    id: 1,
    kind: 'scrubbed',
    field: 'request.data.password',
    category: 'Password Key',
    beforeValue: 'SuperSecretPassword123!',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 2,
    kind: 'scrubbed',
    field: 'request.data.card_number',
    category: 'Credit Card PAN',
    beforeValue: '4111-1111-1111-1111',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 3,
    kind: 'scrubbed',
    field: 'request.data.ssn',
    category: 'US SSN',
    beforeValue: '123-45-6789',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 4,
    kind: 'scrubbed',
    field: 'request.headers.Authorization',
    category: 'Bearer JWT',
    beforeValue: 'Bearer eyJhbGciOiJIUzI1NiJ9.fake_jwt_payload.sig',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 5,
    kind: 'scrubbed',
    field: 'request.headers.Cookie (session_id)',
    category: 'Session Cookie',
    beforeValue: 'session_id=sess_fake_99887766; theme=dark',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 6,
    kind: 'scrubbed',
    field: 'extra.stripe_secret + exception.value',
    category: 'Stripe Secret',
    beforeValue: '{{SYN:SK_LIVE}}FAKE000111222333444555 / {{SYN:SK_LIVE}}FAKE998877665544332211',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 7,
    kind: 'scrubbed',
    field: 'extra.aws_key',
    category: 'AWS AKIA Key',
    beforeValue: '{{SYN:AWS_AKIA}}IOSFODNN7EXAMPLE',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 8,
    kind: 'scrubbed',
    field: 'extra.anthropic_key',
    category: 'Anthropic Key',
    beforeValue: '{{SYN:SK_ANT}}api03-FAKE1234567890abcdef',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 9,
    kind: 'scrubbed',
    field: 'exception.values[0].value (GitHub PAT)',
    category: 'GitHub Token',
    beforeValue: '{{SYN:GHP}}FAKE1234567890abcdef1234567890abcd',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 10,
    kind: 'scrubbed',
    field: 'extra.deep.l1.l2.l3.l4.l5.l6.l7.api_key',
    category: 'Depth-8 Key',
    beforeValue: 'deep_level_8_secret_value',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 11,
    kind: 'scrubbed',
    field: 'exception.values[0].stacktrace.frames[0].vars.customer_password',
    category: 'Frame Locals',
    beforeValue: 'FrameVarSecretPassword99!',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 12,
    kind: 'scrubbed',
    field: 'request.url (?api_key=...)',
    category: 'Query Secret',
    beforeValue: 'api_key={{SYN:SK_TEST}}fake999111222',
    afterValue: '[Filtered]',
    status: 'PASS',
  },
  {
    id: 13,
    kind: 'preserved',
    field: 'tags.author + frame.vars.author',
    category: 'Benign Tag',
    beforeValue: 'jane.doe',
    afterValue: 'jane.doe',
    status: 'PASS',
  },
  {
    id: 14,
    kind: 'preserved',
    field: 'tags.tokenizer',
    category: 'Benign LLM Tag',
    beforeValue: 'cl100k_base',
    afterValue: 'cl100k_base',
    status: 'PASS',
  },
  {
    id: 15,
    kind: 'preserved',
    field: 'tags.oauth_provider',
    category: 'Benign Auth Tag',
    beforeValue: 'google',
    afterValue: 'google',
    status: 'PASS',
  },
  {
    id: 16,
    kind: 'preserved',
    field: 'extra.deep.l1...l7.safe_note',
    category: 'Depth-8 Benign',
    beforeValue: 'kept_at_level_8',
    afterValue: 'kept_at_level_8',
    status: 'PASS',
  },
  {
    id: 17,
    kind: 'preserved',
    field: 'contexts.trace.span_id',
    category: 'Trace KEEP',
    beforeValue: '4111111111111111',
    afterValue: '4111111111111111',
    status: 'PASS',
  },
  {
    id: 18,
    kind: 'preserved',
    field: 'request.headers.User-Agent',
    category: 'Browser KEEP',
    beforeValue: 'Mozilla/5.0 BetterStack-Test/1.0',
    afterValue: 'Mozilla/5.0 BetterStack-Test/1.0',
    status: 'PASS',
  },
])

export const BONUS_LIVE_FINDINGS: LiveFinding[] = [
  {
    id: 'clickhouse-join-using-422',
    severity: 'High',
    title: 'POST /api/v3/query returns HTTP 422 on valid ClickHouse JOIN ... USING k, m',
    endpoint: 'POST /api/v3/query',
    summary:
      'During live ClickHouse verification queries, Better Stack’s SQL analyzer rejected valid multi-column ClickHouse JOIN ... USING k, m (unparenthesized list) with HTTP 422, matching upstream BetterStackHQ/clickhouse-analyzer#3.',
    evidence:
      'HTTP 422 Unprocessable Entity — ClickHouse server accepts JOIN ... USING k, m natively, whereas the Better Stack query gateway parser requires parenthesized USING (k, m).',
  },
  {
    id: 'ai-prompt-status-unknown',
    severity: 'Medium',
    title: 'AI prompt tab renders "- **Status:** Unknown" on an active Unresolved error',
    endpoint: 'Error Tracking UI -> AI prompt tab',
    summary:
      'Inspecting the AI prompt generated for PaymentDeclinedError (540dbd07e49528e7777b3ce9) revealed that while the issue header badge correctly displays "Unresolved", the Markdown prompt sent to the LLM emits "- **Status:** Unknown".',
    evidence:
      'Observed directly in team t659595 / app 3014801: Issue status = Unresolved, AI prompt line = "- **Status:** Unknown".',
  },
]

export const UNIFIED_DIFF_LINES: UnifiedDiffLine[] = [
  { type: 'header', text: '--- a/scrub-errors-cc2c08f7474a.py  (official Better Stack script)' },
  { type: 'header', text: '+++ b/python/scrub_errors_fixed.py  (hardened VRL compiler)' },
  { type: 'hunk', text: '@@ -22,18 +22,42 @@ FIELDS, PATTERNS, and Pass 1 structural scrubbing @@' },
  {
    type: 'remove',
    text: '-FIELDS = ["password", "secret", "passwd", "api[-_]?key", "auth", ... "sessionid", ...]',
  },
  {
    type: 'remove',
    text: '-# Unbounded JSON regex capped at 6 nesting levels:',
  },
  {
    type: 'remove',
    text: '-scrubbed = encode_json(.)',
  },
  {
    type: 'remove',
    text: '-scrubbed = replace(scrubbed, r\'"([^"\\\\]*(?i:auth|token|secret)[^"\\\\]*)":...\', ...)',
  },
  {
    type: 'remove',
    text: '-. = object(parse_json(scrubbed) ?? {"scrubbing_failed": true})',
  },
  {
    type: 'add',
    text: '+# Arbitrary-depth segment-bounded flatten/unflatten (zero JSON regex corruption, zero depth cap):',
  },
  {
    type: 'add',
    text: '+__bs_sep = "__BS_SEP__"  # Verified with Better Stack VRL compiler (HTTP 200)',
  },
  {
    type: 'add',
    text: '+__bs_flat = flatten(., __bs_sep)',
  },
  {
    type: 'add',
    text: '+for_each(__bs_flat) -> |flat_key, val| { ... normalize camelCase -> snake_case ... }',
  },
  {
    type: 'add',
    text: '+# Word-bounded key regex preserves author, tokenizer, oauth_provider, input_tokens, secretary',
  },
  {
    type: 'add',
    text: '+# Explicit pass for exception.values[*].stacktrace.frames[*].vars local variables',
  },
  { type: 'hunk', text: '@@ -38,10 +68,21 @@ Pass 2 value redaction detectors @@' },
  {
    type: 'context',
    text: ' # Preserves PAN, Bearer, URL creds, JWT, PEM Private Key, SSN, IBAN',
  },
  {
    type: 'add',
    text: '+# Added session_id / sid / jsessionid / csrf_token / xsrf_token cookie & query detectors',
  },
  {
    type: 'add',
    text: '+# Added modern cloud & AI key detectors: Stripe (sk_live_/rk_), AWS (AKIA/ASIA),',
  },
  {
    type: 'add',
    text: '+#   GitHub (ghp_/github_pat_), Anthropic (sk-ant-), OpenAI (sk-proj-), Slack (xox[baprs]-)',
  },
  {
    type: 'add',
    text: '+# Added optional --emails flag & safe Sentry project JSON importer (relayPiiConfig + filters)',
  },
]
