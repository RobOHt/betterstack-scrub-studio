import type { JsonObject } from './scrubber'

/**
 * Generates the exact Markdown prompt format displayed by Better Stack's Error Tracking
 * "AI prompt" / "AI explanation" panel so teams can inspect what gets sent to LLMs.
 */
export function buildBetterStackAiPrompt(event: JsonObject | null, label: string): string {
  if (!event) {
    return `# Event Dropped\n\nThis error matched a configured \`--drop\` rule and was discarded before ingestion or AI analysis.`
  }

  const summary =
    event.summary && typeof event.summary === 'object' && !Array.isArray(event.summary)
      ? (event.summary as JsonObject)
      : null
  const excValues =
    event.exception &&
    typeof event.exception === 'object' &&
    !Array.isArray(event.exception) &&
    Array.isArray((event.exception as JsonObject).values)
      ? ((event.exception as JsonObject).values as JsonObject[])
      : []

  const firstExc = excValues[0]
  const errType =
    (summary?.type as string | undefined) ??
    (firstExc?.type as string | undefined) ??
    'UnknownError'
  const errMsg =
    (summary?.message as string | undefined) ??
    (firstExc?.value as string | undefined) ??
    '(no message)'
  const pattern = typeof event._pattern === 'string' ? event._pattern : 'n/a'
  const platform = typeof event.platform === 'string' ? event.platform : 'python'

  const lines: string[] = [
    `# Better Stack AI SRE Prompt (${label})`,
    ``,
    `You are diagnosing a production application error captured by Better Stack Error Tracking.`,
    ``,
    `- **Error:** ${errType}: ${errMsg}`,
    `- **Grouping Pattern (\`._pattern\`):** ${pattern}`,
    `- **Platform:** ${platform}`,
    `- **Status:** Unresolved`,
  ]

  if (event.request && typeof event.request === 'object' && !Array.isArray(event.request)) {
    lines.push('', '## Request Context', '```json', JSON.stringify(event.request, null, 2), '```')
  }

  if (event.tags && typeof event.tags === 'object' && !Array.isArray(event.tags)) {
    lines.push('', '## Tags', '```json', JSON.stringify(event.tags, null, 2), '```')
  }

  if (event.extra && typeof event.extra === 'object' && !Array.isArray(event.extra)) {
    lines.push('', '## Extra Context', '```json', JSON.stringify(event.extra, null, 2), '```')
  }

  if (firstExc?.stacktrace) {
    lines.push('', '## Stacktrace & Frame Locals', '```json', JSON.stringify(firstExc.stacktrace, null, 2), '```')
  }

  if (event.breadcrumbs) {
    lines.push('', '## Breadcrumbs', '```json', JSON.stringify(event.breadcrumbs, null, 2), '```')
  }

  return lines.join('\n')
}
