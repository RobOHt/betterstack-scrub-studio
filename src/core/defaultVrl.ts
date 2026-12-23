/**
 * Exact default Better Stack Error Tracking VRL transformation
 * (mirrors fixtures/default-exceptions.vrl).
 */
export const DEFAULT_BETTERSTACK_VRL = `# Exceptions grouping
# -------------------

# Step 1: Normalize the message — strip out IDs and other per-occurrence
#         variable bits so similar errors group together when we have to fall
#         back to message-based grouping (e.g. "User 78901 does not have
#         permission" and "User 15678 does not have permission" end up in the
#         same group).
normalized_message = to_string(.summary.message) ?? ""
normalized_message = replace(normalized_message, r'\\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b', "*")
normalized_message = replace(normalized_message, r'\\b[0-9a-fA-F]{8,}\\b', "*")
normalized_message = replace(normalized_message, r'[\\w.+\\-]+@[\\w.\\-]+\\.[a-zA-Z]{2,}', "*")
normalized_message = replace(normalized_message, r'\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b', "*")
normalized_message = replace(normalized_message, r'\\b\\d{4,}\\b', "*")

# Step 2: We compute a default grouping input.
#         Message events (no error type) group by the normalized message: an SDK can attach a
#         stack trace to a message, and that shared capture-site stack must not collapse distinct
#         messages into one group. Exceptions (type present) group by call stack and error name,
#         with the message only a fallback when the call stack isn't available, so occurrences that
#         differ by message details we don't normalize still group together.
grouping = if !exists(.summary.type) || .summary.type == null {
  normalized_message
} else if exists(.summary.call_stack_hash) && .summary.call_stack_hash != null {
  (to_string(.summary.call_stack_hash) ?? "") + ":" + (to_string(.summary.type) ?? "")
} else {
  to_string(.summary.type) + ":" + normalized_message ?? ""
}

# Step 3: If a custom fingerprint has been supplied it will override the default grouping.
#         The fingerprint can reference the default grouping with {{ default }}.
if is_array(.fingerprint) && length!(.fingerprint) > 0 {
  actual_fingerprint = map_values(array!(.fingerprint)) -> |value| {
      if value == "\\{{ default \\}}" {
          grouping
      } else {
          value
      }
  }
  grouping = join(actual_fingerprint, ":") ?? ""
}

# Step 4: Output the final grouping/pattern value.
._pattern = slice!(sha2(grouping), 0, 24)
.
`
