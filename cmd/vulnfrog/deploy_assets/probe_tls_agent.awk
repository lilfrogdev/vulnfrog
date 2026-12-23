BEGIN { CR = sprintf("%c", 13); BOM = sprintf("%c%c%c", 239, 187, 191); seen_root = 0; seen_doc_start = 0; doc_ended = 0; bad = 0; dec_err = 0; entry_dec_err = 0; entry_has_key = 0; entry_key = ""; entry_rest = ""; in_agent = 0; agent_child = -1; agent_allow_seq = 0; has_agent = 0; nested_v = ""; direct_v = ""; pending_tls_indent = -1 }
{
  line = $0
  if (NR == 1 && index(line, BOM) == 1) line = substr(line, length(BOM) + 1)
  if (length(line) > 0 && substr(line, length(line), 1) == CR) line = substr(line, 1, length(line) - 1)
  if (line ~ /^[[:blank:]]*$/ || line ~ /^[[:blank:]]*#/) next
  if (line ~ /^[[:blank:]]*\t/) reject_unsupported("agent.yaml", "--agent-tls-min-version")
  match(line, /^[[:blank:]]*/)
  indent = RLENGTH
  trimmed = substr(line, indent + 1)
  if (indent == 0 && trimmed ~ /^%/) reject_unsupported("agent.yaml", "--agent-tls-min-version")
  if (doc_ended) reject_unsupported("agent.yaml", "--agent-tls-min-version")
  if (!seen_root) {
    if (indent == 0 && trimmed ~ /^---([[:blank:]]*(#.*)?)?$/) {
      if (seen_doc_start) reject_unsupported("agent.yaml", "--agent-tls-min-version")
      seen_doc_start = 1
      next
    }
    if (indent == 0 && trimmed ~ /^\.\.\.([[:blank:]]*(#.*)?)?$/) { doc_ended = 1; next }
    if (indent > 0) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    seen_root = 1
  } else {
    if (indent == 0 && trimmed ~ /^---([[:blank:]]*(#.*)?)?$/) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    if (indent == 0 && trimmed ~ /^\.\.\.([[:blank:]]*(#.*)?)?$/) { doc_ended = 1; next }
  }
  if (pending_tls_indent >= 0) {
    if (indent > pending_tls_indent) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    pending_tls_indent = -1
  }
  if (indent == 0) {
    in_agent = 0; agent_child = -1; agent_allow_seq = 0
    if (trimmed ~ /^[][{}&*!?]/ || trimmed ~ /^---[[:blank:]]+[^[:blank:]#]/) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    split_key(trimmed)
    if (entry_has_key && entry_dec_err) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    k = entry_key
    rest = entry_rest
    if (is_merge_key(k)) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    if (k == "agent") {
      if (value_is_block(rest)) { in_agent = 1; agent_child = -1; agent_allow_seq = 0 }
      else if (!value_is_null(rest)) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    } else if (k == "tls_min_version") {
      if (value_is_block(rest)) pending_tls_indent = 0
      v = decode_tls_min(rest, "agent.yaml", "--agent-tls-min-version")
      if (v == "1.2" || v == "1.3") direct_v = v
    }
    next
  }
  if (!in_agent) next
  if (agent_child < 0) {
    if (trimmed ~ /^[][{}&*!?]/) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    agent_child = indent
    has_agent = 1
  }
  if (indent < agent_child) { in_agent = 0; agent_allow_seq = 0; next }
  if (indent == agent_child) {
    if (trimmed ~ /^[][{}&*!?]/) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    if (agent_allow_seq && trimmed ~ /^-( |[[:blank:]]|$|#)/) next
    split_key(trimmed)
    if (!entry_has_key) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    if (entry_dec_err) reject_unsupported("agent.yaml", "--agent-tls-min-version")
    k = entry_key
    agent_allow_seq = (value_is_block(entry_rest) && k != "tls_min_version")
    if (k == "tls_min_version") {
      if (value_is_block(entry_rest)) pending_tls_indent = indent
      v = decode_tls_min(entry_rest, "agent.yaml", "--agent-tls-min-version")
      if (v == "1.2" || v == "1.3") nested_v = v
    } else if (is_merge_key(k)) {
      reject_unsupported("agent.yaml", "--agent-tls-min-version")
    }
  }
}
END {
  if (bad) exit 1
  if (has_agent) {
    if (nested_v != "") printf "VF_AGENT_TLS_MIN=%s\n", nested_v
  } else {
    if (direct_v != "") printf "VF_AGENT_TLS_MIN=%s\n", direct_v
  }
}
