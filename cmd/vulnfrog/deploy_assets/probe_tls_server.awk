BEGIN { CR = sprintf("%c", 13); BOM = sprintf("%c%c%c", 239, 187, 191); seen_root = 0; seen_doc_start = 0; doc_ended = 0; bad = 0; dec_err = 0; entry_dec_err = 0; entry_has_key = 0; entry_key = ""; entry_rest = ""; in_server = 0; server_child = -1; server_allow_seq = 0; has_server = 0; in_server_tls = 0; stls_indent = -1; stls_child = -1; stls_allow_seq = 0; srv_min = ""; srv_out = ""; in_top_tls = 0; ttls_indent = -1; ttls_child = -1; ttls_allow_seq = 0; top_min = ""; top_out = ""; tls_min_val = ""; tls_out_val = ""; pending_tls_indent = -1 }
{
  line = $0
  if (NR == 1 && index(line, BOM) == 1) line = substr(line, length(BOM) + 1)
  if (length(line) > 0 && substr(line, length(line), 1) == CR) line = substr(line, 1, length(line) - 1)
  if (line ~ /^[[:blank:]]*$/ || line ~ /^[[:blank:]]*#/) next
  if (line ~ /^[[:blank:]]*\t/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
  match(line, /^[[:blank:]]*/)
  indent = RLENGTH
  trimmed = substr(line, indent + 1)
  if (indent == 0 && trimmed ~ /^%/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
  if (doc_ended) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
  if (!seen_root) {
    if (indent == 0 && trimmed ~ /^---([[:blank:]]*(#.*)?)?$/) {
      if (seen_doc_start) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      seen_doc_start = 1
      next
    }
    if (indent == 0 && trimmed ~ /^\.\.\.([[:blank:]]*(#.*)?)?$/) { doc_ended = 1; next }
    if (indent > 0) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    seen_root = 1
  } else {
    if (indent == 0 && trimmed ~ /^---([[:blank:]]*(#.*)?)?$/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    if (indent == 0 && trimmed ~ /^\.\.\.([[:blank:]]*(#.*)?)?$/) { doc_ended = 1; next }
  }
  if (pending_tls_indent >= 0) {
    if (indent > pending_tls_indent) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    pending_tls_indent = -1
  }
  if (indent == 0) {
    in_server = 0; server_child = -1; server_allow_seq = 0
    in_server_tls = 0; stls_indent = -1; stls_child = -1; stls_allow_seq = 0
    in_top_tls = 0; ttls_indent = -1; ttls_child = -1; ttls_allow_seq = 0
    if (trimmed ~ /^[][{}&*!?]/ || trimmed ~ /^---[[:blank:]]+[^[:blank:]#]/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    split_key(trimmed)
    if (entry_has_key && entry_dec_err) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    k = entry_key
    rest = entry_rest
    if (is_merge_key(k)) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    if (k == "server") {
      if (value_is_block(rest)) { in_server = 1; server_child = -1; server_allow_seq = 0 }
      else if (!value_is_null(rest)) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    } else if (k == "tls") {
      if (value_is_block(rest)) { in_top_tls = 1; ttls_indent = 0; ttls_child = -1; ttls_allow_seq = 0 }
      else if (!value_is_null(rest)) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    }
    next
  }
  if (in_top_tls) {
    if (ttls_child < 0) ttls_child = indent
    if (indent == ttls_child) {
      if (trimmed ~ /^[][{}&*!?]/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      if (ttls_allow_seq && trimmed ~ /^-( |[[:blank:]]|$|#)/) next
      split_key(trimmed)
      if (!entry_has_key) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      if (entry_dec_err) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      k = entry_key
      ttls_allow_seq = (value_is_block(entry_rest) && k != "min_version" && k != "outbound_min_version")
      if (value_is_block(entry_rest) && (k == "min_version" || k == "outbound_min_version")) pending_tls_indent = indent
      tls_min_val = ""; tls_out_val = ""
      parse_tls_entry(k, entry_rest, "server.yaml", "--tls-min-version/--tls-outbound-min-version")
      if (tls_min_val != "") top_min = tls_min_val
      if (tls_out_val != "") top_out = tls_out_val
    } else if (indent < ttls_child) {
      in_top_tls = 0
    }
    next
  }
  if (!in_server) next
  if (server_child < 0) {
    if (trimmed ~ /^[][{}&*!?]/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    server_child = indent
    has_server = 1
  }
  if (indent < server_child) { in_server = 0; in_server_tls = 0; server_allow_seq = 0; next }
  if (in_server_tls && indent > stls_indent) {
    if (stls_child < 0) stls_child = indent
    if (indent == stls_child) {
      if (trimmed ~ /^[][{}&*!?]/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      if (stls_allow_seq && trimmed ~ /^-( |[[:blank:]]|$|#)/) next
      split_key(trimmed)
      if (!entry_has_key) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      if (entry_dec_err) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
      k = entry_key
      stls_allow_seq = (value_is_block(entry_rest) && k != "min_version" && k != "outbound_min_version")
      if (value_is_block(entry_rest) && (k == "min_version" || k == "outbound_min_version")) pending_tls_indent = indent
      tls_min_val = ""; tls_out_val = ""
      parse_tls_entry(k, entry_rest, "server.yaml", "--tls-min-version/--tls-outbound-min-version")
      if (tls_min_val != "") srv_min = tls_min_val
      if (tls_out_val != "") srv_out = tls_out_val
    }
    next
  }
  if (in_server_tls) { in_server_tls = 0; stls_allow_seq = 0 }
  if (indent == server_child) {
    if (trimmed ~ /^[][{}&*!?]/) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    if (server_allow_seq && trimmed ~ /^-( |[[:blank:]]|$|#)/) next
    split_key(trimmed)
    if (!entry_has_key) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    if (entry_dec_err) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    k = entry_key
    rest = entry_rest
    server_allow_seq = (value_is_block(rest) && k != "tls")
    if (k == "tls") {
      if (value_is_block(rest)) { in_server_tls = 1; stls_indent = indent; stls_child = -1; stls_allow_seq = 0 }
      else if (!value_is_null(rest)) reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    } else if (is_merge_key(k)) {
      reject_unsupported("server.yaml", "--tls-min-version/--tls-outbound-min-version")
    }
  }
}
END {
  if (bad) exit 1
  if (has_server) {
    if (srv_min != "") printf "VF_SERVER_TLS_MIN=%s\n", srv_min
    if (srv_out != "") printf "VF_SERVER_TLS_OUTBOUND_MIN=%s\n", srv_out
  } else {
    if (top_min != "") printf "VF_SERVER_TLS_MIN=%s\n", top_min
    if (top_out != "") printf "VF_SERVER_TLS_OUTBOUND_MIN=%s\n", top_out
  }
}
