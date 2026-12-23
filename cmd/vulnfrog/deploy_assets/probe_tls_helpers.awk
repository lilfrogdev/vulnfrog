function trim(s) {
  sub(/^[[:blank:]]+/, "", s)
  sub(/[[:blank:]]+$/, "", s)
  return s
}
function fail(msg) {
  print msg > "/dev/stderr"
  bad = 1
  exit 1
}
function reject_unsupported(label, hint) {
  fail("probe remote " label ": flow-style or unsupported YAML requires python3 with PyYAML (install PyYAML or pass explicit " hint ")")
}
function value_is_block(rest,   s) {
  s = trim(rest)
  return (s == "" || substr(s, 1, 1) == "#")
}
function value_is_null(rest,   s) {
  s = trim(rest)
  if (s == "" || substr(s, 1, 1) == "#") return 0
  sub(/[[:blank:]]+#.*$/, "", s)
  s = tolower(trim(s))
  return (s == "~" || s == "null")
}
function decode_scalar(raw,   s, q, i, n, c, out, rest) {
  s = trim(raw)
  dec_err = 0
  if (s == "") return ""
  q = substr(s, 1, 1)
  if (q == "\"" || q == "'") {
    out = ""
    n = length(s)
    for (i = 2; i <= n; i++) {
      c = substr(s, i, 1)
      if (q == "\"" && c == "\\" && i < n) {
        i++
        c = substr(s, i, 1)
        if (c != "\"" && c != "\\" && c != "/") { dec_err = 1; return "" }
        out = out c
        continue
      }
      if (c == q) {
        if (q == "'" && i < n && substr(s, i + 1, 1) == "'") {
          out = out "'"
          i++
          continue
        }
        rest = substr(s, i + 1)
        sub(/^[[:blank:]]+/, "", rest)
        if (rest != "" && rest !~ /^#/) { dec_err = 1; return "" }
        return out
      }
      out = out c
    }
    dec_err = 1
    return ""
  }
  sub(/[[:blank:]]+#.*$/, "", s)
  s = trim(s)
  if (s ~ /^[!&*|>]/) { dec_err = 1; return "" }
  return s
}
function split_key(line,   n, i, c, q, idx, raw_key) {
  n = length(line)
  q = ""
  idx = 0
  for (i = 1; i <= n; i++) {
    c = substr(line, i, 1)
    if (q != "") {
      if (q == "\"" && c == "\\" && i < n) { i++; continue }
      if (c == q) q = ""
      continue
    }
    if (c == "\"" || c == "'") { q = c; continue }
    if (c == ":" && (i == n || substr(line, i + 1, 1) ~ /[[:blank:]]/)) {
      idx = i
      break
    }
  }
  if (idx <= 0) {
    entry_key = ""
    entry_rest = ""
    entry_has_key = 0
    entry_dec_err = 0
    return ""
  }
  raw_key = trim(substr(line, 1, idx - 1))
  entry_key = decode_scalar(raw_key)
  entry_dec_err = dec_err
  entry_rest = trim(substr(line, idx + 1))
  entry_has_key = (raw_key != "")
  return entry_key
}
function is_merge_key(k) {
  return (k == "<<")
}
function decode_tls_min(raw, label, hint,   s, v) {
  s = trim(raw)
  if (s == "" || substr(s, 1, 1) == "#") return ""
  if (s ~ /^[][{}&*!|>?]/) reject_unsupported(label, hint)
  v = decode_scalar(raw)
  if (dec_err) reject_unsupported(label, hint)
  v = trim(v)
  if (v == "" || tolower(v) == "null" || v == "~") return ""
  if (v == "1.2" || v == "1.3") return v
  return ""
}
function parse_tls_entry(k, rest, label, hint,   v) {
  if (k == "min_version") {
    v = decode_tls_min(rest, label, hint)
    if (v == "1.2" || v == "1.3") tls_min_val = v
  } else if (k == "outbound_min_version") {
    v = decode_tls_min(rest, label, hint)
    if (v == "1.2" || v == "1.3") tls_out_val = v
  } else if (is_merge_key(k)) {
    reject_unsupported(label, hint)
  }
}
function handle_yaml_prologue(indent, trimmed, label, hint) {
  if (doc_ended) reject_unsupported(label, hint)
  if (!seen_root) {
    if (indent == 0 && !seen_doc_start && !seen_yaml_dir && trimmed ~ /^%YAML[[:blank:]]+1\.[12]([[:blank:]]+(#.*)?)?$/) {
      seen_yaml_dir = 1
      return 1
    }
    if (indent == 0 && trimmed ~ /^%/) reject_unsupported(label, hint)
    if (indent == 0 && trimmed ~ /^---([[:blank:]]+(#.*)?)?$/) {
      if (seen_doc_start) reject_unsupported(label, hint)
      seen_doc_start = 1
      return 1
    }
    if (indent == 0 && trimmed ~ /^\.\.\.([[:blank:]]+(#.*)?)?$/) {
      if (seen_yaml_dir && !seen_doc_start) reject_unsupported(label, hint)
      doc_ended = 1
      return 1
    }
    if (indent == 0 && (trimmed ~ /^---/ || trimmed ~ /^\.\.\./)) reject_unsupported(label, hint)
    if (seen_yaml_dir && !seen_doc_start) reject_unsupported(label, hint)
    if (indent > 0) reject_unsupported(label, hint)
    seen_root = 1
    return 0
  }
  if (indent == 0 && trimmed ~ /^%/) reject_unsupported(label, hint)
  if (indent == 0 && trimmed ~ /^---/) reject_unsupported(label, hint)
  if (indent == 0 && trimmed ~ /^\.\.\.([[:blank:]]+(#.*)?)?$/) {
    doc_ended = 1
    return 1
  }
  if (indent == 0 && trimmed ~ /^\.\.\./) reject_unsupported(label, hint)
  return 0
}
