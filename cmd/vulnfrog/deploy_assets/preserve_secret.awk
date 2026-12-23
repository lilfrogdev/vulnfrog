BEGIN {
  BOM = sprintf("%c%c%c", 239, 187, 191)
  bad = 0
  count["orig"] = 0
  count["staged"] = 0
  secret["orig"] = ""
  secret["staged"] = ""
  in_srv["orig"] = 0
  in_srv["staged"] = 0
  child_indent["orig"] = -1
  child_indent["staged"] = -1
  pending["orig"] = 0
  pending["staged"] = 0
  secret_indent["orig"] = 0
  secret_indent["staged"] = 0
  seen = 0
}
FNR == NR {
  line = $0
  if (FNR == 1 && index(line, BOM) == 1) line = substr(line, length(BOM) + 1)
  if (index(line, "\t") > 0) fail("tab in existing server config")
  if (line ~ /^[^[:blank:]#]/) {
    if (pending["orig"]) pending["orig"] = 0
    if (line ~ /^server:[[:blank:]]*$/) { in_srv["orig"] = 1; child_indent["orig"] = -1 } else { in_srv["orig"] = 0 }
    next
  }
  if (!in_srv["orig"]) next
  if (line ~ /^[[:blank:]]*#/ || line ~ /^[[:blank:]]*$/) next
  match(line, /^[[:blank:]]+/)
  indent = RLENGTH
  if (pending["orig"]) {
    if (indent > secret_indent["orig"]) fail("multiline plain session_secret continuation is not supported")
    pending["orig"] = 0
  }
  if (child_indent["orig"] < 0) child_indent["orig"] = indent
  if (indent == child_indent["orig"] && line ~ /^[[:blank:]]+session_secret:/) {
    raw = line
    sub(/^[[:blank:]]+session_secret:[[:blank:]]*/, "", raw)
    count["orig"]++
    secret["orig"] = decode_scalar(raw)
    pending["orig"] = 1
    secret_indent["orig"] = indent
  }
  next
}
{
  line = $0
  if (FNR == 1 && index(line, BOM) == 1) line = substr(line, length(BOM) + 1)
  if (index(line, "\t") > 0) fail("tab in staged server config")
  if (line ~ /^[^[:blank:]#]/) {
    if (pending["staged"]) pending["staged"] = 0
    if (line ~ /^server:[[:blank:]]*$/) { in_srv["staged"] = 1; child_indent["staged"] = -1 } else { in_srv["staged"] = 0 }
    if (mode == "extract") print line
    next
  }
  if (!in_srv["staged"]) { if (mode == "extract") print line; next }
  if (line ~ /^[[:blank:]]*#/ || line ~ /^[[:blank:]]*$/) { if (mode == "extract") print line; next }
  match(line, /^[[:blank:]]+/)
  indent = RLENGTH
  if (mode == "verify" && pending["staged"]) {
    if (indent > secret_indent["staged"]) fail("multiline plain session_secret continuation is not supported")
    pending["staged"] = 0
  }
  if (child_indent["staged"] < 0) child_indent["staged"] = indent
  if (indent == child_indent["staged"] && line ~ /^[[:blank:]]+session_secret:/) {
    count["staged"]++
    if (mode == "verify") {
      raw = line
      sub(/^[[:blank:]]+session_secret:[[:blank:]]*/, "", raw)
      secret["staged"] = decode_scalar(raw)
      pending["staged"] = 1
      secret_indent["staged"] = indent
    } else {
      if (seen == 0) {
        prefix = substr(line, 1, indent)
        print prefix "session_secret: " single_quote(secret["orig"])
      }
      seen++
    }
    next
  }
  if (mode == "extract") print line
}
END {
  if (bad) exit 1
  if (count["orig"] != 1) fail("existing config must contain exactly one session_secret under server:")
  if (mode == "extract") {
    check_secret(secret["orig"])
    if (seen != 1) fail("staged config must contain exactly one session_secret under server:")
  } else {
    if (count["staged"] != 1) fail("staged config must contain exactly one session_secret under server:")
    check_secret(secret["orig"])
    check_secret(secret["staged"])
    if (secret["orig"] != secret["staged"]) fail("rewritten session_secret does not match existing secret")
  }
}
