function fail(msg) { print "preserve session_secret: " msg > "/dev/stderr"; bad = 1; exit 1 }
function trim(s) { sub(/^[[:blank:]]+/, "", s); sub(/[[:blank:]]+$/, "", s); return s }
function decode_scalar(raw,   s, q, body, out, i, n, c, e) {
  s = trim(raw)
  if (s == "") fail("empty session_secret")
  if (s ~ /^[|>]/) fail("block scalar session_secret is not supported")
  if (s ~ /^!/) fail("tagged session_secret is not supported")
  if (s ~ /^[&*]/) fail("anchored session_secret is not supported")
  q = substr(s, 1, 1)
  if (q == "'") {
    if (length(s) < 2 || substr(s, length(s), 1) != "'") fail("malformed single-quoted session_secret")
    body = substr(s, 2, length(s) - 2)
    out = ""
    i = 1; n = length(body)
    while (i <= n) {
      c = substr(body, i, 1)
      if (c == "'") {
        if (i < n && substr(body, i + 1, 1) == "'") { out = out "'"; i += 2; continue }
        fail("malformed single-quoted session_secret")
      }
      out = out c
      i++
    }
    return out
  }
  if (q == "\"") {
    if (length(s) < 2 || substr(s, length(s), 1) != "\"") fail("malformed double-quoted session_secret")
    body = substr(s, 2, length(s) - 2)
    out = ""
    i = 1; n = length(body)
    while (i <= n) {
      c = substr(body, i, 1)
      if (c == "\"") fail("malformed double-quoted session_secret")
      if (c == "\\") {
        i++
        if (i > n) fail("malformed escape in session_secret")
        e = substr(body, i, 1)
        if (e == "n" || e == "r" || e == "t" || e == "0") fail("control characters in session_secret")
        if (e == "\\" || e == "\"" || e == "/") out = out e
        else fail("unsupported escape in session_secret")
      } else {
        out = out c
      }
      i++
    }
    return out
  }
  if (index(s, "#") > 0) fail("commented session_secret is not supported")
  if (s ~ /^[-?:,\[\]{}&!|>%@\\]/) fail("unsupported plain session_secret syntax")
  if (tolower(s) == "null" || s == "~") fail("null session_secret is not supported")
  if (s ~ /:[[:blank:]]/ || s ~ /:$/) fail("unsupported plain session_secret syntax")
  return s
}
function single_quote(s,   out, i, n, c) {
  out = "'"
  n = length(s)
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (c == "'") out = out "''"
    else out = out c
  }
  return out "'"
}
function check_secret(s) {
  if (s == "") fail("empty session_secret")
  if (index(s, "\n") > 0 || index(s, "\r") > 0 || index(s, "\t") > 0) fail("control characters in session_secret")
}
