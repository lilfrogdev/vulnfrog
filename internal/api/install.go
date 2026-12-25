package api

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/config"
)

const defaultAgentDownloadBase = "https://github.com/lilfrogdev/vulnfrog/releases/latest/download"

func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	serverURL := s.effectiveBaseURL(r)

	downloadBase := strings.TrimRight(strings.TrimSpace(s.agentDownloadURL), "/")
	if downloadBase == "" {
		downloadBase = strings.TrimRight(strings.TrimSpace(os.Getenv("VULNFROG_AGENT_DOWNLOAD_URL")), "/")
	}
	if downloadBase == "" {
		downloadBase = defaultAgentDownloadBase
	}

	script := strings.ReplaceAll(installScriptTemplate, "@SERVER_URL@", shellSingleQuote(serverURL))
	script = strings.ReplaceAll(script, "@DOWNLOAD_BASE@", shellSingleQuote(downloadBase))

	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, script)
	}
}

// shellSingleQuote wraps a value in a POSIX shell single-quoted literal.
func shellSingleQuote(value string) string {
	value = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, value)
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

func InstallScriptFlags(spec config.AgentProvisionSpec) ([]string, error) {
	v, err := spec.Validate(config.AgentProvisionValidationOptions{ManagedCursorContainment: true})
	if err != nil {
		return nil, err
	}
	flags := make([]string, 0, 24)
	addQ := func(flag, sep, val string) { flags = append(flags, flag+sep+shellSingleQuote(val)) }
	if v.EnableLogs != nil && *v.EnableLogs {
		flags = append(flags, "--enable-logs")
	}
	if v.EnableEBPF != nil && *v.EnableEBPF {
		flags = append(flags, "--enable-ebpf")
	}
	rv := reflect.ValueOf(v)
	for _, x := range []struct{ field, flag, sep string }{
		{"TLSMinVersion", "--agent-tls-min-version", " "}, {"Interval", "--interval", " "},
		{"InventoryInterval", "--inventory-interval", " "}, {"Heartbeat", "--heartbeat", " "},
		{"LogsInterval", "--logs-interval", " "}, {"LogCursorFile", "--log-cursor", " "},
		{"JournaldFallback", "--journald-fallback", "="}, {"LogMaxBytes", "--log-max-bytes", " "},
		{"LogMaxEvents", "--log-max-events", " "}, {"RuntimeInterval", "--runtime-interval", " "},
		{"UseDefaultTLSPaths", "--use-default-tls-paths", "="}, {"DockerSocket", "--docker-socket", " "},
		{"PodmanSocket", "--podman-socket", " "}, {"RetainProcessArgs", "--retain-process-args", "="},
	} {
		if f := rv.FieldByName(x.field); !f.IsNil() {
			if d, ok := f.Elem().Interface().(time.Duration); ok {
				addQ(x.flag, x.sep, config.FormatSpecDuration(d))
			} else {
				addQ(x.flag, x.sep, fmt.Sprint(f.Elem().Interface()))
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(v.Tags)) {
		if suffix := v.Tags[key]; suffix != "" {
			key += "=" + suffix
		}
		addQ("--tag", " ", key)
	}
	for _, l := range []struct{ field, flag, prefix string }{
		{"FIMPaths", "--fim-path", ""}, {"CanaryPaths", "--canary-path", ""},
		{"AuthLogPaths", "--log-path", "auth="}, {"AuditLogPaths", "--log-path", "audit="},
		{"FirewallLogPaths", "--log-path", "firewall="}, {"TLSPaths", "--tls-paths", ""}, {"TLSEndpoints", "--tls-endpoints", ""},
	} {
		if f := rv.FieldByName(l.field); !f.IsNil() {
			for _, item := range f.Elem().Interface().([]string) {
				addQ(l.flag, " ", l.prefix+item)
			}
		}
	}
	if v.ReplaceConfig {
		flags = append(flags, "--replace-agent-config")
	}
	return flags, nil
}

const installScriptTemplate = `#!/bin/sh
# Vulnfrog one-command agent installer.
set -eu
DEFAULT_SERVER_URL=@SERVER_URL@
DEFAULT_DOWNLOAD_BASE=@DOWNLOAD_BASE@
CONFIG_DIR=/etc/vulnfrog
CONFIG_FILE=/etc/vulnfrog/agent.yaml
STATE_DIR=/var/lib/vulnfrog-agent
TOKEN_FILE=/var/lib/vulnfrog-agent/agent.token
BIN=/usr/local/bin/vulnfrog-agent
UNIT=/etc/systemd/system/vulnfrog-agent.service
DROPIN_DIR=/etc/systemd/system/vulnfrog-agent.service.d
SENSORS_UNIT=/etc/systemd/system/vulnfrog-agent.service.d/sensors.conf
NL=$(printf '\n_')
NL=${NL%_}
CR=$(printf '\r')
TMP_FILE=""
CHECKSUM_TMP=""
BUNDLE_TMP=""
STAGE_BIN=""
TMP_CFG=""
TMP_UNIT=""
TMP_DROPIN=""
HDR_TMP=""
die() {
    printf 'vulnfrog-install: %s\n' "$*" >&2
    exit 1
}
cleanup() {
    for tmp in "$TMP_FILE" "$CHECKSUM_TMP" "$BUNDLE_TMP" "$STAGE_BIN" "$TMP_CFG" "$TMP_UNIT" "$TMP_DROPIN" "$HDR_TMP"; do
        [ -z "$tmp" ] || rm -f "$tmp"
    done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
has_newline() { case "$1" in *"$NL"*|*"$CR"*) return 0 ;; esac; return 1; }
has_unsafe_chars() {
    case "$1" in *" "*|*"	"*|*"$NL"*|*"$CR"*) return 0 ;; esac
    cleaned=$(printf '%s' "$1" | LC_ALL=C tr -d '[:print:]')
    [ -n "$cleaned" ]
}
validate_http_url() {
    label=$1; value=$2; require_https=$3
    [ -n "$value" ] || die "$label must not be empty"
    if has_unsafe_chars "$value"; then die "$label must not contain whitespace or control characters"; fi
    case "$value" in
        https://*) rest=${value#https://} ;;
        http://*)
            if [ "$require_https" -eq 1 ]; then die "$label must use https://"; fi
            rest=${value#http://} ;;
        *) die "$label must use https:// (unsupported scheme)" ;;
    esac
    host=${rest%%/*}; host=${host%%\?*}; host=${host%%#*}
    [ -n "$host" ] || die "$label is missing a host"
    case "$host" in *@*) die "$label is missing a host" ;; esac
}
yaml_quote() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' -e 's/^/"/' -e 's/$/"/'; }
detect_existing_tls_min_version() {
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then
        python3 -c 'import sys,yaml
try:
 d=yaml.safe_load(open(sys.argv[1]))
 if d is None: print("unset"); sys.exit(0)
 if not isinstance(d,dict): sys.exit(1)
 a=d.get("agent"); m=a if isinstance(a,dict) else d
 v=m.get("tls_min_version")
 if v is None: print("unset")
 elif isinstance(v,bool): sys.exit(1)
 elif str(v) in ("1.2","1.3"): print(str(v))
 else: sys.exit(1)
except Exception: sys.exit(1)' "$1"
        return $?
    fi
    awk '
    { sub(/\r$/, ""); buf = buf $0 "\n" }
    function qend(p,    q, c) { q = substr(buf, p, 1); p++; while (p <= n) { c = substr(buf, p, 1); if (c == "\n") return 0; if (q == "\"" && c == "\\") { bad = 1; return 0 } p++; if (c == q) return p } return 0 }
    function indent(p,    k) { while (p > 1 && substr(buf, p - 1, 1) != "\n") p--; k = 0; while (substr(buf, p + k, 1) == " " || substr(buf, p + k, 1) == "\t") k++; return k }
    function ncontent(p,    c) { while (p <= n) { c = substr(buf, p, 1); if (c == " " || c == "\t" || c == "\n" || c == "\r") { p++; continue } if (c == "#") { while (p <= n && substr(buf, p, 1) != "\n") p++; continue } return p } return 0 }
    function record(v, quoted,    nv) { if (!quoted && (v == "" || v == "~" || tolower(v) == "null")) nv = "unset"; else if (v == "1.2" || v == "1.3") nv = v; else { bad = 1; return } if (!found) { found = 1; result = nv } else if (result != nv) bad = 1 }
    function val(p, keypos,    c, e, v, start, ni, t, r) {
        while (p <= n && (substr(buf, p, 1) == " " || substr(buf, p, 1) == "\t")) p++
        c = substr(buf, p, 1)
        if (p > n || c == "\n" || c == "\r" || c == "#") { ni = ncontent(p); if (ni && indent(ni) > indent(keypos)) { p = ni; c = substr(buf, p, 1) } else { record("", 0); return p } }
        if (c == "\"" || c == "\047") { e = qend(p); if (!e) { bad = 1; return p + 1 }; v = substr(buf, p + 1, e - p - 2); r = e; while (r <= n && (substr(buf, r, 1) == " " || substr(buf, r, 1) == "\t")) r++; t = substr(buf, r, 1); if (t != "" && t != "\n" && t != "\r" && t != "," && t != "}" && t != "]" && t != "#") bad = 1; record(v, 1); return e }
        start = p; while (p <= n) { c = substr(buf, p, 1); if (c == " " || c == "\t" || c == "\n" || c == "\r" || c == "," || c == "}" || c == "]" || c == "#") break; p++ }
        v = substr(buf, start, p - start); r = p; while (r <= n && (substr(buf, r, 1) == " " || substr(buf, r, 1) == "\t")) r++; t = substr(buf, r, 1); if (t != "" && t != "\n" && t != "\r" && t != "," && t != "}" && t != "]" && t != "#") bad = 1; if (v ~ /^[&*]/) bad = 1; record(v, 0); return p
    }
    END {
        n = length(buf); i = 1; found = 0; result = ""; bad = 0; marker = 0; seen = 0; sp = 0
        while (i <= n && !bad) {
            c = substr(buf, i, 1); prev = i > 1 ? substr(buf, i - 1, 1) : ""; kl = 0
            if (substr(buf, i, 15) == "tls_min_version") kl = 15
            else if (substr(buf, i, 17) == "\"tls_min_version\"" || substr(buf, i, 17) == "\047tls_min_version\047") kl = 17
            if (kl && prev !~ /[A-Za-z0-9_.-]/) { seen = 1; j = ncontent(i + kl); if (j && substr(buf, j, 1) == ":") { i = val(j + 1, i); continue } }
            if (c == "\"" || c == "\047") { i = qend(i); if (!i) { bad = 1; break } continue }
            if (c == "#") { while (i <= n && substr(buf, i, 1) != "\n") i++; continue }
            if (c == "{") stk[++sp] = "}"; else if (c == "[") stk[++sp] = "]"; else if (c == "}" || c == "]") { if (sp < 1 || stk[sp--] != c) bad = 1 }
            if (substr(buf, i, 2) == "<<") marker = 1
            if ((c == "&" || c == "*") && (prev == "" || prev ~ /[ \t\n\r,\[{:]/) && substr(buf, i + 1, 1) ~ /[A-Za-z0-9_]/) marker = 1
            i++
        }
        if (bad || sp != 0 || (found && marker) || (seen && result != "1.2" && result != "1.3")) exit 1
        print (found ? result : "unset")
    }' "$1"
}
validate_abs_path() {
    label=$1; value=$2; allow_glob=${3:-0}
    [ -n "$value" ] || die "$label must not be empty"
    if has_unsafe_chars "$value"; then die "$label must not contain whitespace or control characters"; fi
    case "$value" in *\\*) die "$label must not contain backslashes" ;; /*) ;; *) die "$label must be an absolute path" ;; esac
    case "/$value/" in */../*) die "$label must not contain '..' segments" ;; esac
    [ "$value" != "/" ] || die "$label must not be /"
    if [ "$allow_glob" -ne 1 ]; then case "$value" in *\**|*\?*|*\[*) die "$label must not contain globs" ;; esac; fi
}
normalize_posix_path() { printf '%s' "$1" | awk '{ n = split($0, p, "/"); out = ""; for (i = 1; i <= n; i++) if (p[i] != "" && p[i] != ".") out = out "/" p[i]; print (out == "" ? "/" : out) }'; }
detect_existing_sensors() {
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then
        python3 -c 'import sys,yaml
try:
 d=yaml.safe_load(open(sys.argv[1]))
 if d is None: d={}
 if not isinstance(d,dict): sys.exit(1)
 a=d.get("agent"); m=a if isinstance(a,dict) else d
 e=m.get("ebpf_enabled") is True; l=m.get("logs_enabled") is True
 r=m.get("runtime"); g=m.get("logs")
 if isinstance(r,dict) and r.get("enabled") is not None: e=r.get("enabled") is True
 if isinstance(g,dict) and g.get("enabled") is not None: l=g.get("enabled") is True
 print("ebpf=%d logs=%d" % (int(e),int(l)))
except Exception: sys.exit(1)' "$1"
        return $?
    fi
    awk '
    { sub(/\r$/, ""); buf = buf $0 "\n" }
    function bv(v, q,    l) { if (q) return -1; l = tolower(v); return l == "true" ? 1 : (l == "false" ? 0 : -1) }
    function ws(p, nl,    c) { while (p <= N) { c = substr(buf, p, 1); if (c == " " || c == "\t" || (nl && (c == "\n" || c == "\r"))) { p++; continue } if (nl && c == "#") { while (p <= N && substr(buf, p, 1) != "\n") p++; continue } break } return p }
    function qe(p, q, ek,    c) { p++; while (p <= N) { c = substr(buf, p, 1); if (c == "\n") { bad = 1; return 0 } if (q == "\"" && c == "\\") { if (ek) { bad = 1; return 0 }; p += 2; continue } if (c == q) return p + 1; p++ } bad = 1; return 0 }
    function rd(p, ik,    c, st, e) { c = substr(buf, p, 1); rq = 0; if (c == "\"" || c == "\047") { rq = 1; e = qe(p, c, ik); if (!e) return N + 1; rv = substr(buf, p + 1, e - p - 2); return e } st = p; while (p <= N) { c = substr(buf, p, 1); if (ik ? (c ~ /[: \t\n\r,{}\[\]#]/) : (c ~ /[ \t\n\r,#}\]]/)) break; p++ } rv = substr(buf, st, p - st); return p }
    function child(ctx, k) { if (ctx == "root" && k == "agent") { seen_agent = 1; return "agent" } if ((ctx == "root" || ctx == "agent") && (k == "runtime" || k == "logs")) return ctx "." k; return "other" }
    function rec(ctx, k, v, q,    b) { if (!q && v ~ /^[&*]/) { bad = 1; return }; b = bv(v, q); if (b >= 0) { S[ctx ":" k] = 1; V[ctx ":" k] = b } }
    function skipseq(p,    d, c, e) { d = 1; p++; while (p <= N && d > 0 && !bad) { c = substr(buf, p, 1); if (c == "\"" || c == "\047") { e = qe(p, c, 0); if (!e) return N + 1; p = e; continue } if (c == "#") { while (p <= N && substr(buf, p, 1) != "\n") p++; continue } if (c == "[") d++; else if (c == "]") d--; else if (c == "{") { p = fm(p, "other"); continue } p++ } if (d != 0) bad = 1; return p }
    function fm(p, ctx,    c, k, q, v) { p++; while (p <= N && !bad) { p = ws(p, 1); if (p > N) { bad = 1; return p } c = substr(buf, p, 1); if (c == "}") return p + 1; if (c == ",") { p++; continue } if (c == "{") { p = fm(p, "other"); continue } if (c == "[") { p = skipseq(p); continue } p = rd(p, 1); k = rv; if (!rq && k == "<<") { bad = 1; return p } p = ws(p, 1); if (substr(buf, p, 1) != ":") { while (p <= N && substr(buf, p, 1) !~ /[,}]/) p++; continue } p = ws(p + 1, 1); c = substr(buf, p, 1); if (c == "," || c == "}") continue; if (c == "{") { p = fm(p, child(ctx, k)); continue } if (c == "[") { p = skipseq(p); continue } p = rd(p, 0); q = rq; v = rv; rec(ctx, k, v, q) } if (p > N) bad = 1; return p }
    function eol(p) { while (p <= N && substr(buf, p, 1) != "\n") p++; return p + 1 }
    function skipblk(p, base,    ls, ind) { while (p <= N) { ls = p; ind = 0; while (p <= N && (substr(buf, p, 1) == " " || substr(buf, p, 1) == "\t")) { ind++; p++ } if (p > N) break; if (substr(buf, p, 1) == "\n") { p++; continue } if (ind <= base) return ls; p = eol(p) } return p }
    END { N = length(buf); p = 1; bd = 1; bi[1] = -1; bs[1] = "root"
      while (p <= N && !bad) { ind = 0; while (p <= N && (substr(buf, p, 1) == " " || substr(buf, p, 1) == "\t")) { ind++; p++ }; if (p > N) break; c = substr(buf, p, 1); if (c == "\n" || c == "#") { p = eol(p); continue }; while (bd > 1 && ind <= bi[bd]) bd--; ctx = bs[bd]; while (c == "-" && (p == N || substr(buf, p + 1, 1) ~ /[ \t\n\r]/)) { bd++; bi[bd] = ind; bs[bd] = "other"; ctx = "other"; ind++; p++; while (p <= N && (substr(buf, p, 1) == " " || substr(buf, p, 1) == "\t")) { ind++; p++ }; c = substr(buf, p, 1) }; if (p > N || c == "\n" || c == "#") { p = eol(p); continue }; if (c == "|" || c == ">") { p = skipblk(eol(p), bi[bd]); continue }; if (c == "}" || c == "]") { bad = 1; break }; if (c == "{") { p = fm(p, ctx); p = eol(p); continue }; if (c == "[") { p = skipseq(p); p = eol(p); continue }; p = rd(p, 1); k = rv; if (!rq && k == "<<") { bad = 1; break }; p = ws(p, 0); if (substr(buf, p, 1) != ":") { p = eol(p); continue }; p = ws(p + 1, 0); c = substr(buf, p, 1); if (c == "\n" || c == "#" || c == "") { bd++; bi[bd] = ind; bs[bd] = child(ctx, k); p = eol(p); continue }; if (c == "|" || c == ">") { p = skipblk(eol(p), ind); continue }; if (c == "{") { p = fm(p, child(ctx, k)); p = eol(p); continue }; if (c == "[") { p = skipseq(p); p = eol(p); continue }; p = rd(p, 0); rec(ctx, k, rv, rq); p = eol(p) }
      if (bad) exit 1; base = seen_agent ? "agent" : "root"; e = S[base ".runtime:enabled"] ? V[base ".runtime:enabled"] : V[base ":ebpf_enabled"]; l = S[base ".logs:enabled"] ? V[base ".logs:enabled"] : V[base ":logs_enabled"]; printf "ebpf=%d logs=%d\n", (e ? 1 : 0), (l ? 1 : 0) }' "$1"
}
parse_duration_ns() {
    label=$1; value=$2
    [ -n "$value" ] || die "$label must not be empty"
    case "$value" in *" "*|*"	"*|*"$NL"*|*"$CR"*) die "$label must not contain whitespace or control characters" ;; esac
    printf '%s' "$value" | awk '
    function mulstr(digits, unit,    n, p, st, ch, carry, v, q, out, j) { sub(/^0+/, "", digits); if (digits == "") return "0"; n = length(digits); rc = 0; carry = 0; for (p = n; p > 0; p -= 3) { st = p - 2; if (st < 1) st = 1; ch = substr(digits, st, p - st + 1) + 0; v = ch * unit + carry; q = int(v / 1000); R[++rc] = v - q * 1000; carry = q } while (carry > 0) { q = int(carry / 1000); R[++rc] = carry - q * 1000; carry = q } out = R[rc] ""; for (j = rc - 1; j >= 1; j--) out = out sprintf("%03d", R[j]); return out }
    function addstr(str,    n, p, st, ch, k, carry, v, q) { sub(/^0+/, "", str); if (str == "") return; n = length(str); k = 0; carry = 0; for (p = n; p > 0; p -= 3) { st = p - 2; if (st < 1) st = 1; ch = substr(str, st, p - st + 1) + 0; k++; v = A[k] + ch + carry; q = int(v / 1000); A[k] = v - q * 1000; carry = q } while (carry > 0) { k++; v = A[k] + carry; q = int(v / 1000); A[k] = v - q * 1000; carry = q } if (k > alen) alen = k }
    { s = $0; sub(/^\+/, "", s); if (s == "") exit 1; alen = 0
      while (s != "") { if (!match(s, /^([0-9]+(\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h)/)) exit 1; tok = substr(s, 1, RLENGTH); s = substr(s, RLENGTH + 1); if (!match(tok, /(ns|us|µs|μs|ms|s|m|h)$/)) exit 1; u = substr(tok, RSTART, RLENGTH); num = substr(tok, 1, RSTART - 1); if (u == "ns") unit = 1; else if (u == "us" || u == "µs" || u == "μs") unit = 1000; else if (u == "ms") unit = 1000000; else if (u == "s") unit = 1000000000; else if (u == "m") unit = 60000000000; else if (u == "h") unit = 3600000000000; else exit 1; dot = index(num, "."); if (dot) { whole = substr(num, 1, dot - 1); frac = substr(num, dot + 1) } else { whole = num; frac = "" }; addstr(mulstr(whole, unit)); if (frac != "") { fs = mulstr(frac, unit); sc = length(frac); if (length(fs) > sc) addstr(substr(fs, 1, length(fs) - sc)) } }
      while (alen > 0 && A[alen] == 0) alen--; if (alen == 0) exit 1
      out = ""; for (j = alen; j >= 1; j--) out = (j == alen) ? (A[j] "") : (out sprintf("%03d", A[j]))
      if (length(out) > 19 || (length(out) == 19 && ("a" out) > ("a" "9223372036854775807"))) exit 1
      print out }
    ' || die "$label must be a positive Go duration (e.g. 5m, 60s, 500ms)"
}
validate_tls_endpoint() {
    label=$1; value=$2
    [ -n "$value" ] || die "$label must not be empty"
    if has_unsafe_chars "$value"; then die "$label must not contain whitespace or control characters"; fi
    err=$(printf '%s' "$value" | awk '
    { v = $0; hasport = 0
      if (substr(v, 1, 1) == "[") {
        cl = index(v, "]"); if (!cl) { print "has an invalid IPv6 literal"; exit 1 }
        host = substr(v, 2, cl - 2); rest = substr(v, cl + 1)
        if (rest != "") { if (substr(rest, 1, 1) != ":") { print "has an invalid IPv6 literal"; exit 1 }; port = substr(rest, 2); hasport = 1 }
        if (index(host, ":") == 0 || !is_ipv6(host)) { print "has an invalid IPv6 literal"; exit 1 }
      } else {
        if (index(v, "[") > 0 || index(v, "]") > 0) { print "has an invalid host"; exit 1 }
        if (index(v, ":") > 0) { if (split(v, parts, ":") > 2) { print "has an invalid IPv6 literal or unexpected \047:\047"; exit 1 }; host = parts[1]; port = parts[2]; hasport = 1 } else host = v
        if (host == "") { print "is missing a host"; exit 1 }
      }
      if (hasport && (port !~ /^[0-9]+$/ || port + 0 < 1 || port + 0 > 65535)) { print "port must be an integer between 1 and 65535"; exit 1 }
    }
    function hexgroup(g) { return length(g) >= 1 && length(g) <= 4 && g ~ /^[0-9A-Fa-f]+$/ }
    function is_ipv6(h,    p, i, ip, oct, j, dbl, left, right, nl, nr, groups, k) {
        if (index(h, ".") > 0) {
            p = 0; for (i = 1; i <= length(h); i++) if (substr(h, i, 1) == ":") p = i
            if (!p) return 0
            ip = substr(h, p + 1); if (split(ip, oct, ".") != 4) return 0
            for (j = 1; j <= 4; j++) if (oct[j] !~ /^[0-9]+$/ || length(oct[j]) > 3 || oct[j] + 0 > 255) return 0
            h = substr(h, 1, p) "0:0"
        }
        dbl = index(h, "::"); if (dbl > 0 && index(substr(h, dbl + 2), "::") > 0) return 0
        if (dbl > 0) {
            left = substr(h, 1, dbl - 1); right = substr(h, dbl + 2); nl = 0; nr = 0
            if (left != "") { nl = split(left, groups, ":"); for (k = 1; k <= nl; k++) if (!hexgroup(groups[k])) return 0 }
            if (right != "") { nr = split(right, groups, ":"); for (k = 1; k <= nr; k++) if (!hexgroup(groups[k])) return 0 }
            return (nl + nr) < 8
        }
        nl = split(h, groups, ":"); if (nl != 8) return 0
        for (k = 1; k <= nl; k++) if (!hexgroup(groups[k])) return 0
        return 1
    }' 2>&1) || die "$label ${err:-is invalid}"
    [ -z "$err" ] || die "$label $err"
}
validate_log_cursor() {
    __lc_state=$(normalize_posix_path "$STATE_DIR"); __lc_token=$(normalize_posix_path "$TOKEN_FILE")
    case "$1" in "$__lc_state"/*) ;; *) die "--log-cursor must be inside $STATE_DIR" ;; esac
    [ "$1" != "$__lc_token" ] || die "--log-cursor must not be the agent token path"
    [ "$1" != "${__lc_token}.pending" ] || die "--log-cursor must not be the pending token path"
}
emit_yaml() { if [ -n "$2" ]; then printf '%s %s\n' "$1" "$(yaml_quote "$2")"; fi; }
emit_raw() { if [ -n "$2" ]; then printf '%s %s\n' "$1" "$2"; fi; }
emit_block() { if [ -n "$2" ]; then printf '%s\n%s' "$1" "$2"; fi; }
wget_supports_safe_redirects() {
    wget_help=$(wget --help 2>&1 || true)
    case "$wget_help" in *--https-only*) ;; *) return 1 ;; esac
    case "$wget_help" in *--max-redirect*) return 0 ;; esac
    return 1
}
normalize_url_path() {
    printf '%s' "$1" | awk '
    function normalize(path,    n, i, parts, out_n, out, seg, res, leading) {
        leading = (substr(path, 1, 1) == "/")
        n = split(path, parts, "/"); out_n = 0
        for (i = 1; i <= n; i++) {
            seg = parts[i]
            if (i == 1 && seg == "" && leading) continue
            if (seg == ".") { if (i == n) out[++out_n] = ""; continue }
            if (seg == "..") { if (out_n > 0) out_n--; if (i == n) out[++out_n] = ""; continue }
            out[++out_n] = seg
        }
        res = ""
        for (i = 1; i <= out_n; i++) { if (i > 1) res = res "/"; res = res out[i] }
        if (leading) res = "/" res
        if (res == "") res = leading ? "/" : "."
        return res
    }
    {
        s = $0; f = ""; fi = index(s, "#")
        if (fi > 0) { f = substr(s, fi); s = substr(s, 1, fi - 1) }
        q = ""; qi = index(s, "?")
        if (qi > 0) { q = substr(s, qi); s = substr(s, 1, qi - 1) }
        print normalize(s) q f
    }'
}
resolve_redirect_url() {
    __rr_cur=$1; __rr_loc=$2; __rr_allow_http=$3
    if has_unsafe_chars "$__rr_loc"; then die "refusing unsafe redirect target: $__rr_loc"; fi
    [ -n "$__rr_loc" ] || die "refusing empty redirect target"
    __rr_cur_scheme=https
    case "$__rr_cur" in http://*) __rr_cur_scheme=http ;; esac
    if [ "$__rr_cur_scheme" = "http" ] && [ "$__rr_allow_http" -ne 1 ]; then die "refusing plaintext http download: $__rr_cur"; fi
    __rr_nofrag=${__rr_cur%%#*}; __rr_noquery=${__rr_nofrag%%\?*}; __rr_rest=${__rr_noquery#*://}
    __rr_auth=${__rr_rest%%/*}; __rr_origin="${__rr_cur_scheme}://${__rr_auth}"
    if [ "$__rr_noquery" = "$__rr_origin" ]; then __rr_cur_path="/"; else __rr_cur_path="/${__rr_rest#*/}"; fi
    __rr_cur_dir_path=${__rr_cur_path%/*}/
    case "$__rr_loc" in
        https://?*) __rr_next=$__rr_loc ;;
        http://?*)
            if [ "$__rr_cur_scheme" = "https" ] || [ "$__rr_allow_http" -ne 1 ]; then die "refusing protocol-downgrading redirect to $__rr_loc"; fi
            __rr_next=$__rr_loc ;;
        //?*) __rr_next="${__rr_cur_scheme}:${__rr_loc}" ;;
        /*) __rr_next="${__rr_origin}${__rr_loc}" ;;
        \?*) __rr_next="${__rr_noquery}${__rr_loc}" ;;
        \#*) die "refusing fragment-only redirect target: $__rr_loc" ;;
        *)
            __rr_prefix=${__rr_loc%%/*}; __rr_prefix=${__rr_prefix%%\?*}; __rr_prefix=${__rr_prefix%%#*}
            case "$__rr_prefix" in *:*) die "refusing redirect to unsupported scheme: $__rr_loc" ;; esac
            __rr_next="${__rr_origin}${__rr_cur_dir_path}${__rr_loc}" ;;
    esac
    __rr_scheme=${__rr_next%%://*}; __rr_tail_rest=${__rr_next#*://}
    __rr_authority=${__rr_tail_rest%%/*}; __rr_authority=${__rr_authority%%\?*}; __rr_authority=${__rr_authority%%\#*}
    __rr_path_tail=${__rr_tail_rest#"$__rr_authority"}
    case "$__rr_path_tail" in
        /*) __rr_normalized=$(normalize_url_path "$__rr_path_tail"); __rr_next="${__rr_scheme}://${__rr_authority}${__rr_normalized}" ;;
    esac
    case "$__rr_next" in
        https://*) validate_http_url "redirect target" "$__rr_next" 1 ;;
        http://*)
            if [ "$__rr_cur_scheme" = "https" ] || [ "$__rr_allow_http" -ne 1 ]; then die "refusing protocol-downgrading redirect to $__rr_loc"; fi
            validate_http_url "redirect target" "$__rr_next" 0 ;;
        *) die "refusing redirect to unsupported scheme: $__rr_loc" ;;
    esac
    RESOLVED_URL=$__rr_next
}
redirect_status_and_location() {
    status=$(awk 'tolower($1) ~ /^http\// { code=$2 } END { print code }' "$HDR_TMP" | tr -d '\r')
    loc=$(awk '
        tolower($0) ~ /^[[:space:]]*location:/ {
            line=$0
            sub(/^[[:space:]]*[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[[:space:]]*/, "", line)
            sub(/\r$/, "", line)
            print line
            exit
        }' "$HDR_TMP")
}
curl_pinned_http_download() {
    url=$1; dest=$2; cur_url=$url; hops=0
    while [ "$hops" -le 10 ]; do
        case "$cur_url" in
            https://*)
                curl -fsSL --proto '=https' --proto-redir '=https' -o "$dest" -- "$cur_url" 2>/dev/null
                return $? ;;
        esac
        HDR_TMP=$(mktemp)
        if ! curl -fsS --proto '=http' --max-redirs 0 -D "$HDR_TMP" -o "$dest" -- "$cur_url" 2>/dev/null; then
            rm -f "$HDR_TMP"; HDR_TMP=""; return 1
        fi
        redirect_status_and_location
        rm -f "$HDR_TMP"; HDR_TMP=""
        case "$status" in
            2??) return 0 ;;
            301|302|303|307|308) ;;
            *) return 1 ;;
        esac
        [ -n "$loc" ] || return 1
        : > "$dest"
        resolve_redirect_url "$cur_url" "$loc" 1
        hops=$((hops + 1))
        [ "$hops" -le 10 ] || die "too many redirects while downloading $url"
        cur_url=$RESOLVED_URL
    done
    return 1
}
wget_download() {
    url=$1; dest=$2; allow_http=$3; cur_url=$url; hops=0
    while [ "$hops" -le 10 ]; do
        cur_scheme=https
        case "$cur_url" in http://*) cur_scheme=http ;; esac
        HDR_TMP=$(mktemp)
        if [ "$cur_scheme" = "https" ]; then
            if wget -q --https-only --max-redirect=0 -S -O "$dest" -- "$cur_url" 2>"$HDR_TMP"; then
                rm -f "$HDR_TMP"; HDR_TMP=""; return 0
            fi
        elif wget -q --max-redirect=0 -S -O "$dest" -- "$cur_url" 2>"$HDR_TMP"; then
            rm -f "$HDR_TMP"; HDR_TMP=""; return 0
        fi
        redirect_status_and_location
        rm -f "$HDR_TMP"; HDR_TMP=""
        case "$status" in
            301|302|303|307|308) ;;
            *) return 1 ;;
        esac
        [ -n "$loc" ] || return 1
        resolve_redirect_url "$cur_url" "$loc" "$allow_http"
        next_url=$RESOLVED_URL
        hops=$((hops + 1))
        [ "$hops" -le 10 ] || die "too many redirects while downloading $url"
        cur_url=$next_url
    done
    return 1
}
download() { url=$1; dest=$2; allow_http=${3:-0}; try_download "$url" "$dest" "$allow_http" || die "unable to download $url"; }
try_download() {
    url=$1
    dest=$2
    allow_http=${3:-0}
    if has_unsafe_chars "$url"; then
        die "download URL contains unsafe characters"
    fi
    case "$url" in
        https://*) use_http=0 ;;
        http://*)
            if [ "$allow_http" -ne 1 ]; then
                die "refusing plaintext http download: $url"
            fi
            use_http=1
            ;;
        *) die "unsupported download URL scheme: $url" ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        if [ "$use_http" -eq 1 ]; then
            curl_pinned_http_download "$url" "$dest"
        else
            curl -fsSL --proto '=https' --proto-redir '=https' -o "$dest" -- "$url" 2>/dev/null
        fi
    elif command -v wget >/dev/null 2>&1; then
        if ! wget_supports_safe_redirects; then
            die "installed wget cannot enforce safe redirect limits (missing --https-only/--max-redirect); install curl or GNU wget"
        fi
        wget_download "$url" "$dest" "$use_http"
    else
        die "curl or wget is required to download the agent"
    fi
}
sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
    else die "sha256sum or shasum is required to verify the agent download"; fi
}
verify_digest() {
    file=$1; expected=$(printf '%s' "$2" | tr 'A-F' 'a-f'); actual=$(sha256_file "$file" | tr 'A-F' 'a-f')
    [ "$actual" = "$expected" ] || die "checksum mismatch for vulnfrog-agent-linux-${ARCH}: expected $expected got $actual"
}
sigstore_url() {
    case "$1" in
        *\?*) printf '%s.sigstore.json?%s' "${1%%\?*}" "${1#*\?}" ;;
        *) printf '%s.sigstore.json' "$1" ;;
    esac
}
read_checksums() {
    checksums_url=$1
    verify=$VERIFY_SIGNATURE
    case "$checksums_url" in
        https://github.com/lilfrogdev/vulnfrog/releases/*)
            if command -v cosign >/dev/null 2>&1; then verify=1; fi
            ;;
    esac
    if [ "$verify" -eq 1 ]; then
        if [ -z "$BUNDLE_TMP" ]; then BUNDLE_TMP=$(mktemp); fi
        download "$(sigstore_url "$checksums_url")" "$BUNDLE_TMP"
        cosign verify-blob --bundle "$BUNDLE_TMP" \
            --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' "$CHECKSUM_TMP" || die "signature verification failed"
    fi
    EXPECTED=$(awk -v f="vulnfrog-agent-linux-${ARCH}" '$2 == f || $2 == ("*" f) {print tolower($1); exit}' "$CHECKSUM_TMP")
    if [ -z "$EXPECTED" ]; then
        if [ "${2:-}" = probe ]; then return 0; fi
        die "no checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url"
    fi
    case "$EXPECTED" in
        *[!0-9a-f]*) die "malformed checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url" ;;
    esac
    [ "${#EXPECTED}" -eq 64 ] || die "malformed checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url"
    if [ "$EXPECTED" = "$INSTALLED_SHA" ]; then NEED_INSTALL=0; fi
}
reconcile() {
    if cmp -s "$1" "$2"; then chmod "$3" "$2"; return; fi
    chmod "$3" "$1"; mv -f "$1" "$2"; CHANGED=1
}
usage() {
    cat <<'EOF'
Vulnfrog agent installer
Usage:
  curl -fsSL --proto '=https' --proto-redir '=https' <server>/install.sh | sudo sh -s -- --pair
  curl -fsSL --proto '=https' --proto-redir '=https' <server>/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh
  curl -fsSL --proto '=https' --proto-redir '=https' <server>/install.sh -o /tmp/install.sh && printf '%s\n' "$TOKEN" | sudo sh /tmp/install.sh --enroll-stdin && rm -f /tmp/install.sh
Modes:
  --pair                      Zero-secret pairing: runs "vulnfrog-agent pair" and
                              waits for an operator to approve the PAIR-XXXX code
                              in the server before the service starts. With systemd
                              this runs non-blocking and exits once approval is pending.
  VULNFROG_ENROLL_TOKEN=...   Enrollment token from the server, passed via env
                              (preferred; no enrollment_token stored in agent.yaml).
  --enroll-stdin              Read the enrollment token from stdin.
  --enroll <token>            Legacy token flag; warns because the token leaks
                              into process listings and shell history.
Downloads:
  The installer first tries <server>/agent/ and transparently falls back to
  the GitHub release download base when the self-hosted binary is unavailable.
Options:
  --upgrade                   Refresh the binary even when checksums are disabled
  --version <ver>             Download a specific GitHub release directly
  --download-url <url>        Download directly from this base URL
  --verify-signature          Require Cosign verification of SHA256SUMS
  --uninstall                 Remove the service and binary, retaining config and state
  --purge                     Also remove config and state (requires --uninstall)
  --server <url>              Server base URL (default: @SERVER_URL@)
  --workspace <id>            Workspace ID for --pair (default: $VULNFROG_WORKSPACE)
  --interval <duration>       Fast scan interval (default: 5m)
  --fast-interval <duration>  Alias for --interval
  --inventory-interval <d>    Full inventory interval (default: 60m)
  --heartbeat <duration>      Heartbeat interval (default: 60s)
  --logs-interval <duration>  Log shipping interval (default: 60s)
  --runtime-interval <dur>    Runtime event shipping interval (default: 30s)
  --log-cursor <path>         Log cursor file inside /var/lib/vulnfrog-agent
  --tag <key[=value]>         Host tag (repeatable; key-only sets an empty value)
  --enable-logs              Enable the logs collector
  --enable-ebpf              Enable the eBPF sensor (adds CAP_BPF/CAP_PERFMON)
  --log-path <kind=path>      auth, audit, or firewall log path (repeatable)
  --journald-fallback[=true|false]  Fall back to journald for logs (default: true)
  --log-max-bytes <bytes>     Log batch max bytes (4096..1048576)
  --log-max-events <events>   Log batch max events (1..500)
  --fim-path <path>          File integrity monitoring path (repeatable)
  --canary-path <path>       Canary trap file or directory to monitor (repeatable)
  --tls-paths <glob>          TLS certificate path glob (repeatable)
  --tls-endpoints <host[:port]>  TLS endpoint host or host:port (repeatable)
  --use-default-tls-paths[=true|false]  Use default TLS certificate paths (default: true)
  --docker-socket <path>      Docker socket path
  --podman-socket <path>      Podman socket path
  --retain-process-args[=true|false]  Retain process arguments (scrubbed)
  --tls-min-version <1.2|1.3> Minimum TLS version (alias: --agent-tls-min-version)
  --replace-agent-config      Back up and rewrite existing agent.yaml (alias: --reconfigure)
  --reconfigure               Alias for --replace-agent-config
  --sha256 <hex>              Expected SHA-256 of the downloaded agent binary
  --checksums-url <url>       SHA256SUMS URL (default: <download-base>/SHA256SUMS)
  --skip-checksum             Skip SHA-256 verification (not recommended)
  -h, --help                  Show this help
Examples:
  # Mode A: zero-secret, operator-approved pairing
  curl -fsSL --proto '=https' --proto-redir '=https' https://server.example.com/install.sh | sudo sh -s -- --pair --enable-ebpf
  # Mode B: enrollment token via environment, logs enabled
  export VULNFROG_ENROLL_TOKEN=...
  curl -fsSL --proto '=https' --proto-redir '=https' https://server.example.com/install.sh | sudo --preserve-env=VULNFROG_ENROLL_TOKEN sh
EOF
}
SERVER_URL=$DEFAULT_SERVER_URL
DOWNLOAD_BASE=$DEFAULT_DOWNLOAD_BASE
ENROLL_TOKEN=${VULNFROG_ENROLL_TOKEN:-${VULNFROG_ENROLLMENT_TOKEN:-}}
PAIR_MODE=0
ENABLE_LOGS=0
ENABLE_EBPF=0
FIM_BLOCK=""
CANARY_BLOCK=""
SHA256=""
CHECKSUMS_URL=""
CHECKSUMS_URL_SET=0
SKIP_CHECKSUM=0
VERIFY_SIGNATURE=0
EXPLICIT_DOWNLOAD=0
UPGRADE=0; UNINSTALL=0; PURGE=0; CHANGED=0
INTERVAL="5m"; INVENTORY_INTERVAL="60m"; HEARTBEAT="60s"
TLS_MIN_VERSION="1.2"; TLS_MIN_VERSION_SET=0; REPLACE_CONFIG=0; CONFIG_FLAGS_SET=0
INTERVAL_SET=0; FAST_INTERVAL_SET=0; INTERVAL_NS=""; FAST_INTERVAL_NS=""
LOGS_INTERVAL=""; LOG_CURSOR=""; JOURNALD_FALLBACK=""; LOG_MAX_BYTES=""; LOG_MAX_EVENTS=""
RUNTIME_INTERVAL=""; USE_DEFAULT_TLS_PATHS=""; DOCKER_SOCKET=""; PODMAN_SOCKET=""; RETAIN_PROCESS_ARGS=""
TLS_PATHS_BLOCK=""; TLS_ENDPOINTS_BLOCK=""; AUTH_LOG_BLOCK=""; AUDIT_LOG_BLOCK=""; FIREWALL_LOG_BLOCK=""; TAGS_BLOCK=""
WORKSPACE_ID=${VULNFROG_WORKSPACE:-}; WORKSPACE_FLAG_SET=0
while [ $# -gt 0 ]; do
    case "$1" in
        --version=*|--download-url=*|--sha256=*|--checksums-url=*|--workspace=*|--server=*|--interval=*|--fast-interval=*|--inventory-interval=*|--heartbeat=*|--tag=*|--fim-path=*|--canary-path=*|--log-path=*|--logs-interval=*|--log-cursor=*|--journald-fallback=*|--log-max-bytes=*|--log-max-events=*|--runtime-interval=*|--tls-paths=*|--tls-endpoints=*|--use-default-tls-paths=*|--docker-socket=*|--podman-socket=*|--retain-process-args=*|--tls-min-version=*|--agent-tls-min-version=*)
            option=${1%%=*}
            value=${1#*=}
            shift
            set -- "$option" "$value" "$@"
            ;;
        --upgrade) UPGRADE=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge) PURGE=1; shift ;;
        --verify-signature) VERIFY_SIGNATURE=1; shift ;;
        --version)
            [ $# -ge 2 ] || die "--version requires a version"
            VER=${2#v}
            case "$VER" in
                ""|[!0-9A-Za-z]*|*[!0-9A-Za-z._-]*) die "invalid --version value" ;;
            esac
            DOWNLOAD_BASE="https://github.com/lilfrogdev/vulnfrog/releases/download/v${VER}"
            EXPLICIT_DOWNLOAD=1
            shift 2
            ;;
        --download-url)
            [ $# -ge 2 ] || die "--download-url requires a URL"
            DOWNLOAD_BASE=${2%/}
            [ -n "$DOWNLOAD_BASE" ] || die "--download-url must not be empty"
            if has_newline "$DOWNLOAD_BASE"; then die "--download-url must not contain newlines"; fi
            EXPLICIT_DOWNLOAD=1
            shift 2
            ;;
        --pair) PAIR_MODE=1; shift ;;
        --enroll)
            [ $# -ge 2 ] || die "--enroll requires a token"
            printf 'warning: --enroll exposes the token in process listings and shell history; prefer VULNFROG_ENROLL_TOKEN or --enroll-stdin\n' >&2
            ENROLL_TOKEN=$2
            shift 2
            ;;
        --enroll-stdin) ENROLL_TOKEN=$(cat); shift ;;
        --enable-logs) ENABLE_LOGS=1; CONFIG_FLAGS_SET=1; shift ;;
        --enable-ebpf) ENABLE_EBPF=1; CONFIG_FLAGS_SET=1; shift ;;
        --fim-path|--canary-path|--tls-paths)
            [ $# -ge 2 ] || die "$1 requires a path"
            validate_abs_path "$1" "$2" 1
            path_line="  - $(yaml_quote "$2")
"
            case "$1" in
                --fim-path) FIM_BLOCK="${FIM_BLOCK}${path_line}" ;;
                --canary-path) CANARY_BLOCK="${CANARY_BLOCK}${path_line}" ;;
                --tls-paths) TLS_PATHS_BLOCK="${TLS_PATHS_BLOCK}${path_line}" ;;
            esac
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        --interval|--fast-interval|--inventory-interval|--heartbeat|--logs-interval|--runtime-interval)
            [ $# -ge 2 ] || die "$1 requires a duration"
            __dur_ns=$(parse_duration_ns "$1" "$2")
            case "$1" in
                --interval) INTERVAL=$2; INTERVAL_SET=1; INTERVAL_NS=$__dur_ns ;;
                --fast-interval) INTERVAL=$2; FAST_INTERVAL_SET=1; FAST_INTERVAL_NS=$__dur_ns ;;
                --inventory-interval) INVENTORY_INTERVAL=$2 ;;
                --heartbeat) HEARTBEAT=$2 ;;
                --logs-interval) LOGS_INTERVAL=$2 ;;
                --runtime-interval) RUNTIME_INTERVAL=$2 ;;
            esac
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        --log-cursor)
            [ $# -ge 2 ] || die "--log-cursor requires a path"
            validate_abs_path "--log-cursor" "$2" 0; LOG_CURSOR=$(normalize_posix_path "$2")
            validate_log_cursor "$LOG_CURSOR"; CONFIG_FLAGS_SET=1; shift 2
            ;;
        --log-path)
            [ $# -ge 2 ] || die "--log-path requires auth|audit|firewall=/absolute/path"
            log_arg=$2
            case "$log_arg" in *=*) log_kind=${log_arg%%=*}; log_path=${log_arg#*=} ;; *) die "--log-path requires auth|audit|firewall=/absolute/path" ;; esac
            case "$log_kind" in auth|audit|firewall) ;; *) die "--log-path kind must be auth, audit, or firewall" ;; esac
            validate_abs_path "--log-path" "$log_path" 0
            log_line="  - $(yaml_quote "$log_path")
"
            case "$log_kind" in
                auth) AUTH_LOG_BLOCK="${AUTH_LOG_BLOCK}${log_line}" ;;
                audit) AUDIT_LOG_BLOCK="${AUDIT_LOG_BLOCK}${log_line}" ;;
                firewall) FIREWALL_LOG_BLOCK="${FIREWALL_LOG_BLOCK}${log_line}" ;;
            esac
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        --journald-fallback|--use-default-tls-paths|--retain-process-args)
            bool_opt=$1; bool_val=true
            if [ $# -ge 2 ]; then case "$2" in true|false) bool_val=$2; shift ;; esac; fi
            case "$bool_opt" in
                --journald-fallback) JOURNALD_FALLBACK=$bool_val ;;
                --use-default-tls-paths) USE_DEFAULT_TLS_PATHS=$bool_val ;;
                --retain-process-args) RETAIN_PROCESS_ARGS=$bool_val ;;
            esac
            CONFIG_FLAGS_SET=1; shift
            ;;
        --log-max-bytes|--log-max-events)
            [ $# -ge 2 ] || die "$1 requires an integer"
            int_val=$2
            case "$int_val" in ""|*[!0-9]*) die "$1 must be an integer" ;; esac
            if [ "$1" = "--log-max-bytes" ]; then LOG_MAX_BYTES=$int_val; [ "$int_val" -ge 4096 ] && [ "$int_val" -le 1048576 ] || die "--log-max-bytes must be between 4096 and 1048576"
            else LOG_MAX_EVENTS=$int_val; [ "$int_val" -ge 1 ] && [ "$int_val" -le 500 ] || die "--log-max-events must be between 1 and 500"; fi
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        --tls-endpoints)
            [ $# -ge 2 ] || die "--tls-endpoints requires a host[:port]"
            validate_tls_endpoint "--tls-endpoints" "$2"
            TLS_ENDPOINTS_BLOCK="${TLS_ENDPOINTS_BLOCK}  - $(yaml_quote "$2")
"
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        --docker-socket|--podman-socket)
            [ $# -ge 2 ] || die "$1 requires a path"
            validate_abs_path "$1" "$2" 0
            case "$1" in
                --docker-socket) DOCKER_SOCKET=$2 ;;
                --podman-socket) PODMAN_SOCKET=$2 ;;
            esac
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        --tls-min-version|--agent-tls-min-version)
            [ $# -ge 2 ] || die "$1 requires 1.2 or 1.3"
            case "$2" in 1.2|1.3) TLS_MIN_VERSION=$2 ;; *) die "invalid $1: must be 1.2 or 1.3" ;; esac
            TLS_MIN_VERSION_SET=1; CONFIG_FLAGS_SET=1; shift 2
            ;;
        --replace-agent-config|--reconfigure) REPLACE_CONFIG=1; shift ;;
        --sha256)
            [ $# -ge 2 ] || die "--sha256 requires a hex digest"
            case "$2" in ""|*[!0-9a-fA-F]*) die "invalid --sha256 digest" ;; esac
            [ "${#2}" -eq 64 ] || die "--sha256 requires 64 hex digits"
            SHA256=$(printf '%s' "$2" | tr 'A-F' 'a-f')
            shift 2
            ;;
        --checksums-url)
            [ $# -ge 2 ] || die "--checksums-url requires a URL"
            [ -n "$2" ] || die "--checksums-url must not be empty"
            CHECKSUMS_URL=$2; CHECKSUMS_URL_SET=1; shift 2
            ;;
        --skip-checksum) SKIP_CHECKSUM=1; shift ;;
        --server)
            [ $# -ge 2 ] || die "--server requires a URL"
            SERVER_URL=$2; CONFIG_FLAGS_SET=1; shift 2
            ;;
        --workspace)
            [ $# -ge 2 ] || die "--workspace requires a value"
            [ -n "$2" ] || die "--workspace must not be empty"
            WORKSPACE_ID=$2; WORKSPACE_FLAG_SET=1; shift 2
            ;;
        --tag)
            [ $# -ge 2 ] || die "--tag requires a key or key=value"
            tag_arg=$2
            case "$tag_arg" in
                *=*) tag_key=${tag_arg%%=*}; tag_value=${tag_arg#*=} ;;
                *) tag_key=$tag_arg; tag_value="" ;;
            esac
            [ -n "$tag_key" ] || die "--tag key must not be empty"
            if has_newline "$tag_key"; then die "--tag key must not contain newlines"; fi
            if has_newline "$tag_value"; then die "--tag value must not contain newlines"; fi
            TAGS_BLOCK="${TAGS_BLOCK}  $(yaml_quote "$tag_key"): $(yaml_quote "$tag_value")
"
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *)
            usage >&2
            die "unknown argument: $1"
            ;;
    esac
done
if [ "$INTERVAL_SET" -eq 1 ] && [ "$FAST_INTERVAL_SET" -eq 1 ] && [ "$INTERVAL_NS" != "$FAST_INTERVAL_NS" ]; then
    die "--interval and --fast-interval conflict"
fi
if [ "$PURGE" -eq 1 ] && [ "$UNINSTALL" -eq 0 ]; then
    die "--purge requires --uninstall"
fi
if [ "$VERIFY_SIGNATURE" -eq 1 ]; then
    [ "$SKIP_CHECKSUM" -eq 0 ] || die "--verify-signature cannot be combined with --skip-checksum"
    [ -z "$SHA256" ] || die "--verify-signature cannot be combined with --sha256"
    command -v cosign >/dev/null 2>&1 || die "--verify-signature requires cosign"
fi
if [ -z "$CHECKSUMS_URL" ]; then
    CHECKSUMS_URL="${DOWNLOAD_BASE}/SHA256SUMS"
fi
if has_newline "$SERVER_URL"; then die "server URL must not contain newlines"; fi
if has_newline "$DOWNLOAD_BASE"; then die "download base URL must not contain newlines"; fi
if has_newline "$CHECKSUMS_URL"; then die "checksums URL must not contain newlines"; fi
if has_newline "$ENROLL_TOKEN"; then die "enrollment token must not contain newlines"; fi
SERVER_URL=${SERVER_URL%/}
[ -n "$SERVER_URL" ] || die "server URL must not be empty"
if [ "$UNINSTALL" -eq 0 ] && { [ "$PAIR_MODE" -eq 1 ] || [ "$WORKSPACE_FLAG_SET" -eq 1 ]; }; then
    if [ -n "$WORKSPACE_ID" ]; then
        if has_unsafe_chars "$WORKSPACE_ID"; then
            die "--workspace must not contain whitespace or control characters"
        fi
        [ "${#WORKSPACE_ID}" -le 128 ] || die "--workspace is too long"
    fi
fi
if [ "$UNINSTALL" -eq 0 ]; then
    validate_http_url "--server" "$SERVER_URL" 0
    if [ "$CHECKSUMS_URL_SET" -eq 1 ]; then
        validate_http_url "--checksums-url" "$CHECKSUMS_URL" 1
    elif [ "$SKIP_CHECKSUM" -eq 0 ] && [ -z "$SHA256" ]; then
        validate_http_url "--checksums-url" "$CHECKSUMS_URL" 1
    fi
    if [ -n "$SHA256" ]; then
        validate_http_url "--download-url" "$DOWNLOAD_BASE" 0
    else
        validate_http_url "--download-url" "$DOWNLOAD_BASE" 1
    fi
fi
if [ "$(id -u)" -ne 0 ]; then
    die "must be run as root (try: sudo sh)"
fi
SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    SYSTEMD=1
fi
if [ "$UNINSTALL" -eq 1 ]; then
    if [ "$SYSTEMD" -eq 1 ]; then
        systemctl stop vulnfrog-agent 2>/dev/null || true
        systemctl disable vulnfrog-agent 2>/dev/null || true
    fi
    rm -f "$UNIT" "$SENSORS_UNIT"
    rmdir "$DROPIN_DIR" 2>/dev/null || true
    rm -f "$BIN" "${BIN}".tmp.*
    if [ "$SYSTEMD" -eq 1 ]; then systemctl daemon-reload 2>/dev/null || true; fi
    if [ "$PURGE" -eq 1 ]; then
        rm -f "$CONFIG_FILE"
        rm -rf "$STATE_DIR"
        rmdir "$CONFIG_DIR" 2>/dev/null || true
        printf 'Uninstalled vulnfrog-agent and purged configuration and state.\n'
    else
        printf 'Uninstalled vulnfrog-agent (kept %s and %s; pass --purge to remove them).\n' "$CONFIG_FILE" "$STATE_DIR"
    fi
    exit 0
fi
if [ "$PAIR_MODE" -eq 0 ] && [ -z "$ENROLL_TOKEN" ] && [ ! -f "$TOKEN_FILE" ]; then
    die "an enrollment token or --pair is required unless $TOKEN_FILE already exists"
fi
ARCH=""
case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
esac
install -d -m 0750 "$CONFIG_DIR"
install -d -m 0750 "$STATE_DIR"
NEED_INSTALL=1
INSTALLED_SHA=""
EXPECTED=$SHA256
if [ -x "$BIN" ]; then
    if [ "$SKIP_CHECKSUM" -eq 0 ] || [ -n "$SHA256" ]; then
        INSTALLED_SHA=$(sha256_file "$BIN" | tr 'A-F' 'a-f')
        if [ -n "$SHA256" ] && [ "$INSTALLED_SHA" = "$SHA256" ]; then NEED_INSTALL=0; fi
    elif [ "$UPGRADE" -eq 0 ]; then
        NEED_INSTALL=0
    fi
fi
USE_SELF_HOSTED=1
if [ "$EXPLICIT_DOWNLOAD" -eq 1 ] || [ "$CHECKSUMS_URL_SET" -eq 1 ] || [ "$VERIFY_SIGNATURE" -eq 1 ]; then
    USE_SELF_HOSTED=0
fi
if [ "$USE_SELF_HOSTED" -eq 1 ]; then
    case "$SERVER_URL" in
        https://*) ;;
        *)
            if [ -z "$SHA256" ]; then
                USE_SELF_HOSTED=0
            fi
            ;;
    esac
fi
BIN_ALLOW_HTTP=0
if [ -n "$SHA256" ]; then BIN_ALLOW_HTTP=1; fi
SELF_CHECKSUMS_URL="${SERVER_URL}/agent/SHA256SUMS"
SELF_CHECKSUMS_FOUND=0
if [ "$SKIP_CHECKSUM" -eq 0 ] && [ -z "$SHA256" ]; then
    CHECKSUM_TMP=$(mktemp)
    if [ "$USE_SELF_HOSTED" -eq 1 ]; then
        if try_download "$SELF_CHECKSUMS_URL" "$CHECKSUM_TMP" 0; then
            SELF_CHECKSUMS_FOUND=1
            read_checksums "$SELF_CHECKSUMS_URL" probe
        fi
    else
        try_download "$CHECKSUMS_URL" "$CHECKSUM_TMP" 0 || die "unable to download checksums from $CHECKSUMS_URL"
        read_checksums "$CHECKSUMS_URL"
    fi
fi
if [ "$NEED_INSTALL" -eq 1 ]; then
    TMP_FILE=$(mktemp)
    if [ "$USE_SELF_HOSTED" -eq 1 ] && try_download "${SERVER_URL}/agent/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE" "$BIN_ALLOW_HTTP"; then
        if [ -n "$CHECKSUM_TMP" ]; then
            [ "$SELF_CHECKSUMS_FOUND" -eq 1 ] || die "unable to download checksums from $SELF_CHECKSUMS_URL"
            [ -n "$EXPECTED" ] || die "no checksum entry for vulnfrog-agent-linux-${ARCH} in $SELF_CHECKSUMS_URL"
        fi
    else
        if [ -n "$CHECKSUM_TMP" ] && [ "$USE_SELF_HOSTED" -eq 1 ]; then
            try_download "$CHECKSUMS_URL" "$CHECKSUM_TMP" 0 || die "unable to download checksums from $CHECKSUMS_URL"
            read_checksums "$CHECKSUMS_URL"
        fi
        if [ "$NEED_INSTALL" -eq 1 ]; then
            download "${DOWNLOAD_BASE}/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE" "$BIN_ALLOW_HTTP"
        fi
    fi
fi
if [ "$NEED_INSTALL" -eq 1 ]; then
    [ -s "$TMP_FILE" ] || die "downloaded agent binary is empty"
    if [ -n "$EXPECTED" ]; then verify_digest "$TMP_FILE" "$EXPECTED"; fi
    STAGE_BIN="${BIN}.tmp.$$"
    install -m 0755 "$TMP_FILE" "$STAGE_BIN"
    mv -f "$STAGE_BIN" "$BIN"
    STAGE_BIN=""
    CHANGED=1
fi
EXISTING_CONFIG=0; [ -f "$CONFIG_FILE" ] && EXISTING_CONFIG=1
EXISTING_UNIT=0; [ -f "$UNIT" ] && EXISTING_UNIT=1
PRESERVE_CONFIG=0; if [ "$EXISTING_CONFIG" -eq 1 ] && [ "$REPLACE_CONFIG" -eq 0 ]; then PRESERVE_CONFIG=1; fi
umask 077
if [ "$PRESERVE_CONFIG" -eq 1 ]; then
    if [ "$CONFIG_FLAGS_SET" -eq 1 ]; then
        printf 'vulnfrog-install: preserving existing %s (pass --replace-agent-config to rewrite)\n' "$CONFIG_FILE" >&2
    fi
else
    if [ "$EXISTING_CONFIG" -eq 1 ]; then
        if [ "$TLS_MIN_VERSION_SET" -eq 0 ]; then
            DETECTED_TLS=$(detect_existing_tls_min_version "$CONFIG_FILE") || die "unable to determine existing tls_min_version in $CONFIG_FILE; pass --tls-min-version 1.2|1.3 explicitly"
            if [ "$DETECTED_TLS" = "1.3" ]; then TLS_MIN_VERSION="1.3"; fi
        fi
        install -m 0600 "$CONFIG_FILE" "${CONFIG_FILE}.bak"
    fi
    TMP_CFG=$(mktemp "$CONFIG_DIR/.agent.yaml.XXXXXX")
    {
        printf 'server_url: %s\n' "$(yaml_quote "$SERVER_URL")"
        emit_yaml "interval:" "$INTERVAL"; emit_yaml "inventory_interval:" "$INVENTORY_INTERVAL"; emit_yaml "heartbeat:" "$HEARTBEAT"; emit_yaml "tls_min_version:" "$TLS_MIN_VERSION"
        if [ "$ENABLE_LOGS" -eq 1 ]; then printf 'logs_enabled: true\n'; fi
        if [ "$ENABLE_EBPF" -eq 1 ]; then printf 'ebpf_enabled: true\n'; fi
        emit_raw "retain_process_args:" "$RETAIN_PROCESS_ARGS"; emit_yaml "logs_interval:" "$LOGS_INTERVAL"; emit_yaml "log_cursor_file:" "$LOG_CURSOR"
        emit_raw "journald_fallback:" "$JOURNALD_FALLBACK"; emit_raw "log_max_bytes:" "$LOG_MAX_BYTES"; emit_raw "log_max_events:" "$LOG_MAX_EVENTS"
        emit_yaml "runtime_interval:" "$RUNTIME_INTERVAL"; emit_raw "use_default_tls_paths:" "$USE_DEFAULT_TLS_PATHS"
        emit_yaml "docker_socket:" "$DOCKER_SOCKET"; emit_yaml "podman_socket:" "$PODMAN_SOCKET"
        emit_block "tls_paths:" "$TLS_PATHS_BLOCK"; emit_block "tls_endpoints:" "$TLS_ENDPOINTS_BLOCK"
        emit_block "auth_log_paths:" "$AUTH_LOG_BLOCK"; emit_block "audit_log_paths:" "$AUDIT_LOG_BLOCK"; emit_block "firewall_log_paths:" "$FIREWALL_LOG_BLOCK"
        emit_block "fim_paths:" "$FIM_BLOCK"; emit_block "canary_paths:" "$CANARY_BLOCK"; emit_block "tags:" "$TAGS_BLOCK"
    } > "$TMP_CFG"
    reconcile "$TMP_CFG" "$CONFIG_FILE" 0600
fi
if [ "$SYSTEMD" -eq 1 ] || [ -d /etc/systemd/system ]; then
    if [ "$EXISTING_UNIT" -eq 0 ] || [ "$REPLACE_CONFIG" -eq 1 ]; then
        TMP_UNIT=$(mktemp "${UNIT}.XXXXXX")
        cat > "$TMP_UNIT" <<'UNIT'
[Unit]
Description=Vulnfrog agent
Documentation=https://github.com/lilfrogdev/vulnfrog
After=network-online.target tailscaled.service
Wants=network-online.target
[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/local/bin/vulnfrog-agent run --config /etc/vulnfrog/agent.yaml --state-file /var/lib/vulnfrog-agent/agent.token
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=10
TimeoutStopSec=20
StateDirectory=vulnfrog-agent
StateDirectoryMode=0750
ReadWritePaths=/var/lib/vulnfrog-agent
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RemoveIPC=true
UMask=0077
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
[Install]
WantedBy=multi-user.target
UNIT
        reconcile "$TMP_UNIT" "$UNIT" 0644
    fi
    SENSOR_DETECT=0
    if [ "$PRESERVE_CONFIG" -eq 1 ] && [ "$EXISTING_UNIT" -eq 0 ] && [ ! -f "$SENSORS_UNIT" ]; then
        SENSOR_STATE=$(detect_existing_sensors "$CONFIG_FILE") || die "unable to determine existing sensor settings in $CONFIG_FILE"
        case "$SENSOR_STATE" in ebpf=1*) SENSOR_DETECT=1; ENABLE_EBPF=1; ENABLE_LOGS=0; case "$SENSOR_STATE" in *" logs=1") ENABLE_LOGS=1 ;; esac ;; esac
    fi
    if [ "$PRESERVE_CONFIG" -eq 0 ] || { [ "$SENSOR_DETECT" -eq 1 ] && [ ! -f "$SENSORS_UNIT" ]; }; then
        if [ "$ENABLE_EBPF" -eq 1 ]; then
            install -d -m 0755 "$DROPIN_DIR"
            TMP_DROPIN=$(mktemp "$DROPIN_DIR/.sensors.conf.XXXXXX")
            {
                printf '[Service]\n'
                printf 'CapabilityBoundingSet=\n'
                printf 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON\n'
                printf 'Environment=VULNFROG_ENABLE_EBPF=true\n'
                if [ "$ENABLE_LOGS" -eq 1 ]; then
                    printf 'Environment=VULNFROG_ENABLE_LOGS=true\n'
                fi
            } > "$TMP_DROPIN"
            reconcile "$TMP_DROPIN" "$SENSORS_UNIT" 0644
        elif [ -f "$SENSORS_UNIT" ]; then
            rm -f "$SENSORS_UNIT"
            rmdir "$DROPIN_DIR" 2>/dev/null || true
            CHANGED=1
        fi
    fi
fi
if [ ! -f "$TOKEN_FILE" ]; then
    if [ "$PAIR_MODE" -eq 1 ]; then
        if [ -n "$WORKSPACE_ID" ]; then
            if [ "$SYSTEMD" -eq 1 ]; then
                "$BIN" pair --non-blocking --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE" --workspace "$WORKSPACE_ID"
            else
                "$BIN" pair --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE" --workspace "$WORKSPACE_ID"
            fi
        elif [ "$SYSTEMD" -eq 1 ]; then
            "$BIN" pair --non-blocking --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE"
        else
            "$BIN" pair --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE"
        fi
    elif [ -n "$ENROLL_TOKEN" ]; then
        VULNFROG_ENROLL_TOKEN="$ENROLL_TOKEN" "$BIN" enroll --server "$SERVER_URL" --config "$CONFIG_FILE" --state-file "$TOKEN_FILE"
    fi
    if [ -f "$TOKEN_FILE" ]; then
        chmod 0600 "$TOKEN_FILE"
    fi
fi
if [ "$SYSTEMD" -eq 1 ]; then
    systemctl daemon-reload
    if systemctl is-active --quiet vulnfrog-agent; then
        if [ "$CHANGED" -eq 1 ]; then
            systemctl restart vulnfrog-agent
        fi
    else
        systemctl enable --now vulnfrog-agent
    fi
else
    printf 'Install complete; systemd not active, run %s run --config %s --state-file %s\n' "$BIN" "$CONFIG_FILE" "$TOKEN_FILE"
    exit 0
fi
if [ "$PAIR_MODE" -eq 1 ] && [ -f "${TOKEN_FILE}.pending" ] && [ ! -f "$TOKEN_FILE" ]; then
    printf 'Vulnfrog agent service started; waiting in background for pairing approval.\n'
    exit 0
fi
if [ -f "$TOKEN_FILE" ]; then
    printf 'Vulnfrog agent is enrolled and running.\n'
    exit 0
fi
i=0
while [ "$i" -lt 10 ]; do
    if [ -f "$TOKEN_FILE" ]; then
        printf 'Vulnfrog agent is enrolled and running.\n'
        exit 0
    fi
    sleep 1
    i=$((i + 1))
done
printf 'warning: agent did not report an enrollment token within 10s; check systemctl status vulnfrog-agent\n' >&2
exit 0
`
