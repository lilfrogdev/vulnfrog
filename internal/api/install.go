package api

import (
	"encoding/base64"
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
	if v.EnableEBPF != nil {
		if *v.EnableEBPF {
			flags = append(flags, "--enable-ebpf")
		} else {
			flags = append(flags, "--disable-ebpf")
		}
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
	if v.AutoUpgrade != nil {
		if *v.AutoUpgrade {
			flags = append(flags, "--enable-auto-upgrade")
		} else {
			flags = append(flags, "--enable-auto-upgrade=false")
		}
	}
	if v.AutoUpgradeWave != nil {
		addQ("--upgrade-wave", " ", *v.AutoUpgradeWave)
	}
	if v.UpgradePubKey != nil {
		if strings.Contains(*v.UpgradePubKey, "-----BEGIN ") {
			addQ("--upgrade-pubkey-b64", " ", base64.StdEncoding.EncodeToString([]byte(*v.UpgradePubKey)))
		} else {
			addQ("--upgrade-pubkey", " ", *v.UpgradePubKey)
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
UPGRADE_UNIT=/etc/systemd/system/vulnfrog-agent-upgrade.service
UPGRADE_TIMER=/etc/systemd/system/vulnfrog-agent-upgrade.timer
UPGRADE_STATE_DIR=/var/lib/vulnfrog-agent-upgrade
DROPIN_DIR=/etc/systemd/system/vulnfrog-agent.service.d
SENSORS_UNIT=/etc/systemd/system/vulnfrog-agent.service.d/sensors.conf
EBPF_UNIT="$DROPIN_DIR/ebpf.conf"
POSTURE_UNIT="$DROPIN_DIR/posture-only.conf"
NL=$(printf '\n_')
NL=${NL%_}
CR=$(printf '\r')
TMP_FILE=""
CHECKSUM_TMP=""
BUNDLE_TMP=""
SIG_TMP=""
KEY_TMP=""
KEY_B64_TMP=""
KEY_DER_TMP=""
PUBKEY_B64_TMP=""
STAGE_BIN=""
TMP_CFG=""
TMP_UNIT=""
TMP_UPGRADE_UNIT=""
TMP_UPGRADE_TIMER=""
TMP_DROPIN=""
HDR_TMP=""
die() {
    printf 'vulnfrog-install: %s\n' "$*" >&2
    exit 1
}
cleanup() {
    for tmp in "$TMP_FILE" "$CHECKSUM_TMP" "$BUNDLE_TMP" "$SIG_TMP" "$KEY_TMP" "$KEY_B64_TMP" "$KEY_DER_TMP" "$PUBKEY_B64_TMP" "$STAGE_BIN" "$TMP_CFG" "$TMP_UNIT" "$TMP_UPGRADE_UNIT" "$TMP_UPGRADE_TIMER" "$TMP_DROPIN" "$HDR_TMP"; do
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
 e=m.get("ebpf_enabled") is not False; l=m.get("logs_enabled") is True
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
      if (bad) exit 1; base = seen_agent ? "agent" : "root"
      e = S[base ":ebpf_enabled"] ? V[base ":ebpf_enabled"] : 1
      if (S[base ".runtime:enabled"]) e = V[base ".runtime:enabled"]
      l = S[base ".logs:enabled"] ? V[base ".logs:enabled"] : V[base ":logs_enabled"]
      printf "ebpf=%d logs=%d\n", e, l }' "$1"
}
detect_existing_upgrade_policy() {
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' >/dev/null 2>&1; then
        python3 -c 'import re,sys,yaml
try:
 if hasattr(yaml,"SafeLoader"):
  class L(yaml.SafeLoader):
   def compose_node(self,parent,index):
    if self.check_event(yaml.AliasEvent): raise ValueError("alias")
    ev=self.peek_event()
    if getattr(ev,"anchor",None): raise ValueError("anchor")
    return super().compose_node(parent,index)
   def construct_mapping(self,node,deep=False):
    if isinstance(node,yaml.MappingNode):
     seen=set()
     for k,v in node.value:
      if isinstance(k,yaml.ScalarNode):
       if k.tag=="tag:yaml.org,2002:merge" or k.value=="<<": raise ValueError("merge")
       if k.value in seen: raise ValueError("duplicate")
       seen.add(k.value)
    return super().construct_mapping(node,deep)
   def construct_yaml_bool(self,node):
    v=node.value
    if v in ("true","True","TRUE"): return True
    if v in ("false","False","FALSE"): return False
    raise ValueError("bool")
  L.add_constructor("tag:yaml.org,2002:bool",L.construct_yaml_bool)
  L.yaml_implicit_resolvers={k:[r for r in v if r[0]!="tag:yaml.org,2002:bool"] for k,v in L.yaml_implicit_resolvers.items()}
  L.add_implicit_resolver("tag:yaml.org,2002:bool",re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),list("tTfF"))
  d=yaml.load(open(sys.argv[1],encoding="utf-8-sig"),Loader=L)
 else:
  d=yaml.safe_load(open(sys.argv[1],encoding="utf-8-sig"))
 if d is None: d={}
 if not isinstance(d,dict): sys.exit(1)
 a=d.get("agent"); m=a if isinstance(a,dict) else d
 au=m.get("auto_upgrade")
 if au is None: au=False
 if not isinstance(au,bool): sys.exit(1)
 kind="none"; pk=""
 if "upgrade_pubkey" in m:
  raw=m.get("upgrade_pubkey")
  if not isinstance(raw,str): sys.exit(1)
  raw=raw.strip()
  if raw == "": sys.exit(1)
  pk=raw
  kind="pem" if "-----BEGIN " in raw else "path"
 print("auto=%d" % int(au))
 print("pubkey=%s" % kind)
 if kind != "none": print(pk)
except Exception: sys.exit(1)' "$1"
        return $?
    fi
    LC_ALL=C awk -v bom="$(printf '\357\273\277')" '
    { if (NR == 1 && bom != "" && substr($0, 1, length(bom)) == bom) $0 = substr($0, length(bom) + 1); sub(/\r$/, ""); buf = buf $0 "\n" }
    function eol(p) { while (p <= N && substr(buf, p, 1) != "\n") p++; return (p <= N) ? p + 1 : N + 1 }
    function skip_hspace(p,    c) { while (p <= N) { c = substr(buf, p, 1); if (c == " " || c == "\t") { p++; continue } break } return p }
    function ws(p, nl,    c) { while (p <= N) { c = substr(buf, p, 1); if (c == " " || c == "\t" || (nl && (c == "\n" || c == "\r"))) { p++; continue } if (nl && c == "#") { p = eol(p); continue } break } return p }
    function qe(p, q, ek,    c, nx) { p++; while (p <= N) { c = substr(buf, p, 1); if (c == "\n") { bad = 1; return 0 } if (q == "\"" && c == "\\") { if (ek) { bad = 1; return 0 }; if (p >= N) { bad = 1; return 0 }; nx = substr(buf, p + 1, 1); if (nx == "\"" || nx == "\\" || nx == "/" || nx == "n" || nx == "r" || nx == "t") { p += 2; continue } bad = 1; return 0 } if (c == q) return p + 1; p++ } bad = 1; return 0 }
    function unesc(v,    out, i, c, nx) { out = ""; for (i = 1; i <= length(v); i++) { c = substr(v, i, 1); if (c == "\\" && i < length(v)) { nx = substr(v, i + 1, 1); if (nx == "n") { out = out "\n"; i++; continue } if (nx == "r") { out = out "\r"; i++; continue } if (nx == "t") { out = out "\t"; i++; continue } if (nx == "\\" || nx == "\"" || nx == "/") { out = out nx; i++; continue } } out = out c } return out }
    function expecting(ctx, k) { return (ctx == "root" || ctx == "agent") && (k == "auto_upgrade" || k == "upgrade_pubkey") }
    function child_ctx(ctx, k) { if (ctx == "root" && k == "agent") return "agent"; return "other" }
    function mark_key(mid, k,    id) {
        id = mid SUBSEP k
        if (KDUP[id]) { bad = 1; return 0 }
        KDUP[id] = 1
        return 1
    }
    function record_value(ctx, k, v, quoted) {
        if (!expecting(ctx, k)) return
        if (k == "auto_upgrade") {
            if (quoted) { bad = 1; return }
            if (v == "true" || v == "True" || v == "TRUE") { SA[ctx] = 1; VA[ctx] = 1; return }
            if (v == "false" || v == "False" || v == "FALSE" || v == "" || v == "~" || v == "null" || v == "Null" || v == "NULL") { SA[ctx] = 1; VA[ctx] = 0; return }
            bad = 1; return
        }
        if (!quoted) {
            if (v == "" || v == "~" || v == "null" || v == "Null" || v == "NULL" || v == "true" || v == "True" || v == "TRUE" || v == "false" || v == "False" || v == "FALSE") { bad = 1; return }
            if (v ~ /^[-+]?[0-9]/ || v ~ /^[-+]?[.][0-9]/) { bad = 1; return }
            if (v ~ /[ \t]/) { bad = 1; return }
        }
        SP[ctx] = 1; VP[ctx] = v
    }
    function finish_scalar_line(p,    c) { while (p <= N) { c = substr(buf, p, 1); if (c == " " || c == "\t" || c == "\r") { p++; continue } if (c == "#") { return eol(p) } if (c == "\n") return p + 1; bad = 1; return p } return N + 1 }
    function ensure_no_deeper(p, base,    q, ls, ind, c) {
        q = p
        while (q <= N) {
            ls = q; ind = 0
            while (q <= N && substr(buf, q, 1) == " ") { ind++; q++ }
            if (q <= N && substr(buf, q, 1) == "\t") { bad = 1; return q }
            if (q > N) return N + 1
            c = substr(buf, q, 1)
            if (c == "\r" || c == "\n") { q = eol(q); continue }
            if (c == "#") { q = eol(q); continue }
            if (ind > base) { bad = 1; return ls }
            return ls
        }
        return N + 1
    }
    function peek_content(start,    q, ind, c) {
        q = start
        while (q <= N) {
            ind = 0
            while (q <= N && substr(buf, q, 1) == " ") { ind++; q++ }
            if (q <= N && substr(buf, q, 1) == "\t") { bad = 1; return N + 1 }
            if (q > N) return N + 1
            c = substr(buf, q, 1)
            if (c == "\r" || c == "\n") { q++; continue }
            if (c == "#") { q = eol(q); continue }
            PL_START = q; PL_IND = ind
            return q
        }
        return N + 1
    }
    function read_key(p, infl,    c, e, qpos, st, k) {
        RK = ""; RQ = 0; RK_FOUND = 0
        c = substr(buf, p, 1)
        if (c == "\"" || c == "\047") {
            e = qe(p, c, 1); if (!e) return N + 1
            qpos = e; e = skip_hspace(e)
            if (substr(buf, e, 1) != ":") return 0
            if (!infl && (e >= N || substr(buf, e + 1, 1) !~ /[ \t\n\r]/)) { bad = 1; return N + 1 }
            k = substr(buf, p + 1, qpos - p - 2)
            if (k == "<<") { bad = 1; return N + 1 }
            RK = k; RQ = 1; RK_FOUND = 1; return e + 1
        }
        if (c == "&" || c == "*" || c == "!" || c == "{" || c == "[" || c == "}" || c == "]" || c == "," || c == "?" || c == "|" || c == ">") { bad = 1; return N + 1 }
        st = p
        while (p <= N) {
            c = substr(buf, p, 1)
            if (c == "\n" || c == "\r") return 0
            if (c == "#" && (p == st || substr(buf, p - 1, 1) ~ /[ \t]/)) return 0
            if (c == ":" && (p >= N || substr(buf, p + 1, 1) ~ /[ \t\n\r]/)) break
            if (infl && (c == "," || c == "}" || c == "]")) return 0
            if (!infl && (c == "{" || c == "[")) { bad = 1; return N + 1 }
            p++
        }
        if (p > N || substr(buf, p, 1) != ":") return 0
        k = substr(buf, st, p - st); sub(/[ \t]+$/, "", k)
        if (k == "" || k == "<<") { bad = 1; return N + 1 }
        RK = k; RQ = 0; RK_FOUND = 1
        return p + 1
    }
    function read_plain_scalar_block(p,    st, c, v) {
        st = p
        while (p <= N) {
            c = substr(buf, p, 1)
            if (c == "\n" || c == "\r") break
            if (c == "#" && (p == st || substr(buf, p - 1, 1) ~ /[ \t]/)) break
            if (c == ":" && (p >= N || substr(buf, p + 1, 1) ~ /[ \t\n\r]/)) { bad = 1; return p }
            p++
        }
        v = substr(buf, st, p - st); sub(/[ \t]+$/, "", v)
        p = finish_scalar_line(p)
        RV = v; RQ = 0
        return p
    }
    function parse_block_header(p,    c, d, chomp, explicit) {
        c = substr(buf, p, 1)
        if (c != "|" && c != ">") { bad = 1; return p }
        BLK_MARK = c; p++; chomp = 0; explicit = 0
        while (p <= N) {
            d = substr(buf, p, 1)
            if (d == "+" || d == "-") { if (chomp) { bad = 1; return p }; chomp = 1; p++; continue }
            if (d >= "1" && d <= "9") { if (explicit) { bad = 1; return p }; explicit = 1; p++; continue }
            break
        }
        p = skip_hspace(p)
        if (p > N) return N + 1
        d = substr(buf, p, 1)
        if (d == "#") return eol(p)
        if (d == "\n" || d == "\r") return p + 1
        bad = 1; return p
    }
    function collect_block(p, base,    ls, e, raw, ind, arr, n, minind, out, i) {
        n = 0; minind = -1
        while (p <= N) {
            ls = p; e = p; while (e <= N && substr(buf, e, 1) != "\n") e++
            raw = substr(buf, p, e - p); sub(/\r$/, "", raw)
            ind = 0; while (ind < length(raw) && substr(raw, ind + 1, 1) == " ") ind++
            if (ind < length(raw) && substr(raw, ind + 1, 1) == "\t") { bad = 1; return ls }
            if (raw ~ /^[ ]*$/) { arr[++n] = ""; p = (e <= N) ? e + 1 : N + 1; continue }
            if (ind <= base) break
            if (minind < 0) minind = ind
            if (ind < minind) { bad = 1; return ls }
            arr[++n] = substr(raw, minind + 1)
            p = (e <= N) ? e + 1 : N + 1
        }
        while (n > 0 && arr[n] == "") n--
        out = ""; for (i = 1; i <= n; i++) out = (i == 1) ? arr[i] : (out "\n" arr[i])
        BLKV = out
        return p
    }
    function fm(p, ctx,    mid, c, kp, k, child, e, v, start, expect_key) {
        mid = ++mseq
        p++; expect_key = 1
        while (p <= N && !bad) {
            p = ws(p, 1)
            if (p > N) { bad = 1; return N + 1 }
            c = substr(buf, p, 1)
            if (c == "}") return p + 1
            if (!expect_key) { if (c == ",") { p++; expect_key = 1; continue }; bad = 1; return p }
            if (c == ",") { bad = 1; return p }
            if (c == "&" || c == "*" || c == "!" || c == "{" || c == "[" || c == "]" || c == "|" || c == ">") { bad = 1; return p }
            kp = read_key(p, 1); if (bad) return kp
            if (!RK_FOUND) { bad = 1; return p }
            if (!mark_key(mid, RK)) return p
            k = RK; p = kp; p = ws(p, 1)
            if (p > N) { bad = 1; return p }
            c = substr(buf, p, 1); child = child_ctx(ctx, k)
            if (c == "," || c == "}") { record_value(ctx, k, "", 0); if (c == "}") return p + 1; p++; expect_key = 1; continue }
            if (c == "{") { if (expecting(ctx, k)) { bad = 1; return p }; if (child == "agent") seen_agent = 1; p = fm(p, child); if (bad) return p; expect_key = 0; continue }
            if (c == "[") { if (expecting(ctx, k)) { bad = 1; return p }; p = skipseq(p); if (bad) return p; expect_key = 0; continue }
            if (c == "|" || c == ">") { bad = 1; return p }
            if (c == "\"" || c == "\047") { e = qe(p, c, 0); if (!e) return N + 1; v = substr(buf, p + 1, e - p - 2); if (c == "\"") v = unesc(v); record_value(ctx, k, v, 1); p = e; expect_key = 0; continue }
            if (c == "&" || c == "*" || c == "!" || c == "]" || c == "}") { bad = 1; return p }
            start = p
            while (p <= N) {
                c = substr(buf, p, 1)
                if (c == "," || c == "}" || c == "]") break
                if (c == "#" && (p == start || substr(buf, p - 1, 1) ~ /[ \t\n\r]/)) break
                if (c == "\n" || c == "\r") break
                if (c == ":" && (p >= N || substr(buf, p + 1, 1) ~ /[ \t\n\r,}\]]/)) { bad = 1; return p }
                p++
            }
            v = substr(buf, start, p - start); sub(/[ \t]+$/, "", v)
            if (v == "") { bad = 1; return p }
            record_value(ctx, k, v, 0)
            expect_key = 0
        }
        bad = 1; return N + 1
    }
    function skipseq(p,    c, e, start, expect_val, have) {
        p++; expect_val = 1; have = 0
        while (p <= N && !bad) {
            p = ws(p, 1)
            if (p > N) { bad = 1; return N + 1 }
            c = substr(buf, p, 1)
            if (c == "]") { if (expect_val == 1 && have) { bad = 1; return p }; return p + 1 }
            if (!expect_val) { if (c == ",") { p++; expect_val = 1; continue }; bad = 1; return p }
            if (c == ",") { bad = 1; return p }
            if (c == "[") { p = skipseq(p); if (bad) return p; have = 1; expect_val = 0; continue }
            if (c == "{") { p = fm(p, "other"); if (bad) return p; have = 1; expect_val = 0; continue }
            if (c == "&" || c == "*" || c == "!" || c == "|" || c == ">") { bad = 1; return p }
            if (c == "\"" || c == "\047") { e = qe(p, c, 0); if (!e) return N + 1; p = e; have = 1; expect_val = 0; continue }
            start = p
            while (p <= N) {
                c = substr(buf, p, 1)
                if (c == "," || c == "]" || c == "[") break
                if (c == "}" || c == "{") { bad = 1; return p }
                if (c == "#" && (p == start || substr(buf, p - 1, 1) ~ /[ \t\n\r]/)) break
                if (c == "\n" || c == "\r") break
                if (c == ":" && (p >= N || substr(buf, p + 1, 1) ~ /[ \t\n\r,}\]]/)) { bad = 1; return p }
                if ((c == "&" || c == "*" || c == "!") && (p == start || substr(buf, p - 1, 1) ~ /[ \t\n\r,\[]/)) { bad = 1; return p }
                p++
            }
            if (p == start) { bad = 1; return p }
            have = 1; expect_val = 0
        }
        bad = 1; return N + 1
    }
    function parse_block_key_value(p, ind, ctx, k,    c, c2, e, v, np) {
        p = skip_hspace(p)
        c = (p <= N) ? substr(buf, p, 1) : ""
        if (c == "\r") c = ""
        if (c == "\n") { p = p + 1; c = "" }
        else if (c == "#") { p = eol(p); c = "" }
        if (c == "") {
            if (expecting(ctx, k)) {
                if (peek_content(p) > N || PL_IND <= ind) { record_value(ctx, k, "", 0); return p }
                c2 = substr(buf, PL_START, 1)
                if (c2 == "-" && (PL_START == N || substr(buf, PL_START + 1, 1) ~ /[ \t\n\r]/)) { bad = 1; return PL_START }
                if (c2 == "?" && (PL_START == N || substr(buf, PL_START + 1, 1) ~ /[ \t\n\r]/)) { bad = 1; return PL_START }
                if (c2 == "{" || c2 == "[" || c2 == "&" || c2 == "*" || c2 == "!") { bad = 1; return PL_START }
                if (c2 == "|" || c2 == ">") {
                    if (k == "auto_upgrade" || c2 == ">") { bad = 1; return PL_START }
                    np = parse_block_header(PL_START); if (bad) return np
                    np = collect_block(np, ind); if (bad) return np
                    SP[ctx] = 1; VP[ctx] = BLKV; return np
                }
                if (c2 == "\"" || c2 == "\047") {
                    e = qe(PL_START, c2, 0); if (!e) return N + 1
                    v = substr(buf, PL_START + 1, e - PL_START - 2); if (c2 == "\"") v = unesc(v)
                    np = finish_scalar_line(e); if (bad) return np
                    record_value(ctx, k, v, 1); if (bad) return np
                    return ensure_no_deeper(np, ind)
                }
                np = read_plain_scalar_block(PL_START); if (bad) return np
                v = RV; record_value(ctx, k, v, 0); if (bad) return np
                return ensure_no_deeper(np, ind)
            }
            bd++; bi[bd] = ind; bs[bd] = child_ctx(ctx, k); bid[bd] = ++mseq
            return p
        }
        if (expecting(ctx, k)) {
            if (c == "&" || c == "*" || c == "!" || c == "{" || c == "[" || c == "}" || c == "]" || c == ",") { bad = 1; return p }
            if (c == "|" || c == ">") {
                if (k == "auto_upgrade" || c == ">") { bad = 1; return p }
                np = parse_block_header(p); if (bad) return np
                np = collect_block(np, ind); if (bad) return np
                SP[ctx] = 1; VP[ctx] = BLKV; return np
            }
            if (c == "\"" || c == "\047") {
                e = qe(p, c, 0); if (!e) return N + 1
                v = substr(buf, p + 1, e - p - 2); if (c == "\"") v = unesc(v)
                np = finish_scalar_line(e); if (bad) return np
                record_value(ctx, k, v, 1); if (bad) return np
                return ensure_no_deeper(np, ind)
            }
            np = read_plain_scalar_block(p); if (bad) return np
            v = RV; record_value(ctx, k, v, 0); if (bad) return np
            return ensure_no_deeper(np, ind)
        }
        if (c == "&" || c == "*" || c == "!" || c == "}" || c == "]" || c == ",") { bad = 1; return p }
        if (c == "|" || c == ">") { np = parse_block_header(p); if (bad) return np; return collect_block(np, ind) }
        if (c == "{" || c == "[") {
            if (c == "{") { if (child_ctx(ctx, k) == "agent") seen_agent = 1; np = fm(p, child_ctx(ctx, k)) } else np = skipseq(p)
            if (bad) return np
            np = finish_scalar_line(np); if (bad) return np
            return ensure_no_deeper(np, ind)
        }
        if (c == "\"" || c == "\047") { e = qe(p, c, 0); if (!e) return N + 1; np = finish_scalar_line(e); if (bad) return np; return ensure_no_deeper(np, ind) }
        np = read_plain_scalar_block(p); if (bad) return np
        return ensure_no_deeper(np, ind)
    }
    function process_line_content(p, ind, ctx,    c, kp, e, np) {
        c = substr(buf, p, 1)
        if (c == "{" || c == "[") {
            if (bd == 1 && ctx == "root") {
                if (c == "[") { bad = 1; return p }
                p = fm(p, "root"); if (bad) return p
                p = finish_scalar_line(p); if (bad) return p
                root_flow_done = 1; return p
            }
            if (c == "{") { if (ctx == "agent") seen_agent = 1; p = fm(p, ctx) } else p = skipseq(p)
            if (bad) return p
            p = finish_scalar_line(p); if (bad) return p
            return ensure_no_deeper(p, bi[bd])
        }
        if (c == "|" || c == ">") { if (bd == 1 && ctx == "root") { bad = 1; return p }; np = parse_block_header(p); if (bad) return np; return collect_block(np, bi[bd]) }
        if (c == "}" || c == "]") { bad = 1; return p }
        kp = read_key(p, 0); if (bad) return kp
        if (RK_FOUND) {
            if (ctx == "agent") seen_agent = 1
            if (!mark_key(bid[bd], RK)) return kp
            return parse_block_key_value(kp, ind, ctx, RK)
        }
        if (bd == 1 && ctx == "root") { bad = 1; return p }
        if (c == "&" || c == "*" || c == "!") { bad = 1; return p }
        if (c == "\"" || c == "\047") { e = qe(p, c, 0); if (!e) return N + 1; return finish_scalar_line(e) }
        return read_plain_scalar_block(p)
    }
    END {
        N = length(buf); p = 1; bd = 1; bi[1] = -1; bs[1] = "root"; mseq = 0; bid[1] = ++mseq; bad = 0; seen_agent = 0; root_flow_done = 0
        while (p <= N && !bad) {
            ind = 0
            while (p <= N && substr(buf, p, 1) == " ") { ind++; p++ }
            if (p <= N && substr(buf, p, 1) == "\t") { bad = 1; break }
            if (p > N) break
            c = substr(buf, p, 1)
            if (c == "\r" || c == "\n") { p++; continue }
            if (c == "#") { p = eol(p); continue }
            if (root_flow_done) { bad = 1; break }
            while (bd > 1 && ind <= bi[bd]) bd--
            ctx = bs[bd]
            if (c == "-" && (p == N || substr(buf, p + 1, 1) ~ /[ \t\n\r]/)) {
                if (bd == 1 && ctx == "root") { bad = 1; break }
                dash_done = 0
                while (c == "-" && (p == N || substr(buf, p + 1, 1) ~ /[ \t\n\r]/)) {
                    bd++; bi[bd] = ind; bs[bd] = "other"; bid[bd] = ++mseq; ctx = "other"
                    p++; ind++
                    while (p <= N && (substr(buf, p, 1) == " " || substr(buf, p, 1) == "\t")) {
                        if (substr(buf, p, 1) == "\t") { bad = 1; break }
                        ind++; p++
                    }
                    if (bad) break
                    if (p > N) { dash_done = 1; break }
                    c = substr(buf, p, 1)
                    if (c == "\r" || c == "\n" || c == "#") { p = eol(p); dash_done = 1; break }
                }
                if (bad) break
                if (dash_done) continue
                p = process_line_content(p, ind, ctx)
                continue
            }
            p = process_line_content(p, ind, ctx)
        }
        if (bad) exit 1
        base = seen_agent ? "agent" : "root"
        a = SA[base] ? VA[base] : 0
        kind = "none"; pk = ""
        if (SP[base]) {
            pk = VP[base]
            sub(/^[ \t\r\n]+/, "", pk); sub(/[ \t\r\n]+$/, "", pk)
            if (pk == "") exit 1
            if (index(pk, "-----BEGIN ") > 0) kind = "pem"; else kind = "path"
        }
        print "auto=" a
        print "pubkey=" kind
        if (kind != "none") print pk
    }' "$1"
}
parse_existing_upgrade_policy() {
    policy=$1
    first=${policy%%"$NL"*}
    rest=${policy#*"$NL"}
    [ "$rest" != "$policy" ] || die "unable to determine existing upgrade policy in $CONFIG_FILE"
    second=${rest%%"$NL"*}
    third=${rest#*"$NL"}
    case "$first" in
        auto=0) DETECTED_AUTO_UPGRADE=0 ;;
        auto=1) DETECTED_AUTO_UPGRADE=1 ;;
        *) die "unable to determine existing auto_upgrade in $CONFIG_FILE" ;;
    esac
    DETECTED_UPGRADE_PUBKEY=""
    DETECTED_UPGRADE_PUBKEY_IS_PEM=0
    case "$second" in
        pubkey=none) ;;
        pubkey=pem|pubkey=path)
            [ "$third" != "$rest" ] || die "unable to determine existing upgrade_pubkey in $CONFIG_FILE"
            [ -n "$third" ] || die "existing upgrade_pubkey in $CONFIG_FILE is empty"
            DETECTED_UPGRADE_PUBKEY=$third
            if [ "$second" = "pubkey=pem" ]; then DETECTED_UPGRADE_PUBKEY_IS_PEM=1; fi
            ;;
        *) die "unable to determine existing upgrade_pubkey in $CONFIG_FILE" ;;
    esac
}
sig_url() {
    case "$1" in
        *\?*) printf '%s.sig?%s' "${1%%\?*}" "${1#*\?}" ;;
        *) printf '%s.sig' "$1" ;;
    esac
}
decode_base64_file_to_file() {
    in=$1; out=$2
    if command -v base64 >/dev/null 2>&1; then
        base64 -d < "$in" > "$out" 2>/dev/null
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read(), validate=True))' < "$in" > "$out" 2>/dev/null
    else
        return 1
    fi
}
decode_base64_string_to_file() {
    encoded=$1; out=$2
    if command -v base64 >/dev/null 2>&1; then
        printf '%s' "$encoded" | base64 -d > "$out" 2>/dev/null
    elif command -v python3 >/dev/null 2>&1; then
        printf '%s' "$encoded" | python3 -c 'import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read(), validate=True))' > "$out" 2>/dev/null
    else
        return 1
    fi
}
prepare_upgrade_pubkey() {
    __pk_value=$1
    __pk_is_pem=$2
    [ -n "$__pk_value" ] || return 0
    command -v openssl >/dev/null 2>&1 || die "upgrade_pubkey verification requires openssl"
    if [ -z "$KEY_TMP" ]; then KEY_TMP=$(mktemp); fi
    chmod 0600 "$KEY_TMP" || die "unable to secure upgrade_pubkey snapshot"
    if [ "$__pk_is_pem" -eq 1 ]; then
        case "$__pk_value" in *"-----BEGIN PUBLIC KEY-----"*) ;; *) die "--upgrade-pubkey inline PEM must be a PUBLIC KEY block" ;; esac
        case "$__pk_value" in *"-----END PUBLIC KEY-----"*) ;; *) die "--upgrade-pubkey inline PEM must be a PUBLIC KEY block" ;; esac
        printf '%s\n' "$__pk_value" > "$KEY_TMP" || die "unable to snapshot upgrade_pubkey"
    else
        validate_abs_path "--upgrade-pubkey" "$__pk_value" 0
        __pk_value=$(normalize_posix_path "$__pk_value")
        case "$__pk_value" in
            /var/lib/vulnfrog-agent|/var/lib/vulnfrog-agent/*|/var/lib/vulnfrog|/var/lib/vulnfrog/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*|/home|/home/*|/root|/root/*)
                die "--upgrade-pubkey must not be inside an untrusted location" ;;
        esac
        command -v stat >/dev/null 2>&1 || die "stat is required to validate upgrade_pubkey path trust"
        __pk_real_uid=$(stat -c '%u' "$KEY_TMP" 2>/dev/null) || die "unable to inspect upgrade_pubkey snapshot"
        __pk_cur=""
        __pk_rest=${__pk_value#/}
        while [ -n "$__pk_rest" ]; do
            __pk_comp=${__pk_rest%%/*}
            case "$__pk_rest" in */*) __pk_rest=${__pk_rest#*/} ;; *) __pk_rest="" ;; esac
            __pk_cur="${__pk_cur}/${__pk_comp}"
            [ ! -L "$__pk_cur" ] || die "upgrade_pubkey must not use symlinks: $__pk_value"
            if [ -n "$__pk_rest" ]; then
                [ -d "$__pk_cur" ] || die "upgrade_pubkey directory not found: $__pk_cur"
            else
                [ -f "$__pk_cur" ] || die "upgrade_pubkey file not found: $__pk_value"
            fi
            __pk_mode=$(stat -c '%a' "$__pk_cur" 2>/dev/null) || die "unable to inspect upgrade_pubkey path: $__pk_cur"
            __pk_uid=$(stat -c '%u' "$__pk_cur" 2>/dev/null) || die "unable to inspect upgrade_pubkey path: $__pk_cur"
            case "$__pk_mode" in ""|*[!0-7]*) die "unable to inspect upgrade_pubkey permissions: $__pk_cur" ;; esac
            [ "${#__pk_mode}" -ge 3 ] || die "unable to inspect upgrade_pubkey permissions: $__pk_cur"
            __pk_grp=${__pk_mode%?}
            __pk_oth=${__pk_mode#"${__pk_mode%?}"}
            __pk_grp=${__pk_grp#"${__pk_grp%?}"}
            case "$__pk_grp" in 2|3|6|7) die "upgrade_pubkey path must not be group-writable: $__pk_cur" ;; esac
            case "$__pk_oth" in 2|3|6|7) die "upgrade_pubkey path must not be world-writable: $__pk_cur" ;; esac
            if [ "$__pk_real_uid" = "0" ] && [ "$__pk_uid" != "0" ]; then
                die "upgrade_pubkey path must be owned by root: $__pk_cur"
            fi
        done
        __pk_size=$(wc -c < "$__pk_cur" 2>/dev/null | tr -d ' \t') || die "unable to inspect upgrade_pubkey file: $__pk_value"
        case "$__pk_size" in ""|*[!0-9]*) die "unable to inspect upgrade_pubkey file: $__pk_value" ;; esac
        [ "$__pk_size" -gt 0 ] || die "upgrade_pubkey file is empty: $__pk_value"
        [ "$__pk_size" -le 16384 ] || die "upgrade_pubkey file exceeds 16384 bytes: $__pk_value"
        cat "$__pk_cur" > "$KEY_TMP" || die "unable to read upgrade_pubkey: $__pk_value"
    fi
    __pk_size=$(wc -c < "$KEY_TMP" 2>/dev/null | tr -d ' \t') || die "unable to inspect upgrade_pubkey snapshot"
    case "$__pk_size" in ""|*[!0-9]*) die "unable to inspect upgrade_pubkey snapshot" ;; esac
    [ "$__pk_size" -gt 0 ] || die "upgrade_pubkey is empty"
    [ "$__pk_size" -le 16384 ] || die "upgrade_pubkey exceeds 16384 bytes"
    key_text=$(openssl pkey -pubin -in "$KEY_TMP" -text -noout 2>/dev/null) || die "upgrade_pubkey must be a valid ECDSA P-256 public key"
    case "$key_text" in *"Public-Key: (256 bit)"*) ;; *) die "upgrade_pubkey must be an ECDSA P-256 public key" ;; esac
    case "$key_text" in *prime256v1*|*"P-256"*) ;; *) die "upgrade_pubkey must be an ECDSA P-256 public key" ;; esac
}
verify_ecdsa_signature() {
    sig_file=$1
    [ -s "$sig_file" ] || return 1
    if openssl dgst -sha256 -verify "$KEY_TMP" -signature "$sig_file" "$CHECKSUM_TMP" >/dev/null 2>&1; then return 0; fi
    if [ -z "$KEY_B64_TMP" ]; then KEY_B64_TMP=$(mktemp); fi
    if [ -z "$KEY_DER_TMP" ]; then KEY_DER_TMP=$(mktemp); fi
    tr -d ' \t\r\n' < "$sig_file" > "$KEY_B64_TMP" 2>/dev/null || return 1
    [ -s "$KEY_B64_TMP" ] || return 1
    decode_base64_file_to_file "$KEY_B64_TMP" "$KEY_DER_TMP" || return 1
    [ -s "$KEY_DER_TMP" ] || return 1
    openssl dgst -sha256 -verify "$KEY_TMP" -signature "$KEY_DER_TMP" "$CHECKSUM_TMP" >/dev/null 2>&1
}
acquire_upgrade_lock() {
    command -v flock >/dev/null 2>&1 || die "flock is required to serialize agent installs and upgrades"
    install -d -m 0700 "$UPGRADE_STATE_DIR" || die "unable to create $UPGRADE_STATE_DIR"
    exec 9>"$UPGRADE_STATE_DIR/upgrade.lock" || die "unable to open $UPGRADE_STATE_DIR/upgrade.lock"
    chmod 0600 "$UPGRADE_STATE_DIR/upgrade.lock" 2>/dev/null || true
    flock -x 9 || die "unable to acquire upgrade lock $UPGRADE_STATE_DIR/upgrade.lock"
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
check_download_size() {
    __dl_file=$1; __dl_max=$2
    __dl_size=$(wc -c < "$__dl_file" 2>/dev/null | tr -d ' \t') || die "unable to determine downloaded file size"
    case "$__dl_size" in ""|*[!0-9]*) die "unable to determine downloaded file size" ;; esac
    [ "$__dl_size" -le "$__dl_max" ] || die "download exceeded size limit ($__dl_size > $__dl_max bytes)"
}
curl_pinned_http_download() {
    url=$1; dest=$2; max_time=$3; max_bytes=$4; cur_url=$url; hops=0
    while [ "$hops" -le 10 ]; do
        case "$cur_url" in
            https://*)
                curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time "$max_time" --max-filesize "$max_bytes" -o "$dest" -- "$cur_url" 2>/dev/null
                return $? ;;
        esac
        HDR_TMP=$(mktemp)
        if ! curl -fsS --proto '=http' --max-redirs 0 --connect-timeout 15 --max-time "$max_time" --max-filesize "$max_bytes" -D "$HDR_TMP" -o "$dest" -- "$cur_url" 2>/dev/null; then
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
wget_attempt() {
    __wa_mode=$1; __wa_dest=$2; __wa_url=$3; __wa_hdr=$4; __wa_max_time=$5; __wa_max_bytes=$6
    if [ "$__wa_mode" = "https" ]; then
        set -- wget -q --https-only --max-redirect=0 --connect-timeout=15 --timeout="$__wa_max_time" --tries=1 -S -O - -- "$__wa_url"
    else
        set -- wget -q --max-redirect=0 --connect-timeout=15 --timeout="$__wa_max_time" --tries=1 -S -O - -- "$__wa_url"
    fi
    __wa_rc_file=$(mktemp)
    __wa_limit=$((__wa_max_time + 5))
    __wa_cap=$((__wa_max_bytes + 1))
    {
        __wa_rc=0
        timeout "$__wa_limit" "$@" 2>"$__wa_hdr" || __wa_rc=$?
        printf '%s\n' "$__wa_rc" > "$__wa_rc_file"
    } | head -c "$__wa_cap" > "$__wa_dest"
    __wa_rc=$(cat "$__wa_rc_file" 2>/dev/null || true)
    rm -f "$__wa_rc_file"
    __wa_size=$(wc -c < "$__wa_dest" 2>/dev/null | tr -d ' \t') || return 1
    case "$__wa_size" in ""|*[!0-9]*) return 1 ;; esac
    if [ "$__wa_size" -gt "$__wa_max_bytes" ]; then
        die "download exceeded size limit ($__wa_size > $__wa_max_bytes bytes)"
    fi
    case "$__wa_rc" in ""|*[!0-9]*) return 1 ;; esac
    [ "$__wa_rc" -eq 0 ] || return "$__wa_rc"
    return 0
}
wget_download() {
    url=$1; dest=$2; allow_http=$3; max_time=$4; max_bytes=$5; cur_url=$url; hops=0
    while [ "$hops" -le 10 ]; do
        cur_scheme=https
        case "$cur_url" in http://*) cur_scheme=http ;; esac
        HDR_TMP=$(mktemp)
        if wget_attempt "$cur_scheme" "$dest" "$cur_url" "$HDR_TMP" "$max_time" "$max_bytes"; then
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
download() { url=$1; dest=$2; allow_http=${3:-0}; max_time=${4:-120}; max_bytes=${5:-134217728}; try_download "$url" "$dest" "$allow_http" "$max_time" "$max_bytes" || die "unable to download $url"; }
try_download() {
    url=$1
    dest=$2
    allow_http=${3:-0}
    max_time=${4:-120}
    max_bytes=${5:-134217728}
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
    rc=0
    if command -v curl >/dev/null 2>&1; then
        if [ "$use_http" -eq 1 ]; then
            curl_pinned_http_download "$url" "$dest" "$max_time" "$max_bytes" || rc=$?
        else
            curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time "$max_time" --max-filesize "$max_bytes" -o "$dest" -- "$url" 2>/dev/null || rc=$?
        fi
    elif command -v wget >/dev/null 2>&1; then
        if ! wget_supports_safe_redirects; then
            die "installed wget cannot enforce safe redirect limits (missing --https-only/--max-redirect); install curl or GNU wget"
        fi
        if ! command -v timeout >/dev/null 2>&1; then
            die "installed wget requires timeout to enforce download deadlines; install curl or coreutils timeout"
        fi
        if ! command -v head >/dev/null 2>&1; then
            die "installed wget requires head to bound download sizes; install curl or coreutils head"
        fi
        wget_download "$url" "$dest" "$use_http" "$max_time" "$max_bytes" || rc=$?
    else
        die "curl or wget is required to download the agent"
    fi
    [ "$rc" -eq 0 ] || return 1
    check_download_size "$dest" "$max_bytes"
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
    if [ "$MANDATORY_VERIFY" -eq 1 ] && [ -z "$VERIFY_PUBKEY" ]; then verify=1; fi
    case "$checksums_url" in
        https://github.com/lilfrogdev/vulnfrog/releases/*)
            if [ "$MANDATORY_VERIFY" -eq 0 ] && [ -z "$VERIFY_PUBKEY" ] && command -v cosign >/dev/null 2>&1; then verify=1; fi
            ;;
    esac
    if [ -n "$VERIFY_PUBKEY" ]; then
        if [ -z "$SIG_TMP" ]; then SIG_TMP=$(mktemp); fi
        download "$(sig_url "$checksums_url")" "$SIG_TMP" 0 30 4096
        verify_ecdsa_signature "$SIG_TMP" || die "ECDSA signature verification failed for $checksums_url"
    elif [ "$verify" -eq 1 ]; then
        command -v cosign >/dev/null 2>&1 || die "signature verification requires cosign"
        if [ -z "$BUNDLE_TMP" ]; then BUNDLE_TMP=$(mktemp); fi
        download "$(sigstore_url "$checksums_url")" "$BUNDLE_TMP" 0 30 262144
        cosign verify-blob --bundle "$BUNDLE_TMP" \
            --certificate-identity-regexp '^https://github\.com/lilfrogdev/vulnfrog/\.github/workflows/release\.yml@refs/tags/v.*$' \
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' "$CHECKSUM_TMP" || die "signature verification failed"
    fi
    rc=0
    EXPECTED=$(awk -v f="vulnfrog-agent-linux-${ARCH}" '
    function last_index(s, t,    pos, idx, rest) { pos = 0; rest = s; while ((idx = index(rest, t)) > 0) { pos += idx; rest = substr(rest, idx + length(t)) } return pos }
    {
        line = $0
        sub(/\r$/, "", line)
        if (line == "") next
        if (length(line) >= 64) {
            digest = substr(line, 1, 64)
            rest = substr(line, 65)
            if (rest == "  " f || rest == " *" f) {
                if (digest !~ /^[0-9A-Fa-f]+$/) { bad = 1; next }
                count++; if (count == 1) want = tolower(digest)
                next
            }
        }
        pos = last_index(line, f)
        if (pos > 0) {
            after = substr(line, pos + length(f))
            if (after == "" || after ~ /^[ \t*]/) bad = 1
        }
    }
    END {
        if (bad || count > 1) exit 1
        if (count == 0) exit 2
        print want
    }' "$CHECKSUM_TMP") || rc=$?
    if [ "$rc" -eq 2 ]; then
        if [ "${2:-}" = probe ]; then return 0; fi
        die "no checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url"
    fi
    if [ "$rc" -ne 0 ] || [ -z "$EXPECTED" ]; then
        die "malformed or duplicate checksum entry for vulnfrog-agent-linux-${ARCH} in $checksums_url"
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
dropin_present() { [ -e "$1" ] || [ -L "$1" ]; }
render_sensor_dropin() {
    if [ "$1" -eq 0 ]; then
        printf '# Optional posture-only systemd drop-in: /etc/systemd/system/vulnfrog-agent.service.d/posture-only.conf\n'
    fi
    printf '[Service]\nCapabilityBoundingSet=\n'
    if [ "$1" -eq 0 ]; then
        printf 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN\nEnvironment=VULNFROG_ENABLE_EBPF=false\n'
    else
        printf 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON\nEnvironment=VULNFROG_ENABLE_EBPF=true\n'
        if [ "$2" -eq 1 ]; then printf 'Environment=VULNFROG_ENABLE_LOGS=true\n'; fi
    fi
}
managed_dropin() {
    [ ! -L "$1" ] && [ -f "$1" ] || return 1
    case "$1" in
        "$POSTURE_UNIT") render_sensor_dropin 0 0 | cmp -s - "$1" ;;
        "$SENSORS_UNIT") render_sensor_dropin 1 0 | cmp -s - "$1" || render_sensor_dropin 1 1 | cmp -s - "$1" ;;
        "$EBPF_UNIT") [ "$(sed '/^#/d' "$1")" = "$(render_sensor_dropin 1 0)" ] ;;
    esac
}
remove_managed_dropin() {
    if managed_dropin "$1"; then rm -f "$1"; CHANGED=1; fi
}
install_sensor_dropin() {
    if dropin_present "$1" && ! managed_dropin "$1"; then
        printf 'vulnfrog-install: preserving operator drop-in %s\n' "$1" >&2
        return
    fi
    install -d -m 0755 "$DROPIN_DIR"
    TMP_DROPIN=$(mktemp "$DROPIN_DIR/.sensor.XXXXXX")
    render_sensor_dropin "$ENABLE_EBPF" "$ENABLE_LOGS" > "$TMP_DROPIN"
    reconcile "$TMP_DROPIN" "$1" 0644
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
  --verify-signature          Require digital signature verification of SHA256SUMS
  --enable-auto-upgrade[=true|false]  Enable opt-in local systemd auto-upgrade timer
  --upgrade-wave <canary|standard|late>  Auto-upgrade rollout wave (default: standard)
  --upgrade-pubkey <path|pem> Pin an ECDSA P-256 release public key (path or inline PEM)
  --upgrade-pubkey-b64 <b64>  Pin an ECDSA P-256 release public key as base64 PEM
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
  --enable-ebpf[=true|false]  Enable the eBPF sensor (default: true)
  --disable-ebpf              Disable the sensor and restrict systemd capabilities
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
ENABLE_EBPF=1
EBPF_SET=0
FIM_BLOCK=""
CANARY_BLOCK=""
SHA256=""
CHECKSUMS_URL=""
CHECKSUMS_URL_SET=0
SKIP_CHECKSUM=0
VERIFY_SIGNATURE=0
ENABLE_AUTO_UPGRADE=""
UPGRADE_WAVE=""
UPGRADE_PUBKEY=""
UPGRADE_PUBKEY_IS_PEM=0
VERIFY_PUBKEY=""
VERIFY_PUBKEY_IS_PEM=0
MANDATORY_VERIFY=0
DETECTED_AUTO_UPGRADE=0
DETECTED_UPGRADE_PUBKEY=""
DETECTED_UPGRADE_PUBKEY_IS_PEM=0
EXISTING_AUTO_UPGRADE=0
EXISTING_UPGRADE_PUBKEY=""
EXISTING_UPGRADE_PUBKEY_IS_PEM=0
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
        --version=*|--download-url=*|--sha256=*|--checksums-url=*|--workspace=*|--server=*|--interval=*|--fast-interval=*|--inventory-interval=*|--heartbeat=*|--tag=*|--fim-path=*|--canary-path=*|--log-path=*|--logs-interval=*|--log-cursor=*|--journald-fallback=*|--log-max-bytes=*|--log-max-events=*|--runtime-interval=*|--tls-paths=*|--tls-endpoints=*|--use-default-tls-paths=*|--docker-socket=*|--podman-socket=*|--retain-process-args=*|--tls-min-version=*|--agent-tls-min-version=*|--enable-auto-upgrade=*|--upgrade-wave=*|--upgrade-pubkey=*|--upgrade-pubkey-b64=*)
            option=${1%%=*}
            value=${1#*=}
            shift
            set -- "$option" "$value" "$@"
            ;;
        --upgrade) UPGRADE=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --purge) PURGE=1; shift ;;
        --verify-signature) VERIFY_SIGNATURE=1; shift ;;
        --enable-auto-upgrade)
            auto_val=true
            if [ $# -ge 2 ]; then case "$2" in true|false) auto_val=$2; shift ;; esac; fi
            case "$auto_val" in
                true) ENABLE_AUTO_UPGRADE=1 ;;
                false) ENABLE_AUTO_UPGRADE=0 ;;
                *) die "--enable-auto-upgrade must be true or false" ;;
            esac
            CONFIG_FLAGS_SET=1; shift
            ;;
        --upgrade-wave)
            [ $# -ge 2 ] || die "--upgrade-wave requires canary, standard, or late"
            wave_val=$(printf '%s' "$2" | tr 'A-Z' 'a-z')
            case "$wave_val" in
                canary|standard|late) UPGRADE_WAVE=$wave_val ;;
                *) die "--upgrade-wave must be canary, standard, or late" ;;
            esac
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        --upgrade-pubkey)
            [ $# -ge 2 ] || die "--upgrade-pubkey requires a path or inline PEM"
            pubkey_val=$2
            [ -n "$pubkey_val" ] || die "--upgrade-pubkey must not be empty"
            case "$pubkey_val" in
                *"-----BEGIN PUBLIC KEY-----"*)
                    case "$pubkey_val" in *"-----END PUBLIC KEY-----"*) ;; *) die "--upgrade-pubkey inline PEM must be a PUBLIC KEY block" ;; esac
                    UPGRADE_PUBKEY=$(printf '%s' "$pubkey_val"); UPGRADE_PUBKEY_IS_PEM=1
                    ;;
                *"-----BEGIN "*|*"-----END "*)
                    die "--upgrade-pubkey inline PEM must be a PUBLIC KEY block"
                    ;;
                *)
                    validate_abs_path "--upgrade-pubkey" "$pubkey_val" 0
                    UPGRADE_PUBKEY=$(normalize_posix_path "$pubkey_val")
                    case "$UPGRADE_PUBKEY" in
                        /var/lib/vulnfrog-agent|/var/lib/vulnfrog-agent/*|/var/lib/vulnfrog|/var/lib/vulnfrog/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*|/dev/shm|/dev/shm/*|/home|/home/*|/root|/root/*)
                            die "--upgrade-pubkey must not be inside an untrusted location" ;;
                    esac
                    UPGRADE_PUBKEY_IS_PEM=0
                    ;;
            esac
            CONFIG_FLAGS_SET=1; shift 2
            ;;
        --upgrade-pubkey-b64)
            [ $# -ge 2 ] || die "--upgrade-pubkey-b64 requires base64 PEM"
            b64_val=$2
            case "$b64_val" in ""|*[!A-Za-z0-9+/=]*) die "--upgrade-pubkey-b64 must be valid base64" ;; esac
            PUBKEY_B64_TMP=$(mktemp)
            decode_base64_string_to_file "$b64_val" "$PUBKEY_B64_TMP" || die "invalid --upgrade-pubkey-b64 value"
            decoded_pubkey=$(cat "$PUBKEY_B64_TMP")
            case "$decoded_pubkey" in *"-----BEGIN PUBLIC KEY-----"*) ;; *) die "--upgrade-pubkey-b64 must decode to a PUBLIC KEY PEM block" ;; esac
            case "$decoded_pubkey" in *"-----END PUBLIC KEY-----"*) ;; *) die "--upgrade-pubkey-b64 must decode to a PUBLIC KEY PEM block" ;; esac
            UPGRADE_PUBKEY=$decoded_pubkey; UPGRADE_PUBKEY_IS_PEM=1
            CONFIG_FLAGS_SET=1; shift 2
            ;;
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
        --enable-ebpf|--enable-ebpf=*|--disable-ebpf|--disable-ebpf=*)
            case "$1" in
                --enable-ebpf|--enable-ebpf=true|--disable-ebpf=false) ebpf_value=1 ;;
                --disable-ebpf|--disable-ebpf=true|--enable-ebpf=false) ebpf_value=0 ;;
                *) die "eBPF flags require true or false" ;;
            esac
            if [ "$EBPF_SET" -eq 1 ] && [ "$ENABLE_EBPF" -ne "$ebpf_value" ]; then
                die "--enable-ebpf conflicts with --disable-ebpf"
            fi
            ENABLE_EBPF=$ebpf_value; EBPF_SET=1; CONFIG_FLAGS_SET=1; shift
            ;;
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
fi
if [ "$ENABLE_AUTO_UPGRADE" = "1" ] || [ -n "$UPGRADE_PUBKEY" ]; then
    [ "$SKIP_CHECKSUM" -eq 0 ] || die "cryptographic verification cannot be combined with --skip-checksum"
    [ -z "$SHA256" ] || die "cryptographic verification cannot be combined with --sha256"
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
    acquire_upgrade_lock
    if [ "$SYSTEMD" -eq 1 ]; then
        systemctl stop vulnfrog-agent-upgrade.timer 2>/dev/null || true
        systemctl disable vulnfrog-agent-upgrade.timer 2>/dev/null || true
        systemctl stop vulnfrog-agent-upgrade.service 2>/dev/null || true
        systemctl disable vulnfrog-agent-upgrade.service 2>/dev/null || true
        systemctl stop vulnfrog-agent 2>/dev/null || true
        systemctl disable vulnfrog-agent 2>/dev/null || true
    fi
    remove_managed_dropin "$SENSORS_UNIT"
    remove_managed_dropin "$EBPF_UNIT"
    remove_managed_dropin "$POSTURE_UNIT"
    if [ ! -L "$UNIT" ]; then rm -f "$UNIT"; fi
    rm -f "$UPGRADE_UNIT" "$UPGRADE_TIMER" "$BIN" "${BIN}.prev" "${BIN}.prev.tmp" "${BIN}".tmp.*
    rmdir "$DROPIN_DIR" 2>/dev/null || true
    if [ "$SYSTEMD" -eq 1 ]; then systemctl daemon-reload 2>/dev/null || true; fi
    if [ "$PURGE" -eq 1 ]; then
        rm -f "$CONFIG_FILE"
        rm -rf "$STATE_DIR"
        rm -f "$UPGRADE_STATE_DIR/state.json"
        rm -rf "$UPGRADE_STATE_DIR/cosign-cache"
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
EXISTING_CONFIG=0; [ -f "$CONFIG_FILE" ] && EXISTING_CONFIG=1
EXISTING_UNIT=0; [ -f "$UNIT" ] && EXISTING_UNIT=1
PRESERVE_CONFIG=0; if [ "$EXISTING_CONFIG" -eq 1 ] && [ "$REPLACE_CONFIG" -eq 0 ]; then PRESERVE_CONFIG=1; fi
EXISTING_AUTO_UPGRADE=0
EXISTING_UPGRADE_PUBKEY=""
EXISTING_UPGRADE_PUBKEY_IS_PEM=0
if [ "$EXISTING_CONFIG" -eq 1 ]; then
    POLICY=$(detect_existing_upgrade_policy "$CONFIG_FILE") || die "unable to safely inspect existing upgrade policy in $CONFIG_FILE"
    parse_existing_upgrade_policy "$POLICY"
    EXISTING_AUTO_UPGRADE=$DETECTED_AUTO_UPGRADE
    EXISTING_UPGRADE_PUBKEY=$DETECTED_UPGRADE_PUBKEY
    EXISTING_UPGRADE_PUBKEY_IS_PEM=$DETECTED_UPGRADE_PUBKEY_IS_PEM
fi
if [ "$PRESERVE_CONFIG" -eq 1 ] && [ -n "$UPGRADE_PUBKEY" ] && [ -n "$EXISTING_UPGRADE_PUBKEY" ] && [ "$UPGRADE_PUBKEY" != "$EXISTING_UPGRADE_PUBKEY" ]; then
    die "existing upgrade_pubkey differs from --upgrade-pubkey; pass --replace-agent-config to rewrite"
fi
VERIFY_PUBKEY=$UPGRADE_PUBKEY
VERIFY_PUBKEY_IS_PEM=$UPGRADE_PUBKEY_IS_PEM
if [ -z "$VERIFY_PUBKEY" ] && [ -n "$EXISTING_UPGRADE_PUBKEY" ]; then
    VERIFY_PUBKEY=$EXISTING_UPGRADE_PUBKEY
    VERIFY_PUBKEY_IS_PEM=$EXISTING_UPGRADE_PUBKEY_IS_PEM
fi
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
MANDATORY_VERIFY=0
if [ "$NEED_INSTALL" -eq 1 ]; then
    if [ "$VERIFY_SIGNATURE" -eq 1 ] || [ "$ENABLE_AUTO_UPGRADE" = "1" ] || [ -n "$VERIFY_PUBKEY" ] || [ "$EXISTING_AUTO_UPGRADE" -eq 1 ]; then
        MANDATORY_VERIFY=1
    fi
fi
if [ "$MANDATORY_VERIFY" -eq 1 ]; then
    [ "$SKIP_CHECKSUM" -eq 0 ] || die "cryptographic verification cannot be combined with --skip-checksum"
    [ -z "$SHA256" ] || die "cryptographic verification cannot be combined with --sha256"
    if [ -n "$VERIFY_PUBKEY" ]; then
        prepare_upgrade_pubkey "$VERIFY_PUBKEY" "$VERIFY_PUBKEY_IS_PEM"
    elif [ "$VERIFY_SIGNATURE" -eq 1 ]; then
        command -v cosign >/dev/null 2>&1 || die "--verify-signature requires cosign"
    else
        command -v cosign >/dev/null 2>&1 || die "mandatory cryptographic verification requires cosign"
    fi
fi
ARCH=""
case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
esac
install -d -m 0750 "$CONFIG_DIR"
install -d -m 0750 "$STATE_DIR"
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
        if try_download "$SELF_CHECKSUMS_URL" "$CHECKSUM_TMP" 0 30 262144; then
            SELF_CHECKSUMS_FOUND=1
            read_checksums "$SELF_CHECKSUMS_URL" probe
        fi
    else
        try_download "$CHECKSUMS_URL" "$CHECKSUM_TMP" 0 30 262144 || die "unable to download checksums from $CHECKSUMS_URL"
        read_checksums "$CHECKSUMS_URL"
    fi
fi
if [ "$NEED_INSTALL" -eq 1 ]; then
    TMP_FILE=$(mktemp)
    if [ "$USE_SELF_HOSTED" -eq 1 ] && try_download "${SERVER_URL}/agent/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE" "$BIN_ALLOW_HTTP" 120 134217728; then
        if [ -n "$CHECKSUM_TMP" ]; then
            [ "$SELF_CHECKSUMS_FOUND" -eq 1 ] || die "unable to download checksums from $SELF_CHECKSUMS_URL"
            [ -n "$EXPECTED" ] || die "no checksum entry for vulnfrog-agent-linux-${ARCH} in $SELF_CHECKSUMS_URL"
        fi
    else
        if [ -n "$CHECKSUM_TMP" ] && [ "$USE_SELF_HOSTED" -eq 1 ]; then
            try_download "$CHECKSUMS_URL" "$CHECKSUM_TMP" 0 30 262144 || die "unable to download checksums from $CHECKSUMS_URL"
            read_checksums "$CHECKSUMS_URL"
        fi
        if [ "$NEED_INSTALL" -eq 1 ]; then
            download "${DOWNLOAD_BASE}/vulnfrog-agent-linux-${ARCH}" "$TMP_FILE" "$BIN_ALLOW_HTTP" 120 134217728
        fi
    fi
fi
if [ "$NEED_INSTALL" -eq 1 ]; then
    [ -s "$TMP_FILE" ] || die "downloaded agent binary is empty"
    if [ -n "$EXPECTED" ]; then verify_digest "$TMP_FILE" "$EXPECTED"; fi
fi
acquire_upgrade_lock
if [ "$EXISTING_CONFIG" -eq 1 ] && [ ! -f "$CONFIG_FILE" ]; then
    die "existing $CONFIG_FILE disappeared concurrently during installation; rerun"
fi
if [ "$EXISTING_CONFIG" -eq 0 ] && [ -e "$CONFIG_FILE" ]; then
    die "agent upgrade policy changed concurrently during installation; rerun"
fi
if [ -f "$CONFIG_FILE" ]; then
    POLICY=$(detect_existing_upgrade_policy "$CONFIG_FILE") || die "unable to safely inspect existing upgrade policy in $CONFIG_FILE"
    parse_existing_upgrade_policy "$POLICY"
    if [ "$DETECTED_AUTO_UPGRADE" -ne "$EXISTING_AUTO_UPGRADE" ] || [ "$DETECTED_UPGRADE_PUBKEY" != "$EXISTING_UPGRADE_PUBKEY" ] || [ "$DETECTED_UPGRADE_PUBKEY_IS_PEM" -ne "$EXISTING_UPGRADE_PUBKEY_IS_PEM" ]; then
        die "agent upgrade policy changed concurrently during installation; rerun"
    fi
fi
if [ "$PRESERVE_CONFIG" -eq 1 ] || [ "$EBPF_SET" -eq 0 ]; then
    if dropin_present "$POSTURE_UNIT"; then
        ENABLE_EBPF=0
    elif [ "$EXISTING_CONFIG" -eq 1 ]; then
        SENSOR_STATE=$(detect_existing_sensors "$CONFIG_FILE") || die "unable to determine existing sensor settings in $CONFIG_FILE"
        case "$SENSOR_STATE" in ebpf=0*) ENABLE_EBPF=0 ;; esac
        if [ "$PRESERVE_CONFIG" -eq 1 ]; then
            case "$SENSOR_STATE" in *" logs=1") ENABLE_LOGS=1 ;; *) ENABLE_LOGS=0 ;; esac
        fi
    fi
fi
if [ "$NEED_INSTALL" -eq 1 ]; then
    STAGE_BIN="${BIN}.tmp.$$"
    install -m 0755 "$TMP_FILE" "$STAGE_BIN"
    mv -f "$STAGE_BIN" "$BIN"
    STAGE_BIN=""
    CHANGED=1
fi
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
        if [ "$ENABLE_EBPF" -eq 1 ]; then
            printf 'ebpf_enabled: true\n'
        else
            printf 'runtime:\n  enabled: false\n'
        fi
        emit_raw "retain_process_args:" "$RETAIN_PROCESS_ARGS"; emit_yaml "logs_interval:" "$LOGS_INTERVAL"; emit_yaml "log_cursor_file:" "$LOG_CURSOR"
        emit_raw "journald_fallback:" "$JOURNALD_FALLBACK"; emit_raw "log_max_bytes:" "$LOG_MAX_BYTES"; emit_raw "log_max_events:" "$LOG_MAX_EVENTS"
        emit_yaml "runtime_interval:" "$RUNTIME_INTERVAL"; emit_raw "use_default_tls_paths:" "$USE_DEFAULT_TLS_PATHS"
        emit_yaml "docker_socket:" "$DOCKER_SOCKET"; emit_yaml "podman_socket:" "$PODMAN_SOCKET"
        emit_block "tls_paths:" "$TLS_PATHS_BLOCK"; emit_block "tls_endpoints:" "$TLS_ENDPOINTS_BLOCK"
        emit_block "auth_log_paths:" "$AUTH_LOG_BLOCK"; emit_block "audit_log_paths:" "$AUDIT_LOG_BLOCK"; emit_block "firewall_log_paths:" "$FIREWALL_LOG_BLOCK"
        emit_block "fim_paths:" "$FIM_BLOCK"; emit_block "canary_paths:" "$CANARY_BLOCK"
        if [ "$ENABLE_AUTO_UPGRADE" = "1" ]; then printf 'auto_upgrade: true\n'; elif [ "$ENABLE_AUTO_UPGRADE" = "0" ]; then printf 'auto_upgrade: false\n'; fi
        emit_yaml "auto_upgrade_wave:" "$UPGRADE_WAVE"
        if [ -n "$UPGRADE_PUBKEY" ]; then
            if [ "$UPGRADE_PUBKEY_IS_PEM" -eq 1 ]; then
                printf 'upgrade_pubkey: |-\n'
                printf '%s\n' "$UPGRADE_PUBKEY" | while IFS= read -r line; do printf '  %s\n' "$line"; done
            else
                emit_yaml "upgrade_pubkey:" "$UPGRADE_PUBKEY"
            fi
        fi
        emit_block "tags:" "$TAGS_BLOCK"
    } > "$TMP_CFG"
    reconcile "$TMP_CFG" "$CONFIG_FILE" 0600
fi
if [ "$SYSTEMD" -eq 1 ] || [ -d /etc/systemd/system ]; then
    if [ ! -L "$UNIT" ] && { [ "$EXISTING_UNIT" -eq 0 ] || [ "$REPLACE_CONFIG" -eq 1 ]; }; then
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
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
UNIT
        reconcile "$TMP_UNIT" "$UNIT" 0644
    fi
    if [ "$ENABLE_EBPF" -eq 0 ]; then
        install_sensor_dropin "$POSTURE_UNIT"
        remove_managed_dropin "$SENSORS_UNIT"
        remove_managed_dropin "$EBPF_UNIT"
    else
        if [ "$PRESERVE_CONFIG" -eq 0 ]; then remove_managed_dropin "$POSTURE_UNIT"; fi
        if ! dropin_present "$POSTURE_UNIT" && ! dropin_present "$EBPF_UNIT" &&
            { [ "$PRESERVE_CONFIG" -eq 0 ] || ! dropin_present "$SENSORS_UNIT"; }; then
            install_sensor_dropin "$SENSORS_UNIT"
        fi
    fi
    if [ "$PRESERVE_CONFIG" -eq 0 ] && [ "$ENABLE_AUTO_UPGRADE" = "1" ]; then
        __saved_changed=$CHANGED
        TMP_UPGRADE_UNIT=$(mktemp "${UPGRADE_UNIT}.XXXXXX")
        cat > "$TMP_UPGRADE_UNIT" <<'UPGRADE_UNIT'
[Unit]
Description=Vulnfrog agent opt-in auto-upgrade
Documentation=https://github.com/lilfrogdev/vulnfrog
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/local/bin/vulnfrog-agent upgrade --auto --config /etc/vulnfrog/agent.yaml
TimeoutStartSec=5min
StateDirectory=vulnfrog-agent-upgrade
StateDirectoryMode=0700
ProtectSystem=strict
ReadWritePaths=/usr/local/bin /var/lib/vulnfrog-agent-upgrade
ReadOnlyPaths=/etc/vulnfrog
NoNewPrivileges=true
PrivateTmp=true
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
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UPGRADE_UNIT
        reconcile "$TMP_UPGRADE_UNIT" "$UPGRADE_UNIT" 0644
        TMP_UPGRADE_TIMER=$(mktemp "${UPGRADE_TIMER}.XXXXXX")
        cat > "$TMP_UPGRADE_TIMER" <<'UPGRADE_TIMER'
[Unit]
Description=Vulnfrog agent opt-in auto-upgrade timer
Documentation=https://github.com/lilfrogdev/vulnfrog

[Timer]
OnCalendar=*-*-* 00/6:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
UPGRADE_TIMER
        reconcile "$TMP_UPGRADE_TIMER" "$UPGRADE_TIMER" 0644
        CHANGED=$__saved_changed
        if [ "$SYSTEMD" -eq 1 ]; then
            systemctl daemon-reload
            systemctl enable --now vulnfrog-agent-upgrade.timer
        fi
    elif [ "$PRESERVE_CONFIG" -eq 0 ] && { [ "$ENABLE_AUTO_UPGRADE" = "0" ] || { [ "$REPLACE_CONFIG" -eq 1 ] && [ "$ENABLE_AUTO_UPGRADE" != "1" ]; }; }; then
        if [ -f "$UPGRADE_TIMER" ] || [ -f "$UPGRADE_UNIT" ]; then
            if [ "$SYSTEMD" -eq 1 ]; then
                systemctl stop vulnfrog-agent-upgrade.timer 2>/dev/null || true
                systemctl disable vulnfrog-agent-upgrade.timer 2>/dev/null || true
            fi
            rm -f "$UPGRADE_TIMER" "$UPGRADE_UNIT"
            if [ "$SYSTEMD" -eq 1 ]; then systemctl daemon-reload 2>/dev/null || true; fi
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
