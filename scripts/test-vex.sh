#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
gen="$repo_root/scripts/generate-vex.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() {
  echo "test-vex: $1" >&2
  exit 1
}

# 1. Default source (0 statements) omits output and removes stale artifact.
stale="$tmp/default.openvex.json"
echo '{}' > "$stale"
out="$(cd "$repo_root" && "$gen" --version 0.17.1 --timestamp 2026-01-01T00:00:00Z --output "$stale")"
[ ! -e "$stale" ] || fail "stale output was not removed"
grep -q "0 reviewed VEX statements apply to v0.17.1" <<<"$out" || fail "unexpected 0-statement message"

# SBOM fixture matched to release component.
sbom_dir="$tmp/sbom"
mkdir -p "$sbom_dir"
cat > "$sbom_dir/vulnfrog-linux-amd64.cdx.json" <<'JSON'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "name": "github.com/lilfrogdev/vulnfrog",
      "version": "v0.17.1",
      "purl": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/vulnfrog",
      "bom-ref": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/vulnfrog"
    }
  },
  "components": [
    {"purl": "pkg:golang/golang.org/x/crypto@v0.31.0"},
    {"purl": "pkg:golang/modernc.org/sqlite@v1.34.0"}
  ]
}
JSON
cat > "$sbom_dir/vulnfrog-agent-linux-amd64.cdx.json" <<'JSON'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "name": "github.com/lilfrogdev/vulnfrog",
      "version": "v0.17.1",
      "purl": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent",
      "bom-ref": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent"
    }
  },
  "components": [
    {"purl": "pkg:golang/golang.org/x/crypto@v0.31.0"}
  ]
}
JSON

# 2. Valid not_affected statement emits deterministic, valid OpenVEX v0.2.0.
src2="$tmp/src2.json"
cat > "$src2" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "role": "project maintainer",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0001"},
      "products": [
        {
          "@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/vulnfrog",
          "subcomponents": [{"@id": "pkg:golang/golang.org/x/crypto@v0.31.0"}]
        }
      ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present"
    }
  ]
}
JSON
o2a="$tmp/out2a.openvex.json"
o2b="$tmp/out2b.openvex.json"
"$gen" --source "$src2" --version 0.17.1 --sbom-dir "$sbom_dir" \
  --timestamp 2026-01-01T00:00:00Z --output "$o2a"
"$gen" --source "$src2" --version 0.17.1 --sbom-dir "$sbom_dir" \
  --timestamp 2026-01-01T00:00:00Z --output "$o2b"
cmp -s "$o2a" "$o2b" || fail "output not deterministic"
"$gen" --validate-only "$o2a"
python3 - "$o2a" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
assert doc["@context"] == "https://openvex.dev/ns/v0.2.0", doc["@context"]
assert len(doc["statements"]) == 1
PY

# 3. Valid affected statement emits and validates.
src3="$tmp/src3.json"
cat > "$src3" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0002"},
      "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1"}],
      "status": "affected",
      "action_statement": "Upgrade to v0.17.1"
    }
  ]
}
JSON
o3="$tmp/out3.openvex.json"
"$gen" --source "$src3" --version 0.17.1 --timestamp 2026-01-01T00:00:00Z --output "$o3"
"$gen" --validate-only "$o3"

# 4. Older-version statement does not match and omits artifact.
src4="$tmp/src4.json"
cat > "$src4" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0003"},
      "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.16.0"}],
      "status": "not_affected",
      "justification": "component_not_present"
    }
  ]
}
JSON
o4="$tmp/out4.openvex.json"
"$gen" --source "$src4" --version 0.17.1 --timestamp 2026-01-01T00:00:00Z --output "$o4"
[ ! -e "$o4" ] || fail "older-version statement unexpectedly matched"

# 5. Invalid not_affected missing justification and impact_statement fails.
src5="$tmp/src5.json"
cat > "$src5" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0004"},
      "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1"}],
      "status": "not_affected"
    }
  ]
}
JSON
if "$gen" --source "$src5" --version 0.17.1 --timestamp 2026-01-01T00:00:00Z --output "$tmp/out5.json" 2>/dev/null; then
  fail "not_affected without justification/impact_statement should fail"
fi

# 6. Invalid justification enum fails.
src6="$tmp/src6.json"
cat > "$src6" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0005"},
      "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1"}],
      "status": "not_affected",
      "justification": "made_up_reason"
    }
  ]
}
JSON
if "$gen" --source "$src6" --version 0.17.1 --timestamp 2026-01-01T00:00:00Z --output "$tmp/out6.json" 2>/dev/null; then
  fail "unknown justification should fail"
fi

# 7. Invalid affected missing action_statement fails.
src7="$tmp/src7.json"
cat > "$src7" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0006"},
      "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1"}],
      "status": "affected"
    }
  ]
}
JSON
if "$gen" --source "$src7" --version 0.17.1 --timestamp 2026-01-01T00:00:00Z --output "$tmp/out7.json" 2>/dev/null; then
  fail "affected without action_statement should fail"
fi

# 8. --validate-only rejects invalid OpenVEX documents.
cat > "$tmp/empty.json" <<'JSON'
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex.json",
  "author": "Test",
  "timestamp": "2026-01-01T00:00:00Z",
  "version": 1,
  "statements": []
}
JSON
if "$gen" --validate-only "$tmp/empty.json" 2>/dev/null; then
  fail "empty statements OpenVEX document should be rejected"
fi

cat > "$tmp/badctx.json" <<'JSON'
{
  "@context": "https://openvex.dev/ns/v0.1.0",
  "@id": "https://example.com/vex.json",
  "author": "Test",
  "timestamp": "2026-01-01T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0007"},
      "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1"}],
      "status": "fixed"
    }
  ]
}
JSON
if "$gen" --validate-only "$tmp/badctx.json" 2>/dev/null; then
  fail "wrong @context should be rejected"
fi

cat > "$tmp/badpurl.json" <<'JSON'
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex.json",
  "author": "Test",
  "timestamp": "2026-01-01T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0008"},
      "products": [{"@id": "not-a-purl"}],
      "status": "fixed"
    }
  ]
}
JSON
if "$gen" --validate-only "$tmp/badpurl.json" 2>/dev/null; then
  fail "non-PURL product @id should be rejected"
fi

# 9. Agent statement referencing a CLI-only dependency must not match with both SBOMs present.
src9="$tmp/src9.json"
cat > "$src9" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0009"},
      "products": [
        {
          "@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent",
          "subcomponents": [{"@id": "pkg:golang/modernc.org/sqlite@v1.34.0"}]
        }
      ],
      "status": "not_affected",
      "justification": "component_not_present"
    }
  ]
}
JSON
o9="$tmp/out9.openvex.json"
out9="$("$gen" --source "$src9" --version 0.17.1 --sbom-dir "$sbom_dir" \
  --timestamp 2026-01-01T00:00:00Z --output "$o9")"
[ ! -e "$o9" ] || fail "agent statement matched CLI-only dependency"
grep -q "0 reviewed VEX statements apply" <<<"$out9" || fail "expected agent statement omission"

# 10. Stale-version SBOM and malformed SBOM fail closed.
stale_sbom_dir="$tmp/stale-sbom"
mkdir -p "$stale_sbom_dir"
cat > "$stale_sbom_dir/vulnfrog-linux-amd64.cdx.json" <<'JSON'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "name": "github.com/lilfrogdev/vulnfrog",
      "version": "v0.16.0",
      "purl": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.16.0?type=module#cmd/vulnfrog",
      "bom-ref": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.16.0?type=module#cmd/vulnfrog"
    }
  },
  "components": [
    {"purl": "pkg:golang/golang.org/x/crypto@v0.31.0"}
  ]
}
JSON
if "$gen" --source "$src2" --version 0.17.1 --sbom-dir "$stale_sbom_dir" \
  --timestamp 2026-01-01T00:00:00Z --output "$tmp/out10.json" 2>/dev/null; then
  fail "stale-version SBOM should be rejected"
fi

bad_sbom_dir="$tmp/bad-sbom"
mkdir -p "$bad_sbom_dir"
printf '{not valid json' > "$bad_sbom_dir/broken.cdx.json"
if "$gen" --source "$src2" --version 0.17.1 --sbom-dir "$bad_sbom_dir" \
  --timestamp 2026-01-01T00:00:00Z --output "$tmp/out10b.json" 2>/dev/null; then
  fail "malformed SBOM JSON should be rejected"
fi

empty_sbom_dir="$tmp/empty-sbom"
mkdir -p "$empty_sbom_dir"
if "$gen" --source "$src2" --version 0.17.1 --sbom-dir "$empty_sbom_dir" \
  --timestamp 2026-01-01T00:00:00Z --output "$tmp/out10c.json" 2>/dev/null; then
  fail "empty --sbom-dir should be rejected"
fi

# 11. SBOM regression fixtures: per-SBOM coexistence and strict CycloneDX 1.6.
python3 - "$tmp" <<'PY'
import json
import pathlib
import sys

tmp = pathlib.Path(sys.argv[1])
base = "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module"


def sbom(entry="cmd/vulnfrog", bom_entry=None, spec="1.6", components=None):
    if bom_entry is None:
        bom_entry = entry
    if components is None:
        components = [{"purl": "pkg:golang/golang.org/x/crypto@v0.31.0"}]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": spec,
        "metadata": {
            "component": {
                "name": "github.com/lilfrogdev/vulnfrog",
                "version": "v0.17.1",
                "purl": f"{base}#{entry}",
                "bom-ref": f"{base}#{bom_entry}",
            }
        },
        "components": components,
    }


def write(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


exclusive = tmp / "exclusive-sbom"
write(
    exclusive / "vulnfrog-agent-linux-amd64.cdx.json",
    sbom(
        entry="cmd/agent",
        components=[{"purl": "pkg:golang/example.com/amd64only@v1.0.0"}],
    ),
)
write(
    exclusive / "vulnfrog-agent-linux-arm64.cdx.json",
    sbom(
        entry="cmd/agent",
        components=[{"purl": "pkg:golang/example.com/arm64only@v1.0.0"}],
    ),
)
write(
    tmp / "exclusive-src.json",
    {
        "schema": "vulnfrog-vex-source/v1",
        "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
        "document_version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-2001"},
                "products": [
                    {
                        "@id": f"{base}#cmd/agent",
                        "subcomponents": [
                            {"@id": "pkg:golang/example.com/amd64only@v1.0.0"},
                            {"@id": "pkg:golang/example.com/arm64only@v1.0.0"},
                        ],
                    }
                ],
                "status": "fixed",
            }
        ],
    },
)

negative_sboms = {
    "spec-version": sbom(spec="1.5"),
    "empty-components": sbom(components=[]),
    "malformed-dep-purl": sbom(
        components=[{"purl": "pkg:golang/foo bar"}]
    ),
    "mismatched-root-entrypoints": sbom(
        entry="cmd/vulnfrog", bom_entry="cmd/agent"
    ),
    "contradictory-dep-bom-ref": sbom(
        components=[
            {
                "purl": "pkg:golang/example.com/other@v1.0.0",
                "bom-ref": "pkg:golang/modernc.org/sqlite@v1.34.0",
            }
        ]
    ),
    "unknown-root-entrypoint": sbom(entry="cmd/unknown"),
}
for name, doc in negative_sboms.items():
    write(tmp / "neg-sbom" / name / "fixture.cdx.json", doc)
PY

o_exclusive="$tmp/out-exclusive.openvex.json"
out_exclusive="$("$gen" --source "$tmp/exclusive-src.json" --version 0.17.1 \
  --sbom-dir "$tmp/exclusive-sbom" --timestamp 2026-01-01T00:00:00Z \
  --output "$o_exclusive")"
[ ! -e "$o_exclusive" ] || fail "mutually exclusive per-SBOM dependencies matched"
grep -q "0 reviewed VEX statements apply" <<<"$out_exclusive" || fail "expected exclusive-deps omission"

for case_dir in "$tmp"/neg-sbom/*; do
  if "$gen" --source "$src2" --version 0.17.1 --sbom-dir "$case_dir" \
    --timestamp 2026-01-01T00:00:00Z --output "$tmp/neg-sbom-out.json" 2>/dev/null; then
    fail "negative SBOM $(basename "$case_dir") should be rejected"
  fi
done

# 12. Strict OpenVEX v0.2.0 validation negative fixtures.
python3 - "$tmp" <<'PY'
import copy
import json
import pathlib
import sys

tmp = pathlib.Path(sys.argv[1])


def base():
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex.json",
        "author": "Test",
        "timestamp": "2026-01-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2026-1000"},
                "products": [
                    {
                        "@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1"
                    }
                ],
                "status": "fixed",
            }
        ],
    }


def write(name, doc):
    (tmp / f"neg-{name}.json").write_text(
        json.dumps(doc, indent=2) + "\n", encoding="utf-8"
    )


(tmp / "pos-valid.json").write_text(
    json.dumps(base(), indent=2) + "\n", encoding="utf-8"
)

doc = base()
doc["statements"][0]["version"] = 1
(tmp / "pos-statement-version.json").write_text(
    json.dumps(doc, indent=2) + "\n", encoding="utf-8"
)

for idx, purl in enumerate(
    [
        "pkg:golang/",
        "pkg:golang/foo@",
        "pkg:golang/foo bar",
        "pkg:golang/foo?a=1&a=2",
    ],
    1,
):
    doc = base()
    doc["statements"][0]["products"][0]["@id"] = purl
    write(f"malformed-purl-{idx}", doc)

doc = base()
doc["@id"] = "not-an-iri"
write("non-iri-doc-id", doc)

doc = base()
stmt = doc["statements"][0]
stmt["status"] = "not_affected"
stmt["justification"] = "component_not_present"
stmt["impact_statement"] = "   "
write("whitespace-impact-statement", doc)

doc = base()
stmt = doc["statements"][0]
stmt["status"] = "affected"
stmt["action_statement"] = "  \t "
write("whitespace-action-statement", doc)

doc = base()
products = doc["statements"][0]["products"]
products.append(copy.deepcopy(products[0]))
write("duplicate-products", doc)

doc = base()
doc["statements"].append(copy.deepcopy(doc["statements"][0]))
write("duplicate-statements", doc)

doc = base()
doc["last_updated"] = "not-a-date"
write("bad-doc-last-updated", doc)

doc = base()
doc["statements"][0]["last_updated"] = "not-a-date"
write("bad-statement-last-updated", doc)

doc = base()
stmt = doc["statements"][0]
stmt["status"] = "affected"
stmt["action_statement"] = "Upgrade"
stmt["action_statement_timestamp"] = "bad"
write("bad-action-statement-timestamp", doc)

doc = base()
doc["unexpected_field"] = "x"
write("unknown-doc-field", doc)

doc = base()
doc["statements"][0]["unexpected_field"] = "x"
write("unknown-statement-field", doc)

doc = base()
doc["statements"][0]["products"][0]["unexpected_field"] = "x"
write("unknown-product-field", doc)

doc = base()
doc["@id"] = "https://example.com/%ZZ"
write("malformed-percent-escape", doc)

doc = base()
doc["@id"] = "https://"
write("invalid-iri-empty-host", doc)

doc = base()
doc["timestamp"] = "2026-01-01T00:00:00+00:75"
write("invalid-rfc3339-offset", doc)

doc = base()
doc["statements"][0]["products"][0]["identifiers"] = {"purl": "not-a-purl"}
write("invalid-identifiers-purl", doc)

doc = base()
doc["statements"][0]["products"][0]["identifiers"] = {
    "purl": "pkg:golang/github.com/other/project@v1.0.0"
}
write("mismatched-product-identifiers-purl", doc)

doc = base()
doc["@id"] = "https://example.org:badport/test"
write("bad-port-iri", doc)

doc = base()
doc["statements"][0]["products"][0]["@id"] = "pkg:golang/invalid<module>@v1"
write("angle-bracket-purl", doc)

doc = base()
stmt = doc["statements"][0]
stmt["@id"] = "https://example.com/stmt-1"
second = copy.deepcopy(stmt)
second["vulnerability"]["name"] = "CVE-2026-1001"
doc["statements"].append(second)
write("duplicate-statement-id", doc)
PY

"$gen" --validate-only "$tmp/pos-valid.json" || fail "baseline valid document rejected"
"$gen" --validate-only "$tmp/pos-statement-version.json" || fail "statement with optional version rejected"
for fixture in "$tmp"/neg-*.json; do
  if "$gen" --validate-only "$fixture" 2>/dev/null; then
    fail "negative fixture $(basename "$fixture") should be rejected"
  fi
done

# 17. Contradictory shared qualifiers on one SBOM component must fail closed.
qual_sbom="$tmp/sbom-qual-conflict"
mkdir -p "$qual_sbom"
cat > "$qual_sbom/vulnfrog-agent-linux-amd64.cdx.json" <<'JSON'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "name": "github.com/lilfrogdev/vulnfrog",
      "version": "v0.17.1",
      "purl": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?goarch=amd64&goos=linux&type=module#cmd/agent",
      "bom-ref": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent"
    }
  },
  "components": [
    {
      "purl": "pkg:golang/golang.org/x/sys@v0.50.0?goarch=amd64&goos=linux&type=module",
      "bom-ref": "pkg:golang/golang.org/x/sys@v0.50.0?goarch=arm64&goos=linux&type=module"
    }
  ]
}
JSON
if "$gen" --source "$src2" --version 0.17.1 --sbom-dir "$qual_sbom" \
  --timestamp 2026-01-01T00:00:00Z --output "$tmp/out-qual.json" 2>/dev/null; then
  fail "conflicting shared qualifiers on component should fail"
fi

# 18. Opaque-only bom-ref without usable PURL must fail closed.
opaque_sbom="$tmp/sbom-opaque"
mkdir -p "$opaque_sbom"
cat > "$opaque_sbom/vulnfrog-agent-linux-amd64.cdx.json" <<'JSON'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "name": "github.com/lilfrogdev/vulnfrog",
      "version": "v0.17.1",
      "purl": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?goarch=amd64&goos=linux&type=module#cmd/agent",
      "bom-ref": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent"
    }
  },
  "components": [{"bom-ref": "opaque-internal-ref"}]
}
JSON
if "$gen" --source "$src2" --version 0.17.1 --sbom-dir "$opaque_sbom" \
  --timestamp 2026-01-01T00:00:00Z --output "$tmp/out-opaque.json" 2>/dev/null; then
  fail "opaque-only component bom-ref without PURL should fail"
fi

# 19. Agent statement without subcomponents does not match CLI-only SBOM dir.
cli_only_sbom="$tmp/sbom-cli-only"
mkdir -p "$cli_only_sbom"
cp "$sbom_dir/vulnfrog-linux-amd64.cdx.json" "$cli_only_sbom/"
src_agent_only="$tmp/src-agent-only.json"
cat > "$src_agent_only" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0099"},
      "products": [{"@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent"}],
      "status": "not_affected",
      "justification": "component_not_present"
    }
  ]
}
JSON
out_agent_only="$tmp/out-agent-only.openvex.json"
"$gen" --source "$src_agent_only" --version 0.17.1 --sbom-dir "$cli_only_sbom" \
  --timestamp 2026-01-01T00:00:00Z --output "$out_agent_only"
[ ! -e "$out_agent_only" ] || fail "unobserved agent product should not match CLI-only SBOM dir"

# 20. Platform-qualified amd64 + arm64 deps across separate SBOMs do not coexist.
plat_sbom="$tmp/sbom-plat"
mkdir -p "$plat_sbom"
cat > "$plat_sbom/vulnfrog-agent-linux-amd64.cdx.json" <<'JSON'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "name": "github.com/lilfrogdev/vulnfrog",
      "version": "v0.17.1",
      "purl": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?goarch=amd64&goos=linux&type=module#cmd/agent",
      "bom-ref": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent"
    }
  },
  "components": [
    {
      "purl": "pkg:golang/golang.org/x/sys@v0.50.0?goarch=amd64&goos=linux&type=module",
      "bom-ref": "pkg:golang/golang.org/x/sys@v0.50.0?type=module"
    }
  ]
}
JSON
cat > "$plat_sbom/vulnfrog-agent-linux-arm64.cdx.json" <<'JSON'
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": {
      "name": "github.com/lilfrogdev/vulnfrog",
      "version": "v0.17.1",
      "purl": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?goarch=arm64&goos=linux&type=module#cmd/agent",
      "bom-ref": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent"
    }
  },
  "components": [
    {
      "purl": "pkg:golang/golang.org/x/sys@v0.50.0?goarch=arm64&goos=linux&type=module",
      "bom-ref": "pkg:golang/golang.org/x/sys@v0.50.0?type=module"
    }
  ]
}
JSON
src_plat="$tmp/src-plat.json"
cat > "$src_plat" <<'JSON'
{
  "schema": "vulnfrog-vex-source/v1",
  "author": "Vulnfrog Maintainers <maintainers@vulnfrog.com>",
  "document_version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-0100"},
      "products": [
        {
          "@id": "pkg:golang/github.com/lilfrogdev/vulnfrog@v0.17.1?type=module#cmd/agent",
          "subcomponents": [
            {"@id": "pkg:golang/golang.org/x/sys@v0.50.0?goarch=amd64&goos=linux&type=module"},
            {"@id": "pkg:golang/golang.org/x/sys@v0.50.0?goarch=arm64&goos=linux&type=module"}
          ]
        }
      ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_present"
    }
  ]
}
JSON
out_plat="$tmp/out-plat.openvex.json"
"$gen" --source "$src_plat" --version 0.17.1 --sbom-dir "$plat_sbom" \
  --timestamp 2026-01-01T00:00:00Z --output "$out_plat"
[ ! -e "$out_plat" ] || fail "separate amd64 and arm64 platform-qualified deps should not coexist"

echo "test-vex: all checks passed"
