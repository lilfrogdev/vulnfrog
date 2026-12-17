#!/usr/bin/env bash
set -euo pipefail
exec python3 - "$@" <<'PY'
import argparse
import datetime
import glob
import json
import os
import re
import subprocess
import sys
import urllib.parse

STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
IRI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
PURL_TYPE_RE = re.compile(r"^[a-z][a-z0-9.+-]*$")
PURL_QUALIFIER_KEY_RE = re.compile(r"^[a-zA-Z._-][a-zA-Z0-9._-]*$")
RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?"
    r"(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$"
)
BAD_PCT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
IRI_DISALLOWED_CHARS = frozenset('<>"{}|\\^`')
ENTRYPOINTS = {"cmd/vulnfrog", "cmd/agent"}

SOURCE_FIELDS = {"schema", "author", "role", "document_version", "statements"}
DOC_FIELDS = {
    "@context",
    "@id",
    "author",
    "role",
    "timestamp",
    "last_updated",
    "version",
    "tooling",
    "statements",
}
STATEMENT_FIELDS = {
    "@id",
    "vulnerability",
    "timestamp",
    "last_updated",
    "products",
    "status",
    "version",
    "supplier",
    "status_notes",
    "justification",
    "impact_statement",
    "action_statement",
    "action_statement_timestamp",
}
VULN_FIELDS = {"@id", "name", "description", "aliases"}
PRODUCT_FIELDS = {"@id", "identifiers", "hashes", "subcomponents"}
SUBCOMPONENT_FIELDS = {"@id", "identifiers", "hashes"}


def fail(msg):
    print(f"generate-vex: {msg}", file=sys.stderr)
    sys.exit(1)


def is_nonblank_str(v):
    return isinstance(v, str) and v.strip() != ""


def has_forbidden_chars(v):
    return any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in v)


def is_positive_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 1


def is_rfc3339(v):
    if not isinstance(v, str) or not RFC3339_RE.match(v):
        return False
    try:
        datetime.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def is_iri(v):
    if not is_nonblank_str(v) or has_forbidden_chars(v):
        return False
    if BAD_PCT_RE.search(v):
        return False
    if any(ch in IRI_DISALLOWED_CHARS for ch in v):
        return False
    try:
        parsed = urllib.parse.urlsplit(v)
    except ValueError:
        return False
    if not parsed.scheme or not IRI_SCHEME_RE.match(parsed.scheme):
        return False
    scheme = parsed.scheme.lower()
    if scheme in ("http", "https"):
        try:
            hostname = parsed.hostname
            _ = parsed.port
        except ValueError:
            return False
        if not hostname:
            return False
        return True
    if not parsed.netloc and not parsed.path:
        return False
    if scheme == "urn":
        if not parsed.path or ":" not in parsed.path:
            return False
        nid, nss = parsed.path.split(":", 1)
        if not nid or not nss:
            return False
    return True


def is_valid_purl(v):
    if not is_nonblank_str(v):
        return False
    if has_forbidden_chars(v):
        return False
    if BAD_PCT_RE.search(v):
        return False
    if any(ch in IRI_DISALLOWED_CHARS for ch in v):
        return False
    if not v.startswith("pkg:"):
        return False
    body = v[4:]
    if body.count("#") > 1:
        return False
    if "#" in body:
        body, subpath = body.split("#", 1)
    else:
        subpath = None
    if body.count("?") > 1:
        return False
    if "?" in body:
        body, qualifiers = body.split("?", 1)
    else:
        qualifiers = None
    if "/" not in body:
        return False
    purl_type, rest = body.split("/", 1)
    if not PURL_TYPE_RE.match(purl_type):
        return False
    if "@" in rest:
        path, version = rest.rsplit("@", 1)
        if not version:
            return False
    else:
        path = rest
    if not path:
        return False
    for segment in path.split("/"):
        if segment in ("", ".", ".."):
            return False
    if qualifiers is not None:
        if not qualifiers:
            return False
        seen_keys = set()
        for part in qualifiers.split("&"):
            if "=" not in part:
                return False
            key, value = part.split("=", 1)
            if not key or not value:
                return False
            if not PURL_QUALIFIER_KEY_RE.match(key):
                return False
            lowered = key.lower()
            if lowered in seen_keys:
                return False
            seen_keys.add(lowered)
    if subpath is not None:
        if not subpath:
            return False
        for segment in subpath.split("/"):
            if segment in ("", ".", ".."):
                return False
    return True


def parse_purl_parts(v):
    body = v[4:]
    if "#" in body:
        body, subpath = body.split("#", 1)
    else:
        subpath = ""
    if "?" in body:
        body, qualifiers = body.split("?", 1)
    else:
        qualifiers = ""
    purl_type, rest = body.split("/", 1)
    if "@" in rest:
        path, version = rest.rsplit("@", 1)
    else:
        path, version = rest, ""
    return purl_type, path, version, qualifiers, subpath


def check_fields(obj, allowed, where, what):
    unknown = sorted(set(obj.keys()) - allowed)
    if unknown:
        fail(f"{where}: unknown field(s) in {what}: {unknown}")


def validate_string_map(value, where, field):
    if not isinstance(value, dict):
        fail(f"{where}: {field} must be an object")
    for key, val in value.items():
        if not is_nonblank_str(key) or not is_nonblank_str(val):
            fail(f"{where}: {field} keys and values must be non-blank strings")


def validate_vulnerability(vuln, where):
    if not isinstance(vuln, dict):
        fail(f"{where}: vulnerability must be an object")
    check_fields(vuln, VULN_FIELDS, where, "vulnerability")
    if not is_nonblank_str(vuln.get("name")):
        fail(f"{where}: vulnerability.name must be a non-blank string")
    if "@id" in vuln and not is_iri(vuln["@id"]):
        fail(f"{where}: vulnerability.@id must be a valid IRI")
    if "description" in vuln and not is_nonblank_str(vuln["description"]):
        fail(f"{where}: vulnerability.description must be a non-blank string")
    if "aliases" in vuln:
        aliases = vuln["aliases"]
        if not isinstance(aliases, list):
            fail(f"{where}: vulnerability.aliases must be a list of strings")
        seen = set()
        for alias in aliases:
            if not is_nonblank_str(alias):
                fail(
                    f"{where}: vulnerability.aliases entries must be non-blank strings"
                )
            if alias in seen:
                fail(f"{where}: vulnerability.aliases contains duplicate {alias!r}")
            seen.add(alias)


def validate_products(products, where):
    if not isinstance(products, list) or len(products) == 0:
        fail(f"{where}: products must be a non-empty list")
    seen_product_ids = set()
    for i, product in enumerate(products):
        pwhere = f"{where}: products[{i}]"
        if not isinstance(product, dict):
            fail(f"{pwhere} must be an object")
        check_fields(product, PRODUCT_FIELDS, pwhere, "product")
        pid = product.get("@id")
        if not is_valid_purl(pid):
            fail(f"{pwhere}.@id must be a valid pkg: PURL")
        if pid in seen_product_ids:
            fail(f"{where}: duplicate product @id {pid!r}")
        seen_product_ids.add(pid)
        for field in ("identifiers", "hashes"):
            if field in product:
                validate_string_map(product[field], pwhere, field)
        if "identifiers" in product and "purl" in product["identifiers"]:
            if not is_valid_purl(product["identifiers"]["purl"]):
                fail(f"{pwhere}.identifiers.purl must be a valid pkg: PURL")
            if product["identifiers"]["purl"] != pid:
                fail(f"{pwhere}.identifiers.purl must match {pwhere}.@id")
        if "subcomponents" in product:
            subs = product["subcomponents"]
            if not isinstance(subs, list) or len(subs) == 0:
                fail(f"{pwhere}.subcomponents must be a non-empty list")
            seen_sub_ids = set()
            for j, sub in enumerate(subs):
                swhere = f"{pwhere}.subcomponents[{j}]"
                if not isinstance(sub, dict):
                    fail(f"{swhere} must be an object")
                check_fields(sub, SUBCOMPONENT_FIELDS, swhere, "subcomponent")
                sid = sub.get("@id")
                if not is_valid_purl(sid):
                    fail(f"{swhere}.@id must be a valid pkg: PURL")
                if sid in seen_sub_ids:
                    fail(f"{pwhere}: duplicate subcomponent @id {sid!r}")
                seen_sub_ids.add(sid)
                for field in ("identifiers", "hashes"):
                    if field in sub:
                        validate_string_map(sub[field], swhere, field)
                if "identifiers" in sub and "purl" in sub["identifiers"]:
                    if not is_valid_purl(sub["identifiers"]["purl"]):
                        fail(f"{swhere}.identifiers.purl must be a valid pkg: PURL")
                    if sub["identifiers"]["purl"] != sid:
                        fail(f"{swhere}.identifiers.purl must match {swhere}.@id")


def validate_statement(stmt, where):
    if not isinstance(stmt, dict):
        fail(f"{where}: statement must be an object")
    check_fields(stmt, STATEMENT_FIELDS, where, "statement")
    validate_vulnerability(stmt.get("vulnerability"), where)
    if "@id" in stmt and not is_iri(stmt["@id"]):
        fail(f"{where}: @id must be a valid IRI")
    if "version" in stmt and not is_positive_int(stmt["version"]):
        fail(f"{where}: version must be a positive integer")
    for key in ("timestamp", "last_updated", "action_statement_timestamp"):
        if key in stmt and not is_rfc3339(stmt[key]):
            fail(f"{where}: {key} must be a valid RFC3339 timestamp")
    validate_products(stmt.get("products"), where)

    status = stmt.get("status")
    if status not in STATUSES:
        fail(f"{where}: status must be one of {sorted(STATUSES)}")

    for key in ("supplier", "status_notes"):
        if key in stmt and not is_nonblank_str(stmt[key]):
            fail(f"{where}: {key} must be a non-blank string")
    if "impact_statement" in stmt and not is_nonblank_str(stmt["impact_statement"]):
        fail(f"{where}: impact_statement must be a non-blank string")
    if "action_statement" in stmt and not is_nonblank_str(stmt["action_statement"]):
        fail(f"{where}: action_statement must be a non-blank string")
    if "justification" in stmt:
        justification = stmt["justification"]
        if not isinstance(justification, str) or justification not in JUSTIFICATIONS:
            fail(f"{where}: invalid justification {justification!r}")

    if status == "not_affected":
        has_justification = "justification" in stmt
        has_impact = "impact_statement" in stmt
        if not has_justification and not has_impact:
            fail(f"{where}: not_affected requires justification or impact_statement")
        if "action_statement" in stmt or "action_statement_timestamp" in stmt:
            fail(
                f"{where}: not_affected forbids action_statement and "
                "action_statement_timestamp"
            )
    elif status == "affected":
        if not is_nonblank_str(stmt.get("action_statement")):
            fail(f"{where}: affected requires non-blank action_statement")
        if "justification" in stmt or "impact_statement" in stmt:
            fail(f"{where}: affected forbids justification and impact_statement")
    else:
        for key in (
            "justification",
            "impact_statement",
            "action_statement",
            "action_statement_timestamp",
        ):
            if key in stmt:
                fail(f"{where}: {status} forbids {key}")


def validate_unique_statements(statements, label):
    seen_pairs = set()
    seen_canonical = set()
    seen_stmt_ids = set()
    for i, stmt in enumerate(statements):
        validate_statement(stmt, f"{label}: statements[{i}]")
        if "@id" in stmt:
            if stmt["@id"] in seen_stmt_ids:
                fail(f"{label}: statements[{i}] duplicate statement @id {stmt['@id']!r}")
            seen_stmt_ids.add(stmt["@id"])
        canonical = json.dumps(stmt, sort_keys=True, separators=(",", ":"))
        if canonical in seen_canonical:
            fail(f"{label}: statements[{i}] duplicates an earlier statement")
        seen_canonical.add(canonical)
        vuln_name = stmt["vulnerability"]["name"]
        for product in stmt["products"]:
            pair = (vuln_name, product["@id"])
            if pair in seen_pairs:
                fail(
                    f"{label}: statements[{i}] duplicates vulnerability/product "
                    f"pair {pair!r}"
                )
            seen_pairs.add(pair)


def validate_openvex(doc, label):
    if not isinstance(doc, dict):
        fail(f"{label}: document must be a JSON object")
    check_fields(doc, DOC_FIELDS, label, "document")
    if doc.get("@context") != "https://openvex.dev/ns/v0.2.0":
        fail(f"{label}: @context must be https://openvex.dev/ns/v0.2.0")
    if not is_iri(doc.get("@id")):
        fail(f"{label}: @id must be a valid IRI")
    if not is_nonblank_str(doc.get("author")):
        fail(f"{label}: author must be a non-blank string")
    for key in ("role", "tooling"):
        if key in doc and not is_nonblank_str(doc[key]):
            fail(f"{label}: {key} must be a non-blank string")
    if not is_rfc3339(doc.get("timestamp")):
        fail(f"{label}: timestamp must be a valid RFC3339 timestamp")
    if "last_updated" in doc and not is_rfc3339(doc["last_updated"]):
        fail(f"{label}: last_updated must be a valid RFC3339 timestamp")
    if not is_positive_int(doc.get("version")):
        fail(f"{label}: version must be a positive integer")
    statements = doc.get("statements")
    if not isinstance(statements, list) or len(statements) == 0:
        fail(f"{label}: statements must be a non-empty list")
    validate_unique_statements(statements, label)


def validate_source(doc, label):
    if not isinstance(doc, dict):
        fail(f"{label}: source must be a JSON object")
    check_fields(doc, SOURCE_FIELDS, label, "source")
    if doc.get("schema") != "vulnfrog-vex-source/v1":
        fail(f"{label}: schema must be vulnfrog-vex-source/v1")
    if not is_nonblank_str(doc.get("author")):
        fail(f"{label}: author must be a non-blank string")
    if "role" in doc and not is_nonblank_str(doc["role"]):
        fail(f"{label}: role must be a non-blank string")
    if not is_positive_int(doc.get("document_version")):
        fail(f"{label}: document_version must be a positive integer")
    statements = doc.get("statements")
    if not isinstance(statements, list):
        fail(f"{label}: statements must be a list")
    validate_unique_statements(statements, label)


def read_json(path, label):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        fail(f"{label}: file not found: {path}")
    except json.JSONDecodeError as e:
        fail(f"{label}: invalid JSON: {e}")
    except (OSError, UnicodeDecodeError) as e:
        fail(f"{label}: cannot read file: {e}")


def resolve_timestamp(explicit):
    if explicit:
        if not is_rfc3339(explicit):
            fail(f"--timestamp must be a valid RFC3339 timestamp: {explicit!r}")
        return explicit
    build_date = os.environ.get("BUILD_DATE", "").strip()
    if build_date:
        if not is_rfc3339(build_date):
            fail(f"BUILD_DATE must be a valid RFC3339 timestamp: {build_date!r}")
        return build_date
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not epoch:
        try:
            epoch = subprocess.check_output(
                ["git", "show", "-s", "--format=%ct", "HEAD"],
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
        except (OSError, subprocess.CalledProcessError):
            epoch = ""
    if epoch:
        try:
            dt = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OSError):
            fail(f"invalid SOURCE_DATE_EPOCH: {epoch!r}")
    return "1970-01-01T00:00:00Z"


def purl_core_identity(val):
    purl_type, path, version, _, subpath = parse_purl_parts(val)
    return (purl_type, path, version, subpath)


def purl_qualifiers_map(val):
    _, _, _, qualifiers, _ = parse_purl_parts(val)
    if not qualifiers:
        return {}
    out = {}
    for part in qualifiers.split("&"):
        k, v = part.split("=", 1)
        out[k.lower()] = v
    return out


def purls_compatible(a, b):
    if purl_core_identity(a) != purl_core_identity(b):
        return False
    qa = purl_qualifiers_map(a)
    qb = purl_qualifiers_map(b)
    for k in qa.keys() & qb.keys():
        if qa[k] != qb[k]:
            return False
    return True


def index_sboms(sbom_dir, tag, product_purls):
    root_base = f"pkg:golang/github.com/lilfrogdev/vulnfrog@{tag}"
    root_module = root_base
    root_module_typed = f"{root_base}?type=module"
    paths = sorted(glob.glob(os.path.join(sbom_dir, "*.cdx.json")))
    if not paths:
        fail(f"no *.cdx.json files found in --sbom-dir: {sbom_dir}")

    product_sboms = {}

    def record(pid, deps):
        product_sboms.setdefault(pid, []).append(deps)

    for path in paths:
        sbom = read_json(path, path)
        if not isinstance(sbom, dict):
            fail(f"{path}: SBOM must be a JSON object")
        if sbom.get("bomFormat") != "CycloneDX":
            fail(f"{path}: bomFormat must be CycloneDX")
        if sbom.get("specVersion") != "1.6":
            fail(f"{path}: specVersion must be 1.6")
        metadata = sbom.get("metadata")
        if not isinstance(metadata, dict):
            fail(f"{path}: metadata must be an object")
        comp = metadata.get("component")
        if not isinstance(comp, dict):
            fail(f"{path}: metadata.component must be an object")
        if comp.get("name") != "github.com/lilfrogdev/vulnfrog":
            fail(
                f"{path}: metadata.component.name must be "
                "github.com/lilfrogdev/vulnfrog"
            )
        if comp.get("version") != tag:
            fail(f"{path}: metadata.component.version must be {tag}")

        root_purls = []
        entrypoints = []
        for key in ("purl", "bom-ref"):
            if key not in comp:
                fail(f"{path}: metadata.component must define {key}")
            val = comp[key]
            if not is_valid_purl(val):
                fail(f"{path}: component.{key} must be a valid pkg: PURL")
            purl_type, purl_path, purl_version, _, subpath = parse_purl_parts(val)
            if (
                purl_type != "golang"
                or purl_path != "github.com/lilfrogdev/vulnfrog"
                or purl_version != tag
            ):
                fail(
                    f"{path}: component.{key} must reference "
                    f"pkg:golang/github.com/lilfrogdev/vulnfrog@{tag}"
                )
            if subpath not in ENTRYPOINTS:
                fail(
                    f"{path}: component.{key} must have entrypoint subpath "
                    f"in {sorted(ENTRYPOINTS)}"
                )
            entrypoints.append(subpath)
            root_purls.append(val)
        if entrypoints[0] != entrypoints[1]:
            fail(f"{path}: component purl and bom-ref entrypoints must match")
        entrypoint = entrypoints[0]

        components = sbom.get("components")
        if not isinstance(components, list) or len(components) == 0:
            fail(f"{path}: components must be a non-empty list")
        sbom_deps = set()
        for i, component in enumerate(components):
            if not isinstance(component, dict):
                fail(f"{path}: components[{i}] must be an object")
            has_purl = "purl" in component
            has_bom_ref = "bom-ref" in component
            if not has_purl and not has_bom_ref:
                fail(f"{path}: components[{i}] must define purl or bom-ref")
            dep_purl = None
            if has_purl:
                dep_purl = component["purl"]
                if not is_valid_purl(dep_purl):
                    fail(f"{path}: components[{i}].purl must be a valid pkg: PURL")
            bomb_ref = None
            if has_bom_ref:
                bomb_ref_val = component["bom-ref"]
                if not is_nonblank_str(bomb_ref_val):
                    fail(
                        f"{path}: components[{i}].bom-ref must be a non-blank string"
                    )
                if bomb_ref_val.startswith("pkg:"):
                    if not is_valid_purl(bomb_ref_val):
                        fail(
                            f"{path}: components[{i}].bom-ref must be a valid "
                            "pkg: PURL"
                        )
                    if dep_purl is not None and not purls_compatible(
                        bomb_ref_val, dep_purl
                    ):
                        fail(
                            f"{path}: components[{i}] purl and bom-ref "
                            "identity or qualifiers mismatch"
                        )
                    bomb_ref = bomb_ref_val
            if dep_purl is None and bomb_ref is None:
                fail(
                    f"{path}: components[{i}] must define a valid pkg: PURL in "
                    "purl or bom-ref"
                )
            if dep_purl is not None:
                sbom_deps.add(dep_purl)
            if bomb_ref is not None:
                sbom_deps.add(bomb_ref)

        for root_purl in root_purls:
            product_purls.add(root_purl)
            record(root_purl, sbom_deps)
        for alias in (
            root_module,
            root_module_typed,
            f"{root_base}#{entrypoint}",
            f"{root_base}?type=module#{entrypoint}",
        ):
            product_purls.add(alias)
            record(alias, sbom_deps)

    return product_sboms


def main():
    parser = argparse.ArgumentParser(prog="generate-vex.sh", add_help=True)
    parser.add_argument("--source", default="security/vex.json")
    parser.add_argument("--version")
    parser.add_argument("--sbom-dir")
    parser.add_argument("--timestamp")
    parser.add_argument("--output")
    parser.add_argument("--validate-only")
    args = parser.parse_args()

    if args.validate_only:
        doc = read_json(args.validate_only, "--validate-only")
        validate_openvex(doc, args.validate_only)
        return

    if not args.version:
        fail("--version is required unless --validate-only is used")
    version = args.version[1:] if args.version.startswith("v") else args.version
    if not version:
        fail("--version must not be empty")
    tag = f"v{version}"

    source = read_json(args.source, args.source)
    validate_source(source, args.source)

    timestamp = resolve_timestamp(args.timestamp)

    if args.sbom_dir:
        product_purls = set()
        product_sboms = index_sboms(args.sbom_dir, tag, product_purls)
    else:
        product_purls = {
            f"pkg:golang/github.com/lilfrogdev/vulnfrog@{tag}",
            f"pkg:golang/github.com/lilfrogdev/vulnfrog@{tag}?type=module",
            f"pkg:golang/github.com/lilfrogdev/vulnfrog@{tag}#cmd/vulnfrog",
            f"pkg:golang/github.com/lilfrogdev/vulnfrog@{tag}#cmd/agent",
            f"pkg:golang/github.com/lilfrogdev/vulnfrog@{tag}?type=module#cmd/vulnfrog",
            f"pkg:golang/github.com/lilfrogdev/vulnfrog@{tag}?type=module#cmd/agent",
        }
        product_sboms = {}

    matched = []
    for stmt in source["statements"]:
        products = []
        for product in stmt["products"]:
            pid = product["@id"]
            if pid not in product_purls:
                continue
            if "subcomponents" in product:
                if not args.sbom_dir or pid not in product_sboms:
                    continue
                required = {sub["@id"] for sub in product["subcomponents"]}
                if not any(
                    required.issubset(deps) for deps in product_sboms[pid]
                ):
                    continue
            products.append(product)
        if products:
            copy = dict(stmt)
            copy["products"] = products
            matched.append(copy)

    if not matched:
        output = args.output or f"dist/vulnfrog_{version}.openvex.json"
        if os.path.exists(output):
            os.remove(output)
        print(
            f"generate-vex: 0 reviewed VEX statements apply to {tag}; "
            "omitting OpenVEX artifact per evidence-backed VEX policy."
        )
        return

    doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://github.com/lilfrogdev/vulnfrog/releases/tag/{tag}/vulnfrog_{version}.openvex.json",
        "author": source["author"],
        "timestamp": timestamp,
        "version": source["document_version"],
        "statements": matched,
    }
    if "role" in source:
        doc["role"] = source["role"]

    validate_openvex(doc, "generated document")

    output = args.output or f"dist/vulnfrog_{version}.openvex.json"
    parent = os.path.dirname(output)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output, "w", encoding="utf-8") as f:
        f.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")

    written = read_json(output, output)
    validate_openvex(written, output)


if __name__ == "__main__":
    main()
PY
