#!/usr/bin/env python3
"""Stdlib-only structural validator for CycloneDX 1.6 CBOM JSON."""
import json
import os
import pathlib
import re
import sys
from datetime import datetime

SERIAL_RE = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
COMPONENT_TYPES = {
    "application", "framework", "library", "container", "operating-system", "device",
    "firmware", "file", "cryptographic-asset", "data", "machine-learning-model",
    "platform", "device-driver", "configuration", "other",
}
ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}
PRIMITIVES = {
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof",
    "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown",
}
PROTOCOL_TYPES = {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}
RELATED_TYPES = {"public-key", "certificate", "other", "unknown"}
FORBIDDEN_KEYS = {"privatekey", "privatekeypem", "secretkey", "secretkeypem", "keymaterial"}


def norm_key(key):
    return re.sub(r"[^a-z0-9]", "", key.lower())


def check_forbidden(obj, errors, path="$"):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if norm_key(key) in FORBIDDEN_KEYS or "privatekey" in norm_key(key):
                errors.append(f"{path}.{key}: private-key field is forbidden")
            check_forbidden(value, errors, f"{path}.{key}")
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            check_forbidden(value, errors, f"{path}[{i}]")
    elif isinstance(obj, str):
        if "PRIVATE KEY" in obj or "PRIVATE_KEY" in obj:
            errors.append(f"{path}: private-key material marker is forbidden")


def is_nonempty_str(value):
    return isinstance(value, str) and bool(value.strip())


def check_props(props, errors, path):
    if not isinstance(props, list):
        errors.append(f"{path}: must be a list")
        return
    for i, prop in enumerate(props):
        if not isinstance(prop, dict) or not is_nonempty_str(prop.get("name")) or not is_nonempty_str(prop.get("value")):
            errors.append(f"{path}[{i}]: property requires non-empty name and value")


def valid_rfc3339(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def validate(doc):
    errors = []
    if not isinstance(doc, dict):
        return ["$: document must be a JSON object"]
    check_forbidden(doc, errors)
    if doc.get("bomFormat") != "CycloneDX":
        errors.append("$.bomFormat: must be 'CycloneDX'")
    if doc.get("specVersion") != "1.6":
        errors.append("$.specVersion: must be '1.6'")
    serial = doc.get("serialNumber")
    if not isinstance(serial, str) or not SERIAL_RE.match(serial):
        errors.append("$.serialNumber: must match urn:uuid UUID v4/v5 pattern")
    version = doc.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        errors.append("$.version: must be a positive integer")

    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        errors.append("$.metadata: must be an object")
    else:
        if not valid_rfc3339(metadata.get("timestamp")):
            errors.append("$.metadata.timestamp: must be RFC3339")
        tools = metadata.get("tools")
        if not isinstance(tools, dict) or not isinstance(tools.get("components"), list) or not tools["components"]:
            errors.append("$.metadata.tools.components: must be a non-empty list")
        else:
            for i, tool in enumerate(tools["components"]):
                if not isinstance(tool, dict):
                    errors.append(f"$.metadata.tools.components[{i}]: must be an object")
                    continue
                for key in ("type", "name", "version"):
                    if not is_nonempty_str(tool.get(key)):
                        errors.append(f"$.metadata.tools.components[{i}].{key}: must be a non-empty string")
        if "properties" in metadata:
            check_props(metadata["properties"], errors, "$.metadata.properties")

    components = doc.get("components")
    if not isinstance(components, list) or not components:
        errors.append("$.components: must be a non-empty list")
        components = []
    by_ref = {}
    crypto_count = 0
    for i, comp in enumerate(components):
        path = f"$.components[{i}]"
        if not isinstance(comp, dict):
            errors.append(f"{path}: must be an object")
            continue
        for key in ("type", "bom-ref", "name"):
            if not is_nonempty_str(comp.get(key)):
                errors.append(f"{path}.{key}: must be a non-empty string")
        ctype = comp.get("type")
        if is_nonempty_str(ctype) and ctype not in COMPONENT_TYPES:
            errors.append(f"{path}.type: unknown component type {ctype!r}")
        ref = comp.get("bom-ref")
        if is_nonempty_str(ref):
            if ref in by_ref:
                errors.append(f"{path}.bom-ref: duplicate bom-ref {ref!r}")
            by_ref[ref] = comp
        if "properties" in comp:
            check_props(comp["properties"], errors, f"{path}.properties")
        if ctype == "cryptographic-asset":
            crypto_count += 1
            if not isinstance(comp.get("cryptoProperties"), dict):
                errors.append(f"{path}.cryptoProperties: required for cryptographic-asset")
        elif "cryptoProperties" in comp:
            errors.append(f"{path}.cryptoProperties: only allowed on cryptographic-asset components")
    if crypto_count == 0:
        errors.append("$.components: must include at least one cryptographic-asset")

    def resolve(ref, path):
        if not is_nonempty_str(ref):
            errors.append(f"{path}: reference must be a non-empty string")
            return None
        target = by_ref.get(ref)
        if target is None:
            errors.append(f"{path}: unresolved bom-ref {ref!r}")
        return target

    for i, comp in enumerate(components):
        if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
            continue
        path = f"$.components[{i}].cryptoProperties"
        props = comp.get("cryptoProperties")
        if not isinstance(props, dict):
            continue
        asset_type = props.get("assetType")
        if asset_type not in ASSET_TYPES:
            errors.append(f"{path}.assetType: invalid value {asset_type!r}")
            continue
        if asset_type == "algorithm":
            ap = props.get("algorithmProperties")
            if not isinstance(ap, dict):
                errors.append(f"{path}.algorithmProperties: required for algorithm")
            else:
                if ap.get("primitive") not in PRIMITIVES:
                    errors.append(f"{path}.algorithmProperties.primitive: invalid value {ap.get('primitive')!r}")
                if "parameterSetIdentifier" in ap and not isinstance(ap["parameterSetIdentifier"], str):
                    errors.append(f"{path}.algorithmProperties.parameterSetIdentifier: must be a string")
        elif asset_type == "protocol":
            pp = props.get("protocolProperties")
            if not isinstance(pp, dict):
                errors.append(f"{path}.protocolProperties: required for protocol")
                continue
            ptype = pp.get("type")
            if ptype not in PROTOCOL_TYPES:
                errors.append(f"{path}.protocolProperties.type: invalid value {ptype!r}")
            if ptype == "tls" and not is_nonempty_str(pp.get("version")):
                errors.append(f"{path}.protocolProperties.version: required for TLS")
            if "cryptoRefArray" in pp:
                if not isinstance(pp["cryptoRefArray"], list):
                    errors.append(f"{path}.protocolProperties.cryptoRefArray: must be a list")
                else:
                    for j, ref in enumerate(pp["cryptoRefArray"]):
                        target = resolve(ref, f"{path}.protocolProperties.cryptoRefArray[{j}]")
                        if target is not None and target.get("type") != "cryptographic-asset":
                            errors.append(f"{path}.protocolProperties.cryptoRefArray[{j}]: target is not cryptographic-asset")
            if "cipherSuites" in pp:
                if not isinstance(pp["cipherSuites"], list):
                    errors.append(f"{path}.protocolProperties.cipherSuites: must be a list")
                else:
                    for j, suite in enumerate(pp["cipherSuites"]):
                        spath = f"{path}.protocolProperties.cipherSuites[{j}]"
                        if not isinstance(suite, dict) or not is_nonempty_str(suite.get("name")):
                            errors.append(f"{spath}.name: must be a non-empty string")
                            continue
                        if "algorithms" not in suite:
                            continue
                        algs = suite.get("algorithms")
                        if not isinstance(algs, list):
                            errors.append(f"{spath}.algorithms: must be a list")
                            continue
                        for k, ref in enumerate(algs):
                            target = resolve(ref, f"{spath}.algorithms[{k}]")
                            if target is not None:
                                cp = target.get("cryptoProperties")
                                if not isinstance(cp, dict) or cp.get("assetType") != "algorithm":
                                    errors.append(f"{spath}.algorithms[{k}]: target is not an algorithm")
        elif asset_type == "certificate":
            cp = props.get("certificateProperties")
            if not isinstance(cp, dict):
                errors.append(f"{path}.certificateProperties: required for certificate")
                continue
            for key in ("subjectName", "issuerName"):
                if key in cp and not is_nonempty_str(cp.get(key)):
                    errors.append(f"{path}.certificateProperties.{key}: must be a non-empty string")
            for key in ("notValidBefore", "notValidAfter"):
                if key in cp and not valid_rfc3339(cp[key]):
                    errors.append(f"{path}.certificateProperties.{key}: must be RFC3339")
            if "signatureAlgorithmRef" in cp:
                sig_ref = cp.get("signatureAlgorithmRef")
                sig = resolve(sig_ref, f"{path}.certificateProperties.signatureAlgorithmRef")
                if sig is not None:
                    scp = sig.get("cryptoProperties")
                    if (not isinstance(scp, dict) or scp.get("assetType") != "algorithm"
                            or not isinstance(scp.get("algorithmProperties"), dict)
                            or scp["algorithmProperties"].get("primitive") not in {"signature", "unknown"}):
                        errors.append(f"{path}.certificateProperties.signatureAlgorithmRef: target must be a signature algorithm")
            if "subjectPublicKeyRef" in cp:
                pub_ref = cp.get("subjectPublicKeyRef")
                pub = resolve(pub_ref, f"{path}.certificateProperties.subjectPublicKeyRef")
                if pub is not None:
                    pcp = pub.get("cryptoProperties")
                    if (not isinstance(pcp, dict) or pcp.get("assetType") != "related-crypto-material"
                            or not isinstance(pcp.get("relatedCryptoMaterialProperties"), dict)
                            or pcp["relatedCryptoMaterialProperties"].get("type") != "public-key"):
                        errors.append(f"{path}.certificateProperties.subjectPublicKeyRef: target must be a public-key related-crypto-material")
        elif asset_type == "related-crypto-material":
            rp = props.get("relatedCryptoMaterialProperties")
            if not isinstance(rp, dict):
                errors.append(f"{path}.relatedCryptoMaterialProperties: required for related-crypto-material")
                continue
            if rp.get("type") not in RELATED_TYPES:
                errors.append(f"{path}.relatedCryptoMaterialProperties.type: invalid or non-public value {rp.get('type')!r}")
            if "size" in rp and (not isinstance(rp["size"], int) or isinstance(rp["size"], bool) or rp["size"] <= 0):
                errors.append(f"{path}.relatedCryptoMaterialProperties.size: must be a positive integer")
            alg = resolve(rp.get("algorithmRef"), f"{path}.relatedCryptoMaterialProperties.algorithmRef")
            if alg is not None:
                acp = alg.get("cryptoProperties")
                if not isinstance(acp, dict) or acp.get("assetType") != "algorithm":
                    errors.append(f"{path}.relatedCryptoMaterialProperties.algorithmRef: target must be an algorithm")

    deps = doc.get("dependencies")
    if not isinstance(deps, list):
        errors.append("$.dependencies: must be a list")
    else:
        seen = set()
        for i, dep in enumerate(deps):
            dpath = f"$.dependencies[{i}]"
            if not isinstance(dep, dict):
                errors.append(f"{dpath}: must be an object")
                continue
            ref = dep.get("ref")
            if ref in seen:
                errors.append(f"{dpath}.ref: duplicate dependency ref {ref!r}")
            seen.add(ref)
            resolve(ref, f"{dpath}.ref")
            depends_on = dep.get("dependsOn")
            if not isinstance(depends_on, list):
                errors.append(f"{dpath}.dependsOn: must be a list")
                continue
            for j, target in enumerate(depends_on):
                resolve(target, f"{dpath}.dependsOn[{j}]")
                if target == ref:
                    errors.append(f"{dpath}.dependsOn[{j}]: self dependency")
    return errors


SCHEMA_FILES = ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")


def validate_official_schema(doc, schema_dir):
    try:
        import jsonschema
    except ImportError as exc:
        return [f"official schema validation requires the 'jsonschema' package: {exc}"]
    schemas = {}
    for name in SCHEMA_FILES:
        path = os.path.join(schema_dir, name)
        try:
            with open(path, encoding="utf-8") as f:
                schemas[name] = json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            return [f"cannot load official schema {path}: {exc}"]
    bom = schemas[SCHEMA_FILES[0]]
    errors = []
    try:
        from referencing import Registry, Resource
    except ImportError:
        Registry = None

    def no_retrieve(uri):
        raise jsonschema.exceptions.RefResolutionError(f"network schema retrieval disabled: {uri}")

    if Registry is not None:
        registry = Registry(retrieve=no_retrieve)
        for name, schema in schemas.items():
            resource = Resource.from_contents(schema)
            sid = schema.get("$id")
            if isinstance(sid, str) and sid:
                registry = registry.with_resource(sid, resource)
            file_uri = pathlib.Path(os.path.join(schema_dir, name)).resolve().as_uri()
            registry = registry.with_resource(file_uri, resource)
        validator_cls = jsonschema.validators.validator_for(bom)
        validator = validator_cls(bom, registry=registry)
    else:
        store = {}
        for name, schema in schemas.items():
            sid = schema.get("$id")
            if isinstance(sid, str) and sid:
                store[sid] = schema
            store[os.path.join(schema_dir, name)] = schema
            store[pathlib.Path(os.path.join(schema_dir, name)).resolve().as_uri()] = schema
        base_uri = pathlib.Path(os.path.join(schema_dir, SCHEMA_FILES[0])).resolve().as_uri()
        resolver = jsonschema.RefResolver(base_uri=base_uri, referrer=bom, store=store,
                                          handlers={"http": no_retrieve, "https": no_retrieve})
        validator_cls = jsonschema.validators.validator_for(bom)
        validator = validator_cls(bom, resolver=resolver)
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        location = "$"
        for part in err.absolute_path:
            location += f"[{part}]" if isinstance(part, int) else f".{part}"
        errors.append(f"{location}: {err.message}")
    return errors


def main():
    args = sys.argv[1:]
    schema_dir = None
    path = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-h", "--help"):
            print("usage: validate-cbom-1.6.py [--schema-dir DIR] <cbom.json|->", file=sys.stderr)
            return 0
        if arg == "--schema-dir":
            if i + 1 >= len(args):
                print("--schema-dir requires a directory", file=sys.stderr)
                return 2
            schema_dir = args[i + 1]
            i += 2
            continue
        if arg.startswith("--schema-dir="):
            schema_dir = arg.split("=", 1)[1]
            i += 1
            continue
        if arg.startswith("-") and arg != "-":
            print(f"unknown argument: {arg}", file=sys.stderr)
            return 2
        if path is not None:
            print("usage: validate-cbom-1.6.py [--schema-dir DIR] <cbom.json|->", file=sys.stderr)
            return 2
        path = arg
        i += 1
    if path is None:
        print("usage: validate-cbom-1.6.py [--schema-dir DIR] <cbom.json|->", file=sys.stderr)
        return 2
    try:
        if path == "-":
            doc = json.load(sys.stdin)
        else:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    errors = validate(doc)
    if schema_dir is not None:
        errors.extend(validate_official_schema(doc, schema_dir))
    if errors:
        print(f"FAIL: {len(errors)} CycloneDX 1.6 CBOM validation error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    suffix = f" (official schema: {schema_dir})" if schema_dir else ""
    print(f"PASS: valid CycloneDX 1.6 CBOM: {path}{suffix}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
