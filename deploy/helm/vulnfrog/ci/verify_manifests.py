#!/usr/bin/env python3
"""Validate the Vulnfrog Helm chart and assert rendered-manifest security invariants."""

import argparse
import copy
import json
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True

REQUIRED_CHART_FILES = [
    "Chart.yaml",
    ".helmignore",
    "README.md",
    "values.yaml",
    "values.schema.json",
    "values-ebpf.yaml",
    "ci/posture-values.yaml",
    "ci/ebpf-values.yaml",
    "ci/verify_manifests.py",
    "templates/_helpers.tpl",
    "templates/NOTES.txt",
    "templates/server-statefulset.yaml",
    "templates/server-service.yaml",
    "templates/server-headless-service.yaml",
    "templates/server-configmap.yaml",
    "templates/agent-daemonset.yaml",
    "templates/agent-configmap.yaml",
    "templates/k8s-collector-rbac.yaml",
    "templates/networkpolicy-server.yaml",
    "templates/networkpolicy-agent.yaml",
    "templates/tests/readiness.yaml",
]

FORBIDDEN_SOCKET_STRINGS = [
    "docker.sock",
    "/var/run/docker.sock",
    "/run/containerd",
    "containerd.sock",
    "/run/crio",
    "crio.sock",
    "/var/run/podman",
    "/run/podman",
    "podman.sock",
]

FORBIDDEN_AGENT_ENV = {
    "VULNFROG_ENROLL_TOKEN",
    "VULNFROG_ENROLLMENT_TOKEN",
    "VULNFROG_AGENT_TOKEN",
}

EXPECTED_HOST_MOUNTS = {
    "/host/etc/os-release": ({" /etc/os-release".strip(), "/usr/lib/os-release"}, "File"),
    "/host/var/lib/dpkg/status": ({"/var/lib/dpkg/status"}, "File"),
    "/host/lib/apk/db/installed": ({"/lib/apk/db/installed"}, "File"),
    "/sys/kernel/btf/vmlinux": ({"/sys/kernel/btf/vmlinux"}, "File"),
    "/sys/kernel/tracing": ({"/sys/kernel/tracing"}, "Directory"),
}

USER_ID = 65532
SERVER_CONTAINER_PORT = 8080
SERVER_ARGS = ["--config", "/etc/vulnfrog/server.yaml"]

NODE_TOKEN_PATH_RE = re.compile(
    r"^/(var/lib/vulnfrog|var/lib/vulnfrog-agent|etc/vulnfrog|run/vulnfrog)/[A-Za-z0-9._-]+$"
)
AGENT_SERVER_URL_RE = re.compile(
    r"^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[^\s?#]*)?$"
)
SERVER_BASE_URL_RE = re.compile(
    r"^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$"
)
DATA_DIR_RE = re.compile(r"^/data(/[A-Za-z0-9._-]+)*$")
CLICKHOUSE_URL_RE = re.compile(
    r"^https?://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[^\s?#]*)?$"
)
GO_DURATION_PART_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|m|h)")
GO_DURATION_UNITS_SEC = {
    "ns": 1e-9,
    "us": 1e-6,
    "µs": 1e-6,
    "ms": 1e-3,
    "s": 1.0,
    "m": 60.0,
    "h": 3600.0,
}


def _parse_go_duration_seconds(raw):
    if not isinstance(raw, str) or not raw:
        return None
    pos = 0
    total = 0.0
    for match in GO_DURATION_PART_RE.finditer(raw):
        if match.start() != pos:
            return None
        total += float(match.group(1)) * GO_DURATION_UNITS_SEC[match.group(2)]
        pos = match.end()
    if pos != len(raw):
        return None
    return total


def _valid_http_endpoint_url(raw):
    if not isinstance(raw, str) or not raw:
        return False
    if CLICKHOUSE_URL_RE.fullmatch(raw) is None:
        return False
    if any(ch in raw for ch in "@?#") or any(ch.isspace() for ch in raw):
        return False
    hostport = raw.split("://", 1)[1].split("/", 1)[0]
    if ":" in hostport:
        port = int(hostport.rsplit(":", 1)[1])
        if not (1 <= port <= 65535):
            return False
    return True
LOG_STORE_DRIVERS = ("parquet", "s3_parquet", "clickhouse")
NP_REQUIRED_MATCH_LABELS = {
    "app.kubernetes.io/name",
    "app.kubernetes.io/instance",
    "app.kubernetes.io/component",
}


def _valid_node_token_path(path):
    if not isinstance(path, str) or NODE_TOKEN_PATH_RE.fullmatch(path) is None:
        return False
    if ".." in path or path.endswith("/."):
        return False
    return True


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_data_dir(path):
    if not isinstance(path, str) or DATA_DIR_RE.fullmatch(path) is None:
        return False
    if ".." in path:
        return False
    return True


def _check_required_secret_env(env, env_name, errors):
    entry = env.get(env_name)
    if not isinstance(entry, dict):
        errors.append(f"server container {env_name} env must be a mapping")
        return
    if "value" in entry:
        errors.append(
            f"server container {env_name} must not set inline value; use secretKeyRef"
        )
    value_from = entry.get("valueFrom")
    if not isinstance(value_from, dict) or not isinstance(
        value_from.get("secretKeyRef"), dict
    ):
        errors.append(f"server container {env_name} must use secretKeyRef")
        return
    ref = value_from["secretKeyRef"]
    if ref.get("optional") is not False:
        errors.append(
            f"server container {env_name} secretKeyRef must be required (optional: false)"
        )
    if not isinstance(ref.get("name"), str) or not ref.get("name").strip():
        errors.append(f"server container {env_name} secretKeyRef must set a non-empty name")
    if not isinstance(ref.get("key"), str) or not ref.get("key").strip():
        errors.append(f"server container {env_name} secretKeyRef must set a non-empty key")


def _valid_agent_server_url(url):
    if not isinstance(url, str) or AGENT_SERVER_URL_RE.fullmatch(url) is None:
        return False
    if any(ch in url for ch in "@?#") or any(ch.isspace() for ch in url):
        return False
    if ".." in url:
        return False
    authority = url[len("https://"):].split("/", 1)[0]
    if ":" in authority:
        port_text = authority.rsplit(":", 1)[1]
        if not port_text.isdigit() or not (1 <= int(port_text) <= 65535):
            return False
    return True


def _valid_server_base_url(url):
    if not isinstance(url, str) or SERVER_BASE_URL_RE.fullmatch(url) is None:
        return False
    if any(ch in url for ch in "@?#") or any(ch.isspace() for ch in url):
        return False
    if ".." in url:
        return False
    authority = url.split("://", 1)[1].split("/", 1)[0]
    if ":" in authority:
        port_text = authority.rsplit(":", 1)[1]
        if not port_text.isdigit() or not (1 <= int(port_text) <= 65535):
            return False
    return True


def _np_match_labels(selector, where, errors, exact=False, required_keys=None):
    if not isinstance(selector, dict):
        errors.append(f"{where}: selector must be a mapping")
        return None
    if "matchExpressions" in selector:
        errors.append(f"{where}: matchExpressions is forbidden")
    if "matchLabels" not in selector or set(selector.keys()) - {"matchLabels", "matchExpressions"}:
        errors.append(f"{where}: selector must contain only matchLabels")
    ml = selector.get("matchLabels")
    if not isinstance(ml, dict) or not ml:
        errors.append(f"{where}: matchLabels must be a non-empty mapping")
        return None
    if not all(isinstance(k, str) and isinstance(v, str) and v for k, v in ml.items()):
        errors.append(f"{where}: matchLabels keys and values must be non-empty strings")
        return None
    if exact:
        if set(ml.keys()) != NP_REQUIRED_MATCH_LABELS:
            errors.append(
                f"{where}: matchLabels must be exactly {sorted(NP_REQUIRED_MATCH_LABELS)}"
            )
    elif required_keys is not None:
        missing = set(required_keys) - set(ml.keys())
        if missing:
            errors.append(
                f"{where}: matchLabels missing required keys {sorted(missing)}"
            )
    return ml


class CheckError(Exception):
    pass


def load_yaml_all(text):
    """Parse a YAML stream into a list of Python objects."""
    try:
        import yaml  # type: ignore

        docs = list(yaml.safe_load_all(text))
        return [d for d in docs if d is not None]
    except ImportError:
        pass

    ruby = (
        "require 'yaml'; require 'json'; "
        "docs = YAML.load_stream($stdin.read); "
        "docs = docs.map { |d| d.nil? ? nil : d }; "
        "puts JSON.generate(docs)"
    )
    try:
        proc = subprocess.run(
            ["ruby", "-e", ruby],
            input=text,
            text=True,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise CheckError(
            "No YAML parser available: install PyYAML or Ruby (psych)"
        ) from exc
    if proc.returncode != 0:
        raise CheckError(f"YAML parse failed: {proc.stderr.strip()}")
    try:
        docs = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise CheckError(f"YAML-to-JSON conversion failed: {exc}") from exc
    if not isinstance(docs, list):
        docs = [docs]
    return [d for d in docs if d is not None]


def load_yaml_one(text, source="<yaml>"):
    docs = load_yaml_all(text)
    if len(docs) != 1:
        raise CheckError(f"{source}: expected exactly one YAML document, got {len(docs)}")
    if not isinstance(docs[0], dict):
        raise CheckError(f"{source}: expected a YAML mapping at the top level")
    return docs[0]


def deep_merge(base, override):
    if isinstance(base, dict) and isinstance(override, dict):
        out = copy.deepcopy(base)
        for key, value in override.items():
            if key in out:
                out[key] = deep_merge(out[key], value)
            else:
                out[key] = copy.deepcopy(value)
        return out
    return copy.deepcopy(override)


def coalesce_helm_nulls(obj):
    """Recursively drop None-valued mapping keys like Helm value coalescing."""
    if isinstance(obj, dict):
        return {
            key: coalesce_helm_nulls(value)
            for key, value in obj.items()
            if value is not None
        }
    if isinstance(obj, list):
        return [coalesce_helm_nulls(item) for item in obj]
    return obj


def _json_type_ok(value, expected):
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def _same_json_value(a, b):
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    return a == b


def validate_schema(instance, schema, root, path="$"):
    """Validate the JSON Schema draft-07 subset used by values.schema.json."""
    errors = []
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/"):
            return [f"{path}: unsupported $ref {ref!r}"]
        target = root
        for part in ref[2:].split("/"):
            target = target[part]
        return validate_schema(instance, target, root, path)

    if "anyOf" in schema:
        if not any(
            not validate_schema(instance, sub, root, path)
            for sub in schema["anyOf"]
        ):
            errors.append(f"{path}: does not satisfy anyOf")

    if "type" in schema:
        expected = schema["type"]
        expected_list = expected if isinstance(expected, list) else [expected]
        if not any(_json_type_ok(instance, item) for item in expected_list):
            errors.append(f"{path}: expected type {expected}, got {type(instance).__name__}")
            return errors

    if "const" in schema:
        if not _same_json_value(instance, schema["const"]):
            errors.append(f"{path}: must equal {schema['const']!r}, got {instance!r}")

    if "enum" in schema:
        if not any(_same_json_value(instance, item) for item in schema["enum"]):
            errors.append(f"{path}: must be one of {schema['enum']!r}, got {instance!r}")

    if "not" in schema:
        if not validate_schema(instance, schema["not"], root, path):
            errors.append(f"{path}: must not match forbidden schema")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: length {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(f"{path}: {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")
        props = schema.get("properties", {})
        for key, value in instance.items():
            if key in props:
                errors.extend(validate_schema(value, props[key], root, f"{path}.{key}"))
            else:
                addl = schema.get("additionalProperties", True)
                if addl is False:
                    errors.append(f"{path}: additional property {key!r} is not allowed")
                elif isinstance(addl, dict):
                    errors.extend(validate_schema(value, addl, root, f"{path}.{key}"))

    if isinstance(instance, list) and isinstance(schema.get("items"), dict):
        for idx, item in enumerate(instance):
            errors.extend(validate_schema(item, schema["items"], root, f"{path}[{idx}]"))

    for sub in schema.get("allOf", []):
        errors.extend(validate_schema(instance, sub, root, path))

    if "if" in schema:
        if not validate_schema(instance, schema["if"], root, path):
            if "then" in schema:
                errors.extend(validate_schema(instance, schema["then"], root, path))
        elif "else" in schema:
            errors.extend(validate_schema(instance, schema["else"], root, path))

    return errors


def check_chart_dir(chart_dir):
    errors = []
    for rel in REQUIRED_CHART_FILES:
        path = os.path.join(chart_dir, rel)
        if not os.path.isfile(path):
            errors.append(f"missing required chart file: {rel}")
        elif os.path.getsize(path) == 0:
            errors.append(f"chart file is empty: {rel}")
    if errors:
        return errors

    try:
        chart = load_yaml_one(open(os.path.join(chart_dir, "Chart.yaml")).read(), "Chart.yaml")
        if chart.get("apiVersion") != "v2":
            errors.append("Chart.yaml: apiVersion must be v2")
        if chart.get("name") != "vulnfrog":
            errors.append("Chart.yaml: name must be vulnfrog")
        if chart.get("type") != "application":
            errors.append("Chart.yaml: type must be application")
        if chart.get("version") != "0.5.0":
            errors.append("Chart.yaml: version must be 0.5.0")
        if str(chart.get("appVersion")) != "0.20.0":
            errors.append("Chart.yaml: appVersion must be 0.20.0")

        values = load_yaml_one(open(os.path.join(chart_dir, "values.yaml")).read(), "values.yaml")
        values_ebpf = load_yaml_one(
            open(os.path.join(chart_dir, "values-ebpf.yaml")).read(), "values-ebpf.yaml"
        )
        posture = load_yaml_one(
            open(os.path.join(chart_dir, "ci/posture-values.yaml")).read(),
            "ci/posture-values.yaml",
        )
        ebpf = load_yaml_one(
            open(os.path.join(chart_dir, "ci/ebpf-values.yaml")).read(),
            "ci/ebpf-values.yaml",
        )
        schema = json.loads(open(os.path.join(chart_dir, "values.schema.json")).read())
    except (CheckError, ValueError, OSError) as exc:
        return errors + [str(exc)]

    if schema.get("additionalProperties") is not False:
        errors.append("values.schema.json: top-level additionalProperties must be false")

    merged_posture = deep_merge(values, posture)
    merged_ebpf = deep_merge(deep_merge(values, ebpf), values_ebpf)
    merged_ebpf["server"] = deep_merge(
        merged_ebpf["server"], posture["server"]
    )
    for label, candidate in [
        ("values+posture", merged_posture),
        ("values+ebpf-values+ci/ebpf-values", merged_ebpf),
    ]:
        errs = validate_schema(candidate, schema, schema)
        if errs:
            errors.append(f"schema rejected valid {label}: {errs[0]}")

    def mutate_valid(fn):
        candidate = copy.deepcopy(merged_posture)
        fn(candidate)
        return candidate

    negative_cases = [
        ("server.replicas != 1", lambda v: v["server"].__setitem__("replicas", 2)),
        (
            "credential-bearing server.baseURL",
            lambda v: v["server"].__setitem__(
                "baseURL", "https://user:pass@example.com"
            ),
        ),
        (
            "query-bearing server.baseURL",
            lambda v: v["server"].__setitem__("baseURL", "https://example.com?token=1"),
        ),
        (
            "fragment-bearing server.baseURL",
            lambda v: v["server"].__setitem__("baseURL", "https://example.com#frag"),
        ),
        (
            "path-bearing server.baseURL",
            lambda v: v["server"].__setitem__("baseURL", "https://example.com/path"),
        ),
        (
            "plaintext server.baseURL with manual TLS",
            lambda v: v["server"].__setitem__("baseURL", "http://example.com"),
        ),
        (
            "server.enabled with empty existingSecret",
            lambda v: v["server"].__setitem__("existingSecret", ""),
        ),
        (
            "tls manual with empty existingSecret",
            lambda v: v["server"]["tls"].__setitem__("existingSecret", ""),
        ),
        (
            "unknown tls mode",
            lambda v: v["server"]["tls"].__setitem__("mode", "acme"),
        ),
        (
            "public service type",
            lambda v: v["server"]["service"].__setitem__("type", "LoadBalancer"),
        ),
        ("unknown agent mode", lambda v: v["agent"].__setitem__("mode", "full")),
        (
            "empty nodeTokenPath",
            lambda v: v["agent"]["credentials"].__setitem__("nodeTokenPath", ""),
        ),
        (
            "relative nodeTokenPath",
            lambda v: v["agent"]["credentials"].__setitem__("nodeTokenPath", "agent.token"),
        ),
        (
            "root nodeTokenPath",
            lambda v: v["agent"]["credentials"].__setitem__("nodeTokenPath", "/"),
        ),
        (
            "root-level nodeTokenPath file",
            lambda v: v["agent"]["credentials"].__setitem__("nodeTokenPath", "/agent.token"),
        ),
        (
            "trailing slash nodeTokenPath",
            lambda v: v["agent"]["credentials"].__setitem__(
                "nodeTokenPath", "/var/lib/vulnfrog/"
            ),
        ),
        (
            "extra credential field",
            lambda v: v["agent"]["credentials"].__setitem__("enrollmentToken", "shared"),
        ),
        (
            "agent logs enabled",
            lambda v: v["agent"]["logs"].__setitem__("enabled", True),
        ),
        (
            "arbitrary osReleasePath",
            lambda v: v["agent"]["hostMounts"].__setitem__("osReleasePath", "/etc/shadow"),
        ),
        (
            "arbitrary dpkgStatusPath",
            lambda v: v["agent"]["hostMounts"].__setitem__(
                "dpkgStatusPath", "/etc/passwd"
            ),
        ),
        (
            "arbitrary apkInstalledPath",
            lambda v: v["agent"]["hostMounts"].__setitem__(
                "apkInstalledPath", "/var/lib/dpkg/status"
            ),
        ),
        (
            "non-linux nodeSelector",
            lambda v: v["agent"]["nodeSelector"].__setitem__("kubernetes.io/os", "windows"),
        ),
        (
            "missing linux nodeSelector",
            lambda v: v["agent"].__setitem__("nodeSelector", {}),
        ),
        (
            "http agent serverURL",
            lambda v: v["agent"].__setitem__("serverURL", "http://vulnfrog.internal"),
        ),
        (
            "credential-bearing agent serverURL",
            lambda v: v["agent"].__setitem__(
                "serverURL", "https://user:pass@vulnfrog.internal"
            ),
        ),
        (
            "query-bearing agent serverURL",
            lambda v: v["agent"].__setitem__(
                "serverURL", "https://vulnfrog.internal?token=x"
            ),
        ),
        (
            "fragment-bearing agent serverURL",
            lambda v: v["agent"].__setitem__(
                "serverURL", "https://vulnfrog.internal#frag"
            ),
        ),
        (
            "whitespace agent serverURL",
            lambda v: v["agent"].__setitem__(
                "serverURL", "https://vulnfrog.internal/a b"
            ),
        ),
        (
            "empty agent serverURL with server disabled",
            lambda v: v["server"].__setitem__("enabled", False),
        ),
        (
            "empty agent serverURL with tls off",
            lambda v: v["server"]["tls"].__setitem__("mode", "off"),
        ),
        (
            "nodeTokenPath /etc/shadow",
            lambda v: v["agent"]["credentials"].__setitem__("nodeTokenPath", "/etc/shadow"),
        ),
        (
            "nodeTokenPath /root/.ssh/id_rsa",
            lambda v: v["agent"]["credentials"].__setitem__(
                "nodeTokenPath", "/root/.ssh/id_rsa"
            ),
        ),
        (
            "nodeTokenPath traversal",
            lambda v: v["agent"]["credentials"].__setitem__(
                "nodeTokenPath", "/var/lib/vulnfrog/../etc/shadow"
            ),
        ),
        (
            "nodeTokenPath parent segment",
            lambda v: v["agent"]["credentials"].__setitem__(
                "nodeTokenPath", "/var/lib/vulnfrog/.."
            ),
        ),
        (
            "Unconfined seccomp",
            lambda v: (
                v["agent"]["ebpf"].__setitem__("enabled", True),
                v["agent"]["ebpf"]["seccompProfile"].__setitem__("type", "Unconfined"),
            ),
        ),
        (
            "Localhost seccomp without profile",
            lambda v: (
                v["agent"]["ebpf"].__setitem__("enabled", True),
                v["agent"]["ebpf"]["seccompProfile"].__setitem__("type", "Localhost"),
                v["agent"]["ebpf"]["seccompProfile"].__setitem__("localhostProfile", ""),
            ),
        ),
        (
            "server.logStore.dir /tmp/logs",
            lambda v: v["server"]["logStore"].__setitem__("dir", "/tmp/logs"),
        ),
        (
            "server.logStore.dir traversal",
            lambda v: v["server"]["logStore"].__setitem__("dir", "/data/../etc"),
        ),
        (
            "s3_parquet missing bucket",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__(
                    "existingSecret", "vulnfrog-s3"
                ),
            ),
        ),
        (
            "s3_parquet missing existingSecret",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__(
                    "bucket", "vulnfrog-logs"
                ),
            ),
        ),
        (
            "s3_parquet inline plaintext accessKey",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__(
                    "bucket", "vulnfrog-logs"
                ),
                v["server"]["logStore"]["s3"].__setitem__(
                    "existingSecret", "vulnfrog-s3"
                ),
                v["server"]["logStore"]["s3"].__setitem__(
                    "accessKey", "plaintext-access-key"
                ),
            ),
        ),
        (
            "s3_parquet inline plaintext secretKey",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__(
                    "bucket", "vulnfrog-logs"
                ),
                v["server"]["logStore"]["s3"].__setitem__(
                    "existingSecret", "vulnfrog-s3"
                ),
                v["server"]["logStore"]["s3"].__setitem__(
                    "secretKey", "plaintext-secret-key"
                ),
            ),
        ),
        (
            "s3.timeout below 5s",
            lambda v: v["server"]["logStore"]["s3"].__setitem__("timeout", "4s"),
        ),
        (
            "s3.timeout above 120s",
            lambda v: v["server"]["logStore"]["s3"].__setitem__("timeout", "121s"),
        ),
        (
            "s3.reconcileInterval below 5s",
            lambda v: v["server"]["logStore"]["s3"].__setitem__(
                "reconcileInterval", "4s"
            ),
        ),
        (
            "s3.reconcileInterval above 300s",
            lambda v: v["server"]["logStore"]["s3"].__setitem__(
                "reconcileInterval", "301s"
            ),
        ),
        (
            "s3.passBudget below 1s",
            lambda v: v["server"]["logStore"]["s3"].__setitem__(
                "passBudget", "0s"
            ),
        ),
        (
            "s3.passBudget above 60s",
            lambda v: v["server"]["logStore"]["s3"].__setitem__(
                "passBudget", "61s"
            ),
        ),
        (
            "clickhouse missing url",
            lambda v: v["server"]["logStore"].__setitem__("driver", "clickhouse"),
        ),
        (
            "clickhouse credential-bearing url",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "clickhouse"),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "url", "https://user:pass@clickhouse.example.com:8443"
                ),
            ),
        ),
        (
            "clickhouse timeout 1s",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "clickhouse"),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "url", "https://clickhouse.example.com:8443"
                ),
                v["server"]["logStore"]["clickhouse"].__setitem__("timeout", "1s"),
            ),
        ),
        (
            "clickhouse timeout above 120s",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "clickhouse"),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "url", "https://clickhouse.example.com:8443"
                ),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "timeout", "121s"
                ),
            ),
        ),
        (
            "clickhouse inline plaintext user",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "clickhouse"),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "url", "https://clickhouse.example.com:8443"
                ),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "user", "plaintext-user"
                ),
            ),
        ),
        (
            "clickhouse inline plaintext password",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "clickhouse"),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "url", "https://clickhouse.example.com:8443"
                ),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "password", "plaintext-password"
                ),
            ),
        ),
        (
            "s3 endpoint malformed port",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__("bucket", "vulnfrog-logs"),
                v["server"]["logStore"]["s3"].__setitem__("existingSecret", "s3-creds"),
                v["server"]["logStore"]["s3"].__setitem__(
                    "endpoint", "https://s3.example.com:bad"
                ),
            ),
        ),
        (
            "s3 endpoint port 0",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__("bucket", "vulnfrog-logs"),
                v["server"]["logStore"]["s3"].__setitem__("existingSecret", "s3-creds"),
                v["server"]["logStore"]["s3"].__setitem__(
                    "endpoint", "https://s3.example.com:0"
                ),
            ),
        ),
        (
            "s3 endpoint port 65536",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__("bucket", "vulnfrog-logs"),
                v["server"]["logStore"]["s3"].__setitem__("existingSecret", "s3-creds"),
                v["server"]["logStore"]["s3"].__setitem__(
                    "endpoint", "https://s3.example.com:65536"
                ),
            ),
        ),
        (
            "s3 whitespace-only bucket",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__("bucket", "   "),
                v["server"]["logStore"]["s3"].__setitem__("existingSecret", "s3-creds"),
            ),
        ),
        (
            "s3 whitespace-only existingSecret",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
                v["server"]["logStore"]["s3"].__setitem__("bucket", "vulnfrog-logs"),
                v["server"]["logStore"]["s3"].__setitem__("existingSecret", "   "),
            ),
        ),
        (
            "clickhouse url malformed port",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "clickhouse"),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "url", "https://clickhouse.example.com:bad"
                ),
            ),
        ),
        (
            "clickhouse url port 0",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "clickhouse"),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "url", "https://clickhouse.example.com:0"
                ),
            ),
        ),
        (
            "clickhouse url port 65536",
            lambda v: (
                v["server"]["logStore"].__setitem__("driver", "clickhouse"),
                v["server"]["logStore"]["clickhouse"].__setitem__(
                    "url", "https://clickhouse.example.com:65536"
                ),
            ),
        ),
        (
            "k8sCollector default serviceAccount name",
            lambda v: v["k8sCollector"]["serviceAccount"].__setitem__(
                "name", "default"
            ),
        ),
        (
            "k8sCollector invalid serviceAccount name",
            lambda v: v["k8sCollector"]["serviceAccount"].__setitem__(
                "name", "Bad_Name"
            ),
        ),
        (
            "k8sCollector whitespace serviceAccount name",
            lambda v: v["k8sCollector"]["serviceAccount"].__setitem__("name", "   "),
        ),
        (
            "k8sCollector extra property",
            lambda v: v["k8sCollector"].__setitem__("namespace", "kube-system"),
        ),
        (
            "k8sCollector enabled existing SA with empty name",
            lambda v: (
                v["k8sCollector"].__setitem__("enabled", True),
                v["k8sCollector"]["serviceAccount"].__setitem__("create", False),
                v["k8sCollector"]["serviceAccount"].__setitem__("name", ""),
            ),
        ),
        (
            "k8sCollector enabled existing SA named default",
            lambda v: (
                v["k8sCollector"].__setitem__("enabled", True),
                v["k8sCollector"]["serviceAccount"].__setitem__("create", False),
                v["k8sCollector"]["serviceAccount"].__setitem__("name", "default"),
            ),
        ),
        (
            "agent podEnrichment non-boolean enabled",
            lambda v: v["agent"]["podEnrichment"].__setitem__("enabled", "true"),
        ),
        (
            "agent podEnrichment extra property",
            lambda v: v["agent"]["podEnrichment"].__setitem__(
                "fields", ["metadata.name"]
            ),
        ),
    ]
    for tls_section in ("server", "agent"):
        tls_keys = (
            ("minVersion", "outboundMinVersion")
            if tls_section == "server"
            else ("minVersion",)
        )
        for tls_key in tls_keys:
            for bad_label, bad_value in (
                ("1.1", "1.1"),
                ("1.0", "1.0"),
                ("empty string", ""),
                ("numeric float 1.3", 1.3),
                ("boolean True", True),
                ("boolean False", False),
            ):
                negative_cases.append(
                    (
                        f"{tls_section}.tls.{tls_key} = {bad_label}",
                        lambda v, s=tls_section, k=tls_key, val=bad_value: v[s][
                            "tls"
                        ].__setitem__(k, val),
                    )
                )
    for label, fn in negative_cases:
        errs = validate_schema(mutate_valid(fn), schema, schema)
        if not errs:
            errors.append(f"values.schema.json failed to reject: {label}")

    omitted_tls_cases = [
        ("server.tls.minVersion", lambda v: v["server"]["tls"].pop("minVersion")),
        (
            "server.tls.outboundMinVersion",
            lambda v: v["server"]["tls"].pop("outboundMinVersion"),
        ),
        ("agent.tls.minVersion", lambda v: v["agent"]["tls"].pop("minVersion")),
        ("agent.tls", lambda v: v["agent"].pop("tls")),
    ]
    for label, omit in omitted_tls_cases:
        if validate_schema(mutate_valid(omit), schema, schema):
            errors.append(f"values.schema.json rejected omitted {label}")

    coalesced_tls_cases = [
        (
            "server.tls.minVersion",
            lambda v: v["server"]["tls"].__setitem__("minVersion", None),
            lambda v: "minVersion" not in v["server"]["tls"],
        ),
        (
            "server.tls.outboundMinVersion",
            lambda v: v["server"]["tls"].__setitem__("outboundMinVersion", None),
            lambda v: "outboundMinVersion" not in v["server"]["tls"],
        ),
        (
            "agent.tls.minVersion",
            lambda v: v["agent"]["tls"].__setitem__("minVersion", None),
            lambda v: "minVersion" not in v["agent"]["tls"],
        ),
        (
            "agent.tls",
            lambda v: v["agent"].__setitem__("tls", None),
            lambda v: "tls" not in v["agent"],
        ),
    ]
    for label, clear, is_omitted in coalesced_tls_cases:
        coalesced = coalesce_helm_nulls(mutate_valid(clear))
        if not is_omitted(coalesced):
            errors.append(f"coalesce_helm_nulls did not remove {label}")
        if validate_schema(coalesced, schema, schema):
            errors.append(f"values.schema.json rejected coalesced null {label}")

    for tls_section in ("server", "agent"):
        tls_keys = (
            ("minVersion", "outboundMinVersion")
            if tls_section == "server"
            else ("minVersion",)
        )
        for tls_key in tls_keys:
            for good_value in ("1.2", "1.3"):
                tls_candidate = mutate_valid(
                    lambda v, s=tls_section, k=tls_key, val=good_value: v[s][
                        "tls"
                    ].__setitem__(k, val)
                )
                if validate_schema(tls_candidate, schema, schema):
                    errors.append(
                        f"values.schema.json rejected valid {tls_section}.tls.{tls_key} = {good_value}"
                    )

    https_candidate = mutate_valid(
        lambda v: v["agent"].__setitem__(
            "serverURL", "https://vulnfrog.example.internal"
        )
    )
    if validate_schema(https_candidate, schema, schema):
        errors.append("values.schema.json rejected valid https agent.serverURL")
    https_base_candidate = mutate_valid(
        lambda v: v["server"].__setitem__("baseURL", "https://vulnfrog.example.internal")
    )
    if validate_schema(https_base_candidate, schema, schema):
        errors.append("values.schema.json rejected valid https server.baseURL")
    http_off_candidate = mutate_valid(
        lambda v: (
            v["server"].__setitem__("baseURL", "http://vulnfrog.example.internal"),
            v["server"]["tls"].__setitem__("mode", "off"),
            v["agent"].__setitem__(
                "serverURL", "https://vulnfrog.example.internal"
            ),
        )
    )
    if validate_schema(http_off_candidate, schema, schema):
        errors.append("values.schema.json rejected valid http server.baseURL with tls off")
    valid_s3_parquet = mutate_valid(
        lambda v: (
            v["server"]["logStore"].__setitem__("driver", "s3_parquet"),
            v["server"]["logStore"]["s3"].__setitem__(
                "endpoint", "https://s3.example.com"
            ),
            v["server"]["logStore"]["s3"].__setitem__("bucket", "vulnfrog-logs"),
            v["server"]["logStore"]["s3"].__setitem__(
                "existingSecret", "vulnfrog-s3"
            ),
            v["server"]["logStore"]["s3"].__setitem__("timeout", "2m"),
            v["server"]["logStore"]["s3"].__setitem__(
                "reconcileInterval", "5m"
            ),
            v["server"]["logStore"]["s3"].__setitem__("passBudget", "1m"),
        )
    )
    errs = validate_schema(valid_s3_parquet, schema, schema)
    if errs:
        errors.append(
            f"values.schema.json rejected valid s3_parquet values: {errs[0]}"
        )
    valid_clickhouse = mutate_valid(
        lambda v: (
            v["server"]["logStore"].__setitem__("driver", "clickhouse"),
            v["server"]["logStore"]["clickhouse"].__setitem__(
                "url", "https://clickhouse.example.com:8443"
            ),
            v["server"]["logStore"]["clickhouse"].__setitem__(
                "existingSecret", "vulnfrog-clickhouse"
            ),
            v["server"]["logStore"]["clickhouse"].__setitem__("database", "vulnfrog"),
            v["server"]["logStore"]["clickhouse"].__setitem__("timeout", "1m"),
        )
    )
    errs = validate_schema(valid_clickhouse, schema, schema)
    if errs:
        errors.append(
            f"values.schema.json rejected valid clickhouse values: {errs[0]}"
        )
    for token_dir in (
        "/var/lib/vulnfrog/token",
        "/var/lib/vulnfrog-agent/token",
        "/etc/vulnfrog/token",
        "/run/vulnfrog/token",
    ):
        token_candidate = mutate_valid(
            lambda v, p=token_dir: v["agent"]["credentials"].__setitem__(
                "nodeTokenPath", p
            )
        )
        if validate_schema(token_candidate, schema, schema):
            errors.append(
                f"values.schema.json rejected approved nodeTokenPath {token_dir}"
            )

    k8s_collector_default_candidate = mutate_valid(
        lambda v: v["k8sCollector"].__setitem__("enabled", True)
    )
    if validate_schema(k8s_collector_default_candidate, schema, schema):
        errors.append("values.schema.json rejected valid k8sCollector default values")
    k8s_collector_existing_candidate = mutate_valid(
        lambda v: (
            v["k8sCollector"].__setitem__("enabled", True),
            v["k8sCollector"]["serviceAccount"].__setitem__("create", False),
            v["k8sCollector"]["serviceAccount"].__setitem__(
                "name", "existing-collector"
            ),
        )
    )
    if validate_schema(k8s_collector_existing_candidate, schema, schema):
        errors.append(
            "values.schema.json rejected valid k8sCollector existing ServiceAccount"
        )
    pod_enrichment_candidate = mutate_valid(
        lambda v: v["agent"]["podEnrichment"].__setitem__("enabled", True)
    )
    if validate_schema(pod_enrichment_candidate, schema, schema):
        errors.append("values.schema.json rejected valid agent.podEnrichment values")
    without_new_fields = mutate_valid(
        lambda v: (
            v.pop("k8sCollector", None),
            v["agent"].pop("podEnrichment", None),
        )
    )
    if validate_schema(without_new_fields, schema, schema):
        errors.append(
            "values.schema.json rejected values without k8sCollector or podEnrichment"
        )

    if not open(os.path.join(chart_dir, "values.schema.json")).read().strip():
        errors.append("values.schema.json is empty")

    template_expectations = {
        "templates/server-configmap.yaml": [
            ('{{- $serverTLS := .Values.server.tls | default dict }}', 1),
            ('min_version: {{ $serverTLS.minVersion | default "1.2" | quote }}', 2),
            ('outbound_min_version: {{ $serverTLS.outboundMinVersion | default "1.2" | quote }}', 2),
        ],
        "templates/agent-configmap.yaml": [
            ('{{- $agentTLS := .Values.agent.tls | default dict }}', 1),
            ('tls_min_version: {{ $agentTLS.minVersion | default "1.2" | quote }}', 1),
        ],
        "templates/agent-daemonset.yaml": [
            ('{{- $agentTLS := .Values.agent.tls | default dict }}', 1),
        ],
    }
    for rel, needles in template_expectations.items():
        try:
            text = open(os.path.join(chart_dir, rel)).read()
        except OSError as exc:
            errors.append(f"{rel}: {exc}")
            continue
        for needle, min_count in needles:
            if text.count(needle) < min_count:
                errors.append(f"{rel}: missing TLS default expression {needle!r}")
        if ".Values.agent.tls." in text:
            errors.append(f"{rel}: unguarded .Values.agent.tls access")
        if ".Values.server.tls." in text:
            errors.append(f"{rel}: unguarded .Values.server.tls access")

    if errors:
        return errors
    print(
        f"chart-dir OK: {len(REQUIRED_CHART_FILES)} required files present, "
        f"{len(negative_cases)} schema rejection checks passed"
    )
    return []


def _pod_specs(docs):
    for doc in docs:
        kind = doc.get("kind")
        if kind in ("StatefulSet", "DaemonSet", "Deployment", "ReplicaSet", "Job"):
            spec = ((doc.get("spec") or {}).get("template") or {}).get("spec")
        elif kind == "Pod":
            spec = doc.get("spec")
        else:
            continue
        if isinstance(spec, dict):
            yield doc, spec


def _containers(spec):
    containers = []
    for key in ("containers", "initContainers"):
        value = spec.get(key)
        if isinstance(value, list):
            containers.extend(c for c in value if isinstance(c, dict))
    return containers


def _all_containers(spec):
    containers = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        value = spec.get(key)
        if isinstance(value, list):
            containers.extend(c for c in value if isinstance(c, dict))
    return containers


def _seccomp(security_context, errors, where):
    profile = (security_context or {}).get("seccompProfile")
    if not isinstance(profile, dict):
        errors.append(f"{where}: seccompProfile is required")
        return None
    ptype = profile.get("type")
    if ptype not in ("RuntimeDefault", "Localhost"):
        errors.append(f"{where}: seccompProfile.type must be RuntimeDefault or Localhost, got {ptype!r}")
    if ptype == "Localhost" and not str(profile.get("localhostProfile") or "").strip():
        errors.append(f"{where}: seccompProfile.localhostProfile must be non-empty for Localhost")
    return ptype


def _require_false(mapping, key, where, errors):
    if mapping.get(key) is not False:
        errors.append(f"{where}: {key} must be false, got {mapping.get(key)!r}")


def _pod_labels(doc):
    kind = doc.get("kind")
    if kind in ("StatefulSet", "DaemonSet", "Deployment", "ReplicaSet", "Job"):
        return (
            (((doc.get("spec") or {}).get("template") or {}).get("metadata") or {})
            .get("labels")
            or {}
        )
    if kind == "Pod":
        return (doc.get("metadata") or {}).get("labels") or {}
    return {}


def _pod_annotations(doc):
    kind = doc.get("kind")
    if kind in ("StatefulSet", "DaemonSet", "Deployment", "ReplicaSet", "Job"):
        return (
            (((doc.get("spec") or {}).get("template") or {}).get("metadata") or {})
            .get("annotations")
            or {}
        )
    if kind == "Pod":
        return (doc.get("metadata") or {}).get("annotations") or {}
    return {}


def _selector_matches(selector_labels, labels):
    return (
        isinstance(selector_labels, dict)
        and bool(selector_labels)
        and all(labels.get(k) == v for k, v in selector_labels.items())
    )


def _volume_sources(vol):
    return {k: v for k, v in vol.items() if k != "name"}


def _check_configmap_refs(volumes, volume_mounts, where, errors, rendered_configmaps):
    mounts_by_vol = {}
    for mount in volume_mounts or []:
        if isinstance(mount, dict):
            mounts_by_vol.setdefault(mount.get("name"), []).append(mount)
    for vol_name, vol in volumes.items():
        config_map = vol.get("configMap")
        if not isinstance(config_map, dict):
            continue
        name = config_map.get("name")
        if name in rendered_configmaps:
            continue
        mount_paths = [
            m.get("mountPath") for m in mounts_by_vol.get(vol_name, [])
        ]
        if any(path == "/etc/ssl/certs/vulnfrog-ca.crt" for path in mount_paths):
            continue
        errors.append(
            f"{where}: volume {vol_name!r} references missing ConfigMap {name!r}"
        )


def _validate_peer_list(peers, where, errors):
    if not isinstance(peers, list) or not peers:
        errors.append(f"{where}: must not be unrestricted; peer selector list is required")
        return False
    ok = True
    for peer in peers:
        if not isinstance(peer, dict) or not peer:
            errors.append(f"{where}: unrestricted or empty peer selector")
            ok = False
            continue
        if "ipBlock" in peer:
            ip = peer.get("ipBlock")
            if not isinstance(ip, dict) or not str(ip.get("cidr") or "").strip():
                errors.append(f"{where}: ipBlock peer requires a cidr")
                ok = False
            if len(peer) != 1:
                errors.append(f"{where}: ipBlock peer must not combine other selectors")
                ok = False
            continue
        has_pod = "podSelector" in peer
        has_ns = "namespaceSelector" in peer
        if not has_pod and not has_ns:
            errors.append(f"{where}: peer must include podSelector, namespaceSelector, or ipBlock")
            ok = False
            continue
        if has_pod:
            ps = peer.get("podSelector")
            if not isinstance(ps, dict):
                errors.append(f"{where}: podSelector must be a mapping")
                ok = False
            else:
                if "matchExpressions" in ps:
                    errors.append(f"{where}: podSelector.matchExpressions is forbidden")
                    ok = False
                if set(ps.keys()) != {"matchLabels"}:
                    errors.append(f"{where}: podSelector must contain only matchLabels")
                    ok = False
                if (
                    not isinstance(ps.get("matchLabels"), dict)
                    or not ps.get("matchLabels")
                    or not all(
                        isinstance(k, str) and isinstance(v, str) and v
                        for k, v in ps["matchLabels"].items()
                    )
                ):
                    errors.append(
                        f"{where}: podSelector must include non-empty string matchLabels"
                    )
                    ok = False
        if has_ns:
            ns = peer.get("namespaceSelector")
            if not isinstance(ns, dict):
                errors.append(f"{where}: namespaceSelector must be a mapping")
                ok = False
            else:
                if "matchExpressions" in ns:
                    errors.append(
                        f"{where}: namespaceSelector.matchExpressions is forbidden"
                    )
                    ok = False
                if set(ns.keys()) != {"matchLabels"}:
                    errors.append(
                        f"{where}: namespaceSelector must contain only matchLabels"
                    )
                    ok = False
                if (
                    not isinstance(ns.get("matchLabels"), dict)
                    or not ns.get("matchLabels")
                    or not all(
                        isinstance(k, str) and isinstance(v, str) and v
                        for k, v in ns["matchLabels"].items()
                    )
                ):
                    errors.append(
                        f"{where}: namespaceSelector must include non-empty string matchLabels"
                    )
                    ok = False
        if len(peer) > 2 or (len(peer) == 2 and not (has_pod and has_ns)):
            errors.append(f"{where}: unexpected peer fields {sorted(peer)}")
            ok = False
    return ok


def _validate_ports(ports, where, errors):
    if not isinstance(ports, list) or not ports:
        errors.append(f"{where}: ports must be explicitly restricted")
        return []
    parsed = []
    for port in ports:
        if not isinstance(port, dict):
            errors.append(f"{where}: port entry must be a mapping")
            continue
        if "endPort" in port:
            errors.append(f"{where}: NetworkPolicy port endPort range expansion is forbidden")
        proto = port.get("protocol")
        number = port.get("port")
        if proto not in ("TCP", "UDP", "SCTP"):
            errors.append(f"{where}: port protocol must be TCP, UDP, or SCTP")
        if not isinstance(number, int) and not isinstance(number, str):
            errors.append(f"{where}: port must be an integer or named port")
            continue
        parsed.append((proto, number))
    return parsed


def _validate_egress_rule(rule, where, errors, server_port, server_labels, expected_dns_ns):
    if not isinstance(rule, dict):
        errors.append(f"{where}: egress rule must be a mapping")
        return None
    to = rule.get("to")
    if not isinstance(to, list) or not to:
        errors.append(f"{where}: egress rule must restrict destinations with 'to'")
        return None
    _validate_peer_list(to, where, errors)
    ports = _validate_ports(rule.get("ports"), where, errors)
    kinds = set()
    for peer in to:
        if not isinstance(peer, dict):
            continue
        if "podSelector" in peer and "namespaceSelector" not in peer and "ipBlock" not in peer:
            ps = peer.get("podSelector")
            ml = (ps or {}).get("matchLabels") if isinstance(ps, dict) else None
            if (
                set(peer.keys()) != {"podSelector"}
                or not isinstance(ps, dict)
                or set(ps.keys()) != {"matchLabels"}
                or "matchExpressions" in ps
                or not isinstance(ml, dict)
                or set(ml.keys()) != NP_REQUIRED_MATCH_LABELS
                or ml.get("app.kubernetes.io/component") != "server"
                or not _selector_matches(ml, server_labels)
            ):
                errors.append(
                    f"{where}: server egress peer podSelector must include name, instance, and component=server with no matchExpressions/namespaceSelector/ipBlock"
                )
            else:
                ports_set = set(ports)
                if ports_set != {("TCP", server_port)}:
                    errors.append(
                        f"{where}: server egress must use only container TCP port {server_port}"
                    )
                kinds.add("server")
        elif "namespaceSelector" in peer and "podSelector" not in peer and "ipBlock" not in peer:
            ns = peer.get("namespaceSelector")
            nml = (ns or {}).get("matchLabels") if isinstance(ns, dict) else None
            if (
                set(peer.keys()) != {"namespaceSelector"}
                or not isinstance(ns, dict)
                or set(ns.keys()) != {"matchLabels"}
                or "matchExpressions" in ns
                or not isinstance(nml, dict)
            ):
                errors.append(
                    f"{where}: DNS egress peer must use namespaceSelector.matchLabels only"
                )
            elif nml != {"kubernetes.io/metadata.name": expected_dns_ns}:
                errors.append(
                    f"{where}: DNS egress must target exactly {{\"kubernetes.io/metadata.name\": {expected_dns_ns!r}}}"
                )
            else:
                ports_set = set(ports)
                if ports_set != {("UDP", 53), ("TCP", 53)}:
                    errors.append(f"{where}: DNS egress must allow only port 53 UDP/TCP")
                kinds.add("dns")
        else:
            errors.append(f"{where}: egress peer is too broad or unexpected")
    return kinds


def _check_checksum(doc, where, errors):
    annotations = _pod_annotations(doc)
    checksum = annotations.get("checksum/config")
    if not isinstance(checksum, str) or re.fullmatch(r"[0-9a-f]{64}", checksum) is None:
        errors.append(f"{where}: pod template must have checksum/config sha256 annotation")


def _validate_collector_rbac(docs, errors):
    allowed_resources = {
        "": {"pods", "namespaces", "nodes", "services", "serviceaccounts"},
        "apps": {"daemonsets"},
        "rbac.authorization.k8s.io": {
            "roles",
            "rolebindings",
            "clusterroles",
            "clusterrolebindings",
        },
    }
    for doc in docs:
        if doc.get("kind") != "ServiceAccount":
            continue
        sa_name = str((doc.get("metadata") or {}).get("name") or "")
        where = f"ServiceAccount/{sa_name or '<unnamed>'}"
        if not sa_name:
            errors.append(f"{where}: metadata.name must be non-empty")
        if sa_name.lower() == "default":
            errors.append(f"{where}: must not render the default ServiceAccount")
        if doc.get("automountServiceAccountToken") is not False:
            errors.append(f"{where}: automountServiceAccountToken must be false")

    rendered_role_names = set()
    for doc in docs:
        if doc.get("kind") != "ClusterRole":
            continue
        cr_name = str((doc.get("metadata") or {}).get("name") or "")
        if cr_name:
            rendered_role_names.add(cr_name)
        where = f"ClusterRole/{cr_name or '<unnamed>'}"
        if "aggregationRule" in doc:
            errors.append(f"{where}: aggregationRule is forbidden")
        rules = doc.get("rules")
        if not isinstance(rules, list) or not rules:
            errors.append(f"{where}: rules must be a non-empty list")
            continue
        for idx, rule in enumerate(rules):
            rwhere = f"{where} rule {idx}"
            if not isinstance(rule, dict):
                errors.append(f"{rwhere}: rule must be a mapping")
                continue
            if "nonResourceURLs" in rule:
                errors.append(f"{rwhere}: nonResourceURLs are forbidden")
            verbs = rule.get("verbs")
            if not isinstance(verbs, list) or not verbs:
                errors.append(f"{rwhere}: verbs must be a non-empty list")
            else:
                for verb in verbs:
                    if not isinstance(verb, str) or verb not in ("get", "list"):
                        errors.append(
                            f"{rwhere}: verb {verb!r} is forbidden (only get, list allowed)"
                        )
            for field in ("apiGroups", "resources", "resourceNames"):
                items = rule.get(field)
                if items is None:
                    continue
                if not isinstance(items, list):
                    errors.append(f"{rwhere}: {field} must be a list")
                    continue
                for item in items:
                    if field != "resourceNames" and (not isinstance(item, str) or "*" in item):
                        errors.append(f"{rwhere}: invalid {field} entry {item!r}")
                    elif field == "resourceNames" and "*" in str(item):
                        errors.append(
                            f"{rwhere}: wildcard in {field} {item!r} is forbidden"
                        )
            api_groups = rule.get("apiGroups")
            resources = rule.get("resources")
            if not isinstance(api_groups, list) or not api_groups:
                errors.append(f"{rwhere}: apiGroups must be a non-empty list")
            if not isinstance(resources, list) or not resources:
                errors.append(f"{rwhere}: resources must be a non-empty list")
            if isinstance(api_groups, list) and isinstance(resources, list):
                for group in api_groups:
                    if not isinstance(group, str) or group not in allowed_resources:
                        errors.append(f"{rwhere}: unexpected apiGroup {group!r}")
                for resource in resources:
                    if not isinstance(resource, str):
                        errors.append(f"{rwhere}: invalid resource {resource!r}")
                        continue
                    if resource == "secrets" or resource.startswith("secrets/"):
                        errors.append(f"{rwhere}: secrets resource is forbidden")
                    for group in api_groups:
                        if not isinstance(group, str):
                            continue
                        if resource not in allowed_resources.get(group, set()):
                            errors.append(
                                f"{rwhere}: resource {resource!r} is not allowed for apiGroup {group!r}"
                            )

    for doc in docs:
        if doc.get("kind") != "ClusterRoleBinding":
            continue
        crb_name = str((doc.get("metadata") or {}).get("name") or "")
        where = f"ClusterRoleBinding/{crb_name or '<unnamed>'}"
        role_ref = doc.get("roleRef")
        if not isinstance(role_ref, dict):
            errors.append(f"{where}: roleRef must be a mapping")
        else:
            if role_ref.get("apiGroup") != "rbac.authorization.k8s.io":
                errors.append(
                    f"{where}: roleRef.apiGroup must be rbac.authorization.k8s.io"
                )
            if role_ref.get("kind") != "ClusterRole":
                errors.append(f"{where}: roleRef.kind must be ClusterRole")
            role_name = role_ref.get("name")
            if not isinstance(role_name, str) or not role_name:
                errors.append(f"{where}: roleRef.name must be set")
            elif role_name not in rendered_role_names:
                errors.append(
                    f"{where}: roleRef.name must reference a rendered ClusterRole"
                )
        subjects = doc.get("subjects")
        if not isinstance(subjects, list) or not subjects:
            errors.append(f"{where}: subjects must be a non-empty list")
            continue
        for subject in subjects:
            if not isinstance(subject, dict):
                errors.append(f"{where}: subject must be a mapping")
                continue
            kind = subject.get("kind")
            name = subject.get("name")
            if kind != "ServiceAccount":
                errors.append(
                    f"{where}: subject kind must be ServiceAccount, got {kind!r}"
                )
            if not isinstance(name, str) or not name:
                errors.append(f"{where}: subject name must be non-empty")
            else:
                if "*" in name:
                    errors.append(
                        f"{where}: wildcard subject name {name!r} is forbidden"
                    )
                if name.lower() == "default":
                    errors.append(
                        f"{where}: subject must not reference the default ServiceAccount"
                    )
            namespace = subject.get("namespace")
            if not isinstance(namespace, str) or not namespace:
                errors.append(
                    f"{where}: ServiceAccount subject namespace must be non-empty"
                )


def verify_manifests(docs, mode):
    errors = []
    if not docs:
        return ["no rendered Kubernetes manifests found"]

    seen_resources = set()
    for doc in docs:
        kind = doc.get("kind")
        name = (doc.get("metadata") or {}).get("name")
        if kind and name:
            key = (kind, name)
            if key in seen_resources:
                errors.append(f"duplicate rendered resource {kind}/{name}")
            seen_resources.add(key)

    configmap_data = {}
    for doc in docs:
        if doc.get("kind") == "ConfigMap":
            cm_name = (doc.get("metadata") or {}).get("name")
            if cm_name:
                configmap_data[cm_name] = doc.get("data") or {}
    rendered_configmaps = set(configmap_data)

    raw = json.dumps(docs)
    for needle in FORBIDDEN_SOCKET_STRINGS:
        if needle in raw:
            errors.append(f"rendered manifests reference forbidden daemon socket {needle!r}")
    if "Unconfined" in raw:
        errors.append("rendered manifests use Unconfined seccomp profile")
    if "SYS_ADMIN" in raw:
        errors.append("rendered manifests request SYS_ADMIN capability")

    # No Secret objects are rendered.
    for doc in docs:
        if doc.get("kind") == "Secret":
            errors.append("chart must not render Secret objects (supply secrets out of band)")

    workload_count = 0
    for doc, spec in _pod_specs(docs):
        workload_count += 1
        kind = doc.get("kind")
        name = ((doc.get("metadata") or {}).get("name")) or "<unnamed>"
        where = f"{kind}/{name}"

        if kind in ("StatefulSet", "DaemonSet"):
            _check_checksum(doc, where, errors)
        for extra_field in ("initContainers", "ephemeralContainers"):
            if spec.get(extra_field):
                errors.append(
                    f"{where}: {extra_field} are not permitted"
                )

        _require_false(spec, "automountServiceAccountToken", where, errors)
        _require_false(spec, "hostPID", where, errors)
        _require_false(spec, "hostNetwork", where, errors)
        _require_false(spec, "hostIPC", where, errors)

        pod_sc = spec.get("securityContext") or {}
        if pod_sc.get("runAsNonRoot") is not True:
            errors.append(f"{where}: pod securityContext.runAsNonRoot must be true")
        if pod_sc.get("runAsUser") != USER_ID:
            errors.append(f"{where}: pod securityContext.runAsUser must be {USER_ID}")
        if pod_sc.get("runAsGroup") != USER_ID:
            errors.append(f"{where}: pod securityContext.runAsGroup must be {USER_ID}")
        if kind == "StatefulSet" and pod_sc.get("fsGroup") != USER_ID:
            errors.append(f"{where}: pod securityContext.fsGroup must be {USER_ID}")
        _seccomp(pod_sc, errors, f"{where} pod")

        containers = _all_containers(spec)
        if not containers:
            errors.append(f"{where}: no containers found")
        expected_add = set()
        if kind == "DaemonSet" and mode == "ebpf":
            expected_add = {"BPF", "PERFMON"}
        for container in containers:
            cname = container.get("name", "<unnamed>")
            cwhere = f"{where} container {cname}"
            sc = container.get("securityContext") or {}
            if sc.get("runAsNonRoot") is not True:
                errors.append(f"{cwhere}: runAsNonRoot must be true")
            if sc.get("runAsUser") != USER_ID:
                errors.append(f"{cwhere}: runAsUser must be {USER_ID}")
            if sc.get("runAsGroup") != USER_ID:
                errors.append(f"{cwhere}: runAsGroup must be {USER_ID}")
            _require_false(sc, "allowPrivilegeEscalation", cwhere, errors)
            _require_false(sc, "privileged", cwhere, errors)
            if sc.get("readOnlyRootFilesystem") is not True:
                errors.append(f"{cwhere}: readOnlyRootFilesystem must be true")
            caps = sc.get("capabilities") or {}
            drop = caps.get("drop") or []
            if "ALL" not in [str(c).upper() for c in drop]:
                errors.append(f"{cwhere}: capabilities.drop must include ALL")
            add = [str(c).upper() for c in (caps.get("add") or [])]
            if set(add) != expected_add or len(add) != len(expected_add):
                errors.append(
                    f"{cwhere}: capabilities.add must be exactly {sorted(expected_add)}, got {add}"
                )
            _seccomp(sc, errors, cwhere)

            for port in container.get("ports") or []:
                if isinstance(port, dict) and port.get("hostPort") not in (None, 0):
                    errors.append(f"{cwhere}: hostPort is forbidden")

    if workload_count == 0:
        errors.append("no workload pod templates found in rendered manifests")

    _validate_collector_rbac(docs, errors)

    # Server StatefulSet and Services.
    statefulsets = [d for d in docs if d.get("kind") == "StatefulSet"]
    if len(statefulsets) != 1:
        errors.append(f"expected exactly one StatefulSet, found {len(statefulsets)}")
    server_pod_labels = {}
    server_selector_labels = {}
    server_container_port = None
    server_tls_mode = None
    server_env = {}
    mounts = {}
    probes = {}
    if statefulsets:
        sts = statefulsets[0]
        if sts.get("spec", {}).get("replicas") != 1:
            errors.append(
                f"StatefulSet/{sts.get('metadata', {}).get('name')}: replicas must be 1"
            )
        server_pod_labels = _pod_labels(sts)
        server_selector_labels = ((sts.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}
        if not _selector_matches(server_selector_labels, server_pod_labels):
            errors.append("StatefulSet selector.matchLabels must match server pod template labels")
        if server_pod_labels.get("app.kubernetes.io/component") != "server":
            errors.append("server pod template labels must set app.kubernetes.io/component=server")

        pod_spec = sts["spec"]["template"]["spec"]
        server_containers = _containers(pod_spec)
        server_cfg_cm_name = None
        if not server_containers:
            errors.append("server StatefulSet has no container")
        else:
            server_c = server_containers[0]
            command = server_c.get("command")
            if command not in (None, [], ""):
                errors.append("server container must not override image ENTRYPOINT with command")
            args = [str(a) for a in (server_c.get("args") or [])]
            if "serve" in args:
                errors.append("server container args must not duplicate ENTRYPOINT 'serve'")
            if args != SERVER_ARGS:
                errors.append(
                    f"server container args must be exactly {SERVER_ARGS}, got {args}"
                )
            ports = server_c.get("ports") or []
            if len(ports) != 1 or not isinstance(ports[0], dict):
                errors.append("server container must expose exactly one containerPort")
            else:
                port = ports[0].get("containerPort")
                if port != SERVER_CONTAINER_PORT:
                    errors.append(
                        f"server containerPort must be {SERVER_CONTAINER_PORT}, got {port!r}"
                    )
                elif port:
                    server_container_port = port
            env = {
                e.get("name"): e
                for e in (server_c.get("env") or [])
                if isinstance(e, dict)
            }
            server_env = env
            session_env = env.get("VULNFROG_SESSION_SECRET")
            if not session_env:
                errors.append("server container missing VULNFROG_SESSION_SECRET env")
            else:
                ref = ((session_env.get("valueFrom") or {}).get("secretKeyRef") or {})
                if ref.get("optional") is not False:
                    errors.append("VULNFROG_SESSION_SECRET secretKeyRef must be required (optional: false)")
                if not ref.get("name") or not ref.get("key"):
                    errors.append("VULNFROG_SESSION_SECRET must use secretKeyRef")
            for env_name in ("VULNFROG_ADMIN_EMAIL", "VULNFROG_ADMIN_PASSWORD"):
                if env_name in env:
                    ref = ((env[env_name].get("valueFrom") or {}).get("secretKeyRef") or {})
                    if ref.get("optional") is not True:
                        errors.append(f"{env_name} secretKeyRef must be optional: true")

            mounts = {
                m.get("mountPath"): m
                for m in (server_c.get("volumeMounts") or [])
                if isinstance(m, dict)
            }
            cfg_mount = mounts.get("/etc/vulnfrog/server.yaml")
            if (
                not cfg_mount
                or cfg_mount.get("readOnly") is not True
                or cfg_mount.get("subPath") != "server.yaml"
            ):
                errors.append(
                    "server must mount config read-only at /etc/vulnfrog/server.yaml with subPath server.yaml"
                )
            if "/data" not in mounts:
                errors.append("server must mount /data")
            tmp_mount = mounts.get("/tmp")
            if not tmp_mount:
                errors.append("server must mount bounded emptyDir at /tmp")

            volumes = {
                v.get("name"): v
                for v in (pod_spec.get("volumes") or [])
                if isinstance(v, dict)
            }
            if cfg_mount:
                cfg_vol = volumes.get(cfg_mount.get("name")) or {}
                cm_ref = cfg_vol.get("configMap")
                cm_name = cm_ref.get("name") if isinstance(cm_ref, dict) else None
                server_cfg_cm_name = cm_name if isinstance(cm_name, str) else None
                items = cm_ref.get("items") if isinstance(cm_ref, dict) else None
                has_item = isinstance(items, list) and any(
                    isinstance(item, dict)
                    and item.get("key") == "server.yaml"
                    and item.get("path") == "server.yaml"
                    for item in items
                )
                if (
                    not isinstance(cm_ref, dict)
                    or not isinstance(cm_name, str)
                    or "server.yaml" not in (configmap_data.get(cm_name) or {})
                    or not has_item
                ):
                    errors.append(
                        "server /etc/vulnfrog/server.yaml mount must reference a ConfigMap whose data and projection contain server.yaml"
                    )
            for vol_name, vol in volumes.items():
                sources = _volume_sources(vol)
                if "hostPath" in sources:
                    errors.append(f"server StatefulSet must not use hostPath volume {vol_name!r}")
                if len(sources) != 1 or set(sources) - {"configMap", "secret", "emptyDir"}:
                    errors.append(
                        f"server StatefulSet volume {vol_name!r} has unsupported source {sorted(sources)}"
                    )
            _check_configmap_refs(
                volumes,
                server_c.get("volumeMounts") or [],
                "server StatefulSet",
                errors,
                rendered_configmaps,
            )
            for c in _all_containers(pod_spec):
                cname = c.get("name", "<unnamed>")
                if c.get("envFrom"):
                    errors.append(f"server container {cname!r} must not use envFrom")
                for arg in c.get("args") or []:
                    arg_text = str(arg).lower()
                    if arg_text.startswith("--enroll") or "enroll" in arg_text:
                        errors.append(
                            f"server container {cname!r} must not receive enrollment arguments"
                        )
                for env_entry in c.get("env") or []:
                    if not isinstance(env_entry, dict):
                        continue
                    env_name = str(env_entry.get("name") or "")
                    if (
                        env_name in FORBIDDEN_AGENT_ENV
                        or "ENROLL" in env_name.upper()
                        or "AGENT_TOKEN" in env_name.upper()
                    ):
                        errors.append(
                            f"server container {cname!r} must not receive enrollment/agent token env {env_name}"
                        )
                    if "secretRef" in env_entry:
                        errors.append(
                            f"server container {cname!r} must not use env secretRef {env_name}"
                        )
                for mount in c.get("volumeMounts") or []:
                    if not isinstance(mount, dict):
                        continue
                    mount_path = mount.get("mountPath")
                    vol = volumes.get(mount.get("name")) or {}
                    if "secret" in _volume_sources(vol):
                        if (
                            mount_path != "/etc/vulnfrog/tls"
                            or mount.get("readOnly") is not True
                        ):
                            errors.append(
                                f"server container {cname!r} may mount a Secret only read-only at /etc/vulnfrog/tls"
                            )
                    if (
                        mount_path == "/var/lib/vulnfrog-agent/agent.token"
                        and mount.get("readOnly") is not True
                    ):
                        errors.append(
                            f"server container {cname!r} agent.token mount must be readOnly"
                        )
            for vol_name, vol in volumes.items():
                if "secret" in _volume_sources(vol) and vol_name != "tls":
                    errors.append(
                        f"server StatefulSet secret volume {vol_name!r} is only allowed for TLS"
                    )
            if tmp_mount:
                tmp_vol = volumes.get(tmp_mount.get("name")) or {}
                if "emptyDir" not in tmp_vol:
                    errors.append("server /tmp volume must be emptyDir")
                if (tmp_vol.get("emptyDir") or {}).get("sizeLimit") != "64Mi":
                    errors.append("server /tmp emptyDir must have sizeLimit 64Mi")

            data_mount = mounts.get("/data")
            if data_mount and data_mount.get("name") != "data":
                errors.append("server /data mount must reference the data PVC")
            data_volume = volumes.get("data")
            if data_volume and "emptyDir" in data_volume:
                errors.append("server /data must not use an emptyDir volume")
            vcts = (sts.get("spec") or {}).get("volumeClaimTemplates") or []
            data_pvc = None
            for vct in vcts:
                if isinstance(vct, dict) and (vct.get("metadata") or {}).get("name") == "data":
                    data_pvc = vct
            if data_pvc is None:
                errors.append("server StatefulSet must define a 'data' volumeClaimTemplate")
            elif (data_pvc.get("spec") or {}).get("accessModes") != ["ReadWriteOnce"]:
                errors.append(
                    "server StatefulSet data volumeClaimTemplate spec.accessModes must be exactly ['ReadWriteOnce']"
                )
            if data_mount and "data" in volumes:
                errors.append("server /data must be backed by volumeClaimTemplates, not a pod volume")

            probes = {
                "readiness": server_c.get("readinessProbe"),
                "liveness": server_c.get("livenessProbe"),
            }
            for probe_name, path in (("readiness", "/api/v1/ready"), ("liveness", "/api/v1/health")):
                probe = probes[probe_name] or {}
                http = probe.get("httpGet") or {}
                if http.get("path") != path:
                    errors.append(f"server {probe_name}Probe must GET {path}")

        # Server config map resolved from the mounted server-config volume.
        server_cfg = None
        if server_cfg_cm_name and "server.yaml" in (configmap_data.get(server_cfg_cm_name) or {}):
            parsed = load_yaml_one(configmap_data[server_cfg_cm_name]["server.yaml"], "server.yaml")
            server_cfg = parsed.get("server") or {}
        if server_cfg is None:
            errors.append("missing server ConfigMap with server.yaml")
        else:
            if server_cfg.get("listen_addr") != ":8080":
                errors.append("server.yaml: listen_addr must be :8080")
            if server_cfg.get("db_path") != "/data/vulnfrog.db":
                errors.append("server.yaml: db_path must be /data/vulnfrog.db")
            if server_cfg.get("allow_http_bootstrap") is not False:
                errors.append("server.yaml: allow_http_bootstrap must be false")
            if not isinstance(server_cfg.get("airgap_mode"), bool):
                errors.append("server.yaml: airgap_mode must be a boolean")
            base_url = str(server_cfg.get("base_url") or "")
            if not _valid_server_base_url(base_url):
                errors.append(
                    "server.yaml: base_url must be a set, canonical, credential-free http(s):// URL without @, ?, #, or '..'"
                )
            ls = server_cfg.get("log_store") or {}
            if not isinstance(ls, dict):
                errors.append("server.yaml: log_store must be a mapping")
                ls = {}
            driver = ls.get("driver")
            if driver not in LOG_STORE_DRIVERS:
                errors.append(
                    f"server.yaml: log_store.driver must be one of {LOG_STORE_DRIVERS}, got {driver!r}"
                )
            retention_days = ls.get("retention_days")
            if not _is_int(retention_days) or retention_days < 0:
                errors.append(
                    "server.yaml: log_store.retention_days must be a non-negative integer"
                )
            for forbidden_key in (
                "s3_access_key",
                "s3_secret_key",
                "clickhouse_user",
                "clickhouse_password",
            ):
                if forbidden_key in ls:
                    errors.append(
                        f"server.yaml: log_store.{forbidden_key} must not appear in the ConfigMap; use secretKeyRef env"
                    )
            if driver == "parquet":
                log_dir = ls.get("dir") or "/data/logs"
                if not _valid_data_dir(log_dir):
                    errors.append(
                        "server.yaml: log_store.dir must be under /data without '..' traversal for parquet"
                    )
                parquet_cfg = ls.get("parquet")
                if parquet_cfg is None:
                    parquet_cfg = {}
                elif not isinstance(parquet_cfg, dict):
                    errors.append("server.yaml: log_store.parquet must be a mapping")
                    parquet_cfg = None
                if isinstance(parquet_cfg, dict):
                    compact_min = parquet_cfg.get("compact_min_files", 16)
                    auto_compact_min = parquet_cfg.get("auto_compact_min_files", 32)
                    batch_mib = parquet_cfg.get("compact_batch_mib", 16)
                    if not _is_int(compact_min) or not (4 <= compact_min <= 4096):
                        errors.append(
                            "server.yaml: log_store.parquet.compact_min_files must be an integer in 4..4096"
                        )
                    if not _is_int(auto_compact_min) or not (4 <= auto_compact_min <= 4096):
                        errors.append(
                            "server.yaml: log_store.parquet.auto_compact_min_files must be an integer in 4..4096"
                        )
                    if not _is_int(batch_mib) or not (1 <= batch_mib <= 128):
                        errors.append(
                            "server.yaml: log_store.parquet.compact_batch_mib must be an integer in 1..128"
                        )
                    if (
                        _is_int(compact_min)
                        and _is_int(auto_compact_min)
                        and auto_compact_min < compact_min
                    ):
                        errors.append(
                            "server.yaml: log_store.parquet.auto_compact_min_files must be >= compact_min_files"
                        )
            elif driver == "s3_parquet":
                log_dir = ls.get("dir") or "/data/logs"
                if not _valid_data_dir(log_dir):
                    errors.append(
                        "server.yaml: log_store.dir must be under /data without '..' traversal for s3_parquet"
                    )
                bucket = ls.get("s3_bucket")
                if not isinstance(bucket, str) or not bucket.strip():
                    errors.append(
                        "server.yaml: log_store.s3_bucket must be non-empty for s3_parquet"
                    )
                for env_name in ("VULNFROG_S3_ACCESS_KEY", "VULNFROG_S3_SECRET_KEY"):
                    if env_name not in server_env:
                        errors.append(
                            f"server container missing {env_name} env for s3_parquet"
                        )
                    else:
                        _check_required_secret_env(server_env, env_name, errors)
                s3_endpoint = ls.get("s3_endpoint")
                if s3_endpoint not in (None, "") and not _valid_http_endpoint_url(s3_endpoint):
                    errors.append(
                        "server.yaml: log_store.s3_endpoint must be a credential-free http(s) URL with valid port"
                    )
                s3_cfg = ls.get("s3")
                if s3_cfg is not None and not isinstance(s3_cfg, dict):
                    errors.append("server.yaml: log_store.s3 must be a mapping")
                elif isinstance(s3_cfg, dict):
                    for forbidden_key in (
                        "access_key",
                        "secret_key",
                        "accessKey",
                        "secretKey",
                    ):
                        if forbidden_key in s3_cfg:
                            errors.append(
                                f"server.yaml: log_store.s3.{forbidden_key} must not contain credentials"
                            )
                    if "upload_concurrency" in s3_cfg:
                        v = s3_cfg["upload_concurrency"]
                        if not _is_int(v) or not (1 <= v <= 16):
                            errors.append(
                                "server.yaml: log_store.s3.upload_concurrency must be in 1..16"
                            )
                    if "uploads_per_pass" in s3_cfg:
                        v = s3_cfg["uploads_per_pass"]
                        if not _is_int(v) or not (1 <= v <= 256):
                            errors.append(
                                "server.yaml: log_store.s3.uploads_per_pass must be in 1..256"
                            )
                    for key, lo, hi in (
                        ("timeout", 5.0, 120.0),
                        ("reconcile_interval", 5.0, 300.0),
                        ("pass_budget", 1.0, 60.0),
                    ):
                        if key in s3_cfg:
                            secs = _parse_go_duration_seconds(s3_cfg[key])
                            if secs is None or not (lo <= secs <= hi):
                                errors.append(
                                    f"server.yaml: log_store.s3.{key} must be within {int(lo)}s..{int(hi)}s"
                                )
            elif driver == "clickhouse":
                ch_url = ls.get("clickhouse_url")
                if not isinstance(ch_url, str) or not ch_url.strip():
                    errors.append(
                        "server.yaml: log_store.clickhouse_url must be non-empty for clickhouse"
                    )
                elif not _valid_http_endpoint_url(ch_url):
                    errors.append(
                        "server.yaml: log_store.clickhouse_url must be a credential-free http(s) URL with valid port"
                    )
                ch_cfg = ls.get("clickhouse")
                if ch_cfg is not None and not isinstance(ch_cfg, dict):
                    errors.append("server.yaml: log_store.clickhouse must be a mapping")
                elif isinstance(ch_cfg, dict):
                    for forbidden_key in ("user", "password"):
                        if forbidden_key in ch_cfg:
                            errors.append(
                                f"server.yaml: log_store.clickhouse.{forbidden_key} must not contain credentials"
                            )
                    if "max_insert_rows" in ch_cfg:
                        v = ch_cfg["max_insert_rows"]
                        if not _is_int(v) or not (0 <= v <= 10000):
                            errors.append(
                                "server.yaml: log_store.clickhouse.max_insert_rows must be in 0..10000"
                            )
                    if "timeout" in ch_cfg:
                        secs = _parse_go_duration_seconds(ch_cfg["timeout"])
                        if secs is None or not (5.0 <= secs <= 120.0):
                            errors.append(
                                "server.yaml: log_store.clickhouse.timeout must be within 5s..120s"
                            )
                present_ch_env = [
                    env_name
                    for env_name in (
                        "VULNFROG_CLICKHOUSE_USER",
                        "VULNFROG_CLICKHOUSE_PASSWORD",
                    )
                    if env_name in server_env
                ]
                if len(present_ch_env) == 1:
                    errors.append(
                        "server container must set both VULNFROG_CLICKHOUSE_USER and VULNFROG_CLICKHOUSE_PASSWORD when using credentials"
                    )
                for env_name in present_ch_env:
                    _check_required_secret_env(server_env, env_name, errors)
            tls = server_cfg.get("tls") or {}
            server_tls_mode = tls.get("mode", "off")
            if server_tls_mode not in ("manual", "off"):
                errors.append(f"server.yaml: tls.mode must be manual or off, got {server_tls_mode!r}")
            for tls_key in ("min_version", "outbound_min_version"):
                tls_value = tls.get(tls_key)
                if not isinstance(tls_value, str) or tls_value not in ("1.2", "1.3"):
                    errors.append(
                        f"server.yaml: tls.{tls_key} must be a quoted string in ('1.2', '1.3'), got {tls_value!r}"
                    )
            if server_tls_mode == "manual" and not base_url.startswith("https://"):
                errors.append("server.yaml: base_url must use https:// when tls.mode=manual")
            if server_tls_mode == "manual" or base_url.startswith("https://"):
                if server_cfg.get("cookie_secure") is not True:
                    errors.append(
                        "server.yaml: cookie_secure must be true when tls.mode=manual or base_url uses https://"
                    )
            if server_tls_mode == "manual":
                if tls.get("cert_file") != "/etc/vulnfrog/tls/tls.crt" or tls.get("key_file") != "/etc/vulnfrog/tls/tls.key":
                    errors.append("server.yaml: manual TLS cert/key paths are invalid")
                tls_mount = mounts.get("/etc/vulnfrog/tls")
                if not tls_mount or tls_mount.get("readOnly") is not True:
                    errors.append("server must mount TLS Secret read-only at /etc/vulnfrog/tls")
                else:
                    tls_vol = (volumes if statefulsets else {}).get(tls_mount.get("name")) or {}
                    secret = tls_vol.get("secret")
                    if not isinstance(secret, dict) or not str(secret.get("secretName") or "").strip():
                        errors.append("server TLS mount must reference an existing secret volume")
            expected_scheme = "HTTPS" if server_tls_mode == "manual" else "HTTP"
            for probe_name in ("readiness", "liveness"):
                probe = probes.get(probe_name) or {}
                scheme = (probe.get("httpGet") or {}).get("scheme")
                if scheme != expected_scheme:
                    errors.append(f"server {probe_name}Probe scheme must be {expected_scheme}")

    services = [d for d in docs if d.get("kind") == "Service"]
    regular_service = None
    headless_services = []
    for svc in services:
        svc_spec = svc.get("spec") or {}
        if svc_spec.get("clusterIP") == "None":
            headless_services.append(svc)
        else:
            regular_service = svc
        if svc_spec.get("type") != "ClusterIP":
            errors.append(
                f"Service/{svc.get('metadata', {}).get('name')}: type must be ClusterIP"
            )
        svc_selector = svc_spec.get("selector") or {}
        if not _selector_matches(svc_selector, server_pod_labels):
            errors.append(
                f"Service/{svc.get('metadata', {}).get('name')}: selector must match server pod labels"
            )
    if regular_service is None:
        errors.append("missing ClusterIP server Service")
    if not headless_services:
        errors.append("missing headless Service")
    if regular_service:
        ports = (regular_service.get("spec") or {}).get("ports") or []
        if len(ports) != 1 or not isinstance(ports[0].get("port"), int):
            errors.append("server Service must expose exactly one integer port")
        else:
            target = ports[0].get("targetPort")
            if server_container_port is not None and target != server_container_port:
                errors.append(
                    f"server Service targetPort must be {server_container_port}, got {target!r}"
                )
    for svc in headless_services:
        ports = (svc.get("spec") or {}).get("ports") or []
        if len(ports) != 1 or not isinstance(ports[0].get("port"), int):
            errors.append("headless Service must expose exactly one integer port")
    if statefulsets and headless_services:
        headless_names = {s.get("metadata", {}).get("name") for s in headless_services}
        if statefulsets[0].get("spec", {}).get("serviceName") not in headless_names:
            errors.append("StatefulSet serviceName must reference the headless Service")

    # Agent DaemonSet.
    daemonsets = [d for d in docs if d.get("kind") == "DaemonSet"]
    if len(daemonsets) != 1:
        errors.append(f"expected exactly one DaemonSet, found {len(daemonsets)}")
    agent_pod_labels = {}
    agent_cfg = None
    agent_cfg_map_name = None
    agent_cfg_candidates = []
    for doc in docs:
        if doc.get("kind") == "ConfigMap":
            data = doc.get("data") or {}
            if "agent.yaml" in data:
                agent_cfg_candidates.append((doc.get("metadata") or {}).get("name"))
    if len(agent_cfg_candidates) == 1:
        agent_cfg_map_name = agent_cfg_candidates[0]
        parsed = load_yaml_one(configmap_data[agent_cfg_map_name]["agent.yaml"], "agent.yaml")
        agent_cfg = parsed.get("agent") or {}
    elif len(agent_cfg_candidates) > 1:
        errors.append(
            f"expected exactly one agent ConfigMap with agent.yaml, found {sorted(agent_cfg_candidates)}"
        )

    if daemonsets:
        ds = daemonsets[0]
        agent_pod_labels = _pod_labels(ds)
        ds_selector = ((ds.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}
        if not _selector_matches(ds_selector, agent_pod_labels):
            errors.append("DaemonSet selector.matchLabels must match agent pod template labels")
        if agent_pod_labels.get("app.kubernetes.io/component") != "agent":
            errors.append("agent pod template labels must set app.kubernetes.io/component=agent")
        pod_spec = ds["spec"]["template"]["spec"]
        if pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount"):
            errors.append("agent DaemonSet must not set serviceAccountName or serviceAccount")
        agent_node_selector = pod_spec.get("nodeSelector")
        if (
            not isinstance(agent_node_selector, dict)
            or agent_node_selector.get("kubernetes.io/os") != "linux"
        ):
            errors.append(
                "agent DaemonSet spec.template.spec.nodeSelector must set kubernetes.io/os=linux"
            )
        agent_containers = _containers(pod_spec)
        all_agent_containers = _all_containers(pod_spec)
        for extra_c in all_agent_containers:
            cname = extra_c.get("name", "<unnamed>")
            if extra_c.get("command") not in (None, [], ""):
                errors.append(
                    f"agent container {cname!r} must not override command (image entrypoint only)"
                )
            if extra_c.get("envFrom"):
                errors.append(
                    f"agent container {cname!r} must not use envFrom"
                )
            for arg in extra_c.get("args") or []:
                arg_text = str(arg).lower()
                if "enroll" in arg_text:
                    errors.append(
                        f"agent container {cname!r} must not receive enrollment arguments {arg!r}"
                    )
            for env_entry in extra_c.get("env") or []:
                if not isinstance(env_entry, dict):
                    continue
                env_name = str(env_entry.get("name") or "")
                if (
                    env_name in FORBIDDEN_AGENT_ENV
                    or "ENROLL" in env_name.upper()
                    or "AGENT_TOKEN" in env_name.upper()
                ):
                    errors.append(
                        f"agent container {cname!r} must not receive enrollment/agent token env {env_name}"
                    )
                value_from = env_entry.get("valueFrom") or {}
                if "secretKeyRef" in value_from or "secretRef" in env_entry:
                    errors.append(
                        f"agent container {cname!r} must not consume Secret env {env_name}"
                    )
        if not agent_containers:
            errors.append("agent DaemonSet has no container")
        else:
            agent_c = agent_containers[0]
            args = [str(a) for a in (agent_c.get("args") or [])]
            expected_args = [
                "run",
                "--config=/etc/vulnfrog/agent.yaml",
                "--state-file=/var/lib/vulnfrog-agent/agent.token",
                "--node-posture",
                "--node-name=$(VULNFROG_NODE_NAME)",
            ]
            if mode == "ebpf":
                expected_args.append("--enable-ebpf")
            if any("enroll" in a.lower() for a in args):
                errors.append("agent must not receive enrollment arguments")
            if args != expected_args:
                errors.append(f"agent args must be exactly {expected_args}, got {args}")

            env = {e.get("name"): e for e in (agent_c.get("env") or []) if isinstance(e, dict)}
            node_env = env.get("VULNFROG_NODE_NAME")
            if not node_env:
                errors.append("agent container missing VULNFROG_NODE_NAME downward API env")
            else:
                if "value" in node_env:
                    errors.append("VULNFROG_NODE_NAME must not set inline value; use fieldRef spec.nodeName")
                field_ref = ((node_env.get("valueFrom") or {}).get("fieldRef") or {})
                if field_ref.get("fieldPath") != "spec.nodeName":
                    errors.append("VULNFROG_NODE_NAME must use fieldRef spec.nodeName")
            for env_name, expected_field_path in (
                ("VULNFROG_POD_NAME", "metadata.name"),
                ("VULNFROG_POD_NAMESPACE", "metadata.namespace"),
            ):
                pod_env = env.get(env_name)
                if pod_env is None:
                    continue
                if "value" in pod_env:
                    errors.append(
                        f"{env_name} must not set inline value; use fieldRef {expected_field_path}"
                    )
                field_ref = ((pod_env.get("valueFrom") or {}).get("fieldRef") or {})
                if field_ref.get("fieldPath") != expected_field_path:
                    errors.append(f"{env_name} must use fieldRef {expected_field_path}")
            for env_name, env_obj in env.items():
                if env_name in FORBIDDEN_AGENT_ENV or "ENROLL" in str(env_name).upper() or "AGENT_TOKEN" in str(env_name).upper():
                    errors.append(f"agent container must not receive enrollment/agent token env {env_name}")
                if env_name not in (
                    "VULNFROG_NODE_NAME",
                    "VULNFROG_POD_NAME",
                    "VULNFROG_POD_NAMESPACE",
                    "SSL_CERT_FILE",
                ):
                    errors.append(f"agent container has unexpected env {env_name!r}")
                value_from = env_obj.get("valueFrom") or {}
                if "secretKeyRef" in value_from or "secretRef" in env_obj:
                    errors.append(f"agent container must not consume Secret env {env_name}")

            volumes = {
                v.get("name"): v
                for v in (pod_spec.get("volumes") or [])
                if isinstance(v, dict)
            }
            mounts_list = [m for m in (agent_c.get("volumeMounts") or []) if isinstance(m, dict)]
            mounts = {m.get("mountPath"): m for m in mounts_list}
            mount_by_name = {
                m.get("name"): m for m in mounts_list if isinstance(m, dict)
            }
            _check_configmap_refs(
                volumes,
                mounts_list,
                "agent DaemonSet",
                errors,
                rendered_configmaps,
            )
            agent_config_vol = volumes.get("agent-config")
            agent_config_mount = mounts.get("/etc/vulnfrog/agent.yaml")
            if not isinstance(agent_config_vol, dict):
                errors.append("agent DaemonSet must define the agent-config volume")
            else:
                cm = agent_config_vol.get("configMap")
                if not isinstance(cm, dict) or cm.get("name") != agent_cfg_map_name:
                    errors.append(
                        "agent-config volume must reference the rendered agent ConfigMap"
                    )
                cm_ref_name = cm.get("name") if isinstance(cm, dict) else None
                items = cm.get("items") if isinstance(cm, dict) else None
                has_item = isinstance(items, list) and any(
                    isinstance(item, dict)
                    and item.get("key") == "agent.yaml"
                    and item.get("path") == "agent.yaml"
                    for item in items
                )
                if (
                    not isinstance(cm_ref_name, str)
                    or "agent.yaml" not in (configmap_data.get(cm_ref_name) or {})
                    or not has_item
                ):
                    errors.append(
                        "agent-config volume must reference a ConfigMap whose data and projection contain agent.yaml"
                    )
            if not agent_config_mount:
                errors.append(
                    "agent DaemonSet must mount agent-config read-only at /etc/vulnfrog/agent.yaml"
                )
            else:
                if agent_config_mount.get("name") != "agent-config":
                    errors.append(
                        "agent /etc/vulnfrog/agent.yaml mount must reference the agent-config volume"
                    )
                if agent_config_mount.get("readOnly") is not True:
                    errors.append("agent agent-config mount must be readOnly")
                if agent_config_mount.get("subPath") != "agent.yaml":
                    errors.append("agent agent-config mount must use subPath agent.yaml")
            for c in all_agent_containers:
                cname = c.get("name", "<unnamed>")
                for mount in c.get("volumeMounts") or []:
                    if not isinstance(mount, dict):
                        continue
                    mount_path = mount.get("mountPath")
                    mount_name = mount.get("name")
                    if mount_path == "/var/lib/vulnfrog-agent/agent.token" or mount_name == "node-token":
                        if mount.get("readOnly") is not True:
                            errors.append(
                                f"agent container {cname!r} token mount must be readOnly"
                            )
                        if mount_name != "node-token" or mount_path != "/var/lib/vulnfrog-agent/agent.token":
                            errors.append(
                                f"agent container {cname!r} node-token volume must mount only at /var/lib/vulnfrog-agent/agent.token"
                            )
                    vol = volumes.get(mount_name) or {}
                    if "secret" in _volume_sources(vol) or "projected" in _volume_sources(vol):
                        errors.append(
                            f"agent container {cname!r} must not mount secret/projected volume {mount_name!r}"
                        )
            for vol_name, vol in volumes.items():
                sources = _volume_sources(vol)
                if len(sources) != 1:
                    errors.append(f"agent volume {vol_name!r} must have exactly one source type")
                bad = set(sources) - {"configMap", "hostPath", "emptyDir"}
                if bad:
                    errors.append(
                        f"agent volume {vol_name!r} uses forbidden type(s) {sorted(bad)}"
                    )
                if "configMap" in sources:
                    mount = mount_by_name.get(vol_name)
                    if not mount or mount.get("mountPath") not in (
                        "/etc/vulnfrog/agent.yaml",
                        "/etc/ssl/certs/vulnfrog-ca.crt",
                    ):
                        errors.append(
                            f"agent ConfigMap volume {vol_name!r} is not an allowed config/CA mount"
                        )
                    elif mount.get("readOnly") is not True:
                        errors.append(f"agent ConfigMap mount {mount.get('mountPath')} must be readOnly")
                if "emptyDir" in sources:
                    mount = mount_by_name.get(vol_name)
                    if not mount or mount.get("mountPath") != "/tmp" or mount.get("readOnly") is True:
                        errors.append(f"agent emptyDir volume {vol_name!r} must only back /tmp")
                    if not isinstance(sources["emptyDir"], dict) or not sources["emptyDir"].get("sizeLimit"):
                        errors.append(f"agent emptyDir volume {vol_name!r} must be bounded")
                if "hostPath" in sources:
                    if not mount_by_name.get(vol_name):
                        errors.append(f"agent hostPath volume {vol_name!r} must be mounted read-only")
                    hp = sources["hostPath"] or {}
                    path = str(hp.get("path") or "")
                    if path in ("/", "/proc", "/proc/") or path.startswith("/proc/"):
                        errors.append(f"agent must never mount / or /proc (found {path!r})")
                    if path in ("/sys", "/dev") or path.startswith("/dev/"):
                        errors.append(f"agent must not mount broad host path {path!r}")
                    if any(sock in path for sock in FORBIDDEN_SOCKET_STRINGS):
                        errors.append(f"agent must not mount daemon socket {path!r}")
                    mount_path = (mount_by_name.get(vol_name) or {}).get("mountPath")
                    if mount_path not in EXPECTED_HOST_MOUNTS and mount_path != "/var/lib/vulnfrog-agent/agent.token":
                        errors.append(f"agent has unexpected hostPath mount {mount_path!r}")

            token_mount = mounts.get("/var/lib/vulnfrog-agent/agent.token")
            if not token_mount:
                errors.append("agent must mount per-node token at /var/lib/vulnfrog-agent/agent.token")
            else:
                if token_mount.get("readOnly") is not True:
                    errors.append("agent token mount must be readOnly")
                token_vol = volumes.get(token_mount.get("name")) or {}
                host_path = token_vol.get("hostPath") or {}
                if not host_path:
                    errors.append("agent token volume must be hostPath for per-node credential")
                else:
                    if host_path.get("type") != "File":
                        errors.append("agent token hostPath must use type: File (fail closed)")
                    token_path = str(host_path.get("path") or "")
                    if not _valid_node_token_path(token_path):
                        errors.append(
                            f"agent token hostPath must be inside an approved credential directory, got {token_path!r}"
                        )

            for mount_path, mount in mounts.items():
                vol = volumes.get(mount.get("name")) or {}
                if "hostPath" not in vol:
                    continue
                hp = vol.get("hostPath") or {}
                path = str(hp.get("path") or "")
                if mount.get("readOnly") is not True:
                    errors.append(f"agent hostPath mount {mount_path} must be readOnly")
                if mount_path in EXPECTED_HOST_MOUNTS:
                    allowed_paths, want_type = EXPECTED_HOST_MOUNTS[mount_path]
                    if path not in allowed_paths:
                        errors.append(
                            f"agent host mount {mount_path} uses disallowed host path {path!r}"
                        )
                    if hp.get("type") != want_type:
                        errors.append(
                            f"agent host mount {mount_path} hostPath.type must be {want_type}"
                        )
                elif mount_path != "/var/lib/vulnfrog-agent/agent.token":
                    errors.append(f"agent has unexpected hostPath mount {mount_path!r}")
                if mount_path.startswith("/sys/") and mode != "ebpf":
                    errors.append(f"default profile must not mount {mount_path}")

            if mode == "ebpf":
                for path in ("/sys/kernel/btf/vmlinux", "/sys/kernel/tracing"):
                    if path not in mounts:
                        errors.append(f"ebpf profile must mount {path} read-only")
            else:
                profile = ((agent_c.get("securityContext") or {}).get("seccompProfile") or {})
                if profile.get("type") != "RuntimeDefault":
                    errors.append("default profile seccompProfile.type must be RuntimeDefault")
                for path in ("/sys/kernel/btf/vmlinux", "/sys/kernel/tracing"):
                    if path in mounts:
                        errors.append(f"default profile must not mount {path}")

    if agent_cfg is None:
        errors.append("missing agent ConfigMap with agent.yaml")
    else:
        if not _valid_agent_server_url(agent_cfg.get("server_url")):
            errors.append(
                "agent.yaml: server_url must be a canonical credential-free https:// URL without @, ?, #, or '..'"
            )
        if agent_cfg.get("logs_enabled") is not False:
            errors.append("agent.yaml: logs_enabled must be false")
        if agent_cfg.get("insecure_skip_tls") not in (None, False):
            errors.append("agent.yaml: insecure_skip_tls must not be true")
        agent_tls_min = agent_cfg.get("tls_min_version")
        if not isinstance(agent_tls_min, str) or agent_tls_min not in ("1.2", "1.3"):
            errors.append(
                f"agent.yaml: tls_min_version must be a quoted string in ('1.2', '1.3'), got {agent_tls_min!r}"
            )
        nested_logs = agent_cfg.get("logs")
        if nested_logs is not None:
            if not isinstance(nested_logs, dict) or nested_logs.get("enabled") is not False:
                errors.append("agent.yaml: logs.enabled must be false")
        if agent_cfg.get("retain_process_args") is not False:
            errors.append("agent.yaml: retain_process_args must be false")
        if agent_cfg.get("docker_socket") != "":
            errors.append("agent.yaml: docker_socket must be empty")
        if agent_cfg.get("tls_paths") != []:
            errors.append("agent.yaml: tls_paths must be empty")
        if agent_cfg.get("tls_endpoints") != []:
            errors.append("agent.yaml: tls_endpoints must be empty")
        want_ebpf = mode == "ebpf"
        if agent_cfg.get("ebpf_enabled") is not want_ebpf:
            errors.append(f"agent.yaml: ebpf_enabled must be {str(want_ebpf).lower()}")
        for forbidden_key in ("enrollment_token", "agent_token"):
            if forbidden_key in agent_cfg:
                errors.append(f"agent.yaml must not contain {forbidden_key}")

    # Helm test readiness pod.
    test_pods = [
        d
        for d in docs
        if d.get("kind") == "Pod"
        and ((d.get("metadata") or {}).get("annotations") or {}).get("helm.sh/hook") == "test"
    ]
    if len(test_pods) != 1:
        errors.append(f"expected exactly one Helm test readiness Pod, found {len(test_pods)}")
    test_pod_labels = {}
    for pod in test_pods:
        test_pod_labels = _pod_labels(pod)
        if test_pod_labels.get("app.kubernetes.io/component") != "readiness-test":
            errors.append(
                "readiness test pod must use distinct label app.kubernetes.io/component=readiness-test"
            )
        for c in _containers(pod.get("spec") or {}):
            image = c.get("image")
            if image != "curlimages/curl:8.12.1":
                errors.append(f"readiness test image must be curlimages/curl:8.12.1, got {image!r}")
            if not any("/api/v1/ready" in str(a) for a in (c.get("args") or [])):
                errors.append("readiness test must check /api/v1/ready")
        pod_spec = pod.get("spec") or {}
        for vol in pod_spec.get("volumes") or []:
            if not isinstance(vol, dict):
                errors.append("readiness test pod volume must be a mapping")
                continue
            sources = _volume_sources(vol)
            if set(sources) != {"emptyDir"}:
                errors.append(
                    f"readiness test pod volume {vol.get('name')!r} must be emptyDir only"
                )
            elif not isinstance(sources["emptyDir"], dict) or not sources["emptyDir"].get("sizeLimit"):
                errors.append(f"readiness test pod volume {vol.get('name')!r} must be bounded")
        if test_pod_labels.get("app.kubernetes.io/component") == "server":
            errors.append("readiness test pod must not carry server selector labels")
        if server_pod_labels and _selector_matches(server_selector_labels, test_pod_labels):
            errors.append("readiness test pod must not match the StatefulSet selector")
        for svc in services:
            if _selector_matches((svc.get("spec") or {}).get("selector") or {}, test_pod_labels):
                errors.append("readiness test pod must not match the server Service selector")

    # NetworkPolicies.
    policies = [d for d in docs if d.get("kind") == "NetworkPolicy"]
    server_np = None
    agent_np = None
    test_np = None
    np_by_component = {"server": [], "agent": [], "readiness-test": []}
    for np_ in policies:
        np_name = (np_.get("metadata") or {}).get("name")
        spec = np_.get("spec") or {}
        annotations = (np_.get("metadata") or {}).get("annotations") or {}
        selector = _np_match_labels(
            spec.get("podSelector"),
            f"NetworkPolicy/{np_name} podSelector",
            errors,
            exact=True,
        )
        component = (selector or {}).get("app.kubernetes.io/component")
        if component not in np_by_component:
            errors.append(
                f"unexpected NetworkPolicy {np_name!r} with unrecognized podSelector {selector!r}"
            )
            continue
        if component in ("server", "agent"):
            if "helm.sh/hook" in annotations:
                errors.append(
                    f"NetworkPolicy/{np_name}: production NetworkPolicy must not have helm.sh/hook annotation"
                )
        elif annotations.get("helm.sh/hook") != "test":
            errors.append(
                f"NetworkPolicy/{np_name}: readiness test NetworkPolicy must have helm.sh/hook: test"
            )
        np_by_component[component].append(np_)
    for component, items in np_by_component.items():
        if not items:
            if component == "server":
                errors.append("missing NetworkPolicy selecting server pods")
            elif component == "agent":
                errors.append("missing NetworkPolicy selecting agent pods")
            else:
                errors.append("missing Helm test NetworkPolicy selecting readiness-test pods")
        elif len(items) > 1:
            errors.append(
                f"expected exactly one NetworkPolicy selecting {component} pods, found {len(items)}"
            )
    if np_by_component["server"]:
        server_np = np_by_component["server"][0]
    if np_by_component["agent"]:
        agent_np = np_by_component["agent"][0]
    if np_by_component["readiness-test"]:
        test_np = np_by_component["readiness-test"][0]

    def np_selector(np_):
        return (((np_.get("spec") or {}).get("podSelector") or {}).get("matchLabels") or {})

    if server_np is not None:
        sel = np_selector(server_np)
        if not _selector_matches(sel, server_pod_labels):
            errors.append("server NetworkPolicy podSelector must match server pod labels")
        if test_pod_labels and _selector_matches(sel, test_pod_labels):
            errors.append("server NetworkPolicy must not select readiness test pods")
    if agent_np is not None:
        sel = np_selector(agent_np)
        if not _selector_matches(sel, agent_pod_labels):
            errors.append("agent NetworkPolicy podSelector must match agent pod labels")
    if test_np is not None and test_pod_labels:
        sel = np_selector(test_np)
        if not _selector_matches(sel, test_pod_labels):
            errors.append("readiness test NetworkPolicy podSelector must match test pod labels")
        annotations = (test_np.get("metadata") or {}).get("annotations") or {}
        if annotations.get("helm.sh/hook") != "test":
            errors.append("readiness test NetworkPolicy must be a helm.sh/hook: test resource")
    target_port = server_container_port if server_container_port is not None else SERVER_CONTAINER_PORT

    if agent_np is not None:
        spec = agent_np.get("spec") or {}
        types = set(spec.get("policyTypes") or [])
        if not {"Ingress", "Egress"}.issubset(types):
            errors.append("agent NetworkPolicy policyTypes must include Ingress and Egress")
        if spec.get("ingress") != []:
            errors.append("agent NetworkPolicy ingress must be [] (deny all)")
        egress = spec.get("egress") or []
        if len(egress) != 2:
            errors.append(f"agent NetworkPolicy must have exactly 2 egress rules, got {len(egress)}")
        saw_server = False
        saw_dns = False
        for rule in egress:
            kinds = _validate_egress_rule(
                rule,
                "agent NetworkPolicy egress",
                errors,
                target_port,
                server_pod_labels,
                "kube-system",
            )
            if kinds:
                saw_server = saw_server or "server" in kinds
                saw_dns = saw_dns or "dns" in kinds
        if not saw_server:
            errors.append("agent NetworkPolicy missing egress to server pods")
        if not saw_dns:
            errors.append("agent NetworkPolicy missing DNS egress")

    if server_np is not None:
        spec = server_np.get("spec") or {}
        types = set(spec.get("policyTypes") or [])
        if not {"Ingress", "Egress"}.issubset(types):
            errors.append("server NetworkPolicy policyTypes must include Ingress and Egress")
        ingress = spec.get("ingress") or []
        if not ingress:
            errors.append("server NetworkPolicy must allow agent and readiness-test ingress on container port")
        saw_agent = False
        saw_test = False
        for rule in ingress:
            if not isinstance(rule, dict):
                errors.append("server NetworkPolicy ingress rule must be a mapping")
                continue
            from_peers = rule.get("from")
            if not _validate_peer_list(from_peers, "server NetworkPolicy ingress", errors):
                continue
            ports = _validate_ports(rule.get("ports"), "server NetworkPolicy ingress", errors)
            for proto, number in ports:
                if proto != "TCP" or number != target_port:
                    errors.append(
                        f"server NetworkPolicy ingress must allow only container TCP port {target_port}"
                    )
            for peer in from_peers:
                if not isinstance(peer, dict) or set(peer.keys()) != {"podSelector"}:
                    errors.append(
                        "server NetworkPolicy ingress peers must be podSelectors only (no ipBlock or namespaceSelector)"
                    )
                    continue
                pod_sel = peer.get("podSelector")
                if (
                    not isinstance(pod_sel, dict)
                    or set(pod_sel.keys()) != {"matchLabels"}
                    or not isinstance(pod_sel.get("matchLabels"), dict)
                    or not pod_sel.get("matchLabels")
                ):
                    errors.append(
                        "server NetworkPolicy ingress podSelector must have non-empty matchLabels only"
                    )
                    continue
                ml = pod_sel["matchLabels"]
                if set(ml.keys()) != NP_REQUIRED_MATCH_LABELS:
                    errors.append(
                        f"server NetworkPolicy ingress peer must have exact labels {sorted(NP_REQUIRED_MATCH_LABELS)}, got {sorted(ml.keys())}"
                    )
                    continue
                peer_component = ml.get("app.kubernetes.io/component")
                if peer_component not in ("agent", "readiness-test"):
                    errors.append(
                        "server NetworkPolicy ingress peer must select agent or readiness-test component"
                    )
                    continue
                if peer_component == "agent" and _selector_matches(ml, agent_pod_labels):
                    saw_agent = True
                elif (
                    peer_component == "readiness-test"
                    and test_pod_labels
                    and _selector_matches(ml, test_pod_labels)
                ):
                    saw_test = True
                else:
                    errors.append(
                        f"server NetworkPolicy ingress peer must select only agent or readiness-test pods, got {ml!r}"
                    )
        if not saw_agent:
            errors.append("server NetworkPolicy must allow ingress from agent pods on container port")
        if test_pod_labels and not saw_test:
            errors.append("server NetworkPolicy must allow ingress from readiness-test pods on container port")
        if spec.get("egress") != []:
            errors.append("server NetworkPolicy egress must be [] by default")

    if test_np is not None:
        spec = test_np.get("spec") or {}
        types = set(spec.get("policyTypes") or [])
        if not {"Ingress", "Egress"}.issubset(types):
            errors.append("readiness test NetworkPolicy policyTypes must include Ingress and Egress")
        if spec.get("ingress") != []:
            errors.append("readiness test NetworkPolicy ingress must be [] (deny all)")
        egress = spec.get("egress") or []
        if len(egress) != 2:
            errors.append(
                f"readiness test NetworkPolicy must have exactly 2 egress rules, got {len(egress)}"
            )
        saw_server = False
        saw_dns = False
        for rule in egress:
            kinds = _validate_egress_rule(
                rule,
                "readiness test NetworkPolicy egress",
                errors,
                target_port,
                server_pod_labels,
                "kube-system",
            )
            if kinds:
                saw_server = saw_server or "server" in kinds
                saw_dns = saw_dns or "dns" in kinds
        if not saw_server:
            errors.append("readiness test NetworkPolicy missing egress to server pods")
        if not saw_dns:
            errors.append("readiness test NetworkPolicy missing DNS egress")

    return errors


def _synthetic_labels(component):
    return {
        "helm.sh/chart": "vulnfrog-0.5.0",
        "app.kubernetes.io/name": "vulnfrog",
        "app.kubernetes.io/instance": "vulnfrog",
        "app.kubernetes.io/version": "0.20.0",
        "app.kubernetes.io/managed-by": "Helm",
        "app.kubernetes.io/component": component,
    }


def _synthetic_selector(component):
    return {
        "app.kubernetes.io/name": "vulnfrog",
        "app.kubernetes.io/instance": "vulnfrog",
        "app.kubernetes.io/component": component,
    }


def _synthetic_security_context(capabilities_add):
    return {
        "runAsNonRoot": True,
        "runAsUser": USER_ID,
        "runAsGroup": USER_ID,
        "allowPrivilegeEscalation": False,
        "privileged": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"], "add": list(capabilities_add)},
        "seccompProfile": {"type": "RuntimeDefault"},
    }


def _synthetic_valid_manifests(mode):
    server_labels = _synthetic_labels("server")
    agent_labels = _synthetic_labels("agent")
    test_labels = _synthetic_labels("readiness-test")
    ebpf = mode == "ebpf"
    server_yaml = """server:
  listen_addr: ":8080"
  base_url: "https://vulnfrog.vulnfrog.svc.cluster.local:8080"
  db_path: "/data/vulnfrog.db"
  cookie_secure: true
  airgap_mode: true
  allow_http_bootstrap: false
  log_store:
    driver: parquet
    dir: /data/logs
    retention_days: 30
    parquet:
      compact_min_files: 16
      auto_compact_min_files: 32
      compact_batch_mib: 16
  tls:
    mode: manual
    cert_file: /etc/vulnfrog/tls/tls.crt
    key_file: /etc/vulnfrog/tls/tls.key
    min_version: "1.2"
    outbound_min_version: "1.2"
"""
    agent_yaml = f"""agent:
  server_url: "https://vulnfrog.vulnfrog.svc.cluster.local"
  interval: "5m"
  inventory_interval: "60m"
  tls_min_version: "1.2"
  logs_enabled: false
  ebpf_enabled: {str(ebpf).lower()}
  retain_process_args: false
  docker_socket: ""
  tls_paths: []
  tls_endpoints: []
"""
    checksum = "0" * 64
    server_volumes = [
        {
            "name": "config",
            "configMap": {
                "name": "vulnfrog-server-config",
                "items": [{"key": "server.yaml", "path": "server.yaml"}],
            },
        },
        {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}},
        {
            "name": "tls",
            "secret": {
                "secretName": "vulnfrog-tls",
                "items": [
                    {"key": "tls.crt", "path": "tls.crt"},
                    {"key": "tls.key", "path": "tls.key"},
                ],
            },
        },
    ]
    server_mounts = [
        {
            "name": "config",
            "mountPath": "/etc/vulnfrog/server.yaml",
            "subPath": "server.yaml",
            "readOnly": True,
        },
        {"name": "data", "mountPath": "/data"},
        {"name": "tmp", "mountPath": "/tmp"},
        {"name": "tls", "mountPath": "/etc/vulnfrog/tls", "readOnly": True},
    ]
    server_statefulset = {
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {"name": "vulnfrog-server", "labels": server_labels},
        "spec": {
            "replicas": 1,
            "serviceName": "vulnfrog-headless",
            "selector": {"matchLabels": _synthetic_selector("server")},
            "template": {
                "metadata": {"annotations": {"checksum/config": checksum}, "labels": server_labels},
                "spec": {
                    "automountServiceAccountToken": False,
                    "hostPID": False,
                    "hostNetwork": False,
                    "hostIPC": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": USER_ID,
                        "runAsGroup": USER_ID,
                        "fsGroup": USER_ID,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "server",
                            "image": "ghcr.io/lilfrogdev/vulnfrog:0.20.0",
                            "args": list(SERVER_ARGS),
                            "securityContext": _synthetic_security_context([]),
                            "ports": [
                                {
                                    "name": "server",
                                    "containerPort": SERVER_CONTAINER_PORT,
                                    "protocol": "TCP",
                                }
                            ],
                            "env": [
                                {
                                    "name": "VULNFROG_SESSION_SECRET",
                                    "valueFrom": {
                                        "secretKeyRef": {
                                            "name": "vulnfrog-server",
                                            "key": "session-secret",
                                            "optional": False,
                                        }
                                    },
                                },
                                {
                                    "name": "VULNFROG_ADMIN_EMAIL",
                                    "valueFrom": {
                                        "secretKeyRef": {
                                            "name": "vulnfrog-server",
                                            "key": "admin-email",
                                            "optional": True,
                                        }
                                    },
                                },
                                {
                                    "name": "VULNFROG_ADMIN_PASSWORD",
                                    "valueFrom": {
                                        "secretKeyRef": {
                                            "name": "vulnfrog-server",
                                            "key": "admin-password",
                                            "optional": True,
                                        }
                                    },
                                },
                            ],
                            "readinessProbe": {
                                "httpGet": {
                                    "path": "/api/v1/ready",
                                    "port": SERVER_CONTAINER_PORT,
                                    "scheme": "HTTPS",
                                }
                            },
                            "livenessProbe": {
                                "httpGet": {
                                    "path": "/api/v1/health",
                                    "port": SERVER_CONTAINER_PORT,
                                    "scheme": "HTTPS",
                                }
                            },
                            "volumeMounts": server_mounts,
                        }
                    ],
                    "volumes": server_volumes,
                },
            },
            "volumeClaimTemplates": [
                {
                    "metadata": {"name": "data", "labels": server_labels},
                    "spec": {
                        "accessModes": ["ReadWriteOnce"],
                        "resources": {"requests": {"storage": "10Gi"}},
                    },
                }
            ],
        },
    }
    svc_ports = [
        {"name": "https", "port": 8080, "targetPort": SERVER_CONTAINER_PORT, "protocol": "TCP"}
    ]
    server_service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "vulnfrog", "labels": server_labels},
        "spec": {
            "type": "ClusterIP",
            "ports": svc_ports,
            "selector": _synthetic_selector("server"),
        },
    }
    headless_service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "vulnfrog-headless", "labels": server_labels},
        "spec": {
            "type": "ClusterIP",
            "clusterIP": "None",
            "ports": copy.deepcopy(svc_ports),
            "selector": _synthetic_selector("server"),
        },
    }
    server_configmap = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "vulnfrog-server-config", "labels": server_labels},
        "data": {"server.yaml": server_yaml},
    }
    agent_configmap = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "vulnfrog-agent-config", "labels": agent_labels},
        "data": {"agent.yaml": agent_yaml},
    }
    agent_volumes = [
        {
            "name": "agent-config",
            "configMap": {
                "name": "vulnfrog-agent-config",
                "items": [{"key": "agent.yaml", "path": "agent.yaml"}],
            },
        },
        {
            "name": "node-token",
            "hostPath": {"path": "/var/lib/vulnfrog/agent.token", "type": "File"},
        },
        {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}},
        {
            "name": "host-os-release",
            "hostPath": {"path": "/etc/os-release", "type": "File"},
        },
    ]
    agent_mounts = [
        {
            "name": "agent-config",
            "mountPath": "/etc/vulnfrog/agent.yaml",
            "subPath": "agent.yaml",
            "readOnly": True,
        },
        {
            "name": "node-token",
            "mountPath": "/var/lib/vulnfrog-agent/agent.token",
            "readOnly": True,
        },
        {"name": "tmp", "mountPath": "/tmp"},
        {
            "name": "host-os-release",
            "mountPath": "/host/etc/os-release",
            "readOnly": True,
        },
    ]
    agent_args = [
        "run",
        "--config=/etc/vulnfrog/agent.yaml",
        "--state-file=/var/lib/vulnfrog-agent/agent.token",
        "--node-posture",
        "--node-name=$(VULNFROG_NODE_NAME)",
    ]
    agent_env = [
        {
            "name": "VULNFROG_NODE_NAME",
            "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}},
        }
    ]
    agent_container_sc = _synthetic_security_context([])
    if ebpf:
        agent_args.append("--enable-ebpf")
        agent_container_sc["capabilities"]["add"] = ["BPF", "PERFMON"]
        agent_container_sc["seccompProfile"] = {
            "type": "Localhost",
            "localhostProfile": "profiles/vulnfrog-ebpf.json",
        }
        agent_volumes.extend(
            [
                {
                    "name": "ebpf-btf",
                    "hostPath": {"path": "/sys/kernel/btf/vmlinux", "type": "File"},
                },
                {
                    "name": "ebpf-tracing",
                    "hostPath": {"path": "/sys/kernel/tracing", "type": "Directory"},
                },
            ]
        )
        agent_mounts.extend(
            [
                {
                    "name": "ebpf-btf",
                    "mountPath": "/sys/kernel/btf/vmlinux",
                    "readOnly": True,
                },
                {
                    "name": "ebpf-tracing",
                    "mountPath": "/sys/kernel/tracing",
                    "readOnly": True,
                },
            ]
        )
    agent_daemonset = {
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {"name": "vulnfrog-agent", "labels": agent_labels},
        "spec": {
            "selector": {"matchLabels": _synthetic_selector("agent")},
            "template": {
                "metadata": {"annotations": {"checksum/config": checksum}, "labels": agent_labels},
                "spec": {
                    "automountServiceAccountToken": False,
                    "hostPID": False,
                    "hostNetwork": False,
                    "hostIPC": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": USER_ID,
                        "runAsGroup": USER_ID,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "agent",
                            "image": "ghcr.io/lilfrogdev/vulnfrog-agent:0.20.0",
                            "args": agent_args,
                            "securityContext": agent_container_sc,
                            "env": agent_env,
                            "volumeMounts": agent_mounts,
                        }
                    ],
                    "volumes": agent_volumes,
                    "nodeSelector": {"kubernetes.io/os": "linux"},
                },
            },
        },
    }
    server_np = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "vulnfrog-server", "labels": server_labels},
        "spec": {
            "podSelector": {"matchLabels": _synthetic_selector("server")},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [{"podSelector": {"matchLabels": _synthetic_selector("agent")}}],
                    "ports": [{"protocol": "TCP", "port": SERVER_CONTAINER_PORT}],
                },
                {
                    "from": [
                        {"podSelector": {"matchLabels": _synthetic_selector("readiness-test")}}
                    ],
                    "ports": [{"protocol": "TCP", "port": SERVER_CONTAINER_PORT}],
                },
            ],
            "egress": [],
        },
    }
    agent_np = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "vulnfrog-agent", "labels": agent_labels},
        "spec": {
            "podSelector": {"matchLabels": _synthetic_selector("agent")},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [
                {
                    "to": [{"podSelector": {"matchLabels": _synthetic_selector("server")}}],
                    "ports": [{"protocol": "TCP", "port": SERVER_CONTAINER_PORT}],
                },
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
                            }
                        }
                    ],
                    "ports": [
                        {"protocol": "UDP", "port": 53},
                        {"protocol": "TCP", "port": 53},
                    ],
                },
            ],
        },
    }
    test_np = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": "vulnfrog-server-readiness",
            "labels": test_labels,
            "annotations": {"helm.sh/hook": "test"},
        },
        "spec": {
            "podSelector": {"matchLabels": _synthetic_selector("readiness-test")},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [
                {
                    "to": [{"podSelector": {"matchLabels": _synthetic_selector("server")}}],
                    "ports": [{"protocol": "TCP", "port": SERVER_CONTAINER_PORT}],
                },
                {
                    "to": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {"kubernetes.io/metadata.name": "kube-system"}
                            }
                        }
                    ],
                    "ports": [
                        {"protocol": "UDP", "port": 53},
                        {"protocol": "TCP", "port": 53},
                    ],
                },
            ],
        },
    }
    test_pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "vulnfrog-server-readiness",
            "labels": test_labels,
            "annotations": {"helm.sh/hook": "test"},
        },
        "spec": {
            "automountServiceAccountToken": False,
            "restartPolicy": "Never",
            "hostPID": False,
            "hostNetwork": False,
            "hostIPC": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": USER_ID,
                "runAsGroup": USER_ID,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "readiness",
                    "image": "curlimages/curl:8.12.1",
                    "args": [
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--insecure",
                        "https://vulnfrog.vulnfrog.svc.cluster.local:8080/api/v1/ready",
                    ],
                    "securityContext": _synthetic_security_context([]),
                    "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
                }
            ],
            "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "16Mi"}}],
        },
    }
    return [
        server_configmap,
        agent_configmap,
        server_service,
        headless_service,
        server_statefulset,
        agent_daemonset,
        server_np,
        agent_np,
        test_np,
        test_pod,
    ]


def _find_doc(docs, kind, name):
    for doc in docs:
        if doc.get("kind") == kind and (doc.get("metadata") or {}).get("name") == name:
            return doc
    raise CheckError(f"self-test mutation target not found: {kind}/{name}")


def _find_np(docs, component):
    for doc in docs:
        if doc.get("kind") != "NetworkPolicy":
            continue
        selector = ((doc.get("spec") or {}).get("podSelector") or {}).get("matchLabels") or {}
        if selector.get("app.kubernetes.io/component") == component:
            return doc
    raise CheckError(f"self-test mutation target NetworkPolicy not found for {component}")


def run_self_test():
    failures = []
    baseline = _synthetic_valid_manifests("default")
    baseline_errors = verify_manifests(baseline, "default")
    if baseline_errors:
        failures.append("synthetic baseline rejected: " + "; ".join(baseline_errors))
    ebpf_errors = verify_manifests(_synthetic_valid_manifests("ebpf"), "ebpf")
    if ebpf_errors:
        failures.append("synthetic ebpf baseline rejected: " + "; ".join(ebpf_errors))

    enriched_agent = copy.deepcopy(baseline)
    enriched_env = _find_doc(enriched_agent, "DaemonSet", "vulnfrog-agent")["spec"][
        "template"
    ]["spec"]["containers"][0]["env"]
    enriched_env.extend(
        [
            {
                "name": "VULNFROG_POD_NAME",
                "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}},
            },
            {
                "name": "VULNFROG_POD_NAMESPACE",
                "valueFrom": {"fieldRef": {"fieldPath": "metadata.namespace"}},
            },
        ]
    )
    enriched_errors = verify_manifests(enriched_agent, "default")
    if enriched_errors:
        failures.append(
            "synthetic pod enrichment baseline rejected: "
            + "; ".join(enriched_errors)
        )

    collector_rbac = copy.deepcopy(baseline)
    collector_sa = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "vulnfrog-k8s-collector"},
        "automountServiceAccountToken": False,
    }
    collector_role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "vulnfrog-k8s-collector"},
        "rules": [
            {
                "apiGroups": [""],
                "resources": [
                    "pods",
                    "namespaces",
                    "nodes",
                    "services",
                    "serviceaccounts",
                ],
                "verbs": ["get", "list"],
            },
            {
                "apiGroups": ["apps"],
                "resources": ["daemonsets"],
                "verbs": ["get", "list"],
            },
            {
                "apiGroups": ["rbac.authorization.k8s.io"],
                "resources": [
                    "roles",
                    "rolebindings",
                    "clusterroles",
                    "clusterrolebindings",
                ],
                "verbs": ["get", "list"],
            },
        ],
    }
    collector_binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "vulnfrog-k8s-collector"},
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "ClusterRole",
            "name": "vulnfrog-k8s-collector",
        },
        "subjects": [
            {
                "kind": "ServiceAccount",
                "name": "vulnfrog-k8s-collector",
                "namespace": "vulnfrog",
            }
        ],
    }
    collector_rbac.extend([collector_sa, collector_role, collector_binding])
    collector_errors = verify_manifests(collector_rbac, "default")
    if collector_errors:
        failures.append(
            "synthetic collector RBAC baseline rejected: "
            + "; ".join(collector_errors)
        )

    baseline_log_store_block = """  log_store:
    driver: parquet
    dir: /data/logs
    retention_days: 30
    parquet:
      compact_min_files: 16
      auto_compact_min_files: 32
      compact_batch_mib: 16
"""
    s3_parquet = copy.deepcopy(baseline)
    s3_cm = _find_doc(s3_parquet, "ConfigMap", "vulnfrog-server-config")
    if baseline_log_store_block not in s3_cm["data"]["server.yaml"]:
        failures.append("synthetic s3_parquet fixture could not locate baseline log_store block")
    s3_cm["data"]["server.yaml"] = s3_cm["data"]["server.yaml"].replace(
        baseline_log_store_block,
        """  log_store:
    driver: s3_parquet
    dir: /data/logs
    retention_days: 30
    s3_endpoint: "https://s3.example.com"
    s3_region: "us-east-1"
    s3_bucket: "vulnfrog-logs"
    s3_prefix: "vulnfrog/logs"
    s3:
      timeout: "60s"
      reconcile_interval: "30s"
      upload_concurrency: 4
      uploads_per_pass: 32
      pass_budget: "5s"
""",
        1,
    )
    s3_env = _find_doc(s3_parquet, "StatefulSet", "vulnfrog-server")["spec"][
        "template"
    ]["spec"]["containers"][0]["env"]
    s3_env.extend(
        [
            {
                "name": "VULNFROG_S3_ACCESS_KEY",
                "valueFrom": {
                    "secretKeyRef": {
                        "name": "vulnfrog-s3",
                        "key": "s3-access-key",
                        "optional": False,
                    }
                },
            },
            {
                "name": "VULNFROG_S3_SECRET_KEY",
                "valueFrom": {
                    "secretKeyRef": {
                        "name": "vulnfrog-s3",
                        "key": "s3-secret-key",
                        "optional": False,
                    }
                },
            },
        ]
    )

    clickhouse = copy.deepcopy(baseline)
    ch_cm = _find_doc(clickhouse, "ConfigMap", "vulnfrog-server-config")
    ch_cm["data"]["server.yaml"] = ch_cm["data"]["server.yaml"].replace(
        baseline_log_store_block,
        """  log_store:
    driver: clickhouse
    retention_days: 30
    clickhouse_url: "https://clickhouse.example.com:8443"
    clickhouse_db: "default"
    clickhouse:
      timeout: "30s"
      max_insert_rows: 0
""",
        1,
    )
    ch_env = _find_doc(clickhouse, "StatefulSet", "vulnfrog-server")["spec"][
        "template"
    ]["spec"]["containers"][0]["env"]
    ch_env.extend(
        [
            {
                "name": "VULNFROG_CLICKHOUSE_USER",
                "valueFrom": {
                    "secretKeyRef": {
                        "name": "vulnfrog-clickhouse",
                        "key": "clickhouse-user",
                        "optional": False,
                    }
                },
            },
            {
                "name": "VULNFROG_CLICKHOUSE_PASSWORD",
                "valueFrom": {
                    "secretKeyRef": {
                        "name": "vulnfrog-clickhouse",
                        "key": "clickhouse-password",
                        "optional": False,
                    }
                },
            },
        ]
    )

    for label, docs in (("s3_parquet", s3_parquet), ("clickhouse", clickhouse)):
        fixture_errors = verify_manifests(docs, "default")
        if fixture_errors:
            failures.append(
                f"synthetic valid {label} fixture rejected: "
                + "; ".join(fixture_errors)
            )

    clickhouse_no_secret = copy.deepcopy(clickhouse)
    ch_no_secret_env = _find_doc(
        clickhouse_no_secret, "StatefulSet", "vulnfrog-server"
    )["spec"]["template"]["spec"]["containers"][0]["env"]
    ch_no_secret_env[:] = [
        entry
        for entry in ch_no_secret_env
        if entry.get("name")
        not in ("VULNFROG_CLICKHOUSE_USER", "VULNFROG_CLICKHOUSE_PASSWORD")
    ]
    no_secret_errors = verify_manifests(clickhouse_no_secret, "default")
    if no_secret_errors:
        failures.append(
            "synthetic valid clickhouse fixture without secret env rejected: "
            + "; ".join(no_secret_errors)
        )

    def _mutate_server_yaml(docs, old, new):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        text = cm["data"]["server.yaml"]
        if old not in text:
            failures.append(f"self-test fixture missing server.yaml fragment {old!r}")
            return
        cm["data"]["server.yaml"] = text.replace(old, new, 1)

    def _server_env_entries(docs):
        return _find_doc(docs, "StatefulSet", "vulnfrog-server")["spec"][
            "template"
        ]["spec"]["containers"][0]["env"]

    def _remove_server_env(docs, env_name):
        entries = _server_env_entries(docs)
        before = len(entries)
        entries[:] = [entry for entry in entries if entry.get("name") != env_name]
        if len(entries) == before:
            failures.append(f"self-test fixture missing server env {env_name}")

    def _set_server_env_optional(docs, env_name, optional):
        for entry in _server_env_entries(docs):
            if entry.get("name") == env_name:
                ref = ((entry.get("valueFrom") or {}).get("secretKeyRef") or {})
                ref["optional"] = optional
                return
        failures.append(f"self-test fixture missing server env {env_name}")

    def _set_server_env_inline_value(docs, env_name, value):
        for entry in _server_env_entries(docs):
            if entry.get("name") == env_name:
                entry.pop("valueFrom", None)
                entry["value"] = value
                return
        failures.append(f"self-test fixture missing server env {env_name}")

    coalesced = coalesce_helm_nulls(
        {
            "server": {"tls": {"minVersion": None, "outboundMinVersion": None}},
            "agent": {"tls": {"minVersion": None}},
        }
    )
    if coalesced != {"server": {"tls": {}}, "agent": {"tls": {}}}:
        failures.append("coalesce_helm_nulls did not remove nested null TLS minimum keys")
    preserved = coalesce_helm_nulls(
        {"server": {"tls": {"minVersion": "", "keep": False, "zero": 0, "drop": None}}}
    )
    if preserved != {"server": {"tls": {"minVersion": "", "keep": False, "zero": 0}}}:
        failures.append("coalesce_helm_nulls altered non-null falsy values")

    baseline_server_yaml = _find_doc(
        baseline, "ConfigMap", "vulnfrog-server-config"
    )["data"]["server.yaml"]
    baseline_agent_yaml = _find_doc(
        baseline, "ConfigMap", "vulnfrog-agent-config"
    )["data"]["agent.yaml"]
    for needle in ('min_version: "1.2"', 'outbound_min_version: "1.2"'):
        if needle not in baseline_server_yaml:
            failures.append(f"coalesced default server manifest missing {needle}")
    if 'tls_min_version: "1.2"' not in baseline_agent_yaml:
        failures.append("coalesced default agent manifest missing tls_min_version 1.2")

    tls_off = copy.deepcopy(baseline)
    tls_off_cm = _find_doc(tls_off, "ConfigMap", "vulnfrog-server-config")
    tls_off_yaml = tls_off_cm["data"]["server.yaml"]
    tls_off_yaml = tls_off_yaml.replace(
        'base_url: "https://vulnfrog.vulnfrog.svc.cluster.local:8080"',
        'base_url: "http://vulnfrog.vulnfrog.svc.cluster.local:8080"',
    )
    tls_off_yaml = tls_off_yaml.replace(
        "  cookie_secure: true\n", "  cookie_secure: false\n"
    )
    tls_off_yaml = tls_off_yaml.replace(
        """  tls:
    mode: manual
    cert_file: /etc/vulnfrog/tls/tls.crt
    key_file: /etc/vulnfrog/tls/tls.key
    min_version: "1.2"
    outbound_min_version: "1.2"
""",
        """  tls:
    mode: "off"
    min_version: "1.2"
    outbound_min_version: "1.2"
""",
    )
    tls_off_cm["data"]["server.yaml"] = tls_off_yaml
    tls_off_sts = _find_doc(tls_off, "StatefulSet", "vulnfrog-server")
    server_container = tls_off_sts["spec"]["template"]["spec"]["containers"][0]
    for probe_name in ("readinessProbe", "livenessProbe"):
        server_container[probe_name]["httpGet"]["scheme"] = "HTTP"
    tls_off_errors = verify_manifests(tls_off, "default")
    if tls_off_errors:
        failures.append(
            "valid TLS-off server manifest with quoted mode/min_version/outbound_min_version rejected: "
            + "; ".join(tls_off_errors)
        )

    service_port_443 = copy.deepcopy(baseline)
    svc = _find_doc(service_port_443, "Service", "vulnfrog")
    svc["spec"]["ports"][0]["port"] = 443
    headless = _find_doc(service_port_443, "Service", "vulnfrog-headless")
    headless["spec"]["ports"][0]["port"] = 443
    port_443_errors = verify_manifests(service_port_443, "default")
    if port_443_errors:
        failures.append(
            "baseline with Service port 443 and NetworkPolicy port 8080 rejected: "
            + "; ".join(port_443_errors)
        )

    def mutate_server_ingress_unrestricted(docs):
        _find_np(docs, "server")["spec"]["ingress"] = [{}]

    def mutate_extra_capability(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        cap = ds["spec"]["template"]["spec"]["containers"][0]["securityContext"]["capabilities"]
        cap["add"].append("NET_RAW")

    def mutate_projected_secret_volume(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        ds["spec"]["template"]["spec"]["volumes"].append(
            {
                "name": "injected",
                "projected": {"sources": [{"secret": {"name": "shared-enrollment"}}]},
            }
        )

    def mutate_enroll_arg(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        ds["spec"]["template"]["spec"]["containers"][0]["args"].append("--enroll-stdin")

    def mutate_enroll_env(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        ds["spec"]["template"]["spec"]["containers"][0]["env"].append(
            {"name": "VULNFROG_ENROLL_TOKEN", "value": "vfe_secret"}
        )

    def mutate_server_hostpath(docs):
        sts = _find_doc(docs, "StatefulSet", "vulnfrog-server")
        sts["spec"]["template"]["spec"]["volumes"].append(
            {"name": "injected-host", "hostPath": {"path": "/etc", "type": "Directory"}}
        )

    def mutate_server_duplicate_serve(docs):
        sts = _find_doc(docs, "StatefulSet", "vulnfrog-server")
        sts["spec"]["template"]["spec"]["containers"][0]["args"] = [
            "serve",
            "--config",
            "/etc/vulnfrog/server.yaml",
        ]

    def mutate_server_command_override(docs):
        sts = _find_doc(docs, "StatefulSet", "vulnfrog-server")
        sts["spec"]["template"]["spec"]["containers"][0]["command"] = ["/bin/sh"]

    def mutate_missing_tls_volume(docs):
        sts = _find_doc(docs, "StatefulSet", "vulnfrog-server")
        spec = sts["spec"]["template"]["spec"]
        spec["volumes"] = [v for v in spec["volumes"] if v.get("name") != "tls"]

    def mutate_nonpersistent_data(docs):
        sts = _find_doc(docs, "StatefulSet", "vulnfrog-server")
        sts["spec"].pop("volumeClaimTemplates", None)
        sts["spec"]["template"]["spec"]["volumes"].append(
            {"name": "data", "emptyDir": {}}
        )

    def mutate_selector_mismatch(docs):
        pod = _find_doc(docs, "Pod", "vulnfrog-server-readiness")
        pod["metadata"]["labels"]["app.kubernetes.io/component"] = "server"

    def mutate_np_uses_service_port(docs):
        for component in ("server", "agent", "readiness-test"):
            np_ = _find_np(docs, component)
            for section in ("ingress", "egress"):
                for rule in np_.get("spec", {}).get(section) or []:
                    for port in rule.get("ports") or []:
                        if port.get("port") == SERVER_CONTAINER_PORT:
                            port["port"] = 443
        svc = _find_doc(docs, "Service", "vulnfrog")
        svc["spec"]["ports"][0]["port"] = 443

    def mutate_missing_checksum(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        ds["spec"]["template"]["metadata"].pop("annotations", None)

    def mutate_service_selector(docs):
        svc = _find_doc(docs, "Service", "vulnfrog")
        svc["spec"]["selector"]["app.kubernetes.io/component"] = "wrong"

    def mutate_extra_networkpolicy(docs):
        docs.append(
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": "vulnfrog-allow-all"},
                "spec": {
                    "podSelector": {},
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [{}],
                    "egress": [{}],
                },
            }
        )

    def mutate_server_ingress_ipblock(docs):
        np_ = _find_np(docs, "server")
        np_["spec"]["ingress"].append(
            {
                "from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
                "ports": [{"protocol": "TCP", "port": SERVER_CONTAINER_PORT}],
            }
        )

    def mutate_networkpolicy_endport(docs):
        np_ = _find_np(docs, "agent")
        np_["spec"]["egress"][0]["ports"][0]["endPort"] = 9000

    def mutate_agent_init_token_env(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        spec = ds["spec"]["template"]["spec"]
        main = spec["containers"][0]
        spec["initContainers"] = [
            {
                "name": "init-helper",
                "image": main["image"],
                "securityContext": copy.deepcopy(main["securityContext"]),
                "env": [{"name": "VULNFROG_AGENT_TOKEN", "value": "vfe_secret"}],
            }
        ]

    def mutate_agent_envfrom(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        ds["spec"]["template"]["spec"]["containers"][0]["envFrom"] = [
            {"configMapRef": {"name": "vulnfrog-agent-env"}}
        ]

    def mutate_agent_command(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        ds["spec"]["template"]["spec"]["containers"][0]["command"] = ["/bin/sh"]

    def mutate_agent_plaintext_url(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-agent-config")
        cm["data"]["agent.yaml"] = cm["data"]["agent.yaml"].replace(
            "https://", "http://", 1
        )

    def mutate_agent_token_host_file(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        for vol in ds["spec"]["template"]["spec"]["volumes"]:
            if vol.get("name") == "node-token":
                vol["hostPath"]["path"] = "/etc/shadow"

    def mutate_incorrect_configmap_ref(docs):
        sts = _find_doc(docs, "StatefulSet", "vulnfrog-server")
        for vol in sts["spec"]["template"]["spec"]["volumes"]:
            if vol.get("name") == "config":
                vol["configMap"]["name"] = "vulnfrog-missing-server-config"

    def mutate_missing_agent_config_mount(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        spec = ds["spec"]["template"]["spec"]
        spec["volumes"] = [
            v for v in spec["volumes"] if v.get("name") != "agent-config"
        ]
        main = spec["containers"][0]
        main["volumeMounts"] = [
            m for m in main["volumeMounts"] if m.get("name") != "agent-config"
        ]

    def mutate_np_all_pods_selector(docs):
        np_ = _find_np(docs, "server")
        np_["spec"]["ingress"][0]["from"] = [{"podSelector": {}}]

    def mutate_np_contradictory_match_expressions(docs):
        np_ = _find_np(docs, "server")
        pod_sel = np_["spec"]["ingress"][0]["from"][0]["podSelector"]
        pod_sel["matchExpressions"] = [
            {
                "key": "app.kubernetes.io/component",
                "operator": "NotIn",
                "values": ["agent"],
            }
        ]

    def mutate_agent_np_helm_hook(docs):
        np_ = _find_np(docs, "agent")
        np_["metadata"]["annotations"] = {"helm.sh/hook": "test"}

    def mutate_agent_init_container_credentials(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        spec = ds["spec"]["template"]["spec"]
        main = spec["containers"][0]
        spec["initContainers"] = [
            {
                "name": "injected-init",
                "image": main["image"],
                "securityContext": copy.deepcopy(main["securityContext"]),
                "args": ["run", "--enroll-stdin"],
                "env": [{"name": "VULNFROG_AGENT_TOKEN", "value": "vfe_secret"}],
                "volumeMounts": [
                    {
                        "name": "node-token",
                        "mountPath": "/var/lib/vulnfrog-agent/agent.token",
                        "readOnly": False,
                    }
                ],
            }
        ]

    def mutate_wrong_server_configmap_key(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["wrong-server.yaml"] = cm["data"].pop("server.yaml")

    def mutate_missing_server_config_subpath(docs):
        sts = _find_doc(docs, "StatefulSet", "vulnfrog-server")
        for mount in sts["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]:
            if mount.get("mountPath") == "/etc/vulnfrog/server.yaml":
                mount.pop("subPath", None)

    def mutate_missing_agent_config_subpath(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        for mount in ds["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]:
            if mount.get("mountPath") == "/etc/vulnfrog/agent.yaml":
                mount.pop("subPath", None)

    def mutate_agent_insecure_skip_tls(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-agent-config")
        cm["data"]["agent.yaml"] = cm["data"]["agent.yaml"].replace(
            "  logs_enabled: false\n",
            "  logs_enabled: false\n  insecure_skip_tls: true\n",
        )

    def mutate_agent_nested_logs_enabled(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-agent-config")
        cm["data"]["agent.yaml"] = cm["data"]["agent.yaml"].replace(
            "  logs_enabled: false\n",
            "  logs_enabled: false\n  logs:\n    enabled: true\n",
        )

    def mutate_server_cookie_insecure(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            "cookie_secure: true", "cookie_secure: false"
        )

    def mutate_server_rwx_pvc(docs):
        sts = _find_doc(docs, "StatefulSet", "vulnfrog-server")
        sts["spec"]["volumeClaimTemplates"][0]["spec"]["accessModes"] = [
            "ReadWriteMany"
        ]

    def mutate_agent_missing_linux_node_selector(docs):
        ds = _find_doc(docs, "DaemonSet", "vulnfrog-agent")
        ds["spec"]["template"]["spec"]["nodeSelector"] = {}

    def mutate_server_plaintext_base_url(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            'https://vulnfrog.vulnfrog.svc.cluster.local:8080',
            'http://vulnfrog.vulnfrog.svc.cluster.local:8080',
        )

    def mutate_server_credential_base_url(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            'https://vulnfrog.vulnfrog.svc.cluster.local:8080',
            'https://user:pass@vulnfrog.vulnfrog.svc.cluster.local:8080',
        )

    def mutate_server_tls_min_version_unquoted(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            '    min_version: "1.2"', "    min_version: 1.2"
        )

    def mutate_server_tls_outbound_min_version_unquoted(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            '    outbound_min_version: "1.2"', "    outbound_min_version: 1.2"
        )

    def mutate_server_tls_min_version_invalid(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            '    min_version: "1.2"', '    min_version: "1.1"'
        )

    def mutate_server_tls_outbound_min_version_invalid(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            '    outbound_min_version: "1.2"', '    outbound_min_version: "1.1"'
        )

    def mutate_agent_tls_min_version_unquoted(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-agent-config")
        cm["data"]["agent.yaml"] = cm["data"]["agent.yaml"].replace(
            '  tls_min_version: "1.2"', "  tls_min_version: 1.2"
        )

    def mutate_agent_tls_min_version_invalid(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-agent-config")
        cm["data"]["agent.yaml"] = cm["data"]["agent.yaml"].replace(
            '  tls_min_version: "1.2"', '  tls_min_version: "1.1"'
        )

    def mutate_server_tls_min_version_empty(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            '    min_version: "1.2"', '    min_version: ""'
        )

    def mutate_server_tls_outbound_min_version_empty(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            '    outbound_min_version: "1.2"', '    outbound_min_version: ""'
        )

    def mutate_agent_tls_min_version_empty(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-agent-config")
        cm["data"]["agent.yaml"] = cm["data"]["agent.yaml"].replace(
            '  tls_min_version: "1.2"', '  tls_min_version: ""'
        )

    def mutate_server_tls_min_version_omitted(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            '    min_version: "1.2"\n', ""
        )

    def mutate_server_tls_outbound_min_version_omitted(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-server-config")
        cm["data"]["server.yaml"] = cm["data"]["server.yaml"].replace(
            '    outbound_min_version: "1.2"\n', ""
        )

    def mutate_agent_tls_min_version_omitted(docs):
        cm = _find_doc(docs, "ConfigMap", "vulnfrog-agent-config")
        cm["data"]["agent.yaml"] = cm["data"]["agent.yaml"].replace(
            '  tls_min_version: "1.2"\n', ""
        )

    def _agent_env_entry(docs, name):
        entries = _find_doc(docs, "DaemonSet", "vulnfrog-agent")["spec"][
            "template"
        ]["spec"]["containers"][0]["env"]
        for entry in entries:
            if entry.get("name") == name:
                return entry
        raise CheckError(f"self-test fixture missing agent env {name}")

    def mutate_pod_name_inline(docs):
        entry = _agent_env_entry(docs, "VULNFROG_POD_NAME")
        entry.pop("valueFrom", None)
        entry["value"] = "vulnfrog-agent-pod"

    def mutate_pod_name_wrong_path(docs):
        _agent_env_entry(docs, "VULNFROG_POD_NAME")["valueFrom"]["fieldRef"][
            "fieldPath"
        ] = "spec.nodeName"

    def mutate_pod_namespace_inline(docs):
        entry = _agent_env_entry(docs, "VULNFROG_POD_NAMESPACE")
        entry.pop("valueFrom", None)
        entry["value"] = "vulnfrog"

    def mutate_pod_namespace_wrong_path(docs):
        _agent_env_entry(docs, "VULNFROG_POD_NAMESPACE")["valueFrom"]["fieldRef"][
            "fieldPath"
        ] = "metadata.name"

    def mutate_agent_service_account(docs):
        _find_doc(docs, "DaemonSet", "vulnfrog-agent")["spec"]["template"]["spec"][
            "serviceAccountName"
        ] = "vulnfrog-k8s-collector"

    def mutate_rbac_watch_verb(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")["rules"][0][
            "verbs"
        ] = ["get", "list", "watch"]

    def mutate_rbac_write_verb(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")["rules"][0][
            "verbs"
        ] = ["get", "create"]

    def mutate_rbac_wildcard_verb(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")["rules"][0][
            "verbs"
        ].append("*")

    def mutate_rbac_wildcard_resource(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")["rules"][0][
            "resources"
        ].append("*")

    def mutate_rbac_wildcard_group(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")["rules"][1][
            "apiGroups"
        ] = ["*"]

    def mutate_rbac_secrets_resource(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")["rules"][0][
            "resources"
        ].append("secrets")

    def mutate_rbac_pods_log(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")["rules"][0][
            "resources"
        ].append("pods/log")

    def mutate_rbac_nodes_proxy(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")["rules"][0][
            "resources"
        ].append("nodes/proxy")

    def mutate_rbac_aggregation_rule(docs):
        _find_doc(docs, "ClusterRole", "vulnfrog-k8s-collector")[
            "aggregationRule"
        ] = {"clusterRoleSelectors": [{"matchLabels": {"aggregate": "true"}}]}

    def mutate_rbac_default_subject(docs):
        _find_doc(docs, "ClusterRoleBinding", "vulnfrog-k8s-collector")["subjects"][
            0
        ]["name"] = "default"

    def mutate_rbac_automount_sa(docs):
        _find_doc(docs, "ServiceAccount", "vulnfrog-k8s-collector")[
            "automountServiceAccountToken"
        ] = True

    def mutate_rbac_default_sa(docs):
        _find_doc(docs, "ServiceAccount", "vulnfrog-k8s-collector")["metadata"][
            "name"
        ] = "default"

    mutations = [
        ("unrestricted server ingress rule", mutate_server_ingress_unrestricted),
        ("additional capability beyond exact set", mutate_extra_capability),
        ("projected/secret volume on agent", mutate_projected_secret_volume),
        ("enrollment argument on agent", mutate_enroll_arg),
        ("enrollment env on agent", mutate_enroll_env),
        ("hostPath volume on server", mutate_server_hostpath),
        ("duplicate serve argument on server", mutate_server_duplicate_serve),
        ("server command override", mutate_server_command_override),
        ("missing server TLS secret volume", mutate_missing_tls_volume),
        ("non-persistent server data", mutate_nonpersistent_data),
        ("selector mismatch / readiness pod carries server labels", mutate_selector_mismatch),
        ("NetworkPolicy uses Service port instead of container port", mutate_np_uses_service_port),
        ("missing config checksum annotation", mutate_missing_checksum),
        ("Service selector mismatch", mutate_service_selector),
        ("additional unrestricted NetworkPolicy", mutate_extra_networkpolicy),
        ("server ingress from ipBlock 0.0.0.0/0", mutate_server_ingress_ipblock),
        ("NetworkPolicy endPort range expansion", mutate_networkpolicy_endport),
        ("token env on agent init container", mutate_agent_init_token_env),
        ("agent envFrom configMapRef/secretRef", mutate_agent_envfrom),
        ("agent command override", mutate_agent_command),
        ("plaintext agent server_url", mutate_agent_plaintext_url),
        ("arbitrary agent token host file", mutate_agent_token_host_file),
        ("incorrect ConfigMap reference", mutate_incorrect_configmap_ref),
        ("missing agent config mount and volume", mutate_missing_agent_config_mount),
        ("NetworkPolicy all-pod selector", mutate_np_all_pods_selector),
        (
            "NetworkPolicy contradictory matchExpressions",
            mutate_np_contradictory_match_expressions,
        ),
        ("helm.sh/hook on production agent NetworkPolicy", mutate_agent_np_helm_hook),
        (
            "agent init container with secret env, writable token, enrollment arg",
            mutate_agent_init_container_credentials,
        ),
        ("wrong server ConfigMap key", mutate_wrong_server_configmap_key),
        ("missing server config subPath", mutate_missing_server_config_subpath),
        ("missing agent config subPath", mutate_missing_agent_config_subpath),
        ("agent.yaml insecure_skip_tls true", mutate_agent_insecure_skip_tls),
        ("agent.yaml nested logs.enabled true", mutate_agent_nested_logs_enabled),
        ("server.yaml cookie_secure false", mutate_server_cookie_insecure),
        ("server PVC ReadWriteMany", mutate_server_rwx_pvc),
        ("missing Linux agent nodeSelector", mutate_agent_missing_linux_node_selector),
        ("plaintext server.yaml base_url with manual TLS", mutate_server_plaintext_base_url),
        ("credential-bearing server.yaml base_url", mutate_server_credential_base_url),
        ("unquoted server.yaml tls.min_version float", mutate_server_tls_min_version_unquoted),
        (
            "unquoted server.yaml tls.outbound_min_version float",
            mutate_server_tls_outbound_min_version_unquoted,
        ),
        ("invalid server.yaml tls.min_version", mutate_server_tls_min_version_invalid),
        (
            "invalid server.yaml tls.outbound_min_version",
            mutate_server_tls_outbound_min_version_invalid,
        ),
        ("unquoted agent.yaml tls_min_version float", mutate_agent_tls_min_version_unquoted),
        ("invalid agent.yaml tls_min_version", mutate_agent_tls_min_version_invalid),
        ("empty server.yaml tls.min_version", mutate_server_tls_min_version_empty),
        (
            "empty server.yaml tls.outbound_min_version",
            mutate_server_tls_outbound_min_version_empty,
        ),
        ("empty agent.yaml tls_min_version", mutate_agent_tls_min_version_empty),
        ("omitted server.yaml tls.min_version", mutate_server_tls_min_version_omitted),
        (
            "omitted server.yaml tls.outbound_min_version",
            mutate_server_tls_outbound_min_version_omitted,
        ),
        ("omitted agent.yaml tls_min_version", mutate_agent_tls_min_version_omitted),
    ]
    for label, mutate in mutations:
        candidate = copy.deepcopy(baseline)
        mutate(candidate)
        errors = verify_manifests(candidate, "default")
        if not errors:
            failures.append(f"self-test mutation was NOT rejected: {label}")

    driver_negative_cases = [
        (
            "parquet log_store.dir /tmp/logs",
            baseline,
            lambda docs: _mutate_server_yaml(
                docs,
                "    dir: /data/logs\n",
                "    dir: /tmp/logs\n",
            ),
        ),
        (
            "parquet log_store.dir traversal",
            baseline,
            lambda docs: _mutate_server_yaml(
                docs,
                "    dir: /data/logs\n",
                "    dir: /data/../etc\n",
            ),
        ),
        (
            "parquet auto_compact_min_files < compact_min_files",
            baseline,
            lambda docs: _mutate_server_yaml(
                docs,
                "      auto_compact_min_files: 32\n",
                "      auto_compact_min_files: 8\n",
            ),
        ),
        (
            "parquet negative retention_days",
            baseline,
            lambda docs: _mutate_server_yaml(
                docs,
                "    retention_days: 30\n",
                "    retention_days: -1\n",
            ),
        ),
        (
            "s3_parquet invalid upload_concurrency",
            s3_parquet,
            lambda docs: _mutate_server_yaml(
                docs,
                "      upload_concurrency: 4\n",
                "      upload_concurrency: 99\n",
            ),
        ),
        (
            "s3_parquet invalid pass_budget",
            s3_parquet,
            lambda docs: _mutate_server_yaml(
                docs,
                '      pass_budget: "5s"\n',
                '      pass_budget: "120s"\n',
            ),
        ),
        (
            "s3_parquet malformed endpoint port",
            s3_parquet,
            lambda docs: _mutate_server_yaml(
                docs,
                '    s3_endpoint: "https://s3.example.com"\n',
                '    s3_endpoint: "https://s3.example.com:bad"\n',
            ),
        ),
        (
            "clickhouse malformed url port",
            clickhouse,
            lambda docs: _mutate_server_yaml(
                docs,
                '    clickhouse_url: "https://clickhouse.example.com:8443"\n',
                '    clickhouse_url: "https://clickhouse.example.com:bad"\n',
            ),
        ),
        (
            "clickhouse invalid max_insert_rows",
            clickhouse,
            lambda docs: _mutate_server_yaml(
                docs,
                "      max_insert_rows: 0\n",
                "      max_insert_rows: 10001\n",
            ),
        ),
        (
            "clickhouse invalid timeout",
            clickhouse,
            lambda docs: _mutate_server_yaml(
                docs,
                '      timeout: "30s"\n',
                '      timeout: "1s"\n',
            ),
        ),
        (
            "s3_parquet credential in ConfigMap",
            s3_parquet,
            lambda docs: _mutate_server_yaml(
                docs,
                '    s3_bucket: "vulnfrog-logs"\n',
                '    s3_bucket: "vulnfrog-logs"\n    s3_access_key: "plaintext-key"\n',
            ),
        ),
        (
            "s3_parquet missing bucket",
            s3_parquet,
            lambda docs: _mutate_server_yaml(
                docs,
                '    s3_bucket: "vulnfrog-logs"\n',
                '    s3_bucket: ""\n',
            ),
        ),
        (
            "s3_parquet /tmp/logs dir",
            s3_parquet,
            lambda docs: _mutate_server_yaml(
                docs,
                "    dir: /data/logs\n",
                "    dir: /tmp/logs\n",
            ),
        ),
        (
            "s3_parquet missing S3 secretKeyRef",
            s3_parquet,
            lambda docs: _remove_server_env(docs, "VULNFROG_S3_SECRET_KEY"),
        ),
        (
            "s3_parquet optional S3 secretKeyRef",
            s3_parquet,
            lambda docs: _set_server_env_optional(
                docs, "VULNFROG_S3_ACCESS_KEY", True
            ),
        ),
        (
            "s3_parquet inline S3 env value",
            s3_parquet,
            lambda docs: _set_server_env_inline_value(
                docs, "VULNFROG_S3_ACCESS_KEY", "plaintext-key"
            ),
        ),
        (
            "clickhouse credential in ConfigMap",
            clickhouse,
            lambda docs: _mutate_server_yaml(
                docs,
                '    clickhouse_db: "default"\n',
                '    clickhouse_db: "default"\n    clickhouse_password: "plaintext"\n',
            ),
        ),
        (
            "clickhouse credential-bearing url",
            clickhouse,
            lambda docs: _mutate_server_yaml(
                docs,
                '    clickhouse_url: "https://clickhouse.example.com:8443"\n',
                '    clickhouse_url: "https://user:pass@clickhouse.example.com:8443"\n',
            ),
        ),
        (
            "clickhouse missing url",
            clickhouse,
            lambda docs: _mutate_server_yaml(
                docs,
                '    clickhouse_url: "https://clickhouse.example.com:8443"\n',
                '    clickhouse_url: ""\n',
            ),
        ),
        (
            "clickhouse optional secretKeyRef",
            clickhouse,
            lambda docs: _set_server_env_optional(
                docs, "VULNFROG_CLICKHOUSE_USER", True
            ),
        ),
        (
            "clickhouse inline credential env value",
            clickhouse,
            lambda docs: _set_server_env_inline_value(
                docs, "VULNFROG_CLICKHOUSE_PASSWORD", "plaintext-password"
            ),
        ),
        (
            "clickhouse missing password secretKeyRef",
            clickhouse,
            lambda docs: _remove_server_env(
                docs, "VULNFROG_CLICKHOUSE_PASSWORD"
            ),
        ),
        (
            "agent pod name env inline value",
            enriched_agent,
            mutate_pod_name_inline,
        ),
        (
            "agent pod name env wrong fieldRef",
            enriched_agent,
            mutate_pod_name_wrong_path,
        ),
        (
            "agent pod namespace env inline value",
            enriched_agent,
            mutate_pod_namespace_inline,
        ),
        (
            "agent pod namespace env wrong fieldRef",
            enriched_agent,
            mutate_pod_namespace_wrong_path,
        ),
        (
            "agent DaemonSet ServiceAccount attachment",
            collector_rbac,
            mutate_agent_service_account,
        ),
        (
            "collector ClusterRole watch verb",
            collector_rbac,
            mutate_rbac_watch_verb,
        ),
        (
            "collector ClusterRole write verb",
            collector_rbac,
            mutate_rbac_write_verb,
        ),
        (
            "collector ClusterRole wildcard verb",
            collector_rbac,
            mutate_rbac_wildcard_verb,
        ),
        (
            "collector ClusterRole wildcard resource",
            collector_rbac,
            mutate_rbac_wildcard_resource,
        ),
        (
            "collector ClusterRole wildcard API group",
            collector_rbac,
            mutate_rbac_wildcard_group,
        ),
        (
            "collector ClusterRole secrets resource",
            collector_rbac,
            mutate_rbac_secrets_resource,
        ),
        (
            "collector ClusterRole pods/log subresource",
            collector_rbac,
            mutate_rbac_pods_log,
        ),
        (
            "collector ClusterRole nodes/proxy subresource",
            collector_rbac,
            mutate_rbac_nodes_proxy,
        ),
        (
            "collector ClusterRole aggregationRule",
            collector_rbac,
            mutate_rbac_aggregation_rule,
        ),
        (
            "collector ClusterRole empty aggregationRule",
            collector_rbac,
            lambda docs: [
                d.__setitem__("aggregationRule", {})
                for d in docs
                if d.get("kind") == "ClusterRole"
            ],
        ),
        (
            "collector ClusterRole empty nonResourceURLs",
            collector_rbac,
            lambda docs: [
                d["rules"][0].__setitem__("nonResourceURLs", [])
                for d in docs
                if d.get("kind") == "ClusterRole"
            ],
        ),
        (
            "collector ClusterRoleBinding default ServiceAccount subject",
            collector_rbac,
            mutate_rbac_default_subject,
        ),
        (
            "collector ServiceAccount automount enabled",
            collector_rbac,
            mutate_rbac_automount_sa,
        ),
        (
            "collector ServiceAccount named default",
            collector_rbac,
            mutate_rbac_default_sa,
        ),
    ]
    for label, fixture, mutate in driver_negative_cases:
        candidate = copy.deepcopy(fixture)
        mutate(candidate)
        errors = verify_manifests(candidate, "default")
        if not errors:
            failures.append(f"self-test mutation was NOT rejected: {label}")

    if failures:
        for failure in failures:
            print(f"ERROR: {failure}", file=sys.stderr)
        return 1
    print(
        f"self-test OK: valid baselines accepted, "
        f"{len(mutations) + len(driver_negative_cases)} negative mutations rejected"
    )
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-chart-dir", metavar="DIR", help="validate chart structure and schema")
    parser.add_argument("--mode", choices=["default", "ebpf"], help="rendered manifest profile to verify")
    parser.add_argument("--file", metavar="PATH", help="rendered YAML file (default: stdin)")
    parser.add_argument("--self-test", action="store_true", help="run verifier mutation self-test")
    args = parser.parse_args(argv)

    if not args.check_chart_dir and not args.mode and not args.self_test:
        parser.error("provide --check-chart-dir, --mode, or --self-test")

    exit_code = 0
    if args.self_test:
        code = run_self_test()
        exit_code = exit_code or code

    if args.check_chart_dir:
        errors = check_chart_dir(args.check_chart_dir)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            exit_code = 1

    if args.mode:
        if args.file:
            try:
                text = open(args.file).read()
            except OSError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1
        else:
            text = sys.stdin.read()
        try:
            docs = load_yaml_all(text)
            errors = verify_manifests(docs, args.mode)
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            exit_code = 1
        else:
            print(f"manifest verification OK ({args.mode} mode, {len(docs)} resources)")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
