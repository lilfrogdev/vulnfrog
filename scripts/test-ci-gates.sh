#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

die() {
  echo "FAIL: $*" >&2
  exit 1
}

expect_fail() {
  local desc="$1"
  shift
  local rc=0
  set +e
  "$@" >"$WORK/negative.out" 2>&1
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    cat "$WORK/negative.out" >&2 || true
    die "$desc: expected non-zero exit"
  fi
}

expect_ci_race_fail() {
  local desc="$1"
  shift
  expect_fail "$desc" "$@"
  if ! grep -q '^ci-race: ' "$WORK/negative.out"; then
    cat "$WORK/negative.out" >&2 || true
    die "$desc: missing ci-race failure reason"
  fi
}

race_verify_file() {
  CI_RACE_PACKAGES_FILE="$1" bash "$ROOT/scripts/ci-race.sh" verify
}

[ -x "$ROOT/scripts/ci-race.sh" ] || die "scripts/ci-race.sh missing or not executable"
[ -f "$ROOT/scripts/ci-race.sh" ] || die "scripts/ci-race.sh missing"
[ -f "$ROOT/.github/workflows/ci.yml" ] || die ".github/workflows/ci.yml missing"

bash "$ROOT/scripts/ci-race.sh" verify || die "ci-race.sh verify failed"

CGO_ENABLED=1 GOFIPS140=v1.0.0 go list -race ./... >"$WORK/go-packages.txt"
[ -s "$WORK/go-packages.txt" ] || die "go list -race ./... returned no packages"

for shard in api store cli core; do
  bash "$ROOT/scripts/ci-race.sh" --list "$shard" >"$WORK/${shard}-a.txt"
  bash "$ROOT/scripts/ci-race.sh" "$shard" --list >"$WORK/${shard}-b.txt"
  cmp -s "$WORK/${shard}-a.txt" "$WORK/${shard}-b.txt" || die "$shard --list output differs from --list $shard"
  [ -s "$WORK/${shard}-a.txt" ] || die "$shard --list returned no packages"
  if grep -q '^$' "$WORK/${shard}-a.txt"; then
    die "$shard --list returned a blank line"
  fi
done

grep -Ev '^github\.com/lilfrogdev/vulnfrog/internal/api(/|$)' "$WORK/api-a.txt" >"$WORK/api-bad.txt" || true
[ ! -s "$WORK/api-bad.txt" ] || die "api shard contains non-api package(s): $(cat "$WORK/api-bad.txt")"

grep -Ev '^github\.com/lilfrogdev/vulnfrog/internal/store(/|$)' "$WORK/store-a.txt" >"$WORK/store-bad.txt" || true
[ ! -s "$WORK/store-bad.txt" ] || die "store shard contains non-store package(s): $(cat "$WORK/store-bad.txt")"

grep -Ev '^github\.com/lilfrogdev/vulnfrog/cmd(/|$)' "$WORK/cli-a.txt" >"$WORK/cli-bad.txt" || true
[ ! -s "$WORK/cli-bad.txt" ] || die "cli shard contains non-cmd package(s): $(cat "$WORK/cli-bad.txt")"

grep -Ev '^github\.com/lilfrogdev/vulnfrog(/|$)' "$WORK/core-a.txt" >"$WORK/core-bad.txt" || true
[ ! -s "$WORK/core-bad.txt" ] || die "core shard contains non-module package(s): $(cat "$WORK/core-bad.txt")"

grep -E '^github\.com/lilfrogdev/vulnfrog/(internal/(api|store)|cmd)(/|$)' "$WORK/core-a.txt" >"$WORK/core-overlap.txt" || true
[ ! -s "$WORK/core-overlap.txt" ] || die "core shard overlaps another shard: $(cat "$WORK/core-overlap.txt")"

cat "$WORK/api-a.txt" "$WORK/store-a.txt" "$WORK/cli-a.txt" "$WORK/core-a.txt" >"$WORK/all-shards.txt"
duplicates="$(LC_ALL=C sort "$WORK/all-shards.txt" | uniq -d)"
[ -z "$duplicates" ] || die "duplicate packages across shards: $duplicates"

LC_ALL=C sort "$WORK/all-shards.txt" >"$WORK/all-shards.sorted.txt"
LC_ALL=C sort "$WORK/go-packages.txt" >"$WORK/expected.sorted.txt"
cmp -s "$WORK/all-shards.sorted.txt" "$WORK/expected.sorted.txt" || die "shard union does not equal go list -race ./..."

echo "PASS ci-race.sh positive shard checks"

expect_fail "missing arguments" bash "$ROOT/scripts/ci-race.sh"
expect_fail "missing --list shard argument" bash "$ROOT/scripts/ci-race.sh" --list
expect_fail "unknown subcommand" bash "$ROOT/scripts/ci-race.sh" bogus
expect_fail "verify --list" bash "$ROOT/scripts/ci-race.sh" verify --list

CI_RACE_PACKAGES_FILE="$WORK/go-packages.txt" bash "$ROOT/scripts/ci-race.sh" verify \
  || die "CI_RACE_PACKAGES_FILE positive baseline failed"

: >"$WORK/empty.txt"
expect_fail "empty CI_RACE_PACKAGES_FILE" race_verify_file "$WORK/empty.txt"

{
  cat "$WORK/go-packages.txt"
  head -n 1 "$WORK/go-packages.txt"
} >"$WORK/duplicate.txt"
expect_fail "duplicate package in CI_RACE_PACKAGES_FILE" race_verify_file "$WORK/duplicate.txt"

{
  cat "$WORK/go-packages.txt"
  printf 'example.com/other/pkg\n'
} >"$WORK/non-module.txt"
expect_fail "non-module package in CI_RACE_PACKAGES_FILE" race_verify_file "$WORK/non-module.txt"

awk 'NR == 2 { print "" } { print }' "$WORK/go-packages.txt" >"$WORK/blank.txt"
expect_fail "blank line in CI_RACE_PACKAGES_FILE" race_verify_file "$WORK/blank.txt"

awk '!/^github\.com\/lilfrogdev\/vulnfrog\/internal\/api(\/|$)/' "$WORK/go-packages.txt" >"$WORK/missing-api.txt"
[ -s "$WORK/missing-api.txt" ] || die "missing-api fixture is empty"
expect_fail "missing api shard" race_verify_file "$WORK/missing-api.txt"

awk '!/^github\.com\/lilfrogdev\/vulnfrog\/internal\/store(\/|$)/' "$WORK/go-packages.txt" >"$WORK/missing-store.txt"
[ -s "$WORK/missing-store.txt" ] || die "missing-store fixture is empty"
expect_fail "missing store shard" race_verify_file "$WORK/missing-store.txt"

awk '!/^github\.com\/lilfrogdev\/vulnfrog\/cmd(\/|$)/' "$WORK/go-packages.txt" >"$WORK/missing-cli.txt"
[ -s "$WORK/missing-cli.txt" ] || die "missing-cli fixture is empty"
expect_fail "missing cli shard" race_verify_file "$WORK/missing-cli.txt"

awk '/^github\.com\/lilfrogdev\/vulnfrog\/internal\/(api|store)(\/|$)/ || /^github\.com\/lilfrogdev\/vulnfrog\/cmd(\/|$)/' "$WORK/go-packages.txt" >"$WORK/missing-core.txt"
[ -s "$WORK/missing-core.txt" ] || die "missing-core fixture is empty"
expect_fail "missing core shard" race_verify_file "$WORK/missing-core.txt"

cat >"$WORK/partial-4.txt" <<'EOF'
github.com/lilfrogdev/vulnfrog/internal/api
github.com/lilfrogdev/vulnfrog/internal/store
github.com/lilfrogdev/vulnfrog/cmd/vulnfrog
github.com/lilfrogdev/vulnfrog/internal/version
EOF
expect_ci_race_fail "partial 4-package CI_RACE_PACKAGES_FILE" race_verify_file "$WORK/partial-4.txt"

sed '1s/$/ /' "$WORK/go-packages.txt" >"$WORK/trailing-ws.txt"
expect_ci_race_fail "trailing whitespace in CI_RACE_PACKAGES_FILE" race_verify_file "$WORK/trailing-ws.txt"

{
  cat "$WORK/go-packages.txt"
  printf 'github.com/lilfrogdev/vulnfrog/cmd/...\n'
} >"$WORK/wildcard.txt"
expect_ci_race_fail "Go wildcard package pattern in CI_RACE_PACKAGES_FILE" race_verify_file "$WORK/wildcard.txt"

{
  cat "$WORK/go-packages.txt"
  printf 'github.com/lilfrogdev/vulnfrog/internal/../cmd/agent\n'
} >"$WORK/relative-path.txt"
expect_ci_race_fail "relative path segment in CI_RACE_PACKAGES_FILE" race_verify_file "$WORK/relative-path.txt"

expect_ci_race_fail "CI_RACE_PACKAGES_FILE override with shard execution" \
  env CI_RACE_PACKAGES_FILE="$WORK/go-packages.txt" bash "$ROOT/scripts/ci-race.sh" api
expect_ci_race_fail "CI_RACE_PACKAGES_FILE override with --list" \
  env CI_RACE_PACKAGES_FILE="$WORK/go-packages.txt" bash "$ROOT/scripts/ci-race.sh" --list api

echo "PASS ci-race.sh negative checks"

parse_workflow_yaml() {
  local workflow="$1"
  local out="$2"
  local err="$3"
  : >"$err"
  if command -v ruby >/dev/null 2>&1; then
    if ruby -ryaml -rjson -e '
      def stringify(obj)
        case obj
        when Hash
          obj.each_with_object({}) { |(k, v), h| h[k.to_s] = stringify(v) }
        when Array
          obj.map { |v| stringify(v) }
        else
          obj
        end
      end
      data = YAML.respond_to?(:safe_load_file) ? YAML.safe_load_file(ARGV[0]) : YAML.safe_load(File.read(ARGV[0]))
      puts JSON.generate(stringify(data))
    ' "$workflow" >"$out" 2>>"$err"; then
      return 0
    fi
  fi
  if command -v python3 >/dev/null 2>&1; then
    if python3 - "$workflow" >"$out" 2>>"$err" <<'PY'
import json
import sys
import yaml


def stringify(obj):
    if isinstance(obj, dict):
        return {
            ("true" if k is True else "false" if k is False else str(k)): stringify(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [stringify(v) for v in obj]
    return obj


with open(sys.argv[1], encoding="utf-8") as f:
    data = yaml.safe_load(f)
sys.stdout.write(json.dumps(stringify(data)) + "\n")
PY
    then
      return 0
    fi
  fi
  return 1
}

parse_workflow_yaml "$ROOT/.github/workflows/ci.yml" "$WORK/ci.json" "$WORK/yaml.err" \
  || die "failed to parse ci.yml with ruby or python3+yaml: $(cat "$WORK/yaml.err" 2>/dev/null || true)"

python3 - "$WORK/ci.json" "$ROOT" "$WORK/aggregator.sh" "$WORK/ci-ebpf-gate.sh" "$WORK/ci-plugins-gate.sh" <<'PY'
import json
import os
import re
import sys

json_path, root, aggregator_path, ci_ebpf_script_path, ci_plugins_script_path = sys.argv[1:6]


def fail(msg):
    sys.stderr.write("FAIL: " + msg + "\n")
    sys.exit(1)


with open(json_path, encoding="utf-8") as f:
    ci = json.load(f)

if not isinstance(ci, dict):
    fail("ci.yml did not parse to a mapping")

jobs = ci.get("jobs")
if not isinstance(jobs, dict):
    fail("ci.yml missing top-level jobs mapping")

code_jobs = [
    "lint-and-fips",
    "fips-strict",
    "vet-unix",
    "vet-windows",
    "race-api",
    "race-store",
    "race-cli",
    "race-core",
    "smoke-native",
    "linux-packaging",
    "windows-cli",
    "ebpf-kernel-gate",
    "plugins",
    "postgres-ha",
]
required_jobs = ["changes", "site-check", "docker", "test"] + code_jobs
for name in required_jobs:
    if name not in jobs:
        fail("ci.yml missing required job: " + name)
    if not isinstance(jobs[name], dict):
        fail("job is not a mapping: " + name)

test_job = jobs["test"]
if test_job.get("if") != "always()":
    fail("jobs.test.if must be always()")
if test_job.get("continue-on-error") not in (None, False):
    fail("jobs.test must not set continue-on-error")

needs = test_job.get("needs")
expected_needs = set(["changes", "site-check"] + code_jobs)
if not isinstance(needs, list) or not all(isinstance(x, str) for x in needs):
    fail("jobs.test.needs must be a list of job names")
if len(needs) != len(set(needs)):
    fail("jobs.test.needs contains duplicate entries")
if set(needs) != expected_needs:
    fail(
        "jobs.test.needs mismatch: missing %s extra %s"
        % (sorted(expected_needs - set(needs)), sorted(set(needs) - expected_needs))
    )

env = test_job.get("env")
if not isinstance(env, dict):
    fail("jobs.test.env must be a mapping")
env = {str(k): v for k, v in env.items()}

steps = test_job.get("steps")
if not isinstance(steps, list) or not steps or not isinstance(steps[0], dict):
    fail("jobs.test.steps must start with a step mapping")
if "if" in steps[0]:
    fail("jobs.test.steps[0] must be unconditional")
if steps[0].get("continue-on-error") not in (None, False):
    fail("jobs.test.steps[0] must not set continue-on-error")
run = steps[0].get("run")
if not isinstance(run, str) or not run.strip():
    fail("jobs.test.steps[0].run must be a non-empty script")

expected_env_fields = [
    ("CHANGES_RESULT", "changes", "result"),
    ("CODE_CHANGED", "changes", "outputs.code"),
    ("SITE_CHANGED", "changes", "outputs.site"),
    ("LINT_AND_FIPS_RESULT", "lint-and-fips", "result"),
    ("FIPS_STRICT_RESULT", "fips-strict", "result"),
    ("VET_UNIX_RESULT", "vet-unix", "result"),
    ("VET_WINDOWS_RESULT", "vet-windows", "result"),
    ("RACE_API_RESULT", "race-api", "result"),
    ("RACE_STORE_RESULT", "race-store", "result"),
    ("RACE_CLI_RESULT", "race-cli", "result"),
    ("RACE_CORE_RESULT", "race-core", "result"),
    ("SMOKE_NATIVE_RESULT", "smoke-native", "result"),
    ("LINUX_PACKAGING_RESULT", "linux-packaging", "result"),
    ("WINDOWS_CLI_RESULT", "windows-cli", "result"),
    ("EBPF_KERNEL_GATE_RESULT", "ebpf-kernel-gate", "result"),
    ("PLUGINS_RESULT", "plugins", "result"),
    ("POSTGRES_HA_RESULT", "postgres-ha", "result"),
    ("SITE_CHECK_RESULT", "site-check", "result"),
]
for name, job, field in expected_env_fields:
    if name not in env:
        fail("jobs.test.env missing expected variable: " + name)
    value = str(env[name]).strip()
    pattern = (
        r"^\$\{\{\s*needs\." + re.escape(job) + r"\." + re.escape(field) + r"\s*\}\}$"
    )
    if not re.match(pattern, value):
        fail(
            "jobs.test.env.%s must reference needs.%s.%s, got %r"
            % (name, job, field, value)
        )

for job in needs:
    pattern = r"^\$\{\{\s*needs\." + re.escape(job) + r"\.result\s*\}\}$"
    if not any(re.match(pattern, str(v).strip()) for v in env.values()):
        fail("jobs.test.env does not wire result for needed job: " + job)

for key in env:
    if not re.search(r"\$\{?" + re.escape(key) + r"\b", run):
        fail("jobs.test env var is not referenced in steps[0].run: " + key)

pinned_setup_go = "actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff"
expected_cache_markers = {
    "lint-and-fips": ".github/ci-cache/fips-native",
    "fips-strict": ".github/ci-cache/fips-native",
    "smoke-native": ".github/ci-cache/smoke-native",
    "vet-unix": ".github/ci-cache/vet-unix",
    "vet-windows": ".github/ci-cache/vet-windows",
    "race-api": ".github/ci-cache/race",
    "race-store": ".github/ci-cache/race",
    "race-cli": ".github/ci-cache/race",
    "race-core": ".github/ci-cache/race",
    "linux-packaging": ".github/ci-cache/linux-cross",
    "windows-cli": ".github/ci-cache/windows-cross",
    "ebpf-kernel-gate": ".github/ci-cache/ebpf-kernel",
    "plugins": ".github/ci-cache/plugins",
    "postgres-ha": ".github/ci-cache/race",
}
variant_contents = {}
for job_name in code_jobs:
    job = jobs[job_name]
    if job.get("if") != "needs.changes.outputs.code == 'true'":
        fail("%s: if must be \"needs.changes.outputs.code == 'true'\"" % job_name)
    if job.get("continue-on-error") not in (None, False):
        fail("%s: must not set continue-on-error" % job_name)
    job_steps = job.get("steps")
    if not isinstance(job_steps, list):
        fail("%s: missing steps list" % job_name)
    setup_steps = []
    for step in job_steps:
        if (
            isinstance(step, dict)
            and isinstance(step.get("uses"), str)
            and step["uses"].startswith("actions/setup-go@")
        ):
            setup_steps.append(step)
    if not setup_steps:
        fail("%s: missing actions/setup-go step" % job_name)
    expected_marker = expected_cache_markers.get(job_name)
    if not expected_marker:
        fail("%s: missing expected cache marker mapping" % job_name)
    for step in setup_steps:
        if step["uses"] != pinned_setup_go:
            fail("%s: actions/setup-go is not pinned to %s" % (job_name, pinned_setup_go))
        with_ = step.get("with")
        if not isinstance(with_, dict):
            fail("%s: actions/setup-go step missing with mapping" % job_name)
        if with_.get("cache") is not True:
            fail("%s: actions/setup-go cache must be true" % job_name)
        cdp = with_.get("cache-dependency-path")
        if not isinstance(cdp, str):
            fail("%s: cache-dependency-path must be a string" % job_name)
        cdp_lines = cdp.splitlines()
        if cdp_lines != ["go.sum", expected_marker]:
            fail(
                "%s: cache-dependency-path lines must be exactly ['go.sum', '%s'], got %r"
                % (job_name, expected_marker, cdp_lines)
            )
        if expected_marker not in variant_contents:
            abs_path = os.path.join(root, expected_marker)
            if not os.path.isfile(abs_path) or os.path.getsize(abs_path) == 0:
                fail("cache variant file missing or empty: %s" % expected_marker)
            with open(abs_path, "rb") as variant_file:
                variant_contents[expected_marker] = variant_file.read()

distinct_markers = sorted(set(expected_cache_markers.values()))
if len(distinct_markers) != 9:
    fail("expected exactly 9 distinct .github/ci-cache marker files")
for marker in distinct_markers:
    abs_path = os.path.join(root, marker)
    if not os.path.isfile(abs_path) or os.path.getsize(abs_path) == 0:
        fail("cache variant file missing or empty: %s" % marker)
if len(variant_contents) != 9:
    fail("expected cache contents for all 9 distinct marker files")
contents = list(variant_contents.values())
if len(set(contents)) != len(contents):
    fail(".github/ci-cache variant files must have pairwise-distinct contents")


def is_unconditional_failing_step(step):
    return (
        isinstance(step, dict)
        and "if" not in step
        and step.get("continue-on-error") in (None, False)
    )


def unconditional_run_commands(job):
    commands = []
    for step in job.get("steps", []):
        if is_unconditional_failing_step(step) and isinstance(step.get("run"), str):
            commands.append(step["run"].strip())
    return commands


def all_run_text(job):
    chunks = []
    for step in job.get("steps", []):
        if isinstance(step, dict) and isinstance(step.get("run"), str):
            chunks.append(step["run"])
    return "\n".join(chunks)


race_job_args = {
    "race-api": ["verify", "api"],
    "race-store": ["store"],
    "race-cli": ["cli"],
    "race-core": ["core"],
}
for job_name, expected_args in race_job_args.items():
    commands = unconditional_run_commands(jobs[job_name])
    for expected_arg in expected_args:
        pattern = (
            r"(bash[ \t]+)?(\./)?scripts/ci-race\.sh[ \t]+"
            + re.escape(expected_arg)
        )
        if not any(re.fullmatch(pattern, cmd) for cmd in commands):
            fail(
                "%s must unconditionally invoke scripts/ci-race.sh %s as its own run step"
                % (job_name, expected_arg)
            )
    if "--list" in all_run_text(jobs[job_name]):
        fail("%s must not use --list in run steps" % job_name)


def check_dual_arch_matrix(job_name, job):
    if job.get("runs-on") != "${{ matrix.runner }}":
        fail("%s: runs-on must be ${{ matrix.runner }}" % job_name)
    strategy = job.get("strategy")
    if not isinstance(strategy, dict):
        fail("%s: strategy must be a mapping" % job_name)
    if strategy.get("fail-fast") is not False:
        fail("%s: strategy.fail-fast must be false" % job_name)
    matrix = strategy.get("matrix")
    if not isinstance(matrix, dict):
        fail("%s: strategy.matrix must be a mapping" % job_name)
    include = matrix.get("include")
    if not isinstance(include, list) or len(include) != 2:
        fail("%s: strategy.matrix.include must have exactly two entries" % job_name)
    expected = {("amd64", "ubuntu-24.04"), ("arm64", "ubuntu-24.04-arm")}
    actual = set()
    for entry in include:
        if not isinstance(entry, dict) or set(entry.keys()) != {"arch", "runner"}:
            fail("%s: matrix include entry must have exactly arch and runner keys" % job_name)
        actual.add((entry.get("arch"), entry.get("runner")))
    if actual != expected:
        fail("%s: matrix include mismatch: got %r expected %r" % (job_name, sorted(actual), sorted(expected)))


def has_pinned_checkout(job):
    pinned_checkout = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
    checkout_steps = [
        step
        for step in job.get("steps", [])
        if isinstance(step, dict)
        and isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/checkout@")
    ]
    return bool(checkout_steps) and all(
        step["uses"] == pinned_checkout and is_unconditional_failing_step(step)
        for step in checkout_steps
    )


def has_compile_ebpf_command(commands):
    compile_re = re.compile(
        r"CGO_ENABLED=0[ \t]+GOFIPS140=v1\.0\.0[ \t]+go test -c[ \t]+-o[ \t]+\"\$\{RUNNER_TEMP\}/ebpf\.test\"[ \t]+\./internal/ebpf$"
    )
    return any(
        any(compile_re.fullmatch(line.strip()) for line in cmd.splitlines())
        for cmd in commands
    )


def find_fail_closed_ebpf_sudo_command(commands):
    sudo_re = re.compile(
        r"^sudo[ \t]+VULNFROG_EBPF_KERNEL_TEST=1[ \t]+GODEBUG=fips140=only[ \t]+\"\$\{RUNNER_TEMP\}/ebpf\.test\"[ \t]+-test\.v[ \t]+-test\.count=1[ \t]+-test\.run[ \t]+'\^TestExtendedOpenatRealKernelGate\$'[ \t]*\|[ \t]*tee[ \t]+\"\$out\"$"
    )
    pass_re = "^--- PASS: TestExtendedOpenatRealKernelGate([[:space:]]|$)"
    for cmd in commands:
        if (
            "set -euo pipefail" in cmd
            and any(sudo_re.fullmatch(line.strip()) for line in cmd.splitlines())
            and "--- SKIP:" in cmd
            and pass_re in cmd
            and cmd.count("exit 1") >= 2
        ):
            return cmd
    return None


ebpf_job = jobs["ebpf-kernel-gate"]
check_dual_arch_matrix("ebpf-kernel-gate", ebpf_job)
if not has_pinned_checkout(ebpf_job):
    fail("ebpf-kernel-gate must unconditionally use pinned actions/checkout")
ebpf_commands = unconditional_run_commands(ebpf_job)
if not has_compile_ebpf_command(ebpf_commands):
    fail("ebpf-kernel-gate must unconditionally compile ./internal/ebpf to ${RUNNER_TEMP}/ebpf.test with CGO_ENABLED=0 GOFIPS140=v1.0.0 go test -c")
ebpf_run_cmd = find_fail_closed_ebpf_sudo_command(ebpf_commands)
if not ebpf_run_cmd:
    fail("ebpf-kernel-gate must unconditionally run ${RUNNER_TEMP}/ebpf.test under sudo with pipefail and fail-closed SKIP/anchored-PASS enforcement")

agent_steps = [
    step["run"] for step in jobs["lint-and-fips"]["steps"]
    if is_unconditional_failing_step(step) and step.get("name") == "Agent dependency isolation"
]
if len(agent_steps) != 1 or 'grep -E "$forbidden"' not in agent_steps[0]:
    fail("lint-and-fips must enforce Agent dependency isolation")
forbidden = re.search(r"(?m)^\s*forbidden='([^']+)'$", agent_steps[0])
if not forbidden or r"github\.com/jackc/pgx|internal/store/postgres" not in forbidden.group(1):
    fail("Agent dependency isolation must explicitly exclude pgx and the Postgres store")
for dep in ("internal/pluginhost", "github.com/jackc/pgx/v5", "internal/store/postgres"):
    if not re.search(forbidden.group(1), dep):
        fail("Agent dependency isolation must reject %s" % dep)

def verify_plugins_job(job_name, job, require_no_if=False, require_needs_changes=False):
    if not isinstance(job, dict):
        fail("%s missing jobs.plugins mapping" % job_name)
    if require_no_if:
        if "if" in job or job.get("continue-on-error") not in (None, False):
            fail("%s jobs.plugins must be unconditional and fail-closed" % job_name)
    if require_needs_changes:
        needs_val = job.get("needs")
        needs_list = [needs_val] if isinstance(needs_val, str) else needs_val
        if not isinstance(needs_list, list) or needs_list != ["changes"]:
            fail("%s jobs.plugins must declare needs: changes" % job_name)
    if job.get("runs-on") != "ubuntu-latest":
        fail("%s jobs.plugins runs-on must be ubuntu-latest" % job_name)
    perms = job.get("permissions")
    if not isinstance(perms, dict) or perms != {"contents": "read"}:
        fail("%s jobs.plugins permissions must be exactly {'contents': 'read'}" % job_name)
    if not has_pinned_checkout(job):
        fail("%s jobs.plugins must unconditionally use pinned actions/checkout" % job_name)
    setup_steps = [
        step
        for step in job.get("steps", [])
        if isinstance(step, dict)
        and isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/setup-go@")
    ]
    if len(setup_steps) != 1:
        fail("%s jobs.plugins must have exactly one actions/setup-go step" % job_name)
    step = setup_steps[0]
    if step["uses"] != pinned_setup_go or not is_unconditional_failing_step(step):
        fail("%s jobs.plugins actions/setup-go must be unconditional and pinned" % job_name)
    with_ = step.get("with")
    if not isinstance(with_, dict):
        fail("%s jobs.plugins actions/setup-go missing with mapping" % job_name)
    if with_.get("cache") is not True:
        fail("%s jobs.plugins actions/setup-go cache must be true" % job_name)
    if with_.get("go-version") != "1.26.12":
        fail("%s jobs.plugins actions/setup-go go-version must be 1.26.12" % job_name)
    cdp = with_.get("cache-dependency-path")
    if not isinstance(cdp, str) or cdp.splitlines() != ["go.sum", ".github/ci-cache/plugins"]:
        fail("%s jobs.plugins cache-dependency-path must be go.sum plus .github/ci-cache/plugins" % job_name)
    commands = unconditional_run_commands(job)
    matching = None
    for cmd in commands:
        if (
            "set -euo pipefail" in cmd
            and 'cd "$mod"' in cmd
            and 'deps="$(go list -m all)"' in cmd
            and '[ -z "$deps" ]' in cmd
            and '[ "$deps" != "$expected_mod" ]' in cmd
            and "exit 1" in cmd
            and "go vet ./..." in cmd
            and "CGO_ENABLED=0 GOFIPS140=v1.0.0 GODEBUG=fips140=only go test -count=1 ./..." in cmd
            and "CGO_ENABLED=1 GOFIPS140=v1.0.0 go test -race -count=1 ./..." in cmd
            and all(
                mod in cmd
                for mod in (
                    "plugins/cloud-aws",
                    "plugins/cloud-gcp",
                    "plugins/cloud-azure",
                    "plugins/iac",
                    "plugins/migrate-wazuh",
                )
            )
        ):
            matching = cmd
            break
    if matching is None:
        fail("%s jobs.plugins must have an unconditional fail-closed run step verifying all 5 plugins" % job_name)
    return matching


ci_plugins_cmd = verify_plugins_job("ci.yml", jobs.get("plugins"), require_needs_changes=True)

postgres_job = jobs.get("postgres-ha")
if not isinstance(postgres_job, dict):
    fail("ci.yml missing jobs.postgres-ha mapping")
postgres_services = postgres_job.get("services")
if not isinstance(postgres_services, dict):
    fail("postgres-ha must define services mapping")
postgres_service = postgres_services.get("postgres")
if not isinstance(postgres_service, dict):
    fail("postgres-ha must define services.postgres mapping")
if postgres_service.get("image") != "postgres:16-alpine":
    fail("postgres-ha services.postgres.image must be postgres:16-alpine")
if not any(
    "set -euo pipefail" in cmd
    and "VULNFROG_POSTGRES_TEST_URL=" in cmd
    and 'go test -race -v -count=1 ./internal/store/postgres/... | tee "$out"' in cmd
    and """if grep -Fq -- '--- SKIP:' "$out"; then""" in cmd
    and """if ! grep -Eq '^--- PASS: ' "$out"; then""" in cmd
    and cmd.count("exit 1") >= 2
    for cmd in unconditional_run_commands(postgres_job)
):
    fail("postgres-ha must run live tests, fail on --- SKIP: and require passing test output")

with open(aggregator_path, "w", encoding="utf-8") as f:
    f.write(run)
with open(ci_ebpf_script_path, "w", encoding="utf-8") as f:
    f.write(ebpf_run_cmd + "\n")
with open(ci_plugins_script_path, "w", encoding="utf-8") as f:
    f.write(ci_plugins_cmd + "\n")
PY

echo "PASS ci.yml structure and cache variant checks"

parse_workflow_yaml "$ROOT/.github/workflows/release.yml" "$WORK/release.json" "$WORK/yaml-release.err" \
  || die "failed to parse release.yml with ruby or python3+yaml: $(cat "$WORK/yaml-release.err" 2>/dev/null || true)"

python3 - "$WORK/release.json" "$WORK/release-ebpf-gate.sh" "$WORK/release-plugins-gate.sh" <<'PY'
import json
import re
import sys

release_json_path, release_ebpf_script_path, release_plugins_script_path = sys.argv[1:4]


def fail(msg):
    sys.stderr.write("FAIL: " + msg + "\n")
    sys.exit(1)


with open(release_json_path, encoding="utf-8") as f:
    release = json.load(f)

if not isinstance(release, dict):
    fail("release.yml did not parse to a mapping")
jobs = release.get("jobs")
if not isinstance(jobs, dict):
    fail("release.yml missing top-level jobs mapping")

pinned_checkout = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
pinned_setup_go = "actions/setup-go@40f1582b2485089dde7abd97c1529aa768e1baff"


def is_unconditional_failing_step(step):
    return (
        isinstance(step, dict)
        and "if" not in step
        and step.get("continue-on-error") in (None, False)
    )


def unconditional_run_commands(job):
    commands = []
    for step in job.get("steps", []):
        if is_unconditional_failing_step(step) and isinstance(step.get("run"), str):
            commands.append(step["run"].strip())
    return commands


def has_pinned_checkout(job):
    checkout_steps = [
        step
        for step in job.get("steps", [])
        if isinstance(step, dict)
        and isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/checkout@")
    ]
    return bool(checkout_steps) and all(
        step["uses"] == pinned_checkout and is_unconditional_failing_step(step)
        for step in checkout_steps
    )


def verify_plugins_job(job_name, job, require_no_if=False):
    if not isinstance(job, dict):
        fail("%s missing jobs.plugins mapping" % job_name)
    if require_no_if:
        if "if" in job or job.get("continue-on-error") not in (None, False):
            fail("%s jobs.plugins must be unconditional and fail-closed" % job_name)
    if job.get("runs-on") != "ubuntu-latest":
        fail("%s jobs.plugins runs-on must be ubuntu-latest" % job_name)
    perms = job.get("permissions")
    if not isinstance(perms, dict) or perms != {"contents": "read"}:
        fail("%s jobs.plugins permissions must be exactly {'contents': 'read'}" % job_name)
    if not has_pinned_checkout(job):
        fail("%s jobs.plugins must unconditionally use pinned actions/checkout" % job_name)
    setup_steps = [
        step
        for step in job.get("steps", [])
        if isinstance(step, dict)
        and isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/setup-go@")
    ]
    if len(setup_steps) != 1:
        fail("%s jobs.plugins must have exactly one actions/setup-go step" % job_name)
    step = setup_steps[0]
    if step["uses"] != pinned_setup_go or not is_unconditional_failing_step(step):
        fail("%s jobs.plugins actions/setup-go must be unconditional and pinned" % job_name)
    with_ = step.get("with")
    if not isinstance(with_, dict):
        fail("%s jobs.plugins actions/setup-go missing with mapping" % job_name)
    if with_.get("cache") is not True:
        fail("%s jobs.plugins actions/setup-go cache must be true" % job_name)
    if with_.get("go-version") != "1.26.12":
        fail("%s jobs.plugins actions/setup-go go-version must be 1.26.12" % job_name)
    cdp = with_.get("cache-dependency-path")
    if not isinstance(cdp, str) or cdp.splitlines() != ["go.sum", ".github/ci-cache/plugins"]:
        fail("%s jobs.plugins cache-dependency-path must be go.sum plus .github/ci-cache/plugins" % job_name)
    commands = unconditional_run_commands(job)
    matching = None
    for cmd in commands:
        if (
            "set -euo pipefail" in cmd
            and 'cd "$mod"' in cmd
            and 'deps="$(go list -m all)"' in cmd
            and '[ -z "$deps" ]' in cmd
            and '[ "$deps" != "$expected_mod" ]' in cmd
            and "exit 1" in cmd
            and "go vet ./..." in cmd
            and "CGO_ENABLED=0 GOFIPS140=v1.0.0 GODEBUG=fips140=only go test -count=1 ./..." in cmd
            and "CGO_ENABLED=1 GOFIPS140=v1.0.0 go test -race -count=1 ./..." in cmd
            and all(
                mod in cmd
                for mod in (
                    "plugins/cloud-aws",
                    "plugins/cloud-gcp",
                    "plugins/cloud-azure",
                    "plugins/iac",
                    "plugins/migrate-wazuh",
                )
            )
        ):
            matching = cmd
            break
    if matching is None:
        fail("%s jobs.plugins must have an unconditional fail-closed run step verifying all 5 plugins" % job_name)
    return matching


test_job = jobs.get("test")
if not isinstance(test_job, dict):
    fail("release.yml missing jobs.test mapping")
if "if" in test_job or test_job.get("continue-on-error") not in (None, False):
    fail("release.yml jobs.test must be unconditional and fail-closed")
vfvet = "CGO_ENABLED=0 GOFIPS140=v1.0.0 go run ./tools/vfvet/main.go"
if not any(cmd == vfvet for cmd in unconditional_run_commands(test_job)):
    fail("release.yml jobs.test must unconditionally run " + vfvet)
release_agent_steps = [
    step["run"] for step in test_job.get("steps", [])
    if is_unconditional_failing_step(step) and step.get("name") == "Agent dependency isolation"
]
if len(release_agent_steps) != 1 or 'grep -E "$forbidden"' not in release_agent_steps[0]:
    fail("release.yml jobs.test must enforce Agent dependency isolation")
release_forbidden = re.search(r"(?m)^\s*forbidden='([^']+)'$", release_agent_steps[0])
if not release_forbidden:
    fail("release.yml Agent dependency isolation missing forbidden pattern")
for dep in ("internal/webhooks", "internal/pluginhost", "github.com/jackc/pgx/v5", "internal/store/postgres"):
    if not re.search(release_forbidden.group(1), dep):
        fail("release.yml Agent dependency isolation must reject %s" % dep)

ebpf_job = jobs.get("ebpf-kernel-gate")
if not isinstance(ebpf_job, dict):
    fail("release.yml missing jobs.ebpf-kernel-gate mapping")
if "if" in ebpf_job or ebpf_job.get("continue-on-error") not in (None, False):
    fail("release.yml ebpf-kernel-gate must be unconditional and fail-closed")
if ebpf_job.get("runs-on") != "${{ matrix.runner }}":
    fail("release.yml ebpf-kernel-gate: runs-on must be ${{ matrix.runner }}")
strategy = ebpf_job.get("strategy")
if not isinstance(strategy, dict):
    fail("release.yml ebpf-kernel-gate: strategy must be a mapping")
if strategy.get("fail-fast") is not False:
    fail("release.yml ebpf-kernel-gate: strategy.fail-fast must be false")
matrix = strategy.get("matrix")
if not isinstance(matrix, dict):
    fail("release.yml ebpf-kernel-gate: strategy.matrix must be a mapping")
include = matrix.get("include")
if not isinstance(include, list) or len(include) != 2:
    fail("release.yml ebpf-kernel-gate: strategy.matrix.include must have exactly two entries")
expected_include = {("amd64", "ubuntu-24.04"), ("arm64", "ubuntu-24.04-arm")}
actual_include = set()
for entry in include:
    if not isinstance(entry, dict) or set(entry.keys()) != {"arch", "runner"}:
        fail("release.yml ebpf-kernel-gate: matrix include entry must have exactly arch and runner keys")
    actual_include.add((entry.get("arch"), entry.get("runner")))
if actual_include != expected_include:
    fail(
        "release.yml ebpf-kernel-gate: matrix include mismatch: got %r expected %r"
        % (sorted(actual_include), sorted(expected_include))
    )

checkout_steps = [
    step
    for step in ebpf_job.get("steps", [])
    if isinstance(step, dict)
    and isinstance(step.get("uses"), str)
    and step["uses"].startswith("actions/checkout@")
]
if not checkout_steps or any(
    step["uses"] != pinned_checkout or not is_unconditional_failing_step(step)
    for step in checkout_steps
):
    fail("release.yml ebpf-kernel-gate: actions/checkout must be unconditional and pinned to " + pinned_checkout)

setup_steps = [
    step
    for step in ebpf_job.get("steps", [])
    if isinstance(step, dict)
    and isinstance(step.get("uses"), str)
    and step["uses"].startswith("actions/setup-go@")
]
if not setup_steps:
    fail("release.yml ebpf-kernel-gate: missing actions/setup-go step")
for step in setup_steps:
    if step["uses"] != pinned_setup_go or not is_unconditional_failing_step(step):
        fail("release.yml ebpf-kernel-gate: actions/setup-go must be unconditional and pinned to " + pinned_setup_go)
    with_ = step.get("with")
    if not isinstance(with_, dict):
        fail("release.yml ebpf-kernel-gate: actions/setup-go step missing with mapping")
    if with_.get("cache") is not True:
        fail("release.yml ebpf-kernel-gate: actions/setup-go cache must be true")
    cdp = with_.get("cache-dependency-path")
    if not isinstance(cdp, str) or cdp.splitlines() != ["go.sum", ".github/ci-cache/ebpf-kernel"]:
        fail("release.yml ebpf-kernel-gate: cache-dependency-path must be go.sum plus .github/ci-cache/ebpf-kernel")

ebpf_commands = unconditional_run_commands(ebpf_job)
compile_re = re.compile(
    r"CGO_ENABLED=0[ \t]+GOFIPS140=v1\.0\.0[ \t]+go test -c[ \t]+-o[ \t]+\"\$\{RUNNER_TEMP\}/ebpf\.test\"[ \t]+\./internal/ebpf$"
)
if not any(
    any(compile_re.fullmatch(line.strip()) for line in cmd.splitlines())
    for cmd in ebpf_commands
):
    fail("release.yml ebpf-kernel-gate must unconditionally compile ./internal/ebpf to ${RUNNER_TEMP}/ebpf.test with CGO_ENABLED=0 GOFIPS140=v1.0.0 go test -c")
sudo_re = re.compile(
    r"^sudo[ \t]+VULNFROG_EBPF_KERNEL_TEST=1[ \t]+GODEBUG=fips140=only[ \t]+\"\$\{RUNNER_TEMP\}/ebpf\.test\"[ \t]+-test\.v[ \t]+-test\.count=1[ \t]+-test\.run[ \t]+'\^TestExtendedOpenatRealKernelGate\$'[ \t]*\|[ \t]*tee[ \t]+\"\$out\"$"
)
pass_re = "^--- PASS: TestExtendedOpenatRealKernelGate([[:space:]]|$)"
release_ebpf_cmd = None
for cmd in ebpf_commands:
    if (
        "set -euo pipefail" in cmd
        and any(sudo_re.fullmatch(line.strip()) for line in cmd.splitlines())
        and "--- SKIP:" in cmd
        and pass_re in cmd
        and cmd.count("exit 1") >= 2
    ):
        release_ebpf_cmd = cmd
        break
if not release_ebpf_cmd:
    fail("release.yml ebpf-kernel-gate must unconditionally run ${RUNNER_TEMP}/ebpf.test under sudo with pipefail and fail-closed SKIP/anchored-PASS enforcement")

binaries = jobs.get("binaries")
if not isinstance(binaries, dict):
    fail("release.yml missing jobs.binaries mapping")
binaries_needs = binaries.get("needs")
if not isinstance(binaries_needs, list) or not all(isinstance(x, str) for x in binaries_needs):
    fail("release.yml jobs.binaries.needs must be a list of job names")
if set(binaries_needs) != {"test", "ebpf-kernel-gate", "plugins"}:
    fail("release.yml jobs.binaries.needs must be exactly test, ebpf-kernel-gate and plugins")

release_plugins_cmd = verify_plugins_job("release.yml", jobs.get("plugins"), require_no_if=True)

for pub_job in ("docker", "docker-agent", "helm"):
    job = jobs.get(pub_job)
    if not isinstance(job, dict):
        fail("release.yml missing downstream publication job: " + pub_job)
    dep = job.get("needs")
    deps = [dep] if isinstance(dep, str) else dep
    if not isinstance(deps, list) or "binaries" not in deps:
        fail("release.yml jobs.%s.needs must include binaries (gating on ebpf-kernel-gate)" % pub_job)

with open(release_ebpf_script_path, "w", encoding="utf-8") as f:
    f.write(release_ebpf_cmd + "\n")
with open(release_plugins_script_path, "w", encoding="utf-8") as f:
    f.write(release_plugins_cmd + "\n")
PY

# Execute extracted workflow scripts directly against a stub sudo to verify fail-closed runtime behavior.
mkdir -p "$WORK/ebpf-stub-bin" "$WORK/ebpf-runner-temp"
cat >"$WORK/ebpf-stub-bin/sudo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
expected_bin="${RUNNER_TEMP}/ebpf.test"
if [ "$#" -ne 7 ] \
  || [ "$1" != "VULNFROG_EBPF_KERNEL_TEST=1" ] \
  || [ "$2" != "GODEBUG=fips140=only" ] \
  || [ "$3" != "$expected_bin" ] \
  || [ "$4" != "-test.v" ] \
  || [ "$5" != "-test.count=1" ] \
  || [ "$6" != "-test.run" ] \
  || [ "$7" != '^TestExtendedOpenatRealKernelGate$' ]; then
  echo "unexpected sudo invocation: $*" >&2
  exit 99
fi
printf '%s' "${STUB_EBPF_OUT:-}"
exit "${STUB_EBPF_RC:-0}"
EOF
chmod +x "$WORK/ebpf-stub-bin/sudo"

run_extracted_ebpf_gate() {
  local script="$1"
  local out="$2"
  local rc="$3"
  : >"$WORK/ebpf-runner-temp/ebpf.test"
  PATH="$WORK/ebpf-stub-bin:$PATH" \
    RUNNER_TEMP="$WORK/ebpf-runner-temp" \
    STUB_EBPF_OUT="$out" \
    STUB_EBPF_RC="$rc" \
    bash "$script" >"$WORK/ebpf-run.log" 2>&1
}

for pair in "ci.yml:$WORK/ci-ebpf-gate.sh" "release.yml:$WORK/release-ebpf-gate.sh"; do
  wf="${pair%%:*}"
  script="${pair#*:}"
  run_extracted_ebpf_gate "$script" $'=== RUN   TestExtendedOpenatRealKernelGate\n--- PASS: TestExtendedOpenatRealKernelGate (0.12s)\nPASS\n' 0 \
    || { cat "$WORK/ebpf-run.log" >&2 || true; die "$wf extracted ebpf-kernel-gate script rejected valid pass"; }
  expect_fail "$wf rejects prefix-similar child PASS" \
    run_extracted_ebpf_gate "$script" $'=== RUN   TestExtendedOpenatRealKernelGateChild\n--- PASS: TestExtendedOpenatRealKernelGateChild (0.01s)\nPASS\n' 0
  expect_fail "$wf rejects SKIP output" \
    run_extracted_ebpf_gate "$script" $'=== RUN   TestExtendedOpenatRealKernelGate\n--- SKIP: TestExtendedOpenatRealKernelGate (0.00s)\nPASS\n' 0
  expect_fail "$wf rejects PASS combined with SKIP" \
    run_extracted_ebpf_gate "$script" $'--- SKIP: TestExtendedOpenatRealKernelGateChild (0.00s)\n--- PASS: TestExtendedOpenatRealKernelGate (0.12s)\n' 0
  expect_fail "$wf rejects non-zero sudo exit even with PASS text" \
    run_extracted_ebpf_gate "$script" $'--- PASS: TestExtendedOpenatRealKernelGate (0.12s)\n' 1
  expect_fail "$wf rejects empty output" \
    run_extracted_ebpf_gate "$script" "" 0
done

# Execute extracted plugin gate scripts against a stub go binary to verify fail-closed runtime behavior.
mkdir -p "$WORK/plugins-stub-bin"
cat >"$WORK/plugins-stub-bin/go" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
mod_dir="$(basename "$PWD")"
if [ "$1" = "list" ] && [ "${2:-}" = "-m" ] && [ "${3:-}" = "all" ]; then
  case "${STUB_PLUGIN_MODE:-valid}" in
    valid)
      printf 'github.com/lilfrogdev/vulnfrog/plugins/%s\n' "$mod_dir"
      ;;
    empty)
      ;;
    extra_dep)
      printf 'github.com/lilfrogdev/vulnfrog/plugins/%s\ngopkg.in/yaml.v3 v3.0.1\n' "$mod_dir"
      ;;
    wrong_mod)
      printf 'example.com/other/plugins/%s\n' "$mod_dir"
      ;;
    *)
      exit 98
      ;;
  esac
  printf '%s\n' "$mod_dir" >>"${STUB_PLUGIN_LOG}"
  exit 0
fi
if [ "$1" = "vet" ] && [ "${2:-}" = "./..." ]; then
  [ "${STUB_PLUGIN_FAIL:-}" = "vet" ] && exit 1
  exit 0
fi
if [ "$1" = "test" ]; then
  [ "${STUB_PLUGIN_FAIL:-}" = "test" ] && exit 1
  exit 0
fi
echo "unexpected go invocation: $*" >&2
exit 99
EOF
chmod +x "$WORK/plugins-stub-bin/go"

run_extracted_plugins_gate() {
  local script="$1"
  local mode="$2"
  local fail_step="${3:-}"
  : >"$WORK/plugins-seen.log"
  PATH="$WORK/plugins-stub-bin:$PATH" \
    STUB_PLUGIN_MODE="$mode" \
    STUB_PLUGIN_FAIL="$fail_step" \
    STUB_PLUGIN_LOG="$WORK/plugins-seen.log" \
    bash "$script" >"$WORK/plugins-run.log" 2>&1
}

for pair in "ci.yml:$WORK/ci-plugins-gate.sh" "release.yml:$WORK/release-plugins-gate.sh"; do
  wf="${pair%%:*}"
  script="${pair#*:}"
  run_extracted_plugins_gate "$script" valid \
    || { cat "$WORK/plugins-run.log" >&2 || true; die "$wf extracted plugins script rejected valid modules"; }
  expected_mods=$'cloud-aws\ncloud-azure\ncloud-gcp\niac\nmigrate-wazuh'
  actual_mods="$(LC_ALL=C sort "$WORK/plugins-seen.log")"
  [ "$actual_mods" = "$expected_mods" ] \
    || die "$wf extracted plugins script did not visit all 5 plugin modules: $actual_mods"
  expect_fail "$wf plugins gate rejects empty go list -m all output" \
    run_extracted_plugins_gate "$script" empty
  expect_fail "$wf plugins gate rejects third-party Go dependency" \
    run_extracted_plugins_gate "$script" extra_dep
  expect_fail "$wf plugins gate rejects unexpected module path" \
    run_extracted_plugins_gate "$script" wrong_mod
  expect_fail "$wf plugins gate fails on go vet failure" \
    run_extracted_plugins_gate "$script" valid vet
  expect_fail "$wf plugins gate fails on go test failure" \
    run_extracted_plugins_gate "$script" valid test
done

echo "PASS release.yml structure checks"

CODE_JOB_ENV_VARS="
LINT_AND_FIPS_RESULT
FIPS_STRICT_RESULT
VET_UNIX_RESULT
VET_WINDOWS_RESULT
RACE_API_RESULT
RACE_STORE_RESULT
RACE_CLI_RESULT
RACE_CORE_RESULT
SMOKE_NATIVE_RESULT
LINUX_PACKAGING_RESULT
WINDOWS_CLI_RESULT
EBPF_KERNEL_GATE_RESULT
PLUGINS_RESULT
POSTGRES_HA_RESULT
"

run_aggregator() {
  local changes="$1"
  local code="$2"
  local site="$3"
  local site_check="$4"
  shift 4
  local code_result="skipped"
  if [ "$code" = "true" ]; then
    code_result="success"
  fi
  env -i PATH="$PATH" \
    CHANGES_RESULT="$changes" \
    CODE_CHANGED="$code" \
    SITE_CHANGED="$site" \
    LINT_AND_FIPS_RESULT="$code_result" \
    FIPS_STRICT_RESULT="$code_result" \
    VET_UNIX_RESULT="$code_result" \
    VET_WINDOWS_RESULT="$code_result" \
    RACE_API_RESULT="$code_result" \
    RACE_STORE_RESULT="$code_result" \
    RACE_CLI_RESULT="$code_result" \
    RACE_CORE_RESULT="$code_result" \
    SMOKE_NATIVE_RESULT="$code_result" \
    LINUX_PACKAGING_RESULT="$code_result" \
    WINDOWS_CLI_RESULT="$code_result" \
    EBPF_KERNEL_GATE_RESULT="$code_result" \
    PLUGINS_RESULT="$code_result" \
    POSTGRES_HA_RESULT="$code_result" \
    SITE_CHECK_RESULT="$site_check" \
    "$@" \
    bash "$WORK/aggregator.sh" >"$WORK/aggregator.log" 2>&1
}

agg_pass() {
  local desc="$1"
  shift
  if ! run_aggregator "$@"; then
    cat "$WORK/aggregator.log" >&2 || true
    die "aggregator should pass: $desc"
  fi
}

agg_fail() {
  local desc="$1"
  shift
  if run_aggregator "$@"; then
    cat "$WORK/aggregator.log" >&2 || true
    die "aggregator should fail: $desc"
  fi
}

agg_pass "code=true site=false" success true false skipped
agg_pass "code=false site=true" success false true success
agg_pass "code=true site=true" success true true success
agg_fail "code=false site=false (all-skipped rejected)" success false false skipped

for value in failure cancelled skipped ""; do
  agg_fail "CHANGES_RESULT='$value'" "$value" true true success
done

for value in "" maybe; do
  agg_fail "CODE_CHANGED='$value'" success "$value" false skipped
done

for value in "" 1; do
  agg_fail "SITE_CHANGED='$value'" success false "$value" skipped
done

for var in $CODE_JOB_ENV_VARS; do
  for value in failure cancelled skipped ""; do
    agg_fail "code=true $var='$value'" success true false skipped "${var}=${value}"
  done
done

for var in $CODE_JOB_ENV_VARS; do
  for value in failure cancelled success ""; do
    agg_fail "code=false $var='$value'" success false true success "${var}=${value}"
  done
done

for value in failure cancelled skipped ""; do
  agg_fail "site=true SITE_CHECK_RESULT='$value'" success false true "$value"
done

for value in failure cancelled success ""; do
  agg_fail "site=false SITE_CHECK_RESULT='$value'" success true false "$value"
done

echo "PASS test aggregator runtime matrix"
echo "All CI gate regression checks passed."
