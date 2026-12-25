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

parse_ci_yaml() {
  local out="$1"
  local err="$2"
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
    ' "$ROOT/.github/workflows/ci.yml" >"$out" 2>>"$err"; then
      return 0
    fi
  fi
  if command -v python3 >/dev/null 2>&1; then
    if python3 - "$ROOT/.github/workflows/ci.yml" >"$out" 2>>"$err" <<'PY'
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

parse_ci_yaml "$WORK/ci.json" "$WORK/yaml.err" \
  || die "failed to parse ci.yml with ruby or python3+yaml: $(cat "$WORK/yaml.err" 2>/dev/null || true)"

python3 - "$WORK/ci.json" "$ROOT" "$WORK/aggregator.sh" <<'PY'
import json
import os
import re
import sys

json_path, root, aggregator_path = sys.argv[1:4]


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
if len(distinct_markers) != 7:
    fail("expected exactly 7 distinct .github/ci-cache marker files")
for marker in distinct_markers:
    abs_path = os.path.join(root, marker)
    if not os.path.isfile(abs_path) or os.path.getsize(abs_path) == 0:
        fail("cache variant file missing or empty: %s" % marker)
if len(variant_contents) != 7:
    fail("expected cache contents for all 7 distinct marker files")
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

with open(aggregator_path, "w", encoding="utf-8") as f:
    f.write(run)
PY

echo "PASS ci.yml structure and cache variant checks"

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
