SHELL := /bin/sh

BIN_DIR   ?= bin
GO        ?= go
PKG       := github.com/lilfrogdev/vulnfrog
CLI_CMD   ?= ./cmd/vulnfrog
AGENT_CMD ?= ./cmd/agent

GOFIPS140 ?= v1.0.0
FIPS_BUILD := $(if $(filter off,$(or $(strip $(GOFIPS140)),off)),false,true)

# Validate raw unexpanded SOURCE_DATE_EPOCH before any $(shell ...) call.
RAW_SOURCE_DATE_EPOCH := $(strip $(value SOURCE_DATE_EPOCH))
ifneq ($(RAW_SOURCE_DATE_EPOCH),)
EPOCH_NON_DIGITS := $(subst 0,,$(subst 1,,$(subst 2,,$(subst 3,,$(subst 4,,$(subst 5,,$(subst 6,,$(subst 7,,$(subst 8,,$(subst 9,,$(RAW_SOURCE_DATE_EPOCH)))))))))))
ifneq ($(EPOCH_NON_DIGITS),)
$(error invalid SOURCE_DATE_EPOCH)
endif
RESOLVED_SOURCE_DATE_EPOCH := $(RAW_SOURCE_DATE_EPOCH)
else
RESOLVED_SOURCE_DATE_EPOCH := $(shell git show -s --format=%ct HEAD 2>/dev/null || echo 0)
EPOCH_NON_DIGITS := $(subst 0,,$(subst 1,,$(subst 2,,$(subst 3,,$(subst 4,,$(subst 5,,$(subst 6,,$(subst 7,,$(subst 8,,$(subst 9,,$(RESOLVED_SOURCE_DATE_EPOCH)))))))))))
ifeq ($(RESOLVED_SOURCE_DATE_EPOCH),)
$(error invalid SOURCE_DATE_EPOCH)
endif
ifneq ($(EPOCH_NON_DIGITS),)
$(error invalid SOURCE_DATE_EPOCH)
endif
endif

RESOLVED_VERSION := $(or $(strip $(VERSION)),$(shell v=$$(git diff --quiet HEAD 2>/dev/null && git describe --tags --abbrev=0 --exact-match 2>/dev/null | sed 's/^v//'); echo $${v:-0.19.2}))
RESOLVED_COMMIT := $(or $(strip $(COMMIT)),$(shell git rev-parse --short=12 HEAD 2>/dev/null || echo dev))

# Normalize decimal leading zeros and select the date dialect explicitly.
NORMALIZED_EPOCH := $(shell printf '%s' '$(RESOLVED_SOURCE_DATE_EPOCH)' | sed 's/^0*\([0-9]\)/\1/')
RESOLVED_BUILD_DATE := $(if $(strip $(BUILD_DATE)),$(strip $(BUILD_DATE)),$(shell if date -u -d '@0' +%Y-%m-%dT%H:%M:%SZ >/dev/null 2>&1; then date -u -d '@$(NORMALIZED_EPOCH)' +%Y-%m-%dT%H:%M:%SZ; elif date -u -r 0 +%Y-%m-%dT%H:%M:%SZ >/dev/null 2>&1; then date -u -r '$(NORMALIZED_EPOCH)' +%Y-%m-%dT%H:%M:%SZ; else exit 1; fi))
ifeq ($(strip $(RESOLVED_BUILD_DATE)),)
$(error failed to convert SOURCE_DATE_EPOCH=$(RESOLVED_SOURCE_DATE_EPOCH) to UTC BUILD_DATE)
endif

LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(RESOLVED_VERSION) \
	-X $(PKG)/internal/version.Commit=$(RESOLVED_COMMIT) \
	-X $(PKG)/internal/version.BuildDate=$(RESOLVED_BUILD_DATE) \
	-X $(PKG)/internal/version.FIPSBuild=$(FIPS_BUILD)

GO_BUILD := CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)"

define BUILD_ARCHIVES_PY
import datetime
import gzip
import hashlib
import os
import shutil
import stat
import tarfile
import tempfile
import zipfile

bin_dir = os.path.normpath(os.environ["ARCHIVE_BIN_DIR"])
epoch = int(os.environ["ARCHIVE_SOURCE_DATE_EPOCH"])
write_sums = os.environ.get("ARCHIVE_WRITE_SHA256SUMS", "1") == "1"
require_all = os.environ.get("ARCHIVE_REQUIRE_ALL", "0") == "1"
unix_names = [
	"vulnfrog-linux-amd64",
	"vulnfrog-agent-linux-amd64",
	"vulnfrog-linux-arm64",
	"vulnfrog-agent-linux-arm64",
	"vulnfrog-darwin-amd64",
	"vulnfrog-agent-darwin-amd64",
	"vulnfrog-darwin-arm64",
	"vulnfrog-agent-darwin-arm64",
]
windows_names = [
	"vulnfrog-windows-amd64.exe",
	"vulnfrog-windows-arm64.exe",
]

bin_st = os.lstat(bin_dir)
if stat.S_ISLNK(bin_st.st_mode) or not stat.S_ISDIR(bin_st.st_mode):
	raise SystemExit(f"bin directory must be a real non-symlink directory: {bin_dir}")

def sha256_stream(fh):
	h = hashlib.sha256()
	for chunk in iter(lambda: fh.read(1024 * 1024), b""):
		h.update(chunk)
	return h.hexdigest()

def sha256_file(path):
	with open(path, "rb") as fh:
		return sha256_stream(fh)

def require_regular(path, label):
	st = os.lstat(path)
	if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
		raise SystemExit(f"{label} must be a regular non-symlink file: {path}")
	if st.st_size == 0:
		raise SystemExit(f"{label} must not be empty: {path}")
	return st

all_raw = unix_names + windows_names
present_raw = []
for name in all_raw:
	path = os.path.join(bin_dir, name)
	if os.path.lexists(path):
		require_regular(path, "release binary")
		present_raw.append(name)
if not present_raw:
	raise SystemExit(f"no release binaries found in {bin_dir}; build release targets before build-archives")
present_set = set(present_raw)
missing_raw = [name for name in all_raw if name not in present_set]
if require_all and missing_raw:
	raise SystemExit(f"missing release binaries in {bin_dir}: {', '.join(missing_raw)}")

min_zip_time = datetime.datetime(1980, 1, 1, tzinfo=datetime.timezone.utc)
zip_time = datetime.datetime.fromtimestamp(max(epoch, 315532800), tz=datetime.timezone.utc)
if zip_time < min_zip_time:
	zip_time = min_zip_time
zip_date_time = (
	zip_time.year,
	zip_time.month,
	zip_time.day,
	zip_time.hour,
	zip_time.minute,
	zip_time.second,
)

def write_tar(tmp_fh, name, src):
	with gzip.GzipFile(filename="", mode="wb", fileobj=tmp_fh, compresslevel=9, mtime=0) as gz:
		with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
			info = tarfile.TarInfo(name=name)
			info.size = os.path.getsize(src)
			info.mode = 0o755
			info.uid = 0
			info.gid = 0
			info.uname = ""
			info.gname = ""
			info.mtime = epoch
			info.type = tarfile.REGTYPE
			with open(src, "rb") as fh:
				tf.addfile(info, fh)

def verify_tar(path, name, src):
	with tarfile.open(path, mode="r:gz") as tf:
		members = tf.getmembers()
		if len(members) != 1:
			raise SystemExit(f"{path}: expected exactly 1 member")
		member = members[0]
		if member.name != name:
			raise SystemExit(f"{path}: unexpected member name {member.name!r}")
		if not member.isfile() or member.issym() or member.islnk():
			raise SystemExit(f"{path}: member is not a regular file")
		if (member.uid, member.gid, member.mode) != (0, 0, 0o755):
			raise SystemExit(f"{path}: member metadata not normalized")
		if member.mtime != epoch:
			raise SystemExit(f"{path}: member mtime mismatch")
		extracted = tf.extractfile(member)
		if extracted is None:
			raise SystemExit(f"{path}: member has no file stream")
		with extracted:
			digest = sha256_stream(extracted)
	if digest != sha256_file(src):
		raise SystemExit(f"{path}: decompressed digest mismatch")

def write_zip(tmp_fh, name, src):
	with zipfile.ZipFile(tmp_fh, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
		info = zipfile.ZipInfo(filename=name, date_time=zip_date_time)
		info.compress_type = zipfile.ZIP_DEFLATED
		info._compresslevel = 9
		info.create_system = 3
		info.external_attr = 0o100755 << 16
		with zf.open(info, "w") as out_fh, open(src, "rb") as in_fh:
			shutil.copyfileobj(in_fh, out_fh, 1024 * 1024)

def verify_zip(path, name, src):
	with zipfile.ZipFile(path, mode="r") as zf:
		infos = zf.infolist()
		if len(infos) != 1:
			raise SystemExit(f"{path}: expected exactly 1 member")
		info = infos[0]
		if info.filename != name:
			raise SystemExit(f"{path}: unexpected member name {info.filename!r}")
		if info.create_system != 3:
			raise SystemExit(f"{path}: member create_system not normalized")
		if (info.external_attr >> 16) != 0o100755 or (info.external_attr & 0xFFFF) != 0:
			raise SystemExit(f"{path}: member external_attr not normalized")
		if info.is_dir():
			raise SystemExit(f"{path}: member is a directory")
		with zf.open(info, "r") as member_fh:
			digest = sha256_stream(member_fh)
	if digest != sha256_file(src):
		raise SystemExit(f"{path}: decompressed digest mismatch")

def write_and_verify_archive(out_name, writer, verify):
	final_path = os.path.join(bin_dir, out_name)
	tmp_path = None
	try:
		with tempfile.NamedTemporaryFile(dir=bin_dir, prefix=f".{out_name}.", suffix=".tmp", delete=False) as tmp_fh:
			tmp_path = tmp_fh.name
			writer(tmp_fh)
			tmp_fh.flush()
		require_regular(tmp_path, "archive")
		verify(tmp_path)
		os.chmod(tmp_path, 0o644)
		os.replace(tmp_path, final_path)
		tmp_path = None
	finally:
		if tmp_path is not None:
			try:
				os.unlink(tmp_path)
			except FileNotFoundError:
				pass

generated_archives = []
for name in unix_names:
	if name not in present_set:
		continue
	src = os.path.join(bin_dir, name)
	out_name = f"{name}.tar.gz"
	write_and_verify_archive(
		out_name,
		lambda fh, name=name, src=src: write_tar(fh, name, src),
		lambda path, name=name, src=src: verify_tar(path, name, src),
	)
	generated_archives.append(out_name)

for name in windows_names:
	if name not in present_set:
		continue
	src = os.path.join(bin_dir, name)
	out_name = f"{name[:-4]}.zip"
	write_and_verify_archive(
		out_name,
		lambda fh, name=name, src=src: write_zip(fh, name, src),
		lambda path, name=name, src=src: verify_zip(path, name, src),
	)
	generated_archives.append(out_name)

if write_sums:
	assets = list(present_raw) + generated_archives
	lines = []
	for name in assets:
		digest = sha256_file(os.path.join(bin_dir, name))
		lines.append(f"{digest}  {name}\n")
	sums_path = os.path.join(bin_dir, "SHA256SUMS")
	tmp_path = None
	try:
		with tempfile.NamedTemporaryFile(dir=bin_dir, prefix=".SHA256SUMS.", suffix=".tmp", delete=False, mode="w", encoding="utf-8", newline="\n") as tmp_fh:
			tmp_path = tmp_fh.name
			tmp_fh.writelines(lines)
			tmp_fh.flush()
		os.chmod(tmp_path, 0o644)
		os.replace(tmp_path, sums_path)
		tmp_path = None
	finally:
		if tmp_path is not None:
			try:
				os.unlink(tmp_path)
			except FileNotFoundError:
				pass
	print(f"wrote {sums_path} with {len(assets)} entries")
endef

export BUILD_ARCHIVES_PY

.PHONY: all build build-go build-linux build-windows build-archives test test-cli verify-reproducible demo demo-start demo-stop clean

all: build

build: build-go

build-go:
	@mkdir -p $(BIN_DIR)
	$(GO_BUILD) -o $(BIN_DIR)/vulnfrog $(CLI_CMD)
	$(GO_BUILD) -o $(BIN_DIR)/vulnfrog-agent $(AGENT_CMD)

build-linux:
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-linux-amd64 $(CLI_CMD)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-linux-amd64 $(AGENT_CMD)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-linux-arm64 $(CLI_CMD)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-linux-arm64 $(AGENT_CMD)
	cd $(BIN_DIR) && (sha256sum vulnfrog-linux-amd64 vulnfrog-agent-linux-amd64 vulnfrog-linux-arm64 vulnfrog-agent-linux-arm64 2>/dev/null || shasum -a 256 vulnfrog-linux-amd64 vulnfrog-agent-linux-amd64 vulnfrog-linux-arm64 vulnfrog-agent-linux-arm64) > SHA256SUMS

build-windows:
	@mkdir -p $(BIN_DIR)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-windows-amd64.exe $(CLI_CMD)
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-windows-arm64.exe $(CLI_CMD)

WRITE_SHA256SUMS ?= 1
REQUIRE_ALL      ?= 0

build-archives: export ARCHIVE_BIN_DIR := $(BIN_DIR)
build-archives: export ARCHIVE_SOURCE_DATE_EPOCH := $(RESOLVED_SOURCE_DATE_EPOCH)
build-archives: export ARCHIVE_WRITE_SHA256SUMS := $(WRITE_SHA256SUMS)
build-archives: export ARCHIVE_REQUIRE_ALL := $(REQUIRE_ALL)
build-archives:
	@python3 -c "$$BUILD_ARCHIVES_PY"

test:
	$(GO) vet ./...
	CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) test ./...
	bash scripts/test-install.sh

test-cli: build
	./scripts/smoke-cli.sh

verify-reproducible:
	./scripts/verify-reproducible.sh

demo: build
	@rm -rf /tmp/vulnfrog-demo.db /tmp/vulnfrog-demo.db-wal /tmp/vulnfrog-demo.db-shm /tmp/vulnfrog-demo-logs
	./$(BIN_DIR)/vulnfrog serve --demo --db /tmp/vulnfrog-demo.db --log-dir /tmp/vulnfrog-demo-logs --listen 127.0.0.1:8080 --base-url http://127.0.0.1:8080

demo-start: build demo-stop
	@rm -rf /tmp/vulnfrog-demo.db /tmp/vulnfrog-demo.db-wal /tmp/vulnfrog-demo.db-shm /tmp/vulnfrog-demo-logs
	@nohup ./$(BIN_DIR)/vulnfrog serve --demo --db /tmp/vulnfrog-demo.db --log-dir /tmp/vulnfrog-demo-logs --listen 127.0.0.1:8080 --base-url http://127.0.0.1:8080 </dev/null >/tmp/vulnfrog-demo.log 2>&1 & \
		echo $$! > /tmp/vulnfrog-demo.pid
	@for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
		curl -fsS http://localhost:8080/api/v1/health >/dev/null 2>&1 && break; \
		sleep 0.2; \
	done
	@curl -fsS http://localhost:8080/api/v1/health >/dev/null || (cat /tmp/vulnfrog-demo.log; exit 1)
	@cat /tmp/vulnfrog-demo.log
	@echo "PID: $$(cat /tmp/vulnfrog-demo.pid)  Logs: /tmp/vulnfrog-demo.log  Stop: make demo-stop"

demo-stop:
	@if [ -f /tmp/vulnfrog-demo.pid ]; then \
		pid=$$(cat /tmp/vulnfrog-demo.pid); \
		if kill -0 "$$pid" 2>/dev/null; then kill "$$pid"; fi; \
		rm -f /tmp/vulnfrog-demo.pid; \
	fi

clean:
	rm -rf $(BIN_DIR)
