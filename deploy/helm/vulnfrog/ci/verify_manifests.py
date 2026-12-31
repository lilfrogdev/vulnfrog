#!/usr/bin/env python3
"""Thin wrapper invoking the Go Helm manifest verifier."""

import re
import subprocess
import sys
from pathlib import Path

_PATH_FLAGS = ("--check-chart-dir", "--file")
_EXIT_STATUS_RE = re.compile(r"exit status (\d+)\s*$")


def _repo_root():
    current = Path(__file__).resolve().parent
    for parent in (current, *current.parents):
        if (parent / "go.mod").is_file():
            return parent
    return Path(__file__).resolve().parents[4]


def _should_resolve_path(val):
    return bool(val) and val != "-" and not val.startswith("-")


def _resolve_path_args(args, cwd):
    resolved = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in _PATH_FLAGS and i + 1 < len(args):
            resolved.append(arg)
            val = args[i + 1]
            resolved.append(str((cwd / val).resolve()) if _should_resolve_path(val) else val)
            i += 2
            continue
        matched = False
        for flag in _PATH_FLAGS:
            prefix = flag + "="
            if arg.startswith(prefix):
                val = arg[len(prefix):]
                resolved.append(prefix + (str((cwd / val).resolve()) if _should_resolve_path(val) else val))
                matched = True
                break
        if not matched:
            resolved.append(arg)
        i += 1
    return resolved


def main(argv=None):
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args == ["--check-chart-dir"]:
        raw_args.append(str(Path(__file__).resolve().parents[1]))
    args = _resolve_path_args(raw_args, Path.cwd())
    proc = subprocess.run(
        ["go", "run", "./deploy/helm/vulnfrog/ci", *args],
        cwd=_repo_root(),
        stderr=subprocess.PIPE,
    )
    stderr_text = proc.stderr.decode("utf-8", errors="replace") if proc.stderr else ""
    code = proc.returncode
    if code != 0 and stderr_text:
        lines = stderr_text.splitlines(keepends=True)
        m = _EXIT_STATUS_RE.match(lines[-1]) if lines else None
        if m:
            code = int(m.group(1))
            stderr_text = "".join(lines[:-1])
    if stderr_text:
        sys.stderr.write(stderr_text)
    return code


if __name__ == "__main__":
    sys.exit(main())
