#!/usr/bin/env python3
"""PreToolUse hook enforcing Vulnfrog prose style and release gates."""

import json
import os
import re
import sys
from pathlib import Path

FORBIDDEN_DASHES = ("\u2014", "\u2013")
PROSE_ROOT_FILES = {"README.md", "CHANGELOG.md", "SKILL.md"}
TAG_CMD_RE = re.compile(r"\bgit\s+(tag|push)\b([^\n;&|]*)")
SEMVER_TAG_RE = re.compile(r"(?<![A-Za-z0-9._/-])v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?![A-Za-z0-9._/-])")


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")


def repo_root(cwd: str) -> Path:
    script_repo = Path(__file__).resolve().parents[2]
    if cwd:
        cur = Path(cwd).resolve()
        for candidate in (cur, *cur.parents):
            if (candidate / "go.mod").is_file() and (candidate / "CHANGELOG.md").is_file():
                return candidate
    return script_repo


def is_prose_target(path_str: str, root: Path) -> bool:
    if not path_str:
        return False
    p = Path(path_str)
    try:
        rel = p.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    parts = rel.parts
    if not parts:
        return False
    if len(parts) == 1 and parts[0] in PROSE_ROOT_FILES:
        return True
    if parts[0] == "docs" and rel.suffix.lower() in {".md", ".mdx"}:
        return True
    if len(parts) >= 3 and parts[0] == "site" and parts[1] == "src" and parts[2] in {"content", "pages"}:
        return rel.suffix.lower() in {".md", ".mdx", ".astro"}
    return False


def contains_forbidden_dash(text: str) -> bool:
    return any(ch in text for ch in FORBIDDEN_DASHES)


def check_prose_write(args: dict, root: Path) -> dict:
    path_str = args.get("Path") or args.get("path") or ""
    if not is_prose_target(path_str, root):
        return {}
    texts = []
    for key in ("Content", "content", "Replacement", "replacement"):
        val = args.get(key)
        if isinstance(val, str):
            texts.append(val)
    edits = args.get("Edits") or args.get("edits") or []
    if isinstance(edits, list):
        for edit in edits:
            if isinstance(edit, dict):
                rep = edit.get("Replacement") or edit.get("replacement")
                if isinstance(rep, str):
                    texts.append(rep)
    if any(contains_forbidden_dash(t) for t in texts):
        return {
            "decision": "deny",
            "reason": (
                "Blocked by .agents/hooks.json: em-dashes (U+2014) and en-dashes (U+2013) "
                "are disallowed in Vulnfrog README, CHANGELOG, docs, and site prose. "
                "Rewrite using periods, commas, colons, parentheses, or ASCII hyphens."
            ),
        }
    return {}


def extract_changelog_section(changelog: str, version: str) -> str | None:
    header = f"## [v{version}]"
    idx = changelog.find(header)
    if idx < 0:
        return None
    next_idx = changelog.find("\n## [", idx + len(header))
    return changelog[idx:] if next_idx < 0 else changelog[idx:next_idx]


def check_release_command(args: dict, root: Path) -> dict:
    cmd = args.get("CommandLine") or args.get("commandLine") or ""
    if not cmd:
        return {}
    for match in TAG_CMD_RE.finditer(cmd):
        subcmd, tail = match.group(1), match.group(2)
        if subcmd == "tag" and re.search(r"(?:^|\s)(-d|--delete|-l|--list|-v|--verify)(?:\s|$)", tail):
            continue
        if subcmd == "push" and re.search(r"(?:^|\s)(--delete|:v\d)", tail):
            continue
        tag_match = SEMVER_TAG_RE.search(tail)
        if not tag_match:
            continue
        version = tag_match.group(1)
        changelog_path = root / "CHANGELOG.md"
        if not changelog_path.is_file():
            return {"decision": "deny", "reason": f"Blocked: CHANGELOG.md not found before releasing v{version}."}
        changelog = changelog_path.read_text(encoding="utf-8", errors="replace")
        section = extract_changelog_section(changelog, version)
        if section is None:
            return {
                "decision": "deny",
                "reason": (
                    f"Blocked: CHANGELOG.md is missing a '## [v{version}]' section. "
                    "Update docs and CHANGELOG.md and get user approval before tagging."
                ),
            }
        if contains_forbidden_dash(section):
            return {
                "decision": "deny",
                "reason": f"Blocked: CHANGELOG.md section '## [v{version}]' contains an em-dash or en-dash.",
            }
        version_go = root / "internal" / "version" / "version.go"
        if version_go.is_file():
            vtext = version_go.read_text(encoding="utf-8", errors="replace")
            if f'Version   = "{version}"' not in vtext and f'Version = "{version}"' not in vtext:
                return {
                    "decision": "deny",
                    "reason": f"Blocked: internal/version/version.go does not match release version {version}.",
                }
        if subcmd == "push":
            return {
                "decision": "force_ask",
                "reason": (
                    f"Release gate for v{version}: confirm docs and CHANGELOG.md for v{version} "
                    "have been reviewed and approved before pushing the release tag."
                ),
            }
    return {}


def main() -> None:
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        emit({})
        return
    tool = data.get("toolCall") or {}
    name = str(tool.get("name") or "")
    args = tool.get("args") or {}
    if not isinstance(args, dict):
        emit({})
        return
    root = repo_root(str(data.get("cwd") or os.getcwd()))
    if name in {"write_file", "edit_file"}:
        emit(check_prose_write(args, root))
        return
    if name == "run_command":
        emit(check_release_command(args, root))
        return
    emit({})


if __name__ == "__main__":
    main()
