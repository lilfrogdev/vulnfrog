#!/usr/bin/env python3
"""PreToolUse hook enforcing Vulnfrog prose style and release gates."""

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

FORBIDDEN_DASHES = ("\u2014", "\u2013")
PROSE_ROOT_FILES = {"README.md", "CHANGELOG.md", "SKILL.md"}
RELEASE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
TAG_VALUE_FLAGS = {"-m", "-F", "-u", "--cleanup", "--format", "--sort", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at"}
GIT_GLOBAL_VALUE_FLAGS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}
PUSH_VALUE_FLAGS = {"-o", "--push-option", "--receive-pack", "--exec", "--repo", "--recurse-submodules", "--force-with-lease"}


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


def extract_changelog_section(changelog: str, tag: str) -> str | None:
    header = f"## [{tag}]"
    idx = changelog.find(header)
    if idx < 0:
        return None
    next_idx = changelog.find("\n## [", idx + len(header))
    return changelog[idx:] if next_idx < 0 else changelog[idx:next_idx]


def validate_release_tag(tag: str, root: Path) -> dict | None:
    if not RELEASE_TAG_RE.match(tag):
        return {
            "decision": "deny",
            "reason": f"Blocked: tag '{tag}' matches release workflow 'v*' but is not a valid semver tag (vX.Y.Z).",
        }
    version = tag[1:]
    changelog_path = root / "CHANGELOG.md"
    if not changelog_path.is_file():
        return {"decision": "deny", "reason": f"Blocked: CHANGELOG.md not found before releasing {tag}."}
    changelog = changelog_path.read_text(encoding="utf-8", errors="replace")
    section = extract_changelog_section(changelog, tag)
    if section is None:
        return {
            "decision": "deny",
            "reason": (
                f"Blocked: CHANGELOG.md is missing a '## [{tag}]' section. "
                "Update docs and CHANGELOG.md and get user approval before tagging."
            ),
        }
    if contains_forbidden_dash(section):
        return {
            "decision": "deny",
            "reason": f"Blocked: CHANGELOG.md section '## [{tag}]' contains an em-dash or en-dash.",
        }
    version_go = root / "internal" / "version" / "version.go"
    if version_go.is_file():
        vtext = version_go.read_text(encoding="utf-8", errors="replace")
        if f'Version   = "{version}"' not in vtext and f'Version = "{version}"' not in vtext:
            return {
                "decision": "deny",
                "reason": f"Blocked: internal/version/version.go does not match release version {version}.",
            }
    return None


def local_release_tags(root: Path, points_at_head: bool = False, unmerged_only: bool = False) -> list[str]:
    cmd = ["git", "-C", str(root), "tag", "-l", "v*", "--sort=-creatordate"]
    if points_at_head:
        cmd.extend(["--points-at", "HEAD"])
    if unmerged_only:
        cmd.extend(["--no-merged", "origin/main"])
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


def split_shell_segments(cmd: str) -> list[list[str]]:
    segments: list[list[str]] = []
    for part in re.split(r"(?:&&|\|\||;|\||\n)", cmd):
        part = part.strip()
        if not part:
            continue
        try:
            tokens = shlex.split(part)
        except ValueError:
            tokens = part.split()
        if tokens:
            segments.append(tokens)
    return segments


def parse_git_subcommand(tokens: list[str], default_root: Path) -> tuple[str, list[str], Path] | None:
    i = 0
    while i < len(tokens) and ("=" in tokens[i] and not tokens[i].startswith("-")):
        i += 1
    if i >= len(tokens) or os.path.basename(tokens[i]) != "git":
        return None
    i += 1
    target_root = default_root
    while i < len(tokens) and tokens[i].startswith("-"):
        flag = tokens[i]
        if flag == "-C" and i + 1 < len(tokens):
            target_root = repo_root(tokens[i + 1])
            i += 2
            continue
        if flag.startswith("-C") and len(flag) > 2:
            target_root = repo_root(flag[2:])
            i += 1
            continue
        if flag in GIT_GLOBAL_VALUE_FLAGS and i + 1 < len(tokens):
            i += 2
            continue
        i += 1
    if i >= len(tokens):
        return None
    return tokens[i], tokens[i + 1 :], target_root


def extract_refspec_tag(refspec: str) -> str | None:
    spec = refspec.lstrip("+")
    if ":" in spec:
        src, dst = spec.split(":", 1)
        if not src:
            return None
        target = dst
    else:
        target = spec
    if target.startswith("refs/tags/"):
        name = target[len("refs/tags/") :]
        return name if name.startswith("v") else None
    if target.startswith("v") and "/" not in target:
        return target
    return None


def check_git_tag(args: list[str], root: Path) -> dict:
    positional: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in {"-d", "--delete", "-l", "--list", "-v", "--verify"}:
            return {}
        if tok == "--":
            positional.extend(args[i + 1 :])
            break
        if tok in TAG_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positional.append(tok)
        i += 1
    if not positional:
        return {}
    tag = positional[0]
    if not tag.startswith("v"):
        return {}
    err = validate_release_tag(tag, root)
    return err or {}


def check_git_push(args: list[str], root: Path) -> dict:
    delete_mode = False
    bulk_tags = False
    positional: list[str] = []
    explicit_tags: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in {"-d", "--delete"}:
            delete_mode = True
            i += 1
            continue
        if tok in {"--tags", "--follow-tags", "--mirror"}:
            bulk_tags = True
            i += 1
            continue
        if tok == "--":
            positional.extend(args[i + 1 :])
            break
        if tok in PUSH_VALUE_FLAGS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positional.append(tok)
        i += 1

    if delete_mode:
        return {}

    refspecs = positional[1:] if len(positional) > 1 else []
    j = 0
    while j < len(refspecs):
        if refspecs[j] == "tag" and j + 1 < len(refspecs):
            cand = refspecs[j + 1]
            if cand.startswith("v"):
                explicit_tags.append(cand)
            j += 2
            continue
        spec_clean = refspecs[j].lstrip("+")
        dst_part = spec_clean.split(":", 1)[1] if ":" in spec_clean else spec_clean
        if "*" in dst_part and ("refs/tags/" in dst_part or dst_part.startswith("v")):
            bulk_tags = True
            j += 1
            continue
        tag = extract_refspec_tag(refspecs[j])
        if tag:
            explicit_tags.append(tag)
        j += 1

    tags_to_check = list(dict.fromkeys(explicit_tags))
    if bulk_tags:
        for t in local_release_tags(root, unmerged_only=True) + local_release_tags(root, points_at_head=True):
            if t not in tags_to_check:
                tags_to_check.append(t)
        if not tags_to_check:
            all_tags = local_release_tags(root)
            if all_tags:
                tags_to_check.append(all_tags[0])
            else:
                return {
                    "decision": "force_ask",
                    "reason": "Release gate: bulk tag push requested (--tags/--follow-tags/--mirror). Confirm before pushing tags.",
                }

    if not tags_to_check:
        return {}

    for tag in tags_to_check:
        err = validate_release_tag(tag, root)
        if err:
            return err

    joined = ", ".join(tags_to_check)
    return {
        "decision": "force_ask",
        "reason": (
            f"Release gate for {joined}: confirm docs and CHANGELOG.md for {joined} "
            "have been reviewed and approved before pushing the release tag."
        ),
    }


def check_release_command(args: dict, root: Path) -> dict:
    cmd = args.get("CommandLine") or args.get("commandLine") or ""
    if not cmd:
        return {}
    force_ask_result: dict | None = None
    for tokens in split_shell_segments(cmd):
        parsed = parse_git_subcommand(tokens, root)
        if not parsed:
            continue
        subcmd, subargs, target_root = parsed
        if subcmd == "tag":
            res = check_git_tag(subargs, target_root)
        elif subcmd == "push":
            res = check_git_push(subargs, target_root)
        else:
            continue
        if res.get("decision") == "deny":
            return res
        if res.get("decision") == "force_ask":
            force_ask_result = res
    return force_ask_result or {}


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
