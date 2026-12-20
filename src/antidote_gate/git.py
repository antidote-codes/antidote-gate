"""git, read-only: the commits to compare, the files a change touches, their two versions."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

ZERO_SHA = "0" * 40


class GitError(RuntimeError):
    pass


def git(root: Path, *args: str, check: bool = True, input_bytes: bytes | None = None) -> bytes:
    try:
        done = subprocess.run(
            ["git", "-C", str(root), *args],
            input=input_bytes,
            capture_output=True,
            check=False,
            timeout=300,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitError(f"git could not run: {exc}") from exc
    if check and done.returncode != 0:
        lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise GitError(lines[-1] if lines else f"git {args[0]} failed")
    return done.stdout


def text(root: Path, *args: str) -> str:
    return git(root, *args).decode("utf-8", "surrogateescape").strip()


def toplevel(start: Path) -> Path:
    try:
        return Path(text(start, "rev-parse", "--show-toplevel"))
    except GitError as exc:
        raise GitError(f"not in a git repository: {start}") from exc


def commit(root: Path, ref: str) -> str | None:
    out = git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False)
    value = out.decode().strip()
    return value or None


def parents(root: Path, ref: str) -> list[str]:
    out = text(root, "rev-list", "--parents", "-n", "1", ref).split()
    return out[1:]


def merge_base(root: Path, a: str, b: str) -> str | None:
    out = git(root, "merge-base", a, b, check=False).decode().strip()
    return out or None


def changes(root: Path, base: str, head: str) -> list[tuple[str, str, str]]:
    """(status letter, path at head, path at base) for each changed file, renames followed."""
    raw = git(
        root,
        "-c",
        "core.quotePath=false",
        "diff",
        "--name-status",
        "-z",
        "-M",
        "--no-ext-diff",
        base,
        head,
        "--",
    ).decode("utf-8", "surrogateescape")
    fields = raw.split("\0")
    rows: list[tuple[str, str, str]] = []
    index = 0
    while index < len(fields) and fields[index]:
        status = fields[index][0]
        if status in "RC":
            old, new = fields[index + 1], fields[index + 2]
            rows.append((status, new, old))
            index += 3
        else:
            path = fields[index + 1]
            rows.append((status, path, path))
            index += 2
    return rows


def tracked(root: Path, rev: str) -> list[str]:
    raw = git(root, "-c", "core.quotePath=false", "ls-tree", "-r", "-z", "--name-only", rev)
    return [p for p in raw.decode("utf-8", "surrogateescape").split("\0") if p]


def blobs(root: Path, specs: Sequence[str]) -> dict[str, bytes | None]:
    """`rev:path` -> content (None when missing), through one `git cat-file --batch`."""
    wanted = [s for s in specs if "\n" not in s]
    found: dict[str, bytes | None] = dict.fromkeys(specs)
    if not wanted:
        return found
    out = git(root, "cat-file", "--batch", input_bytes=("\n".join(wanted) + "\n").encode())
    position = 0
    for spec in wanted:
        end = out.index(b"\n", position)
        header = out[position:end].decode("utf-8", "replace").split()
        position = end + 1
        if len(header) == 3 and header[1] == "blob":
            size = int(header[2])
            found[spec] = out[position : position + size]
            position += size + 1
    return found


def grep_files(root: Path, rev: str, patterns: Sequence[str]) -> list[str]:
    """Paths at `rev` containing one of `patterns` (fixed strings)."""
    if not patterns:
        return []
    args = ["grep", "-l", "-z", "-I", "-F"]
    for pattern in patterns:
        args += ["-e", pattern]
    raw = git(root, *args, rev, "--", check=False).decode("utf-8", "surrogateescape")
    prefix = f"{rev}:"
    return sorted({p[len(prefix) :] if p.startswith(prefix) else p for p in raw.split("\0") if p})
