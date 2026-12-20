"""The request body: the changed files in both versions, the manifests of both sides, the
policy of the base, and what could not be sent (with why)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from antidote_gate import git

POLICY_PATH = ".antidote/policy.yml"
MAX_FILES = 300
MAX_CONTEXT_FILES = 200
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_CHARS = 15_000_000
MAX_MANIFESTS = 20
MAX_MANIFEST_CHARS = 50_000
BINARY_SNIFF = 8000
_REQUIREMENTS = re.compile(r"^requirements([-_.][\w.-]*)?\.(txt|in)$")
_MANIFESTS = frozenset(
    {
        "pyproject.toml",
        "setup.cfg",
        ".python-version",
        "runtime.txt",
        "package.json",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "cargo.toml",
    }
)
# Sent last when there are too many: files no check reads.
_UNLIKELY = (".md", ".rst", ".txt", ".lock", ".svg", ".csv", ".snap", ".map", ".min.js", ".json")


def is_manifest(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name in _MANIFESTS or bool(_REQUIREMENTS.match(name))


def _decode(data: bytes) -> str | None:
    if b"\0" in data[:BINARY_SNIFF]:
        return None
    return data.decode("utf-8", "replace")


@dataclass
class Collected:
    body: dict[str, Any]
    changed: int = 0
    notes: list[str] = field(default_factory=list)


def _manifests(root: Path, rev: str) -> list[dict[str, str]]:
    paths = sorted(
        (p for p in git.tracked(root, rev) if is_manifest(p)),
        key=lambda p: (p.count("/"), p),
    )[:MAX_MANIFESTS]
    contents = git.blobs(root, [f"{rev}:{p}" for p in paths])
    rows = []
    for path in paths:
        data = contents.get(f"{rev}:{path}")
        decoded = _decode(data) if data is not None else None
        if decoded is not None and len(decoded) <= MAX_MANIFEST_CHARS:
            rows.append({"path": path, "content": decoded})
    return rows


def collect(
    root: Path,
    base: str,
    head: str,
    repository: str,
    ci: str,
    *,
    hints: Callable[[], list[str]] | None = None,
) -> Collected:
    """`hints`: called only when a manifest changed, for the texts that make a file worth
    rechecking (the server's prefilter); those files are sent as context."""
    rows = git.changes(root, base, head)
    rows.sort(key=lambda r: (r[1].lower().endswith(_UNLIKELY), r[1]))
    not_sent: list[dict[str, str]] = []
    wanted: list[str] = []
    for status, path, base_path in rows:
        if status != "A":
            wanted.append(f"{base}:{base_path}")
        if status != "D":
            wanted.append(f"{head}:{path}")
    contents = git.blobs(root, wanted)

    files: list[dict[str, Any]] = []
    total = 0
    manifest_changed = False
    for status, path, base_path in rows:
        manifest_changed = manifest_changed or is_manifest(path) or is_manifest(base_path)
        if len(files) >= MAX_FILES:
            not_sent.append({"path": path, "reason": f"more than {MAX_FILES} changed files"})
            continue
        before = contents.get(f"{base}:{base_path}") if status != "A" else None
        after = contents.get(f"{head}:{path}") if status != "D" else None
        if any(d is not None and len(d) > MAX_FILE_BYTES for d in (before, after)):
            not_sent.append({"path": path, "reason": "larger than 2 MB"})
            continue
        base_text = _decode(before) if before is not None else None
        head_text = _decode(after) if after is not None else None
        if (before is not None and base_text is None) or (after is not None and head_text is None):
            continue  # binary
        size = len(base_text or "") + len(head_text or "")
        if total + size > MAX_TOTAL_CHARS:
            not_sent.append({"path": path, "reason": "the change is larger than 15 MB in all"})
            continue
        total += size
        entry: dict[str, Any] = {"path": path, "base": base_text, "head": head_text}
        if base_path != path:
            entry["base_path"] = base_path
        files.append(entry)

    notes: list[str] = []
    changed = len(files)
    if manifest_changed and hints is not None:
        total += _widen(root, head, hints(), files, total, notes)

    policy = git.blobs(root, [f"{base}:{POLICY_PATH}"]).get(f"{base}:{POLICY_PATH}")
    body = {
        "repository": repository,
        "base_sha": base,
        "head_sha": head,
        "ci": ci,
        "policy": _decode(policy) if policy is not None else None,
        "files": files,
        "base_manifests": _manifests(root, base),
        "head_manifests": _manifests(root, head),
        "not_sent": not_sent,
    }
    return Collected(body=body, changed=changed, notes=notes)


def _widen(
    root: Path,
    head: str,
    patterns: list[str],
    files: list[dict[str, Any]],
    total: int,
    notes: list[str],
) -> int:
    """A dependency changed: unchanged files that a check could read are sent as context."""
    sent = {f["path"] for f in files}
    candidates = [p for p in git.grep_files(root, head, patterns) if p not in sent]
    chosen = candidates[:MAX_CONTEXT_FILES]
    contents = git.blobs(root, [f"{head}:{p}" for p in chosen])
    added = 0
    skipped = len(candidates) - len(chosen)
    for path in chosen:
        data = contents.get(f"{head}:{path}")
        decoded = _decode(data) if data is not None and len(data) <= MAX_FILE_BYTES else None
        if decoded is None or total + added + 2 * len(decoded) > MAX_TOTAL_CHARS:
            skipped += 1
            continue
        files.append({"path": path, "base": decoded, "head": decoded, "context": True})
        added += 2 * len(decoded)
    if skipped:
        notes.append(
            f"a dependency manifest changed: {skipped} unchanged file(s) that could be affected "
            "were not rechecked"
        )
    return added
