"""Which commits to compare, read from the CI platform: each one checks out something different.

- GitHub `pull_request`: the checkout is a synthetic merge commit of the pull request into its
  base; its first parent is the base it was merged into. `merge_group`: the event names the
  base. `push`: the commit before the push.
- GitLab merge request pipelines: the source branch, compared with the merge request's diff
  base; merged results pipelines: a merge commit, compared with its first parent (the target).
- Anywhere else (`local`): the merge base of `--base` (default `origin/main`) and `HEAD`.

`--base` always wins: the merge base of that ref and `HEAD`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from antidote_gate import git

_REMOTE = re.compile(r"[:/]([^/:]+/[^/]+?)(?:\.git)?/?$")


class CIError(RuntimeError):
    pass


@dataclass
class Context:
    ci: str
    repository: str
    base: str
    head: str
    event: str
    fork: bool = False


def platform(env: Mapping[str, str]) -> str:
    if env.get("GITHUB_ACTIONS") == "true":
        return "github"
    if env.get("GITLAB_CI") == "true":
        return "gitlab"
    return "local"


def _resolve(root: Path, ref: str, hint: str) -> str:
    sha = git.commit(root, ref)
    if sha is None:
        raise CIError(f"the base commit {ref} is not in this checkout ({hint})")
    return sha


def _event(env: Mapping[str, str]) -> dict[str, Any]:
    path = env.get("GITHUB_EVENT_PATH", "")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _repository_from_remote(root: Path) -> str:
    out = git.git(root, "remote", "get-url", "origin", check=False).decode().strip()
    match = _REMOTE.search(out)
    return match.group(1) if match else root.name


def _first_parent_if_merge(root: Path, head: str) -> str | None:
    parents = git.parents(root, head)
    return parents[0] if len(parents) == 2 else None


def detect(
    root: Path,
    env: Mapping[str, str],
    *,
    ci: str = "auto",
    base: str | None = None,
    repository: str | None = None,
) -> Context:
    kind = platform(env) if ci == "auto" else ci
    head = _resolve(root, "HEAD", "nothing is checked out")
    fetch = "fetch the base first, e.g. actions/checkout with fetch-depth: 0, GIT_DEPTH: 0"
    if base:
        target = _resolve(root, base, fetch)
        found = git.merge_base(root, target, head)
        if found is None:
            raise CIError(f"no merge base between {base} and HEAD ({fetch})")
        name = repository or _default_repository(root, env, kind)
        return Context(kind, name, found, head, "explicit")
    if kind == "github":
        return _github(root, env, head, repository, fetch)
    if kind == "gitlab":
        return _gitlab(root, env, head, repository, fetch)
    target = _resolve(root, "origin/main", "pass --base <ref>")
    found = git.merge_base(root, target, head)
    if found is None:
        raise CIError("no merge base between origin/main and HEAD: pass --base <ref>")
    return Context("local", repository or _repository_from_remote(root), found, head, "local")


def _default_repository(root: Path, env: Mapping[str, str], kind: str) -> str:
    if kind == "github" and env.get("GITHUB_REPOSITORY"):
        return env["GITHUB_REPOSITORY"]
    if kind == "gitlab" and env.get("CI_PROJECT_PATH"):
        return env["CI_PROJECT_PATH"]
    return _repository_from_remote(root)


def _github(
    root: Path, env: Mapping[str, str], head: str, repository: str | None, fetch: str
) -> Context:
    event_name = env.get("GITHUB_EVENT_NAME", "")
    payload = _event(env)
    name = repository or env.get("GITHUB_REPOSITORY") or _repository_from_remote(root)
    if event_name in ("pull_request", "pull_request_target"):
        pull = payload.get("pull_request") or {}
        head_repo = ((pull.get("head") or {}).get("repo") or {}).get("full_name", "")
        fork = bool(head_repo) and head_repo.casefold() != name.casefold()
        merged_into = _first_parent_if_merge(root, head)
        if merged_into is not None:
            return Context("github", name, merged_into, head, event_name, fork)
        base_sha = (pull.get("base") or {}).get("sha", "")
        if not base_sha:
            raise CIError("the pull_request event names no base commit")
        target = _resolve(root, base_sha, fetch)
        found = git.merge_base(root, target, head) or target
        return Context("github", name, found, head, event_name, fork)
    if event_name == "merge_group":
        base_sha = (payload.get("merge_group") or {}).get("base_sha", "")
        if not base_sha:
            raise CIError("the merge_group event names no base commit")
        return Context("github", name, _resolve(root, base_sha, fetch), head, event_name)
    if event_name == "push":
        before = str(payload.get("before") or "")
        if before and before != git.ZERO_SHA:
            return Context("github", name, _resolve(root, before, fetch), head, event_name)
        parents = git.parents(root, head)
        if not parents:
            raise CIError("a first commit has nothing to compare with: pass --base")
        return Context("github", name, parents[0], head, event_name)
    raise CIError(f"GitHub event {event_name or '?'} is not one the gate knows: pass --base <ref>")


def _gitlab(
    root: Path, env: Mapping[str, str], head: str, repository: str | None, fetch: str
) -> Context:
    name = repository or env.get("CI_PROJECT_PATH") or _repository_from_remote(root)
    source = env.get("CI_PIPELINE_SOURCE", "")
    if source == "merge_request_event" or env.get("CI_MERGE_REQUEST_IID"):
        fork = bool(env.get("CI_MERGE_REQUEST_SOURCE_PROJECT_ID")) and env.get(
            "CI_MERGE_REQUEST_SOURCE_PROJECT_ID"
        ) != env.get("CI_MERGE_REQUEST_PROJECT_ID")
        kind = env.get("CI_MERGE_REQUEST_EVENT_TYPE", "")
        if kind == "merged_result":
            merged_into = _first_parent_if_merge(root, head)
            if merged_into is not None:
                return Context("gitlab", name, merged_into, head, kind, fork)
        diff_base = env.get("CI_MERGE_REQUEST_DIFF_BASE_SHA", "")
        if not diff_base:
            raise CIError("the merge request pipeline names no diff base")
        return Context(
            "gitlab", name, _resolve(root, diff_base, fetch), head, kind or "detached", fork
        )
    before = env.get("CI_COMMIT_BEFORE_SHA", "")
    if before and before != git.ZERO_SHA:
        return Context("gitlab", name, _resolve(root, before, fetch), head, source or "push")
    raise CIError("not a merge request pipeline: pass --base <ref>")
