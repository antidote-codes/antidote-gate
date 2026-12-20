from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import ENFORCE, UNSAFE, commit, git

from antidote_gate import ci, cli, collect


def _merge_checkout(repo: Path) -> tuple[str, str]:
    """A GitHub pull_request checkout: the base moved on, the PR merged into it."""
    git(repo, "switch", "-q", "-c", "feature")
    commit(repo, {"src/shop/store.py": UNSAFE}, "unsafe")
    git(repo, "switch", "-q", "main")
    moved = commit(repo, {"src/shop/new.py": UNSAFE}, "main moves on, with its own debt")
    git(repo, "merge", "-q", "--no-ff", "-m", "synthetic merge", "feature")
    return moved, git(repo, "rev-parse", "HEAD")


def _github(tmp_path: Path, name: str, payload: dict[str, object]) -> dict[str, str]:
    event = tmp_path / "event.json"
    event.write_text(json.dumps(payload))
    return {
        "GITHUB_ACTIONS": "true",
        "GITHUB_EVENT_NAME": name,
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_REPOSITORY": "acme/shop",
    }


FORK = {"pull_request": {"head": {"repo": {"full_name": "someone/shop"}}}}


def test_github_pull_request_compares_the_merge_commit_with_its_first_parent(
    repo: Path, tmp_path: Path
) -> None:
    moved, merge = _merge_checkout(repo)
    context = ci.detect(repo, _github(tmp_path, "pull_request", FORK))
    assert (context.base, context.head, context.repository) == (moved, merge, "acme/shop")
    assert context.fork is True
    body = collect.collect(repo, moved, merge, "acme/shop", "github").body
    assert {f["path"] for f in body["files"]} == {"src/shop/store.py"}  # not main's own file


def test_github_merge_group_reads_the_base_from_the_event(repo: Path, tmp_path: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, {"src/shop/store.py": UNSAFE}, "queued")
    env = _github(tmp_path, "merge_group", {"merge_group": {"base_sha": base}})
    assert ci.detect(repo, env).base == base


def test_github_push_reads_the_previous_commit_from_the_event(repo: Path, tmp_path: Path) -> None:
    before = git(repo, "rev-parse", "HEAD")
    commit(repo, {"src/shop/store.py": UNSAFE}, "pushed")
    env = _github(tmp_path, "push", {"before": before})
    assert ci.detect(repo, env).base == before


def test_gitlab_merged_results_and_branch_pipelines(repo: Path) -> None:
    diff_base = git(repo, "rev-parse", "HEAD")
    moved, merge = _merge_checkout(repo)
    env = {
        "GITLAB_CI": "true",
        "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_MERGE_REQUEST_EVENT_TYPE": "merged_result",
        "CI_MERGE_REQUEST_DIFF_BASE_SHA": diff_base,
        "CI_PROJECT_PATH": "acme/shop",
        "CI_MERGE_REQUEST_SOURCE_PROJECT_ID": "7",
        "CI_MERGE_REQUEST_PROJECT_ID": "7",
    }
    context = ci.detect(repo, env)
    assert (context.base, context.head, context.fork) == (moved, merge, False)
    detached = ci.detect(repo, {**env, "CI_MERGE_REQUEST_EVENT_TYPE": "detached"})
    assert detached.base == diff_base


def test_locally_the_base_is_the_merge_base_with_origin_main(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "switch", "-q", "-c", "feature")
    head = commit(repo, {"src/shop/store.py": UNSAFE}, "unsafe")
    context = ci.detect(repo, {}, ci="local")
    assert (context.base, context.head, context.repository) == (base, head, "acme/shop")


def test_a_base_missing_from_a_shallow_checkout_says_to_fetch_it(repo: Path) -> None:
    with pytest.raises(ci.CIError, match="fetch-depth"):
        ci.detect(repo, {}, base="origin/release")


def test_a_fork_without_a_token_is_an_error_by_default(
    repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _merge_checkout(repo)
    assert cli.run(["-C", str(repo)], _github(tmp_path, "pull_request", FORK)) == 2
    assert "fork gets no secrets" in capsys.readouterr().out


def test_a_fork_without_a_token_is_skipped_if_the_policy_says_so(
    repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo, {".antidote/policy.yml": ENFORCE + "forks: skip\n"}, "policy")
    _merge_checkout(repo)
    assert cli.run(["-C", str(repo)], _github(tmp_path, "pull_request", FORK)) == 0
    assert "SKIPPED" in capsys.readouterr().out
