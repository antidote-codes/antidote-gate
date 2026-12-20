"""`antidote-gate`: may this change be merged? Asked of Antidote from the CI.

    antidote-gate [--base REF] [--ci auto|github|gitlab|local] [--json FILE] [--sarif FILE]
                  [--codequality FILE] [--report-only]

The token comes from `ANTIDOTE_TOKEN` (a CI token, scope `agent:gate`), the address from
`ANTIDOTE_URL` (default https://app.antidote.codes). The verdict decides the exit status:

    PASS, WARN  0       FAIL  1       ERROR  2

In `observe` mode (the policy's default) the status is always 0: the report says what would
have blocked. `--report-only` does the same whatever the policy, for a job that only publishes
the reports (a second job then applies the verdict from the JSON with `--from-json`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from antidote_gate import __version__, api, ci, collect, git, render

EXIT = {"PASS": 0, "WARN": 0, "FAIL": 1, "ERROR": 2}
_TOP_LEVEL = re.compile(r"^(mode|forks)\s*:\s*['\"]?(\w+)", re.MULTILINE)


def _policy_settings(text: str | None) -> dict[str, str]:
    """The two settings the client needs before (or without) the server: top-level lines."""
    found = {"mode": "observe", "forks": "error"}
    for key, value in _TOP_LEVEL.findall(text or ""):
        found[key] = value
    return found


def _error_answer(message: str, mode: str, context: ci.Context | None = None) -> dict[str, Any]:
    return {
        "verdict": "ERROR",
        "exit_code": 0 if mode == "observe" else 2,
        "mode": mode,
        "summary": f"ERROR{' (observe mode)' if mode == 'observe' else ''}: {message}",
        "findings": [],
        "coverage": {"complete": False, "not_checked": []},
        "versions": {},
        "notes": [],
        "repository": context.repository if context else "",
        "base_sha": context.base if context else "",
        "head_sha": context.head if context else "",
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="antidote-gate",
        description="Check a change against Antidote's Engineering Signals and the project's "
        "policy (.antidote/policy.yml on the base): PASS, WARN, FAIL or ERROR.",
    )
    parser.add_argument("--base", help="compare with the merge base of this ref")
    parser.add_argument("--ci", choices=("auto", "github", "gitlab", "local"), default="auto")
    parser.add_argument("--repository", help="owner/name (default: from the CI or origin)")
    parser.add_argument("--json", dest="json_path", help="write the whole answer here")
    parser.add_argument("--sarif", help="write SARIF 2.1.0 here")
    parser.add_argument("--codequality", help="write a GitLab Code Quality report here")
    parser.add_argument("--report-only", action="store_true", help="exit 0 whatever the verdict")
    parser.add_argument(
        "--from-json", help="apply the verdict of a JSON answer written earlier; no request"
    )
    parser.add_argument("-C", dest="directory", default=".", help="run in this directory")
    parser.add_argument("--version", action="version", version=f"antidote-gate {__version__}")
    return parser


def _write(path: str | None, payload: Any) -> None:
    if path:
        Path(path).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def _emit(
    answer: dict[str, Any], options: argparse.Namespace, env: Mapping[str, str], notes: list[str]
) -> int:
    _write(options.json_path, {**answer, "client_notes": notes})
    _write(options.sarif, render.sarif(answer))
    _write(options.codequality, render.code_quality(answer))
    if env.get("GITHUB_ACTIONS") == "true":
        annotations = render.github_annotations(answer)
        if annotations:
            print(annotations)
        summary = env.get("GITHUB_STEP_SUMMARY")
        if summary:
            try:
                with open(summary, "a", encoding="utf-8") as handle:
                    handle.write(render.markdown(answer, notes))
            except OSError:
                pass
    print(render.text(answer, notes))
    if options.report_only:
        return 0
    if answer.get("mode") == "observe":
        return 0
    return EXIT.get(str(answer.get("verdict")), 2)


def run(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    options = _parser().parse_args(argv)
    env = os.environ if env is None else env
    if options.from_json:
        try:
            answer = json.loads(Path(options.from_json).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"antidote-gate: cannot read {options.from_json}: {exc}", file=sys.stderr)
            return 2
        print(render.text(answer, answer.get("client_notes", [])))
        return 0 if answer.get("mode") == "observe" else EXIT.get(str(answer.get("verdict")), 2)

    context: ci.Context | None = None
    settings = _policy_settings(None)
    notes: list[str] = []
    try:
        root = git.toplevel(Path(options.directory).resolve())
        context = ci.detect(
            root, env, ci=options.ci, base=options.base, repository=options.repository
        )
        policy = git.blobs(root, [f"{context.base}:{collect.POLICY_PATH}"])
        raw = policy.get(f"{context.base}:{collect.POLICY_PATH}")
        settings = _policy_settings(raw.decode("utf-8", "replace") if raw else None)
        token = env.get("ANTIDOTE_TOKEN", "").strip()
        url = env.get("ANTIDOTE_URL", "").strip() or api.DEFAULT_URL
        if not token:
            if context.fork and settings["forks"] == "skip":
                print(
                    "antidote-gate: SKIPPED: a pull request from a fork has no ANTIDOTE_TOKEN "
                    "and the policy says `forks: skip`. A maintainer can run the gate on a "
                    "branch of this repository."
                )
                return 0
            why = (
                "a pull request from a fork gets no secrets: a maintainer can push it to a "
                "branch of this repository, or set `forks: skip` in the policy"
                if context.fork
                else "ANTIDOTE_TOKEN is not set (a CI token, scope agent:gate)"
            )
            return _emit(_error_answer(why, settings["mode"], context), options, env, notes)
        collected = collect.collect(
            root,
            context.base,
            context.head,
            context.repository,
            context.ci,
            hints=lambda: api.hints(url, token),
        )
        notes = collected.notes
        answer = api.gate(url, token, collected.body)
    except (git.GitError, ci.CIError, api.ApiError) as exc:
        return _emit(_error_answer(str(exc), settings["mode"], context), options, env, notes)
    return _emit(answer, options, env, notes)


def main() -> int:
    return run()
