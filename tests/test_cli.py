from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import ENFORCE, ENV, UNSAFE, Server, answer, commit, git

from antidote_gate import api, cli


def _run(repo: Path, *args: str, **env: str) -> int:
    return cli.run(["-C", str(repo), "--ci", "local", *args], {**ENV, **env})


def test_the_change_is_sent_in_both_versions_with_the_base_policy(
    repo: Path, server: Server, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(repo, "switch", "-q", "-c", "feature")
    commit(
        repo,
        {"src/shop/store.py": UNSAFE, ".antidote/policy.yml": "schema_version: 1\nmode: observe\n"},
        "unsafe, and a policy that would let it through",
    )
    report, sarif, quality = (tmp_path / n for n in ("a.json", "a.sarif", "cq.json"))
    status = _run(repo, "--json", str(report), "--sarif", str(sarif), "--codequality", str(quality))
    assert status == 1
    [body] = server.calls
    assert body["url"] == "https://antidote.test/api/agent/v1/gate"
    assert body["repository"] == "acme/shop"
    assert body["policy"] == ENFORCE  # from the base, not from the change
    files = {f["path"]: f for f in body["files"]}
    assert set(files) == {"src/shop/store.py", ".antidote/policy.yml"}
    assert "FAIL" in capsys.readouterr().out
    assert json.loads(report.read_text())["verdict"] == "FAIL"
    result = json.loads(sarif.read_text())["runs"][0]["results"][0]
    assert (result["ruleId"], result["level"]) == ("py-yaml-unsafe-load", "error")
    assert json.loads(quality.read_text())[0]["severity"] == "blocker"


@pytest.mark.parametrize(
    ("verdict", "mode", "args", "status"),
    [
        ("PASS", "enforce", (), 0),
        ("WARN", "enforce", (), 0),
        ("FAIL", "enforce", (), 1),
        ("ERROR", "enforce", (), 2),
        ("FAIL", "observe", (), 0),
        ("FAIL", "enforce", ("--report-only",), 0),
    ],
)
def test_the_verdict_decides_the_exit_status(
    repo: Path, server: Server, verdict: str, mode: str, args: tuple[str, ...], status: int
) -> None:
    git(repo, "switch", "-q", "-c", "feature")
    commit(repo, {"src/shop/store.py": UNSAFE}, "unsafe")
    server.reply = lambda body: answer(verdict, mode)
    assert _run(repo, *args) == status


def test_a_dependency_change_sends_the_files_a_rule_depends_on(repo: Path, server: Server) -> None:
    git(repo, "switch", "-q", "-c", "feature")
    commit(repo, {"requirements.txt": "requests==2.32.0\n"}, "bump")
    server.reply = lambda body: answer("PASS")
    assert _run(repo) == 0
    files = {f["path"]: f for f in server.calls[0]["files"]}
    assert files["src/shop/other.py"]["context"] is True


def test_without_a_token_nothing_is_sent(
    repo: Path, server: Server, capsys: pytest.CaptureFixture[str]
) -> None:
    git(repo, "switch", "-q", "-c", "feature")
    commit(repo, {"src/shop/store.py": UNSAFE}, "unsafe")
    assert _run(repo, ANTIDOTE_TOKEN="") == 2
    assert "ANTIDOTE_TOKEN is not set" in capsys.readouterr().out
    assert server.calls == []


def test_a_refusal_is_an_error_verdict_with_the_server_reason(
    repo: Path, server: Server, capsys: pytest.CaptureFixture[str]
) -> None:
    git(repo, "switch", "-q", "-c", "feature")
    commit(repo, {"src/shop/store.py": UNSAFE}, "unsafe")
    server.status = 403
    assert _run(repo) == 2
    assert "token is for acme/other" in capsys.readouterr().out


def test_only_https_is_accepted(repo: Path, server: Server) -> None:
    git(repo, "switch", "-q", "-c", "feature")
    commit(repo, {"src/shop/store.py": UNSAFE}, "unsafe")
    assert _run(repo, ANTIDOTE_URL="http://antidote.test") == 2
    assert server.calls == []


def test_the_default_address_is_antidotes_app() -> None:
    assert api.DEFAULT_URL == "https://app.antidote.codes"


def test_from_json_applies_a_verdict_written_earlier(
    repo: Path, server: Server, tmp_path: Path
) -> None:
    git(repo, "switch", "-q", "-c", "feature")
    commit(repo, {"src/shop/store.py": UNSAFE}, "unsafe")
    report = tmp_path / "answer.json"
    assert _run(repo, "--report-only", "--json", str(report)) == 0
    assert cli.run(["--from-json", str(report)], {}) == 1
