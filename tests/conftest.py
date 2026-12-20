from __future__ import annotations

import gzip
import io
import json
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

import pytest

CLEAN = "import json\n\ndef load(blob):\n    return json.loads(blob)\n"
UNSAFE = "import yaml\n\ndef load(blob):\n    return yaml.load(blob, Loader=yaml.FullLoader)\n"
ENFORCE = "schema_version: 1\nmode: enforce\n"


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(root: Path, files: dict[str, str | None], message: str) -> str:
    for path, content in files.items():
        target = root / path
        if content is None:
            target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", message)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "shop"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "dev@example.com")
    git(root, "config", "user.name", "Dev")
    git(root, "config", "commit.gpgsign", "false")
    git(root, "remote", "add", "origin", "git@github.com:acme/shop.git")
    commit(
        root,
        {
            "src/shop/store.py": CLEAN,
            "src/shop/other.py": "import requests\n\nx = 1\n",
            "README.md": "# shop\n",
            ".antidote/policy.yml": ENFORCE,
            "requirements.txt": "requests==2.31.0\n",
        },
        "base",
    )
    git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
    return root


def finding(**extra: Any) -> dict[str, Any]:
    return {
        "fingerprint": "f" * 24,
        "spec_id": "py-yaml-unsafe-load",
        "title": "YAML loaded unsafely",
        "severity": "critical",
        "category": "security",
        "status": "applicable",
        "change": "new",
        "path": "src/shop/store.py",
        "line": 4,
        "end_line": 4,
        "reasons": ["Loader=FullLoader"],
        "remediation": "use yaml.safe_load",
        "signals": [{"id": "s", "url": "https://app.antidote.codes/signals/s"}],
        "blocking": True,
        **extra,
    }


def answer(verdict: str = "FAIL", mode: str = "enforce", **extra: Any) -> dict[str, Any]:
    return {
        "verdict": verdict,
        "mode": mode,
        "summary": f"{verdict}: test",
        "findings": [finding()] if verdict == "FAIL" else [],
        "versions": {"rules": "r", "detector": "d", "policy": "p"},
        **extra,
    }


class Server:
    """Stands in for Antidote: records what the client sends, answers what a test says."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.status = 200
        self.reply: Callable[[dict[str, Any]], dict[str, Any]] = lambda body: answer()
        self.hints: dict[str, list[str]] = {"py-requests": ["requests"]}

    def __call__(self, request: urllib.request.Request, timeout: float = 0) -> Any:
        headers = {k.lower(): v for k, v in request.header_items()}
        assert headers["authorization"] == "Bearer atd_test_token"
        if self.status >= 400:
            raise urllib.error.HTTPError(
                request.full_url,
                self.status,
                "",
                {},  # type: ignore[arg-type]
                io.BytesIO(json.dumps({"detail": "token is for acme/other"}).encode()),
            )
        if request.full_url.endswith("/gate/hints"):
            return io.BytesIO(json.dumps({"hints": self.hints}).encode())
        assert headers["content-encoding"] == "gzip"
        assert isinstance(request.data, bytes)
        body = json.loads(gzip.decompress(request.data))
        self.calls.append({"url": request.full_url, **body})
        return io.BytesIO(json.dumps(self.reply(body)).encode())


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Server:
    fake = Server()
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    return fake


ENV = {"ANTIDOTE_TOKEN": "atd_test_token", "ANTIDOTE_URL": "https://antidote.test"}
