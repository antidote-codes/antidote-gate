"""The gate's HTTP calls: gzip JSON, a bearer CI token, a few retries on transient failures."""

from __future__ import annotations

import gzip
import json
import time
import urllib.error
import urllib.request
from typing import Any

from antidote_gate import __version__

DEFAULT_URL = "https://app.antidote.codes"
TIMEOUT_SECONDS = 180
RETRIES = 2
TRANSIENT = frozenset({502, 503, 504})


class ApiError(RuntimeError):
    pass


def _request(
    url: str, token: str, *, body: bytes | None = None, opener: Any = None
) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": f"antidote-gate/{__version__}",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
        headers["Content-Encoding"] = "gzip"
    if not url.startswith(("https://", "http://localhost", "http://127.0.0.1")):
        raise ApiError(f"refusing {url.split('/', maxsplit=1)[0]}//: ANTIDOTE_URL must be https")
    request = urllib.request.Request(  # noqa: S310 (https only, checked above)
        url, data=body, headers=headers, method="POST" if body is not None else "GET"
    )
    open_url = opener or urllib.request.urlopen
    last = ""
    for attempt in range(RETRIES + 1):
        try:
            with open_url(request, timeout=TIMEOUT_SECONDS) as response:
                data = json.loads(response.read().decode("utf-8"))
                if not isinstance(data, dict):
                    raise ApiError("the answer is not a JSON object")
                return data
        except urllib.error.HTTPError as exc:
            detail = _detail(exc)
            if exc.code in TRANSIENT and attempt < RETRIES:
                last = f"HTTP {exc.code}"
                time.sleep(2 * (attempt + 1))
                continue
            if exc.code == 401:
                raise ApiError("the token was refused (invalid, expired or revoked)") from exc
            if exc.code == 403:
                raise ApiError(f"refused: {detail}") from exc
            if exc.code == 404:
                raise ApiError(f"no gate at {url} (is the address right?)") from exc
            if exc.code == 429:
                raise ApiError("the token's gate quota is used up for now") from exc
            raise ApiError(f"HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last = str(getattr(exc, "reason", exc))
            if attempt < RETRIES:
                time.sleep(2 * (attempt + 1))
                continue
        except ValueError as exc:
            raise ApiError("the answer is not JSON") from exc
    raise ApiError(f"Antidote could not be reached: {last}")


def _detail(exc: urllib.error.HTTPError) -> str:
    try:
        data = json.loads(exc.read().decode("utf-8"))
        return str(data.get("detail", ""))[:500] if isinstance(data, dict) else ""
    except (ValueError, OSError):
        return ""


def gate(base_url: str, token: str, body: dict[str, Any], *, opener: Any = None) -> dict[str, Any]:
    raw = gzip.compress(json.dumps(body).encode("utf-8"))
    return _request(f"{base_url.rstrip('/')}/api/agent/v1/gate", token, body=raw, opener=opener)


def hints(base_url: str, token: str, *, opener: Any = None) -> list[str]:
    answer = _request(f"{base_url.rstrip('/')}/api/agent/v1/gate/hints", token, opener=opener)
    found = answer.get("hints") or {}
    return sorted({h for values in found.values() for h in values if len(h) >= 3})
