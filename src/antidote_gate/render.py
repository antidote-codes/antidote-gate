"""The verdict for people and tools: a summary, GitHub annotations and step summary, SARIF 2.1.0
(GitHub code scanning, GitLab Ultimate), GitLab Code Quality."""

from __future__ import annotations

from typing import Any

from antidote_gate import __version__

SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
CODE_QUALITY = {"critical": "critical", "high": "major", "medium": "minor", "low": "info"}
BASELINE = {"new": "new", "worsened": "updated", "unchanged": "unchanged"}
ICON = {"PASS": "✅", "WARN": "⚠️", "FAIL": "❌", "ERROR": "⛔"}


def _open(answer: dict[str, Any]) -> list[dict[str, Any]]:
    """The findings the candidate still has (not the resolved ones)."""
    return [f for f in answer.get("findings", []) if f.get("change") != "resolved"]


def _tag(finding: dict[str, Any]) -> str:
    if finding.get("blocking"):
        return "blocking"
    if finding.get("would_block"):
        return "would block"
    if finding.get("exception"):
        return "exception"
    return "likely" if finding.get("status") == "applicable" else "to verify"


def text(answer: dict[str, Any], notes: list[str]) -> str:
    rows = [f"antidote-gate: {answer.get('summary', answer.get('verdict', '?'))}"]
    for finding in _open(answer):
        if finding["change"] == "unchanged":
            continue
        rows.append("")
        rows.append(
            f"{finding['path']}:{finding['line']}  [{finding['severity']}, {_tag(finding)}, "
            f"{finding['change']}] {finding['title']}  ({finding['spec_id']})"
        )
        if finding.get("excerpt"):
            rows.append(f"    {finding['excerpt'].splitlines()[0]}")
        for reason in finding.get("reasons", [])[:2]:
            rows.append(f"    - {reason}")
        if finding.get("remediation"):
            rows.append(f"    change: {finding['remediation']}")
        if finding.get("exception"):
            e = finding["exception"]
            rows.append(f"    exception: {e['owner']}, until {e['expires']}: {e['reason']}")
        for signal in finding.get("signals", [])[:2]:
            rows.append(f"    signal: {signal.get('url') or signal.get('id')}")
    for gap in answer.get("coverage", {}).get("not_checked", []):
        rows.append(f"not checked: {gap['path']} ({gap['reason']})")
    for expired in answer.get("expired_exceptions", []):
        rows.append(
            f"expired exception: {expired.get('spec') or expired.get('fingerprint')} "
            f"({expired['owner']}, {expired['expired']})"
        )
    for note in [*answer.get("notes", []), *notes]:
        rows.append(f"note: {note}")
    versions = answer.get("versions", {})
    if versions:
        rows.append(
            f"rules {versions.get('rules')}, detector {versions.get('detector')}, "
            f"policy {versions.get('policy')}; base {answer.get('base_sha', '')[:12]}, "
            f"candidate {answer.get('head_sha', '')[:12]}"
        )
    return "\n".join(rows)


def _escape(value: str, *, prop: bool = False) -> str:
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        value = value.replace(":", "%3A").replace(",", "%2C")
    return value


def github_annotations(answer: dict[str, Any]) -> str:
    rows = []
    for finding in _open(answer):
        if finding["change"] == "unchanged":
            continue
        level = (
            "error"
            if finding.get("blocking")
            else ("warning" if finding["status"] == "applicable" else "notice")
        )
        message = " ".join(
            [*finding.get("reasons", [])[:2], f"Change: {finding.get('remediation', '')}"]
        ).strip()
        title = f"Antidote ({finding['severity']}, {_tag(finding)}): {finding['title']}"
        rows.append(
            f"::{level} file={_escape(finding['path'], prop=True)},line={finding['line']},"
            f"endLine={finding['end_line']},title={_escape(title, prop=True)}::{_escape(message)}"
        )
    return "\n".join(rows)


def markdown(answer: dict[str, Any], notes: list[str]) -> str:
    verdict = answer.get("verdict", "ERROR")
    rows = [f"### {ICON.get(verdict, '')} Antidote gate: {answer.get('summary', verdict)}", ""]
    introduced = [f for f in _open(answer) if f["change"] != "unchanged"]
    if introduced:
        rows += ["| | Finding | Where | Severity | Change |", "|---|---|---|---|---|"]
        for f in introduced:
            link = next((s.get("url") for s in f.get("signals", []) if s.get("url")), "")
            title = f"[{f['title']}]({link})" if link else f["title"]
            rows.append(
                f"| {_tag(f)} | {title} `{f['spec_id']}` | `{f['path']}:{f['line']}` | "
                f"{f['severity']} | {f['change']} |"
            )
        rows.append("")
    gaps = answer.get("coverage", {}).get("not_checked", [])
    if gaps:
        rows.append("**Not checked:** " + ", ".join(f"`{g['path']}` ({g['reason']})" for g in gaps))
        rows.append("")
    for note in [*answer.get("notes", []), *notes]:
        rows.append(f"- {note}")
    versions = answer.get("versions", {})
    rows.append(
        f"<sub>rules {versions.get('rules', '?')} · detector {versions.get('detector', '?')} · "
        f"policy {versions.get('policy', '?')} · antidote-gate {__version__}</sub>"
    )
    return "\n".join(rows) + "\n"


def sarif(answer: dict[str, Any]) -> dict[str, Any]:
    findings = _open(answer)
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rules.setdefault(
            f["spec_id"],
            {
                "id": f["spec_id"],
                "name": f["spec_id"],
                "shortDescription": {"text": f["title"]},
                "help": {"text": f.get("remediation", "")},
                "properties": {
                    "tags": [f["category"]],
                    "security-severity": SECURITY_SEVERITY.get(f["severity"], "5.0"),
                    "precision": "high" if f["status"] == "applicable" else "medium",
                },
                **(
                    {"helpUri": f["signals"][0]["url"]}
                    if f.get("signals") and f["signals"][0].get("url")
                    else {}
                ),
            },
        )
        level = (
            "error" if f.get("blocking") else ("warning" if f["status"] == "applicable" else "note")
        )
        results.append(
            {
                "ruleId": f["spec_id"],
                "level": level,
                "message": {
                    "text": " ".join([f["title"] + ".", *f.get("reasons", [])[:2]]).strip()
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["path"]},
                            "region": {"startLine": f["line"], "endLine": f["end_line"]},
                        }
                    }
                ],
                "partialFingerprints": {"antidoteFinding/v1": f["fingerprint"]},
                "baselineState": BASELINE.get(f["change"], "new"),
                **(
                    {
                        "suppressions": [
                            {"kind": "external", "justification": f["exception"]["reason"]}
                        ]
                    }
                    if f.get("exception")
                    else {}
                ),
            }
        )
    versions = answer.get("versions", {})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Antidote",
                        "informationUri": "https://antidote.codes",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "rules": list(rules.values()),
                        "properties": {
                            "detector": versions.get("detector"),
                            "rules": versions.get("rules"),
                        },
                    }
                },
                "automationDetails": {"id": "antidote/gate/"},
                "results": results,
            }
        ],
    }


def code_quality(answer: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "description": f"{f['title']} ({_tag(f)}, {f['change']})",
            "check_name": f["spec_id"],
            "fingerprint": f["fingerprint"],
            "severity": "blocker"
            if f.get("blocking")
            else CODE_QUALITY.get(f["severity"], "minor"),
            "location": {"path": f["path"], "lines": {"begin": f["line"]}},
        }
        for f in _open(answer)
    ]
