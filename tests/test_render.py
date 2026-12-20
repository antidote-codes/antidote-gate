from __future__ import annotations

from conftest import answer, finding

from antidote_gate import render


def test_github_annotations_escape_their_properties() -> None:
    line = render.github_annotations(answer(findings=[finding(path="src/a,b.py")]))
    assert line.startswith("::error file=src/a%2Cb.py,line=4,")


def test_the_step_summary_links_the_signal() -> None:
    text = render.markdown(answer(), [])
    assert "[YAML loaded unsafely](https://app.antidote.codes/signals/s)" in text


def test_sarif_marks_new_findings_and_code_quality_their_severity() -> None:
    result = render.sarif(answer())["runs"][0]["results"][0]
    assert (result["level"], result["baselineState"]) == ("error", "new")
    assert render.code_quality(answer())[0]["severity"] == "blocker"


def test_debt_already_there_is_reported_not_blocking() -> None:
    debt = answer("PASS", findings=[finding(change="unchanged", blocking=False)])
    assert render.sarif(debt)["runs"][0]["results"][0]["baselineState"] == "unchanged"
    assert "::error" not in render.github_annotations(debt)
