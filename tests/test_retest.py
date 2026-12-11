"""Baseline diff and composite test cases."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from api_spec_sleuth.cli import main
from api_spec_sleuth.retest import composite_test_cases, diff_findings, finding_key
from api_spec_sleuth.rules import Finding, audit
from api_spec_sleuth.spec import build_document

FIXTURES = Path(__file__).parent / "fixtures"


def _finding(rule_id="MASS-ASSIGNMENT", severity="high", operation="POST /x",
             location="paths./x.post", title="Writable fields", evidence=None):
    return Finding(
        rule_id=rule_id, severity=severity, owasp="API3:2023",
        title=title, what="w", why="y", remediation="r", test_action="t",
        location=location, operation=operation, evidence=evidence or ["role ($.role)"],
    )


def _composite_spec(auth_present=True):
    post = {
        "operationId": "updateAccount",
        "parameters": [
            {"name": "accountId", "in": "path", "required": True,
             "schema": {"type": "string"}}
        ],
        "requestBody": {"content": {"application/json": {"schema": {
            "type": "object",
            "properties": {
                "role": {"type": "string"},
                "fromAccountId": {"type": "string"},
            },
        }}}},
        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
    }
    if not auth_present:
        post["security"] = []
    return {
        "openapi": "3.0.0",
        "info": {"title": "Composite API", "version": "1"},
        "servers": [{"url": "https://api.example.invalid"}],
        "security": [{"BearerAuth": []}],
        "components": {"securitySchemes": {
            "BearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {"/accounts/{accountId}": {"post": post}},
    }


def _clean_spec():
    return {
        "openapi": "3.0.0",
        "info": {"title": "Clean API", "version": "1"},
        "servers": [{"url": "https://api.example.invalid"}],
        "security": [{"BearerAuth": []}],
        "components": {"securitySchemes": {
            "BearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {"/ping": {"get": {
            "operationId": "ping",
            "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
        }}},
    }


def _write_spec(tmp_path, name, spec):
    path = tmp_path / name
    path.write_text(json.dumps(spec), encoding="utf-8")
    return str(path)


# --- finding keys and diff ----------------------------------------------------

def test_finding_key_ignores_evidence_changes():
    first = _finding(evidence=["role ($.role)"])
    second = _finding(evidence=["role ($.role)", "isAdmin ($.isAdmin)"])
    assert finding_key(first) == finding_key(second)


def test_diff_splits_new_still_open_and_fixed():
    baseline = [
        _finding(rule_id="AUTH-EMPTY-OVERRIDE", severity="high",
                 location="paths./x.post.security", title="opts out"),
        _finding(rule_id="SERVER-HTTP", severity="high", operation="",
                 location="servers[0].url", title="plain http"),
    ]
    current = [
        _finding(rule_id="AUTH-EMPTY-OVERRIDE", severity="high",
                 location="paths./x.post.security", title="opts out",
                 evidence=["changed evidence"]),
        _finding(rule_id="BODY-OBJECT-ID", severity="medium", title="body ids"),
    ]
    diff = diff_findings(current, baseline)
    assert [f.rule_id for f in diff.new] == ["BODY-OBJECT-ID"]
    assert [f.rule_id for f in diff.still_open] == ["AUTH-EMPTY-OVERRIDE"]
    assert [f.rule_id for f in diff.fixed] == ["SERVER-HTTP"]


def test_diff_matches_duplicates_one_to_one():
    baseline = [_finding(), _finding()]
    current = [_finding()]
    diff = diff_findings(current, baseline)
    assert diff.new == []
    assert len(diff.still_open) == 1
    assert len(diff.fixed) == 1


# --- composite test cases -------------------------------------------------------

def test_composite_case_bumps_severity_and_nests_leads():
    findings = audit(build_document(_composite_spec(auth_present=False)))
    rules = {f.rule_id for f in findings}
    assert {"AUTH-EMPTY-OVERRIDE", "MASS-ASSIGNMENT", "BODY-OBJECT-ID",
            "PARAM-OBJECT-ID"} <= rules
    cases = composite_test_cases(findings)
    assert len(cases) == 1
    case = cases[0]
    assert case.operation == "POST /accounts/{accountId}"
    assert case.base_severity == "high"
    assert case.severity == "critical"
    assert case.bumped is True
    assert "bumped from high to critical" in case.reason
    assert {f.rule_id for f in case.findings} == {
        "AUTH-EMPTY-OVERRIDE", "MASS-ASSIGNMENT", "BODY-OBJECT-ID", "PARAM-OBJECT-ID"}
    assert "no credentials" in case.combined_test
    assert "second test account" in case.combined_test
    assert "sensitive field" in case.combined_test


def test_no_composite_without_authentication_gap():
    findings = audit(build_document(_composite_spec(auth_present=True)))
    assert composite_test_cases(findings) == []


def test_no_composite_with_only_two_leads():
    findings = [
        _finding(rule_id="AUTH-EMPTY-OVERRIDE", severity="high"),
        _finding(rule_id="MASS-ASSIGNMENT", severity="high"),
    ]
    assert composite_test_cases(findings) == []


def test_composite_bump_is_capped_at_critical():
    findings = [
        _finding(rule_id="AUTH-MISSING", severity="critical"),
        _finding(rule_id="MASS-ASSIGNMENT", severity="high"),
        _finding(rule_id="PARAM-OBJECT-ID", severity="medium"),
    ]
    cases = composite_test_cases(findings)
    assert len(cases) == 1
    assert cases[0].severity == "critical"
    assert cases[0].bumped is False
    assert "already critical" in cases[0].reason


def test_composite_ignores_global_findings_without_operation():
    findings = [
        _finding(rule_id="AUTH-MISSING", severity="high", operation=""),
        _finding(rule_id="MASS-ASSIGNMENT", severity="high", operation=""),
        _finding(rule_id="PARAM-OBJECT-ID", severity="medium", operation=""),
    ]
    assert composite_test_cases(findings) == []


# --- CLI: composites --------------------------------------------------------------

def test_cli_text_shows_priority_test_case(capsys, tmp_path):
    spec_path = _write_spec(tmp_path, "composite.json", _composite_spec(False))
    code = main([spec_path])
    out = capsys.readouterr().out
    assert code == 1
    assert "Priority test cases (combined leads on one operation):" in out
    assert "[CRITICAL] COMPOSITE-TEST-CASE - POST /accounts/{accountId}" in out
    assert "AUTH-EMPTY-OVERRIDE" in out


def test_cli_json_includes_test_cases(capsys, tmp_path):
    spec_path = _write_spec(tmp_path, "composite.json", _composite_spec(False))
    code = main([spec_path, "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert len(payload["test_cases"]) == 1
    case = payload["test_cases"][0]
    assert case["rule_id"] == "COMPOSITE-TEST-CASE"
    assert case["severity"] == "critical"
    nested = {f["rule_id"] for f in case["findings"]}
    assert "MASS-ASSIGNMENT" in nested


def test_cli_markdown_shows_priority_test_case(capsys, tmp_path):
    spec_path = _write_spec(tmp_path, "composite.json", _composite_spec(False))
    out_file = tmp_path / "checklist.md"
    code = main([spec_path, "--format", "markdown", "-o", str(out_file)])
    assert code == 1
    text = out_file.read_text(encoding="utf-8")
    assert "## Priority test cases" in text
    assert "COMPOSITE-TEST-CASE" in text


# --- CLI: baseline retest -----------------------------------------------------------

def test_baseline_spec_reports_only_new_findings(capsys, tmp_path):
    old_path = _write_spec(tmp_path, "old.json", _composite_spec(auth_present=False))
    new_path = _write_spec(tmp_path, "new.json", _clean_spec())
    code = main([new_path, "--baseline", old_path, "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["findings"] == []
    baseline = payload["baseline"]
    assert baseline["new"] == 0
    assert baseline["still_open"] == 0
    assert baseline["fixed"] > 0
    fixed_rules = {f["rule_id"] for f in baseline["fixed_findings"]}
    assert "AUTH-EMPTY-OVERRIDE" in fixed_rules


def test_baseline_same_spec_is_all_still_open_exit_1(capsys, tmp_path):
    spec_path = _write_spec(tmp_path, "spec.json", _composite_spec(auth_present=False))
    code = main([spec_path, "--baseline", spec_path])
    out = capsys.readouterr().out
    assert code == 1
    assert "No new findings since baseline." in out
    assert "still open" in out
    assert "Still open since baseline" in out


def test_baseline_findings_json_round_trip(capsys, tmp_path):
    spec_path = _write_spec(tmp_path, "spec.json", _composite_spec(auth_present=False))
    baseline_file = tmp_path / "baseline.json"
    assert main([spec_path, "--json", "-o", str(baseline_file)]) == 1
    capsys.readouterr()
    code = main([spec_path, "--baseline-findings", str(baseline_file), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert payload["findings"] == []
    assert payload["baseline"]["kind"] == "findings"
    assert payload["baseline"]["new"] == 0
    assert payload["baseline"]["still_open"] > 0
    assert payload["baseline"]["fixed"] == 0


def test_baseline_new_finding_listed_in_full(capsys, tmp_path):
    old_path = _write_spec(tmp_path, "old.json", _clean_spec())
    new_path = _write_spec(tmp_path, "new.json", _composite_spec(auth_present=False))
    code = main([new_path, "--baseline", old_path])
    out = capsys.readouterr().out
    assert code == 1
    assert "new, 0 still open, 0 fixed" in out
    assert "MASS-ASSIGNMENT" in out
    assert "Priority test cases" in out


def test_baseline_errors_exit_2_without_traceback(capsys, tmp_path):
    spec_path = _write_spec(tmp_path, "spec.json", _clean_spec())
    broken = tmp_path / "broken.json"
    broken.write_text("{nope", encoding="utf-8")
    code = main([spec_path, "--baseline-findings", str(broken)])
    captured = capsys.readouterr()
    assert code == 2
    assert "baseline" in captured.err.lower()
    assert "Traceback" not in captured.out + captured.err

    not_payload = tmp_path / "notpayload.json"
    not_payload.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    code = main([spec_path, "--baseline-findings", str(not_payload), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert "findings" in payload["error"]

    code = main([spec_path, "--baseline", str(tmp_path / "missing.json")])
    captured = capsys.readouterr()
    assert code == 2
    assert "baseline spec" in captured.err


def test_baseline_flags_are_mutually_exclusive(capsys, tmp_path):
    spec_path = _write_spec(tmp_path, "spec.json", _clean_spec())
    with pytest.raises(SystemExit) as excinfo:
        main([spec_path, "--baseline", spec_path,
              "--baseline-findings", spec_path])
    assert excinfo.value.code == 2
    capsys.readouterr()


def test_example_fixture_has_no_composite_section_by_default(capsys):
    example = str(FIXTURES / "example-openapi.yaml")
    code = main([example])
    out = capsys.readouterr().out
    assert code == 1
    assert "Priority test cases" not in out
    assert "Baseline" not in out
