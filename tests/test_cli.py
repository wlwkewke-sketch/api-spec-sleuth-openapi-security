"""CLI tests: formats, quiet stderr, exit codes, malformed input."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from api_spec_sleuth import __version__
from api_spec_sleuth.cli import main
from api_spec_sleuth.spec import MAX_SPEC_BYTES

FIXTURES = Path(__file__).parent / "fixtures"
BAD = str(FIXTURES / "bad-openapi.yaml")
CLEAN = str(FIXTURES / "clean-openapi.json")
SWAGGER = str(FIXTURES / "swagger2.yaml")


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("SPEC", "--json", "--format", "--min-severity", "--output"):
        assert flag in out


def test_text_output_offline_tool_prints_no_banner(capsys):
    code = main([BAD])
    captured = capsys.readouterr()
    assert code == 1
    # Offline file parser: no authorized-use banner on either stream.
    assert "Authorized use only" not in captured.out + captured.err
    assert "AUTH-EMPTY-OVERRIDE" in captured.out
    assert "GET /admin/report" in captured.out
    assert "Why it matters:" in captured.out
    assert "Test:" in captured.out


def test_clean_spec_exit_0(capsys):
    code = main([CLEAN])
    captured = capsys.readouterr()
    assert code == 0
    assert "No findings" in captured.out


def test_json_output_is_pure_and_structured(capsys):
    code = main([BAD, "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["tool"] == "api-spec-sleuth"
    assert payload["version"] == __version__
    assert payload["spec"]["kind"] == "openapi3"
    assert payload["spec"]["operation_count"] > 0
    assert payload["summary"]["total"] == payload["summary"]["returned"]
    assert payload["summary"]["by_severity"]["high"] >= 1
    rules = {f["rule_id"] for f in payload["findings"]}
    assert {"SERVER-HTTP", "MASS-ASSIGNMENT", "PARAM-OBJECT-ID"} <= rules
    for finding in payload["findings"]:
        assert finding["severity"] in ("info", "low", "medium", "high", "critical")
        assert finding["owasp"].startswith("API")
        assert finding["evidence"]
        assert finding["remediation"]
        assert finding["test_action"]
    assert "Authorized use only" not in captured.err


def test_swagger2_json_kind(capsys):
    code = main([SWAGGER, "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["spec"]["kind"] == "swagger2"
    assert payload["spec"]["version"] == "2.0"


def test_min_severity_filters_and_exit_code(capsys):
    code = main([CLEAN, "--min-severity", "high"])
    assert code == 0
    capsys.readouterr()
    # example fixture has high findings; filtering to critical empties the list
    example = str(FIXTURES / "example-openapi.yaml")
    code = main([example, "--min-severity", "critical", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["findings"] == []
    assert payload["summary"]["total"] > 0
    assert payload["summary"]["returned"] == 0


def test_markdown_checklist_to_file(capsys, tmp_path):
    out_file = tmp_path / "checklist.md"
    code = main([BAD, "--format", "markdown", "-o", str(out_file)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""  # written to file, not stdout
    text = out_file.read_text(encoding="utf-8")
    assert "# API spec security checklist" in text
    assert "- [ ]" in text
    assert "MASS-ASSIGNMENT" in text
    assert "## API3:2023" in text


def test_malformed_yaml_single_root_finding_exit_2(capsys):
    code = main([str(FIXTURES / "malformed.yaml"), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert [f["rule_id"] for f in payload["findings"]] == ["SPEC-MALFORMED"]
    assert payload["error"]


def test_non_mapping_yaml_single_root_finding(capsys):
    code = main([str(FIXTURES / "not-a-spec.yaml")])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out.count("SPEC-MALFORMED") == 1
    assert "PARAM-OBJECT-ID" not in captured.out  # no cascade of rule findings


def test_unsupported_version_single_finding_exit_2(capsys):
    code = main([str(FIXTURES / "unsupported.json"), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert [f["rule_id"] for f in payload["findings"]] == ["SPEC-UNSUPPORTED-VERSION"]


def test_missing_file_exit_2(capsys):
    code = main(["does-not-exist-openapi.yaml"])
    captured = capsys.readouterr()
    assert code == 2
    assert "SPEC-MALFORMED" in captured.out


def test_empty_file_exit_2(capsys, tmp_path):
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert main([str(empty)]) == 2
    assert "SPEC-MALFORMED" in capsys.readouterr().out


def test_filtered_text_output_does_not_claim_clean(capsys):
    example = str(FIXTURES / "example-openapi.yaml")
    code = main([example, "--min-severity", "critical"])
    captured = capsys.readouterr()
    assert code == 0
    assert "0 of 4 findings shown" in captured.out
    assert "No findings at or above the selected severity." in captured.out
    assert "documents HTTPS servers" not in captured.out


def test_non_utf8_file_exit_2(capsys, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_bytes(b"\xff\xfe not utf-8")
    assert main([str(bad)]) == 2
    captured = capsys.readouterr()
    assert "SPEC-MALFORMED" in captured.out
    assert "Traceback" not in captured.out + captured.err


def test_crlf_and_unicode_spec_runs(capsys, tmp_path):
    lines = [
        "openapi: '3.0.0'",
        "info: {title: 'Café 🌟 API', version: '1'}",
        "servers: [{url: 'https://api.example.invalid'}]",
        "security: [{BearerAuth: []}]",
        "components: {securitySchemes: {BearerAuth: {type: http, scheme: bearer}}}",
        "paths:",
        "  /ping:",
        "    get:",
        "      operationId: ping",
        "      responses: {'200': {description: ok}, '401': {description: no}}",
    ]
    spec_file = tmp_path / "unicode.yaml"
    spec_file.write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))
    assert main([str(spec_file)]) == 0
    assert "No findings" in capsys.readouterr().out


def test_deep_json_no_traceback_exit_2(capsys, tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert main([str(deep)]) == 2
    captured = capsys.readouterr()
    assert "SPEC-MALFORMED" in captured.out
    assert "Traceback" not in captured.out + captured.err


def test_oversized_file_clear_error(capsys, tmp_path):
    big = tmp_path / "big.yaml"
    big.write_text("x" * (MAX_SPEC_BYTES + 1), encoding="utf-8")
    assert main([str(big)]) == 2
    captured = capsys.readouterr()
    assert "SPEC-MALFORMED" in captured.out
    assert "too large" in captured.out


def test_utf16_bom_spec_is_read(capsys, tmp_path):
    spec = tmp_path / "utf16.json"
    payload = json.dumps({
        "openapi": "3.0.0", "info": {"title": "T", "version": "1"},
        "servers": [{"url": "https://api.example.invalid"}],
        "security": [{"BearerAuth": []}],
        "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {"/ping": {"get": {"operationId": "ping",
                  "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}},
    })
    spec.write_bytes(payload.encode("utf-16"))  # adds a BOM, as Windows tools do
    assert main([str(spec)]) == 0
    assert "No findings" in capsys.readouterr().out


def test_lone_surrogate_in_finding_does_not_crash_file_output(capsys, tmp_path):
    spec = tmp_path / "surr.json"
    spec.write_text(json.dumps({
        "openapi": "3.0.0", "info": {"title": "T \ud800", "version": "1"},
        "servers": [{"url": "http://api.example.invalid"}],
        "paths": {"/ping": {"get": {"operationId": "ping",
                  "responses": {"200": {"description": "ok"}}}}},
    }), encoding="utf-8")
    out = tmp_path / "out.txt"
    assert main([str(spec), "-o", str(out)]) == 1
    assert out.exists()
    assert "Traceback" not in capsys.readouterr().err


def test_text_and_markdown_output_strip_control_injection(capsys, tmp_path):
    esc = chr(27)
    newline = chr(10)
    spec = tmp_path / "ctrl.json"
    document = {
        "openapi": "3.0.0",
        "info": {"title": f"T {esc}[31mRED{newline}INJECTEDLINE", "version": "1"},
        "servers": [{"url": f"http://api.example.invalid/{esc}[31mEVIL"}],
        "security": [{"BearerAuth": []}],
        "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {f"/ping{esc}[31m": {"get": {"operationId": "ping",
                    "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}},
    }
    spec.write_text(json.dumps(document), encoding="utf-8")
    code = main([str(spec)])
    out = capsys.readouterr().out
    assert code == 1
    assert esc not in out
    assert not any(line == "INJECTEDLINE" for line in out.splitlines())
    assert "SERVER-HTTP" in out

    md_file = tmp_path / "out.md"
    assert main([str(spec), "--format", "markdown", "-o", str(md_file)]) == 1
    md_text = md_file.read_text(encoding="utf-8")
    assert esc not in md_text
    assert not any(line == "INJECTEDLINE" for line in md_text.splitlines())

    assert main([str(spec), "--json"]) == 1
    raw = capsys.readouterr().out
    assert esc not in raw
    payload = json.loads(raw)
    assert [f["rule_id"] for f in payload["findings"]] == ["SERVER-HTTP"]


def test_malformed_error_header_is_one_line(capsys):
    code = main([str(FIXTURES / "malformed.yaml")])
    out = capsys.readouterr().out
    assert code == 2
    error_lines = [line for line in out.splitlines() if line.startswith("Error: ")]
    assert len(error_lines) == 1
    assert "found character" in error_lines[0]
