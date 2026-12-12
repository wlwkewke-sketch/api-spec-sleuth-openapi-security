"""Property tests for untrusted spec and baseline input.

Every entry point that reads a file must either return a value or raise the
error type the CLI already handles: SpecParseError for specs and
BaselineError for baseline files. Internal errors such as TypeError,
KeyError, ValueError, RecursionError or UnicodeDecodeError must not leak.
"""

from __future__ import annotations

import atexit
import io
import json
import re
import shutil
import tempfile
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from api_spec_sleuth.cli import main
from api_spec_sleuth.output import (
    _owasp_sort_key,
    build_payload,
    format_json,
    format_markdown,
    format_text,
)
from api_spec_sleuth.retest import (
    BaselineError,
    _finding_from_dict,
    diff_findings,
    findings_from_spec,
    load_baseline_findings,
)
from api_spec_sleuth.rules import SEVERITY_RANK, Finding, audit, name_tokens
from api_spec_sleuth.spec import RefResolver, SpecParseError, build_document, load_document

SETTINGS = dict(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)

SPEC_KEYS = [
    "openapi", "swagger", "info", "title", "version", "paths", "webhooks",
    "get", "post", "put", "delete", "parameters", "name", "in", "required",
    "schema", "properties", "role", "accountId", "userId", "format", "binary",
    "security", "servers", "url", "components", "securitySchemes", "type",
    "scheme", "flows", "responses", "200", "401", "content", "requestBody",
    "application/json", "readOnly", "writeOnly", "$ref", "items", "allOf",
    "anyOf", "oneOf", "additionalProperties", "host", "schemes", "consumes",
    "operationId", "deprecated", "password", "token", "tenantId",
]

_scalar = st.one_of(
    st.text(max_size=20),
    st.integers(min_value=-1000000, max_value=1000000),
    st.floats(allow_nan=False, allow_infinity=False),
    st.booleans(),
    st.none(),
)

_key = st.one_of(st.text(max_size=10), st.sampled_from(SPEC_KEYS))

# JSON-shaped values whose dict keys often name real spec fields, so audit()
# reaches operation, parameter and schema handling instead of stopping at
# the document root.
spec_blob = st.recursive(
    _scalar,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(_key, children, max_size=5),
    ),
    max_leaves=20,
)

generic_json = st.recursive(
    _scalar,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(st.text(max_size=12), children, max_size=5),
    ),
    max_leaves=20,
)

arbitrary_mapping = st.dictionaries(_key, generic_json, max_size=8)


def _spec_from_blobs(blob_a, blob_b, blob_c, slot):
    base_auth = {"BearerAuth": {"type": "http", "scheme": "bearer"}}
    if slot == 0:
        return {
            "openapi": blob_a, "info": blob_b, "paths": blob_c,
            "servers": blob_a, "security": blob_b, "components": blob_c,
            "schemes": blob_a, "host": blob_b,
        }
    if slot == 1:
        return {
            "openapi": "3.0.0", "info": {"title": blob_a, "version": blob_b},
            "servers": blob_a, "security": blob_b,
            "components": {"securitySchemes": blob_c}, "paths": blob_a,
        }
    if slot == 2:
        return {
            "openapi": "3.0.0", "info": {"title": "T", "version": "1"},
            "servers": [{"url": blob_a}], "security": blob_b,
            "components": {"securitySchemes": base_auth},
            "paths": {"/x": blob_a, "/y/{id}": blob_b},
        }
    if slot == 3:
        return {
            "openapi": "3.0.0", "info": {"title": "T", "version": "1"},
            "servers": blob_b, "security": blob_c,
            "components": {"securitySchemes": base_auth},
            "paths": {"/x": {"get": blob_a, "post": blob_b}},
        }
    if slot == 4:
        return {
            "openapi": "3.0.0", "info": {"title": "T", "version": "1"},
            "servers": [{"url": "https://api.example.invalid"}],
            "security": blob_b,
            "components": {"securitySchemes": base_auth},
            "paths": {"/x": {"post": {
                "operationId": "postX",
                "parameters": blob_c,
                "security": blob_b,
                "servers": blob_c,
                "requestBody": {"content": {"application/json": {"schema": blob_a}}},
                "responses": {
                    "200": {"description": "ok",
                            "content": {"application/json": {"schema": blob_b}}},
                    "401": {"description": "no"},
                },
            }}},
        }
    if slot == 5:
        return {
            "swagger": "2.0", "host": blob_a, "basePath": blob_b,
            "schemes": blob_c, "securityDefinitions": blob_a, "security": blob_b,
            "paths": {"/x": {"post": {
                "operationId": "postX", "parameters": blob_a,
                "consumes": blob_c, "responses": blob_b,
            }}},
        }
    return {
        "openapi": blob_c, "info": {"title": blob_a, "version": "1"},
        "components": {"securitySchemes": blob_b, "schemas": blob_c},
        "webhooks": blob_a, "paths": blob_b,
    }


spec_shaped = st.builds(
    _spec_from_blobs, spec_blob, spec_blob, spec_blob,
    st.integers(min_value=0, max_value=6),
)


def _assert_findings(findings):
    assert isinstance(findings, list)
    for finding in findings:
        assert isinstance(finding, Finding)
        assert finding.severity in SEVERITY_RANK
    ordered = sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK[f.severity], f.rule_id, f.operation, f.location),
    )
    assert findings == ordered


def _deep(value, depth):
    for _ in range(depth):
        value = {"a": value}
    return value


def _run_cli(argv):
    # Capture inside each example: pytest fixtures captured by a hypothesis
    # test would span all examples instead of one fresh capture per example.
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


_TMP_ROOT = Path(tempfile.mkdtemp(prefix="api-spec-sleuth-fuzz-"))
atexit.register(shutil.rmtree, _TMP_ROOT, ignore_errors=True)


@contextmanager
def _example_tmp():
    # Examples run sequentially and every test writes its file before reading
    # it, so one shared root is safe. Creating a directory per example costs
    # more than the test itself on Windows.
    yield _TMP_ROOT


# --- spec loading ------------------------------------------------------------

@given(st.binary(max_size=2048))
@settings(**SETTINGS)
def test_load_document_arbitrary_bytes(data):
    with _example_tmp() as tmp:
        path = Path(tmp) / "spec.bin"
        path.write_bytes(data)
        try:
            result = load_document(path)
        except SpecParseError:
            return
        assert isinstance(result, dict)


@given(st.text(max_size=2048))
@settings(**SETTINGS)
def test_load_document_arbitrary_text(data):
    with _example_tmp() as tmp:
        path = Path(tmp) / "spec.txt"
        path.write_bytes(data.encode("utf-8", errors="surrogatepass"))
        try:
            result = load_document(path)
        except SpecParseError:
            return
        assert isinstance(result, dict)


# --- build + audit -------------------------------------------------------------

@given(arbitrary_mapping)
@settings(**SETTINGS)
def test_build_and_audit_arbitrary_mapping(raw):
    _assert_findings(audit(build_document(raw)))


@given(spec_shaped)
@settings(**SETTINGS)
def test_build_and_audit_spec_shaped_blobs(spec):
    doc = build_document(spec)
    findings = audit(doc)
    _assert_findings(findings)
    # Human formats strip terminal escapes coming from spec strings.
    assert "\x1b" not in format_text(findings, doc, "spec.json")
    assert "\x1b" not in format_markdown(findings, doc, "spec.json")
    payload = json.loads(format_json(build_payload(findings, doc, "spec.json")))
    assert payload["summary"]["returned"] == len(findings)


@given(st.text(max_size=100))
@settings(**SETTINGS)
def test_name_tokens_arbitrary_text(data):
    tokens = name_tokens(data)
    assert tokens == name_tokens(data)
    assert all(re.fullmatch(r"[a-z0-9]+", token) for token in tokens)


# --- baseline loaders ----------------------------------------------------------

@given(st.binary(max_size=2048))
@settings(**SETTINGS)
def test_load_baseline_findings_arbitrary_bytes(data):
    with _example_tmp() as tmp:
        path = Path(tmp) / "baseline.json"
        path.write_bytes(data)
        try:
            result = load_baseline_findings(path)
        except BaselineError:
            return
        _assert_findings_baseline(result)


@given(generic_json)
@settings(**SETTINGS)
def test_load_baseline_findings_arbitrary_json(value):
    with _example_tmp() as tmp:
        path = Path(tmp) / "baseline.json"
        path.write_bytes(json.dumps(value).encode("utf-8"))
        try:
            result = load_baseline_findings(path)
        except BaselineError:
            return
        _assert_findings_baseline(result)


def _assert_findings_baseline(findings):
    assert isinstance(findings, list)
    for finding in findings:
        assert isinstance(finding, Finding)
        assert finding.severity in SEVERITY_RANK
        assert finding.rule_id


@given(st.binary(max_size=2048))
@settings(**SETTINGS)
def test_findings_from_spec_arbitrary_bytes(data):
    with _example_tmp() as tmp:
        path = Path(tmp) / "baseline-spec.yaml"
        path.write_bytes(data)
        try:
            result = findings_from_spec(path)
        except BaselineError:
            return
        _assert_findings(result)


# --- CLI -----------------------------------------------------------------------

@given(st.binary(max_size=2048))
@settings(**SETTINGS)
def test_cli_arbitrary_bytes_no_traceback(data):
    with _example_tmp() as tmp:
        path = Path(tmp) / "spec.bin"
        path.write_bytes(data)
        code, out, err = _run_cli([str(path)])
        assert code in (0, 1, 2)
        assert "Traceback" not in out + err


CLEAN_SPEC = {
    "openapi": "3.0.0", "info": {"title": "T", "version": "1"},
    "servers": [{"url": "https://api.example.invalid"}],
    "security": [{"BearerAuth": []}],
    "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
    "paths": {"/ping": {"get": {
        "operationId": "ping",
        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
    }}},
}


@given(st.binary(max_size=1024))
@settings(**SETTINGS)
def test_cli_baseline_garbage_no_traceback(data):
    with _example_tmp() as tmp:
        clean = Path(tmp) / "clean.json"
        clean.write_bytes(json.dumps(CLEAN_SPEC).encode("utf-8"))
        garbage = Path(tmp) / "garbage.bin"
        garbage.write_bytes(data)
        for flag in ("--baseline-findings", "--baseline"):
            code, out, err = _run_cli([str(clean), flag, str(garbage)])
            assert code in (0, 1, 2), flag
            assert "Traceback" not in out + err


# --- invariants ------------------------------------------------------------------

@given(spec_shaped)
@settings(**SETTINGS)
def test_diff_of_snapshot_with_itself_is_empty(spec):
    findings = audit(build_document(spec))
    diff = diff_findings(findings, findings)
    assert diff.new == []
    assert diff.fixed == []
    assert len(diff.still_open) == len(findings)


@given(spec_shaped)
@settings(**SETTINGS)
def test_baseline_findings_json_round_trip(spec):
    doc = build_document(spec)
    findings = audit(doc)
    with _example_tmp() as tmp:
        path = Path(tmp) / "baseline.json"
        rendered = format_json(build_payload(findings, doc, "spec.json"))
        path.write_bytes(rendered.encode("utf-8"))
        loaded = load_baseline_findings(path)
        assert [(f.rule_id, f.operation, f.location, f.title) for f in loaded] == [
            (f.rule_id, f.operation, f.location, f.title) for f in findings
        ]


@given(st.integers(min_value=200, max_value=2500))
@settings(**SETTINGS)
def test_deeply_nested_values_do_not_crash(depth):
    # Direct construction bypasses the parsers, so the outcome is the same
    # on every platform. The text form goes through load_document: which
    # parser path rejects the depth differs by platform, but neither leaks.
    deep = _deep(1, depth)
    spec = {
        "openapi": "3.0.0",
        "info": {"title": deep, "version": "1"},
        "servers": [{"url": deep}],
        "security": [{"BearerAuth": []}],
        "components": {"securitySchemes": {
            "BearerAuth": {"type": "http", "scheme": "bearer", "deep": deep},
        }},
        "paths": {"/x": {"post": {
            "operationId": "postX",
            "requestBody": {"content": {"application/json": {"schema": {
                "type": "object",
                "properties": {"field": {"format": deep}},
            }}}},
            "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
        }}},
    }
    _assert_findings(audit(build_document(spec)))

    text = (
        '{"openapi":"3.0.0","info":{"title":' + '{"a":' * depth + "1" + "}" * depth
        + ',"version":"1"},"paths":{}}'
    )
    with _example_tmp() as tmp:
        path = Path(tmp) / "deep.json"
        path.write_bytes(text.encode("utf-8"))
        try:
            loaded = load_document(path)
        except SpecParseError:
            pass
        else:
            assert isinstance(loaded, dict)
        code, out, err = _run_cli([str(path)])
        assert code in (1, 2)
        assert "Traceback" not in out + err


# --- regressions -----------------------------------------------------------------

def test_huge_integer_in_json_is_a_spec_parse_error(tmp_path):
    path = tmp_path / "huge.json"
    path.write_text(
        '{"openapi":"3.0.0","info":{"title":"T","version":1},"x":'
        + "9" * 5000 + ',"paths":{}}',
        encoding="utf-8",
    )
    with pytest.raises(SpecParseError):
        load_document(path)


def test_huge_integer_in_yaml_is_a_spec_parse_error(tmp_path):
    path = tmp_path / "huge.yaml"
    path.write_text(
        "openapi: '3.0.0'\ninfo: {title: T, version: '1'}\nx: "
        + "9" * 5000 + "\npaths: {}\n",
        encoding="utf-8",
    )
    with pytest.raises(SpecParseError):
        load_document(path)


def test_huge_integer_in_baseline_findings_is_a_baseline_error(tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text(
        '{"findings":[{"rule_id":"X","severity":' + "9" * 5000 + "}]}",
        encoding="utf-8",
    )
    with pytest.raises(BaselineError):
        load_baseline_findings(path)


def test_ref_with_huge_digit_segment_is_unresolved():
    resolver = RefResolver({"a": [1, 2, 3]})
    target, kind = resolver.lookup("#/a/" + "9" * 5000)
    assert target is None and kind == "unresolved"
    # Leading zeros do not change the index value.
    target, kind = resolver.lookup("#/a/" + "0" * 5000 + "1")
    assert target == 2 and kind is None


def test_deep_baseline_string_fields_do_not_crash(tmp_path):
    path = tmp_path / "baseline.json"
    text = (
        '{"findings": [{"rule_id": "X", "severity": "high", "owasp": '
        + '{"a":' * 3000 + "1" + "}" * 3000 + "}]}"
    )
    path.write_bytes(text.encode("utf-8"))
    try:
        loaded = load_baseline_findings(path)
    except BaselineError:
        return  # parser rejected the depth first; also acceptable
    # Past the repr recursion limit the placeholder is used; where this depth
    # is within the limit, the genuine repr is the correct value. The limit
    # varies by version and platform.
    assert loaded[0].owasp == "<dict>" or loaded[0].owasp.startswith("{")


def test_normal_evidence_reprs_are_unchanged(tmp_path):
    scheme = {"type": "apiKey", "in": "query", "name": "X-Key"}
    spec = {
        "openapi": "3.0.0", "info": {"title": "T", "version": "1"},
        "servers": [{"url": "https://api.example.invalid"}],
        "security": [{"LegacyKey": []}],
        "components": {"securitySchemes": {"LegacyKey": scheme}},
        "paths": {"/x": {"get": {
            "operationId": "getX", "security": [],
            "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
        }}},
    }
    findings = audit(build_document(spec))
    weak = [f for f in findings if f.rule_id == "AUTH-WEAK-SCHEME"]
    assert len(weak) == 1
    assert weak[0].evidence == [f"securitySchemes.LegacyKey = {scheme!r}"]
    assert "(name='X-Key')" in weak[0].what
    empty = [f for f in findings if f.rule_id == "AUTH-EMPTY-OVERRIDE"]
    assert len(empty) == 1
    assert empty[0].evidence == [
        "paths./x.get.security = []",
        "global security = [{'LegacyKey': []}]",
    ]

    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"findings": [{
        "rule_id": "X", "severity": ["high"], "owasp": 123, "title": ["a", 1],
        "what": {"k": 1}, "evidence": [123, {"a": 1}, ["x"]],
    }]}), encoding="utf-8")
    loaded = load_baseline_findings(path)
    assert loaded[0].severity == "info"
    assert loaded[0].owasp == "123"
    assert loaded[0].title == "['a', 1]"
    assert loaded[0].what == "{'k': 1}"
    assert loaded[0].evidence == ["123", "{'a': 1}", "['x']"]


def test_deep_and_huge_values_use_placeholders_in_evidence():
    class _RaisingRepr:
        def __repr__(self):
            raise RecursionError("nesting past the repr limit")

    # A plain container holding a value whose repr fails the way a container
    # nested past the recursion limit fails. That depth varies by version
    # and platform, so do not depend on a fixed nesting depth here.
    deep = {"a": _RaisingRepr()}
    scheme = {"type": "apiKey", "in": "query", "name": deep, "deep": deep}
    spec = {
        "openapi": "3.0.0", "info": {"title": "T", "version": "1"},
        "servers": [{"url": "https://api.example.invalid"}],
        "security": [{"LegacyKey": []}],
        "components": {"securitySchemes": {"LegacyKey": scheme}},
        "paths": {"/x": {"get": {
            "operationId": "getX", "security": [],
            "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
        }}},
    }
    weak = [f for f in audit(build_document(spec)) if f.rule_id == "AUTH-WEAK-SCHEME"]
    assert len(weak) == 1
    assert weak[0].evidence == ["securitySchemes.LegacyKey = <dict>"]
    assert "(name=<dict>)" in weak[0].what

    deep_spec = dict(spec, security=[{"LegacyKey": deep}])
    empty = [
        f for f in audit(build_document(deep_spec))
        if f.rule_id == "AUTH-EMPTY-OVERRIDE"
    ]
    assert len(empty) == 1
    assert empty[0].evidence == [
        "paths./x.get.security = []",
        "global security = <list>",
    ]

    huge = 10**5000
    finding = _finding_from_dict(
        {"rule_id": "X", "severity": "high", "owasp": huge, "title": deep,
         "evidence": [huge, deep]},
        0,
    )
    assert finding.owasp == "<int>"
    assert finding.title == "<dict>"
    assert finding.evidence == ["<int>", "<dict>"]


def test_owasp_category_with_huge_digits_does_not_crash():
    finding = Finding(
        rule_id="X", severity="high", owasp="API" + "9" * 5000 + ":2023",
        title="t", what="w", why="y", remediation="r", test_action="t",
        location="l", operation="GET /x", evidence=["e"],
    )
    assert "[HIGH] X" in format_text([finding], None, "spec.yaml")

    huge = "API" + "9" * 5000 + ":2023 Huge"
    assert _owasp_sort_key(huge)[0] == 999
    assert _owasp_sort_key("API10:2023 X")[0] == 10
    assert _owasp_sort_key("API0000000002:2023 X")[0] == 2
    assert _owasp_sort_key("Other")[0] == 999

    def make(owasp):
        return Finding(
            rule_id="X", severity="high", owasp=owasp, title="t", what="w",
            why="y", remediation="r", test_action="t", location="l",
            operation="GET /x", evidence=["e"],
        )

    categories = ["API10:2023 B", "Other", "API2:2023 B", huge,
                  "API1:2023 B", "API9:2023 B"]
    payload = build_payload([make(c) for c in categories], None, "spec.yaml")
    assert list(payload["summary"]["by_owasp"]) == [
        "API1:2023 B", "API2:2023 B", "API9:2023 B", "API10:2023 B", huge, "Other",
    ]
