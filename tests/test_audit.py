"""Rule tests against synthetic spec fixtures (no real targets, no network)."""

from __future__ import annotations

from pathlib import Path

from api_spec_sleuth.rules import Finding, audit, name_tokens
from api_spec_sleuth.spec import RefResolver, build_document, load_document

FIXTURES = Path(__file__).parent / "fixtures"


def audit_fixture(name: str) -> list[Finding]:
    return audit(build_document(load_document(FIXTURES / name)))


def find(findings: list[Finding], rule: str, operation: str | None = None) -> list[Finding]:
    return [
        f for f in findings
        if f.rule_id == rule and (operation is None or f.operation == operation)
    ]


def make_doc(spec: dict) -> list[Finding]:
    return audit(build_document(spec))


# --- tokenization (anchored matching, no substring traps) --------------------

def test_name_tokens_whole_words_only():
    assert name_tokens("userId") == ["user", "id"]
    assert name_tokens("user_id") == ["user", "id"]
    assert name_tokens("userID") == ["user", "id"]
    assert name_tokens("isAdmin") == ["is", "admin"]
    assert name_tokens("apiKey") == ["api", "key"]
    assert name_tokens("identity") == ["identity"]
    assert name_tokens("valid") == ["valid"]
    assert name_tokens("id") == ["id"]


# --- bad-openapi.yaml: the seeded-bad specimen --------------------------------

def test_bad_http_server_with_auth_is_high():
    findings = audit_fixture("bad-openapi.yaml")
    hits = find(findings, "SERVER-HTTP")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert any("http://api.example.invalid/v1" in e for e in hits[0].evidence)


def test_bad_weak_schemes_query_key_and_basic():
    findings = audit_fixture("bad-openapi.yaml")
    hits = find(findings, "AUTH-WEAK-SCHEME")
    severities = {h.title: h.severity for h in hits}
    assert severities["Weak authentication scheme: LegacyKey"] == "medium"
    assert severities["Weak authentication scheme: BasicAuth"] == "low"
    assert "Weak authentication scheme: BearerAuth" not in severities


def test_bad_empty_security_override():
    hits = find(audit_fixture("bad-openapi.yaml"), "AUTH-EMPTY-OVERRIDE", "GET /admin/report")
    assert len(hits) == 1
    assert hits[0].severity == "high"  # overrides a declared global scheme


def test_bad_optional_security():
    hits = find(audit_fixture("bad-openapi.yaml"), "AUTH-OPTIONAL", "POST /users/{userId}/avatar")
    assert len(hits) == 1
    assert hits[0].severity == "medium"


def test_bad_undefined_scheme_per_operation():
    hits = find(audit_fixture("bad-openapi.yaml"), "AUTH-UNDEFINED-SCHEME", "GET /search")
    assert len(hits) == 1
    assert any("UnknownScheme" in e for e in hits[0].evidence)


def test_bad_object_id_params_and_severity_tiering():
    findings = audit_fixture("bad-openapi.yaml")
    get_hit = find(findings, "PARAM-OBJECT-ID", "GET /users/{userId}")
    delete_hit = find(findings, "PARAM-OBJECT-ID", "DELETE /users/{userId}")
    assert len(get_hit) == 1 and get_hit[0].severity == "medium"
    assert len(delete_hit) == 1 and delete_hit[0].severity == "high"
    assert any("userId" in e for e in delete_hit[0].evidence)


def test_bad_sensitive_query_param_only_real_credential_names():
    hits = find(audit_fixture("bad-openapi.yaml"), "PARAM-SENSITIVE-QUERY", "GET /search")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    joined = " ".join(hits[0].evidence)
    assert "accessToken" in joined
    # Whole-token matching: these must not be treated as id/credential params.
    assert "identity" not in joined
    assert "'valid'" not in joined


def test_bad_mass_assignment_merges_fields_and_skips_readonly():
    hits = find(audit_fixture("bad-openapi.yaml"), "MASS-ASSIGNMENT", "POST /users")
    assert len(hits) == 1  # one merged finding per operation, not one per field
    assert hits[0].severity == "high"
    joined = " ".join(hits[0].evidence)
    for field_name in ("role", "isAdmin", "balance", "tenantId"):
        assert field_name in joined
    assert "internalRole" not in joined  # readOnly: true must be excluded


def test_bad_file_upload_and_deprecated_op():
    findings = audit_fixture("bad-openapi.yaml")
    upload = find(findings, "FILE-UPLOAD", "POST /users/{userId}/avatar")
    assert len(upload) == 1
    assert any("multipart/form-data" in e for e in upload[0].evidence)
    assert any("binary" in e for e in upload[0].evidence)
    assert len(find(findings, "OP-DEPRECATED", "POST /users/{userId}/avatar")) == 1


def test_bad_operation_id_missing_and_duplicate():
    findings = audit_fixture("bad-openapi.yaml")
    missing = find(findings, "OPID-MISSING", "GET /search")
    assert len(missing) == 1
    dup = find(findings, "OPID-DUPLICATE")
    assert len(dup) == 1
    assert "GET /users" in dup[0].evidence
    assert "GET /users/{userId}" in dup[0].evidence


def test_bad_trace_method_and_url_fields():
    findings = audit_fixture("bad-openapi.yaml")
    assert len(find(findings, "METHOD-TRACE", "TRACE /users/{userId}")) == 1
    assert len(find(findings, "SSRF-URL-FIELD", "GET /search")) == 1
    integrations = find(findings, "SSRF-URL-FIELD", "POST /integrations")
    assert len(integrations) == 1
    assert any("targetUrl" in e for e in integrations[0].evidence)


def test_bad_response_sensitive_field_and_ref_issues():
    findings = audit_fixture("bad-openapi.yaml")
    resp = find(findings, "RESP-SENSITIVE-FIELD", "GET /users/{userId}")
    assert len(resp) == 1
    assert any("passwordHash" in e for e in resp[0].evidence)
    unresolved = find(findings, "REF-UNRESOLVED")
    assert len(unresolved) == 1
    assert any("DoesNotExist" in e for e in unresolved[0].evidence)
    external = find(findings, "REF-EXTERNAL")
    assert len(external) == 1
    assert external[0].severity == "info"


def test_bad_inconsistent_path_security():
    hits = find(audit_fixture("bad-openapi.yaml"), "AUTH-INCONSISTENT-PATH")
    assert len(hits) == 1
    assert "/users" in hits[0].location
    assert "LEGACYKEY" in hits[0].evidence[0].upper()


# --- clean-openapi.json: zero findings -----------------------------------------

def test_clean_spec_has_zero_findings():
    assert audit_fixture("clean-openapi.json") == []


# --- swagger2.yaml --------------------------------------------------------------

def test_swagger2_http_schemes_and_security_definitions():
    findings = audit_fixture("swagger2.yaml")
    http = find(findings, "SERVER-HTTP")
    assert len(http) == 1 and http[0].severity == "high"
    assert any("api.example.invalid" in e for e in http[0].evidence)
    # Header API key is not a weak scheme; no AUTH-WEAK-SCHEME expected.
    assert find(findings, "AUTH-WEAK-SCHEME") == []


def test_swagger2_body_mass_assignment_and_empty_override():
    findings = audit_fixture("swagger2.yaml")
    hits = find(findings, "MASS-ASSIGNMENT", "POST /items")
    assert len(hits) == 1 and hits[0].severity == "high"
    joined = " ".join(hits[0].evidence)
    assert "role" in joined and "price" in joined
    assert len(find(findings, "AUTH-EMPTY-OVERRIDE", "POST /items")) == 1


def test_swagger2_upload_undefined_deprecated_missing_opid():
    findings = audit_fixture("swagger2.yaml")
    assert len(find(findings, "FILE-UPLOAD", "POST /items/{itemId}/photo")) == 1
    assert len(find(findings, "AUTH-UNDEFINED-SCHEME", "GET /items/{itemId}")) == 1
    assert len(find(findings, "OP-DEPRECATED", "GET /items/{itemId}")) == 1
    assert len(find(findings, "OPID-MISSING", "GET /legacy-search")) == 1
    assert len(find(findings, "PARAM-OBJECT-ID", "GET /items/{itemId}")) == 1


def test_swagger2_formdata_fields_are_audited():
    spec = {
        "swagger": "2.0", "info": {"title": "F", "version": "1"},
        "host": "api.example.invalid", "schemes": ["https"],
        "securityDefinitions": {"K": {"type": "apiKey", "name": "X-Key", "in": "header"}},
        "security": [{"K": []}],
        "paths": {"/submit": {"post": {"operationId": "submit",
            "consumes": ["multipart/form-data"],
            "parameters": [
                {"name": "role", "in": "formData", "type": "string"},
                {"name": "accountId", "in": "formData", "type": "string"},
                {"name": "callbackUrl", "in": "formData", "type": "string"},
                {"name": "avatar", "in": "formData", "type": "file"},
            ],
            "responses": {"204": {"description": "ok"}, "401": {"description": "no"}}}}},
    }
    findings = make_doc(spec)
    mass = find(findings, "MASS-ASSIGNMENT", "POST /submit")
    assert len(mass) == 1 and any("role" in e for e in mass[0].evidence)
    assert len(find(findings, "BODY-OBJECT-ID", "POST /submit")) == 1
    assert len(find(findings, "SSRF-URL-FIELD", "POST /submit")) == 1
    upload = find(findings, "FILE-UPLOAD", "POST /submit")
    assert len(upload) == 1
    assert any("formData file parameter 'avatar'" in e for e in upload[0].evidence)


# --- cycle fixture ---------------------------------------------------------------

def test_circular_refs_terminate_and_still_audit_fields():
    findings = audit_fixture("cycle-openapi.json")
    mass = find(findings, "MASS-ASSIGNMENT", "POST /nodes")
    assert len(mass) == 1
    assert any("role" in e for e in mass[0].evidence)
    circular = find(findings, "REF-UNRESOLVED")
    assert len(circular) == 1
    assert any("AliasA" in e for e in circular[0].evidence)


def test_self_referential_schema_field_reported_once():
    hits = find(audit_fixture("cycle-openapi.json"), "MASS-ASSIGNMENT", "POST /nodes")
    role_mentions = [e for e in hits[0].evidence if e.startswith("role ")]
    assert len(role_mentions) == 1


# --- small inline specs for single-rule edges -------------------------------------

def _base_spec() -> dict:
    return {
        "openapi": "3.0.0",
        "info": {"title": "Unit API", "version": "1"},
        "servers": [{"url": "https://api.example.invalid"}],
        "components": {
            "securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}
        },
        "paths": {},
    }


def test_missing_auth_mutating_is_high_read_is_medium():
    spec = _base_spec()
    spec["paths"] = {
        "/things": {
            "get": {"operationId": "listThings", "responses": {"200": {"description": "ok"}}},
            "post": {"operationId": "makeThing", "responses": {"201": {"description": "ok"}}},
        }
    }
    findings = make_doc(spec)
    get_hit = find(findings, "AUTH-MISSING", "GET /things")
    post_hit = find(findings, "AUTH-MISSING", "POST /things")
    assert get_hit[0].severity == "medium"
    assert post_hit[0].severity == "high"
    # No credentials are referenced anywhere, so no 401 rule may fire.
    assert find(findings, "AUTH-NO-401") == []


def test_optional_auth_mixed_with_scheme():
    spec = _base_spec()
    spec["paths"] = {
        "/feed": {
            "get": {
                "operationId": "feed",
                "security": [{"BearerAuth": []}, {}],
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
            }
        }
    }
    hits = find(make_doc(spec), "AUTH-OPTIONAL", "GET /feed")
    assert len(hits) == 1


def test_oauth_implicit_flow_is_weak_scheme():
    spec = _base_spec()
    spec["components"]["securitySchemes"] = {
        "OAuth": {
            "type": "oauth2",
            "flows": {
                "implicit": {
                    "authorizationUrl": "https://idp.example.invalid/authorize",
                    "scopes": {},
                }
            },
        }
    }
    spec["paths"] = {
        "/me": {
            "get": {
                "operationId": "me",
                "security": [{"OAuth": []}],
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
            }
        }
    }
    hits = find(make_doc(spec), "AUTH-WEAK-SCHEME")
    assert len(hits) == 1 and hits[0].severity == "medium"


def test_undeclared_path_template_variable():
    spec = _base_spec()
    spec["security"] = [{"BearerAuth": []}]
    spec["paths"] = {
        "/things/{thingId}": {
            "get": {
                "operationId": "getThing",
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
            }
        }
    }
    hits = find(make_doc(spec), "PATH-PARAM-UNDECLARED", "GET /things/{thingId}")
    assert len(hits) == 1
    assert any("thingId" in e for e in hits[0].evidence)


def test_swagger_host_without_schemes_is_low():
    spec = {
        "swagger": "2.0",
        "info": {"title": "Old", "version": "1"},
        "host": "api.example.invalid",
        "securityDefinitions": {"K": {"type": "apiKey", "in": "header", "name": "X-Key"}},
        "security": [{"K": []}],
        "paths": {
            "/ping": {
                "get": {
                    "operationId": "ping",
                    "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
                }
            }
        },
    }
    hits = find(make_doc(spec), "SERVER-SCHEME-UNSPECIFIED")
    assert len(hits) == 1 and hits[0].severity == "low"
    assert find(make_doc(spec), "SERVER-HTTP") == []


def test_nested_and_allof_mass_assignment_fields():
    spec = _base_spec()
    spec["security"] = [{"BearerAuth": []}]
    spec["paths"] = {
        "/signup": {
            "post": {
                "operationId": "signup",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "allOf": [
                                    {"type": "object", "properties": {"name": {"type": "string"}}},
                                    {
                                        "type": "object",
                                        "properties": {
                                            "profile": {
                                                "type": "object",
                                                "properties": {"isAdmin": {"type": "boolean"}},
                                            }
                                        },
                                    },
                                ]
                            }
                        }
                    }
                },
                "responses": {"201": {"description": "ok"}, "401": {"description": "no"}},
            }
        }
    }
    hits = find(make_doc(spec), "MASS-ASSIGNMENT", "POST /signup")
    assert len(hits) == 1
    assert any("isAdmin" in e for e in hits[0].evidence)


# --- auth presence edge cases ---------------------------------------------------

def _get_spec(**overrides) -> dict:
    spec = _base_spec()
    spec["paths"] = {
        "/x": {
            "get": {
                "operationId": "getX",
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
            }
        }
    }
    spec.update(overrides)
    return spec


def test_global_empty_security_is_auth_missing_not_clean():
    spec = _get_spec(security=[])
    findings = make_doc(spec)
    hits = find(findings, "AUTH-MISSING", "GET /x")
    assert len(hits) == 1 and hits[0].severity == "medium"
    assert find(findings, "AUTH-EMPTY-OVERRIDE") == []
    assert any("root security = []" in e for e in hits[0].evidence)


def test_security_string_is_missing_not_empty_override():
    spec = _get_spec()
    spec["paths"]["/x"]["get"]["security"] = "BearerAuth"
    findings = make_doc(spec)
    hits = find(findings, "AUTH-MISSING", "GET /x")
    assert len(hits) == 1
    assert find(findings, "AUTH-EMPTY-OVERRIDE") == []
    assert any("not a list" in e for e in hits[0].evidence)


def test_security_entries_must_be_requirement_objects():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["security"] = ["BearerAuth"]
    hits = find(make_doc(spec), "AUTH-MISSING", "GET /x")
    assert len(hits) == 1
    assert any("not security requirement objects" in e for e in hits[0].evidence)


def test_default_and_4xx_responses_document_auth_failure():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"] = {
        "/a": {
            "get": {
                "operationId": "getA",
                "responses": {"200": {"description": "ok"}, "default": {"description": "d"}},
            }
        },
        "/b": {
            "get": {
                "operationId": "getB",
                "responses": {"200": {"description": "ok"}, "4XX": {"description": "d"}},
            }
        },
    }
    assert find(make_doc(spec), "AUTH-NO-401") == []


def test_mixed_response_key_types_do_not_crash():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["responses"] = {
        200: {"description": "ok"},
        "default": {"description": "d"},
    }
    findings = make_doc(spec)  # must not raise on sorted() of mixed key types
    assert find(findings, "AUTH-NO-401") == []


def test_response_content_wrong_type_does_not_crash():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["responses"]["200"] = {
        "description": "ok",
        "content": "oops",
    }
    findings = make_doc(spec)
    assert find(findings, "RESP-SENSITIVE-FIELD") == []


def test_allof_wrong_type_does_not_crash():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["post"] = {
        "operationId": "postX",
        "requestBody": {"content": {"application/json": {"schema": {"allOf": 5}}}},
        "responses": {"201": {"description": "ok"}, "401": {"description": "no"}},
    }
    findings = make_doc(spec)
    assert find(findings, "MASS-ASSIGNMENT") == []


def test_non_dict_operation_is_reported_not_silently_clean():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"] = "oops"
    spec["paths"]["/x"]["post"] = {
        "operationId": "postX",
        "responses": {"201": {"description": "ok"}, "401": {"description": "no"}},
    }
    findings = make_doc(spec)
    hits = find(findings, "SPEC-NODE-MALFORMED")
    assert len(hits) == 1
    assert any("paths./x.get" in e for e in hits[0].evidence)
    assert {f.rule_id for f in findings} == {"SPEC-NODE-MALFORMED"}


def test_wrong_top_level_shapes_do_not_crash():
    shapes = [
        {"openapi": "3.0.0", "info": "oops", "paths": []},
        {"openapi": "3.0.0", "info": {}, "paths": {"/x": {"get": {"operationId": "g"}}}},
        {"openapi": "3.0.0", "info": {}, "servers": {"url": "x"}, "paths": {}},
        {"openapi": "3.0.0", "info": {}, "security": {"BearerAuth": []}, "paths": {}},
        {"openapi": "3.0.0", "info": {}, "components": [], "paths": {}},
        {
            "openapi": "3.0.0",
            "info": {},
            "paths": {
                "/x": {
                    "get": {
                        "operationId": "g",
                        "parameters": "oops",
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        },
    ]
    for shape in shapes:
        assert isinstance(make_doc(shape), list)


# --- field matching traps ---------------------------------------------------------

def _post_with_schema(schema: dict) -> dict:
    spec = _base_spec()
    spec["security"] = [{"BearerAuth": []}]
    spec["paths"] = {
        "/x": {
            "post": {
                "operationId": "postX",
                "requestBody": {"content": {"application/json": {"schema": schema}}},
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
            }
        }
    }
    return spec


def test_credit_card_and_discount_code_are_not_mass_assignment():
    schema = {
        "type": "object",
        "properties": {
            "creditCardNumber": {"type": "string"},
            "discountCode": {"type": "string"},
            "creditBalance": {"type": "number"},
        },
    }
    hits = find(make_doc(_post_with_schema(schema)), "MASS-ASSIGNMENT", "POST /x")
    assert len(hits) == 1  # creditBalance still matches on the balance token
    joined = " ".join(hits[0].evidence)
    assert "creditBalance" in joined
    assert "creditCardNumber" not in joined
    assert "discountCode" not in joined


def test_price_id_reference_is_not_mass_assignment_but_price_is():
    ref_schema = {"type": "object", "properties": {"priceId": {"type": "string"}}}
    assert find(make_doc(_post_with_schema(ref_schema)), "MASS-ASSIGNMENT") == []
    amount_schema = {"type": "object", "properties": {"unitPrice": {"type": "number"}}}
    hits = find(make_doc(_post_with_schema(amount_schema)), "MASS-ASSIGNMENT", "POST /x")
    assert len(hits) == 1 and hits[0].severity == "medium"


def test_readonly_parent_excludes_nested_sensitive_field():
    schema = {
        "type": "object",
        "properties": {
            "profile": {
                "type": "object",
                "readOnly": True,
                "properties": {"role": {"type": "string"}},
            }
        },
    }
    assert find(make_doc(_post_with_schema(schema)), "MASS-ASSIGNMENT") == []


def test_ref_sibling_readonly_is_respected_in_31():
    spec = _post_with_schema(
        {
            "type": "object",
            "properties": {
                "holder": {"$ref": "#/components/schemas/RoleHolder", "readOnly": True}
            },
        }
    )
    spec["openapi"] = "3.1.0"  # 3.1 applies keywords sitting next to $ref
    spec["components"]["schemas"] = {
        "RoleHolder": {"type": "object", "properties": {"role": {"type": "string"}}}
    }
    assert find(make_doc(spec), "MASS-ASSIGNMENT") == []


def test_ref_sibling_readonly_is_ignored_in_30():
    # In OpenAPI 3.0 a $ref ignores its siblings, so the sibling readOnly does
    # not make holder.role server-owned; the field stays writable per spec.
    spec = _post_with_schema(
        {
            "type": "object",
            "properties": {
                "holder": {"$ref": "#/components/schemas/RoleHolder", "readOnly": True}
            },
        }
    )
    spec["components"]["schemas"] = {
        "RoleHolder": {"type": "object", "properties": {"role": {"type": "string"}}}
    }
    hits = find(make_doc(spec), "MASS-ASSIGNMENT", "POST /x")
    assert len(hits) == 1
    assert any("role" in e for e in hits[0].evidence)


def test_deprecated_string_false_is_not_deprecated():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["deprecated"] = "false"
    assert find(make_doc(spec), "OP-DEPRECATED") == []


def test_pattern_property_sensitive_field_is_found():
    schema = {"type": "object", "patternProperties": {"^role$": {"type": "string"}}}
    hits = find(make_doc(_post_with_schema(schema)), "MASS-ASSIGNMENT", "POST /x")
    assert len(hits) == 1
    assert any("role" in e for e in hits[0].evidence)


# --- uploads ---------------------------------------------------------------------

def test_binary_body_schema_without_properties_is_upload():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["post"] = {
        "operationId": "postX",
        "requestBody": {
            "content": {
                "application/json": {"schema": {"type": "string", "format": "binary"}}
            }
        },
        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
    }
    hits = find(make_doc(spec), "FILE-UPLOAD", "POST /x")
    assert len(hits) == 1
    assert any("binary request body schema" in e for e in hits[0].evidence)


def test_byte_format_is_not_file_upload():
    schema = {
        "type": "object",
        "properties": {"data": {"type": "string", "format": "byte"}},
    }
    assert find(make_doc(_post_with_schema(schema)), "FILE-UPLOAD") == []


def test_multipart_text_only_form_is_not_an_upload():
    # multipart/form-data is also the plain HTML form encoding. With only text
    # fields walked and no binary/file field, there is no upload surface.
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["post"] = {
        "operationId": "postX",
        "requestBody": {
            "content": {
                "multipart/form-data; boundary=x": {
                    "schema": {"type": "object", "properties": {"name": {"type": "string"}}}
                }
            }
        },
        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
    }
    assert find(make_doc(spec), "FILE-UPLOAD") == []


def test_multipart_with_binary_field_is_an_upload():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["post"] = {
        "operationId": "postX",
        "requestBody": {
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "photo": {"type": "string", "format": "binary"},
                        },
                    }
                }
            }
        },
        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
    }
    hits = find(make_doc(spec), "FILE-UPLOAD", "POST /x")
    assert len(hits) == 1
    assert any("multipart/form-data" in e for e in hits[0].evidence)


# --- schemes, headers, responses ---------------------------------------------------

def test_oauth_implicit_and_password_merge_into_one_finding():
    spec = _base_spec()
    spec["components"]["securitySchemes"] = {
        "OAuth": {
            "type": "oauth2",
            "flows": {
                "implicit": {"authorizationUrl": "https://idp.example.invalid/a", "scopes": {}},
                "password": {"tokenUrl": "https://idp.example.invalid/t", "scopes": {}},
            },
        }
    }
    spec["paths"] = {
        "/me": {
            "get": {
                "operationId": "me",
                "security": [{"OAuth": []}],
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
            }
        }
    }
    hits = find(make_doc(spec), "AUTH-WEAK-SCHEME")
    assert len(hits) == 1 and hits[0].severity == "medium"
    assert "implicit" in hits[0].what and "password" in hits[0].what


def test_tenant_header_is_id_param_but_request_id_header_is_not():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["parameters"] = [
        {"name": "X-Tenant-Id", "in": "header", "schema": {"type": "string"}},
        {"name": "X-Request-Id", "in": "header", "schema": {"type": "string"}},
    ]
    hits = find(make_doc(spec), "PARAM-OBJECT-ID", "GET /x")
    assert len(hits) == 1
    joined = " ".join(hits[0].evidence)
    assert "X-Tenant-Id" in joined
    assert "X-Request-Id" not in joined


def test_response_private_and_api_keys_flagged_but_cache_key_not():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["responses"] = {
        "200": {
            "description": "ok",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "privateKey": {"type": "string"},
                            "apiKey": {"type": "string"},
                            "cacheKey": {"type": "string"},
                        },
                    }
                }
            },
        },
        "401": {"description": "no"},
    }
    hits = find(make_doc(spec), "RESP-SENSITIVE-FIELD", "GET /x")
    assert len(hits) == 1
    assert hits[0].owasp.startswith("API3:")
    joined = " ".join(hits[0].evidence)
    assert "privateKey" in joined and "apiKey" in joined
    assert "cacheKey" not in joined


def test_writeonly_response_field_is_not_flagged():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["responses"] = {
        "200": {
            "description": "ok",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "passwordHash": {"type": "string", "writeOnly": True}
                        },
                    }
                }
            },
        },
        "401": {"description": "no"},
    }
    assert find(make_doc(spec), "RESP-SENSITIVE-FIELD") == []


# --- abuse resistance ----------------------------------------------------------------

def test_deeply_nested_schema_does_not_crash():
    schema: dict = {"type": "object", "properties": {"role": {"type": "string"}}}
    for _ in range(3000):
        schema = {"type": "object", "properties": {"a": schema}}
    findings = make_doc(_post_with_schema(schema))
    assert isinstance(findings, list)


def test_long_ref_chain_does_not_crash_and_audits_target():
    schemas: dict = {"a0": {"$ref": "#/components/schemas/a1"}}
    for index in range(1, 3000):
        schemas[f"a{index}"] = {"$ref": f"#/components/schemas/a{index + 1}"}
    schemas["a3000"] = {"type": "object", "properties": {"role": {"type": "string"}}}
    spec = _post_with_schema({"$ref": "#/components/schemas/a0"})
    spec["components"]["schemas"] = schemas
    hits = find(make_doc(spec), "MASS-ASSIGNMENT", "POST /x")
    assert len(hits) == 1
    assert any("role" in e for e in hits[0].evidence)


def test_superscript_pointer_segment_is_unresolved_not_a_crash():
    resolver = RefResolver({"a": [1, 2]})
    target, kind = resolver.lookup("#/a/²")
    assert target is None and kind == "unresolved"


# --- review wave 2: inventory gaps, body IDs, scheme pinning ----------------------

def test_body_scope_ids_are_flagged_but_catalog_refs_are_not():
    schema = {
        "type": "object",
        "properties": {
            "fromAccountId": {"type": "string"},
            "toAccountId": {"type": "string"},
            "productId": {"type": "string"},
            "account": {
                "type": "object",
                "properties": {"id": {"type": "string"}},
            },
        },
    }
    hits = find(make_doc(_post_with_schema(schema)), "BODY-OBJECT-ID", "POST /x")
    assert len(hits) == 1 and hits[0].severity == "medium"
    assert hits[0].owasp.startswith("API1:")
    joined = " ".join(hits[0].evidence)
    assert "fromAccountId" in joined and "toAccountId" in joined
    assert "productId" not in joined  # public catalog reference, no scope token


def test_readonly_body_id_is_not_a_body_object_id():
    schema = {
        "type": "object",
        "properties": {"accountId": {"type": "string", "readOnly": True}},
    }
    assert find(make_doc(_post_with_schema(schema)), "BODY-OBJECT-ID") == []


def test_webhook_operations_are_inventoried():
    spec = _base_spec()
    spec["openapi"] = "3.1.0"
    spec["security"] = [{"BearerAuth": []}]
    spec["webhooks"] = {
        "newOrder": {
            "post": {
                "operationId": "newOrderHook",
                "security": [],
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object",
                    "properties": {"role": {"type": "string"}, "accountId": {"type": "string"}},
                }}}},
                "responses": {"200": {"description": "ok"}},
            }
        }
    }
    spec["paths"] = {
        "/ping": {"get": {"operationId": "ping",
                  "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}
    }
    findings = make_doc(spec)
    assert len(find(findings, "AUTH-EMPTY-OVERRIDE", "POST webhook:newOrder")) == 1
    assert len(find(findings, "MASS-ASSIGNMENT", "POST webhook:newOrder")) == 1
    assert len(find(findings, "BODY-OBJECT-ID", "POST webhook:newOrder")) == 1


def test_path_item_http_server_is_one_finding_per_declaration():
    spec = _base_spec()
    spec["security"] = [{"BearerAuth": []}]
    spec["paths"] = {
        "/x": {
            "servers": [{"url": "http://api.example.invalid"}],
            "get": {"operationId": "getX",
                    "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}},
            "post": {"operationId": "postX",
                     "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}},
        }
    }
    hits = find(make_doc(spec), "SERVER-HTTP")
    assert len(hits) == 1
    assert hits[0].location == "paths./x.servers"
    assert hits[0].operation == ""


def test_templated_server_scheme_without_default_is_unspecified():
    spec = _base_spec()
    spec["servers"] = [{"url": "{scheme}://api.example.invalid/v1",
                        "variables": {"scheme": {"description": "s"}}}]
    spec["paths"] = {"/ping": {"get": {"operationId": "ping",
                     "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    hits = find(make_doc(spec), "SERVER-SCHEME-UNSPECIFIED")
    assert len(hits) == 1 and hits[0].severity == "low"
    assert find(make_doc(spec), "SERVER-HTTP") == []


def test_templated_server_scheme_defaults_are_pinned():
    spec = _base_spec()
    spec["paths"] = {"/ping": {"get": {"operationId": "ping",
                     "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    spec["servers"] = [{"url": "{scheme}://api.example.invalid/v1",
                        "variables": {"scheme": {"default": "https"}}}]
    assert find(make_doc(spec), "SERVER-HTTP") == []
    assert find(make_doc(spec), "SERVER-SCHEME-UNSPECIFIED") == []
    spec["servers"][0]["variables"]["scheme"]["default"] = "http"
    http_hits = find(make_doc(spec), "SERVER-HTTP")
    assert len(http_hits) == 1 and http_hits[0].severity == "high"  # auth scheme declared


def test_server_without_url_is_scheme_unspecified():
    spec = _base_spec()
    spec["servers"] = [{"description": "no url here"}]
    spec["paths"] = {"/ping": {"get": {"operationId": "ping",
                     "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    hits = find(make_doc(spec), "SERVER-SCHEME-UNSPECIFIED")
    assert len(hits) == 1


def test_oauth_and_oidc_http_endpoints_are_weak_schemes():
    spec = _base_spec()
    spec["openapi"] = "3.1.0"
    spec["components"]["securitySchemes"] = {
        "OAuth": {"type": "oauth2", "flows": {"authorizationCode": {
            "authorizationUrl": "http://idp.example.invalid/auth",
            "tokenUrl": "https://idp.example.invalid/token", "scopes": {}}}},
        "OIDC": {"type": "openIdConnect",
                 "openIdConnectUrl": "http://idp.example.invalid/.well-known"},
    }
    spec["security"] = [{"OAuth": []}]
    spec["paths"] = {"/me": {"get": {"operationId": "me", "security": [{"OAuth": []}],
                     "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    hits = find(make_doc(spec), "AUTH-WEAK-SCHEME")
    assert len(hits) == 2
    assert all(f.severity == "medium" for f in hits)


def test_response_credential_metadata_is_not_sensitive_but_reset_token_is():
    spec = _get_spec(security=[{"BearerAuth": []}])
    schema = {"type": "object", "properties": {
        "passwordChangedAt": {"type": "string"},
        "apiKeyCreatedAt": {"type": "string"},
        "passwordResetToken": {"type": "string"},
    }}
    spec["paths"]["/x"]["get"]["responses"] = {
        "200": {"description": "ok",
                "content": {"application/json": {"schema": schema}}},
        "401": {"description": "no"},
    }
    hits = find(make_doc(spec), "RESP-SENSITIVE-FIELD", "GET /x")
    assert len(hits) == 1
    joined = " ".join(hits[0].evidence)
    assert "passwordResetToken" in joined
    assert "passwordChangedAt" not in joined and "apiKeyCreatedAt" not in joined


def test_tenant_name_and_owner_email_are_not_mass_assignment():
    schema = {"type": "object", "properties": {
        "tenantName": {"type": "string"},
        "tenantSlug": {"type": "string"},
        "ownerEmail": {"type": "string"},
        "ownerName": {"type": "string"},
    }}
    assert find(make_doc(_post_with_schema(schema)), "MASS-ASSIGNMENT") == []
    bare = {"type": "object", "properties": {"owner": {"type": "string"}}}
    assert len(find(make_doc(_post_with_schema(bare)), "MASS-ASSIGNMENT")) == 1


def test_422_response_does_not_document_an_auth_failure():
    # Framework specs often document 422 for validation only. That must not
    # count as documenting how an auth failure is signalled; only a literal
    # 401/403, default, or the 4XX wildcard does.
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"] = {
        "/a": {"get": {"operationId": "getA",
               "responses": {"200": {"description": "ok"}, "422": {"description": "bad"}}}},
        "/b": {"get": {"operationId": "getB",
               "responses": {"200": {"description": "ok"}, "4XX": {"description": "err"}}}},
    }
    hits = find(make_doc(spec), "AUTH-NO-401")
    assert len(hits) == 1
    joined = " ".join(hits[0].evidence)
    assert "GET /a" in joined and "GET /b" not in joined


def test_auth_no_401_is_aggregated_into_one_finding():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"] = {
        "/a": {"get": {"operationId": "getA", "responses": {"200": {"description": "ok"}}}},
        "/b": {"get": {"operationId": "getB", "responses": {"200": {"description": "ok"}}}},
        "/c": {"get": {"operationId": "getC",
               "responses": {"200": {"description": "ok"}, "default": {"description": "d"}}}},
    }
    hits = find(make_doc(spec), "AUTH-NO-401")
    assert len(hits) == 1 and hits[0].operation == ""
    joined = " ".join(hits[0].evidence)
    assert "GET /a" in joined and "GET /b" in joined and "GET /c" not in joined


def test_lowercase_compound_and_digit_names_match():
    assert name_tokens("userid") == ["user", "id"]
    assert name_tokens("roleid") == ["role", "id"]
    assert name_tokens("admin123") == ["admin"]
    assert name_tokens("valid") == ["valid"]
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["parameters"] = [
        {"name": "userid", "in": "query", "schema": {"type": "string"}}
    ]
    assert len(find(make_doc(spec), "PARAM-OBJECT-ID", "GET /x")) == 1
    schema = {"type": "object", "properties": {"roleid": {"type": "string"}}}
    assert len(find(make_doc(_post_with_schema(schema)), "MASS-ASSIGNMENT")) == 1


def test_cookie_scope_id_is_an_object_id_param():
    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["parameters"] = [
        {"name": "tenantId", "in": "cookie", "schema": {"type": "string"}},
        {"name": "sessionId", "in": "cookie", "schema": {"type": "string"}},
    ]
    hits = find(make_doc(spec), "PARAM-OBJECT-ID", "GET /x")
    assert len(hits) == 1
    assert "tenantId" in " ".join(hits[0].evidence)


def test_uppercase_method_and_location_are_audited():
    spec = _base_spec()
    spec["security"] = [{"BearerAuth": []}]
    spec["paths"] = {
        "/things/{thingId}": {
            "GET": {
                "operationId": "getThing",
                "parameters": [{"name": "thingId", "in": "Path", "required": True,
                                "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"}},
            }
        }
    }
    findings = make_doc(spec)
    assert len(find(findings, "PARAM-OBJECT-ID", "GET /things/{thingId}")) == 1
    assert find(findings, "PATH-PARAM-UNDECLARED") == []


def test_webhook_only_spec_is_not_reported_as_pathless():
    spec = _base_spec()
    spec["openapi"] = "3.1.0"
    spec["paths"] = {}
    spec["webhooks"] = {"changed": {"post": {"operationId": "changedHook",
                        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    assert find(make_doc(spec), "SPEC-NO-PATHS") == []


def test_inconsistent_path_is_api8_not_api5():
    hits = find(audit_fixture("bad-openapi.yaml"), "AUTH-INCONSISTENT-PATH")
    assert len(hits) == 1
    assert hits[0].owasp.startswith("API8:")


# --- plural/compound forms of already-listed tokens ---------------------------

def test_name_tokens_plural_and_compound_listed_forms():
    assert name_tokens("roles") == ["role"]
    assert name_tokens("userIds") == ["user", "id"]
    assert name_tokens("userids") == ["user", "id"]
    assert name_tokens("userUuids") == ["user", "uuid"]
    assert name_tokens("apikey") == ["api", "key"]
    assert name_tokens("apikeys") == ["api", "key"]
    assert name_tokens("apiKeys") == ["api", "key"]
    assert name_tokens("superUser") == ["superuser"]
    # Harmless names that merely contain listed substrings stay whole.
    assert name_tokens("description") == ["description"]
    assert name_tokens("grid") == ["grid"]
    assert name_tokens("guide") == ["guide"]
    assert name_tokens("status") == ["status"]
    assert name_tokens("address") == ["address"]
    assert name_tokens("news") == ["news"]
    assert name_tokens("series") == ["series"]
    # Plurals beyond the reproduced set are not singularized.
    assert name_tokens("balances") == ["balances"]
    assert name_tokens("passwords") == ["passwords"]
    assert name_tokens("privatekey") == ["privatekey"]


def test_plural_compound_names_fire_same_rules_and_harmless_names_stay_clean():
    schema = {"type": "object", "properties": {
        "roles": {"type": "array"}, "userIds": {"type": "array"},
        "superUser": {"type": "boolean"}}}
    spec = _post_with_schema(schema)
    spec["paths"]["/x"]["post"]["parameters"] = [
        {"name": "userIds", "in": "query", "schema": {"type": "string"}},
        {"name": "apikey", "in": "query", "schema": {"type": "string"}},
    ]
    findings = make_doc(spec)
    mass = find(findings, "MASS-ASSIGNMENT", "POST /x")
    assert len(mass) == 1 and mass[0].severity == "high"
    joined = " ".join(mass[0].evidence)
    assert "roles" in joined and "superUser" in joined
    assert len(find(findings, "BODY-OBJECT-ID", "POST /x")) == 1
    assert len(find(findings, "PARAM-OBJECT-ID", "POST /x")) == 1
    assert len(find(findings, "PARAM-SENSITIVE-QUERY", "POST /x")) == 1

    resp_spec = _get_spec(security=[{"BearerAuth": []}])
    resp_spec["paths"]["/x"]["get"]["responses"] = {
        "200": {"description": "ok", "content": {"application/json": {"schema": {
            "type": "object", "properties": {
                "apikey": {"type": "string"}, "apiKeys": {"type": "array"}}}}}},
        "401": {"description": "no"},
    }
    resp_hits = find(make_doc(resp_spec), "RESP-SENSITIVE-FIELD", "GET /x")
    assert len(resp_hits) == 1
    assert len(find(make_doc(resp_spec), "RESP-SENSITIVE-FIELD")) == 1

    harmless = _post_with_schema({"type": "object", "properties": {
        "description": {"type": "string"}, "grid": {"type": "string"},
        "guide": {"type": "string"}}})
    harmless["paths"]["/x"]["post"]["parameters"] = [
        {"name": "description", "in": "query", "schema": {"type": "string"}},
        {"name": "grid", "in": "query", "schema": {"type": "string"}},
    ]
    assert find(make_doc(harmless), "MASS-ASSIGNMENT") == []
    assert find(make_doc(harmless), "PARAM-OBJECT-ID") == []
    assert find(make_doc(harmless), "PARAM-SENSITIVE-QUERY") == []
    assert find(make_doc(harmless), "BODY-OBJECT-ID") == []


def test_device_authorization_url_over_http_is_weak_scheme():
    spec = _base_spec()
    spec["openapi"] = "3.1.0"
    spec["components"]["securitySchemes"] = {
        "OAuth": {"type": "oauth2", "flows": {"deviceAuthorization": {
            "deviceAuthorizationUrl": "http://idp.example.invalid/device",
            "tokenUrl": "https://idp.example.invalid/token", "scopes": {}}}}}
    spec["security"] = [{"OAuth": []}]
    spec["paths"] = {"/me": {"get": {"operationId": "me", "security": [{"OAuth": []}],
                 "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    hits = find(make_doc(spec), "AUTH-WEAK-SCHEME")
    assert len(hits) == 1 and hits[0].severity == "medium"
    assert "deviceAuthorizationUrl" in hits[0].what


def test_31_path_item_and_parameter_ref_siblings_are_applied():
    spec = _base_spec()
    spec["openapi"] = "3.1.0"
    spec["security"] = [{"BearerAuth": []}]
    spec["components"]["pathItems"] = {"Thing": {"get": {
        "operationId": "getThing",
        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    spec["paths"] = {"/things/{thingId}": {
        "$ref": "#/components/pathItems/Thing",
        "servers": [{"url": "http://api.example.invalid"}],
        "parameters": [{"name": "thingId", "in": "path", "required": True,
                        "schema": {"type": "string"}}]}}
    findings = make_doc(spec)
    http_hits = find(findings, "SERVER-HTTP")
    assert len(http_hits) == 1
    assert http_hits[0].location == "paths./things/{thingId}.servers"
    assert find(findings, "PATH-PARAM-UNDECLARED") == []

    spec["openapi"] = "3.0.0"  # 3.0 ignores $ref siblings, exactly as before
    findings30 = make_doc(spec)
    assert len(find(findings30, "PATH-PARAM-UNDECLARED")) == 1
    assert find(findings30, "SERVER-HTTP") == []

    param_spec = _base_spec()
    param_spec["openapi"] = "3.1.0"
    param_spec["security"] = [{"BearerAuth": []}]
    param_spec["components"]["parameters"] = {
        "Q": {"name": "q", "in": "query", "schema": {"type": "string"}}}
    param_spec["paths"] = {"/x": {"get": {"operationId": "getX",
        "parameters": [{"$ref": "#/components/parameters/Q", "deprecated": True}],
        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    assert len(find(make_doc(param_spec), "PARAM-DEPRECATED", "GET /x")) == 1
    param_spec["openapi"] = "3.0.0"
    assert find(make_doc(param_spec), "PARAM-DEPRECATED") == []


def test_not_schema_fields_are_not_writable_and_not_binary():
    schema = {"type": "object",
              "not": {"properties": {"role": {"type": "string"}}},
              "if": {"properties": {"isAdmin": {"type": "boolean"}}}}
    hits = find(make_doc(_post_with_schema(schema)), "MASS-ASSIGNMENT", "POST /x")
    assert len(hits) == 1
    joined = " ".join(hits[0].evidence)
    assert "isAdmin" in joined
    assert "role ($.not.role)" not in joined

    binary_not = _post_with_schema({"not": {"type": "string", "format": "binary"}})
    assert find(make_doc(binary_not), "FILE-UPLOAD") == []


def test_auth_declared_severity_follows_readme_table():
    # Global [] names no scheme, so its empty override is medium, not high.
    spec = _get_spec(security=[])
    spec["paths"]["/x"]["get"]["security"] = []
    hits = find(make_doc(spec), "AUTH-EMPTY-OVERRIDE", "GET /x")
    assert len(hits) == 1 and hits[0].severity == "medium"

    spec = _get_spec(security=[{"BearerAuth": []}])
    spec["paths"]["/x"]["get"]["security"] = []
    hits = find(make_doc(spec), "AUTH-EMPTY-OVERRIDE", "GET /x")
    assert len(hits) == 1 and hits[0].severity == "high"

    # Root http server with a declared (but undefined) global scheme is high.
    spec = _base_spec()
    spec["servers"] = [{"url": "http://api.example.invalid"}]
    spec["components"]["securitySchemes"] = {}
    spec["security"] = [{"BearerAuth": []}]
    spec["paths"] = {"/x": {"get": {"operationId": "getX",
                 "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    hits = find(make_doc(spec), "SERVER-HTTP")
    assert len(hits) == 1 and hits[0].severity == "high"

    # Swagger http with a global scheme reference but no definitions is high.
    swagger = {
        "swagger": "2.0", "info": {"title": "Old", "version": "1"},
        "host": "api.example.invalid", "schemes": ["http"],
        "securityDefinitions": {}, "security": [{"K": []}],
        "paths": {"/ping": {"get": {"operationId": "ping",
                  "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}},
    }
    hits = find(make_doc(swagger), "SERVER-HTTP")
    assert len(hits) == 1 and hits[0].severity == "high"

    # Path/operation servers: a global security: [] does not drop the
    # severity, because an operation may override the global requirement
    # with its own. Servers carry no security of their own.
    spec = _base_spec()
    spec["components"]["securitySchemes"] = {}
    spec["security"] = []
    spec["servers"] = [{"url": "https://api.example.invalid"}]
    spec["paths"] = {"/x": {
        "servers": [{"url": "http://api.example.invalid"}],
        "get": {"operationId": "getX", "security": [{"BearerAuth": []}],
                "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    hits = find(make_doc(spec), "SERVER-HTTP", "")
    assert len(hits) == 1 and hits[0].severity == "high"

    spec = _base_spec()
    spec["components"]["securitySchemes"] = {}
    spec["security"] = []
    spec["paths"] = {"/x": {"get": {
        "operationId": "getX", "security": [{"BearerAuth": []}],
        "servers": [{"url": "http://api.example.invalid"}],
        "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    hits = find(make_doc(spec), "SERVER-HTTP", "GET /x")
    assert len(hits) == 1 and hits[0].severity == "high"


def test_external_ref_security_scheme_is_not_reported_undefined():
    spec = _base_spec()
    spec["components"]["securitySchemes"] = {
        "BearerAuth": {"$ref": "https://schemas.example.invalid/scheme.json"}}
    spec["security"] = [{"BearerAuth": []}]
    spec["paths"] = {"/x": {"get": {"operationId": "getX",
                 "security": [{"BearerAuth": []}],
                 "responses": {"200": {"description": "ok"}, "401": {"description": "no"}}}}}
    findings = make_doc(spec)
    assert len(find(findings, "REF-EXTERNAL")) == 1
    assert find(findings, "AUTH-UNDEFINED-SCHEME") == []


def test_non_object_server_entries_are_malformed_not_silently_dropped():
    root_spec = _get_spec(security=[{"BearerAuth": []}])
    root_spec["servers"] = ["http://api.example.invalid"]
    hits = find(make_doc(root_spec), "SPEC-NODE-MALFORMED")
    assert len(hits) == 1
    assert any("servers" in e for e in hits[0].evidence)
    assert find(make_doc(root_spec), "SERVER-HTTP") == []

    path_spec = _get_spec(security=[{"BearerAuth": []}])
    path_spec["paths"]["/x"]["servers"] = ["http://api.example.invalid"]
    hits = find(make_doc(path_spec), "SPEC-NODE-MALFORMED")
    assert any("paths./x.servers" in e for e in hits[0].evidence)

    op_spec = _get_spec(security=[{"BearerAuth": []}])
    op_spec["paths"]["/x"]["get"]["servers"] = ["http://api.example.invalid"]
    hits = find(make_doc(op_spec), "SPEC-NODE-MALFORMED")
    assert any("paths./x.get.servers" in e for e in hits[0].evidence)

    # An external $ref server is reported once, as REF-EXTERNAL, not also
    # as a malformed node for the same dropped entry.
    ext_spec = _get_spec(security=[{"BearerAuth": []}])
    ext_spec["servers"] = [{"$ref": "https://schemas.example.invalid/server.json"}]
    findings = make_doc(ext_spec)
    assert len(find(findings, "REF-EXTERNAL")) == 1
    assert find(findings, "SPEC-NODE-MALFORMED") == []

    dangling_spec = _get_spec(security=[{"BearerAuth": []}])
    dangling_spec["paths"]["/x"]["get"]["servers"] = [
        {"$ref": "#/components/servers/Missing"}]
    findings = make_doc(dangling_spec)
    assert len(find(findings, "REF-UNRESOLVED")) == 1
    assert find(findings, "SPEC-NODE-MALFORMED") == []

    # A $ref that resolves to a non-object is still a malformed server.
    bad_target_spec = _get_spec(security=[{"BearerAuth": []}])
    bad_target_spec["servers"] = [{"$ref": "#/components/servers/Bad"}]
    bad_target_spec["components"]["servers"] = {
        "Bad": "http://api.example.invalid"}
    assert len(find(make_doc(bad_target_spec), "SPEC-NODE-MALFORMED")) == 1
