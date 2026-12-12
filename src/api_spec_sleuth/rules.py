"""Security rules over a normalized spec document.

Every finding carries what was seen, why it matters, the evidence from the
spec itself, how to fix it, and the concrete test to run against the live
API. Findings are leads derived from the document alone: they say where to
look first, not what the server definitely does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from api_spec_sleuth.spec import (
    MUTATING_METHODS,
    Operation,
    Parameter,
    RefResolver,
    SpecDocument,
    _safe_repr,
    _safe_str,
)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITIES = tuple(SEVERITY_RANK)


@dataclass
class Finding:
    rule_id: str
    severity: str
    owasp: str
    title: str
    what: str
    why: str
    remediation: str
    test_action: str
    location: str = ""
    operation: str = ""
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "owasp": self.owasp,
            "title": self.title,
            "operation": self.operation or None,
            "location": self.location,
            "what": self.what,
            "why": self.why,
            "evidence": list(self.evidence),
            "remediation": self.remediation,
            "test_action": self.test_action,
        }


# Prefixes that turn a lowercase compound such as ``userid`` or ``roleid``
# into a known scope/noun plus ``id``. A fixed list keeps this from splitting
# words like ``valid`` (prefix ``val`` is deliberately absent).
COMPOUND_ID_PREFIXES = {
    "user", "account", "tenant", "org", "customer", "owner", "workspace",
    "company", "organization", "organisation", "item", "product", "order",
    "invoice", "booking", "group", "project", "session", "device", "client",
    "member", "employee", "role", "admin",
}

# Only the plural equivalences a reproduced miss proved are singularized:
# ids/uuids (userIds, userUuids), roles, and keys (apiKeys, where the
# camel split leaves a plural second token). Harmless words stay whole
# (description, grid, guide, status, address).
_PLURAL_TOKENS = {
    "ids": "id", "uuids": "uuid",
    "roles": "role", "keys": "key",
}


def name_tokens(name: str) -> list[str]:
    """Split a field/parameter name into whole tokens.

    ``userId`` -> [user, id], ``isAdmin`` -> [is, admin], ``identity`` ->
    [identity]. Matching on whole tokens keeps ``id`` from firing on
    ``identity`` or ``valid``. Trailing digits are dropped (``admin123`` ->
    [admin]) and known lowercase compounds split (``userid`` -> [user, id]).
    Plurals of listed tokens singularize (``roles`` -> [role],
    ``userIds`` -> [user, id]) and the concatenated ``apikey`` splits.
    """
    tokens: list[str] = []
    for part in re.split(r"[^A-Za-z0-9]+", name):
        if not part:
            continue
        for chunk in re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z]+[0-9]*|[0-9]+", part):
            token = chunk.lower()
            match = re.fullmatch(r"([a-z]{2,})[0-9]+", token)
            if match:
                token = match.group(1)
            if token in ("apikey", "apikeys"):
                tokens.extend(["api", "key"])
            elif token.endswith("uuids") and token[:-5] in COMPOUND_ID_PREFIXES:
                tokens.extend([token[:-5], "uuid"])
            elif token.endswith("ids") and token[:-3] in COMPOUND_ID_PREFIXES:
                tokens.extend([token[:-3], "id"])
            else:
                token = _PLURAL_TOKENS.get(token, token)
                if token.endswith("uuid") and token[:-4] in COMPOUND_ID_PREFIXES:
                    tokens.extend([token[:-4], "uuid"])
                elif token.endswith("id") and token[:-2] in COMPOUND_ID_PREFIXES:
                    tokens.extend([token[:-2], "id"])
                else:
                    tokens.append(token)
    merged: list[str] = []
    for token in tokens:
        if merged and merged[-1] == "super" and token == "user":
            merged[-1] = "superuser"
        else:
            merged.append(token)
    return merged


# Privilege/business fields a client should not normally set on itself.
# token -> severity weight; the strongest token decides the finding severity.
# Deliberately no "credit"/"discount": creditCardNumber and discountCode are
# normal client-supplied fields, and creditBalance still matches "balance".
SENSITIVE_FIELD_TOKENS: dict[str, str] = {
    "role": "high",
    "admin": "high",
    "superuser": "high",
    "permission": "high",
    "permissions": "high",
    "balance": "medium",
    "price": "medium",
    "verified": "medium",
    "approved": "medium",
    "tenant": "medium",
    "owner": "medium",
}

SENSITIVE_QUERY_TOKENS = {"password", "passwd", "secret", "token", "tokens", "secrets"}
RESPONSE_SENSITIVE_TOKENS = {"password", "passwd", "secret"}
URL_FIELD_TOKENS = {"url", "uri", "callback", "webhook"}
# Header IDs are only object references when they name a scope/owner. A bare
# X-Request-Id style header is tracing plumbing, not a BOLA lead.
HEADER_SCOPE_TOKENS = {
    "tenant", "account", "user", "org", "organization", "organisation",
    "owner", "customer", "workspace", "company",
}


def _scheme_names(security: list[Any] | None) -> list[str]:
    names: list[str] = []
    for entry in security or []:
        if isinstance(entry, dict):
            names.extend(_safe_str(key) for key in entry.keys())
    return names


def _has_optional_empty(security: list[Any] | None) -> bool:
    return any(isinstance(entry, dict) and not entry for entry in security or [])


def _is_credential_name(tokens: set[str]) -> bool:
    if tokens & SENSITIVE_QUERY_TOKENS:
        return True
    return {"api", "key"} <= tokens or {"private", "key"} <= tokens


RESPONSE_METADATA_TOKENS = {
    "changed", "change", "updated", "expires", "expiry", "expiration",
    "last", "modified", "created", "set",
}


def _is_response_sensitive(name: str, schema: dict[str, Any]) -> bool:
    if schema.get("writeOnly") is True:
        return False
    tokens = set(name_tokens(name))
    # Timestamp/policy metadata about a credential is not the credential:
    # passwordChangedAt and apiKeyCreatedAt are normal response fields. A
    # token-bearing name (passwordResetToken) stays sensitive.
    if tokens & RESPONSE_METADATA_TOKENS and "token" not in tokens:
        return False
    if tokens & RESPONSE_SENSITIVE_TOKENS:
        return True
    return {"api", "key"} <= tokens or {"private", "key"} <= tokens


def _field_hits(tokens: set[str]) -> set[str]:
    hits = tokens & set(SENSITIVE_FIELD_TOKENS)
    # priceId is a reference to a price list entry, not a client-set amount.
    if "price" in hits and "id" in tokens:
        hits.discard("price")
    # tenantName/tenantSlug and ownerEmail/ownerName are descriptive fields a
    # caller legitimately supplies; only tenant/owner references (or a bare
    # owner assignment) are mass-assignment leads.
    if "tenant" in hits and "id" not in tokens:
        hits.discard("tenant")
    if "owner" in hits and "id" not in tokens and tokens != {"owner"}:
        hits.discard("owner")
    return hits


def _walk_schema_fields(
    resolver: RefResolver,
    schema: Any,
    *,
    path: str = "$",
    stack: tuple[str, ...] = (),
    seen_ids: frozenset[int] = frozenset(),
    inherited_readonly: bool = False,
    depth: int = 0,
    honor_ref_siblings: bool = False,
) -> list[tuple[str, str, dict[str, Any]]]:
    """Yield (json-path, property-name, property-schema) for every object field.

    Cycle-safe both ways: $ref cycles are cut per branch, and object-id
    cycles (possible with YAML anchors) are cut by identity on the branch.
    Depth is capped so a pathological nested schema cannot exhaust the stack.
    A readOnly parent makes its whole subtree read-only for callers.
    """
    results: list[tuple[str, str, dict[str, Any]]] = []
    if depth > 80 or not isinstance(schema, dict):
        return results
    resolved = schema
    if "$ref" in schema:
        # A chain of pure $ref aliases is followed here; a cycle in that chain
        # is a broken reference. Recursion through properties/items is a
        # legitimate schema shape and is cut by object identity (seen_ids),
        # not reported as a broken ref.
        resolved, _ = _follow_ref(resolver, schema, ())
        if not isinstance(resolved, dict):
            return results
    if id(resolved) in seen_ids:
        return results
    seen = seen_ids | {id(resolved)}

    props = resolved.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            prop_path = f"{path}.{_safe_str(prop_name)}"
            target = prop_schema
            # OpenAPI 3.1 (JSON Schema 2020-12) applies keywords next to $ref;
            # in 3.0 and Swagger 2.0 those siblings are ignored, so a sibling
            # readOnly there must not hide a writable field.
            siblings: dict[str, Any] = {}
            if isinstance(prop_schema, dict) and "$ref" in prop_schema:
                target, _ = _follow_ref(resolver, prop_schema, ())
                if honor_ref_siblings:
                    siblings = {k: v for k, v in prop_schema.items() if k != "$ref"}
            if isinstance(target, dict):
                effective = {**target, **siblings} if siblings else target
                prop_readonly = inherited_readonly or effective.get("readOnly") is True
                stored = effective
                if prop_readonly and effective.get("readOnly") is not True:
                    stored = {**effective, "readOnly": True}
                results.append((prop_path, _safe_str(prop_name), stored))
                results.extend(
                    _walk_schema_fields(
                        resolver,
                        target,
                        path=prop_path,
                        stack=(),
                        seen_ids=seen,
                        inherited_readonly=prop_readonly,
                        depth=depth + 1,
                        honor_ref_siblings=honor_ref_siblings,
                    )
                )
    for key in (
        "items", "additionalProperties", "contains",
        "if", "then", "else", "propertyNames",
    ):
        child = resolved.get(key)
        if isinstance(child, dict):
            results.extend(
                _walk_schema_fields(
                    resolver,
                    child,
                    path=f"{path}.{key}",
                    stack=(),
                    seen_ids=seen,
                    inherited_readonly=inherited_readonly,
                    depth=depth + 1,
                    honor_ref_siblings=honor_ref_siblings,
                )
            )
    for key in ("allOf", "anyOf", "oneOf", "prefixItems"):
        children = resolved.get(key)
        if isinstance(children, list):
            for index, child in enumerate(children):
                if isinstance(child, dict):
                    results.extend(
                        _walk_schema_fields(
                            resolver,
                            child,
                            path=f"{path}.{key}[{index}]",
                            stack=(),
                            seen_ids=seen,
                            inherited_readonly=inherited_readonly,
                            depth=depth + 1,
                            honor_ref_siblings=honor_ref_siblings,
                        )
                    )
    for key in ("patternProperties", "dependentSchemas"):
        mapping = resolved.get(key)
        if isinstance(mapping, dict):
            for entry_name, entry_schema in mapping.items():
                target = entry_schema
                entry_siblings: dict[str, Any] = {}
                if isinstance(entry_schema, dict) and "$ref" in entry_schema:
                    target, _ = _follow_ref(resolver, entry_schema, ())
                    if honor_ref_siblings:
                        entry_siblings = {
                            k: v for k, v in entry_schema.items() if k != "$ref"
                        }
                if isinstance(target, dict):
                    effective = {**target, **entry_siblings} if entry_siblings else target
                    entry_path = f"{path}.{key}.{_safe_str(entry_name)}"
                    entry_readonly = (
                        inherited_readonly or effective.get("readOnly") is True
                    )
                    stored = effective
                    if entry_readonly and effective.get("readOnly") is not True:
                        stored = {**effective, "readOnly": True}
                    results.append((entry_path, _safe_str(entry_name), stored))
                    results.extend(
                        _walk_schema_fields(
                            resolver,
                            target,
                            path=entry_path,
                            stack=(),
                            seen_ids=seen,
                            inherited_readonly=entry_readonly,
                            depth=depth + 1,
                            honor_ref_siblings=honor_ref_siblings,
                        )
                    )
    return results


def _follow_ref(
    resolver: RefResolver, node: dict[str, Any], stack: tuple[str, ...]
) -> tuple[Any, tuple[str, ...]]:
    seen: set[str] = set(stack)
    current: Any = node
    while isinstance(current, dict) and "$ref" in current:
        ref = current.get("$ref")
        ref_text = ref if isinstance(ref, str) else ""
        if ref_text in seen:
            resolver._record(ref_text, "circular", f"circular $ref chain at {ref_text!r}")
            return None, tuple(seen)
        target, kind = resolver.lookup(ref)
        if kind is not None:
            return None, tuple(seen)
        seen.add(ref_text)
        current = target
    return current, tuple(seen)


def _is_binary_schema(schema: dict[str, Any]) -> bool:
    # format: binary is an octet stream. format: byte is base64 text in JSON,
    # not a file upload, so it deliberately does not count here.
    return _safe_str(schema.get("format", "")).strip().lower() == "binary"


def _has_binary_schema(
    resolver: RefResolver,
    schema: Any,
    *,
    seen_ids: frozenset[int] = frozenset(),
    depth: int = 0,
    honor_ref_siblings: bool = False,
) -> bool:
    """True if this schema or anything nested in it is a binary schema."""
    if depth > 80 or not isinstance(schema, dict):
        return False
    resolved = schema
    siblings: dict[str, Any] = {}
    if "$ref" in schema:
        resolved, _ = _follow_ref(resolver, schema, ())
        if not isinstance(resolved, dict):
            return False
        if honor_ref_siblings:
            siblings = {k: v for k, v in schema.items() if k != "$ref"}
    if id(resolved) in seen_ids:
        return False
    if _is_binary_schema(resolved) or (siblings and _is_binary_schema(siblings)):
        return True
    seen = seen_ids | {id(resolved)}
    props = resolved.get("properties")
    if isinstance(props, dict):
        for child in props.values():
            if _has_binary_schema(
                resolver, child, seen_ids=seen, depth=depth + 1,
                honor_ref_siblings=honor_ref_siblings,
            ):
                return True
    for key in (
        "items", "additionalProperties", "contains",
        "if", "then", "else", "propertyNames",
    ):
        child = resolved.get(key)
        if isinstance(child, dict) and _has_binary_schema(
            resolver, child, seen_ids=seen, depth=depth + 1,
            honor_ref_siblings=honor_ref_siblings,
        ):
            return True
    for key in ("allOf", "anyOf", "oneOf", "prefixItems"):
        children = resolved.get(key)
        if isinstance(children, list):
            for child in children:
                if isinstance(child, dict) and _has_binary_schema(
                    resolver, child, seen_ids=seen, depth=depth + 1,
                    honor_ref_siblings=honor_ref_siblings,
                ):
                    return True
    for key in ("patternProperties", "dependentSchemas"):
        mapping = resolved.get(key)
        if isinstance(mapping, dict):
            for child in mapping.values():
                if isinstance(child, dict) and _has_binary_schema(
                    resolver, child, seen_ids=seen, depth=depth + 1,
                    honor_ref_siblings=honor_ref_siblings,
                ):
                    return True
    return False


def _url_from_server(server: dict[str, Any]) -> str:
    url = _safe_str(server.get("url", "") or "")
    variables = server.get("variables")
    if isinstance(variables, dict):
        for var_name, var_obj in variables.items():
            default = (
                _safe_str((var_obj or {}).get("default", "")) if isinstance(var_obj, dict) else ""
            )
            url = url.replace("{" + _safe_str(var_name) + "}", default)
    return url


def _scheme_unspecified(server: dict[str, Any]) -> bool:
    """True when the scheme is a template variable without an http(s) default
    (or the server has no url at all), so the transport cannot be pinned from
    the document. A relative url inherits the host scheme and stays quiet."""
    raw_url = _safe_str(server.get("url", "") or "")
    if not raw_url:
        return True
    if "://" not in raw_url:
        return False
    scheme_part = raw_url.split("://", 1)[0]
    match = re.search(r"\{([^}]+)\}", scheme_part)
    if not match:
        return False
    variables = server.get("variables")
    var_obj = variables.get(match.group(1)) if isinstance(variables, dict) else None
    default = _safe_str(var_obj.get("default", "")) if isinstance(var_obj, dict) else ""
    return default.strip().lower() not in ("http", "https")


def _operation_label(op: Operation) -> str:
    return op.label


def audit(doc: SpecDocument) -> list[Finding]:
    findings: list[Finding] = []
    resolver = doc.resolver
    # Only OpenAPI 3.1 applies keywords sitting next to a $ref.
    honor_ref_siblings = doc.kind == "openapi3" and doc.version.startswith("3.1")
    # Auth is declared when a scheme exists or a global requirement names
    # one. A global security: [] names nothing, so it declares no auth.
    global_scheme_names = _scheme_names(doc.global_security)
    auth_declared = bool(doc.security_schemes) or bool(global_scheme_names)
    unresolved_schemes = getattr(doc, "unresolved_security_schemes", set())

    def add(finding: Finding) -> None:
        findings.append(finding)

    # --- server-level rules -------------------------------------------------
    if doc.kind == "openapi3":
        for index, server in enumerate(doc.servers):
            url = _url_from_server(server)
            if url.lower().startswith("http://"):
                severity = "high" if auth_declared else "medium"
                add(Finding(
                    rule_id="SERVER-HTTP", severity=severity,
                    owasp="API8:2023 Security Misconfiguration",
                    title="Server URL uses plain HTTP",
                    what=f"Server {url!r} is declared over http://, not https://.",
                    why=("Credentials and bearer tokens sent to this server cross the network in "
                        "cleartext and can be read or altered on path. A spec that publishes an "
                        "http server usually means clients really call it that way."),
                    evidence=[f"servers[{index}].url = {url!r}"],
                    remediation=("Serve the API over HTTPS only, redirect or reject http://, and "
                        "remove the http URL from the spec."),
                    test_action=("Open the http URL, follow a call that carries an Authorization "
                        "header, and check whether the header is sent before any redirect and "
                        "whether the redirect target is HTTPS."),
                    location=f"servers[{index}].url",
                ))
            elif _scheme_unspecified(server):
                add(Finding(
                    rule_id="SERVER-SCHEME-UNSPECIFIED", severity="low",
                    owasp="API8:2023 Security Misconfiguration",
                    title="Server URL scheme is not pinned to HTTPS",
                    what=("Server URL uses a template variable for the scheme without an "
                        "https default, or declares no url, so the transport is left "
                        "to whoever instantiates the template."),
                    why=("Clients built from this spec may fall back to plain HTTP, and "
                        "testers cannot tell from the document whether cleartext is "
                        "expected."),
                    evidence=[f"servers[{index}] = {_safe_repr(server.get('url'))}"],
                    remediation=("Give the scheme variable an https default, or write "
                        "the https URL directly."),
                    test_action=("Instantiate the server template the way a client builder "
                        "would and confirm which scheme it actually uses."),
                    location=f"servers[{index}].url",
                ))
        for location, server in doc.path_servers:
            url = _url_from_server(server)
            if url.lower().startswith("http://"):
                # Path servers carry no security of their own, and an
                # operation below may override a global security: [] with
                # its own requirement, so a global [] alone does not drop
                # this to medium (the pre-existing rule).
                severity = (
                    "high" if doc.security_schemes or doc.global_security_present else "medium"
                )
                add(Finding(
                    rule_id="SERVER-HTTP", severity=severity,
                    owasp="API8:2023 Security Misconfiguration",
                    title="Path server URL uses plain HTTP",
                    what=f"Server {url!r} declared on a path item is over http://, not https://.",
                    why=("Path item servers replace the root servers for the operations "
                        "below them, so credentials for those operations cross the "
                        "network in cleartext."),
                    evidence=[f"{location} = {url!r}"],
                    remediation=("Use an https:// server URL on the path item, or remove "
                        "the override so the root https servers apply."),
                    test_action=("Call an operation below this path item over the http URL "
                        "with a credential and check whether it is sent before any redirect."),
                    location=location,
                ))
            elif _scheme_unspecified(server):
                add(Finding(
                    rule_id="SERVER-SCHEME-UNSPECIFIED", severity="low",
                    owasp="API8:2023 Security Misconfiguration",
                    title="Path server URL scheme is not pinned to HTTPS",
                    what=("A path item server uses a template variable for the scheme "
                        "without an https default, or declares no url."),
                    why=("Path item servers replace the root servers, so an unpinned "
                        "scheme here decides the transport for every operation below."),
                    evidence=[f"{location} = {_safe_repr(server.get('url'))}"],
                    remediation=("Give the scheme variable an https default, or write "
                        "the https URL directly."),
                    test_action=("Instantiate the server template the way a client builder "
                        "would and confirm which scheme it actually uses."),
                    location=location,
                ))
    elif doc.kind == "swagger2":
        if "http" in doc.swagger_schemes:
            severity = "high" if auth_declared else "medium"
            base = (
                f"http://{doc.swagger_host}{doc.swagger_base_path}"
                if doc.swagger_host
                else doc.swagger_base_path
            )
            add(Finding(
                rule_id="SERVER-HTTP", severity=severity,
                owasp="API8:2023 Security Misconfiguration",
                title="Server scheme includes plain HTTP",
                what=f"The Swagger 2.0 schemes list includes http (base: {base!r}).",
                why=("Credentials and bearer tokens sent to this server cross the network in "
                    "cleartext and can be read or altered on path."),
                evidence=[
                    f"schemes = {doc.swagger_schemes!r}",
                    f"host = {doc.swagger_host!r}",
                    f"basePath = {doc.swagger_base_path!r}",
                ],
                remediation="Serve the API over HTTPS only and list only https in schemes.",
                test_action=("Open the http URL and check whether credentials are sent before any "
                    "redirect to HTTPS."),
                location="schemes",
            ))
        elif doc.swagger_host and not doc.swagger_schemes:
            add(Finding(
                rule_id="SERVER-SCHEME-UNSPECIFIED", severity="low",
                owasp="API8:2023 Security Misconfiguration",
                title="Host declared without a scheme",
                what=("The spec declares a host but no schemes, so the transport is left to the "
                    "client default."),
                why=("Clients built from this spec may default to HTTP, and testers cannot "
                    "tell from the document whether cleartext is expected."),
                evidence=[f"host = {doc.swagger_host!r}", "schemes is absent"],
                remediation="Declare schemes: [https] explicitly.",
                test_action=("Generate or inspect a client from this spec and confirm which scheme "
                    "it uses by default."),
                location="host",
            ))

    # --- security scheme rules ----------------------------------------------
    for name, scheme in sorted(doc.security_schemes.items()):
        stype = _safe_str(scheme.get("type", "")).lower()
        where = (
            f"securitySchemes.{name}"
            if doc.kind == "openapi3"
            else f"securityDefinitions.{name}"
        )
        problems: list[tuple[str, str, str]] = []  # (severity, what, why)
        if stype == "apikey" and _safe_str(scheme.get("in", "")).lower() == "query":
            problems.append(("medium",
                f"API key {name!r} is passed in the query string "
                f"(name={_safe_repr(scheme.get('name'))}).",
                ("Query strings land in access logs, proxy logs, browser history, and analytics. "
                    "Anyone with a log line gets the key.")))
        if stype == "http" and _safe_str(scheme.get("scheme", "")).lower() == "basic":
            problems.append(("low",
                f"Scheme {name!r} is HTTP Basic authentication.",
                ("Basic auth sends credentials on every request (base64 is not encryption) and "
                    "gives clients no token expiry to rely on. Acceptable only over HTTPS with "
                    "short-lived credentials.")))
        if stype == "oauth2":
            flows = scheme.get("flows") if isinstance(scheme.get("flows"), dict) else {}
            flow_name = _safe_str(scheme.get("flow", "")).lower()  # Swagger 2.0
            if "implicit" in flows or flow_name == "implicit":
                problems.append(("medium",
                    f"OAuth2 scheme {name!r} enables the implicit flow.",
                    ("Implicit flow exposes access tokens in redirect URLs and is deprecated for "
                        "this reason; tokens leak into history and logs.")))
            if "password" in flows or flow_name == "password":
                problems.append(("low",
                    f"OAuth2 scheme {name!r} enables the resource owner password flow.",
                    ("Password flow ties the client to raw user passwords and is deprecated in "
                        "OAuth 2.1. Prefer authorization code with PKCE.")))
            flow_objects: list[tuple[str, dict[str, Any]]] = [
                (_safe_str(fn), fo) for fn, fo in flows.items() if isinstance(fo, dict)
            ]
            if not flow_objects and flow_name:
                flow_objects = [(flow_name, scheme)]  # Swagger 2.0: urls sit on the scheme
            for flow_label, flow_obj in flow_objects:
                for url_key in ("authorizationUrl", "tokenUrl", "refreshUrl",
                                "deviceAuthorizationUrl"):
                    url_value = flow_obj.get(url_key)
                    if isinstance(url_value, str) and url_value.lower().startswith("http://"):
                        problems.append(("medium",
                            f"OAuth2 scheme {name!r} {flow_label} flow uses {url_key} "
                            f"over http:// ({url_value!r}).",
                            ("Authorization and token endpoints reached over cleartext can "
                                "be intercepted or spoofed on path, which turns a redirect "
                                "or token response into attacker-controlled input.")))
                        break
        if stype == "openidconnect":
            issuer_url = scheme.get("openIdConnectUrl")
            if isinstance(issuer_url, str) and issuer_url.lower().startswith("http://"):
                problems.append(("medium",
                    f"OpenID Connect scheme {name!r} discovery URL is over http:// "
                    f"({issuer_url!r}).",
                    ("Discovery over cleartext lets an on-path attacker substitute a "
                        "fake issuer document and steer clients to attacker keys.")))
        if problems:
            # One finding per scheme even when several weaknesses apply.
            severity = max((p[0] for p in problems), key=lambda s: SEVERITY_RANK[s])
            add(Finding(
                rule_id="AUTH-WEAK-SCHEME", severity=severity,
                owasp="API2:2023 Broken Authentication", title=(f"Weak authentication scheme: "
                    f"{name}"),
                what=" ".join(p[1] for p in problems),
                why=" ".join(p[2] for p in problems),
                evidence=[f"{where} = {_safe_repr(scheme)}"],
                remediation=("Move API keys to a header, drop implicit/password flows in favour "
                    "of authorization code with PKCE, avoid Basic auth where a token "
                    "scheme works, and serve every OAuth/OpenID Connect endpoint over HTTPS."),
                test_action=("Check where the credential appears (URL vs header), how often it "
                    "rotates, and whether a leaked log line or redirect URL contains it."),
                location=where,
            ))

    # Global security referencing undefined schemes: report once, at spec level.
    if doc.global_security_present:
        unknown = {
            n for n in _scheme_names(doc.global_security)
            if n not in doc.security_schemes and n not in unresolved_schemes
        }
        undefined = sorted(unknown)
        if undefined:
            add(Finding(
                rule_id="AUTH-UNDEFINED-SCHEME", severity="medium",
                owasp="API2:2023 Broken Authentication", title=("Global security references "
                    "undefined schemes"),
                what=(f"Top-level security requires {', '.join(undefined)}, but no such scheme is "
                    f"declared."),
                why=("Clients and testers cannot tell how to authenticate, and the mismatch often "
                    "means the documented auth is not what the server enforces."),
                evidence=[f"security = {_safe_repr(doc.global_security)}"],
                remediation=("Declare every referenced scheme under securitySchemes (OpenAPI 3) or "
                    "securityDefinitions (Swagger 2.0), or remove the stale reference."),
                test_action=("Call an operation with and without credentials and compare against "
                    "what the global requirement says."),
                location="security",
            ))

    # Operation servers: as for path servers, a global security: [] does
    # not by itself prove this operation sends no credentials, because the
    # operation may declare its own requirement over the global one.
    has_any_auth = bool(doc.security_schemes) or doc.global_security_present

    # --- per-operation rules --------------------------------------------------
    path_security: dict[tuple[str, str], dict[str, str]] = {}
    no_auth_doc_ops: list[tuple[str, str]] = []  # (label, declared responses)

    for op in doc.operations:
        label = _operation_label(op)
        location_prefix = f"{op.source}.{op.path}.{op.method}"
        effective = doc.effective_security(op)
        scheme_names = _scheme_names(effective)
        if scheme_names:
            security_key = ",".join(sorted(scheme_names))
        elif effective is None:
            security_key = "<none>"
        else:
            security_key = "<optional/none>"
        path_security.setdefault((op.source, op.path), {})[op.method] = security_key

        # Auth presence.
        malformed_entries = (
            isinstance(effective, list)
            and len(effective) > 0
            and not scheme_names
            and not _has_optional_empty(effective)
        )
        no_requirement = (
            effective is None
            or (isinstance(effective, list) and len(effective) == 0)
            or malformed_entries
        )
        if (
            op.security_present
            and isinstance(op.security, list)
            and isinstance(effective, list)
            and len(effective) == 0
        ):
            severity = "high" if global_scheme_names else "medium"
            add(Finding(
                rule_id="AUTH-EMPTY-OVERRIDE", severity=severity,
                owasp="API2:2023 Broken Authentication", title=("Operation opts out of "
                    "authentication (security: [])"),
                what=("The operation sets security: [], which explicitly removes authentication "
                    "for this operation."),
                why=("An empty security list overrides any global requirement. If the server "
                    "honours it, anyone can call this operation with no credentials at all."),
                evidence=[f"{location_prefix}.security = []"] + (
                    [(f"global security = {_safe_repr(doc.global_security)}")]
                    if doc.global_security_present else [("no global security declared")]
                ),
                remediation=("Remove the security: [] override unless the endpoint is deliberately "
                    "public. For deliberately public endpoints, keep the override and document why "
                    "it is safe unauthenticated."),
                test_action=("Call the operation with no credentials and with a low-privilege "
                    "account. Confirm whether it succeeds and whether the data/actions it exposes "
                    "are safe to expose."),
                location=f"{location_prefix}.security", operation=label,
            ))
        elif no_requirement:
            severity = "high" if op.method in MUTATING_METHODS else "medium"
            if malformed_entries:
                missing_what = (
                    "The security requirement on this operation is not a list of "
                    "requirement objects, so no usable credential is documented."
                )
                missing_evidence = [
                    f"{location_prefix}.security entries are not security requirement objects"
                ]
            elif op.security_present and op.security is None:
                missing_what = (
                    "The operation declares a security value that is not a list, so no "
                    "usable credential is documented."
                )
                missing_evidence = [
                    f"{location_prefix}.security is present but is not a list "
                    f"(got {type(op.raw.get('security')).__name__})"
                ]
            elif isinstance(effective, list) and len(effective) == 0:
                missing_what = (
                    "Neither the operation nor the spec root declares a security requirement for "
                    "this operation."
                )
                missing_evidence = [
                    f"{location_prefix}.security is absent",
                    f"root security = {_safe_repr(doc.global_security)}",
                ]
            else:
                missing_what = (
                    "Neither the operation nor the spec root declares a security requirement for "
                    "this operation."
                )
                missing_evidence = [
                    f"{location_prefix}.security is absent",
                    "root security is absent",
                ]
            add(Finding(
                rule_id="AUTH-MISSING", severity=severity,
                owasp="API2:2023 Broken Authentication", title=("Operation has no authentication "
                    "requirement"),
                what=missing_what,
                why=("There is no documented credential a client must present. If the server "
                    "matches the document, the operation is callable anonymously; mutating "
                    "anonymous operations are the priority to verify first."),
                evidence=missing_evidence,
                remediation=("Declare a global security requirement, or an explicit per-operation "
                    "requirement, for every operation that is not deliberately public."),
                test_action=("Call the operation unauthenticated. If it requires a credential the "
                    "spec does not mention, note the spec/server mismatch as its own finding."),
                location=location_prefix, operation=label,
            ))
        elif _has_optional_empty(effective):
            add(Finding(
                rule_id="AUTH-OPTIONAL", severity="medium",
                owasp="API2:2023 Broken Authentication", title=("Authentication is optional "
                    "(security includes {})"),
                what=("The security requirement includes an empty object ({}), so authentication "
                    "is optional for this operation."),
                why=("With [{}] or [{Scheme}, {}] the server must serve the operation both ways. "
                    "Anything the authenticated variant returns or allows may also be reachable "
                    "anonymously, and the two variants often differ in data exposure."),
                evidence=[f"{location_prefix}.security = {_safe_repr(effective)}"],
                remediation=("Decide whether the endpoint is public or authenticated. If it must "
                    "serve anonymous callers, strip the anonymous variant down to non-sensitive "
                    "behaviour and document the difference."),
                test_action=("Call the operation anonymously and authenticated. Diff status codes "
                    "and response bodies; test mutating calls in both variants."),
                location=f"{location_prefix}.security", operation=label,
            ))

        # Undefined schemes referenced by this operation's own security.
        if op.security_present and scheme_names:
            undefined = sorted(
                {n for n in scheme_names
                 if n not in doc.security_schemes and n not in unresolved_schemes}
            )
            if undefined:
                add(Finding(
                    rule_id="AUTH-UNDEFINED-SCHEME", severity="medium",
                    owasp="API2:2023 Broken Authentication", title=("Operation references "
                        "undefined security schemes"),
                    what=(f"This operation requires {', '.join(undefined)}, which the spec never "
                        f"declares."),
                    why=("The required credential cannot be constructed from the document, which "
                        "usually means the documented requirement is stale or unenforced."),
                    evidence=[f"{location_prefix}.security = {_safe_repr(effective)}"],
                    remediation=("Declare the schemes or correct the requirement to a declared "
                        "scheme."),
                    test_action=("Try each declared scheme and no scheme; record which credential, "
                        "if any, the server actually accepts."),
                    location=f"{location_prefix}.security", operation=label,
                ))

        # Authed operation that never documents an auth failure.
        if scheme_names and not _has_optional_empty(effective):
            response_keys = {_safe_str(k).strip().lower() for k in op.responses.keys()}
            # Only a literal 401/403, a default, or the 4XX range wildcard
            # documents an auth failure. A lone 422 (validation) or 404 does
            # not: matching every 4xx code would hide exactly the gap this
            # rule exists to surface.
            auth_documented = any(
                key in ("401", "403", "default", "4xx") for key in response_keys
            )
            if not auth_documented:
                # Collected and reported once after the loop: specs built by
                # frameworks routinely document only success responses, and
                # one low finding per operation buries every real finding.
                declared = ", ".join(sorted(_safe_str(k) for k in op.responses.keys())) or "none"
                no_auth_doc_ops.append((label, declared))

        # Operation-level HTTP servers on OpenAPI 3.
        if op.servers:
            http_servers = [u for u in (_url_from_server(s) for s in op.servers) if u.lower().startswith("http://")]
            if http_servers:
                add(Finding(
                    rule_id="SERVER-HTTP", severity="high" if has_any_auth else "medium",
                    owasp="API8:2023 Security Misconfiguration", title=("Operation server uses "
                        "plain HTTP"),
                    what="This operation's own servers list includes an http:// URL.",
                    why="Credentials sent to this operation cross the network in cleartext.",
                    evidence=[f"{location_prefix}.servers url = {u!r}" for u in http_servers],
                    remediation="Use an https:// server URL for this operation.",
                    test_action=("Call the http URL with a credential and check whether it is sent "
                        "before any redirect."),
                    location=f"{location_prefix}.servers", operation=label,
                ))
            elif any(_scheme_unspecified(s) for s in op.servers):
                add(Finding(
                    rule_id="SERVER-SCHEME-UNSPECIFIED", severity="low",
                    owasp="API8:2023 Security Misconfiguration", title=("Operation server "
                        "scheme is not pinned to HTTPS"),
                    what=("This operation's servers list leaves the scheme to a template "
                        "variable without an https default, or declares no url."),
                    why="Credentials sent to this operation may cross the network in cleartext.",
                    evidence=[
                        f"{location_prefix}.servers url = {_safe_repr(s.get('url'))}"
                        for s in op.servers if _scheme_unspecified(s)
                    ],
                    remediation="Use an https:// server URL for this operation.",
                    test_action=("Instantiate the server template the way a client builder "
                        "would and confirm which scheme it actually uses."),
                    location=f"{location_prefix}.servers", operation=label,
                ))

        # Identity / inventory.
        if not op.operation_id:
            add(Finding(
                rule_id="OPID-MISSING", severity="low",
                owasp="API9:2023 Improper Inventory Management", title=("Operation has no "
                    "operationId"),
                what="The operation declares no operationId.",
                why=("Client code generators collide or invent names, and test evidence cannot "
                    "reference the operation stably across spec versions."),
                evidence=[f"{location_prefix} has no operationId"],
                remediation="Give every operation a unique, stable operationId.",
                test_action=("Use METHOD + templated path as the reference in notes and retest "
                    "evidence until an operationId exists."),
                location=location_prefix, operation=label,
            ))
        if op.deprecated:
            add(Finding(
                rule_id="OP-DEPRECATED", severity="low",
                owasp="API9:2023 Improper Inventory Management", title=("Deprecated operation "
                    "still in the spec"),
                what=("The operation is marked deprecated: true but remains part of the documented "
                    "API."),
                why=("Deprecated operations are often undeprecated in practice: still routed, less "
                    "reviewed, and missing fixes applied to the replacement. They are prime "
                    "shadow-API candidates."),
                evidence=[f"{location_prefix}.deprecated = true"],
                remediation=("Confirm the operation is actually disabled, or remove it from the "
                    "spec and the server."),
                test_action=("Call the deprecated operation and its replacement with the same "
                    "credentials. Compare behaviour and check whether the old path still accepts "
                    "writes."),
                location=f"{location_prefix}.deprecated", operation=label,
            ))
        if op.method == "trace":
            add(Finding(
                rule_id="METHOD-TRACE", severity="low",
                owasp="API8:2023 Security Misconfiguration", title="TRACE method documented",
                what="The spec documents a TRACE operation.",
                why=("TRACE echoes the request back, which has historically aided cross-site "
                    "tracing attacks. Most servers should not expose it at all."),
                evidence=[f"{location_prefix} (TRACE)"],
                remediation=("Do not document or enable TRACE; remove the operation if the server "
                    "does not need it."),
                test_action=("Send an OPTIONS or TRACE request to the live path in scope and "
                    "confirm the server refuses TRACE (405) rather than echoing headers."),
                location=location_prefix, operation=label,
            ))
        deprecated_params = [p for p in op.parameters if p.deprecated]
        if deprecated_params:
            add(Finding(
                rule_id="PARAM-DEPRECATED", severity="low",
                owasp="API9:2023 Improper Inventory Management", title=("Deprecated parameters "
                    "still accepted"),
                what="Parameters marked deprecated: true are still part of the operation contract.",
                why=("Deprecated parameters are frequently still parsed server-side; an old name "
                    "for a sensitive value can bypass validation added to its replacement."),
                evidence=[f"{p.location} parameter {p.name!r}" for p in deprecated_params],
                remediation=("Remove deprecated parameters server-side once clients have migrated, "
                    "or document the removal version."),
                test_action=("Send the deprecated parameter alongside its replacement and compare "
                    "which value the server uses."),
                location=location_prefix, operation=label,
            ))

        # Object-ID parameters (path/query, plus scope headers/cookies such as
        # X-Tenant-Id). Whole-token match on id/uuid; headers and cookies also
        # need a scope/owner token so X-Request-Id style tracing stays quiet.
        def _is_id_param(param: Parameter) -> bool:
            tokens = set(name_tokens(param.name))
            if param.location in ("path", "query"):
                return bool({"id", "uuid"} & tokens)
            if param.location in ("header", "cookie"):
                return "id" in tokens and bool(tokens & HEADER_SCOPE_TOKENS)
            return False

        id_params: list[Parameter] = [p for p in op.parameters if _is_id_param(p)]
        template_vars = re.findall(r"\{([^}]+)\}", op.path)
        declared_path_names = {p.name for p in op.parameters if p.location == "path"}
        undeclared = [v for v in template_vars if v not in declared_path_names]
        if undeclared:
            add(Finding(
                rule_id="PATH-PARAM-UNDECLARED", severity="low",
                owasp="API9:2023 Improper Inventory Management", title=("Path template variables "
                    "with no parameter declaration"),
                what=(f"Path variables {', '.join(undeclared)} have no matching parameter "
                    f"declaration."),
                why=("The most security-relevant inputs on the operation are undocumented: no "
                    "type, no required flag, and no schema for a tester to reason about."),
                evidence=[f"path = {op.path!r}", f"undeclared: {', '.join(undeclared)}"],
                remediation=("Declare every path template variable as a required path parameter "
                    "with an explicit schema."),
                test_action=("Treat each undeclared variable as an object reference and include it "
                    "in broken-access-control tests."),
                location=location_prefix, operation=label,
            ))
        if id_params:
            path_ids = [p for p in id_params if p.location == "path"]
            severity = "high" if op.method in MUTATING_METHODS and path_ids else "medium"
            add(Finding(
                rule_id="PARAM-OBJECT-ID", severity=severity,
                owasp="API1:2023 Broken Object Level Authorization", title=("Operation takes raw "
                    "object identifiers"),
                what="Parameters that look like object IDs: " + ", ".join((f"{p.location} "
                    f"{p.name!r}") for p in id_params) + ".",
                why=("Every ID the client supplies is a candidate for broken object level "
                    "authorization: swapping in another user's or tenant's ID is the first test "
                    "for these parameters. The spec alone cannot prove the server checks "
                    "ownership, hence a lead, not a verdict."),
                evidence=[
                    f"{p.location} parameter {p.name!r} (required={p.required})"
                    for p in id_params
                ],
                remediation=("Server-side, verify ownership/tenant of every referenced object on "
                    "every request and return 404 or 403 for objects the caller does not own. Do "
                    "not rely on unguessable IDs."),
                test_action=("With two test accounts, replay each operation using the other "
                    "account's ID in every position (path, query, body, headers). Expect 403/404; "
                    "record any 200 with the other account's data."),
                location=location_prefix, operation=label,
            ))

        # Credentials in query strings.
        sensitive_query = [
            p for p in op.parameters
            if p.location == "query" and _is_credential_name(set(name_tokens(p.name)))
        ]
        if sensitive_query:
            add(Finding(
                rule_id="PARAM-SENSITIVE-QUERY", severity="high",
                owasp="API2:2023 Broken Authentication", title=("Credential-like parameter in the "
                    "query string"),
                what=(
                    "Query parameters that look like credentials: "
                    + ", ".join(p.name for p in sensitive_query)
                    + "."
                ),
                why=("Query strings are stored in logs, proxies, analytics, and browser history. A "
                    "password, token, or secret in the URL is effectively published to every log "
                    "pipeline the request passes through."),
                evidence=[f"query parameter {p.name!r}" for p in sensitive_query],
                remediation=("Move credentials to the Authorization header or request body over "
                    "HTTPS, and treat any credential already sent in a URL as exposed."),
                test_action=("Confirm the parameter is accepted from the query string, then check "
                    "which log lines (proxy, server, analytics) retain the full URL."),
                location=location_prefix, operation=label,
            ))

        # Request body walk: mass-assignment fields, URL fields, uploads.
        sensitive_fields: list[str] = []
        body_id_fields: list[str] = []
        field_severity = "info"
        url_fields: list[str] = []
        binary_fields: list[str] = []
        walked_field_count = 0
        for request_schema in op.request_schemas:
            binary_before = len(binary_fields)
            for field_path, field_name, field_schema in _walk_schema_fields(
                resolver, request_schema.schema, path="$",
                honor_ref_siblings=honor_ref_siblings,
            ):
                walked_field_count += 1
                tokens = set(name_tokens(field_name))
                # Scope object references embedded in the body (fromAccountId,
                # $.account.id). Catalog references such as productId carry no
                # scope token and stay quiet; readOnly fields are not supplied
                # by the client at all.
                if (
                    field_schema.get("readOnly") is not True
                    and tokens & {"id", "uuid"}
                ):
                    path_tokens: set[str] = set()
                    for segment in re.findall(r"[A-Za-z0-9]+", field_path):
                        path_tokens.update(name_tokens(segment))
                    if (tokens | path_tokens) & HEADER_SCOPE_TOKENS:
                        body_id_fields.append(f"{field_name} ({field_path})")
                hits = _field_hits(tokens)
                if hits and field_schema.get("readOnly") is not True:
                    weight = (
                        "high"
                        if any(SENSITIVE_FIELD_TOKENS[t] == "high" for t in hits)
                        else "medium"
                    )
                    if SEVERITY_RANK[weight] > SEVERITY_RANK[field_severity]:
                        field_severity = weight
                    sensitive_fields.append(f"{field_name} ({field_path})")
                if tokens & URL_FIELD_TOKENS or field_name.lower() in (
                    "next", "redirect", "returnurl", "callbackurl"
                ):
                    if field_name not in url_fields:
                        url_fields.append(field_name)
                if _is_binary_schema(field_schema):
                    binary_fields.append(f"{field_name} ({field_path})")
            if len(binary_fields) == binary_before and _has_binary_schema(
                resolver, request_schema.schema,
                honor_ref_siblings=honor_ref_siblings,
            ):
                binary_fields.append("binary request body schema")
        # Swagger 2.0 formData fields are parameters, not a schema.
        form_fields = [p for p in op.parameters if p.location == "formData"]
        for param in form_fields:
            tokens = set(name_tokens(param.name))
            hits = _field_hits(tokens)
            if hits:
                weight = (
                    "high"
                    if any(SENSITIVE_FIELD_TOKENS[t] == "high" for t in hits)
                    else "medium"
                )
                if SEVERITY_RANK[weight] > SEVERITY_RANK[field_severity]:
                    field_severity = weight
                sensitive_fields.append(f"{param.name} (formData parameter)")
            if "id" in tokens and tokens & HEADER_SCOPE_TOKENS:
                body_id_fields.append(f"{param.name} (formData parameter)")
            if tokens & URL_FIELD_TOKENS:
                url_fields.append(param.name)

        if sensitive_fields:
            seen: list[str] = []
            for item in sensitive_fields:
                if item not in seen:
                    seen.append(item)
            add(Finding(
                rule_id="MASS-ASSIGNMENT", severity=field_severity,
                owasp="API3:2023 Broken Object Property Level Authorization", title=("Writable "
                    "privilege or business fields in request body"),
                what=(
                    "The request schema lets the client set sensitive fields: "
                    + ", ".join(seen)
                    + "."
                ),
                why=("If this operation is reachable by a lower-privileged user, setting "
                    "role/admin/permission fields escalates privilege, and setting balance/price "
                    "fields corrupts business data. readOnly fields are excluded, so these are "
                    "genuinely writable per the spec."),
                evidence=seen,
                remediation=("Split input schemas per role: accept only fields the caller is "
                    "allowed to set, ignore or reject privileged fields from lower-privilege "
                    "callers, and mark server-owned fields readOnly."),
                test_action=("As a low-privilege user, set each listed field to a privileged value "
                    "(for example role=admin, a flipped admin flag, an altered price or balance) "
                    "and check whether the stored object reflects it."),
                location=location_prefix, operation=label,
            ))

        if body_id_fields:
            seen_body_ids: list[str] = []
            for item in body_id_fields:
                if item not in seen_body_ids:
                    seen_body_ids.append(item)
            add(Finding(
                rule_id="BODY-OBJECT-ID", severity="medium",
                owasp="API1:2023 Broken Object Level Authorization", title=("Request body takes "
                    "raw object identifiers"),
                what=(
                    "Body fields that look like references to another user's or tenant's "
                    "object: " + ", ".join(seen_body_ids) + "."
                ),
                why=("Identifiers embedded in the body are the references testers most "
                    "often miss: a handler that trusts a body account/user/tenant ID "
                    "without an ownership check lets one tenant act on another tenant's "
                    "objects. The spec alone cannot prove the check exists."),
                evidence=seen_body_ids,
                remediation=("Derive the acting account/tenant from the authenticated "
                    "principal server-side, and verify ownership of every ID the body "
                    "names before using it."),
                test_action=("With two test accounts, replay the operation swapping each "
                    "listed body field (including nested ones) to the other account's ID. "
                    "Expect 403/404; record any success against the other account's object."),
                location=location_prefix, operation=label,
            ))

        # URL-shaped fields from parameters (body fields handled above).
        for param in op.parameters:
            if param.location in ("query", "header") and (
                set(name_tokens(param.name)) & URL_FIELD_TOKENS
                or param.name.lower() in ("next", "redirect", "returnurl")
            ):
                if param.name not in url_fields:
                    url_fields.append(param.name)
        if url_fields:
            add(Finding(
                rule_id="SSRF-URL-FIELD", severity="low",
                owasp="API7:2023 Server Side Request Forgery", title=("URL or callback field "
                    "accepted from the client"),
                what=(
                    "Fields that look like URLs/callbacks supplied by the client: "
                    + ", ".join(sorted(set(url_fields)))
                    + "."
                ),
                why=("If the server fetches, redirects to, or allows these values without "
                    "allow-listing, they become SSRF or open-redirect leads. A field name alone "
                    "proves nothing, which is why this stays low."),
                evidence=sorted(set(url_fields)),
                remediation=("Allow-list outbound hosts/schemes server-side, block private ranges, "
                    "and never redirect to an unvalidated client-supplied URL."),
                test_action=("Supply an in-scope test URL you control and internal-range URLs, and "
                    "observe whether the server fetches or redirects to them."),
                location=location_prefix, operation=label,
            ))

        # File upload surface.
        def _media_base(value: str) -> str:
            return value.split(";")[0].strip().lower()

        media = {_media_base(m) for m in op.request_media_types} | {
            _media_base(c) for c in op.consumes
        }
        file_params = [
            p
            for p in op.parameters
            if p.location == "formData" and p.param_type.lower() == "file"
        ]
        upload_evidence: list[str] = []
        # multipart/form-data is also the plain form encoding. It only counts
        # as an upload surface when a file/binary field is present, or when no
        # fields could be walked at all (then a file field may be hiding).
        has_plain_fields = walked_field_count > 0 or bool(form_fields)
        if "multipart/form-data" in media and (
            binary_fields or file_params or not has_plain_fields
        ):
            upload_evidence.append("request content type multipart/form-data")
        if "application/octet-stream" in media:
            upload_evidence.append("request content type application/octet-stream")
        upload_evidence.extend(
            f if f == "binary request body schema" else f"binary field {f}" for f in binary_fields
        )
        upload_evidence.extend(f"formData file parameter {p.name!r}" for p in file_params)
        if upload_evidence:
            add(Finding(
                rule_id="FILE-UPLOAD", severity="medium",
                owasp="API4:2023 Unrestricted Resource Consumption", title=("File upload accepted "
                    "by this operation"),
                what="The operation accepts uploaded files.",
                why=("Uploads need size limits, content-type checks, and safe storage. The spec "
                    "rarely documents limits, so the live server must be checked for unbounded "
                    "size, executable content types, and serving uploads back as active content."),
                evidence=sorted(set(upload_evidence)),
                remediation=("Enforce size/count limits, validate content type by inspection (not "
                    "extension alone), store outside the web root with random names, and serve "
                    "with a safe content type."),
                test_action=("Upload oversized files, double-extension and content-type-spoofed "
                    "files, and an HTML/SVG payload; check storage location and how the file is "
                    "served back."),
                location=location_prefix, operation=label,
            ))

        # Sensitive fields in responses.
        response_fields: list[str] = []
        for status, response_node in op.responses.items():
            response = resolver.deref(response_node)
            if not isinstance(response, dict):
                continue
            schemas: list[Any] = []
            if doc.kind == "openapi3":
                content = response.get("content")
                if isinstance(content, dict):
                    for media_obj in content.values():
                        if isinstance(media_obj, dict) and media_obj.get("schema") is not None:
                            schemas.append(media_obj["schema"])
            elif isinstance(response.get("schema"), dict):
                schemas.append(response["schema"])
            for schema in schemas:
                for _path, field_name, field_schema in _walk_schema_fields(
                    resolver, schema, honor_ref_siblings=honor_ref_siblings
                ):
                    if _is_response_sensitive(field_name, field_schema):
                        item = f"{field_name} (response {_safe_str(status)})"
                        if item not in response_fields:
                            response_fields.append(item)
        if response_fields:
            add(Finding(
                rule_id="RESP-SENSITIVE-FIELD", severity="medium",
                owasp="API3:2023 Broken Object Property Level Authorization",
                title=("Credential-like fields in response schema"),
                what=(
                    "Response schemas include credential-like fields: "
                    + ", ".join(response_fields)
                    + "."
                ),
                why=("If the server populates these fields, password hashes or secrets leak to "
                    "anyone who can call the operation. A login response returning a session token "
                    "is normal; password/secret fields are not."),
                evidence=response_fields,
                remediation=("Remove password, hash, and secret fields from response schemas and "
                    "serializer output entirely; they should never leave the server."),
                test_action=("Call the operation as each test role and inspect raw response bodies "
                    "for the listed fields and any hash-looking values."),
                location=f"{location_prefix}.responses", operation=label,
            ))

    # --- authenticated operations with no documented auth failure (one finding)
    if no_auth_doc_ops:
        add(Finding(
            rule_id="AUTH-NO-401", severity="low",
            owasp="API2:2023 Broken Authentication", title=("Authenticated operations document "
                "no 401/403 response"),
            what=(f"{len(no_auth_doc_ops)} authenticated operation(s) document neither a 401 "
                "nor a 403 response (a default or 4XX response also counts)."),
            why=("Clients and testers cannot tell how the server signals missing or "
                "insufficient credentials, and an undocumented auth failure often means "
                "failures fall through to generic errors that leak detail."),
            evidence=[f"{label}: declared responses: {declared}"
                      for label, declared in no_auth_doc_ops],
            remediation=("Document 401 (unauthenticated) and 403 (authenticated but not "
                "allowed) responses for every authenticated operation."),
            test_action=("Call each listed operation without credentials and with a "
                "wrong-privilege account; record actual status codes and error bodies."),
            location="paths",
        ))

    # --- duplicate operationIds (merged per id) ------------------------------
    by_op_id: dict[str, list[Operation]] = {}
    for op in doc.operations:
        if op.operation_id:
            by_op_id.setdefault(op.operation_id, []).append(op)
    for op_id, ops in sorted(by_op_id.items()):
        if len(ops) > 1:
            add(Finding(
                rule_id="OPID-DUPLICATE", severity="medium",
                owasp="API9:2023 Improper Inventory Management", title=(f"Duplicate operationId: "
                    f"{op_id}"),
                what=f"operationId {op_id!r} is used by {len(ops)} operations.",
                why=("Client code generators collide, and findings/retest evidence cannot "
                    "tell which operation was tested. Duplicates also hide renamed or shadow "
                    "operations in diffs."),
                evidence=[op.label for op in ops],
                remediation=("Give each operation a unique operationId and keep IDs stable across "
                    "versions."),
                test_action=("Reference operations by METHOD + path in evidence; ask the client "
                    "which of the duplicated operations each test result belongs to."),
                location="paths",
            ))

    # --- per-path security inconsistency (authed vs authed, different schemes)
    for (source, path), methods in sorted(path_security.items()):
        values = set(methods.values())
        if len(values) < 2 or "<none>" in values or "<optional/none>" in values:
            continue
        detail = ", ".join(f"{m.upper()}: {v}" for m, v in sorted(methods.items()))
        add(Finding(
            rule_id="AUTH-INCONSISTENT-PATH", severity="low",
            owasp="API8:2023 Security Misconfiguration", title=("Same path, different "
                "security schemes per method"),
            what="Methods on this path authenticate with different schemes.",
            why=("Divergent schemes per method often mean one method was added later under a "
                "different auth stack, and the weaker path is skipped in reviews focused on the "
                "main method."),
            evidence=[detail],
            remediation=("Use one documented scheme per resource unless a method genuinely needs a "
                "different one, and document why."),
            test_action=("Test every method on the path with each scheme and with no credentials; "
                "record where the weakest method sits."),
            location=f"{source}.{path}",
        ))

    # --- malformed entries that had to be skipped (merged into one finding) ----------
    malformed_locations = list(dict.fromkeys(doc.malformed_nodes))
    if malformed_locations:
        add(Finding(
            rule_id="SPEC-NODE-MALFORMED", severity="medium",
            owasp="API9:2023 Improper Inventory Management", title=("Malformed entries skipped "
                "during parsing"),
            what=("Some path, operation, or parameter entries were not objects and were skipped, "
                "so they were not audited."),
            why=("A skipped operation is a coverage hole, not a clean result. Silently dropping "
                "it would make a broken spec look safe."),
            evidence=malformed_locations,
            remediation=("Fix the listed entries so each is an object, then re-run the audit."),
            test_action=("Re-run the tool on the corrected spec and confirm this finding is gone "
                "before relying on the rest of the checklist."),
            location="paths",
        ))

    # --- broken $refs (merged per distinct ref) -------------------------------
    for ref, issue in sorted(resolver.issues.items()):
        if issue.kind == "external":
            add(Finding(
                rule_id="REF-EXTERNAL", severity="info",
                owasp="API9:2023 Improper Inventory Management", title=("External $ref cannot be "
                    "resolved offline"),
                what=f"Reference {ref!r} points outside this file and was not resolved.",
                why=("Fields hiding behind the external schema were not audited. The schema may be "
                    "fine, but the tester should know coverage stopped here."),
                evidence=[issue.detail, f"$ref = {ref!r}"],
                remediation=("Bundle the spec (all local refs) before handing it over for "
                    "assessment."),
                test_action=("Request a bundled spec, or audit the external schema separately once "
                    "obtained."),
                location=ref,
            ))
        else:
            label = "Circular $ref chain" if issue.kind == "circular" else "Unresolved local $ref"
            add(Finding(
                rule_id="REF-UNRESOLVED", severity="medium",
                owasp="API9:2023 Improper Inventory Management", title=label,
                what=f"Reference {ref!r} does not resolve to a target in this document.",
                why=("Whatever sits behind the reference was not audited, and a dangling reference "
                    "usually means the handed-over spec is older than the running server."),
                evidence=[issue.detail, f"$ref = {ref!r}"],
                remediation=("Fix the reference or bundle the current spec from the server's "
                    "source of truth."),
                test_action=("Ask the client for a rebuilt spec; treat operations using this "
                    "ref as unaudited until then."),
                location=ref,
            ))

    if not doc.path_count and not any(op.source == "webhooks" for op in doc.operations):
        add(Finding(
            rule_id="SPEC-NO-PATHS", severity="medium",
            owasp="API9:2023 Improper Inventory Management", title="Spec declares no paths",
            what="The document has no paths (or paths is empty/missing).",
            why=("There is no operation inventory to test against; a spec with zero operations "
                "cannot be the real API contract."),
            evidence=["paths is missing or empty"],
            remediation="Supply the full spec, including every operation.",
            test_action=("Confirm with the client that this is the complete contract before "
                "planning tests from it."),
            location="paths",
        ))

    rank = {s: i for i, s in enumerate(SEVERITY_RANK)}
    findings.sort(key=lambda f: (-rank[f.severity], f.rule_id, f.operation, f.location))
    return findings
