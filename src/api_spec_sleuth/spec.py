"""Loading and normalizing OpenAPI 3.0/3.1 and Swagger 2.0 documents.

Only local ``$ref`` values (``#/...`` JSON Pointers) are resolved. External
references are recorded and left in place. Resolution is cycle-safe: a pure
``$ref`` alias cycle resolves to nothing instead of looping forever, while a
schema that references itself through ``properties`` is still walkable.
"""

from __future__ import annotations

import codecs
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import yaml

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MUTATING_METHODS = {"post", "put", "patch", "delete"}
MAX_SPEC_BYTES = 10 * 1024 * 1024


class SpecParseError(ValueError):
    """Raised when a file cannot be parsed into a mapping at all."""


def _safe_str(value: Any) -> str:
    # Spec values are untrusted: str() of a deeply nested container raises
    # RecursionError, and of an integer with too many digits raises ValueError.
    try:
        return str(value)
    except (RecursionError, ValueError):
        return f"<{type(value).__name__}>"


def _safe_repr(value: Any) -> str:
    try:
        return repr(value)
    except (RecursionError, ValueError):
        return f"<{type(value).__name__}>"


@dataclass
class RefIssue:
    ref: str
    kind: str  # "external" | "unresolved" | "circular"
    detail: str


class RefResolver:
    """Resolves local JSON Pointer refs against the root document."""

    def __init__(self, root: dict[str, Any]) -> None:
        self.root = root
        self.issues: dict[str, RefIssue] = {}

    def _record(self, ref: str, kind: str, detail: str) -> None:
        if ref not in self.issues:
            self.issues[ref] = RefIssue(ref=ref, kind=kind, detail=detail)

    def lookup(self, ref: Any) -> tuple[Any, str | None]:
        """Return ``(target, issue_kind)``. ``issue_kind`` is None on success."""
        if not isinstance(ref, str) or not ref:
            return None, "unresolved"
        if not ref.startswith("#"):
            self._record(ref, "external", "non-local $ref cannot be resolved offline")
            return None, "external"
        pointer = ref[1:]
        if pointer in ("", "/"):
            return self.root, None
        if not pointer.startswith("/"):
            # Fragment-style refs such as "#/..." are the only ones used by
            # OpenAPI; anything else (plain-name fragments) is unsupported.
            self._record(ref, "unresolved", f"unsupported ref form: {ref!r}")
            return None, "unresolved"
        node: Any = self.root
        for raw_segment in pointer.lstrip("/").split("/"):
            segment = unquote(raw_segment).replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and segment in node:
                node = node[segment]
            elif isinstance(node, list) and segment.isascii() and segment.isdigit():
                # int() of a segment with thousands of digits raises ValueError.
                digits = segment.lstrip("0") or "0"
                if len(digits) > 18 or int(digits) >= len(node):
                    self._record(ref, "unresolved", f"no target for $ref {ref!r}")
                    return None, "unresolved"
                node = node[int(digits)]
            else:
                self._record(ref, "unresolved", f"no target for $ref {ref!r}")
                return None, "unresolved"
        return node, None

    def deref(self, node: Any, _seen: frozenset[str] = frozenset()) -> Any:
        """Follow a ``$ref`` chain. Returns None if the chain cannot resolve."""
        seen = set(_seen)
        current = node
        while isinstance(current, dict) and "$ref" in current:
            ref = current.get("$ref")
            ref_text = ref if isinstance(ref, str) else ""
            if ref_text in seen:
                self._record(
                    ref_text or "<invalid $ref>",
                    "circular",
                    f"circular $ref chain at {ref_text!r}",
                )
                return None
            target, kind = self.lookup(ref)
            if kind is not None:
                return None
            seen.add(ref_text)
            current = target
        return current


def load_document(path: str | Path) -> dict[str, Any]:
    """Parse a JSON or YAML spec file. Raises SpecParseError on failure."""
    spec_path = Path(path)
    try:
        size = spec_path.stat().st_size
    except OSError as exc:
        raise SpecParseError(f"cannot read spec file: {exc}") from exc
    if size > MAX_SPEC_BYTES:
        raise SpecParseError(
            f"spec file is too large ({size} bytes, limit {MAX_SPEC_BYTES})"
        )
    try:
        raw_bytes = spec_path.read_bytes()
    except OSError as exc:
        raise SpecParseError(f"cannot read spec file: {exc}") from exc
    try:
        if raw_bytes.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            text = raw_bytes.decode("utf-16")
        else:
            text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SpecParseError(f"spec file is not valid UTF-8/UTF-16 text: {exc}") from exc
    if not text.strip():
        raise SpecParseError("spec file is empty")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        # ValueError covers JSONDecodeError and integers with too many digits.
        try:
            data = yaml.safe_load(text)
        except (yaml.YAMLError, ValueError, RecursionError) as exc:
            raise SpecParseError(f"cannot parse spec as JSON or YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise SpecParseError(
            f"top level of spec is {type(data).__name__}, expected a mapping/object"
        )
    return data


@dataclass
class Parameter:
    name: str
    location: str  # path | query | header | cookie | body | formData
    required: bool = False
    deprecated: bool = False
    schema: dict[str, Any] | None = None
    param_type: str = ""  # Swagger 2.0 primitive type, e.g. "file"
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class RequestSchema:
    location: str  # e.g. requestBody.content.application/json.schema
    schema: Any
    media_type: str = ""


@dataclass
class Operation:
    method: str
    path: str
    operation_id: str = ""
    deprecated: bool = False
    security_present: bool = False
    security: list[Any] | None = None
    parameters: list[Parameter] = field(default_factory=list)
    request_schemas: list[RequestSchema] = field(default_factory=list)
    request_media_types: list[str] = field(default_factory=list)
    responses: dict[str, Any] = field(default_factory=dict)
    servers: list[dict[str, Any]] | None = None  # operation-level override (3.x)
    consumes: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    source: str = "paths"  # "paths" | "webhooks" (OpenAPI 3.1 top-level webhooks)

    @property
    def label(self) -> str:
        where = f"webhook:{self.path}" if self.source == "webhooks" else self.path
        return f"{self.method.upper()} {where}"


@dataclass
class SpecDocument:
    raw: dict[str, Any]
    kind: str  # "openapi3" | "swagger2" | "unsupported" | "unknown"
    version: str
    title: str
    resolver: RefResolver
    operations: list[Operation] = field(default_factory=list)
    path_count: int = 0
    servers: list[dict[str, Any]] = field(default_factory=list)
    security_schemes: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Scheme names declared by $ref whose target could not be resolved
    # (external or dangling). They are declared, so they are not undefined.
    unresolved_security_schemes: set[str] = field(default_factory=set)
    global_security_present: bool = False
    global_security: list[Any] = field(default_factory=list)
    swagger_schemes: list[str] = field(default_factory=list)
    swagger_host: str = ""
    swagger_base_path: str = ""
    malformed_nodes: list[str] = field(default_factory=list)
    # (location, server object) for servers declared on a path item, which
    # replace the root servers for every operation below that path item.
    path_servers: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def effective_security(self, op: Operation) -> list[Any] | None:
        """Security requirements that actually apply to an operation.

        Returns None when the spec sets no security anywhere, or when the
        operation declares a security value that is not a list. An explicit
        empty list on the operation is preserved: it opts out of global auth.
        """
        if op.security_present:
            return op.security if isinstance(op.security, list) else None
        if self.global_security_present:
            return self.global_security
        return None


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_bool(value: Any) -> bool:
    return value is True


def _deref_with_ref_siblings(doc: SpecDocument, node: Any) -> Any:
    """Resolve a node, applying $ref siblings only in OpenAPI 3.1.

    In 3.1 (JSON Schema 2020-12) keywords next to $ref apply, with the
    sibling winning over the target. In 3.0 and Swagger 2.0 siblings are
    ignored, matching how schema properties are already handled.
    """
    resolved = doc.resolver.deref(node)
    honor = doc.kind == "openapi3" and doc.version.startswith("3.1")
    if honor and isinstance(node, dict) and "$ref" in node and isinstance(resolved, dict):
        siblings = {key: value for key, value in node.items() if key != "$ref"}
        if siblings:
            return {**resolved, **siblings}
    return resolved


def _ref_already_reported(resolver: RefResolver, entry: Any) -> bool:
    """True when entry is a $ref whose failure is already a REF-* finding.

    A server entry that is a $ref to an external or missing target drops
    out for that one cause, so it is not also malformed. A $ref that
    resolves to a non-object has no such issue recorded and stays
    malformed, like a plain non-object entry.
    """
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("$ref"), str)
        and entry["$ref"] in resolver.issues
    )


def _security_schemes(doc: SpecDocument) -> dict[str, dict[str, Any]]:
    schemes: dict[str, Any] = {}
    if doc.kind == "openapi3":
        schemes = _as_dict(_as_dict(doc.raw.get("components")).get("securitySchemes"))
    elif doc.kind == "swagger2":
        schemes = _as_dict(doc.raw.get("securityDefinitions"))
    out: dict[str, dict[str, Any]] = {}
    for name, scheme in schemes.items():
        resolved = doc.resolver.deref(scheme)
        if isinstance(resolved, dict):
            out[_safe_str(name)] = resolved
        elif isinstance(scheme, dict) and "$ref" in scheme:
            doc.unresolved_security_schemes.add(_safe_str(name))
    return out


def _parameter_from(
    doc: SpecDocument, node: Any, *, location_prefix: str
) -> Parameter | None:
    resolved = _deref_with_ref_siblings(doc, node)
    if not isinstance(resolved, dict):
        return None
    schema = resolved.get("schema")
    if not isinstance(schema, dict):
        # OpenAPI parameters may carry the schema under content.<media>.schema.
        content = _as_dict(resolved.get("content"))
        for media in content.values():
            media_schema = _as_dict(media).get("schema")
            if isinstance(media_schema, dict):
                schema = media_schema
                break
    raw_location = _safe_str(resolved.get("in", "")).strip()
    # Swagger 2.0 spells this one location in camelCase; keep that spelling
    # so the formData checks in rules.py can match it.
    location = "formData" if raw_location.lower() == "formdata" else raw_location.lower()
    return Parameter(
        name=_safe_str(resolved.get("name", "")),
        location=location,
        required=_as_bool(resolved.get("required")),
        deprecated=_as_bool(resolved.get("deprecated")),
        schema=schema if isinstance(schema, dict) else None,
        param_type=_safe_str(resolved.get("type", "")),
        raw=resolved,
    )


def _merge_parameters(
    doc: SpecDocument, path_params: list[Any], op_params: list[Any], prefix: str
) -> list[Parameter]:
    merged: dict[tuple[str, str], Parameter] = {}
    order: list[tuple[str, str]] = []
    for node in [*path_params, *op_params]:
        param = _parameter_from(doc, node, location_prefix=prefix)
        if param is None:
            if not isinstance(node, dict):
                doc.malformed_nodes.append(f"{prefix}.parameters")
            continue
        if not param.name:
            doc.malformed_nodes.append(f"{prefix}.parameters")
            continue
        key = (param.name, param.location)
        if key not in merged:
            order.append(key)
        merged[key] = param
    return [merged[key] for key in order]


def _request_schemas(
    doc: SpecDocument, op_raw: dict[str, Any], prefix: str
) -> tuple[list[RequestSchema], list[str]]:
    schemas: list[RequestSchema] = []
    media_types: list[str] = []
    if doc.kind == "openapi3":
        body = doc.resolver.deref(op_raw.get("requestBody"))
        if isinstance(body, dict):
            for media_type, media_obj in _as_dict(body.get("content")).items():
                media_types.append(_safe_str(media_type))
                schema = _as_dict(media_obj).get("schema")
                if schema is not None:
                    schemas.append(
                        RequestSchema(
                            location=f"{prefix}.requestBody.content.{_safe_str(media_type)}.schema",
                            schema=schema,
                            media_type=_safe_str(media_type),
                        )
                    )
    else:  # swagger2: parameters with in=body / in=formData
        for node in _as_list(op_raw.get("parameters")):
            resolved = doc.resolver.deref(node)
            if not isinstance(resolved, dict):
                continue
            where = _safe_str(resolved.get("in", ""))
            if where == "body" and isinstance(resolved.get("schema"), dict):
                schemas.append(
                    RequestSchema(
                        location=(
                            f"{prefix}.parameters."
                            f"{_safe_str(resolved.get('name', 'body'))}.schema"
                        ),
                        schema=resolved["schema"],
                        media_type="application/json",
                    )
                )
    return schemas, media_types


def build_document(raw: dict[str, Any]) -> SpecDocument:
    resolver = RefResolver(raw)
    openapi_value = raw.get("openapi")
    swagger_value = raw.get("swagger")
    kind = "unknown"
    version = ""
    if openapi_value is not None:
        version = _safe_str(openapi_value)
        kind = "openapi3" if version.startswith("3.") else "unsupported"
    elif swagger_value is not None:
        version = _safe_str(swagger_value)
        kind = "swagger2" if version.startswith("2.") else "unsupported"
    doc = SpecDocument(
        raw=raw, kind=kind, version=version, title="", resolver=resolver
    )
    info = _as_dict(raw.get("info"))
    doc.title = _safe_str(info.get("title", ""))

    doc.security_schemes = _security_schemes(doc)
    if isinstance(raw.get("security"), list):
        doc.global_security_present = True
        doc.global_security = raw["security"]

    if kind == "openapi3":
        for server in _as_list(raw.get("servers")):
            resolved = resolver.deref(server)
            if isinstance(resolved, dict):
                doc.servers.append(resolved)
            elif not _ref_already_reported(resolver, server):
                doc.malformed_nodes.append("servers")
    elif kind == "swagger2":
        doc.swagger_host = _safe_str(raw.get("host", ""))
        doc.swagger_base_path = _safe_str(raw.get("basePath", ""))
        doc.swagger_schemes = [_safe_str(s).lower() for s in _as_list(raw.get("schemes"))]

    paths = _as_dict(raw.get("paths"))
    doc.path_count = len(paths)
    global_consumes = [_safe_str(c) for c in _as_list(raw.get("consumes"))]

    def collect(items: dict[str, Any], source: str) -> None:
        for path, path_item_node in items.items():
            path_text = _safe_str(path)
            path_item = _deref_with_ref_siblings(doc, path_item_node)
            if not isinstance(path_item, dict):
                if not isinstance(path_item_node, dict):
                    doc.malformed_nodes.append(f"{source}.{path_text}")
                continue
            path_params = _as_list(path_item.get("parameters"))
            if kind == "openapi3":
                for server in _as_list(path_item.get("servers")):
                    resolved = resolver.deref(server)
                    if isinstance(resolved, dict):
                        doc.path_servers.append((f"{source}.{path_text}.servers", resolved))
                    elif not _ref_already_reported(resolver, server):
                        doc.malformed_nodes.append(f"{source}.{path_text}.servers")
            for raw_method, op_node in path_item.items():
                method = _safe_str(raw_method).strip().lower()
                if method not in HTTP_METHODS:
                    continue
                op_raw = resolver.deref(op_node)
                if not isinstance(op_raw, dict):
                    if not isinstance(op_node, dict):
                        doc.malformed_nodes.append(f"{source}.{path_text}.{method}")
                    continue
                prefix = f"{source}.{path_text}.{method}"
                params = _merge_parameters(
                    doc, path_params, _as_list(op_raw.get("parameters")), prefix
                )
                schemas, media_types = _request_schemas(doc, op_raw, prefix)
                # Swagger body/formData params that only exist at operation level
                # were merged above; give body schemas from path-level params too.
                if kind == "swagger2":
                    for param in params:
                        if param.location == "body" and isinstance(param.raw.get("schema"), dict):
                            if not any(s.schema is param.raw["schema"] for s in schemas):
                                schemas.append(
                                    RequestSchema(
                                        location=f"{prefix}.parameters.{param.name}.schema",
                                        schema=param.raw["schema"],
                                        media_type="application/json",
                                    )
                                )
                op_servers = None
                if kind == "openapi3" and isinstance(op_raw.get("servers"), list):
                    op_servers = []
                    for item in op_raw["servers"]:
                        resolved = resolver.deref(item)
                        if isinstance(resolved, dict):
                            op_servers.append(resolved)
                        elif not _ref_already_reported(resolver, item):
                            doc.malformed_nodes.append(f"{prefix}.servers")
                consumes = (
                    [_safe_str(c) for c in _as_list(op_raw.get("consumes"))] or global_consumes
                )
                responses = _as_dict(op_raw.get("responses"))
                doc.operations.append(
                    Operation(
                        method=method,
                        path=path_text,
                        operation_id=_safe_str(op_raw.get("operationId", "") or ""),
                        deprecated=_as_bool(op_raw.get("deprecated")),
                        security_present="security" in op_raw,
                        security=(
                            op_raw.get("security")
                            if isinstance(op_raw.get("security"), list)
                            else None
                        ),
                        parameters=params,
                        request_schemas=schemas,
                        request_media_types=media_types,
                        responses=responses,
                        servers=op_servers,
                        consumes=consumes,
                        raw=op_raw,
                        source=source,
                    )
                )

    collect(paths, "paths")
    if kind == "openapi3":
        # OpenAPI 3.1 webhooks are path items keyed by name; they carry
        # operations (with their own security and request bodies) that a
        # tester must inventory even though no URL path is involved.
        collect(_as_dict(raw.get("webhooks")), "webhooks")
    return doc
