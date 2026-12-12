"""Retest helpers: baseline diffing and per-operation composite test cases.

Both are pure groupings over the findings ``audit()`` already produced. No
new rules run here, and nothing in this module touches the network or the
API a spec describes.

Baseline diff: a finding matches a baseline finding when rule id, operation,
location and title all match. Evidence is deliberately not part of the key:
if the same lead is still present with a shorter or longer evidence list
after a fix attempt, it is still open, not fixed-plus-new. Matching is a
multiset match, so duplicate keys pair up one to one in order.

Composite test cases: findings grouped by operation. A case is emitted when
one operation has at least three leads that include both an authentication
gap (``AUTH-EMPTY-OVERRIDE``, ``AUTH-MISSING`` or ``AUTH-OPTIONAL``) and an
object/property impact lead (``MASS-ASSIGNMENT``, ``BODY-OBJECT-ID`` or
``PARAM-OBJECT-ID``). The case severity is the highest lead severity bumped
one level (capped at critical), with the bump reason stated. The individual
leads stay in the normal findings list unchanged.
"""

from __future__ import annotations

import codecs
import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from api_spec_sleuth.rules import SEVERITY_RANK, Finding, audit
from api_spec_sleuth.spec import (
    MAX_SPEC_BYTES,
    SpecParseError,
    _safe_str,
    build_document,
    load_document,
)

SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")

AUTH_GAP_RULES = frozenset({"AUTH-EMPTY-OVERRIDE", "AUTH-MISSING", "AUTH-OPTIONAL"})
IMPACT_RULES = frozenset({"MASS-ASSIGNMENT", "BODY-OBJECT-ID", "PARAM-OBJECT-ID"})


class BaselineError(ValueError):
    """A baseline file cannot be read as findings JSON or as a spec."""


def finding_key(finding: Finding) -> tuple[str, str, str, str]:
    return (finding.rule_id, finding.operation, finding.location, finding.title)


@dataclass
class BaselineDiff:
    new: list[Finding] = field(default_factory=list)
    still_open: list[Finding] = field(default_factory=list)
    fixed: list[Finding] = field(default_factory=list)


def diff_findings(current: list[Finding], baseline: list[Finding]) -> BaselineDiff:
    """Split current findings into new and still-open against a baseline."""
    queues: dict[tuple[str, str, str, str], deque[Finding]] = defaultdict(deque)
    for finding in baseline:
        queues[finding_key(finding)].append(finding)

    result = BaselineDiff()
    for finding in current:
        queue = queues.get(finding_key(finding))
        if queue:
            queue.popleft()
            result.still_open.append(finding)
        else:
            result.new.append(finding)
    remaining = [finding for queue in queues.values() for finding in queue]
    remaining.sort(
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.operation, f.location)
    )
    result.fixed = remaining
    return result


def _finding_from_dict(item: Any, index: int) -> Finding:
    if not isinstance(item, dict):
        raise BaselineError(f"baseline findings entry {index} is not an object")
    rule_id = item.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        raise BaselineError(f"baseline findings entry {index} has no rule_id")
    severity = _safe_str(item.get("severity", "info")).lower()
    if severity not in SEVERITY_RANK:
        severity = "info"
    raw_evidence = item.get("evidence")
    if isinstance(raw_evidence, list):
        evidence = [_safe_str(entry) for entry in raw_evidence]
    elif raw_evidence is None:
        evidence = []
    else:
        evidence = [_safe_str(raw_evidence)]
    return Finding(
        rule_id=rule_id,
        severity=severity,
        owasp=_safe_str(item.get("owasp") or ""),
        title=_safe_str(item.get("title") or rule_id),
        what=_safe_str(item.get("what") or ""),
        why=_safe_str(item.get("why") or ""),
        remediation=_safe_str(item.get("remediation") or ""),
        test_action=_safe_str(item.get("test_action") or ""),
        location=_safe_str(item.get("location") or ""),
        operation=_safe_str(item.get("operation") or ""),
        evidence=evidence,
    )


def load_baseline_findings(path: str | Path) -> list[Finding]:
    """Read a saved ``--json`` report and return its findings."""
    spec_path = Path(path)
    try:
        size = spec_path.stat().st_size
    except OSError as exc:
        raise BaselineError(f"cannot read baseline findings file: {exc}") from exc
    if size > MAX_SPEC_BYTES:
        raise BaselineError(f"baseline findings file is too large ({size} bytes)")
    try:
        raw_bytes = spec_path.read_bytes()
    except OSError as exc:
        raise BaselineError(f"cannot read baseline findings file: {exc}") from exc
    try:
        if raw_bytes.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            text = raw_bytes.decode("utf-16")
        else:
            text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BaselineError(f"cannot read baseline findings file: {exc}") from exc
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError) as exc:
        # ValueError covers JSONDecodeError and integers with too many digits.
        raise BaselineError(
            "baseline findings file is not valid JSON; save one with "
            f"'api-spec-sleuth SPEC --json -o baseline.json' ({exc})"
        ) from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise BaselineError(
            "baseline findings file is not api-spec-sleuth JSON output: expected a "
            "JSON object with a 'findings' list (save one with '--json -o baseline.json')"
        )
    return [_finding_from_dict(item, index) for index, item in enumerate(payload["findings"])]


def findings_from_spec(path: str | Path) -> list[Finding]:
    """Audit an older spec file and return its findings as a baseline."""
    try:
        raw = load_document(path)
        doc = build_document(raw)
    except SpecParseError as exc:
        raise BaselineError(f"cannot read baseline spec: {exc}") from exc
    except RecursionError as exc:
        raise BaselineError("baseline spec is nested too deeply to audit safely") from exc
    if doc.kind == "unsupported":
        raise BaselineError(
            f"baseline spec has unsupported version {doc.version!r} "
            "(expected OpenAPI 3.x or Swagger 2.0)"
        )
    if doc.kind == "unknown":
        raise BaselineError("baseline spec has neither an 'openapi' nor a 'swagger' version field")
    try:
        return audit(doc)
    except RecursionError as exc:
        raise BaselineError("baseline spec is nested too deeply to audit safely") from exc


def _bumped_severity(severity: str) -> tuple[str, bool]:
    index = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 0
    if index >= len(SEVERITY_ORDER) - 1:
        return SEVERITY_ORDER[index], False
    return SEVERITY_ORDER[index + 1], True


@dataclass
class TestCase:
    operation: str
    severity: str
    base_severity: str
    bumped: bool
    reason: str
    findings: list[Finding] = field(default_factory=list)
    combined_test: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": "COMPOSITE-TEST-CASE",
            "operation": self.operation,
            "severity": self.severity,
            "base_severity": self.base_severity,
            "bumped": self.bumped,
            "reason": self.reason,
            "combined_test": self.combined_test,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _combined_test(operation: str, findings: list[Finding]) -> str:
    rules = {finding.rule_id for finding in findings}
    steps: list[str] = []
    if rules & AUTH_GAP_RULES:
        steps.append(
            "call the operation with no credentials and with a low-privilege "
            "account, and record whether the unauthenticated variant succeeds"
        )
    if rules & {"PARAM-OBJECT-ID", "BODY-OBJECT-ID"}:
        steps.append(
            "replay with a second test account's IDs in every listed position "
            "(path, query, body, headers) and expect 403/404"
        )
    if "MASS-ASSIGNMENT" in rules:
        steps.append(
            "as the low-privilege account, set each listed sensitive field to a "
            "privileged value and check whether the stored object reflects it"
        )
    return f"Run these leads as one sequence on {operation}: " + "; ".join(steps) + "."


def composite_test_cases(findings: list[Finding]) -> list[TestCase]:
    """Group shown findings into priority test cases, highest severity first."""
    by_operation: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.operation:
            by_operation[finding.operation].append(finding)

    cases: list[TestCase] = []
    for operation, group in by_operation.items():
        if len(group) < 3:
            continue
        rules = {finding.rule_id for finding in group}
        if not (rules & AUTH_GAP_RULES) or not (rules & IMPACT_RULES):
            continue
        ordered = sorted(
            group,
            key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.location),
        )
        base = ordered[0].severity if ordered else "info"
        if base not in SEVERITY_ORDER:
            base = "info"
        severity, bumped = _bumped_severity(base)
        if bumped:
            reason = (
                f"bumped from {base} to {severity}: {len(group)} leads on one operation "
                "include an authentication gap and an object/property impact lead"
            )
        else:
            reason = f"already {base}; {len(group)} combined leads, no bump applied"
        cases.append(TestCase(
            operation=operation,
            severity=severity,
            base_severity=base,
            bumped=bumped,
            reason=reason,
            findings=ordered,
            combined_test=_combined_test(operation, ordered),
        ))
    cases.sort(key=lambda case: (-SEVERITY_RANK.get(case.severity, 0), case.operation))
    return cases


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(finding.severity for finding in findings)
    return {sev: counts.get(sev, 0) for sev in SEVERITY_ORDER if counts.get(sev, 0)}
