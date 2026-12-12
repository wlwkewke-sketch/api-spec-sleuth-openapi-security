"""Human text, Markdown checklist, and JSON rendering."""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from api_spec_sleuth import __version__
from api_spec_sleuth.rules import SEVERITY_RANK, Finding
from api_spec_sleuth.spec import SpecDocument, _safe_str


def _clean(text: object) -> str:
    # Spec-derived strings (titles, paths, URLs, field names) are untrusted
    # input: keep control/bidi characters out of the human formats so a spec
    # cannot inject terminal escapes or fake report lines. JSON output keeps
    # the original values; json.dumps escapes controls there.
    cleaned = []
    for char in _safe_str(text):
        code = ord(char)
        if (
            code < 32
            or 127 <= code <= 159
            or code in (0x200E, 0x200F, 0x2028, 0x2029, 0xFEFF)
            or 0x202A <= code <= 0x202E
            or 0x2066 <= code <= 0x2069
        ):
            cleaned.append(" ")
        else:
            cleaned.append(char)
    return "".join(cleaned)


def _join(lines: list[str]) -> str:
    return "\n".join(_clean(line) for line in lines)


def _by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(f.severity for f in findings)
    ordered = sorted(SEVERITY_RANK, key=lambda s: -SEVERITY_RANK[s])
    return {sev: counts.get(sev, 0) for sev in ordered}


def _owasp_sort_key(category: str) -> tuple[int, str]:
    match = re.match(r"API(\d+)", category)
    digits = match.group(1) if match else ""
    # int() of a digit string with thousands of digits raises ValueError, so
    # judge by significant digits: leading zeros do not make a value huge.
    significant = (digits.lstrip("0") or "0") if digits else ""
    number = int(significant) if significant and len(significant) <= 9 else 999
    return (number, category)


def _by_owasp(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(f.owasp for f in findings).items()
    return dict(sorted(counts, key=lambda item: _owasp_sort_key(item[0])))


def _spec_summary(doc: SpecDocument | None, spec_path: str) -> dict[str, Any]:
    if doc is None:
        return {"path": spec_path, "kind": None, "version": None, "title": None,
                "path_count": 0, "operation_count": 0, "server_count": 0,
                "security_scheme_count": 0}
    return {
        "path": spec_path,
        "kind": doc.kind,
        "version": doc.version or None,
        "title": doc.title or None,
        "path_count": doc.path_count,
        "operation_count": len(doc.operations),
        "server_count": len(doc.servers),
        "security_scheme_count": len(doc.security_schemes),
    }


def build_payload(
    findings: list[Finding],
    doc: SpecDocument | None,
    spec_path: str,
    *,
    total_findings: int | None = None,
    error: str | None = None,
    test_cases: list[Any] | None = None,
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "tool": "api-spec-sleuth",
        "version": __version__,
        "spec": _spec_summary(doc, spec_path),
        "summary": {
            "total": total_findings if total_findings is not None else len(findings),
            "returned": len(findings),
            "by_severity": _by_severity(findings),
            "by_owasp": _by_owasp(findings),
            "by_rule": dict(sorted(Counter(f.rule_id for f in findings).items())),
        },
        "findings": [f.to_dict() for f in findings],
        "test_cases": [case.to_dict() for case in (test_cases or [])],
    }
    if baseline is not None:
        payload["baseline"] = {
            "source": baseline.get("source", ""),
            "kind": baseline.get("kind", ""),
            "new": len(findings),
            "still_open": len(baseline.get("still_open", [])),
            "fixed": len(baseline.get("fixed", [])),
            "still_open_findings": [f.to_dict() for f in baseline.get("still_open", [])],
            "fixed_findings": [f.to_dict() for f in baseline.get("fixed", [])],
        }
    if error:
        payload["error"] = error
    return payload


def format_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def _severity_line(findings: list[Finding], total: int | None) -> str:
    counts = _by_severity(findings)
    parts = [f"{count} {sev}" for sev, count in counts.items() if count]
    shown = len(findings)
    if total is not None and total != shown:
        return f"Result: {shown} of {total} findings shown ({', '.join(parts) or 'none'})"
    noun = "finding" if shown == 1 else "findings"
    return f"Result: {shown} {noun} ({', '.join(parts) or 'none'})"


def _finding_ref(finding: Finding) -> str:
    subject = f" - {finding.operation}" if finding.operation else ""
    where = f" ({finding.location})" if finding.location else ""
    return f"[{finding.severity.upper()}] {finding.rule_id}{subject}{where}"


def _baseline_summary_line(findings: list[Finding], baseline: dict[str, Any]) -> str:
    return (
        f"Baseline ({baseline.get('source', '')}): {len(findings)} new, "
        f"{len(baseline.get('still_open', []))} still open, "
        f"{len(baseline.get('fixed', []))} fixed. "
        "Only new findings are listed in full below."
    )


def _baseline_lists_text(baseline: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    still_open = baseline.get("still_open", [])
    fixed = baseline.get("fixed", [])
    if still_open:
        lines.append("")
        lines.append(f"Still open since baseline ({len(still_open)}):")
        for finding in still_open:
            lines.append(f"  - {_finding_ref(finding)}")
    if fixed:
        lines.append("")
        lines.append(f"Fixed since baseline ({len(fixed)}):")
        for finding in fixed:
            lines.append(f"  - {_finding_ref(finding)}")
    return lines


def _test_cases_text(test_cases: list[Any]) -> list[str]:
    if not test_cases:
        return []
    lines = ["", "Priority test cases (combined leads on one operation):"]
    for case in test_cases:
        lines.append("")
        lead_count = len(case.findings)
        lines.append(
            f"[{case.severity.upper()}] COMPOSITE-TEST-CASE - {case.operation} "
            f"({lead_count} leads combined; {case.reason})"
        )
        lines.append("  Leads:")
        for finding in case.findings:
            lines.append(f"    - {_finding_ref(finding)} - {finding.title}")
        lines.append(f"  Test: {case.combined_test}")
    return lines


def format_text(
    findings: list[Finding],
    doc: SpecDocument | None,
    spec_path: str,
    *,
    total_findings: int | None = None,
    error: str | None = None,
    test_cases: list[Any] | None = None,
    baseline: dict[str, Any] | None = None,
) -> str:
    lines: list[str] = []
    lines.append(f"api-spec-sleuth {__version__}")
    lines.append(f"Spec: {spec_path}")
    if error:
        lines.append(f"Error: {error}")
    if doc is not None:
        kind_label = {"openapi3": "OpenAPI", "swagger2": "Swagger"}.get(doc.kind, doc.kind)
        header = [f"Kind: {kind_label} {doc.version}".strip()]
        if doc.title:
            header.append(f"Title: {doc.title}")
        header.append(f"Paths: {doc.path_count}")
        header.append(f"Operations: {len(doc.operations)}")
        header.append(f"Servers: {len(doc.servers)}")
        header.append(f"Security schemes: {len(doc.security_schemes)}")
        lines.append("  ".join(header))
    lines.append("")
    lines.append(_severity_line(findings, total_findings))
    if baseline is not None:
        lines.append(_baseline_summary_line(findings, baseline))
    by_owasp = _by_owasp(findings)
    if by_owasp:
        lines.append("")
        lines.append("By OWASP API Top 10 (2023):")
        for owasp, count in by_owasp.items():
            lines.append(f"  {owasp}: {count}")
    if not findings:
        if baseline is not None:
            lines.append("")
            lines.append("No new findings since baseline.")
        elif total_findings:
            lines.append("")
            lines.append("No findings at or above the selected severity.")
        elif not error:
            lines.append("")
            lines.append("No findings. The spec documents HTTPS servers (where applicable), "
                "authentication on every operation, unique operationIds, and no sensitive writable "
                "fields. That covers what a document alone can show; live tests still decide.")
        if baseline is not None:
            lines.extend(_baseline_lists_text(baseline))
        return _join(lines)
    lines.extend(_test_cases_text(test_cases or []))
    if baseline is not None:
        lines.extend(_baseline_lists_text(baseline))
    lines.append("")
    lines.append("Findings (highest severity first):")
    for finding in findings:
        lines.append("")
        subject = f" - {finding.operation}" if finding.operation else ""
        lines.append(f"[{finding.severity.upper()}] {finding.rule_id} - {finding.title}{subject}")
        lines.append(f"  OWASP: {finding.owasp}")
        if finding.location:
            lines.append(f"  Location: {finding.location}")
        lines.append(f"  What: {finding.what}")
        lines.append(f"  Why it matters: {finding.why}")
        if finding.evidence:
            lines.append("  Evidence:")
            for item in finding.evidence:
                lines.append(f"    - {item}")
        lines.append(f"  Fix: {finding.remediation}")
        lines.append(f"  Test: {finding.test_action}")
    return _join(lines)


def _baseline_lists_markdown(baseline: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    still_open = baseline.get("still_open", [])
    fixed = baseline.get("fixed", [])
    if still_open:
        lines.append("")
        lines.append(f"## Still open since baseline ({len(still_open)})")
        for finding in still_open:
            lines.append(f"- {_finding_ref(finding)} - {finding.title}")
    if fixed:
        lines.append("")
        lines.append(f"## Fixed since baseline ({len(fixed)})")
        for finding in fixed:
            lines.append(f"- {_finding_ref(finding)} - {finding.title}")
    return lines


def format_markdown(
    findings: list[Finding],
    doc: SpecDocument | None,
    spec_path: str,
    *,
    total_findings: int | None = None,
    error: str | None = None,
    test_cases: list[Any] | None = None,
    baseline: dict[str, Any] | None = None,
) -> str:
    lines: list[str] = []
    lines.append("# API spec security checklist")
    lines.append("")
    lines.append(f"- Spec: `{spec_path}`")
    if doc is not None:
        lines.append(f"- Format: {doc.kind} {doc.version} ({len(doc.operations)} operations, "
            f"{doc.path_count} paths)")
    if error:
        lines.append(f"- Error: {error}")
    lines.append(f"- {_severity_line(findings, total_findings)}")
    if baseline is not None:
        lines.append(f"- {_baseline_summary_line(findings, baseline)}")
    lines.append("")
    lines.append("Findings are leads from the document alone. Confirm each one against the live "
        "API in scope before reporting it as confirmed.")
    if not findings:
        lines.append("")
        if baseline is not None:
            lines.append("No new findings since baseline.")
            lines.extend(_baseline_lists_markdown(baseline))
        else:
            message = (
                "No findings at or above the selected severity."
                if total_findings else "No findings."
            )
            lines.append(message)
        return _join(lines)
    if test_cases:
        lines.append("")
        lines.append("## Priority test cases")
        lines.append("")
        lines.append("Combined leads on one operation. These group the findings below; "
            "they are not additional rules.")
        for case in test_cases:
            lines.append("")
            lines.append(
                f"- [ ] **[{case.severity.upper()}] COMPOSITE-TEST-CASE** `{case.operation}` "
                f"({len(case.findings)} leads combined; {case.reason})"
            )
            for finding in case.findings:
                lines.append(f"  - {_finding_ref(finding)} - {finding.title}")
            lines.append(f"  - Test: {case.combined_test}")
    if baseline is not None:
        lines.extend(_baseline_lists_markdown(baseline))
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.owasp, []).append(finding)
    for owasp in sorted(grouped, key=_owasp_sort_key):
        lines.append("")
        lines.append(f"## {owasp}")
        for finding in grouped[owasp]:
            subject = f" `{finding.operation}`" if finding.operation else ""
            lines.append("")
            lines.append(f"- [ ] **[{finding.severity.upper()}] {finding.rule_id}**{subject} - "
                f"{finding.title}")
            lines.append(f"  - What: {finding.what}")
            lines.append(f"  - Why it matters: {finding.why}")
            for item in finding.evidence:
                lines.append(f"  - Evidence: `{item}`")
            if finding.location:
                lines.append(f"  - Location: `{finding.location}`")
            lines.append(f"  - Fix: {finding.remediation}")
            lines.append(f"  - Test: {finding.test_action}")
    return _join(lines)
