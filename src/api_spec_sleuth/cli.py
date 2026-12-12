"""Command-line interface: one spec file in, checklist out. Fully offline."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from api_spec_sleuth import __version__
from api_spec_sleuth.output import build_payload, format_json, format_markdown, format_text
from api_spec_sleuth.retest import (
    BaselineError,
    composite_test_cases,
    diff_findings,
    findings_from_spec,
    load_baseline_findings,
)
from api_spec_sleuth.rules import SEVERITIES, SEVERITY_RANK, Finding, audit
from api_spec_sleuth.spec import SpecDocument, SpecParseError, build_document, load_document


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="api-spec-sleuth",
        description=(
            "Audit an OpenAPI 3.0/3.1 or Swagger 2.0 spec (JSON or YAML) offline "
            "and print a prioritized pentest checklist mapped to the OWASP API "
            "Top 10 (2023). The tool never calls the API described by the spec."
        ),
        epilog=(
            "Exit codes: 0 = no findings at or above --min-severity, "
            "1 = findings present, 2 = usage or input error (missing file, "
            "unparseable spec, unsupported spec version). With --baseline or "
            "--baseline-findings, only new findings are listed in full, "
            "still-open and fixed findings are counted and listed by rule, "
            "and exit is 0 only when no new or still-open findings remain "
            "at the threshold. Findings that combine on one operation are "
            "also shown as priority test cases. "
            "Example: api-spec-sleuth openapi.yaml --format markdown -o checklist.md"
        ),
    )
    parser.add_argument("spec", metavar="SPEC", help="OpenAPI/Swagger spec file (JSON or YAML)")
    parser.add_argument(
        "--json", dest="json_output", action="store_true",
        help="Emit JSON on stdout (shortcut for --format json)",
    )
    parser.add_argument(
        "--format", dest="output_format", choices=("text", "json", "markdown"), default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--min-severity", choices=SEVERITIES, default="info",
        help="Only show findings at or above this severity (default: info, shows all)",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE", default=None,
        help="Write output to FILE instead of stdout",
    )
    baseline_group = parser.add_mutually_exclusive_group()
    baseline_group.add_argument(
        "--baseline", metavar="SPEC", default=None,
        help=(
            "Audit this older spec as the baseline and report only new "
            "findings, with still-open and fixed counts (retest mode)"
        ),
    )
    baseline_group.add_argument(
        "--baseline-findings", metavar="JSON", default=None,
        help=(
            "Retest against a saved --json report from an earlier run "
            "('api-spec-sleuth SPEC --json -o baseline.json')"
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _root_finding(rule_id: str, title: str, what: str, evidence: str) -> Finding:
    return Finding(
        rule_id=rule_id, severity="high",
        owasp="API9:2023 Improper Inventory Management", title=title,
        what=what,
        why=("Nothing downstream can be trusted until the input itself is a readable, supported "
            "spec; rules are skipped rather than guessed at."),
        evidence=[" ".join(evidence.split())],
        remediation="Supply a valid OpenAPI 3.0/3.1 or Swagger 2.0 document in JSON or YAML.",
        test_action=("Re-run the tool on the corrected spec and confirm the root error is gone "
            "before relying on any findings."),
        location="(document root)",
    )


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)

    output_format = "json" if args.json_output else args.output_format
    spec_path = str(args.spec)

    findings: list[Finding] = []
    doc: SpecDocument | None = None
    error: str | None = None
    exit_code = 0

    try:
        raw = load_document(spec_path)
    except SpecParseError as exc:
        error = str(exc)
        findings = [_root_finding("SPEC-MALFORMED", "Spec cannot be parsed", ("The file is not a "
            "parseable JSON or YAML mapping."), error)]
        exit_code = 2
    else:
        try:
            doc = build_document(raw)
        except RecursionError:
            error = "spec is nested too deeply to audit safely"
            findings = [_root_finding("SPEC-MALFORMED", "Spec cannot be parsed", ("The file is a "
                "parseable mapping but is nested too deeply to audit."), error)]
            exit_code = 2
            doc = None
        if doc is not None and doc.kind == "unsupported":
            error = (f"unsupported spec version: {doc.version!r} (expected OpenAPI 3.x or Swagger "
                f"2.0)")
            findings = [_root_finding(
                "SPEC-UNSUPPORTED-VERSION", "Unsupported spec version",
                f"Document declares version {doc.version!r}; only OpenAPI 3.0/3.1 "
                "and Swagger 2.0 are supported.", error)]
            exit_code = 2
        elif doc is not None and doc.kind == "unknown":
            error = "document has neither an 'openapi' nor a 'swagger' version field"
            findings = [_root_finding(
                "SPEC-MALFORMED", "Not an OpenAPI or Swagger document",
                "The top-level object has no openapi/swagger version field, so it "
                "cannot be treated as an API spec.", error)]
            exit_code = 2
        elif doc is not None:
            try:
                findings = audit(doc)
            except RecursionError:
                error = "spec is nested too deeply to audit safely"
                findings = [_root_finding("SPEC-MALFORMED", "Spec cannot be parsed", ("The file "
                    "is a parseable mapping but is nested too deeply to audit."), error)]
                exit_code = 2
                doc = None

    baseline_info: dict | None = None
    baseline_findings: list[Finding] = []
    if exit_code == 0 and (args.baseline or args.baseline_findings):
        try:
            if args.baseline_findings:
                baseline_findings = load_baseline_findings(args.baseline_findings)
                baseline_source, baseline_kind = str(args.baseline_findings), "findings"
            else:
                baseline_findings = findings_from_spec(args.baseline)
                baseline_source, baseline_kind = str(args.baseline), "spec"
        except (BaselineError, RecursionError) as exc:
            if output_format == "json":
                print(format_json({
                    "tool": "api-spec-sleuth", "version": __version__, "error": str(exc),
                }))
            else:
                print(f"error: {exc}", file=sys.stderr)
            return 2
        baseline_info = {
            "source": baseline_source, "kind": baseline_kind,
            "still_open": [], "fixed": [],
        }

    total = len(findings)
    threshold = SEVERITY_RANK[args.min_severity]
    shown = [f for f in findings if SEVERITY_RANK[f.severity] >= threshold]
    display = shown
    remaining_open = 0
    if baseline_info is not None:
        baseline_shown = [
            f for f in baseline_findings if SEVERITY_RANK[f.severity] >= threshold
        ]
        diff = diff_findings(shown, baseline_shown)
        display = diff.new
        remaining_open = len(diff.still_open)
        baseline_info["still_open"] = diff.still_open
        baseline_info["fixed"] = diff.fixed
    if exit_code == 0 and (display or remaining_open):
        exit_code = 1
    test_cases = composite_test_cases(display) if exit_code != 2 else []

    if output_format == "json":
        rendered = format_json(
            build_payload(display, doc, spec_path, total_findings=total, error=error,
                          test_cases=test_cases, baseline=baseline_info)
        )
    elif output_format == "markdown":
        rendered = format_markdown(display, doc, spec_path, total_findings=total, error=error,
                                   test_cases=test_cases, baseline=baseline_info)
    else:
        rendered = format_text(display, doc, spec_path, total_findings=total, error=error,
                               test_cases=test_cases, baseline=baseline_info)

    if args.output:
        try:
            # A spec can smuggle lone surrogates in via JSON escapes; replace
            # unencodable code points instead of dying with a traceback.
            safe = (rendered + "\n").encode("utf-8", errors="replace").decode("utf-8")
            Path(args.output).write_text(safe, encoding="utf-8", newline="\n")
        except (OSError, UnicodeError) as exc:
            print(f"error: cannot write output file: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
