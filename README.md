# api-spec-sleuth

[![CI](https://github.com/kayal-cyber/api-spec-sleuth/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/api-spec-sleuth/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/api-spec-sleuth?style=social)](https://github.com/kayal-cyber/api-spec-sleuth)

> Turn a client's OpenAPI/Swagger spec into a prioritized pentest checklist in
> one command. Offline: the tool reads the spec file and never calls the API.

An engagement often starts with a 300-operation `openapi.yaml`. Skim-reading it
misses the operations that set `security: []`, the `http://` server, the
writable `role` field, and every operation that takes a raw object ID. This
tool finds those lines for you and attaches the test to run for each one.

## Why another tool?

Spectral and the OpenAPI validators check style and schema validity, not
security risk. Schemathesis exercises a live API. `api-spec-sleuth` sits in
the gap: it is an offline, pentest-oriented auditor that resolves local
`$ref`s (cycle-safe), maps every operation to OWASP API Top 10 (2023) test
actions, and writes a checklist you can paste into a test plan. It supports
OpenAPI 3.0, OpenAPI 3.1, and Swagger 2.0 in JSON or YAML. Swagger 2.0 support
matters because older enterprise specs still arrive in that format.

## Features

- Parses OpenAPI 3.0/3.1 (`servers` at root, path-item and operation level,
  `components.securitySchemes`, `requestBody`, and 3.1 `webhooks`) and
  Swagger 2.0 (`schemes`/`host`/`basePath`, `securityDefinitions`, body and
  `formData` parameters) from JSON or YAML.
- Resolves local `$ref`s only, cycle-safe: recursive schemas are walked
  normally, pure `$ref` alias cycles and dangling refs become findings,
  external refs are reported as unaudited coverage gaps.
- 20+ rules: authentication opt-outs (`security: []`, `[{}]`, missing
  requirements), undefined and weak schemes (API key in query, HTTP Basic,
  OAuth2 implicit/password flows, OAuth/OpenID Connect endpoints over plain
  HTTP), plain-HTTP and scheme-unpinned servers, object-ID parameters
  (path/query, plus tenant/user account headers and cookies) and scope IDs
  embedded in request bodies (`fromAccountId`, nested `account.id`),
  mass-assignment fields in request schemas (respecting `readOnly`, and
  3.0 `$ref` siblings being ignored just as the format ignores them),
  credentials in query strings, file uploads, deprecated and TRACE
  operations, duplicate/missing `operationId`s, credential-like response
  fields, and per-path security inconsistencies. Missing 401/403
  documentation is one aggregated low finding per spec, not one per
  operation.
- Every finding states what was seen, why it matters, the spec evidence, a
  fix, and the concrete live test to run. Findings are labelled leads from
  the document alone, not confirmed vulnerabilities.
- Text, Markdown checklist (`--format markdown`, checkbox list grouped by
  OWASP category), and `--json` output. `--min-severity` filters the list
  for triage.
- Priority test cases: when one operation carries at least three leads
  including both an authentication gap and an object/property impact lead,
  the leads are grouped into one test case with a combined test sequence
  and the severity bumped one level (the bump and its reason are printed).
- Retest mode: `--baseline <old spec>` or `--baseline-findings <saved.json>`
  diffs against the earlier audit, lists only new findings in full, and
  counts still-open and fixed findings by rule, operation and location.
- Whole-token name matching throughout: `userId` matches, `identity` and
  `valid` do not.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/api-spec-sleuth
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/api-spec-sleuth
cd api-spec-sleuth
pip install .
```

## Usage

```bash
# Human-readable checklist (default)
api-spec-sleuth openapi.yaml

# Markdown checklist file for the test plan
api-spec-sleuth openapi.yaml --format markdown -o checklist.md

# Machine-readable output for pipelines
api-spec-sleuth openapi.yaml --json

# Swagger 2.0 specs work the same way
api-spec-sleuth swagger.json --min-severity high

# Retest: diff against the spec you audited last time
api-spec-sleuth openapi-fixed.yaml --baseline openapi-original.yaml

# Retest against a saved first-pass report instead
api-spec-sleuth openapi.yaml --json -o baseline.json
api-spec-sleuth openapi-fixed.yaml --baseline-findings baseline.json

api-spec-sleuth --help     # full option list
api-spec-sleuth --version
```

Exit codes: `0` when no findings at or above `--min-severity` remain, `1`
when findings are present, `2` on usage or input errors (missing file,
unparseable spec, unsupported version). In retest mode the exit code is
`0` only when no new and no still-open findings remain at the threshold;
fixed findings alone exit `0`. A malformed or unsupported spec
produces exactly one root finding and no rule cascade. The tool is offline
and prints no banner; stdout carries only the report, so it stays clean for
piping.

## Example output

Real output from `tests/fixtures/example-openapi.yaml` (3 operations):

```text
api-spec-sleuth 0.1.0
Spec: tests/fixtures/example-openapi.yaml
Kind: OpenAPI 3.0.3  Title: Example Accounts API  Paths: 2  Operations: 3  Servers: 1  Security schemes: 1

Result: 4 findings (3 high, 1 medium)

By OWASP API Top 10 (2023):
  API1:2023 Broken Object Level Authorization: 1
  API2:2023 Broken Authentication: 1
  API3:2023 Broken Object Property Level Authorization: 1
  API8:2023 Security Misconfiguration: 1

Findings (highest severity first):

[HIGH] AUTH-EMPTY-OVERRIDE - Operation opts out of authentication (security: []) - POST /accounts
  OWASP: API2:2023 Broken Authentication
  Location: paths./accounts.post.security
  What: The operation sets security: [], which explicitly removes authentication for this operation.
  Why it matters: An empty security list overrides any global requirement. If the server honours it, anyone can call this operation with no credentials at all.
  Evidence:
    - paths./accounts.post.security = []
    - global security = [{'BearerAuth': []}]
  Fix: Remove the security: [] override unless the endpoint is deliberately public. For deliberately public endpoints, keep the override and document why it is safe unauthenticated.
  Test: Call the operation with no credentials and with a low-privilege account. Confirm whether it succeeds and whether the data/actions it exposes are safe to expose.

[HIGH] MASS-ASSIGNMENT - Writable privilege or business fields in request body - POST /accounts
  OWASP: API3:2023 Broken Object Property Level Authorization
  Location: paths./accounts.post
  What: The request schema lets the client set sensitive fields: role ($.role), balance ($.balance).
  Why it matters: If this operation is reachable by a lower-privileged user, setting role/admin/permission fields escalates privilege, and setting balance/price fields corrupts business data. readOnly fields are excluded, so these are genuinely writable per the spec.
  Evidence:
    - role ($.role)
    - balance ($.balance)
  Fix: Split input schemas per role: accept only fields the caller is allowed to set, ignore or reject privileged fields from lower-privilege callers, and mark server-owned fields readOnly.
  Test: As a low-privilege user, set each listed field to a privileged value (for example role=admin, a flipped admin flag, an altered price or balance) and check whether the stored object reflects it.

[HIGH] SERVER-HTTP - Server URL uses plain HTTP
  OWASP: API8:2023 Security Misconfiguration
  Location: servers[0].url
  What: Server 'http://api.example.invalid/v1' is declared over http://, not https://.
  Why it matters: Credentials and bearer tokens sent to this server cross the network in cleartext and can be read or altered on path. A spec that publishes an http server usually means clients really call it that way.
  Evidence:
    - servers[0].url = 'http://api.example.invalid/v1'
  Fix: Serve the API over HTTPS only, redirect or reject http://, and remove the http URL from the spec.
  Test: Open the http URL, follow a call that carries an Authorization header, and check whether the header is sent before any redirect and whether the redirect target is HTTPS.

[MEDIUM] PARAM-OBJECT-ID - Operation takes raw object identifiers - GET /accounts/{accountId}
  OWASP: API1:2023 Broken Object Level Authorization
  Location: paths./accounts/{accountId}.get
  What: Parameters that look like object IDs: path 'accountId'.
  Why it matters: Every ID the client supplies is a candidate for broken object level authorization: swapping in another user's or tenant's ID is the first test for these parameters. The spec alone cannot prove the server checks ownership, hence a lead, not a verdict.
  Evidence:
    - path parameter 'accountId' (required=True)
  Fix: Server-side, verify ownership/tenant of every referenced object on every request and return 404 or 403 for objects the caller does not own. Do not rely on unguessable IDs.
  Test: With two test accounts, replay each operation using the other account's ID in every position (path, query, body, headers). Expect 403/404; record any 200 with the other account's data.
```

## Retest mode and priority test cases

Retest mode matches findings by rule id, operation, location and title.
Evidence is not part of the match, so a lead that is still present with a
shorter evidence list after a fix attempt counts as still open, not as
fixed plus new. `--min-severity` is applied to both sides before matching,
so save the baseline with a plain `--json` run for a clean comparison.
Only new findings are printed in full; still-open and fixed findings are
listed by rule, operation and location. Running the example fixture
against itself:

```bash
api-spec-sleuth tests/fixtures/example-openapi.yaml \
  --baseline tests/fixtures/example-openapi.yaml
```

```text
Result: 0 of 4 findings shown (none)
Baseline (tests/fixtures/example-openapi.yaml): 0 new, 4 still open, 0 fixed. Only new findings are listed in full below.

No new findings since baseline.

Still open since baseline (4):
  - [HIGH] AUTH-EMPTY-OVERRIDE - POST /accounts (paths./accounts.post.security)
  - [HIGH] MASS-ASSIGNMENT - POST /accounts (paths./accounts.post)
  - [HIGH] SERVER-HTTP (servers[0].url)
  - [MEDIUM] PARAM-OBJECT-ID - GET /accounts/{accountId} (paths./accounts/{accountId}.get)
```

With `--json`, the payload adds `test_cases` (always present, empty when
nothing combines) and, in retest mode, a `baseline` object with `new`,
`still_open` and `fixed` counts plus the still-open and fixed findings.

A priority test case is a grouping, not a new rule. It appears when one
operation has at least three findings that include both an authentication
gap (`AUTH-EMPTY-OVERRIDE`, `AUTH-MISSING` or `AUTH-OPTIONAL`) and an
impact lead (`MASS-ASSIGNMENT`, `BODY-OBJECT-ID` or `PARAM-OBJECT-ID`).
Its severity is the highest lead severity bumped one level, capped at
critical, and the header states the bump and why. The nested leads keep
their own severity and stay in the findings list, so nothing is hidden by
the grouping. Test cases are built from the findings actually shown, so
in retest mode they group new findings only.

## Rules

| Rule | OWASP API Top 10 (2023) | Default severity |
|---|---|---|
| `AUTH-EMPTY-OVERRIDE` - operation sets `security: []` | API2 Broken Authentication | High (overrides a global scheme), Medium otherwise |
| `AUTH-MISSING` - no security requirement anywhere | API2 | High for mutating methods, Medium otherwise |
| `AUTH-OPTIONAL` - security includes `{}` | API2 | Medium |
| `AUTH-UNDEFINED-SCHEME` - requirement names an undeclared scheme | API2 | Medium |
| `AUTH-WEAK-SCHEME` - API key in query, OAuth2 implicit/password or plain-HTTP OAuth/OpenID Connect endpoints, HTTP Basic | API2 | Medium / Medium / Low |
| `AUTH-NO-401` - authenticated operations document no 401/403 (one finding per spec) | API2 | Low |
| `AUTH-INCONSISTENT-PATH` - methods on one path use different schemes | API8 Security Misconfiguration | Low |
| `SERVER-HTTP` - `http://` server URL (root, path-item or operation) or Swagger `http` scheme | API8 Security Misconfiguration | High when auth is declared, Medium otherwise |
| `SERVER-SCHEME-UNSPECIFIED` - Swagger host with no schemes, templated scheme without an https default, server with no url | API8 | Low |
| `PARAM-OBJECT-ID` - path/query `id`/`uuid` parameters, tenant/user account ID headers and cookies | API1 Broken Object Level Authorization | Medium, High for mutating path IDs |
| `BODY-OBJECT-ID` - scope IDs (`accountId`, `tenantId`, nested `account.id`) in request bodies and form fields | API1 | Medium |
| `PARAM-SENSITIVE-QUERY` - password/token/secret in query | API2 | High |
| `MASS-ASSIGNMENT` - writable `role`/`isAdmin`/`balance`/`price` etc. | API3 Broken Object Property Level Authorization | High for privilege tokens, Medium for business fields |
| `FILE-UPLOAD` - octet-stream, binary fields, multipart carrying a file/binary field, `type: file` | API4 Unrestricted Resource Consumption | Medium |
| `SSRF-URL-FIELD` - client-supplied URL/callback fields | API7 SSRF | Low |
| `RESP-SENSITIVE-FIELD` - password/secret/API-key fields in responses | API3 Broken Object Property Level Authorization | Medium |
| `OPID-MISSING` / `OPID-DUPLICATE` | API9 Improper Inventory Management | Low / Medium |
| `OP-DEPRECATED`, `PARAM-DEPRECATED`, `PATH-PARAM-UNDECLARED` | API9 | Low |
| `METHOD-TRACE` | API8 | Low |
| `REF-UNRESOLVED`, `REF-EXTERNAL`, `SPEC-NO-PATHS` | API9 | Medium / Info / Medium |
| `SPEC-NODE-MALFORMED` - non-object path/operation/parameter entries skipped | API9 | Medium |
| `SPEC-MALFORMED`, `SPEC-UNSUPPORTED-VERSION` | API9 | High (input error, exit 2) |

Severity is calibrated to what a document alone can prove. A declared
`http://` server or a credential in the query string is a fact in the spec;
an object-ID parameter is a lead until ownership checks are tested live.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests use synthetic fixtures and inline specs only: a seeded-bad OpenAPI 3.0
YAML spec, a clean OpenAPI 3.1 JSON spec (zero findings), a Swagger 2.0 YAML
spec, a `$ref` cycle specimen, webhook/path-item-server/templated-scheme
cases, baseline retest diffs, composite test cases, and
malformed/unsupported inputs.

## Legal & ethical use

Use this tool only on specs you own or are explicitly authorized to test,
with written permission from the system owner. Specs can describe production
systems in detail and may themselves be sensitive: keep them local and do
not upload them to third-party services. Unauthorized testing may be illegal
in your jurisdiction and can cause harm. The authors accept no responsibility
for misuse. When in doubt, ask the asset owner first and document the
authorization and scope before running anything.

## Disclaimer

This tool is provided as is, for authorized security testing and education
only. The author takes no responsibility for misuse or damage caused by
using it. You are responsible for having permission to test the systems
described by any spec you analyze and for complying with applicable laws.
Findings are leads from the document alone; confirm them in scope before
reporting.

## License

MIT — see [LICENSE](LICENSE).

---

If api-spec-sleuth helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/api-spec-sleuth

Made by [KAYAL](https://github.com/kayal-cyber)
