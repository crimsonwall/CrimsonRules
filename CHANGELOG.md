# Changelog

All notable changes to CrimsonRules will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.
- Cloud Metadata SSRF (60523) and Blind Code Injection (60504) now also attempt out-of-band (OOB) confirmation through ZAP's `oast` add-on, when the user has an active scan OAST service configured (for example, the sibling Crimson OAST add-on, BOAST or Interactsh). There is no new option to turn this on: it activates automatically whenever an OOB service is available, at attack strength MEDIUM and above.

### Fixed

- Blind Code Injection (60504) splits the OOB callback host with shell quotes. An application that only fetches addresses in text no longer confirms code injection.

## [0.3.10] - 2026-12-31

### Added
- Active scan rule **60578 — Microsoft IIS ASP.NET Forms Authentication Bypass (CVE-2026-105519)**: safe, read-only detection using a direct `/web.config` control GET and the crafted path-equivalence GET with literal backslashes. It raises a HIGH alert only when the crafted response returns recognizable `web.config` content that the control did not. It reports machineKey presence as a boolean only, redacts all configuration values from the alert and scan records, and never sends a ViewState/RCE payload.
- Rule 60577 reports PHP-FPM FastCGI request smuggling through an unread request body (CVE-2026-129289) behind `allowUploadProbes`. It uses a harmless forged request for a nonexistent script and a pipelined follow-up request; see the README for limitations.
- Rule 60576 reports HTTPS servers that accept no post-quantum (ML-KEM) key exchange group (LOW risk, MEDIUM confidence).

### Changed

- The add-on display name now reads "Crimson Rules" (a space after "Crimson") everywhere it is shown: menus, tabs, dialogs, help and the options title.

### Fixed

- The CrimsonRules options page loads again and the Options OK button works.
- Long texts on the options page wrap, so the page is at most 600 pixels wide.
- Forced-user mode also skips the Openfire, WebLogic, Arcadyan, ForgeRock, H2 console, API documentation, Axis, GraphQL introspection, Vite and Keycloak Admin REST checks.
- GraphQL (60571) needs at least one non-empty value in `data`. CSRF cookies are not session cookies. A session cookie without a credential header gives MEDIUM risk.
- JetLeak (60508) reads only the status line and the response headers. It also reads the body of a 400 reply. A normal page that quotes the signature raises no alert.
- Anonymous probes and the IDOR checks also remove `X-API-Key` and `X-Auth-Token`.
- Probe cache keys include request headers, so a WebSocket-upgrade base request cannot reuse a cached plain response and cause catch-all false positives (60519, 60527, 60533, 60558).
- JetLeak (60508) has no length limit, so headers longer than 200 bytes do not hide the signature.
- TeamCity (60528), ScreenConnect (60536) and PAN-OS (60538) report vulnerable servers again. Their control request no longer uses the vulnerable route.
- Forced-user mode no longer disables most host rules. Only checks that need "no authentication" are skipped, with one warning.
- IDOR (60568) needs two different user identities before it reports HIGH.
- Anonymous probes keep the scan delay, the plugin ID header and the request count.
- JWT rules (60574, 60575) send the control and the attack without the scan user. They skip forced-user mode.
- GraphQL (60571) replays each GraphQL query and compares the `data` object. Requests with only non-session cookies get LOW risk.
- JWT search finds tokens after `%20` or `%3A`, and tokens with long headers.
- The budget no longer drops a hit that needs a control request.
- The `/etc/passwd` pattern is bounded.
- The product fingerprint control uses the site root.
- Web Shell Active (60564) uses only PHP shell names at LOW strength.
- A HIGH alert threshold hides alerts with LOW confidence.

## [0.3.9] - 2026-12-30

### Fixed
- Two regular expressions could take minutes. Data probe and JWT patterns now run in linear time.
- Sites that answer or print every path no longer raise data probe alerts.
- Probes without authentication and IDOR user replays are no longer sent as the scan user.
- Cloud metadata, host path confusion, GraphQL, Keycloak CORS, bucket takeover and product
  fingerprint rules need a real signal. Fingerprints are informational.
- JWT signature tampering changes a significant character. Alerts redact tokens and request bodies.
- The request budget starts again for each scan and logs a warning.
- Behinder detection can fire. Duplicate suppression is shared and bounded.
- Attack strength levels now match the documentation.
- Differential rules repeat the control and the attack before an alert.
- Editor file, web shell canary, deserialization and Godzilla checks have fewer false positives.
- The Azure rule no longer fails on a host root URL. Help pages load.

## [0.1.0] - 2026-12-30

### Added
- ZAP add-on scaffold (Gradle build, add-on manifest, messages, extension, API listing and unit tests) modelled on the other CrimsonWall add-ons.
- Active scan rule 60501: Host Header Injection (Host / X-Forwarded-Host / X-Host / Forwarded reflection plus arbitrary Host acceptance at INSANE).
- Active scan rule 60502: Edge Side Include Injection.
- Active scan rule 60503: Suspicious Input Transformation (14 probes, strength-gated, repeat confirmation, including four Unicode/encoding checks beyond the ZAP alpha script).
- Active scan rule 60504: Blind Code Injection language-specific timing for PHP, Perl, Ruby and Java EL.
- Active scan rule 60505: Struts2 OGNL Content-Type RCE (CVE-2017-5638).
- Active scan rule 60506: Struts2 Namespace OGNL RCE (CVE-2018-11776).
- Active scan rule 60507: Rails file disclosure (CVE-2019-5418).
- Active scan rule 60508: JetLeak (CVE-2015-2080).
- Active scan rule 60509: XML Input Handling detection.
- Active scan rule 60510: Google API Key exposure detection with redaction.
- Active scan rule 60511: NoSQL Injection (JSON operator injection, form/query bracket operators, `$where` timing).
- Active scan rule 60512: PHP2Shell session-upload probe (CVE-2026-109618 / CVE-2026-109619).
- Active scan rule 60513: OAuth/OIDC discovery metadata detection.
- API view `crimsonrules/view/listRules`.
- Research document `docs/GAP_ANALYSIS.md` comparing ActiveScan++ with ZAP release/beta/alpha rules and listing future proposals.

## [0.2.0] - 2026-12-30

### Added
- Implemented the full proposal plan from `docs/30dec.md`: active rules 60514–60570 and passive rules 60600–60603 in addition to the original 13 rules (74 rules total).
- Data-driven probe engine (`probes.json` + `AbstractJsonHostRule`) for CVE and exposure signatures.
- Shared infrastructure: opt-in `CrimsonRulesParam` configuration with API get/set, short-lived `ProbeCache`, auth-stripping exposure probes, and shared `Redaction` helper.
- Web shell detection: active default-file UI fingerprint (60564), opt-in canary probe (60565), passive UI response (60600), traffic heuristic (60601) and source-code pattern (60602) rules.
- Passive non-Java deserialization marker rule (60603).
- API views `getConfig`/`setConfig` for opt-in switches and expanded `listRules` catalogue.
- Runtime smoke-tested 74-rule add-on packaging; verified representative data-driven (60519, 60543) and custom (60564) rules trigger in ZAP 2.17.1.

## [0.2.1] - 2026-12-30

### Added
- Active rule **60571 — GraphQL Unauthenticated Access and Reflection**: strips auth headers to detect anonymous `{__typename}` access, and sends a random invalid field to detect field-name reflection in GraphQL error responses (including JSON/HTML note). Complements the existing GraphQL introspection exposure rule 60548.

## [0.2.2] - 2026-12-30

### Added
- Active rule **60572 — Keycloak Security Misconfiguration**: read-only Keycloak realm discovery checks (dynamic registration, implicit/password grants, PKCE advertisement), unauthenticated Admin REST API check, admin console exposure check, and token-endpoint CORS misconfiguration check via preflight OPTIONS.

## [0.3.0] - 2026-12-30

### Added
- Active rule **60573 — Legacy IdentityServer4-style OIDC Server** and passive rule **60604 — IdentityServer Version Disclosure** (discovery metadata feature fingerprint plus stack-trace/.deps.json exact version detection).
- Active rule **60574 — Unsigned JWT (alg:none) Accepted**: replays read-only authenticated GET/HEAD requests with alg:none variants after unauthenticated control validation.
- Passive rule **60605 — Unsigned or alg:none JWT Observed**: passively flags alg:none/empty-signature JWTs in traffic with redaction.
- Shared `JwtSupport` helper with base64url parsing, alg:none mutation and token redaction.

## [0.3.8] - 2026-12-30

### Added
- **60568** cross-user BOLA detection for contexts with two or more already-authenticated users (`60568/other-user-object`, HIGH/MEDIUM, read-only, no triggered logins).
- **60568** opaque ID support for base64-ish characters (`+ / = - _ . ~`) with digit+letter requirement; new `IdorSupport` helper with unit tests.

### Changed
- **60547 Kubernetes** probe requires MEDIUM+ attack strength.
- **60572 Keycloak** realm candidate discovery cap raised from 3 to 5.
- Data-rule fixture harness negative case changed from 404 to a patched/benign HTTP 200 response with normal server headers.

## [0.3.7] - 2026-12-30

### Added
- **60568** short opaque alphanumeric ID tamper boundary check (HIGH strength, LOW confidence).
- `Diagnostics.recentFailures` bounded failure detail list exposed via `getDiagnostics`; host/param probe failures record details.
- Positive and 404-negative fixtures for every data-driven rule (34 rules) asserted through `RuleSupport.matchesProbe`.

### Changed
- README/help/review updated for opaque-ID support and diagnostics details.
- Runtime-smoke-tested 0.3.7 artifact in ZAP 2.17.1: 81 rules loaded via API, diagnostics counters live, alerts raised for 60520, 60522, 60543, 60562 and 60564 against a local fixture server (see `docs/VALIDATION.md`).

## [0.3.6] - 2026-12-30

### Changed
- **60522 LLM prompt injection**: randomized reverse-string canary tasks plus declarative control request; static factual tasks removed; still requires two distinct successes and remains strength-gated.
- **60520 WordPress wp2shell**: sends one non-destructive empty `{"requests":[]}` POST to `/wp-json/batch/v1` and requires a 200 `responses` JSON response.
- **60602 Web Shell Source Code Exposure**: corrected risk/confidence for non-script content types.
- **ProbeCache** keys now include containing ZAP context IDs; added unit test.
- Web-shell alert names moved to message keys; generic rule description/solution wording improved.

### Fixed
- `60602` non-script risk/confidence adjustment was previously not applied in the compiled source path.

## [0.3.5] - 2026-12-30

### Added
- Configurable per-host active probe budget (`maxRequestsPerHost`, default 400, 0 = unlimited) in Options panel, config and `setConfig` API; cached probe hits are not charged.
- `getDiagnostics` API view and `Diagnostics` counters for probe requests, failures, cache hits and budget skips; missing data-rule definitions log a one-time WARN.
- Expanded probe matcher fixture tests (GraphQL, Actuator, Apache traversal, Prometheus, TeamCity) and request-budget unit test.

### Changed
- 60522 LLM prompt-injection task count is strength-gated (2 tasks at LOW, 4 at MEDIUM+).
- Session change/unload now clears the request budget and resets diagnostics.

## [0.3.4] - 2026-12-30

### Added
- **60572** non-master realm discovery from response links/HTML (bounded to three candidate realms).
- **60525** directory discovery (scanned dir, parent/root, up to two linked dirs) and `.swn`/`.bak`/`.orig`/`~` backup variants.
- **60568** UUID tamper boundary check alongside numeric ±1 at HIGH strength.
- `probes.json` `schemaVersion` (1) with validation warnings, regex compile warnings, and shared `RuleSupport.matchesProbe` matcher with positive/negative fixture tests.
- Redaction for JSON quoted keys, namespaced XML secret tags and full SAML assertions.

### Changed
- Kubernetes rule 60547 default risk lowered to MEDIUM (confidence MEDIUM).
- IDOR error-marker checks are case-insensitive.

## [0.3.3] - 2026-12-30

### Added
- Active rule **60575 — Null JWT or Invalid JWT Signature Accepted**: read-only GET/HEAD differential check that requires an authenticated 2xx baseline, a failing/differing token-removed control, and a 2xx response matching the baseline (without auth-error markers) when the JWT is replaced with `null` or its signature is tampered with.
- `JwtSupport.tamperSignature`, `looksLikeAuthError` and `similarBody` helpers with unit tests.

### Documentation
- README/help/changelog updated for 81 rules (75 active, 6 passive).

## [0.3.2] - 2026-12-30

### Added
- ZAP Options panel **Tools → Options → CrimsonRules** for all opt-in switches and the third-party bucket allow-list.
- JavaHelp content for the add-on (introduction, options, rule families) and message keys for the new panel.
- Shared third-party bucket fetch for 60524: opt-in, host allow-list matched, scope-guarded, stripped auth, read-only list/ACL checks.
- Web-shell canary eval probes for PHP (`print`), ASP/ASPX (`Response.Write`) and JSP (`out.print`) in addition to command echo (60565).
- Product-fingerprint-only probes for GeoServer CVE-2024-36401, Apache OFBiz CVE-2024-38856 and CrushFTP CVE-2024-4040 in 60529 (no exploit payloads).
- Opt-in isolated cache-poisoning differential for Next.js in 60518.
- WordPress theme `style.css` fallback for 60562 and correct proving request attached to the version alert.
- API metadata enrichment (`name`, `risk`, `confidence`, `category`, `cwe`, `wasc`, `tags`, `optIn`, `source`, `loaded`), `ruleCount`/`dataRuleCount`, strict boolean parsing, validate-before-mutate and audit logging for `setConfig`.
- Validation tests for `probes.json`, message-key completeness, catalog class/ID uniqueness, manifest registration and third-party allow-list matching.

### Changed
- Upload/session probes (60512, 60541 upload probe) now require `allowUploadProbes`.
- Info-heavy host rules 60558/60560/60563 run at MEDIUM+ strength; Kubernetes 60547 confidence lowered to MEDIUM.
- Response bodies are capped in `Support.body()` to 1,000,000 characters before matching.
- Web-shell traffic heuristic (60601) requires longer/higher-entropy bodies and a third occurrence before alerting, and skips JSON POSTs.
- README rewritten with full 80-rule tables, options/API/safety documentation and overlap guidance; `docs/REVIEW.md` updated with fix status.

## [0.3.1] - 2026-12-30

### Fixed
- Data-driven probes now inherit rule-level risk/confidence when probe-specific values are omitted (previously all defaulted to Medium).
- Shared probe cache is now restricted to stripped-auth GET probes with no headers/body/content-type, preventing cross-probe cache reuse.
- ORM leak rule now replaces the correct query parameter index.
- Web shell source rule now handles text/plain/octet-stream source disclosure and avoids full-body `String.matches`.
- Cloud metadata rule now reports the tested parameter name.
- Source map rule resolves relative assets against the scanned directory.
- Keycloak admin-console check no longer matches any page mentioning Keycloak.
- Fixed `RuleDefinitions.byId` and added regression tests for probe defaults and JwtSupport.

### Added
- Repository review report in `docs/REVIEW.md` covering correctness, robustness, performance, testing and usability findings.
