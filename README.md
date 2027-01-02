# Crimson Rules

**More active and passive scan rules for ZAP — filling gaps left by ZAP's bundled scanners and inspired by Burp's ActiveScan++.**

![Crimson Rules](https://img.shields.io/badge/version-0.3.10--beta-red)
![ZAP](https://img.shields.io/badge/ZAP-2.17.0%2B-blue)
![License](https://img.shields.io/badge/license-Apache%202.0-green)

---

## Overview

Crimson Rules is a beta ZAP add-on with **84 scan rules** (78 active `60501`–`60578`, 6 passive `60600`–`60605`). It complements ZAP's release/beta/alpha rule packs with host-header and parser issues, expression-evaluation CVE families, exposure checks for cloud/container/API surfaces, web-shell detection, JWT/OIDC weaknesses and other high-signal gaps.

Safe read-only rules run by default. Intrusive probes (parser discrepancy, cache poisoning, upload probes, web-shell canaries and allow-listed third-party bucket checks) are **off by default** and must be enabled in **Options → Crimson Rules** or through the API.

Rules 60523 (Cloud Metadata SSRF) and 60504 (Blind Code Injection) also perform out-of-band (OOB) confirmation through ZAP's `oast` add-on framework, when the user has an active scan OAST service selected in **Options → OAST → General**. This works with any provider the `oast` add-on supports, including the sibling Crimson OAST add-on, BOAST or Interactsh. No separate toggle is required: the rules detect the active OOB service automatically and fall back to their normal (non-OOB) checks when none is configured.

---

## Included active scan rules

| ID | Rule | Notes |
| --- | --- | --- |
| 60501 | Host Header Injection |  |
| 60502 | Edge Side Include Injection |  |
| 60503 | Suspicious Input Transformation |  |
| 60504 | Blind Code Injection (Language-Specific Timing) |  |
| 60505 | Struts2 OGNL Content-Type RCE (CVE-2017-5638) |  |
| 60506 | Struts2 Namespace OGNL RCE (CVE-2018-11776) |  |
| 60507 | Rails File Disclosure (CVE-2019-5418) |  |
| 60508 | JetLeak (CVE-2015-2080) |  |
| 60509 | XML Input Handling Detected |  |
| 60510 | Google API Key Detected |  |
| 60511 | NoSQL Injection |  |
| 60512 | PHP2Shell (CVE-2026-109618 / CVE-2026-109619) | Requires `allowUploadProbes` |
| 60513 | OAuth/OIDC Discovery Metadata Found |  |
| 60514 | HTTP/1.1 Parser Discrepancy (Conservative) | Requires `allowIntrusive`; conservative, strength-gated |
| 60515 | Server-Side Prototype Pollution |  |
| 60516 | ORM Leak / Filter Operator Injection |  |
| 60517 | Host Header Path Confusion |  |
| 60518 | Next.js Middleware Bypass | Middleware differential default; cache-poisoning check requires `allowCachePoisoning` at INSANE |
| 60519 | Vite Dev Server Exposure |  |
| 60520 | WordPress REST Route Confusion (wp2shell) |  |
| 60521 | Possible Starlette/Uvicorn Server |  |
| 60522 | LLM Prompt Injection Sink |  |
| 60523 | Cloud Metadata SSRF |  |
| 60524 | Cloud Storage Bucket Exposure | Read-only checks; third-party bucket fetch requires `allowThirdPartyBuckets` + host allow-list + scope |
| 60525 | Editor Residual Files and Config Disclosure |  |
| 60526 | Magento Template Injection (StyleSmuggler) |  |
| 60527 | Apache Axis 1.x Exposure |  |
| 60528 | TeamCity Authentication Bypass (CVE-2024-27198) |  |
| 60529 | Expression Evaluation CVE Family | Arithmetic markers for Confluence/Spring; product fingerprint only for GeoServer/OFBiz/CrushFTP |
| 60530 | Apache HTTP Server Path Traversal (CVE-2021-41773/42013) |  |
| 60531 | F5 BIG-IP CVE Checks (CVE-2020-5902 / CVE-2022-1388) |  |
| 60532 | Cisco ASA/FTD Path Traversal (CVE-2020-3452) |  |
| 60533 | Oracle WebLogic Console Path Traversal (CVE-2020-14882) |  |
| 60534 | Joomla! Webservice Config Disclosure (CVE-2023-23752) |  |
| 60535 | Ivanti Connect Secure Auth Bypass (CVE-2023-46805) |  |
| 60536 | ConnectWise ScreenConnect Auth Bypass (CVE-2024-1709) |  |
| 60537 | Check Point Quantum Gateway File Disclosure (CVE-2024-24919) |  |
| 60538 | Palo Alto PAN-OS Auth Bypass (CVE-2024-0012) |  |
| 60539 | Langflow CVE-2025-3248 |  |
| 60540 | Fortinet FortiOS/FortiProxy Auth Bypass (CVE-2022-40684) |  |
| 60541 | Confluence Setup-Restore Auth Bypass (CVE-2023-22518) | Upload probe requires `allowUploadProbes` |
| 60542 | Jinja2 / Flask SSTI |  |
| 60543 | Spring Boot Actuator Sensitive Endpoints | Some probes strength-gated |
| 60544 | H2 Database Console Exposure |  |
| 60545 | Elasticsearch/OpenSearch Exposure |  |
| 60546 | Docker Engine API Exposure |  |
| 60547 | Kubernetes API Anonymous Access | MEDIUM+ strength only; MEDIUM risk/confidence; confirm intent before reporting |
| 60548 | GraphQL Introspection Enabled |  |
| 60549 | PHP-CGI CVE-2024-4577 |  |
| 60550 | Zabbix SAML SSO Auth Bypass (CVE-2022-23131) |  |
| 60551 | Openfire Admin Console Path Traversal (CVE-2023-32315) |  |
| 60552 | Adobe ColdFusion File Read (CVE-2023-26360) |  |
| 60553 | Fortra GoAnywhere MFT Auth Bypass (CVE-2024-0204) |  |
| 60554 | ForgeRock OpenAM Path Traversal (CVE-2021-35464) |  |
| 60555 | Arcadyan/Buffalo Router Path Traversal (CVE-2021-20090) |  |
| 60556 | Jolokia JMX Agent Exposure |  |
| 60557 | Web Cache Poisoning via Unkeyed Headers | Requires `allowCachePoisoning` at INSANE |
| 60558 | API Documentation Exposure | Host probes run at MEDIUM+ strength to reduce noise |
| 60559 | Jenkins Script Console Exposure |  |
| 60560 | Prometheus Metrics Exposure | Host probes run at MEDIUM+ strength to reduce noise |
| 60561 | Apache Solr Admin Exposure |  |
| 60562 | WordPress Version Detection |  |
| 60563 | nginx Feature Surface (Version Not Verifiable) | Host probe runs at MEDIUM+ strength to reduce noise |
| 60564 | Web Shell Active Fingerprint |  |
| 60565 | Web Shell Canary Probe | Requires `allowWebShellCanaries`; safe echo/eval canaries, strength-gated |
| 60566 | WebSocket Origin Validation (CSWSH) |  |
| 60567 | Internal Service API Exposure |  |
| 60568 | IDOR / Object Reference Tampering | HIGH strength only; numeric ±1, UUID tamper and opaque ID tamper (LOW confidence), plus cross-user check when a context has ≥2 already-authenticated users (HIGH/MEDIUM) |
| 60569 | Drupal/Joomla Version Detection |  |
| 60570 | Source Map / Build Artifact Exposure |  |
| 60571 | GraphQL Unauthenticated Access and Reflection |  |
| 60572 | Keycloak Security Misconfiguration | CORS preflight requires 200/204 plus allow-methods |
| 60573 | Legacy IdentityServer4-style OIDC Server |  |
| 60574 | Unsigned JWT (alg:none) Accepted |  |
| 60575 | Null JWT or Invalid JWT Signature Accepted | Read-only GET/HEAD; requires authenticated baseline, token-removed control failure, and null/tampered-signature response matching baseline |
| 60576 | TLS Without Post-Quantum Key Exchange | HTTPS only; LOW risk, MEDIUM confidence; see rule limitations |
| 60577 | PHP-FPM FastCGI Request Smuggling (CVE-2026-129289) | Requires `allowUploadProbes`; pipelined probe, harmless nonexistent script only; see rule limitations |
| 60578 | Microsoft IIS ASP.NET Forms Authentication Bypass (CVE-2026-105519) | Read-only GETs only; control `/web.config` vs crafted path; reports machineKey presence as a boolean only and redacts all configuration values |

## Included passive scan rules

Passive rules send **no requests**; they inspect proxied request/response traffic only.

| ID | Rule | Notes |
| --- | --- | --- |
| 60600 | Web Shell UI Response Fingerprint |  |
| 60601 | Web Shell Management Traffic | Conservative heuristic for repeated high-entropy POSTs; confirm with traffic review |
| 60602 | Web Shell Source Code Exposure | Non-script responses reported at lower risk/confidence |
| 60603 | Non-Java Deserialization Markers | Reports all matched formats once per URL+evidence |
| 60604 | Legacy IdentityServer4-style OIDC Server |  |
| 60605 | Unsigned or alg:none JWT Observed |  |

### Rule limitations

- **60577 PHP-FPM FastCGI request smuggling** runs once per host on the path of the scanned URL. It sends a raw HTTP/1.1 connection through the ZAP proxy settings (direct, or HTTP CONNECT; SOCKS is skipped with a log warning). A malformed multipart POST leaves a forged FastCGI request at byte 5120; a pipelined GET follows on the same connection. The forged request names only a random nonexistent `.php` path and carries no `PHP_VALUE`, `PHP_ADMIN_VALUE`, `allow_url_include` or `auto_prepend_file`, so it cannot execute PHP code; the alert needs PHP-FPM's `404 File not found.` answer to arrive for the follow-up GET. A well-formed multipart control with the same bytes must leave the follow-up answer unchanged. It needs an nginx front end with `fastcgi_keep_conn on` and an upstream `keepalive` pool, and an application path that opens `php://input` without draining it. Up to six poisoned pairs are sent because nginx may close the idle upstream connection before the follow-up request takes it. Other front ends that use a different FastCGI request id, Apache/HAProxy/LSAPI, paths that do not open `php://input`, and endpoints that do not answer a GET are not covered. TLS certificates are not checked. The probes do not show in the History tab.
- **60576 Post-quantum TLS** sends its own ClientHello, once per host and port. It offers only ML-KEM groups and no key share. A server that has one of them answers with HelloRetryRequest. An alert needs a fatal handshake_failure, protocol_version or insufficient_security alert, or a TLS 1.2 or older answer. It also needs a TLS answer to a control hello. A timeout, reset or damaged answer gives no alert, so a server that closes the connection without an alert is not reported. The probe uses the ZAP HTTP proxy with `CONNECT` (no or Basic authentication). It is skipped with a log warning when ZAP uses a SOCKS proxy. The probes do not show in the History tab. ZAP network rate limits and client certificates do not apply to them. The result describes the system that ends TLS (CDN, load balancer or intercepting proxy). The rule does not test certificates or signatures. A missing group is not a breach of a current NIST requirement.
- **60520 WordPress REST route confusion** reads the core version and sends one benign empty `{"requests":[]}` POST to `/wp-json/batch/v1`; a 200 `responses` response is a candidate signal only, not an exploit-chain proof.
- **60525 Editor residual files** probes the scanned directory, its parent/root and up to two linked directories with common editor/backup/config names; it is not an exhaustive filesystem brute-forcer.
- **60568 IDOR** runs numeric ±1, UUID tamper and opaque ID tamper differentials at HIGH strength only (LOW confidence), and when a ZAP context has two or more already-authenticated users it also replays the same GET as each user. It reports HIGH risk/MEDIUM confidence only when two different sessions get the same private content. It never triggers logins or modifies objects.
- **60572 Keycloak** discovers realms from the scanned path, response links/HTML or `master` (up to five candidates); realms not referenced anywhere in the scanned traffic should be scanned directly.
- **60578 IIS Forms authentication bypass** checks the host root `/web.config` only; it does not discover virtual application paths. It sends a direct control GET and a crafted path GET with literal backslashes, and raises an alert only when the crafted response returns recognizable `web.config` content that the control did not. No ViewState/RCE payload is sent; a machineKey element is reported as a boolean only. The stored responses keep only element, attribute and setting names. ZAP shows the backslashes of the stored request as `%5C`; the alert text holds the sent request line.
- **60601 Web Shell Management Traffic** is a heuristic for repeated high-entropy POSTs to script endpoints; review flagged traffic manually before acting.
- **60602 Web Shell Source Code Exposure** lowers risk/confidence for non-script content types to reduce documentation false positives.

---

## Installation

1. Download the `.zap` from the [releases page](https://github.com/crimsonwall/CrimsonRules/releases) (or build it below).
2. In ZAP, load it via **File > Load Add-on File...** (or **Tools > Manage Add-ons**, then **Load Add-on from File**).
3. Select the `.zap` file.
4. Optionally open **Tools → Options → Crimson Rules** and review the opt-in switches.

---

## Building from source

Requirements: Java 17+, Gradle 8.13+ (wrapper included).

```bash
git clone https://github.com/crimsonwall/crimsonrules.git
cd crimsonrules
./gradlew spotlessApply build
```

The add-on is written to `build/zapAddOn/bin/crimsonrules-beta-0.3.10.zap`.

Useful commands:

```bash
./gradlew test          # unit and validation tests
./gradlew build         # compile, test, package the .zap
./gradlew installZapAddOn
```

---

## Usage

1. Install the add-on.
2. Open **Tools → Options → Crimson Rules** and enable only the intrusive probes authorized for the target. Defaults are safe.
3. Run an active scan as usual, or select individual rules in **Scan Policy**.
4. Each rule can be enabled/disabled, given an attack strength and alert threshold independently.

### Options panel / configuration switches

| Option / config key | Default | Effect |
| --- | --- | --- |
| `allowIntrusive` | `false` | Enables parser-discrepancy probes (60514) |
| `allowCachePoisoning` | `false` | Enables isolated cache-poisoning probes (60518, 60557) at INSANE |
| `allowUploadProbes` | `false` | Enables PHP2Shell session-upload probe (60512), PHP-FPM request-smuggling probe (60577) and Confluence setup upload probe (60541) |
| `allowWebShellCanaries` | `false` | Enables safe echo/eval web-shell canaries (60565) |
| `allowThirdPartyBuckets` | `false` | Enables read-only third-party bucket checks (60524) |
| `thirdPartyBucketAllowlist` | *(empty)* | Comma-separated hostnames allowed for third-party bucket checks |
| `sharedProbeCache` | `true` | Share short-lived stripped-auth GET responses between rules within a session |
| `maxRequestsPerHost` | `400` | Per-host active probe budget for a session (`0` = unlimited); excess probes are skipped and counted in diagnostics |

Third-party bucket fetches additionally require the bucket host to be in the ZAP scope when a session/scope exists. No write or upload-to-valid-backup payload is sent. The Langflow (60539) and PHP-CGI (60549) rules run a harmless command on the target to prove code execution.

### Attack strength behaviour

| Rule | LOW | MEDIUM | HIGH | INSANE |
| --- | --- | --- | --- | --- |
| Host Header Injection (60501) | `Host`, `X-Forwarded-Host` | same | same + `X-Host` | same + `Forwarded` + arbitrary Host acceptance |
| Suspicious Input Transformation (60503) | 7 checks | 11 checks | 14 checks | 14 checks |
| Blind Code Injection (60504) | 1 payload/language | all payloads | all + 2 confirmations | all + 2 confirmations |
| NoSQL Injection (60511) | 1 operator, 3 leaves | 2 operators, 5 leaves | 3 operators, 10 leaves, timing (1 leaf) | 3 operators, 16 leaves, timing (2 leaves) |
| Web Shell Active (60564) | PHP shell names | all names | all names | all names |
| Web Shell Canary (60565) | off | 2 files (when enabled) | all files (when enabled) | all files (when enabled) |
| IDOR (60568) | off | off | numeric ±1 probe | numeric ±1 probe |
| Cache poisoning (60518/60557) | off | off | off | isolated replay check (when enabled) |
| API docs / Prometheus / nginx surface (60558/60560/60563) | off | on | on | on |

Alert threshold: at HIGH, alerts with LOW confidence are not raised. LOW and MEDIUM raise all alerts.

Forced-user mode: ZAP cannot send an anonymous request in this mode. Checks that need "no authentication" are skipped and one warning is logged. These are the authentication bypass, open API and admin surface, bucket listing, Langflow, IDOR cross-user, JWT and GraphQL access checks. They include the IIS Forms authentication bypass (60578), H2 console, API documentation, Apache Axis, Vite dev server, GraphQL introspection, Arcadyan router and Keycloak Admin REST checks. All other checks run as the forced user.

Anonymous requests remove the `Authorization`, `Cookie`, `Proxy-Authorization`, `X-API-Key` and `X-Auth-Token` headers.

GraphQL data check (60571): the anonymous answer must hold the same data as the original. Null values, empty text and empty lists are not data. The risk is HIGH for a credential header, MEDIUM for a session cookie and LOW for other cookies. CSRF cookies are not session cookies.

Timing checks use ZAP's common rule configuration (`rules.common.sleep`, default 15 seconds, fallback 5 seconds).

### Alert references and tags

Alerts use stable sub-reference IDs such as `60501/host`, `60503/unicode-bitwise-overflow`, `60529/confluence-26084` or `60562/theme-style`, so alert filters can target individual checks. Rules carry OWASP 2025 / OWASP LLM tags where applicable.

---

## Options panel

**Tools → Options → Crimson Rules** provides checkboxes for all six opt-in switches plus the third-party bucket host allow-list, with explanatory labels and a reminder that intrusive probes require authorization. The panel uses the same `CrimsonRulesParam` as the API and config file, and changes are logged.

---

## API

| Endpoint | Description |
| --- | --- |
| `GET /JSON/crimsonrules/view/listRules/` | Lists all rules with `id`, `className`, `messageKey`, `family`, `name`, `source` (`data`/`custom`), `loaded`, and for data-driven rules `risk`, `confidence`, `category`, `cwe`, `wasc`, `tags` and `optIn` |
| `GET /JSON/crimsonrules/view/getConfig/` | Returns all opt-in switches, the allow-list, `maxRequestsPerHost`, `ruleCount` and `dataRuleCount` |
| `GET /JSON/crimsonrules/view/getDiagnostics/` | Returns probe requests sent, failures, cache hits, budget skips, recent failure details, rule counts, probes schema version and current budget |
| `GET /JSON/crimsonrules/action/setConfig/?allowIntrusive=true&...` | Updates switches/allow-list/`maxRequestsPerHost`; requires strict `true`/`false` and integer values, validates before mutating, logs previous→new values |

---

## Safety

- No destructive payloads, file writes, reverse shells, or third-party verification callbacks.
- Intrusive/dual-use checks are off by default and configurable in the UI, config file or API.
- Timing and transformation checks use control requests and repeat confirmation.
- Host header probes include a cache-buster and reject blanket header-echo pages using an independent Referer canary.
- Passive rules make zero requests.
- Exposure probes strip `Authorization`, `Cookie` and `Proxy-Authorization`; source maps and bucket checks avoid cross-origin fetching except for explicitly allow-listed, in-scope third-party buckets.
- Secrets in evidence (JWT, API keys, auth headers, passwords) are redacted.
- Response bodies are capped at 1,000,000 characters before regex matching.
- Per-host probe requests are budgeted (default 400 per session, configurable in Options/API) with counters exposed via `getDiagnostics`.
- `probes.json` schema version and regex compilation are validated with warnings; fixture tests cover a positive and negative response for every data-driven rule.

---

## Overlap with built-in ZAP rules

| Area | Built-in ZAP / bundled add-on | Crimson Rules position |
| --- | --- | --- |
| LDAP Injection | Alpha **40015** | Not duplicated; broader built-in rule recommended |
| Suspicious input transformation | Alpha script **100044** | Java rule with 4 extra checks and strength gating; enable only one |
| MongoDB/NoSQL | Beta **40033**, timing **90039** | Database-agnostic JSON/bracket/operator/$where rule; disable if beta rules suffice |
| SSTI | Built-in SSTI rules | Jinja/Flask-specific rule **60542** uses arithmetic/control markers |
| CORS | Release **40040** | Keycloak-specific CORS check **60572** adds preflight status/method validation |
| Hidden files / backups | Release **40035** | Editor residual files **60525** adds editor-specific names and stronger evidence |
| External redirect / cache | Various built-in scripts | Cache poisoning **60557**/**60518** is isolated-path, opt-in, INSANE only |
| Java serialization | Built-in passive rules | **60603** covers non-Java serialization markers |

---

## Research and references

- [ActiveScan++](https://github.com/PortSwigger/active-scan-plus-plus)
- [ZAP Active Scan Rules (release)](https://www.zaproxy.org/docs/desktop/addons/active-scan-rules/)
- [ZAP Active Scan Rules (beta)](https://www.zaproxy.org/docs/desktop/addons/active-scan-rules-beta/)
- [ZAP Active Scan Rules (alpha)](https://www.zaproxy.org/docs/desktop/addons/active-scan-rules-alpha/)

---

## License

Apache License 2.0 © 2026 [Crimson Wall](https://crimsonwall.com)
