# OWASP-Style Testing Checklists for CTF Web Targets

A compact, executable checklist distilled from the OWASP testing methodology and
the `testing-*` playbooks. Use it after triage when a web target looks like a
real application rather than a single-puzzle endpoint. Each section states what
to test, how to probe, and the evidence needed before claiming a finding.

## OWASP Test: Scope and Test Plan

- Record target host(s), allowed methods, auth accounts, and out-of-scope paths.
- Map the app: crawl + JS bundle parsing + API docs (`/swagger`, `/openapi.json`,
  `/v3/api-docs`) + sitemap/robots. Note frameworks, versions, sessions,
  roles, and third-party integrations.
- Build a state machine for multi-step flows (signup, reset, checkout,
  invite) before fuzzing individual parameters.
- Define a clean baseline: fresh browser/proxy profile, no cache, one known
  valid account, one second account for IDOR comparisons.

## OWASP Test: Information Gathering and Recon

- Passive: DNS, CT logs, WHOIS/RDAP, Wayback, JS source maps, GitHub search,
  error pages, response headers (`Server`, `X-Powered-By`, cookies).
- Active: directory/file discovery (`ffuf`, `feroxbuster`, `gobuster`),
  extension and backup enumeration (`.bak`, `.old`, `.zip`, `~`, `.swp`),
  virtual hosts (`Host` header fuzzing), and parameter discovery.
- Check exposed sensitive files: `/.git/HEAD`, `/.env`, `/.svn/`,
  `/.DS_Store`, `/backup.zip`, `/config.php.bak`, `/debug`, `/actuator`.
- Fingerprint versions and search CVE/PoC matches; prefer behavior-based
  confirmation over banner-only claims.
- Evidence: exact URL, response snippet, and why the exposed data is secret.

## OWASP Test: Configuration and Deployment

- Security headers: CSP, HSTS, `X-Content-Type-Options`, `X-Frame-Options`/
  `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`; missing headers
  alone are usually low severity unless they enable an exploit chain.
- CORS: send `Origin: https://evil.example` to interesting `/api/*` endpoints
  with `credentials: true`; check exact reflection + `ACAO` + credentials.
- HTTP methods: `OPTIONS`, `TRACE`, `PUT`, `DELETE`; test method override
  headers (`X-HTTP-Method-Override`) and verb-based auth inconsistencies.
- Default credentials and admin panels (actuator, Grafana, Jenkins, PHPMyAdmin,
  H2 console, Tomcat manager); test only within authorized scope.
- TLS/email posture as recon signal: weak protocols, expired certs, SPF/DKIM/
  DMARC; report only with demonstrated impact.

## OWASP Test: Authentication and Sessions

- Enumeration: login/register/reset responses and timings for valid vs invalid
  users.
- Password policy and reset: token entropy, expiry, single-use, cross-account
  acceptance, host-header poisoning of reset links.
- Lockout/rate limit: per-account vs per-IP, bypass via headers, distributed
  attempts, race windows.
- Session cookie flags and regeneration after login; fixation via pre-set
  cookie; logout/password-change invalidation; `SameSite` behavior.
- MFA: OTP brute force/reuse, response manipulation, skip-step, race, backup
  codes, remember-device trust, and social recovery.
- SSO/OAuth/SAML: redirect_uri validation, state/nonce, PKCE, signature
  wrapping/comment injection; see the auth playbooks file for payloads.

## OWASP Test: Authorization and Access Control

- Horizontal: swap object IDs across two accounts (REST + GraphQL + exports).
- Vertical: low-priv user calls admin routes/functions; check UI-only hiding,
  HTTP method gaps, and versioned API differences.
- Forced browsing: direct requests to protected pages/actions after logout.
- Mass assignment: add `role`, `is_admin`, `owner_id`, `balance`, `price`,
  `permissions`, nested profile/org fields to write requests.
- GraphQL: introspection, field suggestions, `node(id:)`, aliases, nested
  mutations, cross-tenant resolvers.
- Evidence: response body diff or state change between accounts, not status
  code alone; include exact request and stolen/affected field.

## OWASP Test: Input Validation and Injection

- SQLi: error, boolean, time-based, union, stacked (where supported); test
  JSON/HTTP headers/cookies, numeric vs string contexts, and second-order
  storage paths (store then trigger in admin/report views).
- NoSQLi: operator injection (`$ne`, `$gt`, `$regex`) in JSON bodies and query
  params; test array/object coercion in PHP/Node parsers.
- Command/LDAP/XPath/SSTI: start with harmless math/callback probes, then
  escalate to file read/RCE; identify template engine before payload selection.
- XSS: reflected/stored/DOM; check encoding contexts (HTML, attribute, JS
  string, URL), CSP, and mutation XSS; use an alert/callback as proof.
- XXE/SSRF/LFI: parser behavior, allowlist bypasses, redirect chains, cloud
  metadata, file wrappers, log poisoning; validate with an OOB interaction.
- Deserialization: Java/PHP/Python/.NET magic markers; use harmless DNS/HTTP
  callbacks before gadget chains.
- Evidence: request/response with payload and observable effect, plus a clean
  negative control.

## OWASP Test: Cryptography and Sensitive Data

- Transport: HTTP→HTTPS redirects, HSTS, mixed content, cookie `Secure`.
- Storage: secrets/keys in JS/env files, weak password hashes (`MD5/SHA1`
  unsalted), hardcoded JWT secrets, client-side encryption that leaks keys.
- Token formats: JWT algorithm confusion/none, weak HMAC, `kid` injection,
  unsigned tokens trusted, predictable reset/OTP tokens.
- Padding-oracle and ECB pattern checks for custom crypto endpoints; compare
  ciphertext blocks for repeated plaintext.
- Evidence: actual secret/token recovery or signature bypass, not just old TLS
  version or missing HSTS.

## OWASP Test: Error Handling and Logging

- Trigger errors on API/JSON endpoints, malformed bodies, wrong content types,
  oversized inputs, and invalid enum values.
- Look for stack traces, SQL errors, framework debug pages, internal paths,
  cloud metadata, or secret values in errors.
- Test log injection (CRLF) and whether user input lands verbatim in admin
  logs/emails; check log4j-style lookups only with safe callbacks.
- Verify whether authentication failures are logged/alerted (CTF context:
  often a side channel or flag location).

## OWASP Test: Business Logic

- Price/quantity manipulation, negative values, discount stacking, coupon
  reuse, currency swaps, refund abuse, and gift-card/trial limits.
- State-machine bypass: call step 2/3 directly, replay tokens, skip payment,
  tamper client state, reuse invite/reset tokens across accounts.
- Race conditions on redemption/purchase/transfer/claim/vote with parallel
  requests; confirm persistence server-side.
- Email/notification logic: header injection, HTML injection, link-poisoning
  via Host/forwarded headers, unsubscribe token abuse.
- Evidence: concrete economic/state gain on a test account.

## OWASP Test: API and Web Service Testing

- Inventory all versions (`/v1`, `/v2`, `/internal`) and compare auth on each.
- Object/property level auth: read-only vs write-only fields, hidden params,
  excessive data exposure in nested responses, mass assignment.
- Rate limits and resource limits: pagination caps, batch endpoints, GraphQL
  aliases, JSON depth/size, regex DoS; test idempotency keys.
- OData/gRPC/WebSocket surfaces: see the auth/API playbook for blind filters,
  `$batch`, reflection, CSWSH, per-message auth, and frame tampering.
- Content types: XML/YAML/JSON parser swaps, multipart boundary tricks,
  charset confusion, and duplicate keys (`__proto__`, parameter pollution).

## OWASP Test: Client-Side and Browser

- DOM XSS via sources/sinks; postMessage origin checks; open redirect and
  `javascript:`/`data:` handling; CSP bypass/loose directives.
- `localStorage`/`sessionStorage` tokens, service worker cache, IndexedDB
  secrets, cross-origin leakage via CORS/postMessage.
- Clickjacking (frame-ancestors), CSRF (token presence, SameSite, method),
  and tabnabbing; test CORS + credentials separately.
- Browser caching of authenticated pages and cache deception suffixes.
- Evidence: executed script/callback or cross-origin data read in a real
  browser context.

## OWASP Test: Mobile and Thick Client (Web-Adjacent)

- Decompile APK/IPA (jadx, apktool, Hopper/strings) and grep endpoints,
  API keys, Firebase URLs, pinning logic, and exported components/deeplinks.
- Intercept traffic (Burp/mitmproxy) with pinning bypass (Frida/objection) in
  authorized scope; test auth tokens, IDOR, and hidden API versions.
- Insecure storage: `SharedPreferences`, SQLite, Keychain/Keystore, logs,
  clipboard, backups.
- Deep links and WebViews: `intent://`, custom schemes, JS bridges, and
  `addJavascriptInterface` exposure.
- Evidence: recovered secret/token or server-side bypass via mobile-only API.

## OWASP Test: AI and LLM Features

- Direct/indirect prompt injection, system-prompt leakage, RAG/document
  poisoning, and tool/agent abuse; validate with OOB callback or tool action.
- Check that authorization lives in tools/backends, not only in the model;
  test data exfil through markdown images, links, and tool fetches.
- See `llm-redteam-playbooks.md` for payload classes, test harnesses
  (garak/PyRIT/Promptfoo), and guardrail evaluation.

## OWASP Test: Validation and Reporting Gate

- Reproduce from a clean session with minimal requests; keep a negative
  control proving the signal is caused by the test input.
- Separate observation from impact: missing header, verbose error, or
  introspection alone is not a solved challenge unless it yields the flag.
- Record the chain (precondition → request → effect → flag/secret), exact
  tool commands, and cleanup steps for any test accounts or modified data.
