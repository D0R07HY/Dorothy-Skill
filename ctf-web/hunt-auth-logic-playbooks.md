# Web Hunt — Auth, Logic, and Platform Playbooks

Condensed from the public `hunt-*` playbooks covering authentication bypass,
account takeover, sessions, OAuth/SAML, IDOR, API misconfiguration, business
logic, races, cache poisoning, GraphQL/gRPC/WebSocket, framework-specific
surfaces, source leaks, CI/CD, cloud/K8s misconfig, and LLM features.

## Web Hunt: Authentication Bypass

- Legacy protocol matrix: WordPress XML-RPC (`/xmlrpc.php`), SAML/SSO callback
  paths (`/saml/acs`, `/auth/saml/callback`), OAuth callbacks, partner/admin
  subdomains, `/?wc-api=`, and `/api/v*/auth`.
- Look for sibling apps sharing cookie scope: a weaker app on a subdomain may
  set a session cookie accepted by the main app; test cookie domain/path and
  authentication state transitions.
- Try bypasses around SSO: local login endpoints, XML-RPC basic auth, password
  reset flows, and `X-Forwarded-*`/host-based auth decisions.
- For SAML: signature stripping (unsigned assertion accepted), XML Signature
  Wrapping (XSW) where a valid signed assertion is moved but the app consumes
  an injected unsigned one, and comment injection in `NameID`
  (`admin@company.com<!---->.evil.com` can canonicalize differently than the
  app's text-node read).
- For Duende/IdentityServer-style BFFs: test token confusion and session
  fixation; for YARP `UserOrClient`/`UserOrNone` policies, check whether an
  authenticated user can reach client-only paths.
- Validate with an actual authenticated response/state change using two
  accounts; a different error page or 302 is not auth bypass.

## Web Hunt: Account Takeover (ATO) Paths

- **Password-reset poisoning:** `Host`/`X-Forwarded-Host` controls the reset
  link → victim clicks attacker host → token leaks. Confirm by receiving the
  token in your listener.
- **Token leakage via Referer/open redirect:** reset or OAuth tokens in URL
  query can leak to third-party resources or through `next=` redirects.
- **Weak/predictable tokens:** measure entropy, check timestamp/sequential
  patterns, expiry, reuse, and cross-account acceptance. Try reset tokens
  issued before/after password change and tokens reused across accounts.
- **Email change without re-auth:** change email then trigger reset; test
  step-up requirements and whether old sessions remain valid.
- **JWT/session manipulation:** weak HMAC secret, `none`/algorithm confusion,
  claim tampering (`sub`, `email`, `role`), `kid`/`jku` injection.
- **MFA/social recovery abuse:** see MFA bypass patterns; test security
  questions, backup codes, and support workflows.
- **OAuth subdomain takeover:** dangling `redirect_uri` subdomain lets you
  receive auth codes for the parent app.
- ATO severity gate: show full unauthenticated→victim-account chain, what the
  victim loses, and reproducibility from a clean browser in ~10 minutes.

## Web Hunt: Session Management

- Capture two real sessions A/B with `curl`; compare:
  - session ID regeneration on login (fixation if unchanged),
  - invalidation on logout, password change, and email change,
  - cookie attributes (`HttpOnly`, `Secure`, `SameSite`, `__Host-`/`__Secure-`,
    `Path`, `Domain`).
- Session fixation: set a known cookie (`?sid=` or attacker-supplied cookie)
  before login; if the same ID becomes authenticated, fix an admin/SSO
  session and demonstrate takeover.
- `SameSite=Lax` bypass: top-level GET navigations still send cookies; a
  sibling subdomain can trigger state-changing navigation (compare Argo CD
  `CVE-2024-22424`).
- Session ID entropy: collect many IDs and estimate bits; flag short,
  sequential, timestamp-based, or low-entropy IDs.
- Refresh tokens: test rotation and reuse detection. If a rotated token can
  be replayed without invalidating the token family, that is the core bug.
- JWT-as-session: check expiry/`nbf`/`aud`/`iss` validation, revocation, and
  whether logout actually invalidates the token.
- Validate with body-diff (unique identity marker), not status code alone; use
  a random/garbage cookie as a negative control.

## Web Hunt: MFA and OTP Bypass

- No rate limit on OTP: test distributed attempts, response-code differences,
  and lockout thresholds.
- OTP reuse: whether a successfully used code remains valid; whether an
  expired code still works.
- Response manipulation: flip `success:false`→`true` client-side; if the server
  still rejects, it is not a real bypass. Test with a proxy on the actual
  server response/state.
- Skip the MFA step: directly request post-MFA routes or manipulate workflow
  state/cookies; try replaying the pre-MFA session after flow completion.
- Race MFA verification: send multiple OTP guesses or validations in parallel;
  check if one attempt resets the counter or locks out only one connection.
- Backup-code brute force and "remember this device" trust escalation:
  inspect device cookie entropy/binding and whether it bypasses MFA for
  password-only login.
- Chain: MFA bypass + password reset/ATO = account takeover; document exact
  precondition.

## Web Hunt: Brute Force and Enumeration

- Classify rate-limit states: hard block, soft throttle, per-account lockout,
  and no limit. Test both valid and invalid usernames to detect enumeration.
- Username/email enumeration: compare status, body length/message, and timing
  across valid/invalid accounts; also test registration and reset endpoints.
- IP/source rotation: `X-Forwarded-For`, multiple egress IPs, and IPv6/HTTP2
  connections; only use within authorized scope.
- OTP brute force: small keyspaces (4-6 digits), response timing, and race
  windows; check whether lockout is per-account, per-IP, or bypassable via
  password-reset/login flow split.
- Token entropy: measure length/charset and check for time-based or PRNG
  patterns; do not rely on eyeballing.
- ReDoS detection: test pathological inputs with timing only in lab/target
  scope; avoid destructive load.
- Validate with a real login/state change, not just a 429/unusual status.

## Web Hunt: OAuth and OIDC

- Hunt endpoints: `/oauth/authorize`, `/oauth/token`, `/auth/callback`,
  `/.well-known/openid-configuration`, and `redirect_uri`/`client_id` in JS.
- `redirect_uri` bypass shapes:
  - host confusion `https://legit.com@evil.com`, `https://legit.com.evil.com`,
    `https://evil.com#legit.com`;
  - path traversal `https://legit.com/oauth/callback/../../redirect?...`;
  - open redirect on the registered domain (`/logout?next=https://evil.com`);
  - parameter pollution (two `redirect_uri` values) and encoded slashes.
- Prefix-match pitfall: `https://acme.example@evil.com/cb` passes a server
  `startswith("https://acme.example")` check and browsers navigate to
  `evil.com`; with a trailing slash prefix, `https://acme.example/@evil.com/cb`
  stays on `acme.example` (not exploitable). Verify both server validation and
  browser URL parsing.
- `state` CSRF: check whether state is missing, static, not session-bound, or
  only format-validated. Test code injection with attacker code + fixed state.
- Nonce/ID-token checks: whether nonce is validated after code exchange;
  whether token/code in query leaks via Referer from callback pages.
- PKCE: test `code_challenge`/`code_verifier` enforcement; downgrade or omit
  PKCE where the server does not require it.
- Mobile deep links: custom schemes, `intent://`, encoded redirect URIs, and
  WebView token leakage; check Android `intent-filter` handling.
- Validate by exchanging an authorization code for the victim's token/session
  using a fresh browser flow.

## Web Hunt: SAML and SSO

- Endpoints: `/saml/acs`, `/sso/saml`, `/auth/saml/callback`, metadata and
  `.well-known` routes.
- Attack menu: XML Signature Wrapping (valid signature covers one assertion,
  app consumes another), signature stripping, comment injection in `NameID`
  (C14N comment discrepancies), XXE in the assertion, and `NameID`/attribute
  manipulation (role/admin attributes).
- XML parser discrepancy: test duplicate assertions, comments inside values,
  namespace prefix tricks, and entity expansion; check whether the app
  validates the signed element reference precisely.
- `RelayState` is frequently unvalidated: test CSRF/login-CSRF and open
  redirect via RelayState.
- Validate by authenticating as the target identity / observing IdP-signed
  attribute changes; a malformed response error is not proof.

## Web Hunt: IDOR and Object-Level Authorization

- Hunt objects across REST, GraphQL, and mobile APIs: users, invoices,
  orders, messages, orgs, files, vouchers, exports. Compare responses across
  two accounts (A vs B) for each HTTP verb.
- Sequential IDs: enumerate near a known ID with `ffuf`/Burp Intruder, but
  first verify the resource actually differs and ownership is enforced.
- UUID/hash bypass: harvest UUIDs from notifications, webhooks, JS bundles,
  GraphQL responses, or emails; decode base64/obfuscated IDs.
- Test method/version gaps: `/v1/` vs `/v2/`, GET protected but POST/DELETE
  unprotected, org-level endpoints with user-scoped tokens.
- GraphQL: test `node(id:)`, relay global IDs, nested object fields, and
  mutations across tenants; auto-generated resolvers often skip field-level
  authorization.
- Validate with a state change or sensitive data from account A returned to
  account B; same-status/same-shape responses require body diff.
- Chains: IDOR email endpoint → password reset → ATO; file-download IDOR +
  filename-controlled `Content-Disposition` → reflected XSS; GraphQL node IDOR
  → private object graph.

## Web Hunt: API Misconfiguration and Mass Assignment

- Mass assignment: add privileged fields (`role`, `is_admin`, `verified`,
  `price`, `balance`, `credits`, `owner_id`, `permissions`) to registration,
  profile, order, and invitation endpoints; test nested objects and arrays.
- Framework clues: Laravel `$fillable`, Rails strong params, Django serializers,
  Spring Data binding, Node object spreads. Look for hidden fields in GET
  responses/docs and replay them in writes.
- JWT issues: `none` algorithm, RS256→HS256 confusion, weak HS256 secret,
  `kid` path traversal/SQL injection, `jku`/`x5u` header abuse; test whether
  claims are rechecked server-side.
- OData surfaces (SharePoint/Dynamics/Power Platform): `$filter`, `$select`,
  `$expand`, `$batch`; boolean blind extraction with
  `startswith(secret,'a')` and column disclosure via `$select`; WAFs often
  miss these as "legitimate" OData keywords.
- CORS misconfiguration pairs with API data: reflected origin + credentials
  enables cross-origin reads of `/api/me` or tokens.
- Prototype pollution in Node/JSON APIs: `__proto__`, `constructor.prototype`,
  query parsers; test for auth/role/flag pollution and RCE chains.
- Validate by observing persisted privilege/price/ownership change.

## Web Hunt: Business Logic

- Map workflows first: signup, invite, trial, purchase, refund, coupon,
  transfer, shipping, subscription, export. Record expected state machine.
- Price/quantity manipulation: negative quantities, zero-price, currency
  confusion, rounding, bulk discounts, coupon stacking/reuse, integer overflow
  in totals.
- Workflow step bypass: call later-step APIs directly, replay earlier tokens,
  skip payment/verification, tamper client-side state, and cross-flow token
  reuse.
- Race windows on coupons, redemptions, balances, referrals, likes/votes, and
  account upgrades; see race playbook below.
- Role/permission logic: invitation acceptance with privileged role, org
  transfer, ownership changes, soft-delete persistence, cross-tenant IDs.
- Email/notification logic: HTML injection, SMTP/header injection via fields,
  account-linking emails, unsubscribe token abuse.
- Validate with a concrete economic/state gain (free order, extra credits,
  admin role) on a test account; document preconditions.

## Web Hunt: Race Conditions

- Race-prone routes: `/redeem`, `/apply-coupon`, `/claim`, `/purchase`,
  `/checkout`, `/transfer`, `/withdraw`, `/invite`, `/upgrade`, `/vote`,
  `/delete`, `/follow`.
- Use HTTP/2 single-packet or gate-synchronized parallel requests (Burp Turbo
  Intruder, `curl` parallel loop, Python `asyncio`); compare with a sequential
  baseline to prove a real race rather than normal retry behavior.
- Classic target: single-use coupon/redemption/credit — fire 10-20 requests;
  success if more than one response is honored or balance changes multiple
  times.
- Bypass rate limits/idempotency by sending simultaneously before counters
  increment; test whether idempotency keys are optional/reusable and whether
  DB unique constraints are enforced after the race.
- Validate server-side persistence (order API/balance/state), not optimistic
  UI or echoed responses.

## Web Hunt: Cache Poisoning and Deception

- Detect cache: `X-Cache`, `CF-Cache-Status`, `Age`, `Via`,
  `Cache-Control: public`, `Surrogate-Control`.
- Unkeyed header poisoning: `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`,
  `Forwarded`, `X-Original-URL`, `X-Rewrite-URL`; reflect into HTML/meta/canon
  links and verify from a clean client/cache edge.
- Web cache deception: append static-looking suffixes (`.css`, `.js`, `.jpg`)
  to authenticated URLs so a cache rule stores private responses; fetch
  unauthenticated from another client to confirm leakage.
- Use unique cache-busting query keys for testing; verify the poisoned response
  is actually served to a different client and persists for the TTL.
- Combine with XSS, open redirect, or host-header password reset for impact.

## Web Hunt: GraphQL

- Find endpoints (`/graphql`, `/api/graphql`, `/query`, `/gql`) and fingerprint
  with `{__typename}` or introspection (`__schema`). If introspection is
  disabled, abuse field suggestions (`{ unknownField }` → "Did you mean...")
  or `clairvoyance`.
- Test alias/batch amplification for rate-limit bypass and brute-force
  (multiple login attempts in one request), plus depth-limit bypass with
  recursive fragments.
- Authorization: test queries/mutations unauthenticated, with lower-priv
  tokens, and cross-tenant; check `node(id:)`, nested object resolvers, and
  hidden/admin mutations.
- Injection: SQLi/NoSQLi through GraphQL arguments/resolvers (including
  time-based blind), SSRF through URL fields, and IDOR via global IDs.
- Validate with actual data access/state change; introspection alone is not a
  vulnerability.

## Web Hunt: gRPC and gRPC-Web

- Fingerprint ports (50051, 443 HTTP/2) using `grpcurl`, `grpcui`, or reflection
  probing; enumerate services/methods via server reflection.
- Test unauthenticated and low-priv calls for every method; check whether
  authorization exists at the gRPC layer or only at an HTTP gateway.
- Look for proto/schema leaks, `grpc-web`/`grpc-gateway` JSON transcoding
  inconsistencies (auth enforced on gRPC but not gateway, or vice versa).
- Trust-boundary bypass via metadata headers (`authorization`, `x-forwarded-*`,
  `x-user-*`); test HTTP/2 header handling and message size limits.
- Watch for `CVE-2023-44487` (HTTP/2 Rapid Reset) only in authorized DoS/research
  scope; prefer non-destructive validation.

## Web Hunt: WebSocket

- Discover handshake URLs from JS (`new WebSocket`, `io(`, `signalr`,
  `Phoenix.Socket`, `/cable`) and probe with upgrade headers; socket.io
  polling handshake leaks version and `sid`.
- CSWSH requires: cookie-authenticated handshake + no per-connection token +
  missing Origin check. Probe `Origin: https://evil.com`; verify with a
  cross-site PoC, not only the header echo.
- Handshake auth ≠ message auth: send privileged actions with no cookie or a
  low-priv session; test `userId`/`role` fields in frames.
- Message tampering: alter price, amount, `userId`, order totals; confirm the
  server persisted the change via REST/fresh socket (optimistic UI echo is not
  proof).
- Namespaces/rooms (socket.io `40/admin,`, SignalR, Phoenix) may skip join
  authorization; test namespace joins, room subscriptions, and forged `sid`
  replay.
- Handshake-layer smuggling: invalid `Sec-WebSocket-Version` can make the
  origin reply 426/400 while a proxy already tunneled; only relevant with
  mismatched proxy/origin handling.

## Web Hunt: DOM, postMessage, and Client-Side

- Sources: `location.hash/search/href`, `document.referrer`, `postMessage`,
  `localStorage`, URL query parsed by framework router.
- Sinks: `innerHTML`, `document.write`, `eval`, `Function`, jQuery `.html()`,
  React `dangerouslySetInnerHTML`, template engines in browser, script URL
  injection.
- DOM clobbering: inject named elements (`<img name=config>` / `<a id=...>`) to
  shadow globals used by scripts; test `postMessage` handlers without strict
  origin checks, service worker abuse, and CSS exfiltration of tokens.
- Validate in a real browser context (or headless Chrome) with a callback or
  observable action; check CSP and Trusted Types.

## Web Hunt: Source Leaks and Debug Endpoints

- Quick wins: `/.git/HEAD`, `/.env`, `/.svn/`, `/.DS_Store`,
  `/config.js`, `/debug`, `/actuator`, `/swagger.json`, `/openapi.json`,
  `/robots.txt`, `/sitemap.xml`, `/.well-known/`.
- JS bundles: source maps (`*.js.map`), webpack chunk IDs, hardcoded API keys,
  internal hostnames, feature flags, hidden routes, GraphQL operation names.
- `.git` exposure: fetch `HEAD`, `config`, `index`, reconstruct objects or use
  `git-dumper`; check `.git/logs` for author emails/commit paths.
- Swagger/OpenAPI: enumerate hidden parameters/endpoints and auth bypasses;
  test `$ref`/SSRF only if parser fetches remote refs.
- Validate a leaked secret by using it (in scope) or proving the file contains
  live credentials; a public file that is intentionally public is not a leak.

## Web Hunt: Next.js

- Fingerprint version/build ID; probe `/_next/static/`, `/_next/image?url=`
  for SSRF/image optimization abuse, and `/_next/data/<buildId>/...` for data
  exposure/IDOR.
- Test Server Actions (POST with `Next-Action` header) for authorization gaps,
  CSRF-like cross-origin invocation, and IDOR; check middleware auth bypasses
  via path normalization, header spoofing, and matcher exclusions.
- ISR/cache poisoning: manipulate cache keys/headers; check debug stack frames
  and environment-variable leakage through error pages.

## Web Hunt: Node.js and Express

- Fingerprint `X-Powered-By: Express`; test prototype pollution via JSON body,
  query parser (`qs`), and `__proto__`/`constructor[prototype]`.
- Prototype pollution → RCE: pollute `shell`/`NODE_OPTIONS`/template options in
  `child_process` sinks; test EJS/Pug/Handlebars SSTI with engine-specific
  payloads (`<%= ... %>`, `#{...}`, `{{...}}`).
- `trust proxy` abuse: spoof `X-Forwarded-For` to bypass IP allowlists/rate
  limits; test `/proc/self/environ` reads through path traversal/file sinks.
- Validate pollution with a visible behavioral change (auth bypass, rendered
  output, command execution callback).

## Web Hunt: Laravel and PHP

- Fingerprint via `X-Powered-By`, `laravel_session`, `/vendor/laravel`,
  debug pages. Debug mode + Ignition → `CVE-2021-3129` RCE (chain with log
  poisoning if needed).
- Telescope/Horizon exposure leaks queries, jobs, auth tokens, and environment
  data; `/.env` + leaked `APP_KEY` enables cookie deserialization/RCE chains.
- Signed URL manipulation: test whether signature validation covers the full
  URL/path/query; try parameter changes.
- Mass assignment via Eloquent `$fillable` gaps; PHP object injection via
  `unserialize()`/Laravel cookie decrypt with leaked key; `phpggc` gadget
  chains.

## Web Hunt: Spring Boot and Java

- Fingerprint `/actuator`, `/swagger-ui`, `/v3/api-docs`, default error JSON.
  Enumerate actuator endpoints (`env`, `heapdump`, `threaddump`, `loggers`,
  `mappings`, `jolokia`); heap dump can leak secrets/tokens.
- H2 console enabled → JDBC URL `jdbc:h2:mem:` + `CREATE ALIAS ...` RCE;
  Jolokia JMX exposure → MLet/logback `JNDI` RCE.
- Spring4Shell `CVE-2022-22965` (Tomcat WAR, Java 9+) and Spring Cloud
  Function SpEL `CVE-2022-22963`; test SpEL injection in headers/params.
- Check unauth actuator/env + `/refresh` style endpoints; validate by reading
  real secrets/config or confirming command execution.

## Web Hunt: ASP.NET, SharePoint, and NTLM

- ASP.NET version/headers (`X-AspNet-Version`, `ASP.NET_SessionId`), trace.axd
  / elmah.axd exposure, ViewState without MAC, Telerik
  `RadAsyncUploadHandler`, and legacy SharePoint 2013 surfaces.
- SharePoint: check `/_layouts/15/download.aspx?SourceUrl=` is **not**
  automatically SSRF (error-echo false positive); test Picker.aspx and known
  CVE patch levels via version/build evidence.
- NTLM info leaks: `WWW-Authenticate: NTLM`, `401` on internal hosts, SMB/EWS
  endpoints; distinguish intranet-only intentional leaks from reportable
  external leakage, and use Responder/ntlmrelayx only in authorized scope.
- Validate actual file access/RCE/credential capture instead of banner-only
  claims.

## Web Hunt: Subdomain Takeover and TLS/Network

- Dangling DNS: CNAME/NXDOMAIN to unclaimed SaaS/cloud resources, expired
  buckets, dangling A records; verify by claiming the resource (authorized) or
  checking provider fingerprint + HTTP response, not just NXDOMAIN.
- Certificate Transparency: `crt.sh`, certspotter, SAN pivots to find forgotten
  subdomains; combine with dangling records.
- TLS/email/DNS checks are recon signals: HSTS, SPF/DKIM/DMARC, CAA, AXFR
  (rare), mTLS. Only report when there is demonstrable impact (e.g., spoofing
  allowed by receiver policy, subdomain takeover, private key leak).
- High-value chains: takeover + OAuth `redirect_uri` whitelist → auth-code
  theft; takeover + wildcard cookie domain → session fixation; takeover + CSP
  script-src → XSS.

## Web Hunt: CI/CD and Supply Chain

- Jenkins: unauthenticated script console (`/script`), `/cli` file read
  `CVE-2024-23897`, exposed credentials in job configs/logs.
- GitHub Actions: `pull_request_target` + checkout of attacker PR →
  "pwn request"; `${{ github.event.* }}` interpolated into `run:` → shell
  injection; self-hosted runner poisoning; OIDC trust policy misconfiguration.
- Secrets in logs/artifacts: build logs, test reports, uploaded artifacts,
  Terraform state (`terraform.tfstate` often in buckets/artifacts).
- GitLab CI: unprotected variables on protected branches, runner token reuse,
  `.gitlab-ci.yml` injection via MR; artifact/image analysis.
- Validate with a concrete proof (secret value, workflow execution, artifact
  contents) and avoid touching production credentials beyond authorization.

## Web Hunt: Cloud and Kubernetes Misconfiguration

- S3/GCS/Azure Blob: public list/read, predictable bucket names, backup
  buckets, misconfigured ACLs/policies; check metadata via SSRF.
- Exposed admin panels: Kubernetes dashboard, kubelet `10250`, etcd `2379`,
  Docker API `2375`, Consul, Jenkins, Grafana, Prometheus.
- EC2/GCP/Azure metadata via SSRF (see SSRF playbook); CloudWatch RUM or JS
  bundle keys can reveal cloud account IDs/regions; validate with a read-only
  identity call.
- K8s: anonymous API access, service-account token abuse, `nodes/proxy` /
  kubelet `/run` & `/exec`, dashboard, Helm/Tiller remnants, privileged pod
  escape via host mounts/`hostPID`/`hostNetwork`.
- Chain cloud misconfig to flag: read secrets/configmaps/env, then search
  storage/secret services; document the exact IAM permission/role used.

## Web Hunt: LLM Features (Web-Facing)

- Treat prompt injection as a chained bug: injection alone is low impact unless
  it reaches tools, data, or exfil. Test direct chat input and indirect
  content the model reads (emails, docs, RAG chunks, web pages).
- Exfiltration channels: markdown image rendering (zero-click), tool/browser
  fetch, DNS-only callbacks when HTTP egress is filtered; use unique
  collaborator subdomains to prove.
- System-prompt leakage: probe with instruction-override/role-play, delimiter
  breaks, encoding/format shifts, and completion attacks; triage leaked content
  for secrets/flag rather than reporting generic prompt text.
- Test agentic tool invocation: can user input cause an unintended tool call
  (email send, file read, URL fetch, SQL)? Check authorization at the tool
  layer, not just the model.
- Validate with a real exfil callback, tool action, or secret disclosure.

## Web Hunt: Misc Modern Surfaces

- HTTP parameter pollution, type juggling (`0e...` hashes, loose comparisons),
  race + soft-delete, invitation-token reuse, CRLF in headers, and cache-key
  confusion frequently chain into high-impact bugs.
- Look for server-side template/PDF generators, image/video processors, and
  webhook dispatchers; these bridge web bugs to SSRF/RCE.
- Always apply the validation gate: prove attacker capability, victim impact,
  and a reproducible minimal chain with two accounts/fresh session.
