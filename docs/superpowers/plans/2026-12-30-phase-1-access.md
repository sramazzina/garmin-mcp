# Phase 1 (Access) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Only an allowed IP that also carries a valid Keycloak token of the single owner can reach `/mcp`.

**Architecture:** A servlet filter with highest precedence checks the client IP against a hot-reloaded YAML allowlist, before Spring Security runs. A stateless OAuth2 resource server then validates the JWT and publishes RFC 9728 metadata natively. A Keycloak realm, kept as code, issues the tokens; a compose file runs it locally.

**Tech Stack:** Java 21, Spring Boot 4.2.1, Spring Security 7.2.1, Spring AI 2.1.1, Jackson 3 YAML, Keycloak 26.8.4, PostgreSQL 18.7, Testcontainers 2.0.5.

**Spec:** `docs/SPEC.md` sections 3, 5, 6, 10, 11 and 13; `docs/decisions.md` D3-D5 and "Differenze dalla specifica".

## Global Constraints

- Every statement below about library behavior was observed in a spike with these exact versions. If the real API disagrees, use the real API and report the deviation.
- Never weaken a security control to make a test pass.
- INV-1, INV-2, INV-3, INV-6 and INV-8 each need a test that fails when the invariant is violated.
- No real host, IP, subject or secret in the repository. Use `mcp.example.com`, `auth.example.com`, `203.0.113.0/24`.
- Never read `~/.config/garmin-mcp`. Tests must not depend on it.
- The application stays on `127.0.0.1`: port `18090` for `/mcp`, port `18091` for health.
- No GPL-family dependencies. Add no library beyond those named here.
- Code, commits, README in English. Documents in `docs/` for the owner in Italian (SPEC rule 8).
- One task = one local commit. Never push. No co-author lines or "Generated with" footers.
- Unit tests: `./mvnw -DskipITs verify`. All tests, Docker needed: `./mvnw verify`.

## Review Focus

1. The allowlist file is deleted or half written while the server runs: the last valid rules stay active, and a later valid file is picked up (Task 2).
2. The trusted proxy sends no `X-Forwarded-For`, two headers, or a list: `403`, never a fallback to the proxy address (Task 2).
3. A temporary rule on its last day: valid through the whole `expires` day in `Europe/Rome`, not after (Task 1).
4. Path variants (`/mcp/`, `//mcp`, `/MCP`, `/mcp;x=1`) without a token never reach the MCP endpoint (Task 3).
5. Keycloak is unreachable when a token arrives: the request fails, no tool runs, and the response has no internal detail (Task 3).

## Out of scope

Audit events (Phase 2). Reverse proxy, firewall, TLS, rate limits, the script that generates firewall and proxy rules, WireGuard guide, CI and hardened containers (Phase 5).

## File Structure

| Path | Responsibility |
|---|---|
| `src/main/java/it/serasoft/garminmcp/ipfilter/IpLiterals.java` | Parse an IP literal, never DNS |
| `.../ipfilter/CidrBlock.java` | Parse and match one CIDR |
| `.../ipfilter/Allowlist.java` | Immutable rules, strict YAML parsing, matching |
| `.../ipfilter/AllowlistStore.java` | Current rules and reload |
| `.../ipfilter/ClientIpResolver.java` | Socket address or trusted `X-Forwarded-For` |
| `.../ipfilter/IpFilter.java`, `IpFilterConfig.java`, `IpFilterProperties.java` | Filter and wiring |
| `.../security/SecurityConfig.java`, `ResourceServerProperties.java` | Chains, JWT decoder, error responses |
| `deploy/keycloak/realm/garmin-mcp-realm.json` | Realm as code |
| `deploy/keycloak/garmin-claude-ai.partial.json` | Optional claude.ai client |
| `deploy/dev/compose.yml` | Local Keycloak and PostgreSQL |
| `deploy/config-template/` | Example external configuration |
| `docs/dev-setup.md` | Local setup guide, Italian |

---

### Task 1: IP allowlist model and strict parsing

**Files:** Create `IpLiterals`, `CidrBlock`, `Allowlist` and `src/test/java/it/serasoft/garminmcp/ipfilter/{CidrBlockTest,AllowlistTest}.java`. Modify `pom.xml`: declare `tools.jackson.dataformat:jackson-dataformat-yaml` (version managed by Boot).

**Interfaces (package-private, package `it.serasoft.garminmcp.ipfilter`):**
- `static InetAddress IpLiterals.parse(String)`; throws `IllegalArgumentException`
- `record CidrBlock(InetAddress network, int prefix)`, `static CidrBlock parse(String)`, `boolean contains(InetAddress)`
- `record Allowlist(List<Rule> rules)`, `record Rule(CidrBlock cidr, String label, LocalDate expires)`
- `static Allowlist Allowlist.parse(byte[] yaml)`; throws `IllegalArgumentException`
- `boolean Allowlist.permits(InetAddress address, LocalDate today)`

- [ ] **Step 1: Write `CidrBlockTest`**
  - `203.0.113.10/32` contains `203.0.113.10`, not `203.0.113.11`. `10.8.0.0/23` contains `10.8.1.255`, not `10.8.2.0`. `2001:db8::/33` contains `2001:db8:7fff::1`, not `2001:db8:8000::1`.
  - `203.0.113.10/32` contains `IpLiterals.parse("::ffff:203.0.113.10")`. `::ffff:203.0.113.0/120` equals `203.0.113.0/24`.
  - An IPv4 rule never contains an IPv6 address, and the reverse.
  - Rejected: `0.0.0.0/0`, `::/0`, `::ffff:0.0.0.0/96`, `localhost/32`, `999.999.999.999/32`, `1.2/16`, `010.0.0.1/32`, `1:2:3/64`, `10.0.0.0`, `10.0.0.0/-1`, `10.0.0.0/33`, `10.0.0.0/+8`, `203.0.113.10/24` (host bits set), `fe80::1%eth0/128`, empty, null.
- [ ] **Step 2: Write `AllowlistTest`**
  - The SPEC section 6 example parses to 2 rules with labels `casa` and `vpn`.
  - `rules: []` is valid and permits nothing (INV-2).
  - A rule with `expires: 2027-01-31` permits on 2027-01-31 and not on 2027-02-01.
  - Rejected: empty file, `rules:` null, null item, unknown field, duplicate key, second YAML document, missing `cidr`, missing or blank `label`, `expires: 20000`, `expires: 31/01/2027`, malformed YAML.
  - One invalid rule rejects the whole file.
  - `10.0.0.0/15` and `2001::/31` log a `WARN` with the label; `/16` and `/32` do not (`OutputCaptureExtension`).
- [ ] **Step 3: Run `./mvnw -DskipITs test`.** Expected: compilation failure, classes missing.
- [ ] **Step 4: Implement.**
  - IPv4: four decimal octets 0-255 without leading zeros, then `InetAddress.getByAddress`. IPv6: match `[0-9a-fA-F:.]*:[0-9a-fA-F:.]*`, then `InetAddress.getByName("[" + s + "]")`; the brackets prevent DNS. It returns `Inet4Address` for mapped literals. `InetAddress.ofLiteral` does not exist in Java 21; do not use Spring's `IpAddressMatcher`, which can query DNS.
  - Mapped CIDR: subtract 96 from the prefix; reject a prefix below 96.
  - YAML: `YAMLMapper` with `STRICT_DUPLICATE_DETECTION`, `FAIL_ON_UNKNOWN_PROPERTIES`, `FAIL_ON_TRAILING_TOKENS`, `FAIL_ON_MISSING_CREATOR_PROPERTIES`. Do not enable `FAIL_ON_NULL_CREATOR_PROPERTIES` (it rejects `expires: null`). Read `expires` as `String` and parse it as an ISO date.
- [ ] **Step 5: Run `./mvnw -DskipITs test`.** Expected: PASS.
- [ ] **Step 6: Commit** `feat: strict IP allowlist parsing without DNS`

### Task 2: IP filter, external configuration and reload

**Files:** Create `AllowlistStore`, `ClientIpResolver`, `IpFilter`, `IpFilterConfig`, `IpFilterProperties`, tests `AllowlistStoreTest`, `ClientIpResolverTest`, `IpFilterHttpTest`, `ExternalConfigurationTest`; `src/test/resources/config/{application.properties,ip-allowlist.yml}`; `deploy/config-template/{application.properties,ip-allowlist.yml}`. Modify `application.properties`, `pom.xml`.

**Interfaces:**
- Consumes: Task 1.
- Produces: `record IpFilterProperties(Path allowlistFile, List<String> trustedProxies)`, prefix `app.ip-filter`; `AllowlistStore(Path, Clock)` with `boolean permits(InetAddress)` and `void reload()`; `Optional<InetAddress> ClientIpResolver.resolve(HttpServletRequest)`.
- Test configuration: allowlist holds only `127.0.0.1/32`. An HTTP client bound to `127.0.0.2` is therefore a disallowed IP.

**Configuration:**

```properties
spring.config.import=file:${GARMIN_MCP_CONFIG_DIR}/application.properties
app.ip-filter.allowlist-file=${GARMIN_MCP_CONFIG_DIR}/ip-allowlist.yml
app.ip-filter.trusted-proxies=
server.forward-headers-strategy=none
```

There is no default for `GARMIN_MCP_CONFIG_DIR`, so tests can never read the owner's real files. Surefire sets it through `systemPropertyVariables` to `${project.build.testOutputDirectory}/config`.

- [ ] **Step 1: Write `AllowlistStoreTest`** (temporary directory, mutable `Clock`)
  - Missing or invalid file at construction: exception.
  - Valid change, then `reload()`: new rules apply. Same after an atomic rename over the file.
  - Half-written file, then deleted file: old rules still apply and one `ERROR` is logged per distinct failure, not per poll. A later valid file applies.
  - A change to `rules: []` applies and denies everything.
  - Rule with `expires: 2027-01-31`: permitted at `2027-01-31T22:59:59Z`, denied at `2027-01-31T23:00:00Z` (`Europe/Rome`), without a reload.
- [ ] **Step 2: Write `ClientIpResolverTest`** (`MockHttpServletRequest`, trusted proxy `172.18.0.2`)
  - Untrusted peer with `X-Forwarded-For`: socket address.
  - Trusted peer with one literal: that literal, IPv4-mapped normalized.
  - Trusted peer with no header, two headers, `a, b`, a host name or an empty value: empty result.
  - Peer `::ffff:172.18.0.2` counts as the trusted proxy.
  - A trusted proxy entry that is not an IP literal: construction fails.
- [ ] **Step 3: Write `IpFilterHttpTest`** (real HTTP, `RANDOM_PORT`)
  - From `127.0.0.2`: `403` and an empty body on `/mcp`, `/other`, `/.well-known/oauth-protected-resource/mcp`, and still `403` with `X-Forwarded-For: 127.0.0.1` or `Forwarded: for=127.0.0.1`.
  - From `127.0.0.1` with `X-Forwarded-For: 203.0.113.9`: not blocked by the filter.
- [ ] **Step 4: Write `ExternalConfigurationTest`** (INV-8): `SpringApplication` started with `GARMIN_MCP_CONFIG_DIR` pointing at an empty directory fails; so does a directory whose allowlist is invalid.
- [ ] **Step 5: Run `./mvnw -DskipITs test`.** Expected: FAIL.
- [ ] **Step 6: Implement.**
  - `IpFilter` implements plain `jakarta.servlet.Filter` (`OncePerRequestFilter` skips error dispatches). On denial call `setStatus(403)` and return; do not call `sendError`. An empty resolver result is a denial.
  - Register with `FilterRegistrationBean`, order `Ordered.HIGHEST_PRECEDENCE`, all `DispatcherType` values. The security chain has order -100.
  - Reload with `@Scheduled(fixedDelayString = "5s")` comparing file content. Log denials at `DEBUG` only: aggregation arrives with the audit in Phase 2.
- [ ] **Step 7: Run `./mvnw -DskipITs verify`.** Expected: PASS, including the unchanged `McpHttpTest`.
- [ ] **Step 8: Commit** `feat: deny-by-default IP filter with hot-reloaded allowlist`

### Task 3: OAuth2 resource server and access matrix

**Files:** Create `security/SecurityConfig.java`, `security/ResourceServerProperties.java`, `src/test/java/it/serasoft/garminmcp/{TestIdentityProvider,AccessMatrixTest,ResourceServerTest,ResourceServerPropertiesTest}.java`. Modify `McpHttpTest` (send a valid token), `pom.xml` (`spring-boot-starter-security-oauth2-resource-server`), both `application.properties` in test and template.

**Interfaces:**
- Consumes: the test configuration of Task 2.
- Produces: `record ResourceServerProperties(URI resource, URI issuer, URI jwkSetUri, Set<String> allowedSubjects)`, prefix `app.security`, package `it.serasoft.garminmcp.security`.
- Produces for tests: `TestIdentityProvider` with an RSA key, a JDK `HttpServer` JWKS on a random port, `String validToken()` and `String token(Consumer<JWTClaimsSet.Builder>)`. Valid claims: issuer `https://auth.example.com/realms/garmin-mcp`, `aud` `https://mcp.example.com/mcp`, `sub` `test-owner`, `scope` `garmin:read`, header `typ` `at+jwt`, `RS256`.

- [ ] **Step 1: Write `ResourceServerPropertiesTest`.** Startup is refused for: empty or blank `allowed-subjects`, missing `resource`, `issuer` or `jwk-set-uri`, and an `http` `resource` or `issuer` whose host is not `localhost`, `127.0.0.1` or `[::1]`.
- [ ] **Step 2: Write `AccessMatrixTest`**, parameterized: IP {`127.0.0.1`, `127.0.0.2`} × token. Call `tools/call` over real HTTP; do not use `spring-security-test`'s `jwt()`, which bypasses the decoder.

  | Token | Allowed IP | Disallowed IP |
  |---|---|---|
  | valid | `200` with the tool text | `403` |
  | absent | `401` | `403` |
  | expired 90 s ago; no `exp`; `nbf` 5 minutes ahead | `401` | `403` |
  | signed by another key; `alg=none`; `HS256` keyed with the public key; `PS256` | `401` | `403` |
  | `aud` `https://mcp.example.com/mcp/`; `aud` absent | `401` | `403` |
  | wrong `iss`; other `sub`; no `sub` | `401` | `403` |
  | `typ` `JWT` (an ID token) | `401` | `403` |
  | scope missing; scope `garmin:readx` | `403` | `403` |

  From the disallowed IP the response has no `WWW-Authenticate` header.
- [ ] **Step 3: Write `ResourceServerTest`**
  - No token: header is exactly `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="garmin:read"`.
  - Invalid token: the same parameters after `error="invalid_token", `; no `error_description`, whatever the reason.
  - Missing scope: `403` and `error="insufficient_scope"`.
  - Metadata with `Host: evil.example` and `X-Forwarded-Host: evil.example` equals exactly `{"resource":"https://mcp.example.com/mcp","bearer_methods_supported":["header"],"authorization_servers":["https://auth.example.com/realms/garmin-mcp"],"scopes_supported":["garmin:read"]}`.
  - `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/other`: `403`.
  - Valid token only in `?access_token=` or in a form body: `401`.
  - `/other` and `/actuator/health` on the main port: `401` anonymous, `403` with a valid token.
  - `/mcp/`, `//mcp`, `/MCP`, `/mcp;x=1` without a token: never `2xx`.
  - No `Set-Cookie` on any response. Preflight `OPTIONS` gets no `Access-Control-*` header.
  - JWKS server stopped before first use: `500`, body without exception name, message or URL.
  - INV-6: after valid and invalid calls, neither the captured output nor any response contains the token or its signature part.
- [ ] **Step 4: Run `./mvnw -DskipITs test`.** Expected: FAIL.
- [ ] **Step 5: Implement `SecurityConfig`.**
  - Main chain: `STATELESS`; CSRF, CORS, logout and request cache disabled; `ERROR` dispatches permitted (otherwise `//mcp` becomes a misleading `401`); `/mcp` needs `SCOPE_garmin:read`; `anyRequest().denyAll()`.
  - Native `protectedResourceMetadata` with `resource`, `authorizationServer`, `scope`, and removal of the claim `tls_client_certificate_bound_access_tokens`. The native filter answers every subpath, so an earlier chain denies all `/.well-known/oauth-protected-resource/**` except the exact path. Derive the metadata URL from `app.security.resource`.
  - Set the custom `AuthenticationEntryPoint` and `AccessDeniedHandler` on both `oauth2ResourceServer` and `exceptionHandling`. Send no description: the defaults reveal which check failed.
  - `NimbusJwtDecoder.withJwkSetUri` with `RS256` only and `RestOperations` with 2 s connect and 5 s read timeouts. Validators: `JwtTypeValidator("at+jwt")` with empty not allowed, `JwtTimestampValidator(60 s)` with `setAllowEmptyExpiryClaim(false)`, issuer, exact `aud` entry, `sub` in the allowed set. A null claim must fail, not throw.
- [ ] **Step 6: Run `./mvnw -DskipITs verify`.** Expected: PASS.
- [ ] **Step 7: Commit** `feat: OAuth2 resource server with full access matrix`

### Task 4: Internal health port and request limits

**Files:** Create `src/test/java/it/serasoft/garminmcp/HealthPortTest.java`. Modify `SecurityConfig`, `application.properties`, `McpHttpTest`, `pom.xml` (`spring-boot-starter-actuator`), `.mvn/wrapper/maven-wrapper.properties`.

```properties
management.server.port=18091
management.server.address=127.0.0.1
management.endpoints.access.default=none
management.endpoint.health.access=read-only
management.endpoints.web.exposure.include=health
management.endpoints.web.discovery.enabled=false
management.endpoint.health.show-details=never
management.endpoint.health.show-components=never
spring.ai.mcp.server.modern.max-request-size=1MB
```

- [ ] **Step 1: Write `HealthPortTest`** (`@LocalManagementPort`)
  - `GET /actuator/health` without a token: `200`, `status` is `UP`, no `components` or `details`.
  - `POST` to it: `403`. `/mcp`, `/actuator` and `/actuator/env` on this port: never `2xx`, with and without a valid token.
  - `management.server.address` is a loopback address, and the configured management port differs from `server.port`.
- [ ] **Step 2: Extend `McpHttpTest`** (valid token)
  - `Origin: https://evil.example`: `403`. Unknown method: `404`, code `-32601`. `GET /mcp`: `405`.
  - 2 MB body: `413`; the same body without a token: `401`.
- [ ] **Step 3: Run `./mvnw -DskipITs test`.** Expected: health and `413` tests FAIL. The `Origin`, unknown method and `GET` tests pass at once: they pin behavior checked by hand in Phase 0.
- [ ] **Step 4: Implement.** Add a chain before the main one: `securityMatcher(EndpointRequest.to(HealthEndpoint.class))`, `GET` permitted, anything else denied, stateless. The IP filter does not run on this port (D5), which is why it must stay on loopback.
- [ ] **Step 5: Pin the Maven distribution.** Download the zip named in `distributionUrl`, verify it against the SHA-512 published by Apache, compute its SHA-256 and set `distributionSha256Sum`.
- [ ] **Step 6: Run `./mvnw -DskipITs verify`.** Expected: PASS.
- [ ] **Step 7: Commit** `feat: internal health port and 1 MB request limit`

### Task 5: Keycloak realm as code, verified against the real server

**Files:** Create `deploy/keycloak/realm/garmin-mcp-realm.json`, `deploy/keycloak/garmin-claude-ai.partial.json`, `deploy/dev/compose.yml`, `deploy/config-template/secrets/{keycloak.conf.example,postgres_password.example}`, `src/test/java/it/serasoft/garminmcp/{KeycloakLogin,KeycloakAccessIT}.java`. Modify `pom.xml` (`org.testcontainers:testcontainers` and `testcontainers-junit-jupiter`, test scope; `maven-failsafe-plugin` with the same `GARMIN_MCP_CONFIG_DIR`).

**Starting point:** the working spike in `/tmp/claude-1000/s/033776909287/scratchpad/keycloak-spike/`: `import/garmin-mcp-realm.json`, `claude-ai-client.partial.json`, `compose.yml`, and `tc/src/test/java/spike/RealmTokenTest.java` for the login flow. Copy, then apply these changes:
- `ssoSessionIdleTimeout` `1800` and `ssoSessionMaxLifespan` `36000`: only offline sessions last 30 days (`2592000`), so an idle browser does not skip MFA for a month.
- `webAuthnPolicyUserVerificationRequirement`: `required`.
- `compose.yml` mounts `../keycloak/realm`, and does not publish port 9000.

**Do not simplify these parts of the realm:** declaring `clientScopes` removes all built-in scopes, so `account`, `account-console` and the role mappings must stay in the file. `admin-cli` is disabled because by default it gives password-only tokens. `garmin:read` is a default scope because it carries the audience mapper.

- [ ] **Step 1: Write `KeycloakAccessIT`** with the shipped realm file unchanged, image `quay.io/keycloak/keycloak:26.8.4` pinned by the digest in the spike compose file, and the application running against it
  - Full flow (authorization code, PKCE, password, TOTP): `tools/call` returns `200`. The token has `aud` equal to the single configured resource, `alg` `RS256`, `typ` `at+jwt`, and `exp - iat` = 300.
  - Same token with the user's `sub` not in `allowed-subjects`: `401`.
  - A user with only a password gets the passkey enrolment page and no code; `prompt=none` then gives `login_required`.
  - A user with TOTP gets no code after the password alone, nor with a wrong TOTP.
  - Refused: no PKCE, `plain`, redirect `http://localhost:8766/callback`, redirect `http://127.0.0.1:8765/callback`, implicit, and the password, client credentials and device grants, the password grant also with `admin-cli`.
  - Anonymous client registration: `403`.
  - Refresh with `offline_access`: returns a new refresh token; reuse of the old one fails, and then the newest one fails too.
  - Admin API realm values: registration off, brute force on with 5 failures, both offline limits `2592000`.
- [ ] **Step 2: Run `./mvnw verify`.** Expected: FAIL, realm file missing.
- [ ] **Step 3: Add the realm, client, compose and template files.** Templates hold only placeholders such as `CHANGE_ME`.
- [ ] **Step 4: Run `./mvnw verify`.** Expected: PASS. Test notes: create users through the admin API with a pre-provisioned `otp` credential, then `PUT` `requiredActions: []`; Keycloak cookies are `Secure` even on http, so the test sends them itself; a TOTP code works once, so use one user per login.
- [ ] **Step 5: Check compose** with a temporary `GARMIN_MCP_CONFIG_DIR` in the scratchpad: `docker compose -f deploy/dev/compose.yml up --wait` is healthy, `docker compose port` shows loopback only, `docker inspect` shows no password in the environment. Then `down -v` for this project only.
- [ ] **Step 6: Commit** `feat: Keycloak realm as code with mandatory MFA`

### Task 6: Documentation

**Files:** Create `docs/dev-setup.md`. Modify `docs/decisions.md`, `README.md`, `CLAUDE.md`.

- [ ] **Step 1: Write `docs/dev-setup.md`** (Italian, one action per step): create `~/.config/garmin-mcp` (`700`) and its files (`600`) from the templates; the container user is uid 1000 and must be able to read the secret files; start compose; create a permanent master admin with MFA, delete the bootstrap admin, disable direct grants on master `admin-cli`, remove the bootstrap lines from `keycloak.conf`; create the single user; first login at once, because whoever logs in first with the password enrols the factor; save the recovery codes and add TOTP as second factor; copy the user ID to `app.security.allowed-subjects`; start the application; run the `claude mcp add` and `claude mcp login` commands of SPEC section 12 with `http://localhost:18090/mcp`; MCP Inspector check. State that `--import-realm` skips an existing realm, so later file changes need a manual update.
- [ ] **Step 2: Update `docs/decisions.md`** with a "Fase 1" section: results; decisions on `at+jwt` only, generic `401`, `500` when Keycloak is unreachable, whole-day `expires` in `Europe/Rome`, session durations, passkey enrolled first; realm traps from Task 5; open points: Claude Code login not yet tried by the owner, repeated JWKS fetches for unknown `kid` (rate limit in Phase 5), `--hostname-admin` restricts nothing so the proxy must block admin paths, the proxy path allowlist for Phase 5.
- [ ] **Step 3: Update `README.md` and `CLAUDE.md`**: Phase 1 status, `GARMIN_MCP_CONFIG_DIR`, test commands, still loopback only and without audit.
- [ ] **Step 4: Verify**: every command and property in the documents exists in the repository; `./mvnw verify` passes.
- [ ] **Step 5: Commit** `docs: Phase 1 setup guide and decisions`

## Completion

1. Final whole-branch review by a reviewer subagent on the architect's model.
2. `./mvnw verify` from a clean checkout of the branch, and a gitleaks scan of the branch.
3. One push and one PR that closes the six task issues.
4. Stop. The owner does the manual test with Claude Code and gives the go-ahead for Phase 2.
