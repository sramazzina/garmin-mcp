# garmin-mcp

Read-only Garmin MCP server in Java. The source of truth is `docs/SPEC.md`; decisions are in `docs/decisions.md`. Work one phase at a time and stop at the end of each phase.

## Commands

- Build and test: `./mvnw verify` (includes the Keycloak integration test, needs Docker)
- Without Docker: `./mvnw -DskipITs verify`
- Run: `GARMIN_MCP_CONFIG_DIR=<dir> java -jar target/garmin-mcp-*.jar` (listens on `127.0.0.1:18090`, endpoint `/mcp`; health on `18091`)
- Local Keycloak: `GARMIN_MCP_CONFIG_DIR=<dir> GARMIN_MCP_RESOURCE_URL=http://localhost:18090/mcp docker compose -f deploy/dev/compose.yml up -d --wait`; full setup in `docs/dev-setup.md`
- Tests use `src/test/resources/external-config`, never the real configuration directory.

## Security invariants (SPEC section 3)

Each one needs at least one automated test that fails when it is violated, from the phase that introduces it. Phase 1 has the IP filter and authentication but no audit: the server must stay on loopback, with no Garmin data. Secrets exist only in the external configuration directory.

- **INV-1** No request to `/mcp` is processed without a valid token, whatever the IP.
- **INV-2** No request is processed from an IP outside the allowlist, even with a valid token. An empty list means no access.
- **INV-3** IP filter and authentication are combined with AND. No IP, not even `localhost`, is exempt from the token.
- **INV-4** No tool can modify data. Only `GET` goes to Garmin, plus the single token exchange `POST`.
- **INV-5** No tool runs unless its audit event was written first (fail-closed).
- **INV-6** Secrets, tokens and health values never appear in logs, audit, errors, Docker images or the repository.
- **INV-7** The MCP client token is never forwarded to Garmin, and the Garmin token is never returned to the client.
- **INV-8** Secrets and sensitive configuration never live in the project folder, not even in Git-ignored files.

## Rules

- Never store Garmin data persistently. Only the in-memory cache of SPEC section 8 is allowed.
- Only MCP revision 2026-07-28 is supported (`MODERN`). Do not add `initialize` support.
- Never read the external configuration files (SPEC section 10).
