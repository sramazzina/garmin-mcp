# garmin-mcp

A remote MCP server, written in Java, that gives Claude read-only access to the personal Garmin Connect data of its single user.

**Status:** Phase 1 (access control). The server has one dummy tool and no Garmin access. It checks the client IP against an allowlist and requires an OAuth2 access token from Keycloak with mandatory MFA. It has no audit log yet and listens on `127.0.0.1` only. Do not expose it.

The automated access matrix passes. The manual login test by the owner is still to be done.

## Supported clients

The server supports **only clients that speak MCP revision 2026-07-28**.

- Claude Code: version 2.1.323 or later, with default MCP settings (tested with 2.1.358).
- Clients that still start with `initialize` are not supported. They receive an HTTP `400` error.
- claude.ai connectors: support for this revision is not confirmed.

## Build and run

Requires Java 21. The integration tests also require Docker.

```bash
./mvnw verify            # unit, HTTP and Keycloak integration tests
./mvnw -DskipITs verify  # without Docker
```

The application reads its configuration from the directory in `GARMIN_MCP_CONFIG_DIR`, outside the repository. There is no default: without it the application does not start. Templates are in `deploy/config-template/`.

```bash
export GARMIN_MCP_CONFIG_DIR="$HOME/.config/garmin-mcp"
java -jar target/garmin-mcp-*.jar
```

The endpoint is `http://127.0.0.1:18090/mcp`. Health is on `http://127.0.0.1:18091/actuator/health`.

To set up the local Keycloak and connect Claude Code, follow the [development setup guide](docs/dev-setup.md) (Italian).

## Documentation

- [Specification](docs/SPEC.md) (Italian)
- [Development setup](docs/dev-setup.md) (Italian)
- [Decisions](docs/decisions.md) (Italian)

## License

[Apache License 2.0](LICENSE)
