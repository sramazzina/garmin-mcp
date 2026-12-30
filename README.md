# garmin-mcp

A remote MCP server, written in Java, that gives Claude read-only access to the personal Garmin Connect data of its single user.

**Status:** Phase 0 (stack verification). The server has one dummy tool and no Garmin access. It has no authentication, IP filter or audit yet, so it listens on `127.0.0.1` only. Do not expose it.

## Supported clients

The server supports **only clients that speak MCP revision 2026-07-28**.

- Claude Code: version 2.1.323 or later, with default MCP settings (tested with 2.1.358).
- Clients that still start with `initialize` are not supported. They receive an HTTP `400` error.
- claude.ai connectors: support for this revision is not confirmed.

## Build and run

Requires Java 21.

```bash
./mvnw verify
java -jar target/garmin-mcp-*.jar
```

The endpoint is `http://127.0.0.1:18090/mcp`. To connect Claude Code:

```bash
claude mcp add --transport http garmin-phase0 http://127.0.0.1:18090/mcp
```

## Documentation

- [Specification](docs/SPEC.md) (Italian)
- [Decisions](docs/decisions.md) (Italian)

## License

[Apache License 2.0](LICENSE)
