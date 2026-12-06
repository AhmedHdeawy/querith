# Querith

[![npm](https://img.shields.io/npm/v/querith)](https://www.npmjs.com/package/querith) [![CI](https://github.com/AhmedHdeawy/querith/actions/workflows/ci.yml/badge.svg)](https://github.com/AhmedHdeawy/querith/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Where AI meets your data, read-only by default.**

Let your AI agent query **MySQL, PostgreSQL and MongoDB** directly, including databases behind SSH bastions, without copying queries and results back and forth.

- **SSH tunnels built in**: bastions, jump hosts, `mongodb+srv` clusters on private networks.
- **Read-only by default**: writes need an explicit opt-in per connection *and* per call.
- **One config file** for all your databases. Secrets can come from env vars, files or macOS Keychain.

## Quick start

```sh
npx -y querith init        # creates ~/.config/querith/connections.json
# edit the file, then:
npx -y querith test        # checks every connection
```

### Claude Code

```sh
claude mcp add querith -s user -- npx -y querith
```

### Other MCP clients (Claude Desktop, Cursor, …)

```json
{ "mcpServers": { "querith": { "command": "npx", "args": ["-y", "querith"] } } }
```

Then just ask: *"How many orders were placed yesterday in shop-prod?"*

## Configuration

`~/.config/querith/connections.json` (override with `QUERITH_CONFIG`). Changes are picked up without a restart.

```json
{
  "ssh": {
    "bastion": { "host": "bastion.example.com", "username": "ubuntu", "privateKeyPath": "~/.ssh/id_ed25519" }
  },
  "connections": {
    "shop-prod": { "type": "mysql", "label": "production", "ssh": "bastion", "host": "10.0.1.10", "user": "readonly", "password": "env:SHOP_DB_PASSWORD", "database": "shop" },
    "events":    { "type": "mongodb", "uri": "mongodb+srv://cluster0.example.mongodb.net/events", "username": "reader", "password": "keychain:events-db" },
    "local":     { "type": "postgres", "mode": "read-write", "host": "127.0.0.1", "user": "postgres", "password": "postgres" }
  }
}
```

**Connections**

| Field | Notes |
|---|---|
| `type` | `mysql`, `postgres` or `mongodb` |
| `mode` | `read-only` (default) or `read-write` |
| `label` | Free text the agent sees, e.g. `production` |
| `ssh` | Name of an entry under `ssh` |
| `host`, `port`, `user`, `password`, `database`, `ssl` | MySQL / PostgreSQL |
| `uri`, `username`, `password` | MongoDB (`mongodb://` or `mongodb+srv://`) |

**SSH entries**

| Field | Default | Notes |
|---|---|---|
| `host`, `username` | | |
| `port` | `22` | |
| `privateKeyPath` | ssh-agent, then `~/.ssh/id_ed25519`, `id_ecdsa`, `id_rsa` | |
| `passphrase` | | Supports secret references |
| `jump` | | Another ssh entry to hop through |
| `hostKey` | `verify` | `verify`, `accept-new` or `off` |
| `hostKeyFingerprint` | | Pin a key, e.g. `SHA256:…` |
| `knownHostsPath` | `~/.ssh/known_hosts` | |

**Secrets**: any `password` or `passphrase` can be a literal or a reference:

| Reference | Source |
|---|---|
| `env:NAME` | Environment variable |
| `file:~/path` | File contents |
| `keychain:service` | macOS Keychain (`security add-generic-password -a "$USER" -s service -w`) |

**Defaults**: `"defaults": { "maxRows": 500, "timeoutMs": 30000, "maxOutputChars": 100000 }`
**Audit log**: `"audit": { "enabled": true, "path": "~/.config/querith/audit.log" }`

## Tools

| Tool | Purpose |
|---|---|
| `list_connections` | Names, types, modes, labels |
| `sql_query` | One SQL statement, with optional bind params |
| `sql_schema` | Databases → tables → table definition |
| `mongo_list` / `mongo_describe` | Databases, collections, indexes, sample docs |
| `mongo_find` / `mongo_count` / `mongo_aggregate` | Reads (Extended JSON; `ObjectId()` / `ISODate()` accepted) |
| `mongo_write` | insert / update / delete (read-write connections only) |

## Security model

Defence in depth: each layer assumes the others may fail.

1. **Use a read-only database user for anything that matters.** This is the only guarantee; everything below is a safety net.
2. Reads run inside a database-enforced `READ ONLY` transaction.
3. A SQL tokenizer allows only single read statements. It blocks:
   - writes and DDL
   - stacked statements
   - locking reads and `SELECT … INTO`
   - data-modifying CTEs
   - MySQL executable comments
   - dangerous functions (`pg_terminate_backend`, `set_config`, `LOAD_FILE`, …)
4. MongoDB reads block `$out`, `$merge`, `$where`, `$function` and `$accumulator`. `updateMany`/`deleteMany` need a filter.
5. Writes need `"mode": "read-write"` on the connection **and** `allow_write: true` on the call.
6. Row limits, statement timeouts and an output size cap.
7. SSH host keys are verified against `known_hosts`. Pinned fingerprints are supported.
8. Every tool call is appended to a local audit log (JSON lines, mode 600).

> Query results are sent to your AI provider. Check your data policies before connecting databases that hold personal data.

## Development

```sh
npm install
npm test        # build + unit tests
node dist/index.js test
```

## Releasing

Bump `version` in `package.json` and both versions in `server.json`, commit, then push a tag:

```sh
git tag v0.1.2 && git push origin v0.1.2
```

The Release workflow tests, publishes to npm (with provenance) and to the MCP Registry.

## License

MIT
