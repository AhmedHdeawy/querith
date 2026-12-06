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
| `allowPublicKeyRetrieval` | MySQL 8 users with `caching_sha2_password` and no TLS. Only enable it over a trusted path, such as an SSH tunnel. |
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
**Mask key**: `"maskKey": "env:QUERITH_MASK_KEY"` keeps `hash` masks stable across sessions (by default they change each session).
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

## Access policies

Add a `policy` to any connection, or at the top level to apply it to every connection. Connection deny/mask lists add to the global ones.

```json
"shop-prod": {
  "type": "mysql", "host": "10.0.1.10", "user": "readonly", "password": "env:SHOP_DB_PASSWORD",
  "policy": {
    "tables":  { "allow": ["orders", "customers", "products"], "deny": ["*_secrets"] },
    "columns": { "deny": ["password_hash", "*.api_token"], "mask": ["customers.email", "phone"] },
    "redact": ["email", "phone", "card", "secret"],
    "maskStyle": "hash",
    "rateLimit": 60
  }
}
```

| Field | Default | Effect |
|---|---|---|
| `tables.allow` | all | Only these tables/collections can be used. Globs, `table` or `db.table`. |
| `tables.deny` | none | These tables/collections can never be used, including in joins, subqueries, CTEs, `$lookup` and `$unionWith`. |
| `columns.deny` | none | Never readable or filterable. Dropped from `SELECT *` output. Blocked anywhere else. |
| `columns.mask` | none | Values are masked in results. They can be filtered and sorted on, but not renamed or transformed (that would leak them). |
| `redact` | none | Detects and masks emails, phone numbers, card numbers (Luhn-checked) and secrets (API keys, JWTs, private keys) **anywhere in results**, even inside free-text columns. |
| `maskStyle` | `hash` | `hash`: same value gives the same token within a session, so the agent can still join, group and compare. `partial`: `j***@e***.com`. `redact`: `[MASKED]`. |
| `confirmWrites` | `true` | Every write on a `read-write` connection needs your approval in the MCP client before it runs. |
| `rateLimit` | `120` | Max queries per minute per connection. |

For MongoDB, `columns` patterns are field paths (`password`, `profile.ssn`) and match at any depth.

SQL policies are enforced on a parsed syntax tree, not keyword matching. When a policy is set and a query can't be parsed, it is blocked (fail closed).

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
   - dangerous functions (`pg_terminate_backend`, `set_config`, `LOAD_FILE`, `query_to_xml`, …)
4. Access policies (above) are checked on the parsed syntax tree. They block renaming paths:
   - aliases
   - expressions
   - `UNION`
   - subqueries and CTEs
   - whole-row references like `row_to_json(t)`
   - column alias lists
   - MongoDB `$$ROOT`, `$getField` and `$$this`
5. MongoDB reads block `$out`, `$merge`, `$where`, `$function` and `$accumulator`. `updateMany`/`deleteMany` need a filter.
6. Writes need `"mode": "read-write"`, `allow_write: true` **and** your approval in the client (`confirmWrites`).
7. Row limits, statement timeouts, rate limits and an output size cap.
8. SSH host keys are verified against `known_hosts`. Pinned fingerprints are supported.
9. A tamper-evident audit log: every tool call is a JSON line chained by SHA-256 hashes. `querith audit verify` detects edited or deleted lines.

> Query results are sent to your AI provider. Use `columns.mask` and `redact` to keep personal data out of it.

## Development

```sh
npm install
npm test                  # build + unit tests
npm run test:integration  # MySQL, PostgreSQL, MongoDB and an SSH bastion in Docker
```

## Releasing

Bump `version` in `package.json` and both versions in `server.json`, commit, then push a tag:

```sh
git tag v0.1.2 && git push origin v0.1.2
```

The Release workflow tests, publishes to npm (with provenance) and to the MCP Registry.

## License

MIT
