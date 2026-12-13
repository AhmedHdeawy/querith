<p align="center"><img src="docs/brand/icon.svg" width="112" alt="Querith logo"></p>

# Querith

[![npm](https://img.shields.io/npm/v/querith)](https://www.npmjs.com/package/querith) [![CI](https://github.com/AhmedHdeawy/querith/actions/workflows/ci.yml/badge.svg)](https://github.com/AhmedHdeawy/querith/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Where AI meets your data, read-only by default.**

![Querith demo: asking Claude Code about production data](docs/demo.gif)

Let your AI agent query **MySQL, PostgreSQL and MongoDB** directly, including databases behind SSH bastions, without copying queries and results back and forth.

- **SSH tunnels built in**: bastions, jump hosts, `mongodb+srv` clusters on private networks.
- **Read-only by default**: writes need an explicit opt-in per connection, per call, and your approval.
- **Security built in**: table and column access policies, masking of personal data, a tamper-evident audit log. See [Security](#security).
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
**Policies, masking, audit log**: see [Security](#security).

## Tools

| Tool | Purpose |
|---|---|
| `list_connections` | Names, types, modes, labels |
| `sql_query` | One SQL statement, with optional bind params |
| `sql_schema` | Databases → tables → table definition |
| `mongo_list` / `mongo_describe` | Databases, collections, indexes, sample docs |
| `mongo_find` / `mongo_count` / `mongo_aggregate` | Reads (Extended JSON; `ObjectId()` / `ISODate()` accepted) |
| `mongo_write` | insert / update / delete (read-write connections only) |

## Security

Querith treats every query from an AI agent as untrusted. Several independent layers each assume the others may fail.

> **Use a read-only database user for anything that matters.** This is the only hard guarantee; every layer below is a safety net on top of it.

### Layers

| # | Layer | What it stops |
|---|---|---|
| 1 | Database `READ ONLY` transaction | Any write the database itself can detect |
| 2 | SQL tokenizer | Writes, DDL, stacked statements, locking reads, `SELECT … INTO`, data-modifying CTEs, MySQL `/*! */` comments, dangerous functions (`pg_terminate_backend`, `set_config`, `LOAD_FILE`, `query_to_xml`, …) |
| 3 | Access policies (parsed SQL) | Reading tables and columns you've restricted, including through renaming tricks |
| 4 | MongoDB guards | `$out`, `$merge`, `$where`, `$function`, `$accumulator`. `updateMany`/`deleteMany` without a filter |
| 5 | Result protection | Masked columns, detected personal data and secrets leaving your network |
| 6 | Write approval | Writes you didn't explicitly approve in the client |
| 7 | Limits | Runaway queries: row limits, statement timeouts, rate limits, output size cap |
| 8 | SSH host-key verification | Man-in-the-middle attacks on your tunnels |
| 9 | Tamper-evident audit log | Silent changes to the record of what ran |

### Access policies

Add a `policy` to a connection, or at the top level to apply it to every connection. A connection's deny and mask lists add to the global ones, so a connection can only tighten them.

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
| `tables.deny` | none | Never usable, including in joins, subqueries, CTEs, `$lookup` and `$unionWith`. |
| `columns.deny` | none | Never readable or filterable. Dropped from `SELECT *` output, blocked anywhere else. |
| `columns.mask` | none | Values are masked in results. They can be filtered and sorted on, but not renamed or transformed. |

- **Parsed, not pattern-matched:** SQL policies are checked on a full syntax tree. If a policy is set and a query can't be parsed, it's blocked (fail closed).
- **No renaming tricks:** protected columns can't escape through aliases, functions, `UNION`, subqueries, CTEs, whole-row references (`row_to_json(t)`) or column alias lists. MongoDB `$$ROOT`, `$$this` and `$getField` are covered too.
- **MongoDB:** `columns` patterns are field paths (`password`, `profile.ssn`) and match at any depth, including inside `$lookup` results.

### Masking and personal data

| Field | Default | Effect |
|---|---|---|
| `redact` | none | Finds and masks emails, phone numbers, card numbers (Luhn-checked) and secrets (API keys, JWTs, private keys) **anywhere in results**, even inside free-text columns. |
| `maskStyle` | `hash` | `hash`: the same value gives the same token within a session, so the agent can still join, group and compare. `partial`: `j***@e***.com`. `redact`: `[MASKED]`. |
| `maskKey` (top level) | random per session | Set it, e.g. `"env:QUERITH_MASK_KEY"`, to keep `hash` tokens stable across sessions. |

Query results are sent to your AI provider. Masking and `redact` keep personal data out of it.

Error messages get the same protection. Masked columns can't be cast or passed to functions, even in filters, so a failed cast can't echo the value. On connections with `mask` or `redact`, quoted values in database errors that weren't in your query are replaced with `[MASKED]` in both the reply and the audit log.

### Write approval

A write runs only when all of these are true:
1. The connection has `"mode": "read-write"`.
2. The call passes `allow_write: true`.
3. You approve it in the prompt your MCP client shows (`confirmWrites`, on by default).

If your client can't show approval prompts, writes are blocked with instructions. To turn approval off, set `"policy": { "confirmWrites": false }` on that connection.

### Audit log

Every tool call is appended to `~/.config/querith/audit.log` (mode 600), whether it ran, was blocked or failed. Each line includes the hash of the previous one, so edits or deletions break the chain:

```sh
querith audit verify
```

Configure it with `"audit": { "enabled": true, "path": "…" }`.

### Reporting a vulnerability

See [SECURITY.md](SECURITY.md).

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
