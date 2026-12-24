# MCP client configuration

Copy-paste stdio and HTTP snippets for common MCP clients. Every value in angle brackets or under `/path/to` is a
placeholder: replace it with your own. Keep the password in a file (`MYSQL_PASSWORD_FILE`), never in the client
config. All variables are listed in [configuration.md](configuration.md#environment).

The account should be the read-only monitoring account from the
[minimum privileges](../README.md#minimum-privileges) block.

## Claude Desktop

`claude_desktop_config.json`, one instance:

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uvx",
      "args": ["mysql-ops-mcp"],
      "env": {
        "MYSQL_HOST": "<db-host>",
        "MYSQL_PORT": "3306",
        "MYSQL_USER": "<monitor-user>",
        "MYSQL_PASSWORD_FILE": "/path/to/mysql_monitor_password"
      }
    }
  }
}
```

Several instances: add `MYSQL_TARGETS_FILE` (the format is in
[configuration.md](configuration.md#multiple-instances)); every tool then takes a `target` argument.

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uvx",
      "args": ["mysql-ops-mcp"],
      "env": {
        "MYSQL_HOST": "<db-host>",
        "MYSQL_USER": "<monitor-user>",
        "MYSQL_PASSWORD_FILE": "/path/to/mysql_monitor_password",
        "MYSQL_TARGETS_FILE": "/path/to/targets.json"
      }
    }
  }
}
```

## Claude Code

```bash
claude mcp add mysql-ops \
  -e MYSQL_HOST=<db-host> -e MYSQL_USER=<monitor-user> \
  -e MYSQL_PASSWORD_FILE=/path/to/mysql_monitor_password \
  -e MYSQL_TARGETS_FILE=/path/to/targets.json \
  -- uvx mysql-ops-mcp
```

Drop the `MYSQL_TARGETS_FILE` line for a single instance. Add `--scope project` to write a shared `.mcp.json`
(paths only, no secrets).

## Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uvx",
      "args": ["mysql-ops-mcp"],
      "env": {
        "MYSQL_HOST": "<db-host>",
        "MYSQL_USER": "<monitor-user>",
        "MYSQL_PASSWORD_FILE": "/path/to/mysql_monitor_password",
        "MYSQL_TARGETS_FILE": "/path/to/targets.json"
      }
    }
  }
}
```

## HTTP

Start the server with the HTTP transport and a token (see [HTTP authentication](configuration.md#http-authentication)
and the container command in the [quickstart](../README.md#quickstart)). The endpoint path is `/mcp`. The
`MYSQL_*` variables belong to the server, not to the client.

Claude Code:

```bash
claude mcp add --transport http mysql-ops http://127.0.0.1:8000/mcp \
  --header "Authorization: Bearer <token>"
```

Cursor (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "mysql-ops": {
      "url": "http://127.0.0.1:8000/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

The client config then holds the token. Do not commit it.

## Notes

- `uvx` needs [uv](https://docs.astral.sh/uv/); `pipx run mysql-ops-mcp` works too.
- Python 3.10 or newer is required.
- On Windows use full paths with forward slashes or doubled backslashes in JSON.
- A non-loopback HTTP bind needs a token: see [HTTP authentication](configuration.md#http-authentication).
