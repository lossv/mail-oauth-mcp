# Mail OAuth MCP Server

A dependency-free Python MCP server for a private SMTP/IMAP mailbox. It exposes OAuth discovery, dynamic client registration, authorization code flow with S256 PKCE, password-gated browser authorization, and six MCP tools.

## Features

- Send mail through SMTP and read mail through IMAP over SSL.
- Password-protected OAuth authorization; no public account registration.
- Tools: `echo`, `whoami`, `get_mailbox_info`, `send_email`, `list_recent_emails`, and `get_email`.
- SQLite-backed OAuth clients and tokens that survive process and host restarts.
- Python standard library only.

## Configure

Copy `.env.example` to a private location outside the repository and replace every placeholder. At minimum, set `MCP_LOGIN_PASSWORD`, SMTP credentials, and IMAP credentials. Use a long, unique login password.

```bash
set -a
. /path/to/mail-mcp.env
set +a
python3 oauth_mcp_server.py \
  --host 127.0.0.1 \
  --port 8000 \
  --public-url https://mail-mcp.example.com
```

The MCP connector URL is `https://mail-mcp.example.com/mcp`; select OAuth authentication. TLS should terminate at a reverse proxy such as Caddy or nginx.

## systemd

Install `deploy/mail-oauth-mcp.service.example` as a starting point, update its user, paths, and public URL, then run:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now mail-oauth-mcp.service
sudo systemctl status mail-oauth-mcp.service
```

Keep the environment file outside the repository with mode `0600`. The SQLite state file also contains bearer and refresh tokens, so keep it in a private directory and back it up only through encrypted storage. View service logs with `journalctl -u mail-oauth-mcp.service -n 100 --no-pager`.

## Test

```bash
python3 -m py_compile oauth_mcp_server.py
python3 -m unittest discover -s tests -v
```

Tests never connect to a real SMTP or IMAP server.

## Security Notes

This project is designed for one trusted operator, not multi-user hosting. Anyone with `MCP_LOGIN_PASSWORD` can authorize access to the configured mailbox. Do not expose the Python HTTP server directly, commit environment files, or reuse mailbox credentials. Rotate any credential that has appeared in terminal history, chat, logs, or a previous commit before publishing.

OAuth state is stored in SQLite. A single database file should be used by one service instance; use an external transactional store before running multiple hosts. Access tokens last one hour and clients can renew them with persistent refresh tokens without showing the password page again.

## License

MIT. See `LICENSE`.
