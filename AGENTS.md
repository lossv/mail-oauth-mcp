# Repository Guidelines

## Project Structure & Module Organization

`oauth_mcp_server.py` contains the OAuth server, MCP JSON-RPC handler, and SMTP/IMAP clients. `tests/` holds standard-library `unittest` coverage. `deploy/` contains an example systemd unit; `.env.example` documents configuration without real credentials. Keep runtime secrets outside the repository. Update `README.md` whenever endpoints, tools, or environment variables change.

## Build, Test, and Development Commands

The project has no third-party dependencies or build step.

- `python3 -m py_compile oauth_mcp_server.py` checks syntax.
- `python3 -m unittest discover -s tests -v` runs all tests without network access.
- `python3 oauth_mcp_server.py --help` displays CLI options.
- `MCP_LOGIN_PASSWORD=dev-password python3 oauth_mcp_server.py --host 127.0.0.1 --port 8000 --public-url http://127.0.0.1:8000` starts a local instance.
- `curl http://127.0.0.1:8000/health` performs a basic health check.

## Coding Style & Naming Conventions

Use Python 3.10 or newer, four-space indentation, type annotations, and standard-library APIs. Follow PEP 8: `snake_case` for functions and variables, `PascalCase` for classes, and uppercase module constants. Keep protocol validation close to HTTP handlers and provider logic inside the mail client classes. Add short comments only for non-obvious behavior.

## Testing Guidelines

Use `unittest`; name files `test_*.py` and methods `test_*`. Mock SMTP, IMAP, time, and environment access. Tests must never send mail, read a live mailbox, or depend on production credentials. Add regression coverage for authentication, parsing, and mail-client changes.

## Commit & Pull Request Guidelines

Use short imperative commit subjects, such as `Validate OAuth redirect URIs`. Keep each commit focused. Pull requests should explain behavior and configuration changes, list verification commands, and link related issues. Include sanitized request/response samples when changing an endpoint; add screenshots only for visible authorization-page changes.

## Security & Configuration

Never commit passwords, tokens, `.env` files, real addresses, or message contents. Use placeholders in docs and fixtures. Keep production environment files mode `0600`, terminate public traffic with HTTPS, and rotate any credential accidentally disclosed in logs, chat, or Git history.
