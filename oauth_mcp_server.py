#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import email
import imaplib
import html
import hashlib
import os
import json
import secrets
import sqlite3
import smtplib
import ssl
import time
import urllib.parse
from email.header import decode_header, make_header
from email.message import Message
from email.message import EmailMessage
from email.policy import default as email_policy
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_REQUEST_BYTES = 1_048_576


class OAuthStateStore:
    def __init__(self, path: str) -> None:
        self.path = os.path.abspath(path)
        parent = os.path.dirname(self.path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS oauth_state ("
                "kind TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, "
                "expires_at INTEGER, PRIMARY KEY (kind, key))"
            )
        os.chmod(self.path, 0o600)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def put(self, kind: str, key: str, value: dict[str, Any], expires_at: int | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO oauth_state(kind, key, value, expires_at) VALUES (?, ?, ?, ?)",
                (kind, key, json.dumps(value, ensure_ascii=False), expires_at),
            )

    def get(self, kind: str, key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value, expires_at FROM oauth_state WHERE kind = ? AND key = ?", (kind, key)
            ).fetchone()
            if not row:
                return None
            if row[1] is not None and row[1] < now():
                conn.execute("DELETE FROM oauth_state WHERE kind = ? AND key = ?", (kind, key))
                return None
            return json.loads(row[0])

    def pop(self, kind: str, key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT value, expires_at FROM oauth_state WHERE kind = ? AND key = ?", (kind, key)
            ).fetchone()
            conn.execute("DELETE FROM oauth_state WHERE kind = ? AND key = ?", (kind, key))
            if not row or (row[1] is not None and row[1] < now()):
                return None
            return json.loads(row[0])


def now() -> int:
    return int(time.time())


def make_token() -> str:
    return secrets.token_urlsafe(32)


def json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def parse_form(body: bytes) -> dict[str, str]:
    parsed = urllib.parse.parse_qs(body.decode("utf-8"), keep_blank_values=True)
    return {key: values[-1] for key, values in parsed.items()}


def verify_pkce(code_verifier: str, code_challenge: str | None, method: str | None) -> bool:
    if code_verifier and code_challenge and method == "S256":
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return secrets.compare_digest(expected, code_challenge)
    return False


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def normalize_content_type(value: str) -> str:
    value = (value or "text").strip().lower()
    if value in {"text", "plain", "text/plain"}:
        return "text"
    if value in {"html", "text/html"}:
        return "html"
    raise MailError("content_type must be text or html.")


class MailError(RuntimeError):
    pass


class SmtpMailClient:
    def __init__(self) -> None:
        self.host = env("SMTP_HOST")
        self.port = int(env("SMTP_PORT", "465") or "465")
        self.username = env("SMTP_USERNAME")
        self.password = env("SMTP_PASSWORD")
        self.sender = env("SMTP_FROM", self.username)
        self.use_ssl = env("SMTP_USE_SSL", "true").lower() in {"1", "true", "yes", "on"}

    def configured(self) -> bool:
        return bool(self.host and self.port and self.username and self.password and self.sender)

    def get_mailbox_info(self) -> dict[str, Any]:
        if not self.configured():
            raise MailError("SMTP is not fully configured on the server.")
        return {"email": self.sender, "alias_list": []}

    def send_email(self, to_email: str, subject: str, content: str, content_type: str = "text") -> dict[str, Any]:
        if not self.configured():
            raise MailError("SMTP is not fully configured on the server.")
        if not to_email or "@" not in to_email:
            raise MailError("to_email must be a valid email address.")
        if not subject:
            raise MailError("subject is required.")
        if not content:
            raise MailError("content is required.")
        normalized_type = normalize_content_type(content_type)
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = to_email
        message["Subject"] = subject
        if normalized_type == "html":
            message.set_content("This message contains HTML content.")
            message.add_alternative(content, subtype="html")
        else:
            message.set_content(content)
        context = ssl.create_default_context()
        try:
            if self.use_ssl:
                with smtplib.SMTP_SSL(self.host, self.port, timeout=20, context=context) as smtp:
                    smtp.login(self.username, self.password)
                    smtp.send_message(message)
            else:
                with smtplib.SMTP(self.host, self.port, timeout=20) as smtp:
                    smtp.starttls(context=context)
                    smtp.login(self.username, self.password)
                    smtp.send_message(message)
        except (OSError, smtplib.SMTPException) as exc:
            raise MailError(f"SMTP send failed: {exc}") from exc
        return {
            "sender_email": self.sender,
            "to_email": to_email,
            "subject": subject,
            "content_type": normalized_type,
        }


class ImapMailClient:
    def __init__(self) -> None:
        self.host = env("IMAP_HOST", env("WECOM_IMAP_HOST", "imap.exmail.qq.com"))
        self.port = int(env("IMAP_PORT", env("WECOM_IMAP_PORT", "993")) or "993")
        self.username = env("IMAP_USERNAME", env("WECOM_IMAP_USERNAME"))
        self.password = env("IMAP_PASSWORD", env("WECOM_IMAP_PASSWORD"))

    def configured(self) -> bool:
        return bool(self.host and self.port and self.username and self.password)

    def list_recent_emails(self, mailbox: str = "INBOX", limit: int = 10) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 10), 50))
        with self._connect(mailbox) as conn:
            typ, data = conn.uid("SEARCH", None, "ALL")
            self._ensure_ok(typ, "IMAP search failed.")
            uids = (data[0] or b"").decode().split()
            recent = uids[-limit:]
            result: list[dict[str, Any]] = []
            for uid in reversed(recent):
                typ, fetched = conn.uid("FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE)] FLAGS)")
                self._ensure_ok(typ, f"IMAP fetch failed for uid {uid}.")
                raw_header = self._first_bytes(fetched)
                msg = email.message_from_bytes(raw_header, policy=email_policy)
                result.append(
                    {
                        "uid": uid,
                        "from": self._header(msg.get("from")),
                        "to": self._header(msg.get("to")),
                        "subject": self._header(msg.get("subject")),
                        "date": self._date(msg.get("date")),
                    }
                )
            return result

    def get_email(self, uid: str, mailbox: str = "INBOX", max_chars: int = 8000) -> dict[str, Any]:
        if not uid:
            raise MailError("uid is required.")
        max_chars = max(1000, min(int(max_chars or 8000), 30000))
        with self._connect(mailbox) as conn:
            typ, fetched = conn.uid("FETCH", uid, "(BODY.PEEK[])")
            self._ensure_ok(typ, f"IMAP fetch failed for uid {uid}.")
            raw = self._first_bytes(fetched)
        msg = email.message_from_bytes(raw, policy=email_policy)
        text = self._body_text(msg)
        return {
            "uid": uid,
            "from": self._header(msg.get("from")),
            "to": self._header(msg.get("to")),
            "cc": self._header(msg.get("cc")),
            "subject": self._header(msg.get("subject")),
            "date": self._date(msg.get("date")),
            "body": text[:max_chars],
            "truncated": len(text) > max_chars,
        }

    def _connect(self, mailbox: str) -> imaplib.IMAP4_SSL:
        if not self.configured():
            raise MailError("IMAP_USERNAME and IMAP_PASSWORD are not configured on the server.")
        conn = imaplib.IMAP4_SSL(self.host, self.port, timeout=20)
        try:
            conn.login(self.username, self.password)
            typ, _data = conn.select(mailbox or "INBOX", readonly=True)
            self._ensure_ok(typ, f"Unable to select mailbox {mailbox}.")
            return conn
        except Exception:
            try:
                conn.logout()
            except Exception:
                pass
            raise

    @staticmethod
    def _ensure_ok(typ: str, message: str) -> None:
        if typ != "OK":
            raise MailError(message)

    @staticmethod
    def _first_bytes(fetched: list[Any]) -> bytes:
        for item in fetched:
            if isinstance(item, tuple) and isinstance(item[1], bytes):
                return item[1]
        raise MailError("IMAP returned an unexpected response.")

    @staticmethod
    def _header(value: str | None) -> str:
        if not value:
            return ""
        try:
            return str(make_header(decode_header(value)))
        except Exception:
            return value

    @staticmethod
    def _date(value: str | None) -> str:
        if not value:
            return ""
        try:
            return parsedate_to_datetime(value).isoformat()
        except Exception:
            return value

    def _body_text(self, msg: Message) -> str:
        if msg.is_multipart():
            html_body = ""
            for part in msg.walk():
                if part.get_content_disposition() == "attachment":
                    continue
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    return self._part_text(part)
                if ctype == "text/html" and not html_body:
                    html_body = self._part_text(part)
            return html_body
        return self._part_text(msg)

    @staticmethod
    def _part_text(part: Message) -> str:
        payload = part.get_payload(decode=True)
        if payload is None:
            raw = part.get_payload()
            return raw if isinstance(raw, str) else ""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")


class OAuthMcpHandler(BaseHTTPRequestHandler):
    server_version = "MailOAuthMCP/1.0"

    @property
    def issuer(self) -> str:
        return self.server.issuer  # type: ignore[attr-defined]

    @property
    def resource(self) -> str:
        return f"{self.issuer}/mcp"

    @property
    def store(self) -> OAuthStateStore:
        return self.server.store  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        if self.server.verbose:  # type: ignore[attr-defined]
            super().log_message(fmt, *args)

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_cors()
        self.end_headers()

    def do_GET(self) -> None:
        path, query = self.split_path()
        if path == "/.well-known/oauth-authorization-server":
            self.send_json(self.auth_server_metadata())
            return
        if path == "/.well-known/oauth-protected-resource":
            self.send_json(self.protected_resource_metadata())
            return
        if path == "/authorize":
            self.handle_authorize(query)
            return
        if path == "/health":
            self.send_json({"ok": True})
            return
        self.send_error_json(HTTPStatus.NOT_FOUND, "not_found", "Unknown endpoint")

    def do_POST(self) -> None:
        path, _query = self.split_path()
        body = self.read_body()
        if body is None:
            return
        if path == "/register":
            self.handle_register(body)
            return
        if path == "/authorize":
            self.handle_authorize_submit(body)
            return
        if path == "/token":
            self.handle_token(body)
            return
        if path == "/mcp":
            self.handle_mcp(body)
            return
        self.send_error_json(HTTPStatus.NOT_FOUND, "not_found", "Unknown endpoint")

    def split_path(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlparse(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query)

    def read_body(self) -> bytes | None:
        try:
            length = int(self.headers.get("content-length", "0"))
        except ValueError:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "Invalid Content-Length")
            return None
        if length < 0 or length > MAX_REQUEST_BYTES:
            self.send_error_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "invalid_request", "Request body is too large")
            return None
        return self.rfile.read(length) if length else b""

    def send_cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "authorization,content-type,mcp-protocol-version")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")

    def send_json(self, value: Any, status: HTTPStatus = HTTPStatus.OK, headers: dict[str, str] | None = None) -> None:
        body = json_bytes(value)
        self.send_response(status)
        self.send_cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for key, val in headers.items():
                self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def send_error_json(self, status: HTTPStatus, error: str, description: str) -> None:
        self.send_json({"error": error, "error_description": description}, status)

    def auth_server_metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "registration_endpoint": f"{self.issuer}/register",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
            "scopes_supported": ["mcp", "profile"],
        }

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp", "profile"],
        }

    def handle_register(self, body: bytes) -> None:
        try:
            request = json.loads(body.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "Invalid JSON")
            return

        if not isinstance(request, dict):
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "JSON body must be an object")
            return
        redirect_uris = request.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris or not all(isinstance(uri, str) for uri in redirect_uris):
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_redirect_uri", "redirect_uris must be a non-empty string array")
            return
        if any(urllib.parse.urlparse(uri).scheme not in {"http", "https"} for uri in redirect_uris):
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_redirect_uri", "Redirect URIs must use http or https")
            return

        client_id = f"client_{secrets.token_urlsafe(16)}"
        client_secret = secrets.token_urlsafe(24)
        self.store.put("client", client_id, {
            "client_secret": client_secret,
            "redirect_uris": redirect_uris,
            "client_name": request.get("client_name", "MCP Test Client"),
            "created_at": now(),
        })
        self.send_json(
            {
                "client_id": client_id,
                "client_secret": client_secret,
                "client_id_issued_at": now(),
                "client_secret_expires_at": 0,
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "client_secret_post",
            },
            HTTPStatus.CREATED,
        )

    def handle_authorize(self, query: dict[str, list[str]]) -> None:
        client_id = self.one(query, "client_id")
        redirect_uri = self.one(query, "redirect_uri")
        state = self.one(query, "state")
        code_challenge = self.one(query, "code_challenge")
        code_challenge_method = self.one(query, "code_challenge_method")
        resource = self.one(query, "resource") or self.resource
        scope = self.one(query, "scope") or "mcp"
        response_type = self.one(query, "response_type")

        if not client_id or not redirect_uri:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "client_id and redirect_uri are required")
            return
        client = self.store.get("client", client_id)
        if not client:
            parsed_redirect = urllib.parse.urlparse(redirect_uri)
            if not client_id.startswith("client_") or parsed_redirect.scheme not in {"http", "https"} or not parsed_redirect.netloc:
                self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "client_id is not registered")
                return
            client = {
                "client_secret": "",
                "redirect_uris": [redirect_uri],
                "client_name": "Recovered MCP Client",
                "created_at": now(),
                "recovered": True,
            }
            self.store.put("client", client_id, client)
        if client["redirect_uris"] and redirect_uri not in client["redirect_uris"]:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "redirect_uri is not registered")
            return
        if response_type != "code" or code_challenge_method != "S256" or not code_challenge:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "Authorization code flow with S256 PKCE is required")
            return
        if resource != self.resource or "mcp" not in scope.split():
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_target", "The MCP resource and mcp scope are required")
            return

        if not env("MCP_LOGIN_PASSWORD"):
            self.send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, "server_error", "MCP_LOGIN_PASSWORD is not configured")
            return
        self.send_login_page(query, client.get("client_name", client_id))

    def handle_authorize_submit(self, body: bytes) -> None:
        form = parse_form(body)
        password = form.pop("password", "")
        expected = env("MCP_LOGIN_PASSWORD")
        query = {key: [value] for key, value in form.items()}
        if not expected or not secrets.compare_digest(password, expected):
            self.send_login_page(query, form.get("client_id", "MCP Client"), error="Password is incorrect.")
            return
        self.complete_authorize(query, env("MCP_USER_EMAIL", "private-user@example.com"))

    def send_redirect(self, base: str, params: dict[str, str]) -> None:
        self.send_response(HTTPStatus.FOUND)
        self.send_cors()
        self.send_header("Location", f"{base}?{urllib.parse.urlencode(params)}")
        self.end_headers()


    def complete_authorize(self, query: dict[str, list[str]], user: str) -> None:
        client_id = self.one(query, "client_id")
        redirect_uri = self.one(query, "redirect_uri")
        if not client_id or not redirect_uri:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "client_id and redirect_uri are required")
            return
        client = self.store.get("client", client_id)
        if not client or (client["redirect_uris"] and redirect_uri not in client["redirect_uris"]):
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "redirect_uri is not registered")
            return
        code = f"code_{secrets.token_urlsafe(24)}"
        expires_at = now() + 300
        self.store.put("code", code, {
            "client_id": client_id, "redirect_uri": redirect_uri,
            "code_challenge": self.one(query, "code_challenge"),
            "code_challenge_method": self.one(query, "code_challenge_method"),
            "resource": self.one(query, "resource") or self.resource,
            "scope": self.one(query, "scope") or "mcp", "user": user, "expires_at": expires_at,
        }, expires_at)
        params = {"code": code}
        if self.one(query, "state"):
            params["state"] = self.one(query, "state") or ""
        self.send_redirect(redirect_uri, params)

    def send_login_page(self, query: dict[str, list[str]], client_name: str, error: str | None = None) -> None:
        hidden = []
        for key, values in query.items():
            for value in values:
                hidden.append(f'<input type="hidden" name="{html.escape(key)}" value="{html.escape(value)}">')
        error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""
        body = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize Mail MCP</title>
  <style>
    body {{ font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #f6f7f9; color: #15171a; }}
    main {{ max-width: 420px; margin: 12vh auto; padding: 28px; background: white; border: 1px solid #d9dde3; border-radius: 8px; }}
    h1 {{ font-size: 22px; margin: 0 0 10px; }}
    p {{ line-height: 1.5; color: #4c5563; }}
    label {{ display: block; font-weight: 600; margin: 18px 0 8px; }}
    input[type=password] {{ width: 100%; box-sizing: border-box; padding: 12px; border: 1px solid #b8c0cc; border-radius: 6px; font-size: 16px; }}
    button {{ margin-top: 18px; width: 100%; padding: 12px; border: 0; border-radius: 6px; background: #1f6feb; color: white; font-size: 16px; font-weight: 600; }}
    .error {{ color: #b42318; }}
  </style>
</head>
<body>
  <main>
    <h1>授权 Mail MCP</h1>
    <p>{html.escape(client_name)} 正在请求访问你的私有 Mail MCP。</p>
    {error_html}
    <form method="post" action="/authorize">
      {''.join(hidden)}
      <label for="password">访问密码</label>
      <input id="password" name="password" type="password" autocomplete="current-password" autofocus required>
      <button type="submit">授权</button>
    </form>
  </main>
</body>
</html>"""
        payload = body.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_cors()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def handle_token(self, body: bytes) -> None:
        form = parse_form(body)
        grant_type = form.get("grant_type")
        client_id = form.get("client_id")

        if grant_type == "authorization_code":
            self.issue_authorization_code_token(form, client_id)
            return
        if grant_type == "refresh_token":
            self.issue_refresh_token(form, client_id)
            return
        self.send_error_json(HTTPStatus.BAD_REQUEST, "unsupported_grant_type", "Use authorization_code or refresh_token")

    def issue_authorization_code_token(self, form: dict[str, str], client_id: str | None) -> None:
        code = form.get("code")
        redirect_uri = form.get("redirect_uri")
        code_verifier = form.get("code_verifier", "")
        if not code or not client_id:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "code and client_id are required")
            return
        record = self.store.pop("code", code)
        if not record:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_grant", "Invalid or expired code")
            return
        if record["client_id"] != client_id or record["redirect_uri"] != redirect_uri:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_grant", "Code was not issued to this client")
            return
        if not verify_pkce(code_verifier, record["code_challenge"], record["code_challenge_method"]):
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_grant", "PKCE verification failed")
            return
        self.issue_access_token(client_id, record["user"], record["scope"], record["resource"], issue_refresh=True)

    def issue_refresh_token(self, form: dict[str, str], client_id: str | None) -> None:
        refresh_token = form.get("refresh_token", "")
        if not refresh_token or not client_id:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_request", "refresh_token and client_id are required")
            return
        record = self.store.get("refresh_token", refresh_token)
        if not record or record["client_id"] != client_id:
            self.send_error_json(HTTPStatus.BAD_REQUEST, "invalid_grant", "Refresh token is invalid")
            return
        self.issue_access_token(client_id, record["user"], record["scope"], record["resource"], issue_refresh=False)

    def issue_access_token(self, client_id: str, user: str, scope: str, resource: str, issue_refresh: bool) -> None:
        access_token = f"mcp_{make_token()}"
        expires_in = 3600
        expires_at = now() + expires_in
        record = {
            "client_id": client_id,
            "user": user,
            "scope": scope,
            "resource": resource,
            "expires_at": expires_at,
        }
        self.store.put("access_token", access_token, record, expires_at)
        response = {"access_token": access_token, "token_type": "Bearer", "expires_in": expires_in, "scope": scope}
        if issue_refresh:
            refresh_token = f"refresh_{make_token()}"
            self.store.put("refresh_token", refresh_token, record)
            response["refresh_token"] = refresh_token
        self.send_json(response)

    def handle_mcp(self, body: bytes) -> None:
        token_record = self.require_bearer_token()
        if token_record is None:
            return
        try:
            request = json.loads(body.decode("utf-8"))
        except json.JSONDecodeError:
            self.send_mcp_error(None, -32700, "Parse error")
            return

        if isinstance(request, list):
            responses = [self.dispatch_mcp(item, token_record) for item in request]
            self.send_json([item for item in responses if item is not None])
            return

        response = self.dispatch_mcp(request, token_record)
        if response is None:
            self.send_response(HTTPStatus.ACCEPTED)
            self.send_cors()
            self.end_headers()
            return
        self.send_json(response, headers={"MCP-Protocol-Version": "2025-06-18"})

    def require_bearer_token(self) -> dict[str, Any] | None:
        auth = self.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            self.send_response(HTTPStatus.UNAUTHORIZED)
            self.send_cors()
            self.send_header("WWW-Authenticate", f'Bearer resource_metadata="{self.issuer}/.well-known/oauth-protected-resource"')
            self.end_headers()
            return None
        token = auth.removeprefix("Bearer ").strip()
        record = self.store.get("access_token", token)
        if not record:
            self.send_error_json(HTTPStatus.UNAUTHORIZED, "invalid_token", "Token is invalid or expired")
            return None
        if record["resource"] != self.resource:
            self.send_error_json(HTTPStatus.FORBIDDEN, "invalid_target", "Token audience does not match this MCP resource")
            return None
        return record

    def dispatch_mcp(self, request: dict[str, Any], token: dict[str, Any]) -> dict[str, Any] | None:
        request_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}
        if request_id is None:
            return None
        if method == "initialize":
            return self.mcp_result(
                request_id,
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mail-oauth-mcp", "version": "1.0.0"},
                },
            )
        if method == "tools/list":
            return self.mcp_result(request_id, {"tools": self.tools()})
        if method == "tools/call":
            return self.handle_tool_call(request_id, params, token)
        return self.mcp_error(request_id, -32601, f"Unknown method: {method}")

    def handle_tool_call(self, request_id: Any, params: dict[str, Any], token: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if name == "echo":
            text = str(arguments.get("text", ""))
            return self.mcp_result(request_id, {"content": [{"type": "text", "text": text}]})
        if name == "whoami":
            return self.mcp_result(
                request_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "user": token["user"],
                                    "client_id": token["client_id"],
                                    "scope": token["scope"],
                                    "resource": token["resource"],
                                },
                                ensure_ascii=False,
                            ),
                        }
                    ]
                },
            )
        if name == "get_mailbox_info":
            try:
                info = self.server.smtp.get_mailbox_info()  # type: ignore[attr-defined]
            except MailError as exc:
                return self.mcp_error(request_id, -32000, str(exc))
            return self.mcp_result(request_id, {"content": [{"type": "text", "text": json.dumps(info, ensure_ascii=False)}]})
        if name == "send_email":
            try:
                result = self.server.smtp.send_email(  # type: ignore[attr-defined]
                    str(arguments.get("to_email", "")),
                    str(arguments.get("subject", "")),
                    str(arguments.get("content", "")),
                    str(arguments.get("content_type", "text")),
                )
            except MailError as exc:
                return self.mcp_error(request_id, -32000, str(exc))
            return self.mcp_result(request_id, {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]})
        if name == "list_recent_emails":
            try:
                result = self.server.imap.list_recent_emails(  # type: ignore[attr-defined]
                    str(arguments.get("mailbox", "INBOX")),
                    int(arguments.get("limit", 10)),
                )
            except (ValueError, MailError, imaplib.IMAP4.error) as exc:
                return self.mcp_error(request_id, -32000, str(exc))
            return self.mcp_result(request_id, {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]})
        if name == "get_email":
            try:
                result = self.server.imap.get_email(  # type: ignore[attr-defined]
                    str(arguments.get("uid", "")),
                    str(arguments.get("mailbox", "INBOX")),
                    int(arguments.get("max_chars", 8000)),
                )
            except (ValueError, MailError, imaplib.IMAP4.error) as exc:
                return self.mcp_error(request_id, -32000, str(exc))
            return self.mcp_result(request_id, {"content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]})
        return self.mcp_error(request_id, -32602, f"Unknown tool: {name}")

    def tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "echo",
                "title": "Echo",
                "description": "Return the text you send. Useful for checking OAuth-protected MCP calls.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"text": {"type": "string"}},
                    "required": ["text"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "whoami",
                "title": "Who Am I",
                "description": "Show the OAuth token subject, client, scope, and MCP resource audience.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            },
            {
                "name": "get_mailbox_info",
                "title": "Get Mailbox Info",
                "description": "查询当前 SMTP 邮箱账号，用于确认实际发件人地址。",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            },
            {
                "name": "send_email",
                "title": "Send Email",
                "description": "通过服务器配置的 SMTP 邮箱发送邮件。发件人固定为 SMTP_FROM。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "to_email": {"type": "string", "description": "收件人邮箱地址"},
                        "subject": {"type": "string", "description": "邮件主题"},
                        "content": {"type": "string", "description": "邮件正文"},
                        "content_type": {"type": "string", "enum": ["text", "html"], "default": "text"},
                    },
                    "required": ["to_email", "subject", "content"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "list_recent_emails",
                "title": "List Recent Emails",
                "description": "通过 IMAP 读取最近邮件摘要，返回 UID、发件人、收件人、主题和日期。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "mailbox": {"type": "string", "default": "INBOX"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "get_email",
                "title": "Get Email",
                "description": "通过 IMAP 按 UID 读取一封邮件正文。先调用 list_recent_emails 获取 UID。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "uid": {"type": "string", "description": "邮件 UID"},
                        "mailbox": {"type": "string", "default": "INBOX"},
                        "max_chars": {"type": "integer", "minimum": 1000, "maximum": 30000, "default": 8000},
                    },
                    "required": ["uid"],
                    "additionalProperties": False,
                },
            },
        ]

    def send_mcp_error(self, request_id: Any, code: int, message: str) -> None:
        self.send_json(self.mcp_error(request_id, code, message))

    def mcp_result(self, request_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def mcp_error(self, request_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}

    def one(self, query: dict[str, list[str]], key: str) -> str | None:
        values = query.get(key)
        return values[-1] if values else None


def main() -> None:
    parser = argparse.ArgumentParser(description="Minimal OAuth-protected MCP server for testing.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8000, type=int)
    parser.add_argument("--public-url", default=None, help="Issuer URL clients will use. Defaults to http://host:port.")
    parser.add_argument(
        "--state-db",
        default=env("OAUTH_STATE_DB", "oauth_state.sqlite3"),
        help="SQLite file used to persist OAuth clients and tokens.",
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), OAuthMcpHandler)
    server.issuer = args.public_url or f"http://{args.host}:{args.port}"  # type: ignore[attr-defined]
    server.verbose = args.verbose  # type: ignore[attr-defined]
    server.store = OAuthStateStore(args.state_db)  # type: ignore[attr-defined]
    server.smtp = SmtpMailClient()  # type: ignore[attr-defined]
    server.imap = ImapMailClient()  # type: ignore[attr-defined]
    print(f"OAuth MCP server listening on {server.issuer}")
    print(f"MCP endpoint: {server.issuer}/mcp")
    server.serve_forever()


if __name__ == "__main__":
    main()
