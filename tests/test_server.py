import base64
import hashlib
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

import oauth_mcp_server as server


class PkceTests(unittest.TestCase):
    def test_accepts_valid_s256_verifier(self):
        verifier = "a" * 43
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        self.assertTrue(server.verify_pkce(verifier, challenge, "S256"))

    def test_rejects_plain_or_missing_pkce(self):
        self.assertFalse(server.verify_pkce("secret", "secret", "plain"))
        self.assertFalse(server.verify_pkce("secret", None, None))


class ConfigurationTests(unittest.TestCase):
    def test_normalizes_content_type(self):
        self.assertEqual(server.normalize_content_type("text/plain"), "text")
        self.assertEqual(server.normalize_content_type("HTML"), "html")
        with self.assertRaises(server.MailError):
            server.normalize_content_type("application/json")

    def test_imap_prefers_new_environment_names(self):
        values = {
            "IMAP_HOST": "imap.example.com",
            "IMAP_PORT": "1993",
            "IMAP_USERNAME": "new@example.com",
            "IMAP_PASSWORD": "new-secret",
            "WECOM_IMAP_USERNAME": "old@example.com",
            "WECOM_IMAP_PASSWORD": "old-secret",
        }
        with patch.dict(os.environ, values, clear=True):
            client = server.ImapMailClient()
        self.assertEqual(client.host, "imap.example.com")
        self.assertEqual(client.port, 1993)
        self.assertEqual(client.username, "new@example.com")

    def test_imap_supports_legacy_environment_names(self):
        values = {
            "WECOM_IMAP_USERNAME": "legacy@example.com",
            "WECOM_IMAP_PASSWORD": "legacy-secret",
        }
        with patch.dict(os.environ, values, clear=True):
            client = server.ImapMailClient()
        self.assertEqual(client.username, "legacy@example.com")
        self.assertTrue(client.configured())


class OAuthStateStoreTests(unittest.TestCase):
    def test_state_survives_store_recreation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "oauth.sqlite3")
            first = server.OAuthStateStore(path)
            first.put("access_token", "token", {"user": "owner"}, server.now() + 60)
            second = server.OAuthStateStore(path)
            self.assertEqual(second.get("access_token", "token"), {"user": "owner"})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_pop_is_single_use(self):
        with tempfile.TemporaryDirectory() as directory:
            store = server.OAuthStateStore(os.path.join(directory, "oauth.sqlite3"))
            store.put("code", "once", {"client_id": "client"}, server.now() + 60)
            self.assertEqual(store.pop("code", "once"), {"client_id": "client"})
            self.assertIsNone(store.pop("code", "once"))

    def test_expired_state_is_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            store = server.OAuthStateStore(os.path.join(directory, "oauth.sqlite3"))
            store.put("access_token", "expired", {"user": "owner"}, server.now() - 1)
            self.assertIsNone(store.get("access_token", "expired"))


if __name__ == "__main__":
    unittest.main()
