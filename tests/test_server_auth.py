import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import urlencode

from database import Database


_server_import_dir = tempfile.TemporaryDirectory()
_previous_database_path = os.environ.get("TG_DATABASE_PATH")
os.environ["TG_DATABASE_PATH"] = str(
    Path(_server_import_dir.name) / "server-import.db"
)
import server

if _previous_database_path is None:
    os.environ.pop("TG_DATABASE_PATH", None)
else:
    os.environ["TG_DATABASE_PATH"] = _previous_database_path


class ServerAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = server.ThreadingHTTPServer(("127.0.0.1", 0), server.SiteHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)
        _server_import_dir.cleanup()

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        server.DATABASE = Database(Path(self.temp_dir.name) / "accounts.db")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_verification_email_uses_encrypted_smtp_and_single_use_link(self) -> None:
        smtp_context = MagicMock()
        with patch.object(server.smtplib, "SMTP", return_value=smtp_context) as factory:
            server._send_verification_email(
                "new@example.com",
                "new-user",
                "one-time-token",
                (
                    "smtp.example.com",
                    587,
                    "site@example.com",
                    "user",
                    "secret",
                    "starttls",
                ),
            )

        factory.assert_called_once_with("smtp.example.com", 587, timeout=15)
        smtp_context.starttls.assert_called_once()
        message = smtp_context.send_message.call_args.args[0]
        self.assertEqual(message["To"], "new@example.com")
        self.assertIn(
            "https://awrty-production.up.railway.app/api/auth/verify?token=one-time-token",
            message.get_content(),
        )

    def request(self, method: str, path: str, body: bytes = b"", content_type: str = ""):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {}
        if content_type:
            headers["Content-Type"] = content_type
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        result = response.read()
        response_headers = dict(response.getheaders())
        connection.close()
        return response.status, response_headers, result

    def test_registration_requires_email_confirmation_before_login(self) -> None:
        sent = []

        def capture_email(email, username, token, settings):
            sent.append((email, username, token, settings))

        signup = json.dumps(
            {"email": "new@example.com", "password": "a-strong-password"}
        ).encode()
        with (
            patch.object(server, "_smtp_settings", return_value=("smtp.test", 587, "from@example.com", "user", "secret", "starttls")),
            patch.object(server, "_send_verification_email", side_effect=capture_email),
        ):
            status, headers, body = self.request(
                "POST", "/api/auth/register", signup, "application/json"
            )

        self.assertEqual(status, 202)
        self.assertNotIn("Set-Cookie", headers)
        self.assertTrue(json.loads(body)["verification_required"])
        self.assertEqual(len(sent), 1)

        user = server.DATABASE.get_user_by_email("new@example.com")
        self.assertEqual(user["is_active"], 0)
        with server.DATABASE._connect() as connection:
            saved_token_hash = connection.execute(
                "SELECT token_hash FROM email_verifications WHERE user_id = ?",
                (user["id"],),
            ).fetchone()["token_hash"]
        self.assertEqual(
            saved_token_hash, server._hash_verification_token(sent[0][2])
        )

        login = json.dumps(
            {"email": "new@example.com", "password": "a-strong-password"}
        ).encode()
        status, _, body = self.request(
            "POST", "/api/auth/login", login, "application/json"
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "email-not-verified")

        token = sent[0][2]
        with self.assertLogs(level="INFO") as captured:
            status, _, prompt = self.request(
                "GET", "/api/auth/verify?" + urlencode({"token": token})
            )
        self.assertEqual(status, 200)
        self.assertIn(b'method="post"', prompt)
        self.assertNotIn(token, "\n".join(captured.output))
        self.assertIn("[redacted]", "\n".join(captured.output))
        self.assertEqual(server.DATABASE.get_user(user["id"])["is_active"], 0)

        status, _, result = self.request(
            "POST",
            "/api/auth/verify",
            urlencode({"token": token}).encode("ascii"),
            "application/x-www-form-urlencoded",
        )
        self.assertEqual(status, 200)
        self.assertIn("اكتمل تأكيد بريدك", result.decode("utf-8"))
        self.assertEqual(server.DATABASE.get_user(user["id"])["is_active"], 1)

        status, headers, body = self.request(
            "POST", "/api/auth/login", login, "application/json"
        )
        self.assertEqual(status, 200)
        self.assertIn("tg_session=", headers["Set-Cookie"])
        self.assertEqual(json.loads(body)["email"], "new@example.com")
        reopened = Database(server.DATABASE.path)
        self.assertEqual(reopened.get_user(user["id"])["is_active"], 1)

    def test_imported_account_can_only_login_after_one_time_password_reset(self) -> None:
        user_id = server.DATABASE.create_imported_user(
            "legacy-user", "legacy@example.com", "unusable-password-hash"
        )
        sent = []

        def capture_email(email, username, token, settings):
            sent.append((email, username, token, settings))

        request = json.dumps({"email": "legacy@example.com"}).encode()
        with (
            patch.object(server, "_smtp_settings", return_value=("smtp.test", 587, "from@example.com", "user", "secret", "starttls")),
            patch.object(server, "_send_password_reset_email", side_effect=capture_email),
        ):
            status, _, body = self.request(
                "POST",
                "/api/auth/request-password-reset",
                request,
                "application/json",
            )

        self.assertEqual(status, 202)
        self.assertEqual(json.loads(body), {"ok": True})
        self.assertEqual(len(sent), 1)
        token = sent[0][2]
        self.assertEqual(server.DATABASE.get_user(user_id)["is_active"], 0)

        with self.assertLogs(level="INFO") as captured:
            status, _, prompt = self.request(
                "GET", "/api/auth/reset-password?" + urlencode({"token": token})
            )
        self.assertEqual(status, 200)
        self.assertIn(b'name="password"', prompt)
        self.assertNotIn(token, "\n".join(captured.output))
        self.assertIn("[redacted]", "\n".join(captured.output))

        form = urlencode(
            {"token": token, "password": "a-new-strong-password", "confirm": "a-new-strong-password"}
        ).encode("ascii")
        status, _, result = self.request(
            "POST",
            "/api/auth/reset-password",
            form,
            "application/x-www-form-urlencoded",
        )
        self.assertEqual(status, 200)
        self.assertIn("تم تحديث كلمة المرور", result.decode("utf-8"))
        self.assertEqual(server.DATABASE.get_user(user_id)["is_active"], 1)

        status, _, result = self.request(
            "POST",
            "/api/auth/reset-password",
            form,
            "application/x-www-form-urlencoded",
        )
        self.assertEqual(status, 400)
        self.assertIn("تعذر تحديث كلمة المرور", result.decode("utf-8"))

        login = json.dumps(
            {"email": "legacy@example.com", "password": "a-new-strong-password"}
        ).encode()
        status, headers, body = self.request(
            "POST", "/api/auth/login", login, "application/json"
        )
        self.assertEqual(status, 200)
        self.assertIn("tg_session=", headers["Set-Cookie"])
        self.assertEqual(json.loads(body)["id"], user_id)

    def test_password_reset_email_contains_first_party_reset_link(self) -> None:
        with patch.object(server, "_send_email_message") as deliver:
            server._send_password_reset_email(
                "person@example.com",
                "person",
                "single-use-token",
                ("smtp.example.com", 587, "site@example.com", None, None, "starttls"),
            )
        message = deliver.call_args.args[0]
        self.assertEqual(message["To"], "person@example.com")
        self.assertIn(
            "https://awrty-production.up.railway.app/api/auth/reset-password?token=single-use-token",
            message.get_content(),
        )


if __name__ == "__main__":
    unittest.main()
