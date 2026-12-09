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

    def request(
        self,
        method: str,
        path: str,
        body: bytes = b"",
        content_type: str = "",
        request_headers=None,
    ):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = dict(request_headers or {})
        if content_type:
            headers["Content-Type"] = content_type
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        result = response.read()
        response_headers = dict(response.getheaders())
        connection.close()
        return response.status, response_headers, result

    def test_local_live_server_origins_are_allowed_for_cors(self) -> None:
        for origin in ("http://localhost:5500", "http://127.0.0.1:5500"):
            with self.subTest(origin=origin):
                status, headers, _ = self.request(
                    "OPTIONS",
                    "/api/auth/config",
                    request_headers={"Origin": origin},
                )

                self.assertEqual(status, 204)
                self.assertEqual(headers["Access-Control-Allow-Origin"], origin)
                self.assertEqual(headers["Access-Control-Allow-Credentials"], "true")

        status, _, body = self.request(
            "OPTIONS",
            "/api/auth/config",
            request_headers={"Origin": "http://localhost:5501"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["error"], "origin-rejected")

    def test_auth_config_returns_firebase_project_id(self) -> None:
        status, _, body = self.request("GET", "/api/auth/config")

        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body), {"firebaseProjectId": server.FIREBASE_PROJECT_ID}
        )

    def test_firebase_token_verification_requires_verified_email_and_project_audience(self) -> None:
        identity = {
            "email": "firebase@example.com",
            "email_verified": True,
            "sub": "firebase-user-id",
        }
        with patch.object(
            server.google_id_token, "verify_firebase_token", return_value=identity
        ) as verify:
            self.assertEqual(
                server._verify_firebase_id_token("firebase-token", "firebase-project"),
                identity,
            )
        self.assertEqual(verify.call_args.args[0], "firebase-token")
        self.assertEqual(verify.call_args.args[2], "firebase-project")

        identity["email_verified"] = False
        with patch.object(
            server.google_id_token, "verify_firebase_token", return_value=identity
        ):
            self.assertIsNone(
                server._verify_firebase_id_token("firebase-token", "firebase-project")
            )

    def test_firebase_login_links_verified_user_and_creates_sqlite_session(self) -> None:
        identity = {
            "email": "firebase@example.com",
            "email_verified": True,
            "sub": "firebase-user-id",
            "name": "Firebase User",
            "picture": "https://example.com/firebase-user.png",
        }
        with patch.object(
            server, "_verify_firebase_id_token", return_value=identity
        ) as verify:
            status, headers, body = self.request(
                "POST",
                "/api/auth/firebase",
                json.dumps({"credential": "firebase-id-token"}).encode(),
                "application/json",
            )

        self.assertEqual(status, 200)
        verify.assert_called_once_with(
            "firebase-id-token", server.FIREBASE_PROJECT_ID
        )
        self.assertIn("tg_session=", headers["Set-Cookie"])
        user = json.loads(body)
        self.assertEqual(user["email"], "firebase@example.com")
        saved = server.DATABASE.get_user_by_email("firebase@example.com")
        self.assertEqual(saved["id"], user["id"])
        self.assertEqual(saved["is_active"], 1)
        self.assertEqual(saved["profile_photo"], identity["picture"])

    def test_firebase_login_rejects_invalid_tokens_and_missing_project_config(self) -> None:
        with patch.object(server, "_verify_firebase_id_token", return_value=None):
            status, _, body = self.request(
                "POST",
                "/api/auth/firebase",
                json.dumps({"credential": "invalid-token"}).encode(),
                "application/json",
            )
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["error"], "invalid-firebase-credential")

        with patch.object(server, "FIREBASE_PROJECT_ID", ""):
            status, _, body = self.request(
                "POST",
                "/api/auth/firebase",
                json.dumps({"credential": "firebase-token"}).encode(),
                "application/json",
            )
        self.assertEqual(status, 503)
        self.assertEqual(json.loads(body)["error"], "firebase-auth-not-configured")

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

    def test_imported_account_can_login_after_email_code_password_reset(self) -> None:
        user_id = server.DATABASE.create_imported_user(
            "legacy-user", "legacy@example.com", "unusable-password-hash"
        )
        sent = []

        def capture_email(email, username, code, settings):
            sent.append((email, username, code, settings))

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
        code = sent[0][2]
        self.assertRegex(code, r"^\d{6}$")
        self.assertEqual(server.DATABASE.get_user(user_id)["is_active"], 0)

        status, _, body = self.request(
            "POST",
            "/api/auth/complete-password-reset",
            json.dumps(
                {
                    "email": "legacy@example.com",
                    "code": "000000" if code != "000000" else "000001",
                    "password": "a-new-strong-password",
                    "confirm": "a-new-strong-password",
                }
            ).encode(),
            "application/json",
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body)["error"], "invalid-reset-code")

        status, _, result = self.request(
            "POST",
            "/api/auth/complete-password-reset",
            json.dumps(
                {
                    "email": "legacy@example.com",
                    "code": code,
                    "password": "a-new-strong-password",
                    "confirm": "a-new-strong-password",
                }
            ).encode(),
            "application/json",
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(result), {"ok": True})
        self.assertEqual(server.DATABASE.get_user(user_id)["is_active"], 1)

        status, _, result = self.request(
            "POST",
            "/api/auth/complete-password-reset",
            json.dumps(
                {
                    "email": "legacy@example.com",
                    "code": code,
                    "password": "another-strong-password",
                    "confirm": "another-strong-password",
                }
            ).encode(),
            "application/json",
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(result)["error"], "invalid-reset-code")

        login = json.dumps(
            {"email": "legacy@example.com", "password": "a-new-strong-password"}
        ).encode()
        status, headers, body = self.request(
            "POST", "/api/auth/login", login, "application/json"
        )
        self.assertEqual(status, 200)
        self.assertIn("tg_session=", headers["Set-Cookie"])
        self.assertEqual(json.loads(body)["id"], user_id)

    def test_password_reset_email_contains_one_time_code(self) -> None:
        with patch.object(server, "_send_email_message") as deliver:
            server._send_password_reset_email(
                "person@example.com",
                "person",
                "123456",
                ("smtp.example.com", 587, "site@example.com", None, None, "starttls"),
            )
        message = deliver.call_args.args[0]
        self.assertEqual(message["To"], "person@example.com")
        self.assertIn("123456", message.get_content())
        self.assertIn("10 دقائق", message.get_content())


if __name__ == "__main__":
    unittest.main()
