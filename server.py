from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import mimetypes
import os
import re
import secrets
import sqlite3
import smtplib
import ssl
import time
from email.message import EmailMessage
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, unquote, urlsplit

from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2 import id_token as google_id_token

from database import Database


ROOT = Path(__file__).resolve().parent
def _database_path() -> str:
    is_railway = bool(
        os.environ.get("RAILWAY_ENVIRONMENT_NAME")
        or os.environ.get("RAILWAY_ENVIRONMENT")
    )
    volume_path = os.environ.get("RAILWAY_VOLUME_MOUNT_PATH")
    if is_railway and not volume_path:
        raise RuntimeError(
            "Attach a Railway Volume before starting the SQLite service."
        )
    configured = os.environ.get("TG_DATABASE_PATH")
    if configured:
        if is_railway:
            try:
                Path(configured).resolve().relative_to(Path(volume_path).resolve())
            except ValueError as error:
                raise RuntimeError(
                    "TG_DATABASE_PATH must be inside the attached Railway Volume."
                ) from error
        return configured
    if volume_path:
        return str(Path(volume_path) / "site_private.db")
    return str(ROOT / "site_private.db")



class _HeadersOnlyWriter:
    """Passes the buffered response headers through and drops body writes."""

    def __init__(self, raw: Any) -> None:
        self._raw = raw
        self._headers_sent = False

    def write(self, data: bytes) -> int:
        if not self._headers_sent:
            self._headers_sent = True
            self._raw.write(data)
        return len(data)

    def flush(self) -> None:
        self._raw.flush()


DATABASE = Database(_database_path())
SITE_HTML = Path(
    os.environ.get(
        "TG_SITE_HTML_PATH",
        str(ROOT / "index.html"),
    )
).resolve()
PORT = int(os.environ.get("PORT") or os.environ.get("TG_PORT", "8000"))
HOST = os.environ.get("TG_HOST", "0.0.0.0")
MODEL_ROOT = (ROOT / "models").resolve()
COOKIE_NAME = "tg_session"
SESSION_SECONDS = 7 * 24 * 60 * 60
MAX_JSON_BYTES = 2_500_000
MAX_CHUNK_BYTES = 900_000
ALLOWED_CATEGORIES = {"models", "games", "artIdeas"}
ALLOWED_ORIGINS = {
    origin.strip().rstrip("/")
    for origin in os.environ.get(
        "TG_ALLOWED_ORIGINS", "https://bfsgff.github.io"
    ).split(",")
    if origin.strip()
}
ALLOWED_ORIGINS.update({"http://localhost:5500", "http://127.0.0.1:5500"})
PASSWORD_ITERATIONS = 310_000
EMAIL_VERIFICATION_SECONDS = 24 * 60 * 60
PASSWORD_RESET_SECONDS = 10 * 60
PASSWORD_RESET_CODE_DIGITS = 6
PUBLIC_API_URL = os.environ.get(
    "TG_PUBLIC_API_URL", "https://awrty-production.up.railway.app"
).rstrip("/")
FIREBASE_PROJECT_ID = os.environ.get(
    "TG_FIREBASE_PROJECT_ID", "toryak-wr-33c1b"
).strip()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


class EmailDeliveryError(Exception):
    pass


class FirebaseAuthUnavailable(Exception):
    pass


def _verify_firebase_id_token(
    credential: str, project_id: str
) -> dict[str, Any] | None:
    try:
        payload = google_id_token.verify_firebase_token(
            credential, GoogleAuthRequest(), project_id
        )
    except ValueError:
        return None
    except GoogleAuthError as error:
        raise FirebaseAuthUnavailable("firebase-auth-unavailable") from error
    if (
        payload.get("email_verified") is not True
        or not isinstance(payload.get("email"), str)
        or not isinstance(payload.get("sub"), str)
        or not payload["sub"]
    ):
        return None
    return payload


def _smtp_settings() -> tuple[str, int, str, str | None, str | None, str]:
    host = os.environ.get("TG_SMTP_HOST", "").strip()
    sender = os.environ.get("TG_SMTP_FROM", "").strip()
    username = os.environ.get("TG_SMTP_USERNAME")
    password = os.environ.get("TG_SMTP_PASSWORD")
    security = os.environ.get("TG_SMTP_SECURITY", "starttls").strip().lower()
    try:
        port = int(os.environ.get("TG_SMTP_PORT", "587"))
    except ValueError as error:
        raise EmailDeliveryError("email-service-not-configured") from error
    if (
        not host
        or not sender
        or not 1 <= port <= 65535
        or security not in {"starttls", "ssl"}
        or bool(username) != bool(password)
    ):
        raise EmailDeliveryError("email-service-not-configured")
    api_url = urlsplit(PUBLIC_API_URL)
    if api_url.scheme not in {"http", "https"} or not api_url.netloc:
        raise EmailDeliveryError("email-service-not-configured")
    return host, port, sender, username, password, security


def _send_email_message(
    message: EmailMessage,
    settings: tuple[str, int, str, str | None, str | None, str],
) -> None:
    host, port, sender, username_smtp, password_smtp, security = settings
    message["From"] = sender
    try:
        if security == "ssl":
            smtp = smtplib.SMTP_SSL(
                host, port, timeout=15, context=ssl.create_default_context()
            )
        else:
            smtp = smtplib.SMTP(host, port, timeout=15)
        with smtp:
            if security == "starttls":
                smtp.starttls(context=ssl.create_default_context())
            if username_smtp and password_smtp:
                smtp.login(username_smtp, password_smtp)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        logging.warning("Email delivery failed: %s", type(error).__name__)
        raise EmailDeliveryError("email-delivery-failed") from error


def _send_verification_email(
    email: str,
    username: str,
    token: str,
    settings: tuple[str, int, str, str | None, str | None, str],
) -> None:
    verify_url = f"{PUBLIC_API_URL}/api/auth/verify?{urlencode({'token': token})}"
    message = EmailMessage()
    message["Subject"] = "تأكيد بريدك الإلكتروني - TORYAK WR"
    message["To"] = email
    message.set_content(
        f"""مرحباً {username}،

لإكمال إنشاء حسابك في TORYAK WR، افتح رابط التأكيد التالي خلال 24 ساعة:
{verify_url}

إذا لم تطلب إنشاء الحساب، فتجاهل هذه الرسالة.
"""
    )
    _send_email_message(message, settings)


def _send_password_reset_email(
    email: str,
    username: str,
    code: str,
    settings: tuple[str, int, str, str | None, str | None, str],
) -> None:
    message = EmailMessage()
    message["Subject"] = "إعادة تعيين كلمة المرور - TORYAK WR"
    message["To"] = email
    message.set_content(
        f"""مرحباً {username}،

رمز إعادة تعيين كلمة المرور لحسابك في TORYAK WR هو:
{code}

أدخل الرمز في الموقع خلال 10 دقائق. لا تشاركه مع أحد.

إذا لم تطلب إعادة التعيين، فتجاهل هذه الرسالة.
"""
    )
    _send_email_message(message, settings)


def _session_secret() -> bytes:
    configured = os.environ.get("TG_SESSION_SECRET")
    if configured:
        return configured.encode("utf-8")
    path = DATABASE.path.with_name("site_private.session-key")
    if path.exists():
        return path.read_bytes()
    value = secrets.token_bytes(32)
    path.write_bytes(value)
    return value


SESSION_SECRET = _session_secret()


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return "$".join(
        (
            "pbkdf2_sha256",
            str(PASSWORD_ITERATIONS),
            base64.urlsafe_b64encode(salt).decode("ascii"),
            base64.urlsafe_b64encode(digest).decode("ascii"),
        )
    )


def _verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_text, digest_text = stored.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        expected = base64.urlsafe_b64decode(digest_text.encode("ascii"))
        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            base64.urlsafe_b64decode(salt_text.encode("ascii")),
            int(iterations),
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _make_session(user_id: int) -> str:
    expires = int(time.time()) + SESSION_SECONDS
    body = f"{user_id}.{expires}"
    signature = hmac.new(SESSION_SECRET, body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{signature}"


def _verify_session(value: str) -> int | None:
    try:
        user_text, expiry_text, signature = value.split(".", 2)
        user_id, expires = int(user_text), int(expiry_text)
        body = f"{user_id}.{expires}"
        expected = hmac.new(
            SESSION_SECRET, body.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if expires < int(time.time()) or not hmac.compare_digest(signature, expected):
            return None
        return user_id if user_id > 0 else None
    except (ValueError, TypeError):
        return None


def _hash_verification_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()

def _hash_password_reset_code(email: str, code: str) -> str:
    payload = f"password-reset\0{email.strip().lower()}\0{code}".encode("utf-8")
    return hmac.new(SESSION_SECRET, payload, hashlib.sha256).hexdigest()


def _asset_specs(value: Any) -> list[dict[str, Any]]:
    found: dict[str, int] = {}

    def visit(item: Any) -> None:
        if isinstance(item, dict):
            key, count = item.get("key"), item.get("n")
            if isinstance(key, str) and isinstance(count, int) and not isinstance(count, bool):
                if key in found and found[key] != count:
                    raise ValueError("conflicting asset metadata")
                found[key] = count
            for child in item.values():
                visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)

    visit(value)
    if len(found) > 128:
        raise ValueError("too many assets")
    return [{"key": key, "n": count} for key, count in found.items()]


def _project_response(project: dict[str, Any]) -> dict[str, Any]:
    data = dict(project.get("data") or {})
    owner_uid = int(project["user_id"])
    client_id = project.get("client_id")
    if client_id is None:
        client_id = str(project["id"])
    if isinstance(client_id, str) and client_id.isdigit():
        client_id = int(client_id)
    data.update(
        {
            "id": client_id,
            "name": project["title"],
            "title": project["title"],
            "description": project["description"],
            "category": project["category"],
            "owner": f"email:{owner_uid}",
            "ownerUid": str(owner_uid),
            "ownerName": project["username"],
            "createdAtServer": project.get("published_at") or project.get("created_at"),
            "updatedAt": project.get("updated_at"),
        }
    )
    data.setdefault("createdAt", project.get("created_at"))
    return data


def _resolve_project_id(client_id: str) -> int | None:
    if not client_id or len(client_id) > 128 or "/" in client_id:
        raise ValueError("invalid-id")
    project_id = DATABASE.get_project_id_by_client_id(client_id)
    if project_id is not None:
        return project_id
    if client_id.isdigit():
        project_id = int(client_id)
        if DATABASE.get_project(project_id) is not None:
            return project_id
    return None


class SiteHandler(BaseHTTPRequestHandler):
    server_version = "PrivateSite/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        message = fmt % args
        message = re.sub(
            r"(/api/auth/(?:verify|reset-password))\?[^\s]+",
            r"\1?[redacted]",
            message,
        )
        logging.info("%s - %s", self.client_address[0], message)

    def _send_json(
        self, status: int, value: dict[str, Any], cookie: str | None = None
    ) -> None:
        body = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._send_cors_headers()
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _send_cors_headers(self) -> None:
        origin = self.headers.get("Origin", "").rstrip("/")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")

    def _send_error(self, status: int, code: str) -> None:
        self._send_json(status, {"error": code})

    def _send_file(self, path: Path) -> None:
        body = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_verification_result(self, verified: bool) -> None:
        if verified:
            title = "تم تأكيد البريد الإلكتروني"
            message = "اكتمل تأكيد بريدك. ارجع إلى الموقع وسجّل الدخول."
            status = HTTPStatus.OK
        else:
            title = "تعذر تأكيد البريد الإلكتروني"
            message = "الرابط غير صالح أو انتهت صلاحيته. اطلب رابط تأكيد جديداً من الموقع."
            status = HTTPStatus.BAD_REQUEST
        body = (
            "<!doctype html><html lang=\"ar\" dir=\"rtl\"><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{title}</title><main><h1>{title}</h1><p>{message}</p>"
            "<a href=\"https://bfsgff.github.io/AWRTY/\">العودة إلى TORYAK WR</a>"
            "</main></html>"
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_verification_prompt(self, token: str) -> None:
        body = (
            "<!doctype html><html lang=\"ar\" dir=\"rtl\"><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>تأكيد البريد الإلكتروني</title><main>"
            "<h1>تأكيد البريد الإلكتروني</h1>"
            "<p>اضغط الزر لتأكيد بريدك وإكمال إنشاء الحساب.</p>"
            "<form method=\"post\" action=\"/api/auth/verify\">"
            f"<input type=\"hidden\" name=\"token\" value=\"{html.escape(token, quote=True)}\">"
            "<button type=\"submit\">تأكيد البريد</button></form></main></html>"
        ).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_password_reset_prompt(self, token: str) -> None:
        body = (
            "<!doctype html><html lang=\"ar\" dir=\"rtl\"><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>تعيين كلمة مرور جديدة</title><main>"
            "<h1>تعيين كلمة مرور جديدة</h1>"
            "<p>اختر كلمة مرور من 10 أحرف على الأقل.</p>"
            "<form method=\"post\" action=\"/api/auth/reset-password\">"
            f"<input type=\"hidden\" name=\"token\" value=\"{html.escape(token, quote=True)}\">"
            "<label>كلمة المرور الجديدة "
            "<input type=\"password\" name=\"password\" minlength=\"10\" "
            "maxlength=\"256\" autocomplete=\"new-password\" required></label>"
            "<label>تأكيد كلمة المرور "
            "<input type=\"password\" name=\"confirm\" minlength=\"10\" "
            "maxlength=\"256\" autocomplete=\"new-password\" required></label>"
            "<button type=\"submit\">حفظ كلمة المرور</button>"
            "</form></main></html>"
        ).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_password_reset_result(self, success: bool) -> None:
        if success:
            title = "تم تحديث كلمة المرور"
            message = "اكتملت العملية. ارجع إلى الموقع وسجّل الدخول بكلمة المرور الجديدة."
            status = HTTPStatus.OK
        else:
            title = "تعذر تحديث كلمة المرور"
            message = "الرابط غير صالح أو انتهت صلاحيته. اطلب رابطاً جديداً من الموقع."
            status = HTTPStatus.BAD_REQUEST
        body = (
            "<!doctype html><html lang=\"ar\" dir=\"rtl\"><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{title}</title><main><h1>{title}</h1><p>{message}</p>"
            "<a href=\"https://bfsgff.github.io/AWRTY/\">العودة إلى TORYAK WR</a>"
            "</main></html>"
        ).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_model_asset(self, request_path: str) -> None:
        asset = (ROOT / unquote(request_path).lstrip("/")).resolve()
        try:
            asset.relative_to(MODEL_ROOT)
        except ValueError:
            self._send_error(HTTPStatus.NOT_FOUND, "not-found")
            return
        if not asset.is_file():
            self._send_error(HTTPStatus.NOT_FOUND, "not-found")
            return
        body = asset.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header(
            "Content-Type",
            mimetypes.guess_type(str(asset))[0] or "application/octet-stream",
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=3600")
        self.send_header("X-Content-Type-Options", "nosniff")
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self, maximum: int = MAX_JSON_BYTES) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("invalid-json") from exc
        if length <= 0 or length > maximum:
            raise ValueError("request-too-large" if length > maximum else "invalid-json")
        try:
            value = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("invalid-json") from exc
        if not isinstance(value, dict):
            raise ValueError("invalid-json")
        return value

    def _session_user(self) -> dict[str, Any] | None:
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        morsel = cookie.get(COOKIE_NAME)
        user_id = _verify_session(morsel.value) if morsel else None
        if user_id is None:
            return None
        user = DATABASE.get_user(user_id)
        return user if user and user["is_active"] else None

    def _require_user(self) -> dict[str, Any]:
        user = self._session_user()
        if user is None:
            raise PermissionError("authentication-required")
        return user

    def _check_origin(self) -> None:
        origin = self.headers.get("Origin")
        if not origin:
            return
        parsed = urlsplit(origin)
        expected_host = self.headers.get("Host", "").lower()
        same_origin = (
            parsed.netloc.lower() == expected_host
            and parsed.scheme in {"http", "https"}
        )
        if not same_origin and origin.rstrip("/") not in ALLOWED_ORIGINS:
            raise PermissionError("origin-rejected")

    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin", "").rstrip("/")
        if origin not in ALLOWED_ORIGINS:
            self._send_error(HTTPStatus.FORBIDDEN, "origin-rejected")
            return
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self.send_header(
            "Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS"
        )
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _dispatch_exception(self, error: Exception) -> None:
        if isinstance(error, EmailDeliveryError):
            status = HTTPStatus.SERVICE_UNAVAILABLE
            code = str(error) or "email-delivery-failed"
        elif isinstance(error, FirebaseAuthUnavailable):
            status = HTTPStatus.SERVICE_UNAVAILABLE
            code = str(error) or "firebase-auth-unavailable"
        elif isinstance(error, PermissionError):
            status = HTTPStatus.FORBIDDEN
            code = str(error) or "forbidden"
        elif isinstance(error, LookupError):
            status = HTTPStatus.NOT_FOUND
            code = str(error) or "not-found"
        elif isinstance(error, ValueError):
            code = str(error) or "invalid-input"
            status = HTTPStatus.REQUEST_ENTITY_TOO_LARGE if code == "request-too-large" else HTTPStatus.BAD_REQUEST
        elif isinstance(error, sqlite3.IntegrityError):
            status = HTTPStatus.CONFLICT
            code = "record-conflict"
        else:
            logging.exception("API request failed", exc_info=error)
            status = HTTPStatus.INTERNAL_SERVER_ERROR
            code = "server-error"
        self._send_error(status, code)

    def do_HEAD(self) -> None:
        # Same status and headers as GET, without the body.
        real_wfile = self.wfile
        self.wfile = _HeadersOnlyWriter(real_wfile)
        try:
            self.do_GET()
        finally:
            self.wfile = real_wfile

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            if path in {"/", "/index.html"}:
                if not SITE_HTML.is_file():
                    self._send_error(HTTPStatus.NOT_FOUND, "site-file-not-found")
                    return
                self._send_file(SITE_HTML)
                return
            if path == "/api/auth/verify":
                tokens = parse_qs(parsed.query).get("token", [])
                token = tokens[0] if len(tokens) == 1 else ""
                if token and len(token) <= 128 and re.fullmatch(r"[A-Za-z0-9_-]+", token):
                    self._send_verification_prompt(token)
                else:
                    self._send_verification_result(False)
                return
            if path == "/api/auth/reset-password":
                tokens = parse_qs(parsed.query).get("token", [])
                token = tokens[0] if len(tokens) == 1 else ""
                if token and len(token) <= 128 and re.fullmatch(r"[A-Za-z0-9_-]+", token):
                    self._send_password_reset_prompt(token)
                else:
                    self._send_password_reset_result(False)
                return
            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            if path == "/api/auth/config":
                self._send_json(
                    HTTPStatus.OK,
                    {"firebaseProjectId": FIREBASE_PROJECT_ID},
                )
                return
            if path == "/api/auth/me":
                user = self._session_user()
                if user is None:
                    self._send_error(HTTPStatus.UNAUTHORIZED, "authentication-required")
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "id": user["id"],
                        "email": user["email"],
                        "username": user["username"],
                        "photo": user["profile_photo"] or "",
                    },
                )
                return
            if path == "/api/projects":
                category = parse_qs(parsed.query).get("category", [None])[0]
                projects = DATABASE.list_public_project_records(category)
                self._send_json(
                    HTTPStatus.OK,
                    {"projects": [_project_response(project) for project in projects]},
                )
                return
            if path == "/api/names":
                query = parse_qs(parsed.query).get("q", [""])[0].strip().lower()
                projects = DATABASE.list_public_project_records()
                names = [
                    {
                        "id": _project_response(project)["id"],
                        "name": project["title"],
                        "category": project["category"],
                    }
                    for project in projects
                    if query in project["title"].lower()
                ][:30]
                self._send_json(HTTPStatus.OK, {"names": names})
                return
            if path == "/api/comments":
                query = parse_qs(parsed.query)
                client_id = query.get("project_id", [""])[0]
                project_id = _resolve_project_id(client_id)
                if project_id is None or DATABASE.get_public_project_record(project_id) is None:
                    raise LookupError("project-not-found")
                comments = DATABASE.list_project_comments(project_id)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "comments": [
                            {
                                "id": str(comment["id"]),
                                "gameId": project_id,
                                "name": comment["username"],
                                "owner": f"email:{comment['user_id']}",
                                "text": comment["text"],
                                "image": comment["image"] or "",
                                "createdAt": comment["created_at"],
                                "createdAtServer": comment["created_at"],
                            }
                            for comment in comments
                        ]
                    },
                )
                return
            if path.startswith("/api/projects/"):
                project_id = _resolve_project_id(unquote(path.rsplit("/", 1)[1]))
                if project_id is None:
                    raise LookupError("project-not-found")
                project = DATABASE.get_public_project_record(project_id)
                if project is None:
                    raise LookupError("project-not-found")
                self._send_json(HTTPStatus.OK, {"project": _project_response(project)})
                return
            if path.startswith("/api/stats/"):
                project_id = _resolve_project_id(unquote(path.rsplit("/", 1)[1]))
                if project_id is None:
                    raise LookupError("project-not-found")
                if DATABASE.get_public_project_record(project_id) is None:
                    raise LookupError("project-not-found")
                stats = DATABASE.get_project_stats(project_id)
                if stats is None:
                    raise LookupError("project-not-found")
                self._send_json(HTTPStatus.OK, {"stats": stats})
                return
            if path.startswith("/api/chunks/"):
                _, _, _, key, index_text = path.split("/", 4)
                chunk = DATABASE.get_project_chunk(
                    unquote(key), int(index_text),
                    (self._session_user() or {}).get("id"),
                )
                if chunk is None:
                    raise LookupError("asset-not-found")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(chunk)))
                self.send_header("Cache-Control", "public, max-age=3600")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(chunk)
                return
            if path.startswith("/models/"):
                self._send_model_asset(path)
                return
            self._send_error(HTTPStatus.NOT_FOUND, "not-found")
        except (ValueError, PermissionError, LookupError, sqlite3.IntegrityError) as error:
            self._dispatch_exception(error)
        except Exception as error:
            self._dispatch_exception(error)

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        try:
            self._check_origin()
            if path == "/api/auth/reset-password":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= 2048:
                        raise ValueError("invalid reset form")
                    form = parse_qs(
                        self.rfile.read(length).decode("ascii"),
                        strict_parsing=True,
                    )
                except (UnicodeDecodeError, ValueError):
                    form = {}
                tokens = form.get("token", [])
                passwords = form.get("password", [])
                confirmations = form.get("confirm", [])
                token = tokens[0] if len(tokens) == 1 else ""
                password = passwords[0] if len(passwords) == 1 else ""
                confirmation = confirmations[0] if len(confirmations) == 1 else ""
                valid_token = bool(
                    token
                    and len(token) <= 128
                    and re.fullmatch(r"[A-Za-z0-9_-]+", token)
                )
                if (
                    not valid_token
                    or not 10 <= len(password) <= 256
                    or password != confirmation
                ):
                    self._send_password_reset_result(False)
                    return
                reset = DATABASE.complete_password_reset(
                    _hash_verification_token(token),
                    _hash_password(password),
                )
                self._send_password_reset_result(reset)
                return
            if path == "/api/auth/verify":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if not 0 < length <= 512:
                        raise ValueError("invalid verification form")
                    form = parse_qs(
                        self.rfile.read(length).decode("ascii"),
                        strict_parsing=True,
                    )
                except (UnicodeDecodeError, ValueError):
                    form = {}
                tokens = form.get("token", [])
                token = tokens[0] if len(tokens) == 1 else ""
                verified = bool(
                    token
                    and len(token) <= 128
                    and re.fullmatch(r"[A-Za-z0-9_-]+", token)
                    and DATABASE.verify_email(_hash_verification_token(token))
                )
                self._send_verification_result(verified)
                return
            if path == "/api/auth/register":
                body = self._read_json()
                email = body.get("email")
                password = body.get("password")
                if not isinstance(email, str) or not re.fullmatch(
                    r"[^\s@]+@[^\s@]+\.[^\s@]+", email.strip()
                ):
                    raise ValueError("invalid-email")
                email = email.strip().lower()
                if not isinstance(password, str) or not 10 <= len(password) <= 256:
                    raise ValueError("weak-password")
                smtp_config = _smtp_settings()
                username_base = re.sub(r"[^a-zA-Z0-9_-]", "", email.split("@")[0])[:20]
                username = (username_base or "member") + "-" + secrets.token_hex(3)
                token = secrets.token_urlsafe(32)
                DATABASE.create_pending_user(
                    username,
                    email,
                    _hash_password(password),
                    _hash_verification_token(token),
                    int(time.time()) + EMAIL_VERIFICATION_SECONDS,
                )
                _send_verification_email(email, username, token, smtp_config)
                self._send_json(
                    HTTPStatus.ACCEPTED,
                    {"verification_required": True},
                )
                return
            if path == "/api/auth/request-password-reset":
                body = self._read_json()
                email = body.get("email")
                if not isinstance(email, str) or not re.fullmatch(
                    r"[^\s@]+@[^\s@]+\.[^\s@]+", email.strip()
                ):
                    raise ValueError("invalid-email")
                email = email.strip().lower()
                smtp_config = _smtp_settings()
                code = f"{secrets.randbelow(10 ** PASSWORD_RESET_CODE_DIGITS):0{PASSWORD_RESET_CODE_DIGITS}d}"
                user = DATABASE.refresh_password_reset(
                    email,
                    _hash_password_reset_code(email, code),
                    int(time.time()) + PASSWORD_RESET_SECONDS,
                )
                if user is not None:
                    _send_password_reset_email(
                        user["email"], user["username"], code, smtp_config
                    )
                self._send_json(HTTPStatus.ACCEPTED, {"ok": True})
                return
            if path == "/api/auth/complete-password-reset":
                body = self._read_json()
                email = body.get("email")
                code = body.get("code")
                password = body.get("password")
                confirmation = body.get("confirm")
                if not isinstance(email, str) or not re.fullmatch(
                    r"[^\s@]+@[^\s@]+\.[^\s@]+", email.strip()
                ):
                    raise ValueError("invalid-email")
                if (
                    not isinstance(code, str)
                    or not re.fullmatch(
                        rf"\d{{{PASSWORD_RESET_CODE_DIGITS}}}", code
                    )
                ):
                    raise ValueError("invalid-reset-code")
                if not isinstance(password, str) or not 10 <= len(password) <= 256:
                    raise ValueError("weak-password")
                if password != confirmation:
                    raise ValueError("password-mismatch")
                email = email.strip().lower()
                reset = DATABASE.complete_password_reset_code(
                    email,
                    _hash_password_reset_code(email, code),
                    _hash_password(password),
                )
                if not reset:
                    raise ValueError("invalid-reset-code")
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            if path == "/api/auth/resend-verification":
                body = self._read_json()
                email = body.get("email")
                if not isinstance(email, str) or not re.fullmatch(
                    r"[^\s@]+@[^\s@]+\.[^\s@]+", email.strip()
                ):
                    raise ValueError("invalid-email")
                smtp_config = _smtp_settings()
                token = secrets.token_urlsafe(32)
                user = DATABASE.refresh_pending_verification(
                    email,
                    _hash_verification_token(token),
                    int(time.time()) + EMAIL_VERIFICATION_SECONDS,
                )
                if user is not None:
                    _send_verification_email(
                        user["email"], user["username"], token, smtp_config
                    )
                self._send_json(HTTPStatus.ACCEPTED, {"ok": True})
                return
            if path == "/api/auth/login":
                body = self._read_json()
                email = body.get("email")
                password = body.get("password")
                if not isinstance(email, str) or not isinstance(password, str):
                    raise ValueError("invalid-input")
                user = DATABASE.get_user_by_email(email)
                if not user or not _verify_password(password, user["password_hash"]):
                    self._send_error(HTTPStatus.UNAUTHORIZED, "invalid-credentials")
                    return
                if not user["is_active"]:
                    self._send_error(HTTPStatus.FORBIDDEN, "email-not-verified")
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "id": user["id"],
                        "email": user["email"],
                        "username": user["username"],
                        "photo": user["profile_photo"] or "",
                    },
                    self._session_cookie(user["id"]),
                )
                return
            if path == "/api/auth/firebase":
                body = self._read_json()
                credential = body.get("credential")
                if not FIREBASE_PROJECT_ID:
                    raise FirebaseAuthUnavailable("firebase-auth-not-configured")
                if (
                    not isinstance(credential, str)
                    or not credential
                    or len(credential) > 10000
                ):
                    self._send_error(
                        HTTPStatus.UNAUTHORIZED, "invalid-firebase-credential"
                    )
                    return
                identity = _verify_firebase_id_token(
                    credential, FIREBASE_PROJECT_ID
                )
                if identity is None:
                    self._send_error(
                        HTTPStatus.UNAUTHORIZED, "invalid-firebase-credential"
                    )
                    return
                email = identity["email"].strip().lower()
                firebase_uid = identity["sub"]
                if (
                    not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)
                    or len(firebase_uid) > 128
                ):
                    self._send_error(
                        HTTPStatus.UNAUTHORIZED, "invalid-firebase-credential"
                    )
                    return
                username_base = re.sub(
                    r"[^a-zA-Z0-9_-]", "", email.split("@")[0]
                )[:20]
                username = (
                    (username_base or "firebase-user") + "-" + secrets.token_hex(3)
                )
                photo = identity.get("picture")
                if (
                    not isinstance(photo, str)
                    or not photo.startswith("https://")
                    or len(photo) > 60000
                ):
                    photo = None
                user = DATABASE.get_or_create_firebase_user(
                    firebase_uid,
                    username,
                    email,
                    _hash_password(secrets.token_urlsafe(32)),
                    photo,
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "id": user["id"],
                        "email": user["email"],
                        "username": user["username"],
                        "photo": user["profile_photo"] or "",
                    },
                    self._session_cookie(user["id"]),
                )
                return
            if path == "/api/auth/logout":
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True},
                    f"{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict",
                )
                return
            if path == "/api/projects":
                user = self._require_user()
                body = self._read_json()
                category = body.get("category")
                if category not in ALLOWED_CATEGORIES:
                    raise ValueError("invalid-category")
                supplied = body.get("data")
                if not isinstance(supplied, dict):
                    raise ValueError("invalid-input")
                client_id_value = body.get("id")
                if isinstance(client_id_value, bool) or client_id_value is None:
                    client_id = secrets.token_urlsafe(18)
                elif isinstance(client_id_value, (str, int)):
                    client_id = str(client_id_value)
                else:
                    raise ValueError("invalid-id")
                if not client_id or len(client_id) > 128 or "/" in client_id:
                    raise ValueError("invalid-id")
                title = supplied.get("title") if category == "artIdeas" else supplied.get("name")
                description = supplied.get("description")
                payload = dict(supplied)
                payload.update(
                    {
                        "name": title,
                        "title": title,
                        "description": description,
                        "category": category,
                        "owner": f"email:{user['id']}",
                        "ownerUid": str(user["id"]),
                        "ownerName": user["username"],
                    }
                )
                project_id = _resolve_project_id(client_id)
                asset_specs = _asset_specs(payload)
                project_id = DATABASE.save_published_project(
                    user["id"],
                    title,
                    description,
                    category,
                    json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                    asset_specs,
                    project_id,
                    body.get("website_url"),
                    body.get("repository_url"),
                    client_id,
                )
                project = DATABASE.get_public_project_record(project_id)
                self._send_json(
                    HTTPStatus.OK,
                    {"id": project_id, "data": _project_response(project)},
                )
                return
            if path == "/api/comments":
                user = self._require_user()
                body = self._read_json()
                client_id = body.get("project_id")
                if isinstance(client_id, int) and not isinstance(client_id, bool):
                    client_id = str(client_id)
                if not isinstance(client_id, str):
                    raise ValueError("invalid-id")
                project_id = _resolve_project_id(client_id)
                if project_id is None:
                    raise LookupError("project-not-found")
                project = DATABASE.get_public_project_record(project_id)
                if project is None:
                    raise LookupError("project-not-found")
                image = body.get("image") or None
                comment_id = DATABASE.add_comment(
                    project_id, user["id"], body.get("text"), image
                )
                self._send_json(HTTPStatus.CREATED, {"id": comment_id})
                return
            if path == "/api/chunks":
                user = self._require_user()
                body = self._read_json(MAX_CHUNK_BYTES + 2048)
                key, index, encoded = body.get("key"), body.get("index"), body.get("data")
                if not isinstance(encoded, str):
                    raise ValueError("invalid asset chunk")
                try:
                    data = base64.b64decode(encoded, validate=True)
                except (ValueError, TypeError) as error:
                    raise ValueError("invalid asset chunk") from error
                DATABASE.upload_project_chunk(user["id"], key, index, data)
                self._send_json(HTTPStatus.CREATED, {"ok": True})
                return
            if path.startswith("/api/stats/"):
                user = self._require_user()
                project_id = _resolve_project_id(unquote(path.rsplit("/", 1)[1]))
                if project_id is None:
                    raise LookupError("project-not-found")
                body = self._read_json()
                DATABASE.save_project_stat(
                    project_id,
                    user["id"],
                    body.get("rating"),
                    bool(body.get("view")),
                )
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            self._send_error(HTTPStatus.NOT_FOUND, "not-found")
        except (ValueError, PermissionError, LookupError, sqlite3.IntegrityError) as error:
            self._dispatch_exception(error)
        except Exception as error:
            self._dispatch_exception(error)

    def do_DELETE(self) -> None:
        path = urlsplit(self.path).path
        try:
            self._check_origin()
            user = self._require_user()
            if path.startswith("/api/projects/"):
                project_id = _resolve_project_id(unquote(path.rsplit("/", 1)[1]))
                if project_id is None:
                    raise LookupError("project-not-found")
                DATABASE.delete_project(project_id, user["id"])
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            if path.startswith("/api/chunks/"):
                key = unquote(path.rsplit("/", 1)[1])
                deleted = DATABASE.delete_project_chunks(user["id"], key)
                self._send_json(HTTPStatus.OK, {"deleted": deleted})
                return
            self._send_error(HTTPStatus.NOT_FOUND, "not-found")
        except (ValueError, PermissionError, LookupError, sqlite3.IntegrityError) as error:
            self._dispatch_exception(error)
        except Exception as error:
            self._dispatch_exception(error)

    def do_PATCH(self) -> None:
        path = urlsplit(self.path).path
        try:
            self._check_origin()
            if path != "/api/auth/profile":
                self._send_error(HTTPStatus.NOT_FOUND, "not-found")
                return
            user = self._require_user()
            body = self._read_json()
            profile = DATABASE.update_user_profile(
                user["id"], body.get("username"), body.get("photo") or None
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "id": profile["id"],
                    "email": profile["email"],
                    "username": profile["username"],
                    "photo": profile["profile_photo"] or "",
                },
            )
        except (ValueError, PermissionError, LookupError, sqlite3.IntegrityError) as error:
            self._dispatch_exception(error)
        except Exception as error:
            self._dispatch_exception(error)

    def _session_cookie(self, user_id: int) -> str:
        cross_site = bool(
            os.environ.get("RAILWAY_ENVIRONMENT_NAME")
            or os.environ.get("RAILWAY_ENVIRONMENT")
        )
        same_site = "None" if cross_site else "Strict"
        secure = (
            "; Secure"
            if os.environ.get("TG_COOKIE_SECURE") == "1"
            or cross_site
            else ""
        )
        return (
            f"{COOKIE_NAME}={_make_session(user_id)}; Path=/; "
            f"Max-Age={SESSION_SECONDS}; HttpOnly; SameSite={same_site}{secure}"
        )


def main() -> None:
    if not SITE_HTML.is_file():
        raise FileNotFoundError(
            f"Site HTML was not found at {SITE_HTML}. "
            "Set TG_SITE_HTML_PATH to the page file."
        )
    server = ThreadingHTTPServer((HOST, PORT), SiteHandler)
    logging.info("Serving %s and SQLite API on %s:%s", SITE_HTML, HOST, PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info("Server stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
