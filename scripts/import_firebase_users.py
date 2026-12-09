from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import sqlite3
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from database import Database


_PASSWORD_ITERATIONS = 310_000
_EMAIL_PATTERN = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")


def _database_path(root: Path) -> Path:
    configured = os.environ.get("TG_DATABASE_PATH")
    volume = os.environ.get("RAILWAY_VOLUME_MOUNT_PATH")
    is_railway = bool(
        os.environ.get("RAILWAY_ENVIRONMENT_NAME")
        or os.environ.get("RAILWAY_ENVIRONMENT")
    )
    if is_railway and not volume:
        raise RuntimeError("Attach a Railway Volume before importing accounts.")
    if configured:
        path = Path(configured)
        if is_railway:
            try:
                path.resolve().relative_to(Path(volume).resolve())
            except ValueError as error:
                raise RuntimeError(
                    "TG_DATABASE_PATH must be inside the attached Railway Volume."
                ) from error
        return path
    if volume:
        return Path(volume) / "site_private.db"
    return root / "site_private.db"


def _extract_users(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        users = payload
    elif isinstance(payload, dict) and isinstance(payload.get("users"), list):
        users = payload["users"]
    else:
        raise ValueError("Expected a Firebase Auth JSON export containing a users list.")
    if any(not isinstance(user, dict) for user in users):
        raise ValueError("Firebase Auth export contains an invalid user record.")
    return users


def _unused_password_hash() -> str:
    salt = secrets.token_bytes(16)
    password = secrets.token_bytes(48)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password, salt, _PASSWORD_ITERATIONS
    )
    return "$".join(
        (
            "pbkdf2_sha256",
            str(_PASSWORD_ITERATIONS),
            base64.urlsafe_b64encode(salt).decode("ascii"),
            base64.urlsafe_b64encode(digest).decode("ascii"),
        )
    )


def _username_base(user: dict[str, Any], email: str) -> str:
    display_name = user.get("displayName")
    candidate = display_name if isinstance(display_name, str) else email.split("@", 1)[0]
    normalized = unicodedata.normalize("NFKC", candidate).strip()
    normalized = re.sub(r"[^\w-]", "", normalized, flags=re.UNICODE)[:20]
    return normalized or "member"


def _profile_photo(user: dict[str, Any]) -> str | None:
    photo = user.get("photoUrl") or user.get("photoURL")
    if not isinstance(photo, str) or len(photo) > 60000:
        return None
    parsed = urlsplit(photo)
    return photo if parsed.scheme == "https" and parsed.netloc else None


def import_users(users: list[dict[str, Any]], database: Database) -> tuple[int, int]:
    imported = 0
    skipped = 0
    seen_emails: set[str] = set()

    for user in users:
        email = user.get("email")
        if (
            user.get("disabled") is True
            or not isinstance(email, str)
            or not _EMAIL_PATTERN.fullmatch(email.strip())
        ):
            skipped += 1
            continue
        email = email.strip().lower()
        if email in seen_emails or database.get_user_by_email(email):
            skipped += 1
            continue
        seen_emails.add(email)

        base = _username_base(user, email)
        stable_id = user.get("localId") or email
        suffix = hashlib.sha256(str(stable_id).encode("utf-8")).hexdigest()[:8]
        username = f"{base[:21]}-{suffix}"
        collision = 0
        while True:
            try:
                database.create_imported_user(
                    username,
                    email,
                    _unused_password_hash(),
                    _profile_photo(user),
                )
                imported += 1
                break
            except sqlite3.IntegrityError:
                if database.get_user_by_email(email):
                    skipped += 1
                    break
                collision += 1
                if collision > 100:
                    raise RuntimeError("Unable to create a unique imported username.")
                username = f"{base[:18]}-{suffix}-{collision}"

    return imported, skipped


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Import Firebase Auth account profiles into SQLite. Password hashes "
            "from the export are ignored; imported users must request a password reset."
        )
    )
    parser.add_argument("export_file", type=Path, help="Local Firebase Auth JSON export")
    parser.add_argument(
        "--database",
        type=Path,
        help="SQLite database path (defaults to the same path used by server.py)",
    )
    args = parser.parse_args()

    try:
        with args.export_file.open("r", encoding="utf-8") as file:
            users = _extract_users(json.load(file))
        db_path = args.database or _database_path(Path(__file__).resolve().parents[1])
        database = Database(db_path)
        imported, skipped = import_users(users, database)
    except (OSError, json.JSONDecodeError, ValueError, RuntimeError) as error:
        parser.error(str(error))

    print(f"Imported accounts: {imported}")
    print(f"Skipped records: {skipped}")
    print("Imported accounts remain locked until their owners set a new password.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
