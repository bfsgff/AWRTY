from contextlib import closing, contextmanager
import hmac
from pathlib import Path
import sqlite3
import time
import unicodedata
from typing import Any, Iterator


_SCHEMA_VERSION = 9
_V8_SCHEMA_VERSION = 8
_V7_SCHEMA_VERSION = 7
_V6_SCHEMA_VERSION = 6
_V5_SCHEMA_VERSION = 5
_PREVIOUS_SCHEMA_VERSION = 3
_ALLOWED_CATEGORIES = frozenset({"models", "games", "artIdeas"})

_USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE
        CHECK (length(trim(username, char(9, 10, 11, 12, 13, 32))) BETWEEN 1 AND 30),
    email TEXT NOT NULL UNIQUE
        CHECK (length(trim(email, char(9, 10, 11, 12, 13, 32))) BETWEEN 3 AND 254),
    password_hash TEXT NOT NULL
        CHECK (length(trim(password_hash, char(9, 10, 11, 12, 13, 32))) BETWEEN 1 AND 1024),
    profile_photo TEXT CHECK (profile_photo IS NULL OR length(profile_photo) <= 60000),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""

_PROJECTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    title TEXT NOT NULL
        CHECK (length(trim(title, char(9, 10, 11, 12, 13, 32))) BETWEEN 1 AND 90),
    description TEXT NOT NULL
        CHECK (length(trim(description, char(9, 10, 11, 12, 13, 32))) BETWEEN 1 AND 800),
    category TEXT NOT NULL
        CHECK (category IN ('models', 'games', 'artIdeas')),
    website_url TEXT,
    repository_url TEXT,
    visibility TEXT NOT NULL DEFAULT 'public'
        CHECK (visibility IN ('public', 'private')),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'published')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    published_at TEXT
);
"""

_COMMENTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    text TEXT NOT NULL
        CHECK (length(trim(text, char(9, 10, 11, 12, 13, 32))) BETWEEN 1 AND 500),
    image TEXT CHECK (image IS NULL OR length(image) <= 900000),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""

_EMAIL_VERIFICATIONS_SCHEMA = """
CREATE TABLE IF NOT EXISTS email_verifications (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
"""

_PASSWORD_RESETS_SCHEMA = """
CREATE TABLE IF NOT EXISTS password_resets (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5)
);
"""


class Database:
    """SQLite storage for users, categorized projects, and project comments."""

    def __init__(self, db_path: str | Path = "site.db") -> None:
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=10)) as connection:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA journal_mode=WAL")
            self._initialize(connection)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize(self, connection: sqlite3.Connection) -> None:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        if version == _SCHEMA_VERSION:
            return
        if version == _V8_SCHEMA_VERSION:
            self._migrate_v9_schema(connection)
            return
        if version == _V7_SCHEMA_VERSION:
            self._migrate_v8_schema(connection)
            self._migrate_v9_schema(connection)
            return
        if version == _V6_SCHEMA_VERSION:
            self._migrate_v7_schema(connection)
            self._migrate_v8_schema(connection)
            self._migrate_v9_schema(connection)
            return
        if version == _V5_SCHEMA_VERSION:
            self._migrate_v6_schema(connection)
            self._migrate_v7_schema(connection)
            self._migrate_v8_schema(connection)
            self._migrate_v9_schema(connection)
            return
        if version == 4:
            self._migrate_v5_schema(connection)
            self._migrate_v6_schema(connection)
            self._migrate_v7_schema(connection)
            self._migrate_v8_schema(connection)
            self._migrate_v9_schema(connection)
            return
        if version == 3:
            self._migrate_v3_schema(connection)
            self._migrate_v6_schema(connection)
            self._migrate_v7_schema(connection)
            self._migrate_v8_schema(connection)
            self._migrate_v9_schema(connection)
            return
        if version == 2:
            self._migrate_v2_schema(connection)
            self._migrate_v3_schema(connection)
            self._migrate_v6_schema(connection)
            self._migrate_v7_schema(connection)
            self._migrate_v8_schema(connection)
            self._migrate_v9_schema(connection)
            return
        if version == 0 and not ({"users", "projects"} & tables):
            connection.executescript(_USERS_SCHEMA + _PROJECTS_SCHEMA + _COMMENTS_SCHEMA)
            self._create_v4_tables(connection)
            self._create_v6_tables(connection)
            self._create_v7_tables(connection)
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_projects_user_updated "
                "ON projects(user_id, updated_at DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_projects_public "
                "ON projects(status, visibility, category, published_at DESC)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_comments_project_created "
                "ON comments(project_id, created_at DESC)"
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS firebase_identities (
                    firebase_uid TEXT PRIMARY KEY
                        CHECK (length(trim(firebase_uid)) BETWEEN 1 AND 128),
                    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
            return
        if version != 0 or not {"users", "projects"}.issubset(tables):
            raise RuntimeError(f"Unsupported database schema version: {version}")
        self._migrate_legacy_schema(connection)
        self._migrate_v3_schema(connection)
        self._migrate_v6_schema(connection)
        self._migrate_v7_schema(connection)
        self._migrate_v8_schema(connection)
        self._migrate_v9_schema(connection)

    @staticmethod
    def _create_v4_tables(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS project_payloads (
                project_id INTEGER PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
                client_id TEXT UNIQUE,
                name_key TEXT,
                payload_json TEXT NOT NULL CHECK (length(payload_json) <= 2000000)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS project_chunks (
                chunk_key TEXT NOT NULL CHECK (length(chunk_key) BETWEEN 1 AND 128),
                chunk_index INTEGER NOT NULL CHECK (chunk_index BETWEEN 0 AND 63),
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                data BLOB NOT NULL CHECK (length(data) <= 900000),
                PRIMARY KEY (chunk_key, chunk_index)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS project_asset_refs (
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                chunk_key TEXT NOT NULL,
                chunk_count INTEGER NOT NULL CHECK (chunk_count BETWEEN 1 AND 64),
                PRIMARY KEY (project_id, chunk_key)
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS project_stats (
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                rating INTEGER CHECK (rating IS NULL OR rating BETWEEN 1 AND 5),
                viewed INTEGER NOT NULL DEFAULT 0 CHECK (viewed IN (0, 1)),
                PRIMARY KEY (project_id, user_id)
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_project_chunks_user "
            "ON project_chunks(user_id, chunk_key)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_project_payload_name "
            "ON project_payloads(name_key) WHERE name_key IS NOT NULL"
        )

    @staticmethod
    def _create_v6_tables(connection: sqlite3.Connection) -> None:
        connection.execute(_EMAIL_VERIFICATIONS_SCHEMA)
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_email_verifications_expiry "
            "ON email_verifications(expires_at)"
        )

    @staticmethod
    def _create_v7_tables(connection: sqlite3.Connection) -> None:
        connection.execute(_PASSWORD_RESETS_SCHEMA)
        connection.execute(
            "CREATE INDEX IF NOT EXISTS idx_password_resets_expiry "
            "ON password_resets(expires_at)"
        )

    def _migrate_v7_schema(self, connection: sqlite3.Connection) -> None:
        backup_path = self.path.with_name(
            f"{self.path.name}.pre-v7-{time.time_ns()}.bak"
        )
        with closing(sqlite3.connect(backup_path)) as backup:
            connection.backup(backup)

        try:
            connection.execute("BEGIN IMMEDIATE")
            self._create_v7_tables(connection)
            connection.execute(f"PRAGMA user_version={_V7_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    def _migrate_v8_schema(self, connection: sqlite3.Connection) -> None:
        backup_path = self.path.with_name(
            f"{self.path.name}.pre-v8-{time.time_ns()}.bak"
        )
        with closing(sqlite3.connect(backup_path)) as backup:
            connection.backup(backup)

        try:
            connection.execute("BEGIN IMMEDIATE")
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(password_resets)")
            }
            if "attempts" not in columns:
                connection.execute(
                    "ALTER TABLE password_resets ADD COLUMN attempts INTEGER "
                    "NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5)"
                )
            connection.execute(f"PRAGMA user_version={_V8_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    def _migrate_v9_schema(self, connection: sqlite3.Connection) -> None:
        backup_path = self.path.with_name(
            f"{self.path.name}.pre-v9-{time.time_ns()}.bak"
        )
        with closing(sqlite3.connect(backup_path)) as backup:
            connection.backup(backup)

        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS firebase_identities (
                    firebase_uid TEXT PRIMARY KEY
                        CHECK (length(trim(firebase_uid)) BETWEEN 1 AND 128),
                    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    def _migrate_v3_schema(self, connection: sqlite3.Connection) -> None:
        backup_path = self.path.with_name(
            f"{self.path.name}.pre-v{_V5_SCHEMA_VERSION}-{time.time_ns()}.bak"
        )
        with closing(sqlite3.connect(backup_path)) as backup:
            connection.backup(backup)

        try:
            connection.execute("BEGIN IMMEDIATE")
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(comments)")
            }
            if "image" not in columns:
                connection.execute(
                    "ALTER TABLE comments ADD COLUMN image TEXT "
                    "CHECK (image IS NULL OR length(image) <= 900000)"
                )
            user_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(users)")
            }
            if "profile_photo" not in user_columns:
                connection.execute(
                    "ALTER TABLE users ADD COLUMN profile_photo TEXT "
                    "CHECK (profile_photo IS NULL OR length(profile_photo) <= 60000)"
                )
            payload_columns = {
                row[1]
                for row in connection.execute("PRAGMA table_info(project_payloads)")
            }
            if "name_key" not in payload_columns and "project_payloads" in {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }:
                connection.execute("ALTER TABLE project_payloads ADD COLUMN name_key TEXT")
            self._create_v4_tables(connection)
            connection.execute(f"PRAGMA user_version={_V5_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    def _migrate_v6_schema(self, connection: sqlite3.Connection) -> None:
        backup_path = self.path.with_name(
            f"{self.path.name}.pre-v6-{time.time_ns()}.bak"
        )
        with closing(sqlite3.connect(backup_path)) as backup:
            connection.backup(backup)

        try:
            connection.execute("BEGIN IMMEDIATE")
            self._create_v6_tables(connection)
            connection.execute("PRAGMA user_version=6")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    def _migrate_v5_schema(self, connection: sqlite3.Connection) -> None:
        backup_path = self.path.with_name(
            f"{self.path.name}.pre-v5-{time.time_ns()}.bak"
        )
        with closing(sqlite3.connect(backup_path)) as backup:
            connection.backup(backup)

        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DROP INDEX IF EXISTS idx_project_payload_name")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_project_payload_name "
                "ON project_payloads(name_key) WHERE name_key IS NOT NULL"
            )
            connection.execute("PRAGMA user_version=5")
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    def _migrate_v2_schema(self, connection: sqlite3.Connection) -> None:
        backup_path = self.path.with_name(
            f"{self.path.name}.pre-v{_PREVIOUS_SCHEMA_VERSION}-{time.time_ns()}.bak"
        )
        with closing(sqlite3.connect(backup_path)) as backup:
            connection.backup(backup)

        invalid_comments = connection.execute(
            """
            SELECT COUNT(*)
            FROM comments
            WHERE text IS NULL
               OR length(trim(text, char(9, 10, 11, 12, 13, 32))) NOT BETWEEN 1 AND 500
            """
        ).fetchone()[0]
        if invalid_comments:
            raise RuntimeError(
                f"Database migration stopped: {invalid_comments} comment(s) exceed "
                f"the 500-character limit or are blank. Backup: {backup_path}"
            )

        connection.execute("PRAGMA foreign_keys=OFF")
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("ALTER TABLE projects ADD COLUMN published_at TEXT")
            connection.execute(
                """
                UPDATE projects
                SET published_at = created_at
                WHERE status = 'published'
                """
            )
            connection.execute(
                """
                CREATE TABLE comments_v3 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
                    text TEXT NOT NULL
                        CHECK (length(trim(text, char(9, 10, 11, 12, 13, 32))) BETWEEN 1 AND 500),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.execute(
                """
                INSERT INTO comments_v3 (id, project_id, user_id, text, created_at)
                SELECT id, project_id, user_id, text, created_at FROM comments
                """
            )
            connection.execute("DROP TABLE comments")
            connection.execute("ALTER TABLE comments_v3 RENAME TO comments")
            connection.execute("DROP INDEX IF EXISTS idx_projects_public")
            connection.execute(
                "CREATE INDEX idx_projects_public "
                "ON projects(status, visibility, category, published_at DESC)"
            )
            connection.execute(
                "CREATE INDEX idx_comments_project_created "
                "ON comments(project_id, created_at DESC)"
            )
            connection.execute(f"PRAGMA user_version={_PREVIOUS_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.execute("PRAGMA foreign_keys=ON")

        violations = connection.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise RuntimeError(
                f"Database migration created foreign-key violations. Backup: {backup_path}"
            )

    def _migrate_legacy_schema(self, connection: sqlite3.Connection) -> None:
        backup_path = self.path.with_name(
            f"{self.path.name}.pre-v{_PREVIOUS_SCHEMA_VERSION}-{time.time_ns()}.bak"
        )
        with closing(sqlite3.connect(backup_path)) as backup:
            connection.backup(backup)

        invalid = connection.execute(
            """
            SELECT COUNT(*)
            FROM projects
            WHERE title IS NULL
               OR length(trim(title, char(9, 10, 11, 12, 13, 32))) NOT BETWEEN 1 AND 90
               OR description IS NULL
               OR length(trim(description, char(9, 10, 11, 12, 13, 32))) NOT BETWEEN 1 AND 800
               OR category IS NULL
               OR category NOT IN ('models', 'games', 'artIdeas')
               OR (status = 'published' AND created_at IS NULL)
            """
        ).fetchone()[0]
        if invalid:
            raise RuntimeError(
                f"Database migration stopped: {invalid} project(s) need a valid "
                f"category, title, or description. Backup: {backup_path}"
            )

        connection.execute("PRAGMA foreign_keys=OFF")
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                CREATE TABLE projects_v2 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
                    title TEXT NOT NULL
                        CHECK (length(trim(title, char(9, 10, 11, 12, 13, 32))) BETWEEN 1 AND 90),
                    description TEXT NOT NULL
                        CHECK (length(trim(description, char(9, 10, 11, 12, 13, 32))) BETWEEN 1 AND 800),
                    category TEXT NOT NULL
                        CHECK (category IN ('models', 'games', 'artIdeas')),
                    website_url TEXT,
                    repository_url TEXT,
                    visibility TEXT NOT NULL DEFAULT 'public'
                        CHECK (visibility IN ('public', 'private')),
                    status TEXT NOT NULL DEFAULT 'draft'
                        CHECK (status IN ('draft', 'published')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    published_at TEXT
                )
                """
            )
            connection.execute(
                """
                INSERT INTO projects_v2 (
                    id, user_id, title, description, category, website_url,
                    repository_url, visibility, status, created_at, updated_at,
                    published_at
                )
                SELECT id, user_id, title, description, category, website_url,
                       repository_url, visibility, status, created_at, updated_at,
                       CASE WHEN status = 'published' THEN created_at ELSE NULL END
                FROM projects
                """
            )
            connection.execute("DROP TABLE projects")
            connection.execute("ALTER TABLE projects_v2 RENAME TO projects")
            connection.execute(_COMMENTS_SCHEMA)
            connection.execute(
                "CREATE INDEX idx_projects_user_updated "
                "ON projects(user_id, updated_at DESC)"
            )
            connection.execute(
                "CREATE INDEX idx_projects_public "
                "ON projects(status, visibility, category, published_at DESC)"
            )
            connection.execute(
                "CREATE INDEX idx_comments_project_created "
                "ON comments(project_id, created_at DESC)"
            )
            connection.execute(f"PRAGMA user_version={_PREVIOUS_SCHEMA_VERSION}")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.execute("PRAGMA foreign_keys=ON")

    @staticmethod
    def _validate_id(value: int, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{field} must be a positive integer")
        return value

    @staticmethod
    def _validate_text(value: str, field: str, maximum: int) -> str:
        if not isinstance(value, str):
            raise ValueError(f"{field} must be text")
        value = value.strip()
        if not value:
            raise ValueError(f"{field} is required")
        if len(value) > maximum:
            raise ValueError(f"{field} must be at most {maximum} characters")
        return value

    @staticmethod
    def _validate_category(category: str | None) -> str:
        if not isinstance(category, str) or category not in _ALLOWED_CATEGORIES:
            raise ValueError("category must be one of: models, games, artIdeas")
        return category

    @staticmethod
    def _normalize_project_name(value: str) -> str:
        normalized = unicodedata.normalize("NFKC", value).lower()
        normalized = normalized.translate(
            str.maketrans(
                {
                    "أ": "ا",
                    "إ": "ا",
                    "آ": "ا",
                    "ٱ": "ا",
                    "ى": "ي",
                    "ة": "ه",
                }
            )
        )
        return "".join(
            char
            for char in normalized
            if char not in "\u064b\u064c\u064d\u064e\u064f\u0650\u0651\u0652\u0653\u0654\u0655\u0656\u0657\u0658\u0659\u065a\u065b\u065c\u065d\u065e\u065f\u0670\u0640"
            and char.isalnum()
        )

    def create_user(self, username: str, email: str, password_hash: str) -> int:
        username = self._validate_text(username, "username", 30)
        email = self._validate_text(email, "email", 254).lower()
        password_hash = self._validate_text(password_hash, "password_hash", 1024)
        if len(email) < 3:
            raise ValueError("email is too short")

        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO users (username, email, password_hash)
                VALUES (?, ?, ?)
                """,
                (username, email, password_hash),
            )
            return int(cursor.lastrowid)

    def get_or_create_firebase_user(
        self,
        firebase_uid: str,
        username: str,
        email: str,
        password_hash: str,
        profile_photo: str | None,
    ) -> dict[str, Any]:
        firebase_uid = self._validate_text(firebase_uid, "firebase_uid", 128)
        username = self._validate_text(username, "username", 30)
        email = self._validate_text(email, "email", 254).lower()
        password_hash = self._validate_text(password_hash, "password_hash", 1024)
        if profile_photo is not None and (
            not isinstance(profile_photo, str) or len(profile_photo) > 60000
        ):
            raise ValueError("profile photo is too large")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            identity = connection.execute(
                "SELECT user_id FROM firebase_identities WHERE firebase_uid = ?",
                (firebase_uid,),
            ).fetchone()
            if identity is not None:
                user_id = identity["user_id"]
                connection.execute(
                    """
                    UPDATE users
                    SET email = ?, is_active = 1,
                        profile_photo = COALESCE(?, profile_photo)
                    WHERE id = ?
                    """,
                    (email, profile_photo, user_id),
                )
            else:
                existing_user = connection.execute(
                    "SELECT id FROM users WHERE email = ?", (email,)
                ).fetchone()
                if existing_user is None:
                    cursor = connection.execute(
                        """
                        INSERT INTO users
                            (username, email, password_hash, profile_photo, is_active)
                        VALUES (?, ?, ?, ?, 1)
                        """,
                        (username, email, password_hash, profile_photo),
                    )
                    user_id = cursor.lastrowid
                else:
                    user_id = existing_user["id"]
                    connection.execute(
                        """
                        UPDATE users
                        SET is_active = 1,
                            profile_photo = COALESCE(?, profile_photo)
                        WHERE id = ?
                        """,
                        (profile_photo, user_id),
                    )
                connection.execute(
                    "INSERT INTO firebase_identities (firebase_uid, user_id) VALUES (?, ?)",
                    (firebase_uid, user_id),
                )

            return dict(
                connection.execute(
                    """
                    SELECT id, username, email, profile_photo, is_active
                    FROM users WHERE id = ?
                    """,
                    (user_id,),
                ).fetchone()
            )

    def create_imported_user(
        self,
        username: str,
        email: str,
        password_hash: str,
        profile_photo: str | None = None,
    ) -> int:
        username = self._validate_text(username, "username", 30)
        email = self._validate_text(email, "email", 254).lower()
        password_hash = self._validate_text(password_hash, "password_hash", 1024)
        if len(email) < 3:
            raise ValueError("email is too short")
        if profile_photo is not None and (
            not isinstance(profile_photo, str) or len(profile_photo) > 60000
        ):
            raise ValueError("profile photo is too large")

        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT INTO users (username, email, password_hash, profile_photo, is_active)
                VALUES (?, ?, ?, ?, 0)
                """,
                (username, email, password_hash, profile_photo),
            )
            return int(cursor.lastrowid)

    @staticmethod
    def _validate_token_hash(token_hash: str) -> str:
        if not isinstance(token_hash, str) or len(token_hash) != 64:
            raise ValueError("invalid verification token")
        try:
            digest = bytes.fromhex(token_hash)
        except ValueError as error:
            raise ValueError("invalid verification token") from error
        if len(digest) != 32:
            raise ValueError("invalid verification token")
        return token_hash.lower()

    def create_pending_user(
        self,
        username: str,
        email: str,
        password_hash: str,
        token_hash: str,
        expires_at: int,
        now: int | None = None,
    ) -> int:
        username = self._validate_text(username, "username", 30)
        email = self._validate_text(email, "email", 254).lower()
        password_hash = self._validate_text(password_hash, "password_hash", 1024)
        token_hash = self._validate_token_hash(token_hash)
        if len(email) < 3:
            raise ValueError("email is too short")
        if isinstance(expires_at, bool) or not isinstance(expires_at, int):
            raise ValueError("invalid verification expiry")
        created_at = int(time.time()) if now is None else now
        if isinstance(created_at, bool) or not isinstance(created_at, int):
            raise ValueError("invalid verification time")
        if expires_at <= created_at:
            raise ValueError("verification expiry must be in the future")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """
                INSERT INTO users (username, email, password_hash, is_active)
                VALUES (?, ?, ?, 0)
                """,
                (username, email, password_hash),
            )
            user_id = int(cursor.lastrowid)
            connection.execute(
                """
                INSERT INTO email_verifications
                    (user_id, token_hash, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (user_id, token_hash, expires_at, created_at),
            )
            return user_id

    def refresh_pending_verification(
        self,
        email: str,
        token_hash: str,
        expires_at: int,
        now: int | None = None,
    ) -> dict[str, Any] | None:
        if not isinstance(email, str):
            raise ValueError("email must be text")
        email = email.strip().lower()
        token_hash = self._validate_token_hash(token_hash)
        if isinstance(expires_at, bool) or not isinstance(expires_at, int):
            raise ValueError("invalid verification expiry")
        created_at = int(time.time()) if now is None else now
        if isinstance(created_at, bool) or not isinstance(created_at, int):
            raise ValueError("invalid verification time")
        if expires_at <= created_at:
            raise ValueError("verification expiry must be in the future")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            user = connection.execute(
                """
                SELECT id, username, email
                FROM users
                WHERE email = ? AND is_active = 0
                """,
                (email,),
            ).fetchone()
            if user is None:
                return None
            previous = connection.execute(
                "SELECT created_at FROM email_verifications WHERE user_id = ?",
                (user["id"],),
            ).fetchone()
            if previous is not None and created_at - previous["created_at"] < 60:
                return None
            connection.execute(
                """
                INSERT INTO email_verifications
                    (user_id, token_hash, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    token_hash = excluded.token_hash,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at
                """,
                (user["id"], token_hash, expires_at, created_at),
            )
            return dict(user)

    def complete_password_reset_code(
        self,
        email: str,
        code_hash: str,
        password_hash: str,
        now: int | None = None,
    ) -> bool:
        if not isinstance(email, str):
            raise ValueError("email must be text")
        email = email.strip().lower()
        code_hash = self._validate_token_hash(code_hash)
        password_hash = self._validate_text(password_hash, "password_hash", 1024)
        current_time = int(time.time()) if now is None else now
        if isinstance(current_time, bool) or not isinstance(current_time, int):
            raise ValueError("invalid reset time")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            reset = connection.execute(
                """
                SELECT password_resets.user_id, password_resets.token_hash,
                       password_resets.expires_at, password_resets.attempts
                FROM password_resets
                JOIN users ON users.id = password_resets.user_id
                WHERE users.email = ?
                """,
                (email,),
            ).fetchone()
            if reset is None:
                return False
            if (
                reset["expires_at"] <= current_time
                or reset["attempts"] >= 5
            ):
                connection.execute(
                    "DELETE FROM password_resets WHERE user_id = ?",
                    (reset["user_id"],),
                )
                return False
            if not hmac.compare_digest(reset["token_hash"], code_hash):
                attempts = reset["attempts"] + 1
                if attempts >= 5:
                    connection.execute(
                        "DELETE FROM password_resets WHERE user_id = ?",
                        (reset["user_id"],),
                    )
                else:
                    connection.execute(
                        "UPDATE password_resets SET attempts = ? WHERE user_id = ?",
                        (attempts, reset["user_id"]),
                    )
                return False

            connection.execute(
                "DELETE FROM password_resets WHERE user_id = ?",
                (reset["user_id"],),
            )
            cursor = connection.execute(
                """
                UPDATE users
                SET password_hash = ?, is_active = 1
                WHERE id = ?
                """,
                (password_hash, reset["user_id"]),
            )
            return cursor.rowcount == 1

    def verify_email(self, token_hash: str, now: int | None = None) -> bool:
        token_hash = self._validate_token_hash(token_hash)
        current_time = int(time.time()) if now is None else now
        if isinstance(current_time, bool) or not isinstance(current_time, int):
            raise ValueError("invalid verification time")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            verification = connection.execute(
                """
                SELECT user_id, expires_at
                FROM email_verifications
                WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if verification is None:
                return False
            connection.execute(
                "DELETE FROM email_verifications WHERE user_id = ?",
                (verification["user_id"],),
            )
            if verification["expires_at"] <= current_time:
                return False
            cursor = connection.execute(
                "UPDATE users SET is_active = 1 WHERE id = ? AND is_active = 0",
                (verification["user_id"],),
            )
            return cursor.rowcount == 1

    def refresh_password_reset(
        self,
        email: str,
        token_hash: str,
        expires_at: int,
        now: int | None = None,
    ) -> dict[str, Any] | None:
        if not isinstance(email, str):
            raise ValueError("email must be text")
        email = email.strip().lower()
        token_hash = self._validate_token_hash(token_hash)
        if isinstance(expires_at, bool) or not isinstance(expires_at, int):
            raise ValueError("invalid reset expiry")
        created_at = int(time.time()) if now is None else now
        if isinstance(created_at, bool) or not isinstance(created_at, int):
            raise ValueError("invalid reset time")
        if expires_at <= created_at:
            raise ValueError("reset expiry must be in the future")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            user = connection.execute(
                "SELECT id, username, email FROM users WHERE email = ?",
                (email,),
            ).fetchone()
            if user is None:
                return None
            previous = connection.execute(
                "SELECT created_at FROM password_resets WHERE user_id = ?",
                (user["id"],),
            ).fetchone()
            if previous is not None and created_at - previous["created_at"] < 60:
                return None
            connection.execute(
                """
                INSERT INTO password_resets
                    (user_id, token_hash, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    token_hash = excluded.token_hash,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at,
                    attempts = 0
                """,
                (user["id"], token_hash, expires_at, created_at),
            )
            return dict(user)

    def complete_password_reset(
        self,
        token_hash: str,
        password_hash: str,
        now: int | None = None,
    ) -> bool:
        token_hash = self._validate_token_hash(token_hash)
        password_hash = self._validate_text(password_hash, "password_hash", 1024)
        current_time = int(time.time()) if now is None else now
        if isinstance(current_time, bool) or not isinstance(current_time, int):
            raise ValueError("invalid reset time")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            reset = connection.execute(
                """
                SELECT user_id, expires_at
                FROM password_resets
                WHERE token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if reset is None:
                return False
            connection.execute(
                "DELETE FROM password_resets WHERE user_id = ?",
                (reset["user_id"],),
            )
            if reset["expires_at"] <= current_time:
                return False
            cursor = connection.execute(
                """
                UPDATE users
                SET password_hash = ?, is_active = 1
                WHERE id = ?
                """,
                (password_hash, reset["user_id"]),
            )
            return cursor.rowcount == 1

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        if not isinstance(email, str):
            raise ValueError("email must be text")
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT id, username, email, password_hash, profile_photo,
                       is_active, created_at
                FROM users WHERE email = ?
                """,
                (email.strip().lower(),),
            ).fetchone()
            return dict(row) if row else None

    def get_user(self, user_id: int) -> dict[str, Any] | None:
        user_id = self._validate_id(user_id, "user_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT id, username, email, profile_photo, is_active, created_at "
                "FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def update_user_profile(
        self, user_id: int, username: str, profile_photo: str | None
    ) -> dict[str, Any]:
        user_id = self._validate_id(user_id, "user_id")
        username = self._validate_text(username, "username", 30)
        if profile_photo is not None and (
            not isinstance(profile_photo, str) or len(profile_photo) > 60000
        ):
            raise ValueError("profile photo is too large")
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE users
                SET username = ?, profile_photo = ?
                WHERE id = ? AND is_active = 1
                """,
                (username, profile_photo, user_id),
            )
            if cursor.rowcount != 1:
                raise LookupError("user not found")
            return dict(
                connection.execute(
                    "SELECT id, username, email, profile_photo, is_active, created_at "
                    "FROM users WHERE id = ?",
                    (user_id,),
                ).fetchone()
            )

    def create_project(
        self,
        user_id: int,
        title: str,
        description: str,
        category: str,
        website_url: str | None = None,
        repository_url: str | None = None,
        visibility: str = "public",
    ) -> int:
        user_id = self._validate_id(user_id, "user_id")
        title = self._validate_text(title, "title", 90)
        description = self._validate_text(description, "description", 800)
        category = self._validate_category(category)
        if visibility not in {"public", "private"}:
            raise ValueError("visibility must be 'public' or 'private'")

        with self._connect() as connection:
            if connection.execute(
                "SELECT 1 FROM users WHERE id = ?", (user_id,)
            ).fetchone() is None:
                raise LookupError("user not found")
            cursor = connection.execute(
                """
                INSERT INTO projects (
                    user_id, title, description, category, website_url,
                    repository_url, visibility
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    title,
                    description,
                    category,
                    website_url,
                    repository_url,
                    visibility,
                ),
            )
            return int(cursor.lastrowid)

    def get_project(self, project_id: int) -> dict[str, Any] | None:
        project_id = self._validate_id(project_id, "project_id")
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT id, user_id, title, description, category, website_url,
                       repository_url, visibility, status, created_at, updated_at,
                       published_at
                FROM projects WHERE id = ?
                """,
                (project_id,),
            ).fetchone()
            return dict(row) if row else None

    def publish_project(self, project_id: int, owner_id: int) -> bool:
        project_id = self._validate_id(project_id, "project_id")
        owner_id = self._validate_id(owner_id, "owner_id")
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE projects
                SET status = 'published',
                    updated_at = CURRENT_TIMESTAMP,
                    published_at = COALESCE(published_at, CURRENT_TIMESTAMP)
                WHERE id = ? AND user_id = ?
                """,
                (project_id, owner_id),
            )
            return cursor.rowcount == 1

    def delete_project(self, project_id: int, owner_id: int) -> bool:
        project_id = self._validate_id(project_id, "project_id")
        owner_id = self._validate_id(owner_id, "owner_id")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            project = connection.execute(
                "SELECT user_id FROM projects WHERE id = ?", (project_id,)
            ).fetchone()
            if project is None:
                raise LookupError("project not found")
            if project["user_id"] != owner_id:
                raise PermissionError("only the project owner may delete it")
            asset_keys = [
                row["chunk_key"]
                for row in connection.execute(
                    "SELECT chunk_key FROM project_asset_refs WHERE project_id = ?",
                    (project_id,),
                )
            ]
            cursor = connection.execute(
                "DELETE FROM projects WHERE id = ? AND user_id = ?",
                (project_id, owner_id),
            )
            for key in asset_keys:
                connection.execute(
                    """
                    DELETE FROM project_chunks
                    WHERE chunk_key = ?
                      AND NOT EXISTS (
                          SELECT 1 FROM project_asset_refs WHERE chunk_key = ?
                      )
                    """,
                    (key, key),
                )
            return cursor.rowcount == 1

    def add_comment(
        self, project_id: int, user_id: int, text: str, image: str | None = None
    ) -> int:
        project_id = self._validate_id(project_id, "project_id")
        user_id = self._validate_id(user_id, "user_id")
        text = self._validate_text(text, "comment", 500)
        if image is not None and (
            not isinstance(image, str) or len(image) > 900000
        ):
            raise ValueError("image must be at most 900000 characters")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute(
                "SELECT 1 FROM projects WHERE id = ?", (project_id,)
            ).fetchone() is None:
                raise LookupError("project not found")
            if connection.execute(
                "SELECT 1 FROM users WHERE id = ?", (user_id,)
            ).fetchone() is None:
                raise LookupError("user not found")
            cursor = connection.execute(
                """
                INSERT INTO comments (project_id, user_id, text, image)
                VALUES (?, ?, ?, ?)
                """,
                (project_id, user_id, text, image),
            )
            return int(cursor.lastrowid)

    def list_project_comments(self, project_id: int) -> list[dict[str, Any]]:
        project_id = self._validate_id(project_id, "project_id")
        with self._connect() as connection:
            if connection.execute(
                "SELECT 1 FROM projects WHERE id = ?", (project_id,)
            ).fetchone() is None:
                raise LookupError("project not found")
            rows = connection.execute(
                """
                SELECT c.id, c.project_id, c.user_id, u.username, c.text,
                       c.image, c.created_at
                FROM comments AS c
                JOIN users AS u ON u.id = c.user_id
                WHERE c.project_id = ?
                ORDER BY c.created_at DESC, c.id DESC
                """,
                (project_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    @staticmethod
    def _validate_asset_specs(
        asset_specs: list[dict[str, Any]],
    ) -> list[tuple[str, int]]:
        if not isinstance(asset_specs, list) or len(asset_specs) > 128:
            raise ValueError("invalid asset list")
        validated: dict[str, int] = {}
        for item in asset_specs:
            if not isinstance(item, dict):
                raise ValueError("invalid asset")
            key = item.get("key")
            count = item.get("n")
            if (
                not isinstance(key, str)
                or not key
                or len(key) > 128
                or "/" in key
                or isinstance(count, bool)
                or not isinstance(count, int)
                or not 1 <= count <= 64
            ):
                raise ValueError("invalid asset")
            if key in validated and validated[key] != count:
                raise ValueError("conflicting asset metadata")
            validated[key] = count
        return list(validated.items())

    def save_published_project(
        self,
        user_id: int,
        title: str,
        description: str,
        category: str,
        payload_json: str,
        asset_specs: list[dict[str, Any]],
        project_id: int | None = None,
        website_url: str | None = None,
        repository_url: str | None = None,
        client_id: str | None = None,
    ) -> int:
        user_id = self._validate_id(user_id, "user_id")
        title = self._validate_text(title, "title", 90)
        description = self._validate_text(description, "description", 800)
        category = self._validate_category(category)
        name_key = self._normalize_project_name(title) or None
        if not isinstance(payload_json, str) or len(payload_json) > 2000000:
            raise ValueError("project data is too large")
        assets = self._validate_asset_specs(asset_specs)
        if project_id is not None:
            project_id = self._validate_id(project_id, "project_id")
        if client_id is not None and (
            not isinstance(client_id, str)
            or not client_id
            or len(client_id) > 128
            or "/" in client_id
        ):
            raise ValueError("invalid client_id")

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute(
                "SELECT 1 FROM users WHERE id = ? AND is_active = 1", (user_id,)
            ).fetchone() is None:
                raise LookupError("user not found")

            old_keys: list[str] = []
            existing = None
            if project_id is not None:
                existing = connection.execute(
                    "SELECT user_id FROM projects WHERE id = ?", (project_id,)
                ).fetchone()
            if existing is not None:
                if existing["user_id"] != user_id:
                    raise PermissionError("only the project owner may update it")
                old_keys = [
                    row["chunk_key"]
                    for row in connection.execute(
                        "SELECT chunk_key FROM project_asset_refs WHERE project_id = ?",
                        (project_id,),
                    )
                ]
                connection.execute(
                    """
                    UPDATE projects
                    SET title = ?, description = ?, category = ?, website_url = ?,
                        repository_url = ?, status = 'published',
                        visibility = 'public', updated_at = CURRENT_TIMESTAMP,
                        published_at = COALESCE(published_at, CURRENT_TIMESTAMP)
                    WHERE id = ? AND user_id = ?
                    """,
                    (
                        title,
                        description,
                        category,
                        website_url,
                        repository_url,
                        project_id,
                        user_id,
                    ),
                )
            else:
                cursor = connection.execute(
                    """
                    INSERT INTO projects (
                        user_id, title, description, category, website_url,
                        repository_url, visibility, status, published_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 'public', 'published', CURRENT_TIMESTAMP)
                    """,
                    (
                        user_id,
                        title,
                        description,
                        category,
                        website_url,
                        repository_url,
                    ),
                )
                project_id = int(cursor.lastrowid)

            for key, count in assets:
                rows = connection.execute(
                    """
                    SELECT chunk_index FROM project_chunks
                    WHERE chunk_key = ? AND user_id = ?
                    ORDER BY chunk_index
                    """,
                    (key, user_id),
                ).fetchall()
                if [row["chunk_index"] for row in rows] != list(range(count)):
                    raise ValueError("asset upload is incomplete")

            connection.execute(
                """
                INSERT INTO project_payloads (
                    project_id, client_id, name_key, payload_json
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    client_id = COALESCE(excluded.client_id, project_payloads.client_id),
                    name_key = excluded.name_key,
                    payload_json = excluded.payload_json
                """,
                (project_id, client_id, name_key, payload_json),
            )
            connection.execute(
                "DELETE FROM project_asset_refs WHERE project_id = ?", (project_id,)
            )
            connection.executemany(
                """
                INSERT INTO project_asset_refs (project_id, chunk_key, chunk_count)
                VALUES (?, ?, ?)
                """,
                [(project_id, key, count) for key, count in assets],
            )
            for key in set(old_keys) - {key for key, _ in assets}:
                connection.execute(
                    """
                    DELETE FROM project_chunks
                    WHERE chunk_key = ?
                      AND NOT EXISTS (
                          SELECT 1 FROM project_asset_refs WHERE chunk_key = ?
                      )
                    """,
                    (key, key),
                )
            return project_id

    def get_project_id_by_client_id(self, client_id: str) -> int | None:
        if not isinstance(client_id, str) or not client_id or len(client_id) > 128 or "/" in client_id:
            raise ValueError("invalid client_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT project_id FROM project_payloads WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            return int(row["project_id"]) if row else None

    def list_public_project_records(
        self, category: str | None = None
    ) -> list[dict[str, Any]]:
        import json

        projects = self.list_public_projects(category)
        with self._connect() as connection:
            result = []
            for project in projects:
                row = connection.execute(
                    "SELECT client_id, payload_json FROM project_payloads WHERE project_id = ?",
                    (project["id"],),
                ).fetchone()
                payload = json.loads(row["payload_json"]) if row else {}
                result.append(
                    {
                        **project,
                        "client_id": row["client_id"] if row else None,
                        "data": payload,
                    }
                )
            return result

    def get_public_project_record(self, project_id: int) -> dict[str, Any] | None:
        import json

        project_id = self._validate_id(project_id, "project_id")
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT p.id, p.user_id, u.username, p.title, p.description,
                       p.category, p.website_url, p.repository_url, p.visibility,
                       p.status, p.created_at, p.updated_at, p.published_at,
                       d.client_id, d.payload_json
                FROM projects AS p
                JOIN users AS u ON u.id = p.user_id
                LEFT JOIN project_payloads AS d ON d.project_id = p.id
                WHERE p.id = ? AND p.status = 'published'
                  AND p.visibility = 'public' AND u.is_active = 1
                """,
                (project_id,),
            ).fetchone()
            if row is None:
                return None
            project = dict(row)
            payload = json.loads(project.pop("payload_json") or "{}")
            project["data"] = payload
            return project

    def upload_project_chunk(
        self, user_id: int, key: str, chunk_index: int, data: bytes
    ) -> None:
        user_id = self._validate_id(user_id, "user_id")
        if (
            not isinstance(key, str)
            or not key
            or len(key) > 128
            or "/" in key
            or isinstance(chunk_index, bool)
            or not isinstance(chunk_index, int)
            or not 0 <= chunk_index < 64
            or not isinstance(data, bytes)
            or not data
            or len(data) > 900000
        ):
            raise ValueError("invalid asset chunk")
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT user_id FROM project_chunks WHERE chunk_key = ? AND chunk_index = ?",
                (key, chunk_index),
            ).fetchone()
            if existing is not None and existing["user_id"] != user_id:
                raise PermissionError("asset belongs to another user")
            connection.execute(
                """
                INSERT INTO project_chunks (chunk_key, chunk_index, user_id, data)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(chunk_key, chunk_index)
                DO UPDATE SET data = excluded.data
                """,
                (key, chunk_index, user_id, data),
            )

    def get_project_chunk(
        self, key: str, chunk_index: int, user_id: int | None = None
    ) -> bytes | None:
        if not isinstance(key, str) or not key or len(key) > 128:
            raise ValueError("invalid asset key")
        if isinstance(chunk_index, bool) or not isinstance(chunk_index, int) or not 0 <= chunk_index < 64:
            raise ValueError("invalid asset index")
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT c.data, c.user_id,
                       EXISTS (
                           SELECT 1 FROM project_asset_refs AS r
                           JOIN projects AS p ON p.id = r.project_id
                           WHERE r.chunk_key = c.chunk_key
                             AND p.status = 'published' AND p.visibility = 'public'
                       ) AS is_public
                FROM project_chunks AS c
                WHERE c.chunk_key = ? AND c.chunk_index = ?
                """,
                (key, chunk_index),
            ).fetchone()
            if row is None:
                return None
            if not row["is_public"] and row["user_id"] != user_id:
                raise PermissionError("asset is not public")
            return bytes(row["data"])

    def delete_project_chunks(self, user_id: int, key: str) -> bool:
        user_id = self._validate_id(user_id, "user_id")
        if not isinstance(key, str) or not key or len(key) > 128:
            raise ValueError("invalid asset key")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            owner = connection.execute(
                "SELECT 1 FROM project_chunks WHERE chunk_key = ? AND user_id = ?",
                (key, user_id),
            ).fetchone()
            if owner is None:
                return False
            if connection.execute(
                "SELECT 1 FROM project_asset_refs WHERE chunk_key = ? LIMIT 1",
                (key,),
            ).fetchone():
                return False
            connection.execute(
                "DELETE FROM project_chunks WHERE chunk_key = ? AND user_id = ?",
                (key, user_id),
            )
            return True

    def save_project_stat(
        self,
        project_id: int,
        user_id: int,
        rating: int | None = None,
        viewed: bool = False,
    ) -> None:
        project_id = self._validate_id(project_id, "project_id")
        user_id = self._validate_id(user_id, "user_id")
        if rating is not None and (
            isinstance(rating, bool) or not isinstance(rating, int) or not 1 <= rating <= 5
        ):
            raise ValueError("rating must be between 1 and 5")
        with self._connect() as connection:
            if connection.execute(
                """
                SELECT 1 FROM projects
                WHERE id = ? AND status = 'published' AND visibility = 'public'
                """,
                (project_id,),
            ).fetchone() is None:
                raise LookupError("project not found")
            connection.execute(
                """
                INSERT INTO project_stats (project_id, user_id, rating, viewed)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(project_id, user_id) DO UPDATE SET
                    rating = COALESCE(excluded.rating, project_stats.rating),
                    viewed = MAX(project_stats.viewed, excluded.viewed)
                """,
                (project_id, user_id, rating, int(viewed)),
            )

    def get_project_stats(self, project_id: int) -> dict[str, Any] | None:
        project_id = self._validate_id(project_id, "project_id")
        with self._connect() as connection:
            if connection.execute(
                "SELECT 1 FROM projects WHERE id = ?", (project_id,)
            ).fetchone() is None:
                return None
            rows = connection.execute(
                """
                SELECT user_id, rating, viewed FROM project_stats
                WHERE project_id = ?
                """,
                (project_id,),
            ).fetchall()
            users = [str(row["user_id"]) for row in rows]
            views = [str(row["user_id"]) for row in rows if row["viewed"]]
            ratings = {
                str(row["user_id"]): row["rating"]
                for row in rows
                if row["rating"] is not None
            }
            return {"u": users, "vw": views, "r": ratings}

    def list_user_projects(self, user_id: int) -> list[dict[str, Any]]:
        user_id = self._validate_id(user_id, "user_id")
        with self._connect() as connection:
            if connection.execute(
                "SELECT 1 FROM users WHERE id = ?", (user_id,)
            ).fetchone() is None:
                raise LookupError("user not found")
            rows = connection.execute(
                """
                SELECT id, user_id, title, description, category, website_url,
                       repository_url, visibility, status, created_at, updated_at,
                       published_at
                FROM projects
                WHERE user_id = ?
                ORDER BY updated_at DESC, id DESC
                """,
                (user_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def list_public_projects(
        self, category: str | None = None
    ) -> list[dict[str, Any]]:
        if category is not None:
            category = self._validate_category(category)

        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT p.id, p.user_id, u.username, p.title, p.description,
                       p.category, p.website_url, p.repository_url,
                       p.created_at, p.updated_at, p.published_at
                FROM projects AS p
                JOIN users AS u ON u.id = p.user_id
                WHERE p.status = 'published'
                  AND p.visibility = 'public'
                  AND u.is_active = 1
                  AND (? IS NULL OR p.category = ?)
                ORDER BY p.published_at DESC, p.id DESC
                """,
                (category, category),
            ).fetchall()
            return [dict(row) for row in rows]
