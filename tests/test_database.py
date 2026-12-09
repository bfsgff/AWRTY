import json
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from database import Database


class DatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "site.db"
        self.database = Database(self.db_path)
        self.user_id = self.database.create_user(
            "alice", "Alice@Example.com", "test-password-hash"
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_project_is_private_until_owner_publishes_it(self) -> None:
        project_id = self.database.create_project(
            self.user_id, "Portfolio", "A sample project", "models"
        )

        self.assertEqual(self.database.list_public_projects(), [])
        self.assertFalse(self.database.publish_project(project_id, self.user_id + 1))
        self.assertTrue(self.database.publish_project(project_id, self.user_id))
        self.assertEqual(
            self.database.list_public_projects()[0]["title"], "Portfolio"
        )

    def test_projects_persist_after_reopening_database(self) -> None:
        self.database.create_project(
            self.user_id, "Saved project", "Description", "games"
        )

        reopened = Database(self.db_path)
        projects = reopened.list_user_projects(self.user_id)

        self.assertEqual(len(projects), 1)
        self.assertEqual(projects[0]["title"], "Saved project")
        self.assertEqual(projects[0]["category"], "games")
        self.assertEqual(projects[0]["status"], "draft")

    def test_firebase_identity_links_existing_account_and_is_stable(self) -> None:
        linked = self.database.get_or_create_firebase_user(
            "firebase-alice",
            "firebase-alice",
            "ALICE@example.com",
            "unused-password-hash",
            "https://example.com/alice.png",
        )
        self.assertEqual(linked["id"], self.user_id)
        self.assertEqual(linked["username"], "alice")
        self.assertEqual(linked["profile_photo"], "https://example.com/alice.png")

        same_user = self.database.get_or_create_firebase_user(
            "firebase-alice",
            "different-name",
            "alice@example.com",
            "another-unused-hash",
            None,
        )
        self.assertEqual(same_user["id"], self.user_id)
        self.assertEqual(same_user["username"], "alice")
        with self.assertRaises(sqlite3.IntegrityError):
            self.database.get_or_create_firebase_user(
                "another-firebase-user",
                "other-alice",
                "alice@example.com",
                "unused-password-hash",
                None,
            )

    def test_firebase_identity_creates_account_once(self) -> None:
        created = self.database.get_or_create_firebase_user(
            "firebase-bob",
            "firebase-bob",
            "bob@example.com",
            "random-password-hash",
            None,
        )
        same_user = self.database.get_or_create_firebase_user(
            "firebase-bob",
            "different-name",
            "bob@example.com",
            "unused-password-hash",
            None,
        )
        self.assertEqual(same_user["id"], created["id"])
        self.assertEqual(same_user["is_active"], 1)

    def test_email_verification_is_one_time_and_expired_tokens_can_be_resent(self) -> None:
        token_hash = hashlib.sha256(b"first-token").hexdigest()
        user_id = self.database.create_pending_user(
            "pending", "pending@example.com", "password-hash",
            token_hash, expires_at=1100, now=1000,
        )
        self.assertEqual(self.database.get_user(user_id)["is_active"], 0)
        self.assertFalse(self.database.verify_email(token_hash, now=1100))
        self.assertEqual(self.database.get_user(user_id)["is_active"], 0)

        replacement_hash = hashlib.sha256(b"replacement-token").hexdigest()
        pending = self.database.refresh_pending_verification(
            "PENDING@example.com", replacement_hash, expires_at=2000, now=1100
        )
        self.assertEqual(pending["id"], user_id)
        self.assertFalse(self.database.verify_email(token_hash, now=1101))
        self.assertTrue(self.database.verify_email(replacement_hash, now=1200))
        self.assertEqual(self.database.get_user(user_id)["is_active"], 1)
        self.assertFalse(self.database.verify_email(replacement_hash, now=1201))
        self.assertIsNone(
            self.database.refresh_pending_verification(
                "pending@example.com",
                hashlib.sha256(b"unused-token").hexdigest(),
                expires_at=3000,
                now=1300,
            )
        )

    def test_verification_resend_is_rate_limited(self) -> None:
        self.database.create_pending_user(
            "pending", "pending@example.com", "password-hash",
            hashlib.sha256(b"first-token").hexdigest(),
            expires_at=2000, now=1000,
        )

        result = self.database.refresh_pending_verification(
            "pending@example.com",
            hashlib.sha256(b"second-token").hexdigest(),
            expires_at=3000,
            now=1059,
        )
        self.assertIsNone(result)

        result = self.database.refresh_pending_verification(
            "pending@example.com",
            hashlib.sha256(b"third-token").hexdigest(),
            expires_at=3000,
            now=1060,
        )
        self.assertIsNotNone(result)

    def test_password_reset_is_rate_limited_one_time_and_activates_imported_user(self) -> None:
        user_id = self.database.create_imported_user(
            "legacy-user", "legacy@example.com", "unusable-password-hash"
        )
        self.assertEqual(self.database.get_user(user_id)["is_active"], 0)

        first_hash = hashlib.sha256(b"first-reset").hexdigest()
        reset = self.database.refresh_password_reset(
            "legacy@example.com", first_hash, expires_at=2000, now=1000
        )
        self.assertEqual(reset["id"], user_id)
        self.assertIsNone(
            self.database.refresh_password_reset(
                "legacy@example.com",
                hashlib.sha256(b"too-soon").hexdigest(),
                expires_at=3000,
                now=1059,
            )
        )

        second_hash = hashlib.sha256(b"second-reset").hexdigest()
        self.assertIsNotNone(
            self.database.refresh_password_reset(
                "legacy@example.com", second_hash, expires_at=3000, now=1060
            )
        )
        self.assertFalse(
            self.database.complete_password_reset(
                second_hash, "new-password-hash", now=3000
            )
        )
        self.assertEqual(self.database.get_user(user_id)["is_active"], 0)

        third_hash = hashlib.sha256(b"third-reset").hexdigest()
        self.database.refresh_password_reset(
            "legacy@example.com", third_hash, expires_at=4000, now=3100
        )
        self.assertTrue(
            self.database.complete_password_reset(
                third_hash, "new-password-hash", now=3200
            )
        )
        self.assertEqual(
            self.database.get_user_by_email("legacy@example.com")["password_hash"],
            "new-password-hash",
        )
        self.assertEqual(self.database.get_user(user_id)["is_active"], 1)
        self.assertFalse(
            self.database.complete_password_reset(
                third_hash, "another-password-hash", now=3300
            )
        )

    def test_password_reset_code_expires_and_locks_after_five_wrong_attempts(self) -> None:
        user_id = self.database.create_imported_user(
            "code-user", "code@example.com", "unusable-password-hash"
        )
        valid_hash = hashlib.sha256(b"valid-code").hexdigest()
        self.database.refresh_password_reset(
            "code@example.com", valid_hash, expires_at=2000, now=1000
        )

        for attempt in range(5):
            with self.subTest(attempt=attempt + 1):
                self.assertFalse(
                    self.database.complete_password_reset_code(
                        "code@example.com",
                        hashlib.sha256(f"wrong-{attempt}".encode()).hexdigest(),
                        "new-password-hash",
                        now=1100,
                    )
                )
        self.assertEqual(self.database.get_user(user_id)["is_active"], 0)
        with self.database._connect() as connection:
            self.assertIsNone(
                connection.execute(
                    "SELECT 1 FROM password_resets WHERE user_id = ?", (user_id,)
                ).fetchone()
            )

        replacement_hash = hashlib.sha256(b"replacement-code").hexdigest()
        self.database.refresh_password_reset(
            "code@example.com", replacement_hash, expires_at=3000, now=1200
        )
        self.assertFalse(
            self.database.complete_password_reset_code(
                "code@example.com", replacement_hash, "new-password-hash", now=3000
            )
        )
        self.assertEqual(self.database.get_user(user_id)["is_active"], 0)

    def test_v7_database_migration_adds_reset_attempt_counter(self) -> None:
        legacy_path = Path(self.temp_dir.name) / "v7.db"
        connection = sqlite3.connect(legacy_path)
        try:
            connection.execute(
                """
                CREATE TABLE password_resets (
                    user_id INTEGER PRIMARY KEY,
                    token_hash TEXT NOT NULL UNIQUE,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )
            connection.execute("PRAGMA user_version=7")
            connection.commit()
        finally:
            connection.close()

        migrated = Database(legacy_path)

        connection = sqlite3.connect(legacy_path)
        connection.row_factory = sqlite3.Row
        try:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 9)
            self.assertIn(
                "attempts",
                {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(password_resets)")
                },
            )
        finally:
            connection.close()
        self.assertEqual(
            len(list(Path(self.temp_dir.name).glob("v7.db.pre-v8-*.bak"))), 1
        )

    def test_v8_database_migration_adds_firebase_identity_table(self) -> None:
        with self.database._connect() as connection:
            connection.execute("DROP TABLE firebase_identities")
            connection.execute("PRAGMA user_version=8")

        migrated = Database(self.db_path)

        self.assertEqual(migrated.get_user(self.user_id)["email"], "alice@example.com")
        with migrated._connect() as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 9)
            self.assertIsNotNone(
                connection.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type='table' AND name='firebase_identities'"
                ).fetchone()
            )

    def test_v5_database_migrates_verification_table_without_losing_users(self) -> None:
        with self.database._connect() as connection:
            connection.execute("DROP TABLE email_verifications")
            connection.execute("PRAGMA user_version=5")

        migrated = Database(self.db_path)

        self.assertEqual(migrated.get_user(self.user_id)["email"], "alice@example.com")
        with migrated._connect() as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 9)
            self.assertIsNotNone(
                connection.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type='table' AND name='email_verifications'"
                ).fetchone()
            )
            self.assertIsNotNone(
                connection.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type='table' AND name='password_resets'"
                ).fetchone()
            )
        self.assertEqual(
            len(list(Path(self.temp_dir.name).glob("site.db.pre-v6-*.bak"))), 1
        )

    def test_project_validation_rejects_unknown_categories_and_blank_text(self) -> None:
        for category in ("Games", " games ", "other", None):
            with self.subTest(category=category):
                with self.assertRaisesRegex(ValueError, "category"):
                    self.database.create_project(
                        self.user_id, "Project", "Description", category
                    )

        with self.assertRaisesRegex(ValueError, "title is required"):
            self.database.create_project(
                self.user_id, "   ", "Description", "models"
            )
        with self.assertRaisesRegex(ValueError, "description is required"):
            self.database.create_project(self.user_id, "Project", "  ", "models")

    def test_comments_are_validated_and_cascade_with_owner_checked_delete(self) -> None:
        project_id = self.database.create_project(
            self.user_id, "Portfolio", "A sample project", "artIdeas"
        )
        comment_id = self.database.add_comment(
            project_id, self.user_id, "  Great work!  "
        )
        self.assertGreater(comment_id, 0)
        self.assertEqual(
            self.database.list_project_comments(project_id)[0]["text"],
            "Great work!",
        )

        with self.assertRaises(PermissionError):
            self.database.delete_project(project_id, self.user_id + 1)
        with self.assertRaisesRegex(ValueError, "positive integer"):
            self.database.add_comment(0, self.user_id, "Comment")
        with self.assertRaisesRegex(ValueError, "comment is required"):
            self.database.add_comment(project_id, self.user_id, " \t ")
        with self.assertRaisesRegex(ValueError, "at most 500"):
            self.database.add_comment(project_id, self.user_id, "x" * 501)

        self.assertTrue(self.database.delete_project(project_id, self.user_id))
        with self.assertRaisesRegex(LookupError, "project not found"):
            self.database.list_project_comments(project_id)
        with self.assertRaisesRegex(LookupError, "project not found"):
            self.database.delete_project(project_id, self.user_id)
        with self.database._connect() as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM comments WHERE project_id = ?",
                    (project_id,),
                ).fetchone()[0],
                0,
            )

    def test_public_projects_can_be_filtered_by_validated_category(self) -> None:
        model_id = self.database.create_project(
            self.user_id, "Model", "Description", "models"
        )
        game_id = self.database.create_project(
            self.user_id, "Game", "Description", "games"
        )
        self.database.publish_project(model_id, self.user_id)
        self.database.publish_project(game_id, self.user_id)

        self.assertEqual(
            [project["category"] for project in self.database.list_public_projects("models")],
            ["models"],
        )
        with self.assertRaisesRegex(ValueError, "category"):
            self.database.list_public_projects("unknown")

    def test_database_enforces_categories_and_foreign_keys_directly(self) -> None:
        project_id = self.database.create_project(
            self.user_id, "Project", "Description", "models"
        )
        with self.database._connect() as connection:
            self.assertEqual(
                connection.execute("PRAGMA foreign_keys").fetchone()[0], 1
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """
                    INSERT INTO projects (user_id, title, description, category)
                    VALUES (?, ?, ?, ?)
                    """,
                    (self.user_id, "Project", "Description", "unknown"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """
                    INSERT INTO projects (user_id, title, description, category)
                    VALUES (?, ?, ?, ?)
                    """,
                    (self.user_id, "\t \n", "Description", "models"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """
                    INSERT INTO projects (user_id, title, description, category)
                    VALUES (?, ?, ?, ?)
                    """,
                    (9999, "Project", "Description", "models"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """
                    INSERT INTO comments (project_id, user_id, text)
                    VALUES (?, ?, ?)
                    """,
                    (9999, self.user_id, "Comment"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """
                    INSERT INTO comments (project_id, user_id, text)
                    VALUES (?, ?, ?)
                    """,
                    (project_id, 9999, "Comment"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """
                    INSERT INTO comments (project_id, user_id, text)
                    VALUES (?, ?, ?)
                    """,
                    (project_id, self.user_id, "x" * 501),
                )

    def test_legacy_migration_keeps_backup_and_adds_comment_schema(self) -> None:
        legacy_path = Path(self.temp_dir.name) / "legacy.db"
        connection = sqlite3.connect(legacy_path)
        connection.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                category TEXT,
                website_url TEXT,
                repository_url TEXT,
                visibility TEXT NOT NULL DEFAULT 'public'
                    CHECK (visibility IN ('public', 'private')),
                status TEXT NOT NULL DEFAULT 'draft'
                    CHECK (status IN ('draft', 'published')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            INSERT INTO users (username, email, password_hash)
            VALUES ('alice', 'alice@example.com', 'hash');
            INSERT INTO projects (user_id, title, description, category)
            VALUES (1, 'Portfolio', 'A sample project', 'models');
            """
        )
        connection.close()

        migrated = Database(legacy_path)

        self.assertEqual(migrated.get_project(1)["category"], "models")
        self.assertEqual(migrated.add_comment(1, 1, "Comment"), 1)
        backups = list(Path(self.temp_dir.name).glob("legacy.db.pre-v*-*.bak"))
        self.assertGreaterEqual(len(backups), 1)
        backup = sqlite3.connect(backups[0])
        self.assertEqual(
            backup.execute("SELECT COUNT(*) FROM projects").fetchone()[0], 1
        )
        backup.close()

    def test_database_timestamps_and_comments_are_newest_first(self) -> None:
        project_id = self.database.create_project(
            self.user_id, "Portfolio", "A sample project", "models"
        )
        self.assertIsNotNone(self.database.get_project(project_id)["created_at"])
        self.assertTrue(self.database.publish_project(project_id, self.user_id))
        self.assertIsNotNone(self.database.get_project(project_id)["published_at"])

        older_id = self.database.add_comment(project_id, self.user_id, "Older")
        newer_id = self.database.add_comment(project_id, self.user_id, "Newer")
        with self.database._connect() as connection:
            connection.execute(
                "UPDATE comments SET created_at = ? WHERE id = ?",
                ("2024-01-01 00:00:00", older_id),
            )
            connection.execute(
                "UPDATE comments SET created_at = ? WHERE id = ?",
                ("2025-01-01 00:00:00", newer_id),
            )

        comments = self.database.list_project_comments(project_id)
        self.assertEqual([comment["text"] for comment in comments], ["Newer", "Older"])

    def test_published_project_payload_and_asset_access_follow_owner_and_lifecycle(self) -> None:
        self.database.upload_project_chunk(self.user_id, "asset-key", 0, b"file bytes")
        payload = '{"name":"Shared model","cloud":{"model":{"key":"asset-key","n":1}}}'
        project_id = self.database.save_published_project(
            self.user_id,
            "Shared model",
            "Description",
            "models",
            payload,
            [{"key": "asset-key", "n": 1}],
            client_id="local-model-42",
        )

        project = self.database.get_public_project_record(project_id)
        self.assertEqual(self.database.get_project_id_by_client_id("local-model-42"), project_id)
        self.assertEqual(project["client_id"], "local-model-42")
        self.assertEqual(project["data"]["name"], "Shared model")
        self.assertEqual(
            self.database.get_project_chunk("asset-key", 0), b"file bytes"
        )
        self.assertFalse(self.database.delete_project_chunks(self.user_id, "asset-key"))

        other_user = self.database.create_user(
            "bob", "bob@example.com", "test-password-hash"
        )
        with self.assertRaises(PermissionError):
            self.database.save_published_project(
                other_user,
                "Changed",
                "Description",
                "models",
                payload,
                [{"key": "asset-key", "n": 1}],
                project_id,
            )
        duplicate_id = self.database.save_published_project(
            other_user,
            "Shared model",
            "Another description",
            "games",
            '{"name":"Shared model"}',
            [],
            client_id="duplicate-model",
        )
        self.assertGreater(duplicate_id, project_id)
        self.assertTrue(self.database.delete_project(project_id, self.user_id))
        self.assertIsNone(self.database.get_project_chunk("asset-key", 0))

    def test_duplicate_titles_keep_separate_published_art_projects_and_assets(self) -> None:
        project_ids = []
        for index in range(3):
            key = f"duplicate-art-{index}"
            self.database.upload_project_chunk(
                self.user_id, key, 0, f"image-{index}".encode("utf-8")
            )
            payload = json.dumps(
                {"title": "Same title", "images": [{"key": key, "n": 1}]}
            )
            project_ids.append(
                self.database.save_published_project(
                    self.user_id,
                    "Same title",
                    f"Description {index}",
                    "artIdeas",
                    payload,
                    [{"key": key, "n": 1}],
                    client_id=f"duplicate-art-{index}",
                )
            )

        self.assertEqual(len(set(project_ids)), 3)
        records = self.database.list_public_project_records("artIdeas")
        self.assertEqual(len(records), 3)
        self.assertEqual({record["title"] for record in records}, {"Same title"})
        for index, project_id in enumerate(project_ids):
            key = f"duplicate-art-{index}"
            self.assertEqual(
                self.database.get_project_chunk(key, 0),
                f"image-{index}".encode("utf-8"),
            )
            self.assertEqual(
                self.database.get_public_project_record(project_id)["description"],
                f"Description {index}",
            )

    def test_v3_migration_adds_api_tables_and_comment_images_with_backup(self) -> None:
        legacy_path = Path(self.temp_dir.name) / "v3.db"
        connection = sqlite3.connect(legacy_path)
        connection.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                website_url TEXT,
                repository_url TEXT,
                visibility TEXT NOT NULL DEFAULT 'public',
                status TEXT NOT NULL DEFAULT 'draft',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                published_at TEXT
            );
            CREATE TABLE comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id),
                text TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            PRAGMA user_version=3;
            """
        )
        connection.close()

        migrated = Database(legacy_path)

        with migrated._connect() as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 9)
            self.assertIn(
                "image",
                {row["name"] for row in connection.execute("PRAGMA table_info(comments)")},
            )
            self.assertIn(
                "profile_photo",
                {row["name"] for row in connection.execute("PRAGMA table_info(users)")},
            )
            self.assertIsNotNone(
                connection.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='project_chunks'"
                ).fetchone()
            )
            self.assertIsNotNone(
                connection.execute(
                    "SELECT 1 FROM sqlite_master "
                    "WHERE type='table' AND name='email_verifications'"
                ).fetchone()
            )
        backups = list(Path(self.temp_dir.name).glob("v3.db.pre-v*-*.bak"))
        self.assertEqual(
            {path.name.split(".pre-v", 1)[1].split("-", 1)[0] for path in backups},
            {"5", "6", "7", "8", "9"},
        )

    def test_user_profile_updates_are_validated_and_persisted(self) -> None:
        updated = self.database.update_user_profile(
            self.user_id, "Alice Updated", "data:image/jpeg;base64,abc"
        )

        self.assertEqual(updated["username"], "Alice Updated")
        self.assertEqual(updated["profile_photo"], "data:image/jpeg;base64,abc")
        self.assertEqual(
            self.database.get_user(self.user_id)["profile_photo"],
            "data:image/jpeg;base64,abc",
        )
        with self.assertRaisesRegex(ValueError, "username is required"):
            self.database.update_user_profile(self.user_id, " ", None)

    def test_v2_migration_adds_publication_time_and_comment_limit(self) -> None:
        legacy_path = Path(self.temp_dir.name) / "v2.db"
        connection = sqlite3.connect(legacy_path)
        connection.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                website_url TEXT,
                repository_url TEXT,
                visibility TEXT NOT NULL DEFAULT 'public',
                status TEXT NOT NULL DEFAULT 'draft',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
                text TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            INSERT INTO users (username, email, password_hash)
            VALUES ('alice', 'alice@example.com', 'hash');
            INSERT INTO projects (user_id, title, description, category, status)
            VALUES (1, 'Portfolio', 'A sample project', 'models', 'published');
            INSERT INTO comments (project_id, user_id, text)
            VALUES (1, 1, 'A saved comment');
            PRAGMA user_version=2;
            """
        )
        connection.close()

        migrated = Database(legacy_path)

        project = migrated.get_project(1)
        self.assertEqual(project["published_at"], project["created_at"])
        self.assertEqual(
            migrated.list_project_comments(1)[0]["text"], "A saved comment"
        )
        with migrated._connect() as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO comments (project_id, user_id, text) VALUES (1, 1, ?)",
                    ("x" * 501,),
                )
        backups = list(Path(self.temp_dir.name).glob("v2.db.pre-v3-*.bak"))
        self.assertEqual(len(backups), 1)

    def test_email_is_unique_case_insensitively(self) -> None:
        with self.assertRaises(sqlite3.IntegrityError):
            self.database.create_user("another", "alice@example.com", "hash")


if __name__ == "__main__":
    unittest.main()
