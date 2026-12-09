import tempfile
import unittest
from pathlib import Path

from database import Database
from scripts.import_firebase_users import _extract_users, import_users


class FirebaseImportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Database(Path(self.temp_dir.name) / "site.db")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_imports_profiles_without_firebase_password_hashes(self) -> None:
        users = [
            {
                "localId": "firebase-user-id",
                "email": "Legacy@Example.com",
                "displayName": "Legacy User",
                "photoUrl": "https://example.com/avatar.png",
                "passwordHash": "firebase-scrypt-hash",
                "salt": "firebase-salt",
            },
            {"email": "legacy@example.com", "displayName": "Duplicate"},
            {"email": "disabled@example.com", "disabled": True},
            {"displayName": "No email"},
        ]

        imported, skipped = import_users(users, self.database)

        self.assertEqual((imported, skipped), (1, 3))
        account = self.database.get_user_by_email("legacy@example.com")
        self.assertEqual(account["is_active"], 0)
        self.assertEqual(account["profile_photo"], "https://example.com/avatar.png")
        self.assertTrue(account["password_hash"].startswith("pbkdf2_sha256$"))
        self.assertNotIn("firebase-scrypt-hash", account["password_hash"])
        self.assertNotIn("firebase-salt", account["password_hash"])

    def test_user_export_accepts_list_and_users_object_shapes(self) -> None:
        record = {"email": "person@example.com"}
        self.assertEqual(_extract_users([record]), [record])
        self.assertEqual(_extract_users({"users": [record]}), [record])
        with self.assertRaisesRegex(ValueError, "users list"):
            _extract_users({"accounts": [record]})


if __name__ == "__main__":
    unittest.main()
