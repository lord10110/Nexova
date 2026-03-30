"""Tests for dashboard/auth_system.py — User auth, RBAC, email verification."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dashboard.auth_system import (
    _hash_password, _verify_password, _create_token, _verify_token,
    UserDB, EmailVerifier, ROLES,
)


class TestPasswordHashing(unittest.TestCase):
    def test_hash_and_verify(self):
        h, s = _hash_password("MySecurePass123!")
        self.assertTrue(_verify_password("MySecurePass123!", h, s))

    def test_wrong_password(self):
        h, s = _hash_password("correct")
        self.assertFalse(_verify_password("wrong", h, s))

    def test_different_salts(self):
        h1, s1 = _hash_password("same")
        h2, s2 = _hash_password("same")
        self.assertNotEqual(s1, s2)
        self.assertNotEqual(h1, h2)


class TestTokens(unittest.TestCase):
    def test_create_and_verify(self):
        token = _create_token(1, "test@test.com", "admin")
        payload = _verify_token(token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["uid"], 1)
        self.assertEqual(payload["email"], "test@test.com")
        self.assertEqual(payload["role"], "admin")

    def test_invalid_token(self):
        self.assertIsNone(_verify_token("garbage.token"))
        self.assertIsNone(_verify_token(""))
        self.assertIsNone(_verify_token("a.b.c"))

    def test_tampered_token(self):
        token = _create_token(1, "a@b.com", "user")
        tampered = token[:-5] + "XXXXX"
        self.assertIsNone(_verify_token(tampered))


class TestUserDB(unittest.TestCase):
    def setUp(self):
        self.tmpdir = Path(tempfile.mkdtemp())
        self.db = UserDB(self.tmpdir / "users.db")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_default_admin_created(self):
        users = self.db.list_users()
        admins = [u for u in users if u["role"] == "admin"]
        self.assertGreaterEqual(len(admins), 1)

    def test_create_user(self):
        uid = self.db.create_user("test@test.com", "tester", "password123")
        self.assertIsNotNone(uid)
        user = self.db.get_user(uid)
        self.assertEqual(user["email"], "test@test.com")
        self.assertEqual(user["role"], "user")

    def test_duplicate_email(self):
        self.db.create_user("dup@test.com", "user1", "password123")
        uid2 = self.db.create_user("dup@test.com", "user2", "password123")
        self.assertIsNone(uid2)

    def test_duplicate_username(self):
        self.db.create_user("a@test.com", "samename", "password123")
        uid2 = self.db.create_user("b@test.com", "samename", "password123")
        self.assertIsNone(uid2)

    def test_invalid_email(self):
        uid = self.db.create_user("not_an_email", "user1", "password123")
        self.assertIsNone(uid)

    def test_short_password(self):
        uid = self.db.create_user("a@b.com", "user1", "short")
        self.assertIsNone(uid)

    def test_verify_user(self):
        uid = self.db.create_user("v@test.com", "vuser", "password123")
        self.db.verify_user("v@test.com")
        user = self.db.get_user(uid)
        self.assertEqual(user["verified"], 1)

    def test_authenticate_unverified_fails(self):
        self.db.create_user("uv@test.com", "uvuser", "password123")
        result = self.db.authenticate("uv@test.com", "password123")
        self.assertIsNone(result)

    def test_authenticate_verified(self):
        self.db.create_user("ok@test.com", "okuser", "password123")
        self.db.verify_user("ok@test.com")
        result = self.db.authenticate("ok@test.com", "password123")
        self.assertIsNotNone(result)
        self.assertEqual(result["username"], "okuser")

    def test_wrong_password_login(self):
        self.db.create_user("wp@test.com", "wpuser", "password123")
        self.db.verify_user("wp@test.com")
        result = self.db.authenticate("wp@test.com", "wrongpass")
        self.assertIsNone(result)

    def test_update_role(self):
        uid = self.db.create_user("r@test.com", "ruser", "password123")
        self.db.update_role(uid, "manager")
        user = self.db.get_user(uid)
        self.assertEqual(user["role"], "manager")

    def test_invalid_role(self):
        uid = self.db.create_user("ir@test.com", "iruser", "password123")
        self.assertFalse(self.db.update_role(uid, "superadmin"))

    def test_deactivate_activate(self):
        uid = self.db.create_user("da@test.com", "dauser", "password123")
        self.db.verify_user("da@test.com")
        self.db.deactivate_user(uid)
        self.assertIsNone(self.db.authenticate("da@test.com", "password123"))
        self.db.activate_user(uid)
        self.assertIsNotNone(self.db.authenticate("da@test.com", "password123"))

    def test_audit_log(self):
        self.db.log_audit(1, "login", "success", "127.0.0.1")
        logs = self.db.get_audit_log(10)
        self.assertGreaterEqual(len(logs), 1)
        self.assertEqual(logs[0]["action"], "login")

    def test_stats(self):
        s = self.db.stats()
        self.assertIn("total_users", s)
        self.assertIn("by_role", s)
        self.assertGreaterEqual(s["total_users"], 1)

    def test_login_count(self):
        self.db.create_user("lc@test.com", "lcuser", "password123")
        self.db.verify_user("lc@test.com")
        self.db.authenticate("lc@test.com", "password123")
        self.db.authenticate("lc@test.com", "password123")
        user = self.db.get_user_by_email("lc@test.com")
        self.assertEqual(user["login_count"], 2)


class TestEmailVerifier(unittest.TestCase):
    def test_generate_code(self):
        ev = EmailVerifier()
        code = ev.generate_code("test@test.com")
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())

    def test_verify_correct(self):
        ev = EmailVerifier()
        code = ev.generate_code("a@b.com")
        self.assertTrue(ev.verify_code("a@b.com", code))

    def test_verify_wrong(self):
        ev = EmailVerifier()
        ev.generate_code("a@b.com")
        self.assertFalse(ev.verify_code("a@b.com", "000000"))

    def test_verify_consumed(self):
        ev = EmailVerifier()
        code = ev.generate_code("c@d.com")
        ev.verify_code("c@d.com", code)
        self.assertFalse(ev.verify_code("c@d.com", code))

    def test_case_insensitive(self):
        ev = EmailVerifier()
        code = ev.generate_code("Test@Email.COM")
        self.assertTrue(ev.verify_code("test@email.com", code))

    def test_smtp_not_configured(self):
        ev = EmailVerifier()
        ev.user = ""
        self.assertFalse(ev.is_configured)


class TestRoles(unittest.TestCase):
    def test_role_hierarchy(self):
        self.assertGreater(ROLES["admin"], ROLES["manager"])
        self.assertGreater(ROLES["manager"], ROLES["user"])


if __name__ == "__main__":
    unittest.main()
