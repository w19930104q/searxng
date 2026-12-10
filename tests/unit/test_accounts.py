# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,disable=missing-class-docstring,invalid-name

import os
import tempfile
import threading
import time

import searx
import searx.accounts
import searx.webapp
from searx.accounts import (
    AccountDB,
    AuthError,
    PasswordTooWeakError,
    RateLimitError,
    UserExistsError,
    UsernameInvalidError,
)
from tests import SearxTestCase


class AccountDBTestCase(SearxTestCase):
    """Tests of the account database (searx.accounts.AccountDB)."""

    def setUp(self):
        super().setUp()
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(self.db_path)  # let SQLiteAppl create it fresh
        self.db = AccountDB(self.db_path)
        self.db.DB  # pylint: disable=pointless-statement  # trigger schema init
        # faster password hashing for the tests
        self.setattr4test(searx.accounts, "generate_password_hash", lambda pw: "plain:" + pw)

        def check(pw_hash, pw):
            return pw_hash == "plain:" + pw

        self.setattr4test(searx.accounts, "check_password_hash", check)

    def tearDown(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(self.db_path + suffix)
            except OSError:
                pass
        super().tearDown()

    def test_register_and_login(self):
        self.db.create_user("alice", "password123")
        token = self.db.login("alice", "password123", "10.0.0.1")
        self.assertEqual(self.db.get_session_user(token), "alice")

    def test_register_username_case_insensitive(self):
        self.db.create_user("Alice", "password123")
        with self.assertRaises(UserExistsError):
            self.db.create_user("ALICE", "password123")
        token = self.db.login("alice", "password123", "10.0.0.1")
        self.assertEqual(self.db.get_session_user(token), "Alice")

    def test_register_invalid_username(self):
        for name in ("", "ab", "a" * 33, "bad name", "bad;name", "bad/name"):
            with self.assertRaises(UsernameInvalidError, msg=name):
                self.db.create_user(name, "password123")

    def test_register_weak_password(self):
        with self.assertRaises(PasswordTooWeakError):
            self.db.create_user("alice", "short")

    def test_login_wrong_password(self):
        self.db.create_user("alice", "password123")
        with self.assertRaises(AuthError):
            self.db.login("alice", "wrong-password", "10.0.0.1")

    def test_login_unknown_user(self):
        # unknown users are indistinguishable from a wrong password
        with self.assertRaises(AuthError):
            self.db.login("nobody", "password123", "10.0.0.1")

    def test_login_rate_limit_per_account(self):
        self.db.create_user("alice", "password123")
        for _ in range(AccountDB.MAX_FAILED_LOGINS):
            with self.assertRaises(AuthError):
                self.db.login("alice", "wrong-password", "10.0.0.1")
        # account is locked now, even from another IP and even with the
        # correct password
        with self.assertRaises(RateLimitError):
            self.db.login("alice", "password123", "10.0.0.2")

    def test_login_rate_limit_per_ip(self):
        self.db.create_user("alice", "password123")
        for _ in range(AccountDB.MAX_FAILED_LOGINS):
            with self.assertRaises(AuthError):
                self.db.login("alice", "wrong-password", "10.0.0.9")
        with self.assertRaises(RateLimitError):
            self.db.login("alice", "password123", "10.0.0.9")

    def test_failed_logins_cleared_on_success(self):
        self.db.create_user("alice", "password123")
        for _ in range(AccountDB.MAX_FAILED_LOGINS - 1):
            with self.assertRaises(AuthError):
                self.db.login("alice", "wrong-password", "10.0.0.1")
        self.db.login("alice", "password123", "10.0.0.1")
        # budget is reset: MAX_FAILED_LOGINS - 1 further failures are allowed
        for _ in range(AccountDB.MAX_FAILED_LOGINS - 1):
            with self.assertRaises(AuthError):
                self.db.login("alice", "wrong-password", "10.0.0.1")
        token = self.db.login("alice", "password123", "10.0.0.1")
        self.assertEqual(self.db.get_session_user(token), "alice")

    def test_failed_logins_expire(self):
        self.db.create_user("alice", "password123")
        with self.db.DB as conn:
            conn.execute(
                "INSERT INTO login_attempts (subject, failed_at) VALUES (?, ?)",
                ("u:alice", int(time.time()) - AccountDB.LOGIN_WINDOW - 10),
            )
        self.assertFalse(self.db.is_rate_limited("alice", "10.0.0.1"))

    def test_logout(self):
        self.db.create_user("alice", "password123")
        token = self.db.login("alice", "password123", "10.0.0.1")
        self.db.delete_session(token)
        self.assertIsNone(self.db.get_session_user(token))

    def test_session_expiry(self):
        self.db.create_user("alice", "password123")
        token = self.db.login("alice", "password123", "10.0.0.1")
        with self.db.DB as conn:
            conn.execute("UPDATE sessions SET expires_at = ?", (int(time.time()) - 1,))
        self.assertIsNone(self.db.get_session_user(token))

    def test_change_password_invalidates_sessions(self):
        self.db.create_user("alice", "password123")
        token_a = self.db.login("alice", "password123", "10.0.0.1")
        token_b = self.db.login("alice", "password123", "10.0.0.2")
        self.db.change_password("alice", "password123", "new-password-1")
        # all old sessions are invalid after the password change
        self.assertIsNone(self.db.get_session_user(token_a))
        self.assertIsNone(self.db.get_session_user(token_b))
        # old password no longer works, new one does
        with self.assertRaises(AuthError):
            self.db.login("alice", "password123", "10.0.0.3")
        token_c = self.db.login("alice", "new-password-1", "10.0.0.3")
        self.assertEqual(self.db.get_session_user(token_c), "alice")

    def test_change_password_requires_old_password(self):
        self.db.create_user("alice", "password123")
        with self.assertRaises(AuthError):
            self.db.change_password("alice", "wrong-old-password", "new-password-1")

    def test_preferences_roundtrip(self):
        self.db.create_user("alice", "password123")
        self.assertIsNone(self.db.load_preferences("alice"))
        self.db.save_preferences("alice", "blob-1")
        self.assertEqual(self.db.load_preferences("alice"), "blob-1")

    def test_preferences_last_write_wins(self):
        # Two sessions saving concurrently: the last committed save wins and
        # no intermediate/old value can reappear.
        self.db.create_user("alice", "password123")
        errors = []

        def save(blob):
            try:
                self.db.save_preferences("alice", blob)
            except Exception as exc:  # pylint: disable=broad-except
                errors.append(exc)

        threads = [threading.Thread(target=save, args=(f"blob-{i}",)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        # exactly one of the written values survived, never a mix or old value
        self.assertIn(self.db.load_preferences("alice"), {f"blob-{i}" for i in range(20)})

        self.db.save_preferences("alice", "final")
        self.assertEqual(self.db.load_preferences("alice"), "final")

    def test_performance_10k_accounts(self):
        # Login and preference read/write stay below 500ms on an instance
        # with 10k accounts.
        now = int(time.time())
        with self.db.DB as conn:
            conn.executemany(
                "INSERT INTO users (username, password_hash, created_at, prefs) VALUES (?, ?, ?, ?)",
                [(f"user{i}", "plain:password123", now, "x" * 2048) for i in range(10_000)],
            )
        self.db.create_user("alice", "password123")

        start = time.monotonic()
        token = self.db.login("alice", "password123", "10.0.0.1")
        login_ms = (time.monotonic() - start) * 1000

        start = time.monotonic()
        self.assertEqual(self.db.get_session_user(token), "alice")
        session_ms = (time.monotonic() - start) * 1000

        start = time.monotonic()
        self.db.save_preferences("alice", "blob")
        write_ms = (time.monotonic() - start) * 1000

        start = time.monotonic()
        self.assertEqual(self.db.load_preferences("alice"), "blob")
        read_ms = (time.monotonic() - start) * 1000

        for name, elapsed in (
            ("login", login_ms),
            ("session lookup", session_ms),
            ("preference write", write_ms),
            ("preference read", read_ms),
        ):
            self.assertLess(elapsed, 500, f"{name} took {elapsed:.1f}ms (> 500ms)")


class AccountsEnabledTestCase(SearxTestCase):
    """The account system is disabled by default and enabled via settings."""

    def test_disabled_by_default(self):
        self.assertFalse(searx.accounts.is_enabled())

    def test_enabled_via_settings(self):
        searx.settings["accounts"]["enable"] = True
        self.addCleanup(searx.settings["accounts"].__setitem__, "enable", False)
        self.assertTrue(searx.accounts.is_enabled())


class AccountViewsTestCase(SearxTestCase):
    """End-to-end tests of the account HTTP routes (searx.webapp)."""

    def setUp(self):
        super().setUp()
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(self.db_path)

        self.addCleanup(searx.settings["accounts"].__setitem__, "enable", False)
        self.addCleanup(searx.settings["accounts"].__setitem__, "db_url", "")
        searx.settings["accounts"]["enable"] = True
        searx.settings["accounts"]["db_url"] = self.db_path

        # faster password hashing for the tests
        self.setattr4test(searx.accounts, "generate_password_hash", lambda pw: "plain:" + pw)
        self.setattr4test(searx.accounts, "check_password_hash", lambda pw_hash, pw: pw_hash == "plain:" + pw)

        self.app = searx.webapp.app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.addCleanup(self._remove_db)

    def _remove_db(self):
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(self.db_path + suffix)
            except OSError:
                pass

    def _register(self, client, username="alice", password="password123"):
        return client.post(
            "/register",
            data={"username": username, "password": password, "password2": password},
        )

    def _login(self, client, username="alice", password="password123"):
        return client.post("/login", data={"username": username, "password": password})

    def test_routes_404_when_disabled(self):
        searx.settings["accounts"]["enable"] = False
        for path in ("/register", "/login", "/logout", "/account"):
            self.assertEqual(self.client.get(path).status_code, 404, path)

    def test_register_login_logout(self):
        result = self._register(self.client)
        self.assertEqual(result.status_code, 302)
        # registered users are signed in right away
        result = self.client.get("/")
        self.assertIn(b"<span>alice</span>", result.data)

        self.client.get("/logout")
        result = self.client.get("/")
        self.assertIn(b"Sign in", result.data)

        result = self._login(self.client)
        self.assertEqual(result.status_code, 302)
        result = self.client.get("/")
        self.assertIn(b"<span>alice</span>", result.data)

    def test_register_duplicate(self):
        self._register(self.client)
        self.client.get("/logout")
        result = self._register(self.client)
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"already taken", result.data)

    def test_login_wrong_password(self):
        self._register(self.client)
        self.client.get("/logout")
        result = self._login(self.client, password="wrong-password")
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Invalid user name or password", result.data)

    def test_login_rate_limited(self):
        self._register(self.client)
        self.client.get("/logout")
        for _ in range(AccountDB.MAX_FAILED_LOGINS):
            self._login(self.client, password="wrong-password")
        result = self._login(self.client)
        self.assertIn(b"Too many failed attempts", result.data)

    def test_anonymous_not_affected(self):
        # anonymous visitors can use the instance and cookie preferences
        result = self.client.get("/")
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Sign in", result.data)
        result = self.client.post("/preferences", data={"simple_style": "dark"})
        self.assertEqual(result.status_code, 302)
        self.assertIn("simple_style=dark", "; ".join(result.headers.getlist("Set-Cookie")))

    def test_preferences_synced_across_devices(self):
        # device 1: register and save preferences (dark style)
        device1 = self.app.test_client()
        self._register(device1)
        result = device1.post("/preferences", data={"simple_style": "dark"})
        self.assertEqual(result.status_code, 302)

        # the preferences are stored server-side
        blob = searx.accounts.get_db().load_preferences("alice")
        self.assertIsNotNone(blob)

        # device 2: no cookies at all, after login the preferences are restored
        device2 = self.app.test_client()
        result = device2.get("/")
        self.assertIn(b"theme-auto", result.data)
        self._login(device2)
        result = device2.get("/")
        self.assertIn(b"theme-dark", result.data)

    def test_preferences_last_save_wins_two_sessions(self):
        device1 = self.app.test_client()
        device2 = self.app.test_client()
        self._register(device1)
        self._login(device2)

        device1.post("/preferences", data={"simple_style": "dark"})
        device2.post("/preferences", data={"simple_style": "light"})

        # the last save wins on both devices
        result = device1.get("/")
        self.assertIn(b"theme-light", result.data)
        result = device2.get("/")
        self.assertIn(b"theme-light", result.data)

    def test_change_password_invalidates_other_sessions(self):
        device1 = self.app.test_client()
        device2 = self.app.test_client()
        self._register(device1)
        self._login(device2)

        result = device1.post(
            "/account",
            data={"old_password": "password123", "password": "new-password-1", "password2": "new-password-1"},
        )
        self.assertEqual(result.status_code, 302)

        # device 2 is signed out now
        result = device2.get("/")
        self.assertIn(b"Sign in", result.data)
        # device 1 is still signed in (fresh session was issued)
        result = device1.get("/")
        self.assertIn(b"<span>alice</span>", result.data)
        # login with the new password works
        device3 = self.app.test_client()
        self.assertEqual(self._login(device3, password="new-password-1").status_code, 302)

    def test_account_requires_login(self):
        result = self.client.get("/account")
        self.assertEqual(result.status_code, 302)
        self.assertIn("/login", result.location)
