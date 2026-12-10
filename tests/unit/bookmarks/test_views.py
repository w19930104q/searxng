# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,disable=missing-class-docstring,invalid-name

import os
import tempfile

import babel
from mock import Mock

import searx
import searx.webapp
from searx.bookmarks import auth, get_db, reset as reset_bookmark_db
from searx.bookmarks.views import bp as _bookmark_bp
from searx.result_types._base import MainResult
from tests import SearxTestCase

# Flask refuses to register a blueprint after the first request was handled.
# In the default test settings the feature is disabled (so webapp does not
# register the blueprint itself); register it once at import time and rely on
# the per-request guard to return 404 while `bookmarks.enabled` is False.
if "bookmarks" not in searx.webapp.app.blueprints:
    searx.webapp.app.register_blueprint(_bookmark_bp)


class BookmarkViewsTestCase(SearxTestCase):
    def setUp(self):
        super().setUp()
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(self.db_path)
        # switch the feature on and point it at the temporary database
        self._original = dict(searx.settings["bookmarks"])
        searx.settings["bookmarks"]["enabled"] = True
        searx.settings["bookmarks"]["db_url"] = self.db_path
        searx.settings["bookmarks"]["max_per_user"] = 100
        reset_bookmark_db()
        self.app = searx.webapp.app
        self.client = self.app.test_client()

    def tearDown(self):
        from searx.sqlitedb import THREAD_LOCAL  # pylint: disable=import-outside-toplevel

        reset_bookmark_db()
        session = THREAD_LOCAL.DBSession_map.pop(self.db_path, None)
        if session is not None and session._conn is not None:  # pylint: disable=protected-access
            session._conn.close()  # pylint: disable=protected-access
        for path in (self.db_path, self.db_path + "-wal", self.db_path + "-shm"):
            if os.path.exists(path):
                os.unlink(path)
        searx.settings["bookmarks"].update(self._original)
        super().tearDown()

    def _register(self, username="alice", password="supersecret"):
        return self.client.post(
            "/bookmarks/register",
            data={"username": username, "password": password},
            follow_redirects=False,
        )

    # ------------------------------------------------------------- account flow

    def test_feature_disabled_returns_404(self):
        searx.settings["bookmarks"]["enabled"] = False
        response = self.client.get("/bookmarks/")
        self.assertEqual(response.status_code, 404)
        response = self.client.get("/bookmarks/api/list")
        self.assertEqual(response.status_code, 404)

    def test_register_login_logout(self):
        response = self._register()
        self.assertEqual(response.status_code, 303)
        self.assertIn(auth.SESSION_COOKIE_NAME, response.headers.get("Set-Cookie", ""))
        # a logged in user lands on the list page
        self.assertEqual(self.client.get("/bookmarks/").status_code, 200)

        # duplicate username is rejected
        response = self._register()
        self.assertEqual(response.status_code, 400)

        logout = self.client.post("/bookmarks/logout")
        self.assertEqual(logout.status_code, 303)
        # back to the login form
        page = self.client.get("/bookmarks/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Create an account", page.data)

    def test_login_with_wrong_password_is_rejected(self):
        self._register()
        self.client.post("/bookmarks/logout")
        response = self.client.post(
            "/bookmarks/login",
            data={"username": "alice", "password": "wrong-password"},
        )
        self.assertEqual(response.status_code, 401)

    def test_input_validation(self):
        response = self.client.post("/bookmarks/register", data={"username": "ab", "password": "supersecret"})
        self.assertEqual(response.status_code, 400)
        response = self.client.post("/bookmarks/register", data={"username": "charlie", "password": "short"})
        self.assertEqual(response.status_code, 400)

    def test_session_token_is_signed_and_expiry_is_enforced(self):
        self._register()
        token = self.client.get_cookie(auth.SESSION_COOKIE_NAME).value
        # a tampered token is rejected
        forged = token[:-2] + ("aa" if not token.endswith("aa") else "bb")
        self.assertIsNone(auth.parse_session(forged))
        self.assertIsNone(auth.parse_session("not-a-token"))
        self.assertIsNone(auth.parse_session(None))
        # an expired token is rejected
        expired = auth.issue_session(1, now=0)
        self.assertIsNone(auth.parse_session(expired))

    # ------------------------------------------------------------------ JSON API

    def test_api_requires_authentication(self):
        response = self.client.get("/bookmarks/api/list")
        self.assertEqual(response.status_code, 401)
        response = self.client.post("/bookmarks/api/add", json={"url": "https://x.test"})
        self.assertEqual(response.status_code, 401)

    def test_add_list_state_and_delete(self):
        self._register()
        payload = {
            "url": "https://example.org/article",
            "title": "Snapshot title",
            "content": "Snapshot summary",
        }
        response = self.client.post("/bookmarks/api/add", json=payload)
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["created"])

        # adding the same URL again is idempotent and keeps the snapshot
        again = self.client.post(
            "/bookmarks/api/add",
            json={**payload, "title": "Changed title", "content": "Changed summary"},
        )
        self.assertEqual(again.status_code, 200)
        self.assertFalse(again.get_json()["created"])

        listing = self.client.get("/bookmarks/api/list").get_json()
        self.assertEqual(listing["total"], 1)
        bookmark = listing["bookmarks"][0]
        self.assertEqual(bookmark["title"], "Snapshot title")
        self.assertEqual(bookmark["content"], "Snapshot summary")
        self.assertEqual(bookmark["site"], "example.org")
        bookmark_id = bookmark["id"]

        state = self.client.get(
            "/bookmarks/api/state",
            query_string={"urls": [payload["url"], "https://other.test/missing"]},
        ).get_json()
        self.assertIn(payload["url"], state["bookmarked"])
        self.assertEqual(state["bookmarked"][payload["url"]]["id"], bookmark_id)

        note = self.client.post(f"/bookmarks/api/{bookmark_id}/note", json={"note": "read later"})
        self.assertEqual(note.status_code, 200)
        self.assertEqual(note.get_json()["note"], "read later")

        removed = self.client.delete(f"/bookmarks/api/{bookmark_id}")
        self.assertEqual(removed.status_code, 200)
        self.assertEqual(self.client.get("/bookmarks/api/list").get_json()["total"], 0)

    def test_remove_by_url(self):
        self._register()
        self.client.post(
            "/bookmarks/api/add",
            json={"url": "https://example.org/a", "title": "t", "content": "c"},
        )
        response = self.client.post("/bookmarks/api/remove", json={"url": "https://example.org/a"})
        self.assertEqual(response.status_code, 200)
        missing = self.client.post("/bookmarks/api/remove", json={"url": "https://example.org/a"})
        self.assertEqual(missing.status_code, 404)

    def test_add_validates_url(self):
        self._register()
        response = self.client.post("/bookmarks/api/add", json={"url": ""})
        self.assertEqual(response.status_code, 400)
        response = self.client.post("/bookmarks/api/add", json={"url": "javascript:alert(1)"})
        self.assertEqual(response.status_code, 400)
        response = self.client.post("/bookmarks/api/add", json={"url": "ftp://example.org/file"})
        self.assertEqual(response.status_code, 400)

    def test_sites_endpoint(self):
        self._register()
        for i in range(2):
            self.client.post(
                "/bookmarks/api/add",
                json={"url": f"https://a.test/{i}", "title": "t", "content": "c"},
            )
        self.client.post(
            "/bookmarks/api/add",
            json={"url": "https://b.test/1", "title": "t", "content": "c"},
        )
        sites = self.client.get("/bookmarks/api/sites").get_json()["sites"]
        counts = {entry["site"]: entry["count"] for entry in sites}
        self.assertEqual(counts, {"a.test": 2, "b.test": 1})

    def test_list_page_renders_bookmarks(self):
        self._register()
        self.client.post(
            "/bookmarks/api/add",
            json={"url": "https://example.org/a", "title": "Hello", "content": "World"},
        )
        page = self.client.get("/bookmarks/")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Hello", page.data)
        self.assertIn(b"World", page.data)
        # the list page renders saved snapshots, not result-page toggle buttons
        self.assertNotIn(b"bookmark-toggle", page.data)

    def test_user_isolation_between_accounts(self):
        self._register("alice", "supersecret")
        self.client.post(
            "/bookmarks/api/add",
            json={"url": "https://alice.test/1", "title": "a", "content": "a"},
        )
        self.client.post("/bookmarks/logout")
        self._register("bob", "supersecret")
        listing = self.client.get("/bookmarks/api/list").get_json()
        self.assertEqual(listing["total"], 0)

    def test_limit_returns_409(self):
        self._register()
        searx.settings["bookmarks"]["max_per_user"] = 1
        first = self.client.post(
            "/bookmarks/api/add",
            json={"url": "https://x.test/1", "title": "t", "content": "c"},
        )
        self.assertEqual(first.status_code, 201)
        overflow = self.client.post(
            "/bookmarks/api/add",
            json={"url": "https://x.test/2", "title": "t", "content": "c"},
        )
        self.assertEqual(overflow.status_code, 409)

    def test_db_singleton_is_reused(self):
        self.assertIs(get_db(), get_db())

    def test_bookmark_button_renders_on_search_results(self):
        results = [
            MainResult(
                title="Result title",
                url="http://first.test.xyz/article",
                content="Result summary",
                engine="demo",
            )
        ]
        for result in results:
            result.normalize_result_fields()

        def search_mock(search_self, *_args):
            search_self.result_container = Mock(
                get_ordered_results=lambda: results,
                answers={},
                corrections=set(),
                suggestions=set(),
                infoboxes=[],
                unresponsive_engines=set(),
                results=results,
                results_length=lambda: len(results),
                get_timings=lambda: [],
                redirect_url=None,
                engine_data={},
            )
            search_self.search_query.locale = babel.Locale.parse("en-US", sep="-")

        self.setattr4test(searx.search.Search, "search", search_mock)

        # anonymous: the button is rendered but not marked as authenticated
        page = self.client.post("/search", data={"q": "test"})
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"bookmark-toggle", page.data)
        self.assertNotIn(b"bookmark-toggle is-authed", page.data)
        self.assertIn(b'data-bookmark-content="Result summary"', page.data)

        # after sign-in the same button carries the authenticated marker
        self._register()
        page = self.client.post("/search", data={"q": "test"})
        self.assertIn(b"bookmark-toggle is-authed", page.data)
