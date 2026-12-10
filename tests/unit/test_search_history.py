# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,disable=missing-class-docstring,invalid-name

import tempfile
import unittest
from pathlib import Path
from timeit import default_timer
from unittest.mock import Mock

import babel

import searx.search
import searx.webapp
from searx import search_history as sh
from tests import SearxTestCase


class SearchHistoryStoreTests(unittest.TestCase):
    def test_crud_isolation_and_privacy_columns(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = sh.SearchHistoryStore(str(Path(tmp_dir) / "history.db"))
            self.addCleanup(store.close)

            first = store.create_user("alice", "password123")
            second = store.create_user("bob", "password123")
            self.assertIsNotNone(store.authenticate("alice", "password123"))
            self.assertIsNone(store.authenticate("alice", "wrong-password"))

            entry = store.record_query(first["id"], "  冷门结果   关键词 ")
            self.assertIsNotNone(entry)
            self.assertEqual("冷门结果 关键词", entry["query"])
            store.record_query(first["id"], "another query")
            store.record_query(second["id"], "bob query")

            _first_entries, first_total = store.list_entries(first["id"])
            second_entries, second_total = store.list_entries(second["id"])
            self.assertEqual(first_total, 2)
            self.assertEqual(second_total, 1)
            self.assertEqual({item["query"] for item in second_entries}, {"bob query"})

            bob_entry_id = second_entries[0]["id"]
            self.assertFalse(store.delete_entry(first["id"], bob_entry_id))
            self.assertEqual(store.clear_entries(first["id"]), 2)
            self.assertEqual(store.list_entries(first["id"])[1], 0)
            self.assertEqual(store.list_entries(second["id"])[1], 1)

            columns = store.table_columns("search_history")
            for forbidden in (
                "ip",
                "ip_address",
                "remote_addr",
                "user_agent",
                "ua",
                "referer",
                "referrer",
                "session_id",
                "cookie",
                "email",
                "username",
                "password",
            ):
                self.assertNotIn(forbidden, columns)

    def test_five_thousand_entries_list_within_one_second(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = sh.SearchHistoryStore(str(Path(tmp_dir) / "history.db"))
            self.addCleanup(store.close)
            user = store.create_user("perf", "password123")
            for index in range(5000):
                store.record_query(user["id"], f"冷门查询 {index:04d} 结果")

            started = default_timer()
            entries, total = store.list_entries(user["id"], limit=5000)
            elapsed = default_timer() - started

            self.assertEqual(total, 5000)
            self.assertEqual(len(entries), 5000)
            self.assertLess(elapsed, 1.0, f"list took {elapsed:.3f}s")
            self.assertEqual(entries[0]["query"], "冷门查询 4999 结果")

            started = default_timer()
            self.assertTrue(store.delete_entry(user["id"], entries[0]["id"]))
            delete_elapsed = default_timer() - started
            self.assertLess(delete_elapsed, 0.1)
            self.assertEqual(store.list_entries(user["id"], limit=5000)[1], 4999)

    def test_disable_keeps_or_clears_old_history(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            store = sh.SearchHistoryStore(str(Path(tmp_dir) / "history.db"))
            self.addCleanup(store.close)
            user = store.create_user("privacy", "password123")
            store.record_query(user["id"], "keep me")
            store.record_query(user["id"], "also keep")

            result = store.set_recording(user["id"], False, clear_history=False)
            self.assertFalse(result["recording_enabled"])
            self.assertEqual(result["cleared"], 0)
            self.assertFalse(store.is_recording_enabled(user["id"]))
            self.assertEqual(store.list_entries(user["id"])[1], 2)

            result = store.set_recording(user["id"], False, clear_history=True)
            self.assertEqual(result["cleared"], 2)
            self.assertEqual(store.list_entries(user["id"])[1], 0)

            store.set_recording(user["id"], True)
            self.assertTrue(store.is_recording_enabled(user["id"]))
            store.record_query(user["id"], "new after re-enable")
            self.assertEqual(store.list_entries(user["id"])[1], 1)


class SearchHistoryWebAppTests(SearxTestCase):
    def setUp(self):
        super().setUp()

        self.tmp_dir = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.addCleanup(self.tmp_dir.cleanup)
        self.store = sh.configure_store(str(Path(self.tmp_dir.name) / "search-history.db"))
        self.addCleanup(sh.reset_store)
        self.user = self.store.create_user("alice", "password123")

        def dummy_search(search_self, *args, **kwargs):  # pylint: disable=unused-argument
            search_self.result_container = Mock(
                get_ordered_results=lambda: [],
                answers={},
                corrections=set(),
                suggestions=set(),
                infoboxes=[],
                unresponsive_engines=set(),
                results=[],
                results_length=lambda: 0,
                get_timings=lambda: [],
                redirect_url=None,
                engine_data={},
            )
            search_self.search_query.locale = babel.Locale.parse("en-US", sep="-")

        self.setattr4test(searx.search.Search, "search", dummy_search)

    def login(self, client=None, password="password123"):
        client = client or self.client
        response = client.post(
            "/search-history/login",
            data={"username": "alice", "password": password},
        )
        self.assertEqual(response.status_code, 302)
        return response

    def test_anonymous_user_is_redirected_to_login(self):
        client = self.app.test_client()
        response = client.get("/search-history")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/search-history/login", response.location)

        api_response = client.get("/search-history/api/entries")
        self.assertEqual(api_response.status_code, 401)
        self.assertEqual(api_response.get_json()["error"], "authentication_required")

        login_page = client.get("/search-history/login")
        self.assertEqual(login_page.status_code, 200)
        self.assertIn(b"Search history", login_page.data)

    def test_invalid_login_is_rejected(self):
        response = self.client.post(
            "/search-history/login",
            data={"username": "alice", "password": "wrong-password"},
        )
        self.assertEqual(response.status_code, 401)
        self.assertIn(b"Invalid username or password.", response.data)

    def test_search_records_list_delete_clear_and_disable_choices(self):  # pylint: disable=too-many-statements
        self.store.record_query(self.user["id"], "白天查过的冷门结果")
        self.login()

        page = self.client.get("/search-history")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(page.headers.get("Cache-Control"), "no-store")
        self.assertIn("白天查过的冷门结果".encode(), page.data)
        self.assertIn(b'data-history-toggle', page.data)
        self.assertIn(b'data-root="/search-history"', page.data)
        self.assertIn(b'search-history.js', page.data)

        entries_response = self.client.get("/search-history/api/entries?limit=5000")
        self.assertEqual(entries_response.status_code, 200)
        self.assertEqual(entries_response.headers.get("Cache-Control"), "no-store")
        payload = entries_response.get_json()
        self.assertEqual(payload["total"], 1)
        entry_id = payload["items"][0]["id"]

        search_response = self.client.post("/search", data={"q": "晚上想不起来的关键词"})
        self.assertEqual(search_response.status_code, 200)
        entries = self.client.get("/search-history/api/entries").get_json()["items"]
        queries = {item["query"] for item in entries}
        self.assertIn("晚上想不起来的关键词", queries)
        self.assertEqual(len(entries), 2)

        delete_response = self.client.delete(f"/search-history/api/entries/{entry_id}")
        self.assertEqual(delete_response.status_code, 200)
        self.assertTrue(delete_response.get_json()["ok"])
        remaining = self.client.get("/search-history/api/entries").get_json()
        self.assertEqual(remaining["total"], 1)
        self.assertEqual(remaining["items"][0]["query"], "晚上想不起来的关键词")

        missing_delete = self.client.delete(f"/search-history/api/entries/{entry_id}")
        self.assertEqual(missing_delete.status_code, 404)

        disable_keep = self.client.put(
            "/search-history/api/settings",
            json={"enabled": False, "clear_history": False},
        )
        self.assertEqual(disable_keep.status_code, 200)
        self.assertFalse(disable_keep.get_json()["settings"]["recording_enabled"])

        blocked_search = self.client.post("/search", data={"q": "关闭记录后不应入库"})
        self.assertEqual(blocked_search.status_code, 200)
        settings_payload = self.client.get("/search-history/api/entries").get_json()
        self.assertEqual(settings_payload["total"], 1)
        self.assertEqual(settings_payload["items"][0]["query"], "晚上想不起来的关键词")
        self.assertFalse(settings_payload["recording_enabled"])

        disable_clear = self.client.put(
            "/search-history/api/settings",
            json={"enabled": False, "clear_history": True},
        )
        self.assertEqual(disable_clear.status_code, 200)
        self.assertEqual(disable_clear.get_json()["settings"]["cleared"], 1)
        cleared = self.client.get("/search-history/api/entries").get_json()
        self.assertEqual(cleared["total"], 0)
        self.assertEqual(cleared["items"], [])

        enable = self.client.put("/search-history/api/settings", json={"enabled": True})
        self.assertEqual(enable.status_code, 200)
        self.client.post("/search", data={"q": "重新开启后的新搜索"})
        enabled_entries = self.client.get("/search-history/api/entries").get_json()
        self.assertEqual(enabled_entries["total"], 1)
        self.assertTrue(enabled_entries["recording_enabled"])

        clear_response = self.client.post("/search-history/api/clear")
        self.assertEqual(clear_response.status_code, 200)
        self.assertEqual(clear_response.get_json()["deleted"], 1)
        self.assertEqual(self.client.get("/search-history/api/entries").get_json()["total"], 0)

        logout = self.client.post("/search-history/logout")
        self.assertEqual(logout.status_code, 302)
        self.assertEqual(self.client.get("/search-history/api/entries").status_code, 401)

    def test_form_delete_works_without_javascript(self):
        entry = self.store.record_query(self.user["id"], "no javascript entry")
        self.login()

        response = self.client.post(f"/search-history/entries/{entry['id']}/delete")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/search-history", response.location)
        self.assertEqual(self.store.list_entries(self.user["id"])[1], 0)

    def test_five_thousand_api_list_is_fast(self):
        self.login()
        for index in range(5000):
            self.store.record_query(self.user["id"], f"API performance query {index:04d}")

        started = default_timer()
        response = self.client.get("/search-history/api/entries?limit=5000")
        elapsed = default_timer() - started
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["total"], 5000)
        self.assertEqual(len(payload["items"]), 5000)
        self.assertLess(elapsed, 1.0, f"HTTP list took {elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
