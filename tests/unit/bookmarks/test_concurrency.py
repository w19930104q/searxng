# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,disable=missing-class-docstring,invalid-name

import os
import tempfile
import threading

import searx
import searx.webapp
from searx.bookmarks import reset as reset_bookmark_db
from searx.bookmarks.views import bp as _bookmark_bp
from tests import SearxTestCase

if "bookmarks" not in searx.webapp.app.blueprints:
    searx.webapp.app.register_blueprint(_bookmark_bp)


class BookmarkConcurrencyTestCase(SearxTestCase):
    """Drive add/remove through the HTTP layer with real threads to prove
    concurrent bookmark and unbookmark operations are not lost."""

    def setUp(self):
        super().setUp()
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(self.db_path)
        self._original = dict(searx.settings["bookmarks"])
        searx.settings["bookmarks"]["enabled"] = True
        searx.settings["bookmarks"]["db_url"] = self.db_path
        searx.settings["bookmarks"]["max_per_user"] = 100_000
        reset_bookmark_db()
        self.client = searx.webapp.app.test_client()
        self.client.post(
            "/bookmarks/register",
            data={"username": "racer", "password": "supersecret"},
        )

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

    def test_parallel_adds_all_persist(self):
        errors: list[Exception] = []

        def worker(base: int):
            # every thread gets its own test client (and therefore its own
            # cookie jar), but reuses the same account via a fresh login
            local_client = searx.webapp.app.test_client()
            local_client.post(
                "/bookmarks/login",
                data={"username": "racer", "password": "supersecret"},
            )
            try:
                for i in range(base, base + 25):
                    response = local_client.post(
                        "/bookmarks/api/add",
                        json={
                            "url": f"https://race.test/{i}",
                            "title": f"Title {i}",
                            "content": "summary",
                        },
                    )
                    assert response.status_code in (200, 201), response.data
            except Exception as exc:  # pylint: disable=broad-except
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(base,)) for base in (0, 25, 50, 75)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        total = self.client.get("/bookmarks/api/list?page_size=1").get_json()["total"]
        self.assertEqual(total, 100)

    def test_concurrent_add_and_remove_of_same_url_converges(self):
        url = "https://same.test/only"
        outcomes: list[str] = []
        lock = threading.Lock()

        def adder():
            client = searx.webapp.app.test_client()
            client.post("/bookmarks/login", data={"username": "racer", "password": "supersecret"})
            for _ in range(10):
                client.post(
                    "/bookmarks/api/add",
                    json={"url": url, "title": "t", "content": "c"},
                )

        def remover():
            client = searx.webapp.app.test_client()
            client.post("/bookmarks/login", data={"username": "racer", "password": "supersecret"})
            for _ in range(10):
                response = client.post("/bookmarks/api/remove", json={"url": url})
                with lock:
                    outcomes.append("removed" if response.status_code == 200 else "missing")

        threads = [threading.Thread(target=adder), threading.Thread(target=remover)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        # the row is either present once or absent, never duplicated or corrupt
        state = self.client.get("/bookmarks/api/state", query_string={"urls": [url]}).get_json()
        self.assertLessEqual(len(state["bookmarked"]), 1)
        # every successful remove really deleted the row (no phantom counts)
        total = self.client.get("/bookmarks/api/list?page_size=1").get_json()["total"]
        self.assertIn(total, (0, 1))
        self.assertEqual(total, len(state["bookmarked"]))
