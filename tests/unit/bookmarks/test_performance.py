# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,disable=missing-class-docstring,invalid-name

import os
import tempfile
import time

from searx.bookmarks.storage import BookmarkDB
from tests import SearxTestCase

# The requirement is that loading the (paged) bookmark list for a user with
# 10.000 bookmarks completes below one second.  A single page only contains
# `page_size` rows and is served from the user/time covering index.
BOOKMARK_COUNT = 10_000
LIST_BUDGET_SECONDS = 1.0


class BookmarkPerformanceTestCase(SearxTestCase):
    def setUp(self):
        super().setUp()
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(self.db_path)
        self.db = BookmarkDB(self.db_path)
        self.user_id = self.db.create_account("hoarder", "hash", "salt")
        # bulk insert in one transaction to keep the setup fast
        with self.db.DB:
            for i in range(BOOKMARK_COUNT):
                site = f"site{i % 200}.example.com"
                self.db.DB.execute(
                    """
                    INSERT INTO bookmarks (user_id, url, title, content, site, note)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        self.user_id,
                        f"https://{site}/article-{i}",
                        f"Title {i}",
                        f"Summary {i}",
                        site,
                        f"note {i % 50}",
                    ),
                )

    def tearDown(self):
        from searx.sqlitedb import THREAD_LOCAL  # pylint: disable=import-outside-toplevel

        session = THREAD_LOCAL.DBSession_map.pop(self.db_path, None)
        if session is not None and session._conn is not None:  # pylint: disable=protected-access
            session._conn.close()  # pylint: disable=protected-access
        for path in (self.db_path, self.db_path + "-wal", self.db_path + "-shm"):
            if os.path.exists(path):
                os.unlink(path)
        super().tearDown()

    def test_list_page_with_ten_thousand_bookmarks_is_fast(self):
        # warm up the schema/statements, then measure the actual list query
        self.db.list_bookmarks(self.user_id, page=1, page_size=50)

        start = time.perf_counter()
        rows, total = self.db.list_bookmarks(self.user_id, page=1, page_size=50)
        elapsed = time.perf_counter() - start

        self.assertEqual(total, BOOKMARK_COUNT)
        self.assertEqual(len(rows), 50)
        self.assertLess(elapsed, LIST_BUDGET_SECONDS, f"list took {elapsed:.3f}s")

    def test_deep_page_and_site_filter_are_fast(self):
        start = time.perf_counter()
        rows, total = self.db.list_bookmarks(self.user_id, page=100, page_size=50)
        list_elapsed = time.perf_counter() - start
        self.assertEqual(total, BOOKMARK_COUNT)
        self.assertEqual(len(rows), 50)
        self.assertLess(list_elapsed, LIST_BUDGET_SECONDS)

        start = time.perf_counter()
        filtered, filtered_total = self.db.list_bookmarks(self.user_id, site="site7.example.com", page=1, page_size=50)
        filter_elapsed = time.perf_counter() - start
        self.assertEqual(filtered_total, BOOKMARK_COUNT // 200)
        self.assertTrue(all(row["site"] == "site7.example.com" for row in filtered))
        self.assertLess(filter_elapsed, LIST_BUDGET_SECONDS)

        start = time.perf_counter()
        sites = self.db.list_sites(self.user_id)
        sites_elapsed = time.perf_counter() - start
        self.assertEqual(len(sites), 200)
        self.assertLess(sites_elapsed, LIST_BUDGET_SECONDS)
