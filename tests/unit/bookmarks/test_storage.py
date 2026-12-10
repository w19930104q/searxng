# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,disable=missing-class-docstring,invalid-name

import os
import tempfile
import threading

from searx.bookmarks import auth
from searx.bookmarks.storage import BookmarkDB, BookmarkLimitReached
from tests import SearxTestCase


class BookmarkStorageTestCase(SearxTestCase):
    def setUp(self):
        super().setUp()
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.unlink(self.db_path)
        self.db = BookmarkDB(self.db_path)
        self.user_id = self.db.create_account("alice", "hash", "salt")

    def tearDown(self):
        # the storage uses thread-local connections shared with other
        # SQLiteAppl instances; drop only this database's session instead of
        # closing the whole thread-local connection map
        from searx.sqlitedb import THREAD_LOCAL  # pylint: disable=import-outside-toplevel

        session = THREAD_LOCAL.DBSession_map.pop(self.db_path, None)
        if session is not None and session._conn is not None:  # pylint: disable=protected-access
            session._conn.close()  # pylint: disable=protected-access
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)
        for suffix in ("-wal", "-shm"):
            path = self.db_path + suffix
            if os.path.exists(path):
                os.unlink(path)
        super().tearDown()

    def _add(self, idx, note=""):
        return self.db.add_bookmark(
            self.user_id,
            url=f"https://example.com/p/{idx}",
            title=f"Title {idx}",
            content=f"Summary {idx}",
            site="example.com",
            note=note,
        )

    def test_account_and_password_roundtrip(self):
        account = self.db.get_account("alice")
        self.assertEqual(account["id"], self.user_id)
        self.assertIsNone(self.db.get_account("nobody"))
        self.assertEqual(self.db.get_account_by_id(self.user_id)["username"], "alice")

    def test_add_and_snapshot_is_stored(self):
        created = self.db.add_bookmark(
            self.user_id,
            url="https://example.org/a",
            title="Original title",
            content="Original summary",
            site="example.org",
        )
        self.assertTrue(created)
        rows, _ = self.db.list_bookmarks(self.user_id)
        row = self.db.get_bookmark(self.user_id, rows[0]["id"])
        self.assertEqual(row["title"], "Original title")
        self.assertEqual(row["content"], "Original summary")

    def test_duplicate_url_is_idempotent_and_keeps_snapshot(self):
        self.db.add_bookmark(
            self.user_id,
            url="https://example.org/a",
            title="First",
            content="First summary",
            site="example.org",
        )
        created_again = self.db.add_bookmark(
            self.user_id,
            url="https://example.org/a",
            title="Changed",
            content="Changed summary",
            site="example.org",
        )
        self.assertFalse(created_again)
        rows, total = self.db.list_bookmarks(self.user_id)
        self.assertEqual(total, 1)
        # the snapshot taken at save time is preserved
        self.assertEqual(rows[0]["title"], "First")
        self.assertEqual(rows[0]["content"], "First summary")

    def test_update_note_and_delete(self):
        self._add(1)
        rows, _ = self.db.list_bookmarks(self.user_id)
        bookmark_id = rows[0]["id"]
        self.assertTrue(self.db.update_note(self.user_id, bookmark_id, "remember this"))
        self.assertEqual(self.db.get_bookmark(self.user_id, bookmark_id)["note"], "remember this")
        self.assertTrue(self.db.delete_bookmark(self.user_id, bookmark_id))
        self.assertIsNone(self.db.get_bookmark(self.user_id, bookmark_id))
        # deleting twice / an unknown id is reported, not raised
        self.assertFalse(self.db.delete_bookmark(self.user_id, bookmark_id))

    def test_user_isolation(self):
        bob = self.db.create_account("bob", "h", "s")
        self._add(1)
        rows, total = self.db.list_bookmarks(bob)
        self.assertEqual(total, 0)
        self.assertEqual(rows, [])
        # bob cannot touch alice's bookmark
        alice_rows, _ = self.db.list_bookmarks(self.user_id)
        self.assertFalse(self.db.delete_bookmark(bob, alice_rows[0]["id"]))

    def test_list_sorting_time_and_site(self):
        for i in range(5):
            site = "a.test" if i % 2 else "b.test"
            self.db.add_bookmark(
                self.user_id,
                url=f"https://{site}/{i}",
                title=f"T{i}",
                content="c",
                site=site,
            )
        by_time, total = self.db.list_bookmarks(self.user_id, sort="time")
        self.assertEqual(total, 5)
        ids = [row["id"] for row in by_time]
        self.assertEqual(ids, sorted(ids, reverse=True))

        by_site, _ = self.db.list_bookmarks(self.user_id, sort="site")
        sites = [row["site"] for row in by_site]
        self.assertEqual(sites, sorted(sites))

        filtered, total = self.db.list_bookmarks(self.user_id, site="a.test")
        self.assertEqual(total, 2)
        self.assertTrue(all(row["site"] == "a.test" for row in filtered))

    def test_pagination(self):
        for i in range(7):
            self._add(i)
        first, total = self.db.list_bookmarks(self.user_id, page=1, page_size=3)
        second, _ = self.db.list_bookmarks(self.user_id, page=2, page_size=3)
        third, _ = self.db.list_bookmarks(self.user_id, page=3, page_size=3)
        self.assertEqual(total, 7)
        self.assertEqual(len(first), 3)
        self.assertEqual(len(second), 3)
        self.assertEqual(len(third), 1)
        self.assertEqual(
            {row["id"] for row in first} & {row["id"] for row in second},
            set(),
        )

    def test_list_sites_groups_and_counts(self):
        self.db.add_bookmark(self.user_id, url="https://a.test/1", title="", content="", site="a.test")
        self.db.add_bookmark(self.user_id, url="https://a.test/2", title="", content="", site="a.test")
        self.db.add_bookmark(self.user_id, url="https://b.test/1", title="", content="", site="b.test")
        sites = self.db.list_sites(self.user_id)
        counts = {entry["site"]: entry["count"] for entry in sites}
        self.assertEqual(counts, {"a.test": 2, "b.test": 1})

    def test_state_lookups(self):
        self._add(1)
        self._add(2)
        urls = ["https://example.com/p/1", "https://example.com/p/2", "https://example.com/p/3"]
        saved = self.db.bookmarked_urls(self.user_id, urls)
        self.assertEqual(saved, {"https://example.com/p/1", "https://example.com/p/2"})
        mapped = self.db.bookmarks_for_urls(self.user_id, urls)
        self.assertEqual(set(mapped.keys()), saved)
        self.assertTrue(self.db.delete_by_url(self.user_id, "https://example.com/p/1"))
        self.assertFalse(self.db.delete_by_url(self.user_id, "https://example.com/p/1"))

    def test_max_limit_is_enforced(self):
        for i in range(3):
            self.assertTrue(
                self.db.add_bookmark(
                    self.user_id,
                    url=f"https://x.test/{i}",
                    title="",
                    content="",
                    site="x.test",
                    max_per_user=3,
                )
            )
        with self.assertRaises(BookmarkLimitReached):
            self.db.add_bookmark(
                self.user_id,
                url="https://x.test/overflow",
                title="",
                content="",
                site="x.test",
                max_per_user=3,
            )

    def test_concurrent_adds_and_removals_do_not_get_lost(self):
        errors: list[Exception] = []

        def worker(start: int):
            try:
                local_db = BookmarkDB(self.db_path)
                for i in range(start, start + 50):
                    local_db.add_bookmark(
                        self.user_id,
                        url=f"https://conc.test/{i}",
                        title=f"T{i}",
                        content="c",
                        site="conc.test",
                        max_per_user=100_000,
                    )
            except Exception as exc:  # pylint: disable=broad-except
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(base,)) for base in (0, 50, 100, 150)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        _, total = self.db.list_bookmarks(self.user_id, page_size=1)
        self.assertEqual(total, 200)

        # concurrent removes: every remaining row can be deleted exactly once
        rows, _ = self.db.list_bookmarks(self.user_id, page_size=200)
        ids = [row["id"] for row in rows]
        removed: list[int] = []
        lock = threading.Lock()

        def remover(chunk):
            local_db = BookmarkDB(self.db_path)
            for bookmark_id in chunk:
                if local_db.delete_bookmark(self.user_id, bookmark_id):
                    with lock:
                        removed.append(bookmark_id)

        chunks = [ids[i::4] for i in range(4)]
        threads = [threading.Thread(target=remover, args=(chunk,)) for chunk in chunks]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(removed), sorted(ids))
        _, total = self.db.list_bookmarks(self.user_id, page_size=1)
        self.assertEqual(total, 0)

    def test_auth_password_hashing(self):
        password_hash, salt = auth.hash_password("correct horse battery")
        self.assertTrue(auth.verify_password("correct horse battery", password_hash, salt))
        self.assertFalse(auth.verify_password("wrong password", password_hash, salt))
        # a fresh salt produces a different hash
        other_hash, _ = auth.hash_password("correct horse battery")
        self.assertNotEqual(other_hash, password_hash)
