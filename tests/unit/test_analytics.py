# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,missing-class-docstring,invalid-name

import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import searx.search
import searx.search.processors
from searx import analytics
from searx.results import ResultContainer
from searx.result_types._base import MainResult

from tests import SearxTestCase


class QueryMaskingTestCase(unittest.TestCase):

    def test_mask_keeps_no_raw_query(self):
        raw = 'Alpha Secret Query 12345 alice@example.com 13800138000'
        masked = analytics.mask_query(raw)

        self.assertNotIn('Alpha Secret Query', masked)
        self.assertNotIn('alice@example.com', masked)
        self.assertNotIn('13800138000', masked)
        self.assertIn('[email]', masked)
        self.assertIn('[phone-number]', masked)
        self.assertEqual(analytics.mask_query('  Alpha   Secret  '), analytics.mask_query('Alpha Secret'))

    def test_digest_groups_normalized_query_with_key(self):
        first = analytics.query_digest('  Hello   World ', 'test-key')
        second = analytics.query_digest('Hello World', 'test-key')
        other_key = analytics.query_digest('Hello World', 'other-key')

        self.assertEqual(first, second)
        self.assertNotEqual(first, other_key)
        self.assertEqual(len(first), 64)

    def test_date_range_defaults_to_last_30_days(self):
        start, end = analytics.parse_date_range(None, None, 30)
        today = datetime.now(timezone.utc).date()
        self.assertEqual(end, today)
        self.assertEqual(start, today - timedelta(days=29))

    def test_invalid_date_range(self):
        with self.assertRaises(ValueError):
            analytics.parse_date_range('2026-01-01', 'not-a-date')
        with self.assertRaises(ValueError):
            analytics.parse_date_range('2026-01-02', '2026-01-01')

    def test_csv_value_prevents_formula_prefix(self):
        self.assertEqual(analytics.csv_value('=1+1'), "'=1+1")
        self.assertEqual(analytics.csv_value('normal'), 'normal')
        self.assertEqual(analytics.csv_value(12.5), '12.5')


class AnalyticsServiceTestCase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix='searx-analytics-service-')
        self.addCleanup(shutil.rmtree, self.temp_dir)
        self.service = analytics.AnalyticsService(
            analytics.AnalyticsConfig(
                db_path=str(Path(self.temp_dir) / 'analytics.db'),
                retention_days=1,
                queue_size=100,
                batch_size=10,
                flush_interval=0.01,
                digest_key='unit-test-key',
            )
        )
        self.addCleanup(self.service.shutdown)
        self.now_ms = int(time.time() * 1000)
        self.today = datetime.fromtimestamp(self.now_ms / 1000, tz=timezone.utc).date()

    def _record_seed_data(self):
        self.service.record_search(
            'alpha engine query',
            occurred_at_ms=self.now_ms,
            duration_ms=120.0,
            result_count=2,
            output_format='html',
            language='en',
            categories='general',
            engines=[
                analytics.EngineObservation('slow engine', duration_ms=800.0, http_duration_ms=700.0, success=True),
                analytics.EngineObservation('fast engine', duration_ms=100.0, http_duration_ms=90.0, success=True),
            ],
        )
        self.service.record_search(
            'alpha engine query',
            occurred_at_ms=self.now_ms + 1,
            duration_ms=180.0,
            result_count=1,
            output_format='json',
            language='en',
            engines=[
                analytics.EngineObservation('slow engine', duration_ms=1200.0, http_duration_ms=1100.0, success=True),
                analytics.EngineObservation(
                    'broken engine',
                    duration_ms=None,
                    success=False,
                    error_type='Timeout',
                ),
            ],
        )
        self.service.record_search(
            'beta failed query',
            occurred_at_ms=self.now_ms + 2,
            duration_ms=30.0,
            status='error',
            http_status=500,
            error_type='RuntimeError',
            output_format='html',
        )
        self.service.record_search(
            'old retained query',
            occurred_at_ms=self.now_ms - 2 * 86_400_000,
            duration_ms=10.0,
            engines=[analytics.EngineObservation('old engine', duration_ms=50.0, success=True)],
        )
        self.assertTrue(self.service.flush(timeout=3.0))

    def test_daily_engine_and_top_query_aggregation(self):
        self._record_seed_data()

        daily = self.service.daily_summary(self.today, self.today)
        self.assertEqual(len(daily['rows']), 1)
        totals = daily['totals']
        self.assertEqual(totals['total_queries'], 3)
        self.assertEqual(totals['successful_queries'], 2)
        self.assertEqual(totals['failed_queries'], 1)
        self.assertEqual(totals['engine_calls'], 4)
        self.assertEqual(totals['engine_failures'], 1)
        self.assertAlmostEqual(daily['rows'][0]['avg_search_duration_ms'], (120 + 180 + 30) / 3, places=1)

        engines = self.service.engine_summary(self.today, self.today, sort='avg_response_ms')
        self.assertEqual([row['engine'] for row in engines[:3]], ['slow engine', 'fast engine', 'broken engine'])
        slow = engines[0]
        self.assertEqual(slow['call_count'], 2)
        self.assertEqual(slow['success_count'], 2)
        self.assertAlmostEqual(slow['avg_response_ms'], 1000.0, places=3)
        self.assertEqual(slow['max_response_ms'], 1200.0)

        top = self.service.top_queries(self.today, self.today, limit=10)
        self.assertEqual(top[0]['query_count'], 2)
        self.assertNotIn('alpha engine query', top[0]['query_masked'])
        self.assertIn('a***a', top[0]['query_masked'])

        start_ms, end_ms = analytics.day_bounds_ms(self.today, self.today)
        logs, total = self.service.search_logs(start_ms, end_ms, page=1, page_size=10)
        self.assertEqual(total, 3)
        self.assertEqual(len(logs), 3)
        for item in logs:
            self.assertNotIn('alpha engine query', item['query_masked'])
            self.assertNotIn('beta failed query', item['query_masked'])

        engine_logs, engine_total = self.service.search_logs(
            start_ms, end_ms, engine='broken engine', page=1, page_size=10
        )
        self.assertEqual(engine_total, 1)
        self.assertEqual(engine_logs[0]['failed_engine_count'], 1)

    def test_retention_deletes_old_rows_and_rollups(self):
        self._record_seed_data()
        self.service.purge_expired()

        broad_start = self.today - timedelta(days=3)
        top = self.service.top_queries(broad_start, self.today, limit=50)
        masked_values = [row['query_masked'] for row in top]
        self.assertFalse(any('old retained query' in value for value in masked_values))
        self.assertFalse(any('o***d' in value and 'q***y' in value for value in masked_values))

        engines = self.service.engine_names()
        self.assertNotIn('old engine', engines)


class AdminAnalyticsViewsTestCase(SearxTestCase):

    def setUp(self):
        super().setUp()

        def init_processors(*args, **kwargs):  # pylint: disable=unused-argument
            pass

        self.setattr4test(searx.search.processors.PROCESSORS, 'init', init_processors)

        self.temp_dir = tempfile.mkdtemp(prefix='searx-analytics-view-')
        self.addCleanup(shutil.rmtree, self.temp_dir)
        self.service = analytics.AnalyticsService(
            analytics.AnalyticsConfig(
                db_path=str(Path(self.temp_dir) / 'analytics.db'),
                admin_token='test-admin-token',
                digest_key='view-test-key',
                flush_interval=0.01,
            )
        )
        self.addCleanup(self.service.shutdown)
        self.addCleanup(analytics.set_analytics, None)
        analytics.set_analytics(self.service)

        def search_mock(search_self, *args, **kwargs):  # pylint: disable=unused-argument
            container = ResultContainer()
            result = MainResult(
                title='Analytics Result',
                url='http://analytics.example/result',
                engine='dummy engine',
            )
            result.normalize_result_fields()
            container.extend('dummy engine', [result])
            container.add_timing('dummy engine', 0.9, 0.8)
            container.add_unresponsive_engine('dummy private engine', 'Timeout')
            container.close()
            search_self.result_container = container
            return container

        self.setattr4test(searx.search.Search, 'search', search_mock)

    def test_admin_page_requires_token_and_shows_masked_data(self):
        response = self.client.post(
            '/search',
            data={'q': 'Admin Secret Query 79349', 'format': 'csv'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(self.service.flush(timeout=3.0))

        unauthorized = self.client.get('/admin/analytics')
        self.assertEqual(unauthorized.status_code, 401)
        self.assertIn('Basic', unauthorized.headers.get('WWW-Authenticate', ''))

        wrong_token = self.client.get('/admin/analytics', headers={'X-Admin-Token': 'wrong'})
        self.assertEqual(wrong_token.status_code, 401)

        page = self.client.get('/admin/analytics', headers={'X-Admin-Token': 'test-admin-token'})
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'Administrator analytics', page.data)
        self.assertEqual(page.headers.get('Cache-Control'), 'no-store')
        self.assertIn(b'dummy engine', page.data)
        self.assertNotIn(b'Admin Secret Query 79349', page.data)
        self.assertIn(b'A***n', page.data)

        summary = self.client.get(
            '/admin/analytics/api/summary',
            headers={'Authorization': 'Bearer test-admin-token'},
        )
        self.assertEqual(summary.status_code, 200)
        summary_data = summary.get_json()
        self.assertGreaterEqual(summary_data['totals']['total_queries'], 1)
        self.assertGreaterEqual(summary_data['totals']['engine_calls'], 2)
        self.assertEqual(summary_data['totals']['engine_failures'], 1)
        dummy_engine = next(row for row in summary_data['engines'] if row['engine'] == 'dummy engine')
        self.assertEqual(dummy_engine['call_count'], 1)
        self.assertEqual(dummy_engine['result_count'], 1)
        self.assertTrue(any(row['engine'] == 'dummy private engine' for row in summary_data['engines']))

        logs = self.client.get(
            '/admin/analytics/api/logs?page_size=10',
            headers={'X-Admin-Token': 'test-admin-token'},
        )
        self.assertEqual(logs.status_code, 200)
        logs_data = logs.get_json()
        self.assertGreaterEqual(logs_data['total'], 1)
        self.assertTrue(all('Admin Secret Query 79349' not in item['query_masked'] for item in logs_data['items']))

        daily_csv = self.client.get('/admin/analytics/daily.csv?admin_token=test-admin-token')
        self.assertEqual(daily_csv.status_code, 200)
        self.assertIn('text/csv', daily_csv.headers.get('Content-Type', ''))
        self.assertIn('date', daily_csv.data.decode('utf-8-sig').splitlines()[0])

        engines_csv = self.client.get('/admin/analytics/engines.csv?admin_token=test-admin-token')
        self.assertEqual(engines_csv.status_code, 200)
        engine_csv_text = engines_csv.data.decode('utf-8-sig')
        self.assertIn('dummy engine', engine_csv_text)
        self.assertIn('dummy private engine', engine_csv_text)

        logs_csv = self.client.get('/admin/analytics/logs.csv?admin_token=test-admin-token')
        self.assertEqual(logs_csv.status_code, 200)
        logs_csv_text = logs_csv.data.decode('utf-8-sig')
        self.assertIn('masked_query', logs_csv_text.splitlines()[0])
        self.assertNotIn('Admin Secret Query 79349', logs_csv_text)

        top_csv = self.client.get('/admin/analytics/top-queries.csv?admin_token=test-admin-token')
        self.assertEqual(top_csv.status_code, 200)
        self.assertIn('masked_query', top_csv.data.decode('utf-8-sig').splitlines()[0])


if __name__ == '__main__':
    unittest.main()
