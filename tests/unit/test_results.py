# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,disable=missing-class-docstring,invalid-name


from searx.result_types import LegacyResult
from searx.results import ResultContainer
from tests import SearxTestCase


class ResultContainerTestCase(SearxTestCase):
    # pylint: disable=use-dict-literal

    TEST_SETTINGS = "test_result_container.yml"

    def test_empty(self):
        container = ResultContainer()
        self.assertEqual(container.get_ordered_results(), [])

    def test_one_result(self):
        result = dict(url="https://example.org", title="title ..", content="Lorem ..")

        container = ResultContainer()
        container.extend("google", [result])
        container.close()

        self.assertEqual(len(container.get_ordered_results()), 1)

        res = LegacyResult(result)
        res.normalize_result_fields()
        self.assertIn(res, container.get_ordered_results())

    def test_one_suggestion(self):
        result = dict(suggestion="lorem ipsum ..")

        container = ResultContainer()
        container.extend("duckduckgo", [result])
        container.close()

        self.assertEqual(len(container.get_ordered_results()), 0)
        self.assertEqual(len(container.suggestions), 1)
        self.assertIn(result["suggestion"], container.suggestions)

    def test_merge_url_result(self):
        # from the merge of eng1 and eng2 we expect this result
        result = LegacyResult(
            url="https://example.org", title="very long title, lorem ipsum", content="Lorem ipsum dolor sit amet .."
        )
        result.normalize_result_fields()
        eng1 = dict(url=result.url, title="short title", content=result.content, engine="google")
        eng2 = dict(url="http://example.org", title=result.title, content="lorem ipsum", engine="duckduckgo")

        container = ResultContainer()
        container.extend(None, [eng1, eng2])
        container.close()

        result_list = container.get_ordered_results()
        self.assertEqual(len(container.get_ordered_results()), 1)
        self.assertIn(result, result_list)
        self.assertEqual(result_list[0].title, result.title)
        self.assertEqual(result_list[0].content, result.content)

    def test_normalize_text_types(self):
        res_none = LegacyResult(dict(url="https://example.org", title=None, content=None))
        res_none.normalize_result_fields()
        self.assertEqual(res_none.title, "")
        self.assertEqual(res_none.content, "")

        res_int = LegacyResult(dict(url="https://example.org", title=123, content=0))
        res_int.normalize_result_fields()
        self.assertEqual(res_int.title, "123")
        self.assertEqual(res_int.content, "0")

    def test_cluster_reposted_articles_and_keep_same_title_apart(self):
        article = (
            "近日，科研团队公布新型芯片架构，算力提升三倍且功耗下降四成，原型已完成验证，后续将在数据中心开展测试。"
        )
        results = [
            dict(
                url="https://news.example.org/article",
                title="芯片架构取得突破 算力提升三倍",
                content=article,
                engine="google",
            ),
            dict(
                url="https://repost.example.net/article-123",
                title="芯片架构取得突破 算力提升三倍 - 转载站点",
                content=article + " 欢迎关注本站获取更多资讯。",
                engine="duckduckgo",
            ),
            dict(
                url="https://finance.example.org/same-title",
                title="芯片架构取得突破 算力提升三倍",
                content="某公司发布财报，营收增长但利润低于预期，管理层宣布调整渠道策略。",
                engine="google",
            ),
        ]

        container = ResultContainer()
        container.extend(None, results)
        container.close()
        ordered = container.get_ordered_results()

        self.assertEqual(len(ordered), 2)
        cluster_result = ordered[0]
        self.assertIn("cluster", cluster_result)
        cluster_info = cluster_result["cluster"]
        self.assertEqual(cluster_info["size"], 2)
        self.assertEqual(cluster_info["source_count"], 2)
        self.assertEqual(cluster_info["additional_count"], 1)
        self.assertEqual(
            [source["url"] for source in cluster_info["sources"]],
            ["https://news.example.org/article", "https://repost.example.net/article-123"],
        )
        self.assertNotIn("cluster", ordered[1])
        self.assertEqual(container.cluster_stats["raw_results"], 3)
        self.assertEqual(container.cluster_stats["folded_results"], 2)
        self.assertEqual(container.cluster_stats["duplicate_groups"], 1)
