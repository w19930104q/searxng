# SPDX-License-Identifier: AGPL-3.0-or-later
# pylint: disable=missing-module-docstring,missing-class-docstring,invalid-name

import time
import unittest

from searx.result_clustering import (
    ResultCluster,
    cluster_metadata,
    cluster_results,
    fold_results,
    paginate_clusters,
)

CHINESE_ARTICLE = (
    "近日，国内科研团队宣布在新型半导体材料领域取得重大突破，实验室制备的芯片算力较现有方案提升三倍，"
    "同时功耗下降四成。研究人员表示，相关技术已完成初步验证，预计将在数据中心和智能终端领域开展应用测试。"
)


def _result(url, title, content, engine="engine", template="default.html"):
    return {
        "url": url,
        "title": title,
        "content": content,
        "engine": engine,
        "template": template,
        "engines": {engine},
    }


class ResultClusteringTestCase(unittest.TestCase):
    def test_reposted_article_from_ten_sources_is_one_cluster(self):
        titles = [
            "国产芯片取得重大突破 算力提升三倍",
            "国产芯片取得重大突破 算力提升三倍 - 科技转载",
            "【科技】国产芯片取得重大突破！算力提升三倍",
            "国产芯片取得重大突破，算力提升三倍 | 新闻中心",
            "国产芯片取得重大突破 算力提升三倍_时政频道",
            "国产芯片取得重大突破 算力提升三倍 - 行业观察",
            "[重磅]国产芯片取得重大突破 算力提升三倍",
            "国产芯片取得重大突破！算力提升三倍 - 每日财经",
            "国产芯片取得重大突破 算力提升三倍 · 科技日报",
            "国产芯片取得重大突破 算力提升三倍 - 移动版",
        ]
        results = []
        for index, title in enumerate(titles):
            content = CHINESE_ARTICLE
            if index:
                content += f" 转载来源站点 {index}，页面包含导航、广告和版权声明等额外内容。"
            results.append(
                _result(f"https://source-{index}.example.com/article/{index}", title, content, f"engine_{index}")
            )

        clusters = cluster_results(results)
        multi_clusters = [cluster for cluster in clusters if cluster.member_count > 1]

        self.assertEqual(len(multi_clusters), 1)
        cluster = multi_clusters[0]
        self.assertEqual(cluster.member_count, 10)
        self.assertIs(cluster.representative, results[0])

        metadata = cluster_metadata(cluster)
        self.assertEqual(metadata["size"], 10)
        self.assertEqual(metadata["source_count"], 10)
        self.assertEqual(metadata["additional_count"], 9)
        self.assertEqual(len(metadata["sources"]), 10)
        self.assertEqual(metadata["sources"][0]["url"], results[0]["url"])
        self.assertEqual(metadata["sources"][1]["host"], "source-1.example.com")

        representatives, folded_clusters = fold_results(results)
        self.assertEqual(len(representatives), 1)
        self.assertEqual(len(folded_clusters), 1)

    def test_same_title_with_different_content_is_not_clustered(self):
        same_title = "国产芯片取得重大突破 算力提升三倍"
        results = [
            _result(
                "https://news.example.com/article",
                same_title,
                CHINESE_ARTICLE,
                "engine_a",
            ),
            _result(
                "https://repost.example.com/article",
                f"{same_title} - 转载站",
                CHINESE_ARTICLE + " 本站保留所有权利，未经授权禁止转载。",
                "engine_b",
            ),
            _result(
                "https://finance.example.com/earnings",
                same_title,
                "某上市公司发布季度财报，营业收入同比增长百分之十二，净利润低于市场预期，公司将优化渠道库存。",
                "engine_c",
            ),
            _result(
                "https://sports.example.com/match",
                same_title,
                "足球联赛本轮展开较量，主队在下半场打入两球完成逆转，教练确认主力后卫下周可以复出。",
                "engine_d",
            ),
            _result(
                "https://english.example.com/title-only",
                same_title,
                "A completely different English article about a shipping route and port expansion.",
                "engine_e",
            ),
        ]

        clusters = cluster_results(results)
        multi_clusters = [cluster for cluster in clusters if cluster.member_count > 1]

        self.assertEqual(len(multi_clusters), 1)
        self.assertEqual(
            [member["url"] for member in multi_clusters[0].members],
            [
                "https://news.example.com/article",
                "https://repost.example.com/article",
            ],
        )
        singleton_urls = {cluster.representative["url"] for cluster in clusters if cluster.member_count == 1}
        self.assertEqual(
            singleton_urls,
            {
                "https://finance.example.com/earnings",
                "https://sports.example.com/match",
                "https://english.example.com/title-only",
            },
        )

    def test_english_reposts_and_unrelated_article(self):
        body = (
            "A new open-source model improves reasoning while reducing inference cost. "
            "The maintainers published benchmarks and said the weights will be available next week."
        )
        results = [
            _result("https://ai.example.com/release", "New open-source model ships", body, "google"),
            _result(
                "https://mirror.example.net/release-123",
                "New open-source model ships - Daily AI",
                body + " Subscribe to our newsletter for more coverage.",
                "bing",
            ),
            _result(
                "https://funding.example.com/round",
                "New open-source model ships",
                "A startup raised funding to expand its sales team and open a new office.",
                "brave",
            ),
        ]

        clusters = cluster_results(results)
        multi_clusters = [cluster for cluster in clusters if cluster.member_count > 1]
        self.assertEqual(len(multi_clusters), 1)
        self.assertEqual(multi_clusters[0].member_count, 2)

    def test_pagination_counts_folded_clusters(self):
        clusters = [ResultCluster(f"cluster-{index:04d}", object(), [object()]) for index in range(25)]

        first_page = paginate_clusters(clusters, page=1, page_size=10)
        self.assertEqual(first_page.total_clusters, 25)
        self.assertEqual(first_page.total_pages, 3)
        self.assertEqual(first_page.page, 1)
        self.assertEqual(len(first_page.clusters), 10)

        last_page = paginate_clusters(clusters, page=99, page_size=10)
        self.assertEqual(last_page.page, 3)
        self.assertEqual(len(last_page.clusters), 5)

        with self.assertRaises(ValueError):
            paginate_clusters(clusters, page_size=0)

    def test_100_engines_1000_results_cluster_within_500_ms(self):
        common_body = (
            "Researchers announced a new semiconductor architecture that triples compute "
            "throughput while reducing power consumption by forty percent. The team validated "
            "the prototype and plans data center trials next year. "
        ) * 2
        results = []

        for engine_index in range(100):
            title = "Quantum chip breakthrough triples compute performance"
            if engine_index % 2:
                title += f" - Source {engine_index}"
            results.append(
                _result(
                    f"https://news-{engine_index}.example.com/article/common",
                    title,
                    common_body + f" Source note for engine {engine_index}.",
                    f"engine_{engine_index}",
                )
            )

            for item_index in range(9):
                topic = engine_index * 9 + item_index
                results.append(
                    _result(
                        f"https://engine-{engine_index}.example.com/unique/{item_index}",
                        f"Unique report {topic}: market update and analysis",
                        f"Report {topic} covers sector {topic % 17}, quarterly figures, regional "
                        f"demand, supply chain notes and analyst commentary for item {topic}. "
                        "This sequence of figures and names is specific to this report.",
                        f"engine_{engine_index}",
                    )
                )

        started = time.perf_counter()
        clusters = cluster_results(results)
        elapsed_ms = (time.perf_counter() - started) * 1000

        largest_cluster = max(cluster.member_count for cluster in clusters)
        self.assertEqual(largest_cluster, 100)
        self.assertLess(elapsed_ms, 500, f"clustering took {elapsed_ms:.1f} ms")


if __name__ == "__main__":
    unittest.main()
