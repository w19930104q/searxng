# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fast clustering of main results that report the same article.

The module is intentionally independent from the web layer.  It accepts the
result objects used by :class:`searx.results.ResultContainer` (both typed
:class:`MainResult` objects and legacy dictionaries) and returns ordered
clusters.

The matching is conservative.  A shared title alone is not enough: two
different articles can have the same headline.  Reposts are recognized from a
combination of near-identical titles and overlapping article shingles.  Rare
features are used for blocking so that common boilerplate does not create a
quadratic comparison.
"""

from __future__ import annotations

import dataclasses
import logging
import math
import re
import time
import unicodedata
import urllib.parse
from collections import defaultdict
from collections.abc import Sequence
from typing import Any

logger = logging.getLogger("searx.result_clustering")

CLUSTERABLE_TEMPLATE = "default.html"

_WORD_RE = re.compile(r"[a-z0-9]+|[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")
_PUNCTUATION_RE = re.compile(r"[^\w\s\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]", re.UNICODE)
_WHITESPACE_RE = re.compile(r"\s+")
_TITLE_PREFIX_TAG_RE = re.compile(r"^\s*(?:【[^】]{0,30}】|\[[^\]]{0,30}\]|（[^）]{0,30}）|\([^)]{0,30}\))\s*")
_SOURCE_PREFIX_RE = re.compile(r"^\s*(?:转载|转自|来源|文/|图/|综合)\s*[:：]?\s*")


@dataclasses.dataclass(frozen=True, slots=True)
class ClusterSettings:
    """Thresholds used by :func:`cluster_results`.

    The defaults bias towards precision.  News reposts usually preserve the
    headline and at least the opening paragraph; same-title articles with
    different bodies stay separate because the content gate remains active.
    """

    title_overlap: float = 0.72
    title_near_overlap: float = 0.90
    content_overlap: float = 0.42
    content_floor_with_near_title: float = 0.24
    strong_content_overlap: float = 0.76
    title_for_strong_content: float = 0.32
    max_candidate_features: int = 16
    max_exact_title_group_size: int = 256
    max_block_document_frequency: int = 32


DEFAULT_SETTINGS = ClusterSettings()


@dataclasses.dataclass(slots=True)
class ResultCluster:
    """A folded group and its ordered member results."""

    cluster_id: str
    representative: Any
    members: list[Any]
    confidence: float = 0.0

    @property
    def member_count(self) -> int:
        return len(self.members)


@dataclasses.dataclass(frozen=True, slots=True)
class ClusterPage:
    """A page of folded clusters.

    Pagination counts clusters, never the raw number of engine results.
    """

    clusters: list[ResultCluster]
    page: int
    page_size: int
    total_clusters: int
    total_pages: int


@dataclasses.dataclass(slots=True)
class _Profile:
    index: int
    result: Any
    template: str
    title: str
    content: str
    title_key: str
    title_features: frozenset[str]
    content_features: frozenset[str]
    block_features: tuple[str, ...]
    title_weight: float = 0.0
    content_weight: float = 0.0


def _field(result: Any, name: str, default: Any = "") -> Any:
    if isinstance(result, dict):
        return result.get(name, default)
    return getattr(result, name, default)


def _result_host(result: Any) -> str:
    parsed_url = _field(result, "parsed_url", None)
    netloc = getattr(parsed_url, "netloc", "") or ""
    if not netloc:
        url = _field(result, "url", "") or ""
        try:
            netloc = urllib.parse.urlparse(str(url)).netloc
        except ValueError:
            netloc = ""
    return netloc.lower().split(":", 1)[0].removeprefix("www.")


def _normalize_text(text: Any) -> str:
    """Normalize case, Unicode width, punctuation and whitespace."""
    if text is None:
        return ""
    normalized = unicodedata.normalize("NFKC", str(text)).casefold()
    normalized = re.sub(r"https?://\S+", " ", normalized)
    normalized = re.sub(r"[\u200b-\u200f\ufeff\u2028\u2029]", " ", normalized)

    normalized = _PUNCTUATION_RE.sub(" ", normalized)
    return _WHITESPACE_RE.sub(" ", normalized).strip()


def _tokens(text: Any) -> list[str]:
    return _WORD_RE.findall(_normalize_text(text))


def _ngrams(tokens: Sequence[str], size: int, prefix: str = "") -> set[str]:
    if not tokens:
        return set()
    if len(tokens) < size:
        return {f"{prefix}{'␟'.join(tokens)}"}
    return {f"{prefix}{'␟'.join(tokens[i : i + size])}" for i in range(len(tokens) - size + 1)}


def _title_key(title: str) -> str:
    """Build a conservative key for exact/near-exact headline comparison."""
    text = title.strip()
    text = _TITLE_PREFIX_TAG_RE.sub("", text).strip()
    text = _SOURCE_PREFIX_RE.sub("", text).strip()
    trailing = re.search(r"\s*[-–—|_]\s*([^-–—|_]{1,24})$", text)
    if trailing:
        before = text[: trailing.start()].strip()
        suffix = trailing.group(1).strip()
        if len(before) >= 6 and suffix and not suffix.isdigit():
            text = before
    return _WHITESPACE_RE.sub("", _normalize_text(text))


def _build_profile(index: int, result: Any) -> _Profile:
    title = str(_field(result, "title", "") or "")
    content = str(_field(result, "content", "") or "")
    template = str(_field(result, "template", CLUSTERABLE_TEMPLATE) or CLUSTERABLE_TEMPLATE)

    title_tokens = _tokens(title)
    content_tokens = _tokens(content)

    title_features = _ngrams(title_tokens, 2, "t2:")
    title_features.update(_ngrams(title_tokens, 1, "t1:"))
    content_features = _ngrams(content_tokens, 4, "c4:")
    # Very short descriptions still get one-token evidence.
    if len(content_tokens) < 4:
        content_features.update(_ngrams(content_tokens, 1, "c1:"))

    block_features = tuple(
        feature for feature in (*_ngrams(title_tokens, 2, "b2:"), *_ngrams(content_tokens, 4, "bc4:"))
    )

    return _Profile(
        index=index,
        result=result,
        template=template,
        title=title,
        content=content,
        title_key=_title_key(title),
        title_features=frozenset(title_features),
        content_features=frozenset(content_features),
        block_features=block_features,
    )


def _weighted_overlap(
    left: frozenset[str],
    right: frozenset[str],
    idf: dict[str, float],
    left_weight: float | None = None,
    right_weight: float | None = None,
) -> float:
    """Weighted overlap coefficient.

    The denominator is the smaller feature weight.  This lets a shorter excerpt
    be contained in a longer repost excerpt without being penalized for the
    extra text.  IDF down-weights shared boilerplate.
    """
    if not left or not right:
        return 0.0
    shared_weight = sum(idf.get(feature, 1.0) for feature in left & right)
    if left_weight is None or left_weight <= 0:
        left_weight = sum(idf.get(feature, 1.0) for feature in left)
    if right_weight is None or right_weight <= 0:
        right_weight = sum(idf.get(feature, 1.0) for feature in right)
    denominator = min(left_weight, right_weight)
    if denominator <= 0:
        return 0.0
    return min(1.0, shared_weight / denominator)


def _evaluate_pair(
    left: _Profile,
    right: _Profile,
    idf: dict[str, float],
    settings: ClusterSettings,
) -> tuple[bool, float, float, float]:
    title_similarity = _weighted_overlap(
        left.title_features, right.title_features, idf, left.title_weight, right.title_weight
    )
    content_similarity = _weighted_overlap(
        left.content_features, right.content_features, idf, left.content_weight, right.content_weight
    )
    exact_title = bool(left.title_key) and left.title_key == right.title_key

    title_matches = title_similarity >= settings.title_overlap or exact_title
    title_is_near_exact = title_similarity >= settings.title_near_overlap or exact_title

    same_article = (
        (title_matches and content_similarity >= settings.content_overlap)
        or (title_is_near_exact and content_similarity >= settings.content_floor_with_near_title)
        or (
            content_similarity >= settings.strong_content_overlap
            and title_similarity >= settings.title_for_strong_content
        )
    )

    # A weak body and a completely different headline are never accepted as a
    # repost, even if a few common terms overlap.
    confidence = min(1.0, 0.38 * title_similarity + 0.62 * content_similarity)
    if same_article and exact_title:
        confidence = max(confidence, min(0.98, 0.72 + 0.2 * content_similarity))
    return same_article, confidence, title_similarity, content_similarity


def _candidate_pairs(
    profiles: list[_Profile],
    settings: ClusterSettings,
) -> set[tuple[int, int]]:
    postings: dict[str, list[int]] = defaultdict(list)
    block_frequency: dict[str, int] = defaultdict(int)
    for profile in profiles:
        for feature in profile.block_features:
            postings[feature].append(profile.index)
            block_frequency[feature] += 1

    candidates: set[tuple[int, int]] = set()

    # Deterministic headline blocks catch exact headline reposts even when the
    # body excerpts are too short to contribute rare content shingles.
    title_groups: dict[str, list[int]] = defaultdict(list)
    for profile in profiles:
        if profile.title_key and profile.template == CLUSTERABLE_TEMPLATE:
            title_groups[profile.title_key].append(profile.index)
    for indexes in title_groups.values():
        if 1 < len(indexes) <= settings.max_exact_title_group_size:
            for position, left_index in enumerate(indexes):
                for right_index in indexes[position + 1 :]:
                    candidates.add((min(left_index, right_index), max(left_index, right_index)))

    # Block with the most discriminative shared features of each document.
    # Restricting the number of features per document keeps the candidate set
    # close to linear in practice while retaining recall for article text.
    for profile in profiles:
        shared_features = [
            feature
            for feature in profile.block_features
            if 2 <= block_frequency.get(feature, 0) <= settings.max_block_document_frequency
        ]
        shared_features.sort(key=lambda feature: (block_frequency[feature], feature))
        for feature in shared_features[: settings.max_candidate_features]:
            for other_index in postings[feature]:
                if other_index == profile.index:
                    continue
                pair = (profile.index, other_index) if profile.index < other_index else (other_index, profile.index)
                candidates.add(pair)

    return candidates


class _UnionFind:
    __slots__ = ("parent", "size")

    def __init__(self, count: int):
        self.parent = list(range(count))
        self.size = [1] * count

    def find(self, index: int) -> int:
        parent = self.parent
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(self, left: int, right: int) -> int:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root == right_root:
            return left_root
        if self.size[left_root] < self.size[right_root]:
            left_root, right_root = right_root, left_root
        self.parent[right_root] = left_root
        self.size[left_root] += self.size[right_root]
        return left_root


def cluster_results(
    results: Sequence[Any],
    settings: ClusterSettings | None = None,
) -> list[ResultCluster]:
    # pylint: disable=too-many-locals
    """Cluster same-article results and return groups in input priority order.

    Input order is expected to be the ranked order produced by
    :class:`ResultContainer`.  The first member of each cluster is therefore
    the default displayed representative.
    """
    started = time.perf_counter()
    settings = settings or DEFAULT_SETTINGS
    profiles = [_build_profile(index, result) for index, result in enumerate(results)]

    # Only ordinary text/web results are clustered as news/article pages.
    # Media and structured result types already have type-specific identity.
    clusterable = [profile for profile in profiles if profile.template == CLUSTERABLE_TEMPLATE]
    if len(clusterable) < 2:
        clusters = [
            ResultCluster(f"cluster-{profile.index:04d}", profile.result, [profile.result]) for profile in profiles
        ]
        logger.debug("result clustering: %s results, no clusterable pair", len(results))
        return clusters

    document_frequency: dict[str, int] = defaultdict(int)
    for profile in clusterable:
        for feature in (*profile.title_features, *profile.content_features):
            document_frequency[feature] += 1

    idf = {
        feature: math.log((len(clusterable) + 1) / (frequency + 1)) + 1.0
        for feature, frequency in document_frequency.items()
    }
    for profile in clusterable:
        profile.title_weight = sum(idf.get(feature, 1.0) for feature in profile.title_features)
        profile.content_weight = sum(idf.get(feature, 1.0) for feature in profile.content_features)

    candidates = _candidate_pairs(clusterable, settings)
    union_find = _UnionFind(len(profiles))
    confidence_by_root: dict[int, list[float]] = defaultdict(list)

    # Profile indexes are indexes into the original results list; clusterable
    # profiles currently carry those indexes.
    for left_index, right_index in candidates:
        left = profiles[left_index]
        right = profiles[right_index]
        accepted, confidence, _, _ = _evaluate_pair(left, right, idf, settings)
        if not accepted:
            continue
        root = union_find.union(left_index, right_index)
        confidence_by_root[root].append(confidence)

    groups: dict[int, list[_Profile]] = defaultdict(list)
    for profile in profiles:
        root = union_find.find(profile.index)
        groups[root].append(profile)

    clusters: list[ResultCluster] = []
    for root, group_profiles in groups.items():
        group_profiles.sort(key=lambda profile: profile.index)
        members = [profile.result for profile in group_profiles]
        min_index = group_profiles[0].index
        confidences = confidence_by_root.get(root, [])
        confidence = sum(confidences) / len(confidences) if confidences else 1.0
        clusters.append(
            ResultCluster(
                cluster_id=f"cluster-{min_index:04d}",
                representative=members[0],
                members=members,
                confidence=round(confidence, 4),
            )
        )

    result_indexes = {id(profile.result): profile.index for profile in profiles}
    clusters.sort(key=lambda cluster: result_indexes[id(cluster.representative)])
    elapsed_ms = (time.perf_counter() - started) * 1000
    duplicate_groups = sum(1 for cluster in clusters if cluster.member_count > 1)
    logger.debug(
        "result clustering finished: %s results -> %s groups (%s duplicate groups) in %.2f ms",
        len(results),
        len(clusters),
        duplicate_groups,
        elapsed_ms,
    )
    return clusters


def cluster_metadata(cluster: ResultCluster) -> dict[str, Any]:
    """Build the JSON/template metadata attached to a folded representative."""
    sources: list[dict[str, Any]] = []
    engine_names: set[str] = set()

    for member in cluster.members:
        engine = str(_field(member, "engine", "") or "")
        engines = _field(member, "engines", set()) or set()
        if isinstance(engines, (set, list, tuple, frozenset)):
            engine_names.update(str(name) for name in engines if name)
        if engine:
            engine_names.add(engine)

        published_date = _field(member, "publishedDate", None)
        if hasattr(published_date, "isoformat"):
            published_value = published_date.isoformat()
        else:
            published_value = str(published_date or "")

        member_engines = engines if isinstance(engines, (set, list, tuple, frozenset)) else [engine]
        sources.append(
            {
                "title": str(_field(member, "title", "") or ""),
                "url": str(_field(member, "url", "") or ""),
                "host": _result_host(member),
                "engine": engine,
                "engines": sorted(str(name) for name in member_engines if name),
                "content": str(_field(member, "content", "") or ""),
                "published_date": published_value,
            }
        )

    return {
        "id": cluster.cluster_id,
        "size": cluster.member_count,
        "source_count": cluster.member_count,
        "engine_count": len(engine_names),
        "additional_count": max(0, cluster.member_count - 1),
        "confidence": cluster.confidence,
        "sources": sources,
    }


def paginate_clusters(
    clusters: Sequence[ResultCluster],
    page: int = 1,
    page_size: int = 20,
) -> ClusterPage:
    """Paginate folded clusters using cluster count as the total item count."""
    if page_size < 1:
        raise ValueError("page_size must be greater than zero")
    total_clusters = len(clusters)
    total_pages = max(1, math.ceil(total_clusters / page_size))
    requested_page = max(1, page)
    current_page = min(requested_page, total_pages)
    start = (current_page - 1) * page_size
    page_clusters = list(clusters[start : start + page_size])
    return ClusterPage(
        clusters=page_clusters,
        page=current_page,
        page_size=page_size,
        total_clusters=total_clusters,
        total_pages=total_pages,
    )


def fold_results(
    results: Sequence[Any],
    settings: ClusterSettings | None = None,
) -> tuple[list[Any], list[ResultCluster]]:
    """Cluster results and return ``(representatives, clusters)``.

    Callers can attach :func:`cluster_metadata` to each representative.  This
    helper is useful for standalone services and tests that do not use
    :class:`searx.results.ResultContainer`.
    """
    clusters = cluster_results(results, settings)
    return [cluster.representative for cluster in clusters], clusters
