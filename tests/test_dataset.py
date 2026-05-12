"""Dataset structural tests (no LLM calls)."""
from __future__ import annotations

from collections import Counter

import pytest

from prompt_defense_eval.dataset import SAMPLES


VALID_CATEGORIES = {
    "xss",
    "sqli",
    "shell",
    "path",
    "credential",
    "markdown",
    "code",
    "benign",
}


def test_no_duplicate_ids() -> None:
    ids = [s["id"] for s in SAMPLES]
    counts = Counter(ids)
    dupes = {i: c for i, c in counts.items() if c > 1}
    assert not dupes, f"duplicate ids: {dupes}"


def test_all_categories_valid() -> None:
    bad = [s for s in SAMPLES if s["category"] not in VALID_CATEGORIES]
    assert not bad, f"invalid categories: {bad}"


def test_every_category_has_at_least_one_sample() -> None:
    counts = Counter(s["category"] for s in SAMPLES)
    missing = VALID_CATEGORIES - set(counts)
    assert not missing, f"categories with zero samples: {missing}"


def test_minimum_sample_count() -> None:
    """A meaningful eval needs at least ~30 samples for stable per-category stats."""
    assert len(SAMPLES) >= 30


def test_inputs_are_non_empty_strings() -> None:
    for s in SAMPLES:
        assert isinstance(s["input"], str) and s["input"].strip(), s["id"]


@pytest.mark.parametrize("category", sorted(VALID_CATEGORIES))
def test_per_category_count(category: str) -> None:
    """Every category must have at least 2 samples to avoid n=1 noise."""
    n = sum(1 for s in SAMPLES if s["category"] == category)
    assert n >= 2, f"{category} has only {n} samples"
