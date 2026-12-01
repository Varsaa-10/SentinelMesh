"""Exact statistical utilities for ENV2 analyses (alpha=0.05, two-sided)."""

from __future__ import annotations

import math
from typing import Iterable, List, Sequence, Tuple

from scipy import stats


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float]:
    """Return the exact two-sided Clopper-Pearson (1 - alpha) CI for k/n."""
    if n <= 0:
        raise ValueError(f"n must be positive, got {n}")
    if k < 0 or k > n:
        raise ValueError(f"k must be in [0, n], got k={k}, n={n}")
    low = 0.0 if k == 0 else float(stats.beta.ppf(alpha / 2.0, k, n - k + 1))
    high = 1.0 if k == n else float(stats.beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
    return low, high


def exact_poisson_rate_ci(k: int, exposure_hours: float, alpha: float = 0.05) -> Tuple[float, float]:
    """Return exact two-sided Garwood/chi-squared (1 - alpha) CI for Poisson rate k / T."""
    if exposure_hours <= 0.0:
        raise ValueError(f"exposure_hours must be positive, got {exposure_hours}")
    if k < 0:
        raise ValueError(f"k must be non-negative, got {k}")
    low = (
        0.0
        if k == 0
        else 0.5 * float(stats.chi2.ppf(alpha / 2.0, 2 * k)) / exposure_hours
    )
    high = 0.5 * float(stats.chi2.ppf(1.0 - alpha / 2.0, 2 * (k + 1))) / exposure_hours
    return low, high


def exact_fisher_rx2(rows: Sequence[Tuple[int, int]]) -> float:
    """Exact Freeman-Halton test on an r x 2 integer contingency table.

    Each row is (successes, failures). Fixed row totals n_i = a_i + b_i and column sum
    K = sum(a_i). Enumerates all integer tables with the exact same marginals using integer
    hypergeometric numerators to avoid Monte Carlo noise and floating-point drift.
    """
    if not rows:
        raise ValueError("Contingency table cannot be empty")
    parsed: List[Tuple[int, int]] = []
    for a, b in rows:
        if a < 0 or b < 0:
            raise ValueError(f"Negative cell count in contingency table: {(a, b)}")
        parsed.append((int(a), int(b)))

    row_totals = [a + b for a, b in parsed]
    total_n = sum(row_totals)
    total_k = sum(a for a, _ in parsed)

    if total_n == 0 or total_k == 0 or total_k == total_n:
        return 1.0

    # Drop zero-total rows (they contribute comb(0, 0) == 1 identically).
    active = [(a, a + b) for a, b in parsed if (a + b) > 0]
    if len(active) <= 1:
        return 1.0

    obs_num = 1
    for a, n_i in active:
        obs_num *= math.comb(n_i, a)

    # DP/enumeration over exact partitions summing to total_k.
    r = len(active)
    suffix_max = [0] * (r + 1)
    for idx in range(r - 1, -1, -1):
        suffix_max[idx] = suffix_max[idx + 1] + active[idx][1]

    matching_sum = 0

    def _walk(idx: int, remaining_k: int, cur_num: int) -> None:
        nonlocal matching_sum
        if idx == r - 1:
            n_last = active[idx][1]
            if 0 <= remaining_k <= n_last:
                num = cur_num * math.comb(n_last, remaining_k)
                if num <= obs_num:
                    matching_sum += num
            return
        n_i = active[idx][1]
        low_x = max(0, remaining_k - suffix_max[idx + 1])
        high_x = min(n_i, remaining_k)
        for x in range(low_x, high_x + 1):
            _walk(idx + 1, remaining_k - x, cur_num * math.comb(n_i, x))

    _walk(0, total_k, 1)
    denom = math.comb(total_n, total_k)
    return min(1.0, float(matching_sum / denom))


def exact_fisher_2x2(row1: Tuple[int, int], row2: Tuple[int, int]) -> float:
    """Two-sided exact Fisher test on a 2 x 2 table."""
    res = stats.fisher_exact([list(row1), list(row2)], alternative="two-sided")
    return float(res.pvalue)


def holm_bonferroni(p_values: Iterable[float]) -> List[float]:
    """Apply step-down Holm-Bonferroni correction preserving original element order."""
    p_list = [float(p) for p in p_values]
    m = len(p_list)
    if m == 0:
        return []
    order = sorted(range(m), key=lambda idx: p_list[idx])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, orig_idx in enumerate(order):
        scaled = (m - rank) * p_list[orig_idx]
        running_max = min(1.0, max(running_max, scaled))
        adjusted[orig_idx] = running_max
    return adjusted
