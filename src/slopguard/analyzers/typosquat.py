"""Typosquatting, homoglyph, and cross-ecosystem name-borrowing detectors."""

from __future__ import annotations

import re

from slopguard.corpus import TOP_NPM_PACKAGES, TOP_PYPI_PACKAGES
from slopguard.models import Ecosystem

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a"})


def damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def _collapse(name: str) -> str:
    return re.sub(r"[-_.]", "", name.lower())


def find_typosquat_match(name: str, ecosystem: Ecosystem) -> tuple[str, int, str] | None:
    """Return (target_package, distance, reason) if name looks like a typosquat."""
    low = name.lower().strip()
    corpus = TOP_PYPI_PACKAGES if ecosystem == Ecosystem.PYPI else TOP_NPM_PACKAGES
    if low in corpus:
        return None

    collapsed = _collapse(low)
    deleet = collapsed.translate(_HOMOGLYPHS)
    stripped_affix = re.sub(r"^(py|python|node|js)-|-(py|python|js|ts|lib|sdk)$", "", low)

    best: tuple[str, int, str] | None = None
    for target in corpus:
        if len(target) < 4:
            continue
        t_collapsed = _collapse(target)

        # Delimiter-removal or homoglyph clone (e.g., python-dotenv vs pythond0tenv)
        if collapsed == t_collapsed and low != target:
            return (target, 1, f"Delimiter variation of popular package '{target}'")
        if deleet == t_collapsed and collapsed != t_collapsed:
            return (target, 1, f"Homoglyph clone of popular package '{target}'")
        if stripped_affix == target and low != target:
            return (target, 1, f"Affix wrapper resembling popular package '{target}'")

        if abs(len(low) - len(target)) > 2:
            continue
        dist = damerau_levenshtein(low, target)
        max_dist = 1 if len(target) <= 6 else 2
        if 1 <= dist <= max_dist and (best is None or dist < best[1]):
            best = (target, dist, f"Edit distance {dist} from popular package '{target}'")

    return best


def check_cross_ecosystem(name: str, ecosystem: Ecosystem) -> str | None:
    """Detect LLM name-borrowing across PyPI <-> npm ecosystems."""
    low = name.lower().strip()
    if ecosystem == Ecosystem.PYPI:
        if low not in TOP_PYPI_PACKAGES and low in TOP_NPM_PACKAGES:
            return f"'{name}' is a popular npm package borrowed into PyPI (classic LLM cross-ecosystem hallucination)"
    else:
        if low not in TOP_NPM_PACKAGES and low in TOP_PYPI_PACKAGES:
            return f"'{name}' is a popular PyPI package borrowed into npm (classic LLM cross-ecosystem hallucination)"
    return None
