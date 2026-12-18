from __future__ import annotations

import re
from pathlib import Path

REPRODUCED_STATUSES = {"reproduced"}
FAILED_STATUSES = {"partially-reproduced", "not-reproduced", "false-positive"}
VALID_STATUSES = REPRODUCED_STATUSES | FAILED_STATUSES

_COMPOUND_STATUS_PATTERN = re.compile(
    r"(partially[-\s]+reproduced|not[-\s]+reproduced|false[-\s]+positive)",
    re.IGNORECASE,
)
# An affirmative status value, optionally after a "Reproduction Status:" label
# or list bullet. Checked before the negation heuristic so a genuine success
# whose narrative mentions an earlier failed attempt is not misread.
_LEADING_REPRODUCED_PATTERN = re.compile(
    r"^\s*(?:[#>*+-]+\s*|\|\s*)*(?:\*\*|__|`)*"
    r"(?:reproduction\s+status(?:\*\*|__|`)*\s*(?:[:=\-]|\|)\s*(?:\*\*|__|`)*)?"
    r"reproduced\b",
    re.IGNORECASE,
)
_BARE_REPRODUCED_PATTERN = re.compile(r"\breproduced\b", re.IGNORECASE)
_NEGATED_REPRODUCTION_PATTERN = re.compile(
    r"\b(?:not|never)\s+(?:successfully\s+)?(?:be\s+)?reproduced\b"
    r"|\bnon[-\s]?reproduc\w*\b"
    r"|\bcould\s+not\s+be\s+reproduced\b"
    r"|\bcould\s+not\s+reproduce\b"
    r"|\b(?:failed|unable)\s+to\s+reproduce\b"
    r"|\b(?:was|were|is|are)\s+not\s+able\s+to\s+reproduce\b",
    re.IGNORECASE,
)
# Broader negation guard: a negation marker within a few words before any
# "reproduc*" token. Agent prose uses many variants the explicit list above
# misses ("cannot be reproduced", "not fully reproduced", "has not been
# reproduced", "no longer reproduced", "not currently reproduced"); without this
# the bare-"reproduced" fallback misreads them as successes.
_NEGATION_BEFORE_REPRODUCED_PATTERN = re.compile(
    r"\b(?:not|never|cannot|can\s+not|can't|no\s+longer|unable|fail(?:ed|s|ing)?|without)\b"
    r"(?:\s+\w+){0,3}\s+reproduc\w*",
    re.IGNORECASE,
)


def _has_negated_reproduction(text: str) -> bool:
    return bool(
        _NEGATED_REPRODUCTION_PATTERN.search(text)
        or _NEGATION_BEFORE_REPRODUCED_PATTERN.search(text)
    )


def _normalize_status(raw_status: str) -> str:
    return re.sub(r"[-\s]+", "-", raw_status.strip().lower())


def _find_status_value(text: str) -> str | None:
    if _LEADING_REPRODUCED_PATTERN.match(text):
        return "reproduced"

    match = _COMPOUND_STATUS_PATTERN.search(text)
    if match:
        prefix = text[max(0, match.start() - 32) : match.start()]
        status = _normalize_status(match.group(1))
        if status == "false-positive" and re.search(
            r"\b(?:not|no|ruled\s+out|not\s+a)\s*$", prefix.strip(), re.IGNORECASE
        ):
            pass
        elif status in VALID_STATUSES:
            return status

    if _has_negated_reproduction(text):
        return "not-reproduced"

    if _BARE_REPRODUCED_PATTERN.search(text):
        return "reproduced"
    return None


def read_reproduction_status(report_path: str) -> str | None:
    """Extract a Stage 5 reproduction status from a report.

    The Stage 5 prompt asks for a ``Reproduction Status`` section, but older
    runs and noncompliant agent output sometimes put the status in a table or
    title. Prefer explicit status lines, then fall back to the opening text.
    """
    try:
        content = Path(report_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    lines = content.splitlines()
    for index, line in enumerate(lines):
        if "reproduction status" not in line.lower():
            continue

        status = _find_status_value(line)
        if status:
            return status

        for next_line in lines[index + 1 : index + 6]:
            stripped = next_line.strip()
            if not stripped:
                continue
            status = _find_status_value(stripped)
            if status:
                return status
            if stripped.startswith("#"):
                break

    opening = "\n".join(line for line in lines[:12] if line.strip())
    status = _find_status_value(opening)
    if status:
        return status

    success_match = re.search(r"\bsuccessfully\s+reproduced\b", content[:4000], re.IGNORECASE)
    if success_match:
        window = content[max(0, success_match.start() - 40) : success_match.end()]
        if not _has_negated_reproduction(window):
            return "reproduced"

    return None


def is_reproduced_status(status: str | None) -> bool:
    return status in REPRODUCED_STATUSES


def is_failed_status(status: str | None) -> bool:
    return status in FAILED_STATUSES
