from __future__ import annotations

import json
from typing import Any

from ..config import ValidationIssue


def file_missing_issue(file_path: str) -> ValidationIssue:
    return ValidationIssue(
        description=f'Output file not found: "{file_path}"',
        expected="The file should exist at the specified path.",
        fix="Ensure the output file was written to the correct path.",
    )


def read_file_or_issues(file_path: str) -> tuple[str, list[ValidationIssue]]:
    """Read an agent output file as text, never raising on bad bytes or I/O.

    Agent output has been observed with non-UTF-8 bytes (for example a stray
    binary byte inside a code snippet). Strict decoding would raise
    ``UnicodeDecodeError`` out of every validator and abort the audit, so the
    file is decoded with ``errors="replace"`` and all ``OSError`` variants are
    reported as validation issues instead of propagating.
    """
    try:
        with open(file_path, encoding="utf-8", errors="replace") as f:
            return f.read(), []
    except FileNotFoundError:
        return "", [file_missing_issue(file_path)]
    except OSError as exc:
        return "", [
            ValidationIssue(
                description=f'Cannot read output file "{file_path}": {exc}',
                expected="A readable output file at the specified path.",
                fix="Check that the path is a readable regular file.",
            )
        ]


def load_json_or_issues(
    file_path: str,
    *,
    expected_type: type[dict[str, Any]] | type[list[Any]] = dict,
    empty_description: str = "Output file is empty.",
    empty_expected: str,
    empty_fix: str,
    invalid_json_prefix: str = "Invalid JSON: ",
    invalid_json_fix: str = "Fix the JSON syntax error.",
    wrong_type_description: str = "Output file root must be a JSON object.",
    wrong_type_expected: str | None = None,
    wrong_type_fix: str = "Rewrite the file as a single JSON object.",
) -> tuple[Any | None, list[ValidationIssue]]:
    """Read a file, parse JSON, and validate its root type."""
    content, issues = read_file_or_issues(file_path)
    if issues:
        return None, issues

    if not content.strip():
        return None, [
            ValidationIssue(
                description=empty_description,
                expected=empty_expected,
                fix=empty_fix,
            )
        ]

    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        return None, [
            ValidationIssue(
                description=f"{invalid_json_prefix}{exc}",
                expected="Valid JSON.",
                fix=invalid_json_fix,
            )
        ]

    if not isinstance(data, expected_type):
        return None, [
            ValidationIssue(
                description=wrong_type_description,
                expected=wrong_type_expected or empty_expected,
                fix=wrong_type_fix,
            )
        ]

    return data, []
