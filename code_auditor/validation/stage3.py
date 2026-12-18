from __future__ import annotations

from ..config import ValidationIssue
from ..contracts import STAGE3_REQUIRED_FIELDS, STAGE3_SEVERITIES
from .common import load_json_or_issues


def validate_stage3_file(file_path: str) -> list[ValidationIssue]:
    data, issues = load_json_or_issues(
        file_path,
        empty_description="Bug finding file is empty.",
        empty_expected="A JSON object with finding details.",
        empty_fix="Write the finding as JSON, or delete the file if no bugs were found.",
        wrong_type_description="Finding file root must be a JSON object.",
    )
    if issues or data is None:
        return issues

    validation_issues: list[ValidationIssue] = [
        ValidationIssue(
            description=f'Missing required key: "{key}".',
            expected=f'A non-empty "{key}" field.',
            fix=f'Add "{key}" to the JSON object.',
        )
        for key in STAGE3_REQUIRED_FIELDS
        if key not in data or not data[key]
    ]

    severity = data.get("preliminary_severity")
    if severity is not None and severity != "":
        if not isinstance(severity, str) or severity.lower() not in STAGE3_SEVERITIES:
            validation_issues.append(ValidationIssue(
                description=f'Invalid preliminary_severity: "{severity}".',
                expected="One of: Critical, High, Medium, Low.",
                fix="Change preliminary_severity to one of: Critical, High, Medium, Low.",
            ))

    return validation_issues
