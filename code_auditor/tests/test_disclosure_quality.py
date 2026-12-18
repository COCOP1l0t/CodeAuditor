from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest

from code_auditor.cvss import base_score, report_score_errors
from code_auditor.retention import write_retain_manifest_v2
from code_auditor.validation.stage6 import validate_stage6_disclosure


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6),
        ("AV:L/AC:L/PR:H/UI:N/S:C/C:N/I:N/A:H", 6.0),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/S:C/AV:L/AC:L/PR:H/UI:N/C:N/I:N/A:H", 6.0),
    ],
)
def test_cvss_base_equations(vector: str, expected: float) -> None:
    assert base_score(vector) == expected


@pytest.mark.parametrize(
    "vector",
    [
        "AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/S:C",
        "AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H",
    ],
)
def test_cvss_rejects_missing_duplicate_or_invalid_metrics(vector: str) -> None:
    with pytest.raises(ValueError):
        base_score(vector)


def test_cvss_checks_wrapped_score_and_reordered_vector() -> None:
    text = "CVSS v3.1: 8.1 High\n\nVector: CVSS:3.1/S:U/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H"
    assert "9.8" in report_score_errors(text)[0]
    assert report_score_errors(text.replace("8.1", "9.8")) == []


def test_cvss_ignores_unlabelled_decimals_near_the_vector() -> None:
    # A section number in the same paragraph is not a written CVSS score.
    assert report_score_errors("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\nSee section 4.2.") == []
    assert (
        report_score_errors(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\nSee section 4.2."
        )
        == []
    )
    # A genuine mislabeled score is still reported.
    assert report_score_errors("CVSS v3.1: 4.2\n\nAV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_cvss_ignores_policy_score_ranges() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H"
    text = (
        "The policy treats CVSS 7.0-8.9 as High.\n\n"
        f"CVSS v3.1: `{vector}` - 8.2 High"
    )
    assert report_score_errors(text) == []


def test_cvss_accepts_explicit_contextual_cap_for_base_vector() -> None:
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    text = (
        f"CVSS v3.1: `{vector}` - 6.9 Medium. "
        "This is a project severity cap for an optional deployment; "
        "the uncapped base score is 7.5."
    )
    assert report_score_errors(text) == []


def test_cvss_checks_markdown_and_same_line_score() -> None:
    vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"
    text = f"- **CVSS v3.1:** `{vector}` — **8.1, High**"
    errors = report_score_errors(text)
    assert errors and errors[0].startswith("Line 1:") and "7.5" in errors[0]
    assert report_score_errors(text.replace("8.1", "7.5")) == []


def test_cvss_checks_bold_base_score_label() -> None:
    text = (
        "- **Base score:** **6.9 (Medium)**\n"
        "- **Vector:** `CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:N`"
    )
    errors = report_score_errors(text)
    assert errors and "6.4" in errors[0]
    assert report_score_errors(text.replace("6.9", "6.4")) == []


def _package(base: Path, *, report: str | None = None) -> None:
    text = report or (
        "# Example report\n\n## Summary\nExample.\n\n"
        "## Why This Is a Security Issue\nBoundary explanation.\n\n"
        "## Severity Assessment\nCVSS v3.1: 7.5 High\n"
        "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H\n\n"
        "## Security Impact\nAvailability.\n\n## Root Cause\nExample.\n\n"
        "## Reproduction\n### Observed Result\nRetained example evidence.\n"
    )
    (base / "report.md").write_text(text)
    (base / "email.txt").write_text("Subject: Example\n continuation\n\nBody.\n")
    (base / "evidence.txt").write_text("Benign fixture\n")
    with zipfile.ZipFile(base / "disclosure.zip", "w") as archive:
        for name in ("report.md", "evidence.txt"):
            archive.write(base / name, name)


def _errors(base: Path) -> list[str]:
    return [i.description for i in validate_stage6_disclosure(str(base))]


def test_static_package_validation_accepts_consistent_documents(tmp_path: Path) -> None:
    _package(tmp_path)
    assert _errors(tmp_path) == []


def test_github_template_is_preserved(tmp_path: Path) -> None:
    _package(
        tmp_path,
        report="### Summary\nOne.\n### Details\nTwo.\n### PoC\nExisting evidence.\n### Impact\nFour.\n",
    )
    assert _errors(tmp_path) == []


def test_section_names_inside_code_do_not_satisfy_template(tmp_path: Path) -> None:
    _package(tmp_path, report="# Report\n```markdown\n## Summary\nExample\n```\n")
    assert any(
        "Missing required section" in x and "Summary" in x for x in _errors(tmp_path)
    )


def test_empty_section_fails(tmp_path: Path) -> None:
    _package(
        tmp_path,
        report="### Summary\n### Details\nTwo.\n### PoC\nThree.\n### Impact\nFour.\n",
    )
    assert "Empty required section in disclosure report: Summary" in _errors(tmp_path)


def test_common_heading_variants_satisfy_template(tmp_path: Path) -> None:
    # A report derived from a Stage 5 retest uses "Severity" and "Reproduction
    # Steps"; it must not be rejected for wording alone.
    _package(
        tmp_path,
        report="# Example report\n\n## Summary\nExample.\n\n"
        "## Why This Is a Security Issue\nBoundary explanation.\n\n"
        "## Severity\nCVSS v3.1: 7.5 High\n"
        "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H\n\n"
        "## Impact\nAvailability.\n\n## Root Cause\nExample.\n\n"
        "## Reproduction Steps\nStep one.\n",
    )
    assert _errors(tmp_path) == []


@pytest.mark.parametrize(
    "identifier",
    [
        "- **Finding ID**: C-02",
        "- **Audit ID**: H-01",
        "- Vulnerability ID: M-03",
        "- Internal identifier: L-04",
    ],
)
def test_internal_audit_identifiers_fail(
    tmp_path: Path, identifier: str
) -> None:
    _package(tmp_path)
    report = (tmp_path / "report.md").read_text()
    (tmp_path / "report.md").write_text(f"# Example report\n{identifier}\n{report}")
    assert "Internal audit identifier in disclosure report metadata" in _errors(tmp_path)


def test_same_size_changed_archive_file_fails(tmp_path: Path) -> None:
    _package(tmp_path)
    evidence = tmp_path / "evidence.txt"
    evidence.write_text(evidence.read_text().replace("Benign", "Edited"))
    assert "Archive and local file differ: evidence.txt" in _errors(tmp_path)


def test_archive_only_support_file_is_valid(tmp_path: Path) -> None:
    _package(tmp_path)
    (tmp_path / "evidence.txt").unlink()
    assert _errors(tmp_path) == []


def test_corrupt_archive_is_diagnostic(tmp_path: Path) -> None:
    _package(tmp_path)
    (tmp_path / "disclosure.zip").write_bytes(b"broken")
    assert any("corrupt disclosure archive" in x for x in _errors(tmp_path))


@pytest.mark.parametrize(
    ("target", "valid"), [("evidence.txt", True), ("../outside", False)]
)
def test_archive_symlink_must_stay_inside_package(
    tmp_path: Path, target: str, valid: bool
) -> None:
    _package(tmp_path)
    with zipfile.ZipFile(tmp_path / "disclosure.zip", "a") as archive:
        member = zipfile.ZipInfo("support-link")
        member.create_system = 3
        member.external_attr = 0o120777 << 16
        archive.writestr(member, target)
    assert bool(_errors(tmp_path)) is not valid


@pytest.mark.parametrize(
    "email",
    [
        "Subject: Example\nBody without separator\n",
        "Subject: Example\nunindented continuation\n\nBody\n",
    ],
)
def test_malformed_email_headers_fail(tmp_path: Path, email: str) -> None:
    _package(tmp_path)
    (tmp_path / "email.txt").write_text(email)
    assert any("email" in x for x in _errors(tmp_path))


def test_retained_manifest_hash_mismatch_fails(tmp_path: Path) -> None:
    _package(tmp_path)
    reproduce = tmp_path / "reproduce.sh"
    reproduce.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(reproduce, 0o700)
    write_retain_manifest_v2(
        tmp_path,
        entrypoint="reproduce.sh",
        platform="linux",
        interpreter="sh",
        files=[
            ("report.md", "report"),
            ("email.txt", "disclosure"),
            ("evidence.txt", "evidence"),
            ("reproduce.sh", "entrypoint"),
            ("disclosure.zip", "disclosure"),
        ],
    )
    assert _errors(tmp_path) == []

    (tmp_path / "evidence.txt").write_text("Edited evidence\n")
    assert any(
        "Invalid retained disclosure manifest" in error for error in _errors(tmp_path)
    )
