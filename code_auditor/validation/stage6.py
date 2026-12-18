from __future__ import annotations

import hashlib
import os
import posixpath
import re
import stat
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from ..config import ValidationIssue
from ..cvss import report_score_errors
from ..retention import RetentionError, load_retain_manifest

# Canonical section -> accepted heading spellings (casefolded). Stage 5 retest
# reports and other upstream templates name these sections differently, so a
# substantively complete disclosure is not rejected on wording alone. The first
# spelling is the canonical one reported in validation messages.
_REQUIRED_REPORT_SECTIONS: dict[str, tuple[str, ...]] = {
    "Summary": ("summary", "overview"),
    "Why This Is a Security Issue": (
        "why this is a security issue",
        "why this is a vulnerability",
        "why it is a security issue",
        "security issue",
        "security rationale",
    ),
    "Severity Assessment": ("severity assessment", "severity", "severity rating"),
    "Security Impact": ("security impact", "impact", "security implications"),
    "Root Cause": ("root cause", "root cause analysis"),
    "Reproduction": (
        "reproduction",
        "steps to reproduce",
        "reproduction steps",
        "reproduce",
        "how to reproduce",
    ),
}

# A GitHub Security Advisory style report is accepted as a whole template.
_GITHUB_REPORT_SECTIONS: dict[str, tuple[str, ...]] = {
    "Summary": ("summary",),
    "Details": ("details",),
    "PoC": ("poc",),
    "Impact": ("impact",),
}
_MAX_DOCUMENT_BYTES = 4 * 1024 * 1024
_MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
_MAX_ARCHIVE_MEMBERS = 4096
_MAX_ARCHIVE_SYMLINK_BYTES = 4096

_FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_INTERNAL_ID_RE = re.compile(
    r"\b(?:finding|audit|vulnerability|vuln|internal)\s+(?:id|identifier)\b"
    r".*\b[CHML]-\d{2}\b",
    re.IGNORECASE,
)
_INTERNAL_PATH_RE = re.compile(
    r"/home/[^/\s]+/\.code_auditor/|/tmp/code-auditor/|stage[456]-(?:disclosures|pocs|vulnerabilities)/"
)
_BLANK_LINE_RE = re.compile(r"\r?\n[ \t]*\r?\n")
_HEADER_LINE_RE = re.compile(r"[A-Za-z][A-Za-z-]*:")


def _report_sections(text: str) -> tuple[dict[str, str], bool]:
    """Read Markdown headings outside fenced code, including nested sections."""
    sections: dict[str, list[str]] = {}
    active: list[tuple[int, str]] = []
    fence = ""
    for line in text.splitlines():
        marker = _FENCE_RE.match(line)
        if marker:
            token = marker[1]
            if not fence:
                fence = token
            elif (
                token[0] == fence[0]
                and len(token) >= len(fence)
                and not line[marker.end() :].strip()
            ):
                fence = ""
            for _, key in active:
                sections[key].append(line)
            continue
        heading = _HEADING_RE.match(line) if not fence else None
        if heading:
            depth = len(heading[1])
            key = heading[2].strip().casefold()
            active = [(d, k) for d, k in active if d < depth]
            sections.setdefault(key, [])
            active.append((depth, key))
        else:
            for _, key in active:
                sections[key].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}, bool(fence)


def _validate_report_document(report: str, issue: Callable[[str], None]) -> None:
    sections, unclosed = _report_sections(report)
    github = all(
        any(alias in sections for alias in aliases)
        for aliases in _GITHUB_REPORT_SECTIONS.values()
    )
    required = _GITHUB_REPORT_SECTIONS if github else _REQUIRED_REPORT_SECTIONS
    for section, aliases in required.items():
        matched = [alias for alias in aliases if alias in sections]
        if not matched:
            issue(f"Missing required section in disclosure report: {section}")
        elif not any(sections[alias] for alias in matched):
            issue(f"Empty required section in disclosure report: {section}")
    if unclosed:
        issue("Unclosed fenced code block in disclosure report")
    for error in report_score_errors(report, require_vector=not github):
        issue(error)
    if _INTERNAL_ID_RE.search(report):
        issue("Internal audit identifier in disclosure report metadata")
    if _INTERNAL_PATH_RE.search(report):
        issue("Internal workspace path in disclosure report")


def _email_has_subject(email: str) -> bool:
    head = _BLANK_LINE_RE.split(email, maxsplit=1)[0]
    for line in head.splitlines():
        if line.lower().startswith("subject:") and line.split(":", 1)[1].strip():
            return True
    return False


def _validate_email_document(
    base: Path, email: str, issue: Callable[[str], None]
) -> None:
    del base
    if not _email_has_subject(email):
        issue("Missing Subject line in disclosure email header")
    if not _BLANK_LINE_RE.search(email):
        issue("Disclosure email must separate headers and body with a blank line")
    for line in _BLANK_LINE_RE.split(email, maxsplit=1)[0].splitlines():
        if line and not line.startswith((" ", "\t")) and not _HEADER_LINE_RE.match(line):
            issue("Unindented continuation in disclosure email header")
            break
    for error in report_score_errors(email, require_vector=False):
        issue(f"Disclosure email: {error}")


def _validate_archive_symlink(
    archive: zipfile.ZipFile,
    member: zipfile.ZipInfo,
    member_path: PurePosixPath,
    prefix: PurePosixPath,
    local: Path,
    issue: Callable[[str], None],
) -> None:
    if member.file_size > _MAX_ARCHIVE_SYMLINK_BYTES:
        issue(f"Oversized archive symlink: {member.filename}")
        return
    with archive.open(member) as source:
        raw_target = source.read(_MAX_ARCHIVE_SYMLINK_BYTES + 1)
    if len(raw_target) > _MAX_ARCHIVE_SYMLINK_BYTES:
        issue(f"Oversized archive symlink: {member.filename}")
        return
    target = raw_target.decode("utf-8")
    resolved = posixpath.normpath(str(member_path.parent / target))
    if (
        target.startswith("/")
        or chr(92) in target
        or "\x00" in target
        or resolved == ".."
        or resolved.startswith("../")
        or not PurePosixPath(resolved).is_relative_to(prefix)
    ):
        issue(f"Unsafe archive symlink target: {member.filename}")
    elif local.is_symlink() and str(local.readlink()) != target:
        issue(f"Archive and local symlink differ: {member.filename}")
    elif os.path.lexists(local) and not local.is_symlink():
        issue(f"Archive symlink has a non-symlink counterpart: {member.filename}")


def _validate_disclosure_archive(
    base: Path, issue: Callable[[str], None]
) -> None:
    archive_path = base / "disclosure.zip"
    if not archive_path.is_file() or archive_path.is_symlink():
        return
    base_resolved = base.resolve()
    try:
        with zipfile.ZipFile(archive_path) as archive:
            members = archive.infolist()
            if (
                len(members) > _MAX_ARCHIVE_MEMBERS
                or sum(i.file_size for i in members) > _MAX_ARCHIVE_BYTES
            ):
                issue("Disclosure archive exceeds static validation size limit")
                return
            names = [i.filename for i in members]
            if len(set(names)) != len(names):
                issue("Duplicate archive member names")
            reports = [
                i
                for i in members
                if not i.is_dir() and PurePosixPath(i.filename).name == "report.md"
            ]
            if len(reports) != 1:
                issue("Disclosure archive must contain exactly one report.md")
                return
            prefix = PurePosixPath(reports[0].filename).parent
            decompressed_bytes = 0
            for member in members:
                member_path = PurePosixPath(member.filename)
                if (
                    member_path.is_absolute()
                    or ".." in member_path.parts
                    or chr(92) in member.filename
                ):
                    issue(f"Unsafe disclosure archive member: {member.filename}")
                    continue
                if member.is_dir():
                    continue
                if member_path.name == "email.txt":
                    issue("email.txt belongs outside the disclosure archive")
                if "__pycache__" in member_path.parts or member_path.suffix in {
                    ".pyc",
                    ".pyo",
                }:
                    issue(
                        f"Generated cache file in disclosure archive: {member.filename}"
                    )
                try:
                    relative = member_path.relative_to(prefix)
                except ValueError:
                    issue(
                        f"Archive member is outside the report directory: {member.filename}"
                    )
                    continue
                local = base / str(relative)
                if stat.S_ISLNK(member.external_attr >> 16):
                    _validate_archive_symlink(
                        archive, member, member_path, prefix, local, issue
                    )
                    continue
                archived = hashlib.sha256()
                member_bytes = 0
                with archive.open(member) as source:
                    while chunk := source.read(65536):
                        member_bytes += len(chunk)
                        decompressed_bytes += len(chunk)
                        if decompressed_bytes > _MAX_ARCHIVE_BYTES:
                            issue(
                                "Disclosure archive exceeds static validation size limit"
                            )
                            return
                        archived.update(chunk)
                # A standalone ZIP may be the only retained copy of a support
                # file. Compare counterparts that actually exist on disk (using
                # lexists so dangling symlinks are not skipped).
                if not os.path.lexists(local):
                    continue
                if (
                    local.is_symlink()
                    or not local.resolve().is_relative_to(base_resolved)
                    or not local.is_file()
                ):
                    issue(f"Unsafe local counterpart: {member.filename}")
                    continue
                if local.stat().st_size != member_bytes:
                    issue(f"Archive and local file differ: {member.filename}")
                    continue
                with local.open("rb") as source:
                    local_hash = hashlib.file_digest(source, "sha256").digest()
                if archived.digest() != local_hash:
                    issue(f"Archive and local file differ: {member.filename}")
    except (
        OSError,
        ValueError,
        UnicodeError,
        RuntimeError,
        zipfile.BadZipFile,
        NotImplementedError,
        zlib.error,
    ) as exc:
        issue(f"Unreadable or corrupt disclosure archive: {exc}")


def _validate_retain_manifest(base: Path, issue: Callable[[str], None]) -> None:
    manifest_path = base / "retain-manifest.json"
    if not manifest_path.exists():
        return
    try:
        load_retain_manifest(
            base,
            required_paths=(
                "report.md",
                "email.txt",
                "disclosure.zip",
                "reproduce.sh",
            ),
        )
    except (OSError, RetentionError) as exc:
        issue(f"Invalid retained disclosure manifest: {exc}")


def validate_stage6_disclosure(disclosure_dir: str) -> list[ValidationIssue]:
    """Statically validate documents and package consistency; execute nothing."""
    base = Path(disclosure_dir)
    issues: list[ValidationIssue] = []

    def issue(description: str) -> None:
        issues.append(
            ValidationIssue(
                description=description,
                expected="Complete, internally consistent disclosure documents and registered files.",
                fix="Review the original evidence and correct the document or package metadata; do not invent evidence.",
            )
        )

    documents: dict[str, str] = {}
    for name in ("report.md", "email.txt", "disclosure.zip"):
        path = base / name
        if not path.is_file() or path.is_symlink():
            issue(f"Missing required regular disclosure artifact: {name}")
            continue
        if name.endswith(".zip"):
            continue
        try:
            if path.stat().st_size > _MAX_DOCUMENT_BYTES:
                issue(f"Disclosure document exceeds size limit: {name}")
                continue
            documents[name] = path.read_text(encoding="utf-8")
            if not documents[name].strip():
                issue(f"Empty disclosure document: {name}")
        except (OSError, UnicodeError) as exc:
            issue(f"Unreadable disclosure document {name}: {exc}")

    if report := documents.get("report.md"):
        _validate_report_document(report, issue)
    if email := documents.get("email.txt"):
        _validate_email_document(base, email, issue)
    _validate_disclosure_archive(base, issue)
    _validate_retain_manifest(base, issue)
    return issues
