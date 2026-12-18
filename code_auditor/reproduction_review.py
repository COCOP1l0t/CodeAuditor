from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from .agent import run_agent
from .config import AuditConfig, ValidationIssue, select_poc_model
from .logger import get_logger
from .prompts import load_prompt
from .retention import (
    export_retained_artifacts,
    load_retain_manifest,
    secure_generated_manifest_mode,
)
from .sandbox import DockerScratch, docker_scratch
from .validation.stage6 import validate_stage6_disclosure

logger = get_logger("reproduction-review")

_DISPOSITIONS = {
    "still-vulnerable",
    "likely-fixed",
    "harness-stale",
    "environment-blocked",
    "false-positive-possible",
    "unknown",
}
_OUTCOMES = {"reproduced", "not-reproduced", "inconclusive", "error"}
_MAX_REVIEW_FILE_BYTES = 4 * 1024 * 1024
_DRAFT_REQUIRED_PATHS = (
    "report.md",
    "email.txt",
    "disclosure.zip",
    "reproduce.sh",
)


def _load_assessment(path: Path, expected_outcome: str) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise ValueError("reproduction review did not produce assessment.json")
    if path.stat().st_size > _MAX_REVIEW_FILE_BYTES:
        raise ValueError("reproduction assessment exceeds the size limit")
    try:
        assessment = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid reproduction assessment: {exc}") from exc
    if not isinstance(assessment, dict) or assessment.get("schema_version") != 1:
        raise ValueError("reproduction assessment must use schema_version 1")
    if assessment.get("outcome") != expected_outcome:
        raise ValueError(
            "Agent assessment outcome does not match the recorded PoC result"
        )
    if assessment.get("disposition") not in _DISPOSITIONS:
        raise ValueError("Agent assessment has an unsupported disposition")
    for field in ("summary", "source_analysis", "disclosure_update"):
        value = assessment.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Agent assessment is missing {field}")
    return assessment


def _copy_regular(source: Path, destination: Path) -> None:
    info = source.lstat()
    # lstat() never follows links, so a symlink is already non-regular here.
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"review output must be a regular file: {source.name}")
    if info.st_size > _MAX_REVIEW_FILE_BYTES:
        raise ValueError(f"review output exceeds size limit: {source.name}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination, follow_symlinks=False)
    os.chmod(destination, 0o600)


def _persist_draft(
    source: Path,
    destination: Path,
    *,
    max_file_bytes: int,
    max_total_bytes: int,
) -> bool:
    """Copy a sandbox draft to a durable path before it is validated.

    A draft that fails validation must stay inspectable instead of disappearing
    with the sandbox, so it is persisted first and validated afterwards. Only
    regular files are copied (symlinks and other non-regular entries are
    rejected) and both per-file and total sizes are bounded, so an unusable
    draft cannot escape the sandbox or fill the disk.

    Returns True when a copy was made.
    """
    if source.resolve() == destination.resolve():
        return False
    if os.path.lexists(destination) and (destination.is_symlink() or not destination.is_dir()):
        raise ValueError("disclosure draft destination is not a real directory")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(
        tempfile.mkdtemp(prefix=f".{destination.name}-staging-", dir=destination.parent)
    )
    os.chmod(staging, 0o700)
    backup: Path | None = None
    try:
        total = 0
        for path in sorted(source.rglob("*")):
            relative = path.relative_to(source)
            if path.is_symlink():
                raise ValueError(f"disclosure draft contains a symlink: {relative}")
            if path.is_dir():
                (staging / relative).mkdir(mode=0o700, exist_ok=True)
                continue
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(
                    f"disclosure draft contains a non-regular file: {relative}"
                )
            if info.st_size > max_file_bytes:
                raise ValueError(f"disclosure draft file exceeds size limit: {relative}")
            total += info.st_size
            if total > max_total_bytes:
                raise ValueError("disclosure draft exceeds the total size limit")
            target = staging / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target, follow_symlinks=False)
            # Preserve owner permission bits only (never group/world write or
            # setuid/setgid/sticky bits from sandbox files).
            os.chmod(target, stat.S_IMODE(info.st_mode) & 0o700)
        if os.path.lexists(destination):
            backup = destination.parent / f".{destination.name}-backup-{os.getpid()}"
            if os.path.lexists(backup):
                shutil.rmtree(backup)
            os.replace(destination, backup)
        os.replace(staging, destination)
        if backup is not None and os.path.lexists(backup):
            shutil.rmtree(backup, ignore_errors=True)
        return True
    except BaseException:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        if backup is not None and os.path.lexists(backup) and not os.path.lexists(destination):
            with contextlib.suppress(OSError):
                os.replace(backup, destination)
        raise


def _record_draft_issues(draft: Path, issues: list[ValidationIssue]) -> str:
    """Record why a persisted disclosure draft was rejected."""
    path = draft.parent / "disclosure-draft-validation.json"
    payload = {
        "schema_version": 1,
        "status": "rejected",
        "draft": draft.name,
        "issues": [
            {
                "description": issue.description,
                "expected": issue.expected,
                "fix": issue.fix,
            }
            for issue in issues
        ],
    }
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.chmod(path, 0o600)
    return str(path)


async def run_reproduction_review(
    config: AuditConfig,
    *,
    candidate: dict[str, Any],
    result_path: str,
    retest_report_path: str,
    finding_path: str,
    outcome: str,
) -> dict[str, Any]:
    """Analyze one pinned latest-source retest and prepare a local update draft."""
    if outcome not in _OUTCOMES:
        raise ValueError(f"unsupported reproduction outcome: {outcome}")

    persistent_dir = Path(config.output_dir, "reproduction-review")
    persistent_dir.mkdir(parents=True, exist_ok=True)
    previous_dir = candidate.get("reference_dir") or ""

    scratch_cm: contextlib.AbstractAsyncContextManager[DockerScratch | None]
    if config.sandbox_enabled:
        scratch_cm = docker_scratch(
            config,
            f"reproduction-review-{candidate.get('vuln_id') or 'unknown'}",
            source_commit=config.poc_source_commit or "",
            logger=logger,
            scratch_factory=DockerScratch,
        )
    else:
        scratch_cm = contextlib.nullcontext(None)

    async with scratch_cm as sandbox:
        work_config = config
        work_result = Path(result_path)
        work_retest = Path(retest_report_path)
        work_finding = Path(finding_path)
        work_previous = Path(previous_dir) if previous_dir else None
        if sandbox is not None:
            work_config = sandbox.audit_config(config)
            work_result = sandbox.copy_input(result_path, "reproduction-result.json")
            work_retest_dir = sandbox.copy_input_tree(
                str(Path(retest_report_path).parent), "latest-retest"
            )
            work_retest = work_retest_dir / Path(retest_report_path).name
            work_finding = sandbox.copy_input(finding_path, "finding.json")
            if previous_dir:
                work_previous = sandbox.copy_input_tree(
                    previous_dir, "previous-disclosure"
                )

        work_dir = Path(work_config.output_dir, "reproduction-review")
        work_dir.mkdir(parents=True, exist_ok=True)
        prompt = load_prompt(
            "reproduction_review.md",
            {
                "finding_path": str(work_finding),
                "result_path": str(work_result),
                "retest_report_path": str(work_retest),
                "previous_disclosure_path": str(work_previous)
                if work_previous
                else "not available",
                "target_path": work_config.poc_worktree or work_config.target,
                "output_dir": str(work_dir),
                "project": str(candidate.get("project") or ""),
                "title": str(candidate.get("title") or candidate.get("vuln_id") or ""),
                "base_commit": str(
                    candidate.get("audited_commit") or candidate.get("commit") or "unknown"
                ),
                "tested_commit": str(config.poc_source_commit or ""),
                "outcome": outcome,
            },
        )

        await run_agent(
            prompt,
            work_config,
            cwd=work_config.poc_worktree or work_config.target,
            max_turns=120,
            model=select_poc_model(config),
            effort="medium",
            log_file=str(work_dir / "agent.log"),
            sandbox=sandbox,
        )
        assessment = _load_assessment(work_dir / "assessment.json", outcome)
        report = work_dir / "retest-report.md"
        try:
            report_info = report.lstat()
        except OSError as exc:
            raise ValueError(
                "reproduction review did not produce retest-report.md"
            ) from exc
        if (
            not stat.S_ISREG(report_info.st_mode)
            or stat.S_ISLNK(report_info.st_mode)
            or report_info.st_size > _MAX_REVIEW_FILE_BYTES
        ):
            raise ValueError("reproduction review did not produce retest-report.md")
        try:
            report_text = report.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise ValueError(
                "reproduction review produced an invalid retest-report.md"
            ) from exc
        if not report_text.strip():
            raise ValueError("reproduction review did not produce retest-report.md")

        if sandbox is not None:
            _copy_regular(
                work_dir / "assessment.json", persistent_dir / "assessment.json"
            )
            _copy_regular(report, persistent_dir / "retest-report.md")

        draft_dir = work_dir / "disclosure-draft"
        persistent_draft = persistent_dir / "disclosure-draft"
        if outcome == "reproduced":
            if not draft_dir.is_dir():
                raise ValueError(
                    "successful latest-source reproduction has no disclosure draft"
                )
            # Persist before validating: a rejected draft must remain on disk for
            # inspection and manual repair rather than vanishing with the sandbox.
            _persist_draft(
                draft_dir,
                persistent_draft,
                max_file_bytes=config.retain_max_file_bytes,
                max_total_bytes=config.retain_max_total_bytes,
            )
            # The sandbox agent may create this manifest with the process umask
            # (commonly 0644). Finalize its mode before the first validation so
            # a valid draft is not rejected solely for inherited permissions.
            secure_generated_manifest_mode(str(persistent_draft))
            issues = validate_stage6_disclosure(str(persistent_draft))
            if issues:
                _record_draft_issues(persistent_draft, issues)
                raise ValueError(
                    "invalid refreshed disclosure draft: "
                    + "; ".join(issue.description for issue in issues)
                )
            load_retain_manifest(
                str(persistent_draft),
                required_paths=_DRAFT_REQUIRED_PATHS,
                max_file_bytes=config.retain_max_file_bytes,
                max_total_bytes=config.retain_max_total_bytes,
            )
            # Normalize both Docker and local-worktree output through the
            # bounded retain manifest.  In local mode source and destination
            # are the same directory; the exporter still atomically replaces
            # it with only the registered regular files.
            export_retained_artifacts(
                str(persistent_draft),
                str(persistent_draft),
                required_paths=_DRAFT_REQUIRED_PATHS,
                max_file_bytes=config.retain_max_file_bytes,
                max_total_bytes=config.retain_max_total_bytes,
            )
            issues = validate_stage6_disclosure(str(persistent_draft))
            if issues:
                raise ValueError(
                    "invalid retained disclosure draft: "
                    + "; ".join(issue.description for issue in issues)
                )

        return {
            **assessment,
            "assessment_path": str(persistent_dir / "assessment.json"),
            "retest_report_path": str(persistent_dir / "retest-report.md"),
            "draft_path": str(persistent_draft) if outcome == "reproduced" else "",
        }
