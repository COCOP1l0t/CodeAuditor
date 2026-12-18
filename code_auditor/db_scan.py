"""Output-directory artifact scanning, target-key hashing, and trajectory pruning."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from .contracts import read_json_object
from .disclosures import build_dedupe_key
from .layout import stage_dir
from .logger import get_logger
from .poc_artifacts import (
    ASAN_REPORT_FILENAME,
    TRIGGER_GRAPH_FILENAME,
    load_asan_report,
    load_trigger_graph,
    resolve_stage5_report_path,
    stage5_vuln_id,
)
from .reproduction_status import read_reproduction_status
from .retention import RetentionError, load_retain_manifest
from .utils import path_is_within

_VULN_ID_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_PROJECT_NAME_RE = re.compile(r"[A-Za-z0-9._-]+")
_OUTPUT_DIR_DATE_RE = re.compile(r"audit-output-(\d{4})(\d{2})(\d{2})")
logger = get_logger("db")


def _find_output_dirs(root: str) -> list[str]:
    """Locate ``audit-output-*`` directories below ``root`` (any depth)."""
    found: list[str] = []
    for dirpath, dirnames, _filenames in os.walk(root):
        for name in dirnames:
            if not name.startswith("audit-output"):
                continue
            candidate = os.path.join(dirpath, name)
            # A symlink named ``audit-output-*`` resolves outside the results
            # root during import, letting a crafted entry register an
            # arbitrary directory as a run's output_dir. Ignore linked
            # directories entirely (os.walk already does not descend them).
            if os.path.islink(candidate):
                continue
            found.append(candidate)
        # Never descend into output directories or git internals.
        dirnames[:] = [
            d for d in dirnames if not d.startswith("audit-output") and d != ".git"
        ]
    return sorted(found)


def _map_repo_target(output_dir: str, cloned: list[dict[str, str]]) -> str:
    """Map an output directory to a cloned repo path when names match."""
    project = os.path.basename(os.path.dirname(output_dir))
    for repo in cloned:
        if repo["name"] == project or os.path.basename(repo["path"]) == project:
            return repo["path"]
    return os.path.dirname(output_dir)


def _parse_output_dir_date(name: str) -> float | None:
    match = _OUTPUT_DIR_DATE_RE.search(name)
    if not match:
        return None
    try:
        return datetime(
            int(match.group(1)), int(match.group(2)), int(match.group(3))
        ).timestamp()
    except ValueError:
        return None


def compute_target_key(identity: dict) -> str:
    """Stable key for (repo name, commit, submodule commits)."""
    commit = identity.get("commit") or ""
    if not commit:
        return ""
    payload = {
        "repo": identity.get("repo_name") or "",
        "commit": commit,
        "submodules": sorted(
            (s.get("path", ""), s.get("commit", ""))
            for s in identity.get("submodules") or []
        ),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _as_list(value: Any) -> list[str]:
    """Normalize a str-or-list field to a list of strings."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _loads_json_dict(raw: Any) -> dict[str, Any]:
    try:
        parsed = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _loads_json_list(raw: Any) -> list[Any]:
    try:
        parsed = json.loads(raw or "[]")
    except (TypeError, ValueError):
        return []
    return parsed if isinstance(parsed, list) else []


def _as_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _lower(value: Any) -> str:
    return str(value).strip().lower() if value else ""


def _project_name_from_repo_url(repo_url: str, fallback: str) -> str:
    normalized = repo_url.strip().removesuffix(".git").rstrip("/")
    if normalized:
        name = normalized.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
        if _PROJECT_NAME_RE.fullmatch(name):
            return name
    return fallback


def _run_project(run: Mapping[str, Any] | sqlite3.Row) -> str:
    """Return the Disclosure project identity used when a Run was synced."""
    if isinstance(run, sqlite3.Row):
        keys = set(run.keys())
        repo_name = run["repo_name"] if "repo_name" in keys else None
        target = run["target"] if "target" in keys else None
        output_dir = run["output_dir"] if "output_dir" in keys else None
        repo_url = run["repo_url"] if "repo_url" in keys else None
    else:
        repo_name = run.get("repo_name")
        target = run.get("target")
        output_dir = run.get("output_dir")
        repo_url = run.get("repo_url")
    fallback = str(repo_name or "") or os.path.basename(
        os.path.realpath(str(target or output_dir or ""))
    )
    return _project_name_from_repo_url(str(repo_url or ""), fallback)


def _has_local_disclosure_report(artifacts: list[dict[str, Any]]) -> bool:
    return any(
        isinstance(artifact, dict)
        and artifact.get("label") == "Stage 6 Report"
        and os.path.isfile(str(artifact.get("path") or ""))
        for artifact in artifacts
    )


def _stage5_terminal_paths(
    artifacts: list[dict[str, Any]],
    *,
    root: str | None = None,
) -> tuple[str, str, str, str] | None:
    """Resolve a registered Stage 5 report to its output and PoC directories."""
    for artifact in artifacts:
        if not isinstance(artifact, dict) or artifact.get("label") != "Stage 5 Report":
            continue
        path = artifact.get("path")
        if not isinstance(path, str) or not path:
            continue
        report_file = os.path.realpath(os.path.expanduser(path))
        if root and not path_is_within(report_file, root):
            continue
        poc_dir = os.path.dirname(report_file)
        stage5_dir = os.path.dirname(poc_dir)
        vuln_id = os.path.basename(poc_dir)
        if (
            os.path.basename(stage5_dir) != "stage5-pocs"
            or stage5_vuln_id(vuln_id) is None
            or not os.path.isfile(report_file)
        ):
            continue
        return os.path.dirname(stage5_dir), poc_dir, report_file, vuln_id
    return None


def _registered_stage5_report(output_dir: str, report_value: object) -> str | None:
    """Resolve a reproduced PoC report only when it is still on disk."""
    return resolve_stage5_report_path(output_dir, report_value)


def _stage6_terminal_paths(
    artifacts: list[dict[str, Any]],
    *,
    root: str | None = None,
) -> tuple[str, str, str, str] | None:
    """Resolve a retained Stage 6 reproducer to its disclosure directory."""
    for artifact in artifacts:
        if not isinstance(artifact, dict) or artifact.get("label") != "Stage 6 Report":
            continue
        path = artifact.get("path")
        if not isinstance(path, str) or not path:
            continue
        report_file = os.path.realpath(os.path.expanduser(path))
        if root and not path_is_within(report_file, root):
            continue
        disclosure_dir = os.path.dirname(report_file)
        vuln_dir = os.path.dirname(disclosure_dir)
        stage6_dir = os.path.dirname(vuln_dir)
        vuln_id = os.path.basename(vuln_dir)
        if (
            os.path.basename(disclosure_dir) != "disclosure"
            or os.path.basename(stage6_dir) != "stage6-disclosures"
            or _VULN_ID_PATTERN.fullmatch(vuln_id) is None
            or not os.path.isfile(report_file)
        ):
            continue
        relative_report = Path(report_file).relative_to(disclosure_dir).as_posix()
        try:
            manifest = load_retain_manifest(
                disclosure_dir,
                required_paths=[relative_report],
            )
        except RetentionError:
            continue
        entrypoint = os.path.realpath(os.path.join(disclosure_dir, manifest.entrypoint))
        if not path_is_within(entrypoint, disclosure_dir) or not os.path.isfile(
            entrypoint
        ):
            continue
        return os.path.dirname(stage6_dir), disclosure_dir, report_file, vuln_id
    return None


def _terminal_paths(
    artifacts: list[dict[str, Any]],
    *,
    root: str | None = None,
) -> tuple[str, str, str, str] | None:
    """Prefer a portable Stage 6 reproducer, with legacy Stage 5 fallback."""
    return _stage6_terminal_paths(artifacts, root=root) or _stage5_terminal_paths(
        artifacts, root=root
    )


def _retained_stage6_evidence(
    disclosure_dir: Path,
    vuln_id: str,
) -> tuple[str, str]:
    """Return only manifest-retained, validated Stage 6 runtime evidence."""
    try:
        manifest = load_retain_manifest(disclosure_dir)
    except RetentionError:
        return "", ""

    evidence_paths = {
        retained.path for retained in manifest.files if retained.role == "evidence"
    }

    trigger_graph_path = ""
    if TRIGGER_GRAPH_FILENAME in evidence_paths:
        graph = disclosure_dir / TRIGGER_GRAPH_FILENAME
        _, graph_errors = load_trigger_graph(str(graph), expected_finding_id=vuln_id)
        if graph_errors:
            logger.warning(
                "Ignoring invalid retained Stage 6 trigger graph %s: %s",
                graph,
                "; ".join(graph_errors),
            )
        else:
            trigger_graph_path = str(graph)

    asan_report_path = ""
    if ASAN_REPORT_FILENAME in evidence_paths:
        asan = disclosure_dir / ASAN_REPORT_FILENAME
        _, asan_errors = load_asan_report(str(asan))
        if asan_errors:
            logger.warning(
                "Ignoring invalid retained Stage 6 ASan report %s: %s",
                asan,
                "; ".join(asan_errors),
            )
        else:
            asan_report_path = str(asan)

    return trigger_graph_path, asan_report_path


def _parse_finding(path: Path) -> dict[str, Any] | None:
    try:
        data = read_json_object(path)
    except ValueError:
        return None
    finding_key = path.stem
    au_id = finding_key.split("-F-")[0] if "-F-" in finding_key else ""
    return {
        "finding_key": finding_key,
        "au_id": au_id,
        "title": data.get("title") or "",
        "location": data.get("location") or "",
        "vulnerability_class": _json_text(_as_list(data.get("vulnerability_class"))),
        "root_cause": data.get("root_cause") or "",
        "preliminary_severity": _lower(data.get("preliminary_severity")),
        "raw_json": _json_text(data),
    }


def _parse_vuln(path: Path, repo_url: str = "") -> dict[str, Any] | None:
    try:
        data = read_json_object(path)
    except ValueError:
        return None
    trace = data.get("data_flow_trace")
    trace = trace if isinstance(trace, dict) else {}
    try:
        dedupe_key = build_dedupe_key(data, repo_url=repo_url)
    except Exception:
        dedupe_key = ""
    return {
        "vuln_id": str(data.get("id") or path.stem),
        "severity": _lower(data.get("severity")),
        "cvss_score": _as_float(data.get("cvss_score")),
        "title": data.get("title") or "",
        "location": data.get("location") or "",
        "trigger": data.get("trigger") or "",
        "cwe_ids": _json_text(_as_list(data.get("cwe_id") or data.get("cwe"))),
        "vulnerability_class": _json_text(_as_list(data.get("vulnerability_class"))),
        "entry_point": trace.get("entry_point") or "",
        "sink": trace.get("sink") or "",
        "propagation_chain": _json_text(_as_list(trace.get("propagation_chain"))),
        "neutralizing_checks": trace.get("neutralizing_checks") or "",
        "prerequisites": data.get("prerequisites") or "",
        "impact": data.get("impact") or "",
        "code_snippet": data.get("code_snippet") or "",
        "dedupe_key": dedupe_key,
        "raw_json": _json_text(data),
    }


def scan_output_dir(output_dir: str, repo_url: str = "") -> dict[str, Any]:
    """Parse stage 2-6 artifacts under an output directory.

    ``unreadable_keys`` records artifacts that exist on disk but could not be
    parsed (for example a half-written Stage 4 file). Callers must not treat
    them as deleted.
    """
    base = Path(output_dir)
    result: dict[str, Any] = {
        "analysis_units": [],
        "findings": [],
        "vulnerabilities": [],
        "pocs": [],
        "disclosures": [],
        "unreadable_keys": {
            "analysis_units": [],
            "findings": [],
            "vulnerabilities": [],
        },
    }
    if not base.is_dir():
        return result

    aus_dir = Path(stage_dir(str(base), 2))
    if aus_dir.is_dir():
        for path in sorted(aus_dir.glob("AU-*.json")):
            try:
                data = read_json_object(path)
            except ValueError:
                result["unreadable_keys"]["analysis_units"].append(path.stem)
                continue
            result["analysis_units"].append(
                {
                    "au_id": path.stem,
                    "description": data.get("description") or "",
                    "files": _json_text(_as_list(data.get("files"))),
                    "focus": data.get("focus") or "",
                    "raw_json": _json_text(data),
                }
            )

    findings_dir = Path(stage_dir(str(base), 3))
    for path in sorted(findings_dir.glob("*.json")) if findings_dir.is_dir() else []:
        finding = _parse_finding(path)
        if finding:
            result["findings"].append(finding)
        else:
            result["unreadable_keys"]["findings"].append(path.stem)

    vuln_dir = Path(stage_dir(str(base), 4))
    if vuln_dir.is_dir():
        for path in sorted(vuln_dir.glob("*.json")):
            if path.name == "semantic-dedupe.json":
                continue
            vuln = _parse_vuln(path, repo_url)
            if vuln:
                result["vulnerabilities"].append(vuln)
            else:
                result["unreadable_keys"]["vulnerabilities"].append(path.stem)

    pocs_dir = Path(stage_dir(str(base), 5))
    if pocs_dir.is_dir():
        scanned_vuln_ids: set[str] = set()
        pocs_by_id: dict[str, dict[str, Any]] = {}
        for report in sorted(pocs_dir.glob("*/report.md")):
            is_fp_dir = report.parent.name.endswith("_fp")
            vuln_id = report.parent.name.removesuffix("_fp")
            if vuln_id in pocs_by_id:
                if is_fp_dir:
                    logger.warning(
                        "Stage 5: Ignoring duplicate _fp report %s because %s already exists",
                        report,
                        pocs_by_id[vuln_id]["report_path"],
                    )
                    continue
                logger.warning(
                    "Stage 5: Preferring non-_fp report %s over %s",
                    report,
                    pocs_by_id[vuln_id]["report_path"],
                )
            scanned_vuln_ids.add(vuln_id)
            status = read_reproduction_status(str(report)) or "unknown"
            # The directory suffix is the stage contract for a failed or
            # otherwise non-actionable reproduction.  Normalize stale agent
            # prose (for example, ``partially-reproduced``) so maintenance
            # backfills do not retry the same failed candidate indefinitely.
            if is_fp_dir:
                status = "false-positive"
            trigger_graph = report.parent / TRIGGER_GRAPH_FILENAME
            trigger_graph_path = ""
            if trigger_graph.is_file():
                _, graph_errors = load_trigger_graph(
                    str(trigger_graph), expected_finding_id=vuln_id
                )
                if graph_errors:
                    logger.warning(
                        "Ignoring invalid Stage 5 trigger graph %s: %s",
                        trigger_graph,
                        "; ".join(graph_errors),
                    )
                else:
                    trigger_graph_path = trigger_graph.relative_to(base).as_posix()
            asan_report = report.parent / ASAN_REPORT_FILENAME
            asan_report_path = ""
            if asan_report.is_file():
                _, asan_errors = load_asan_report(str(asan_report))
                if asan_errors:
                    logger.warning(
                        "Ignoring invalid Stage 5 ASan report %s: %s",
                        asan_report,
                        "; ".join(asan_errors),
                    )
                else:
                    asan_report_path = asan_report.relative_to(base).as_posix()
            pocs_by_id[vuln_id] = {
                "vuln_id": vuln_id,
                "status": status,
                "report_path": report.relative_to(base).as_posix(),
                "trigger_graph_path": trigger_graph_path,
                "asan_report_path": asan_report_path,
            }
        result["pocs"].extend(pocs_by_id.values())
        # PoC tasks whose agent died before writing a report (e.g. API quota
        # exhaustion) leave a directory without report.md. Record them as
        # errors so History shows the gap instead of hiding it.
        for entry in sorted(pocs_dir.iterdir()):
            if not entry.is_dir() or (entry / "report.md").is_file():
                continue
            vuln_id = entry.name.removesuffix("_fp")
            if (
                vuln_id in scanned_vuln_ids
                or _VULN_ID_PATTERN.fullmatch(vuln_id) is None
            ):
                continue
            result["pocs"].append(
                {
                    "vuln_id": vuln_id,
                    "status": "error",
                    "report_path": "",
                    "trigger_graph_path": "",
                    "asan_report_path": "",
                }
            )

    disclosures_dir = Path(stage_dir(str(base), 6))
    if disclosures_dir.is_dir():
        for entry in sorted(disclosures_dir.iterdir()):
            disclosure = entry / "disclosure"
            if not entry.is_dir() or not disclosure.is_dir():
                continue

            def _rel(name: str, *, _disclosure: Path = disclosure) -> str:
                p = _disclosure / name
                return p.relative_to(base).as_posix() if p.is_file() else ""

            trigger_graph_path, asan_report_path = _retained_stage6_evidence(
                disclosure, entry.name
            )

            result["disclosures"].append(
                {
                    "vuln_id": entry.name,
                    "report_path": _rel("report.md"),
                    "email_path": _rel("email.txt"),
                    "zip_path": _rel("disclosure.zip"),
                    "trigger_graph_path": (
                        Path(trigger_graph_path).relative_to(base).as_posix()
                        if trigger_graph_path
                        else ""
                    ),
                    "asan_report_path": (
                        Path(asan_report_path).relative_to(base).as_posix()
                        if asan_report_path
                        else ""
                    ),
                }
            )

    return result


def _trajectory_ref_removed(
    path_value: object,
    prefixes: set[str],
    files: set[str],
) -> bool:
    """Return whether a ``subagent_trajectory_ref`` points at purged evidence."""
    if not isinstance(path_value, str) or not path_value:
        return False
    relative = path_value.replace("\\", "/")
    if relative in files:
        return True
    return any(
        relative == prefix or relative.startswith(prefix + "/") for prefix in prefixes
    )


def _prune_trajectory_refs(
    output_dir: str,
    prefixes: set[str],
    files: set[str],
) -> int:
    """Remove delegations to purged PoC/Disclosure artifacts from a run's ATIF.

    The run-level document is the index of child trajectories. Deleting the
    Stage 5/6 evidence without updating it would leave dangling references, so
    the matching delegation steps are dropped and ``total_steps`` is refreshed.
    """
    from .trajectory import TrajectoryRecorder

    root_path = Path(output_dir) / "trajectories" / "trajectory.json"
    if not root_path.is_file():
        return 0
    try:
        recorder = TrajectoryRecorder.load(root_path, redact=False)
    except Exception:  # pragma: no cover - defensive
        logger.exception("Could not read run trajectory %s", root_path)
        return 0
    if recorder is None:
        return 0
    removed = 0
    kept_steps: list[dict[str, Any]] = []
    for step in recorder.steps:
        observation = step.get("observation")
        results = observation.get("results") if isinstance(observation, dict) else None
        if isinstance(results, list) and results:
            kept_results: list[dict[str, Any]] = []
            for result in results:
                if not isinstance(result, dict):
                    kept_results.append(result)
                    continue
                refs = result.get("subagent_trajectory_ref")
                if isinstance(refs, list) and refs:
                    kept_refs = [
                        ref
                        for ref in refs
                        if not _trajectory_ref_removed(
                            ref.get("trajectory_path") if isinstance(ref, dict) else None,
                            prefixes,
                            files,
                        )
                    ]
                    removed += len(refs) - len(kept_refs)
                    if kept_refs:
                        kept_results.append(
                            {**result, "subagent_trajectory_ref": kept_refs}
                        )
                        continue
                    if result.get("content") or result.get("extra"):
                        kept_results.append(
                            {
                                key: value
                                for key, value in result.items()
                                if key != "subagent_trajectory_ref"
                            }
                        )
                        continue
                    continue
                kept_results.append(result)
            if kept_results:
                step["observation"] = {"results": kept_results}
                kept_steps.append(step)
                continue
            if step.get("message") or not step.get("extra", {}).get("label"):
                step.pop("observation", None)
                kept_steps.append(step)
            continue
        kept_steps.append(step)
    if not removed:
        return 0
    recorder.steps = kept_steps
    metrics = (
        recorder.final_metrics if isinstance(recorder.final_metrics, dict) else {}
    )
    recorder.final_metrics = {**metrics, "total_steps": len(kept_steps)}
    try:
        recorder.write(root_path)
    except Exception:  # pragma: no cover - defensive
        logger.exception("Could not update run trajectory %s", root_path)
        return 0
    logger.info(
        "Removed %d purged trajectory reference(s) from %s.", removed, root_path
    )
    return removed
