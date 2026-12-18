"""Shared observation memory helpers and read-only markdown mirror.

Observations capture reusable, function-level security conclusions discovered
by workers (for example trust boundaries, contracts, cross-file data flows,
dead code, and already-investigated paths). SQLite owns the canonical rows;
``render_observations_mirror`` renders a deterministic read-only markdown view
under ``<output_dir>/observations/`` for human review.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .logger import get_logger

logger = get_logger("observations")

OBSERVATION_KINDS: frozenset[str] = frozenset(
    {
        "contract",
        "trust_boundary",
        "data_flow",
        "dead_code",
        "already_investigated",
    }
)

_WHITESPACE_RE = re.compile(r"\s+")
_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
_GENERATED_NOTICE = (
    "<!-- Generated from SQLite observations. "
    "Read-only mirror; do not edit manually. -->"
)


def normalize_conclusion(text: str) -> str:
    """Normalize conclusion text for deterministic deduplication."""
    return _WHITESPACE_RE.sub(" ", str(text or "")).strip().lower()


def compute_observation_id(
    run_id: int,
    file_path: str,
    function_name: str | None,
    kind: str,
    conclusion: str,
) -> str:
    """Compute a deterministic observation id that collapses equivalent notes."""
    norm_file = str(file_path or "").replace("\\", "/").strip()
    norm_fn = str(function_name or "").strip()
    norm_kind = str(kind or "").strip().lower()
    norm_conclusion = normalize_conclusion(conclusion)
    payload = json.dumps(
        [int(run_id), norm_file, norm_fn, norm_kind, norm_conclusion],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:16]
    return f"obs-{int(run_id)}-{digest}"


@dataclass(frozen=True)
class ObservationRecord:
    """Canonical observation record matching architecture §6.4."""

    observation_id: str
    file_path: str
    function_name: str | None
    lines: str | None
    kind: str
    conclusion: str
    evidence: tuple[str, ...] = ()
    source_work_item: str | None = None

    def __post_init__(self) -> None:
        if not self.observation_id:
            raise ValueError("observation_id must not be empty")
        if not self.file_path:
            raise ValueError("file_path must not be empty")
        if self.kind not in OBSERVATION_KINDS:
            raise ValueError(
                f"Unsupported observation kind {self.kind!r}; "
                f"expected one of {sorted(OBSERVATION_KINDS)}"
            )
        if not self.conclusion:
            raise ValueError("conclusion must not be empty")

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dict suitable for JSON or AuditStore persistence."""
        return {
            "observation_id": self.observation_id,
            "file_path": self.file_path,
            "function_name": self.function_name,
            "lines": self.lines,
            "kind": self.kind,
            "conclusion": self.conclusion,
            "evidence": list(self.evidence),
            "source_work_item": self.source_work_item,
        }

    @classmethod
    def from_raw(
        cls,
        run_id: int,
        raw: Mapping[str, Any],
        source_work_item: str | None = None,
    ) -> ObservationRecord:
        """Build a validated ObservationRecord from a raw worker or DB mapping."""
        file_path = str(raw.get("file_path") or raw.get("file") or "").strip()
        raw_fn = (
            raw.get("function_name")
            if raw.get("function_name") is not None
            else raw.get("function")
        )
        function_name = str(raw_fn).strip() if raw_fn is not None else None
        if function_name == "":
            function_name = None

        raw_lines = raw.get("lines")
        lines = str(raw_lines).strip() if raw_lines is not None else None
        if lines == "":
            lines = None

        kind = str(raw.get("kind") or "").strip().lower()
        conclusion = str(raw.get("conclusion") or "").strip()

        raw_evidence = raw.get("evidence")
        evidence: tuple[str, ...]
        if isinstance(raw_evidence, str):
            evidence = (raw_evidence.strip(),) if raw_evidence.strip() else ()
        elif isinstance(raw_evidence, (list, tuple)):
            evidence = tuple(
                str(item).strip() for item in raw_evidence if str(item).strip()
            )
        else:
            evidence = ()

        if source_work_item is not None:
            resolved_source = str(source_work_item).strip() or None
        else:
            raw_source = raw.get("source_work_item")
            resolved_source = str(raw_source).strip() if raw_source is not None else None
            if resolved_source == "":
                resolved_source = None

        observation_id = str(raw.get("observation_id") or "").strip()
        if not observation_id:
            observation_id = compute_observation_id(
                run_id, file_path, function_name, kind, conclusion
            )

        return cls(
            observation_id=observation_id,
            file_path=file_path,
            function_name=function_name,
            lines=lines,
            kind=kind,
            conclusion=conclusion,
            evidence=evidence,
            source_work_item=resolved_source,
        )


def load_sidecar_report(
    path: Path,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Safely load optional ``observations`` and ``followups`` from a sidecar JSON file.

    Sidecar files live in a dedicated non-globbed directory such as
    ``stage3-observations/AU-1.json`` (never inside ``stage3-findings/``).
    Missing or malformed files return empty lists instead of raising.
    """
    file_path = Path(path)
    if not file_path.is_file():
        return [], []
    try:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.warning("Ignoring unreadable sidecar report %s: %s", file_path, exc)
        return [], []
    if not isinstance(raw, dict):
        logger.warning("Ignoring non-object sidecar report %s", file_path)
        return [], []

    raw_obs = raw.get("observations")
    observations = (
        [item for item in raw_obs if isinstance(item, dict)]
        if isinstance(raw_obs, list)
        else []
    )
    raw_followups = raw.get("followups")
    followups = (
        [item for item in raw_followups if isinstance(item, dict)]
        if isinstance(raw_followups, list)
        else []
    )
    return observations, followups


def _coerce_mirror_entry(item: Mapping[str, Any] | ObservationRecord) -> dict[str, Any]:
    if isinstance(item, ObservationRecord):
        return item.to_dict()

    file_path = str(item.get("file_path") or item.get("file") or "").strip()
    raw_fn = (
        item.get("function_name")
        if item.get("function_name") is not None
        else item.get("function")
    )
    function_name = str(raw_fn).strip() if raw_fn is not None else None
    if function_name == "":
        function_name = None

    raw_lines = item.get("lines")
    lines = str(raw_lines).strip() if raw_lines is not None else None
    if lines == "":
        lines = None

    raw_evidence = item.get("evidence")
    if isinstance(raw_evidence, str):
        try:
            parsed = json.loads(raw_evidence)
            if isinstance(parsed, list):
                evidence = [str(v).strip() for v in parsed if str(v).strip()]
            else:
                evidence = [raw_evidence.strip()] if raw_evidence.strip() else []
        except ValueError:
            evidence = [raw_evidence.strip()] if raw_evidence.strip() else []
    elif isinstance(raw_evidence, (list, tuple)):
        evidence = [str(v).strip() for v in raw_evidence if str(v).strip()]
    else:
        evidence = []

    raw_source = item.get("source_work_item")
    source_work_item = str(raw_source).strip() if raw_source is not None else None
    if source_work_item == "":
        source_work_item = None

    return {
        "observation_id": str(item.get("observation_id") or "").strip(),
        "file_path": file_path,
        "function_name": function_name,
        "lines": lines,
        "kind": str(item.get("kind") or "").strip().lower(),
        "conclusion": str(item.get("conclusion") or "").strip(),
        "evidence": evidence,
        "source_work_item": source_work_item,
    }


def _safe_mirror_path(
    observations_root: Path,
    file_path: str,
    used_paths: set[Path],
) -> Path:
    """Resolve a sanitized ``.md`` path strictly inside ``observations_root``."""
    cleaned = str(file_path or "").replace("\x00", "").replace("\\", "/")
    segments: list[str] = []
    for raw_part in cleaned.split("/"):
        part = raw_part.strip()
        if not part or part in (".", ".."):
            continue
        # Strip Windows drive prefixes like "C:" and disallow unsafe characters.
        part = re.sub(r"^[A-Za-z]:", "", part)
        part = _SAFE_SEGMENT_RE.sub("_", part).strip(".")
        if not part or part in (".", ".."):
            continue
        segments.append(part)

    if not segments:
        segments = ["_unknown"]

    rel_parts = list(segments)
    rel_parts[-1] = f"{rel_parts[-1]}.md"
    candidate = (observations_root.joinpath(*rel_parts)).resolve()

    if not candidate.is_relative_to(observations_root) or candidate == observations_root:
        digest = hashlib.sha256(file_path.encode("utf-8", errors="replace")).hexdigest()[:16]
        candidate = (observations_root / f"obs-{digest}.md").resolve()

    if candidate in used_paths:
        digest = hashlib.sha256(file_path.encode("utf-8", errors="replace")).hexdigest()[:8]
        stem = candidate.name.removesuffix(".md")
        candidate = (candidate.parent / f"{stem}-{digest}.md").resolve()
        suffix = 2
        while candidate in used_paths:
            candidate = (candidate.parent / f"{stem}-{digest}-{suffix}.md").resolve()
            suffix += 1

    used_paths.add(candidate)
    return candidate


def render_observations_mirror(
    observations: Sequence[dict[str, Any] | ObservationRecord],
    output_dir: Path,
) -> list[Path]:
    """Render deterministic read-only markdown files under ``output_dir / 'observations'``.

    Observations are grouped by ``file_path`` (one ``.md`` file per source file)
    and sorted deterministically by function name, kind, line range, conclusion,
    and observation id. Relative paths are sanitized so traversal outside
    ``output_dir / 'observations'`` is impossible.
    """
    if not observations:
        observations_root = (Path(output_dir) / "observations").resolve()
        if observations_root.is_dir():
            for existing in observations_root.rglob("*.md"):
                if existing.is_file() and not existing.is_symlink():
                    existing.unlink(missing_ok=True)
        return []

    observations_root = (Path(output_dir) / "observations").resolve()
    observations_root.mkdir(parents=True, exist_ok=True)

    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in observations:
        entry = _coerce_mirror_entry(item)
        key = entry["file_path"] or "_unknown"
        grouped.setdefault(key, []).append(entry)

    written: list[Path] = []
    used_paths: set[Path] = set()

    for file_path in sorted(grouped):
        entries = grouped[file_path]
        by_function: dict[str | None, list[dict[str, Any]]] = {}
        for entry in entries:
            by_function.setdefault(entry["function_name"], []).append(entry)

        lines_out: list[str] = [
            _GENERATED_NOTICE,
            "",
            f"# {file_path}",
            "",
        ]

        sorted_functions = sorted(
            by_function.keys(),
            key=lambda fn: (fn is None, (fn or "").casefold(), fn or ""),
        )
        for fn_name in sorted_functions:
            heading = fn_name if fn_name is not None else "(file-level)"
            lines_out.append(f"## {heading}")
            lines_out.append("")

            fn_entries = sorted(
                by_function[fn_name],
                key=lambda e: (
                    e["kind"],
                    e["lines"] or "",
                    normalize_conclusion(e["conclusion"]),
                    e["observation_id"],
                ),
            )
            for entry in fn_entries:
                kind_label = entry["kind"] or "observation"
                line_suffix = f" (lines `{entry['lines']}`)" if entry["lines"] else ""
                lines_out.append(
                    f"- **[`{kind_label}`]**{line_suffix}: {entry['conclusion']}"
                )
                if entry["evidence"]:
                    ev_str = ", ".join(f"`{ev}`" for ev in entry["evidence"])
                    lines_out.append(f"  - Evidence: {ev_str}")
                if entry["source_work_item"]:
                    lines_out.append(f"  - Source: `{entry['source_work_item']}`")
            lines_out.append("")

        target = _safe_mirror_path(observations_root, file_path, used_paths)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(lines_out), encoding="utf-8")
        written.append(target)

    written_set = set(written)
    for existing in observations_root.rglob("*.md"):
        if existing.is_file() and not existing.is_symlink() and existing.resolve() not in written_set:
            existing.unlink(missing_ok=True)

    return sorted(written)
