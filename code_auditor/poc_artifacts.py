"""Standard Stage 5 evidence artifact names and trigger-graph validation."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from .utils import path_is_within

TRIGGER_GRAPH_FILENAME = "trigger-graph.json"
ASAN_REPORT_FILENAME = "asan-report.txt"
TRIGGER_GRAPH_SCHEMA_VERSION = 1
MAX_TRIGGER_GRAPH_BYTES = 2 * 1024 * 1024
MAX_ASAN_REPORT_BYTES = 8 * 1024 * 1024
MAX_TRIGGER_GRAPH_NODES = 128
MAX_TRIGGER_GRAPH_EDGES = 256

STAGE5_POCS_DIRNAME = "stage5-pocs"
FALSE_POSITIVE_SUFFIX = "_fp"
_VULN_DIR_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")


def validate_vuln_id(value: object) -> str | None:
    """Return ``value`` when it is a well-formed vulnerability ID, else ``None``.

    Vulnerability IDs become ``stage4-vulnerabilities/<id>.json`` filenames,
    ``stage5-pocs/<id>/`` and ``stage6-disclosures/<id>/`` directory components,
    and checkpoint marker names. Only the shared
    :data:`_VULN_DIR_RE`/``db._VULN_ID_PATTERN`` grammar is therefore accepted;
    anything else (path separators, ``:``, unicode, empty or over-long values)
    is rejected at the boundary instead of being encoded into an ambiguous
    artifact or marker name.
    """
    if not isinstance(value, str) or _VULN_DIR_RE.fullmatch(value) is None:
        return None
    return value


def stage5_vuln_id(
    dir_name: str, *, allow_false_positive: bool = False
) -> str | None:
    """Return the vulnerability id for a ``stage5-pocs`` child directory name.

    ``FalsePositiveSuffix`` names are rejected unless the caller explicitly
    accepts false-positive outcomes, so a normalized ``<vuln_id>_fp`` directory
    can never masquerade as a reproduced PoC.
    """
    is_false_positive = dir_name.endswith(FALSE_POSITIVE_SUFFIX)
    if is_false_positive and not allow_false_positive:
        return None
    candidate = (
        dir_name[: -len(FALSE_POSITIVE_SUFFIX)] if is_false_positive else dir_name
    )
    return validate_vuln_id(candidate)


def resolve_stage5_report_path(
    output_dir: str | None,
    value: object,
    *,
    allow_false_positive: bool = False,
) -> str | None:
    """Resolve a retained ``stage5-pocs/<vuln_id>[_fp]/report.md``.

    An empty root is rejected explicitly because ``realpath("")`` resolves to
    the process CWD; paths that escape the run root, contain NUL bytes, or use
    a malformed vulnerability directory are also rejected. The returned path is
    only produced when the report still exists on disk.
    """
    if not output_dir:
        return None
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    root = os.path.realpath(os.path.expanduser(output_dir))
    if not root or not os.path.isdir(root):
        return None
    resolved = os.path.realpath(
        value if os.path.isabs(value) else os.path.join(root, value)
    )
    if not path_is_within(resolved, root):
        return None
    report = Path(resolved)
    if (
        report.name != "report.md"
        or report.parent.parent != Path(root) / STAGE5_POCS_DIRNAME
    ):
        return None
    if (
        stage5_vuln_id(
            report.parent.name, allow_false_positive=allow_false_positive
        )
        is None
    ):
        return None
    return resolved if os.path.isfile(resolved) else None

TRIGGER_GRAPH_NODE_ROLES = {
    "trigger",
    "source",
    "propagation",
    "guard",
    "sink",
    "source-and-sink",
}

_NODE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$")


def _required_text(
    value: Any,
    field: str,
    errors: list[str],
    *,
    max_length: int,
) -> str:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{field} must be a non-empty string")
        return ""
    text = value.strip()
    if len(text) > max_length:
        errors.append(f"{field} must not exceed {max_length} characters")
    return text


def _optional_text(
    value: Any,
    field: str,
    errors: list[str],
    *,
    max_length: int,
) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        errors.append(f"{field} must be a string when present")
    elif len(value) > max_length:
        errors.append(f"{field} must not exceed {max_length} characters")


_MAX_NODE_PARAMETERS = 32


def _validate_trigger_nodes(
    raw_nodes: Any, errors: list[str]
) -> tuple[bool, set[str], set[str], set[str]]:
    if not isinstance(raw_nodes, list) or not raw_nodes:
        errors.append("nodes must be a non-empty array")
        return False, set(), set(), set()
    nodes = raw_nodes
    if len(nodes) > MAX_TRIGGER_GRAPH_NODES:
        errors.append(
            f"nodes must contain at most {MAX_TRIGGER_GRAPH_NODES} entries"
        )
        nodes = nodes[:MAX_TRIGGER_GRAPH_NODES]

    node_ids: set[str] = set()
    source_ids: set[str] = set()
    sink_ids: set[str] = set()
    for index, node in enumerate(nodes):
        prefix = f"nodes[{index}]"
        if not isinstance(node, dict):
            errors.append(f"{prefix} must be an object")
            continue
        node_id = _required_text(
            node.get("id"), f"{prefix}.id", errors, max_length=64
        )
        if node_id and _NODE_ID_RE.fullmatch(node_id) is None:
            errors.append(f"{prefix}.id contains unsupported characters")
        if node_id in node_ids:
            errors.append(f"{prefix}.id must be unique")
        elif node_id:
            node_ids.add(node_id)
        _required_text(
            node.get("function"), f"{prefix}.function", errors, max_length=512
        )
        _required_text(
            node.get("location"), f"{prefix}.location", errors, max_length=1024
        )
        role = node.get("role")
        if not isinstance(role, str) or role not in TRIGGER_GRAPH_NODE_ROLES:
            errors.append(
                f"{prefix}.role must be one of: "
                + ", ".join(sorted(TRIGGER_GRAPH_NODE_ROLES))
            )
        if node_id and role in {"trigger", "source", "source-and-sink"}:
            source_ids.add(node_id)
        if node_id and role in {"sink", "source-and-sink"}:
            sink_ids.add(node_id)
        _required_text(
            node.get("description"),
            f"{prefix}.description",
            errors,
            max_length=4096,
        )
        _optional_text(
            node.get("evidence"),
            f"{prefix}.evidence",
            errors,
            max_length=4096,
        )

        parameters = node.get("key_parameters", [])
        if not isinstance(parameters, list):
            errors.append(f"{prefix}.key_parameters must be an array")
            continue
        if len(parameters) > _MAX_NODE_PARAMETERS:
            errors.append(
                f"{prefix}.key_parameters must contain at most {_MAX_NODE_PARAMETERS} entries"
            )
            parameters = parameters[:_MAX_NODE_PARAMETERS]
        for parameter_index, parameter in enumerate(parameters):
            parameter_prefix = f"{prefix}.key_parameters[{parameter_index}]"
            if not isinstance(parameter, dict):
                errors.append(f"{parameter_prefix} must be an object")
                continue
            _required_text(
                parameter.get("name"),
                f"{parameter_prefix}.name",
                errors,
                max_length=256,
            )
            for field in ("value", "origin", "security_role", "description"):
                _optional_text(
                    parameter.get(field),
                    f"{parameter_prefix}.{field}",
                    errors,
                    max_length=2048,
                )
    return True, node_ids, source_ids, sink_ids


def _validate_trigger_edges(
    raw_edges: Any, node_ids: set[str], errors: list[str]
) -> dict[str, set[str]]:
    if not isinstance(raw_edges, list):
        errors.append("edges must be an array")
        return {node_id: set() for node_id in node_ids}
    edges = raw_edges
    if len(edges) > MAX_TRIGGER_GRAPH_EDGES:
        errors.append(
            f"edges must contain at most {MAX_TRIGGER_GRAPH_EDGES} entries"
        )
        edges = edges[:MAX_TRIGGER_GRAPH_EDGES]

    adjacency: dict[str, set[str]] = {node_id: set() for node_id in node_ids}
    for index, edge in enumerate(edges):
        prefix = f"edges[{index}]"
        if not isinstance(edge, dict):
            errors.append(f"{prefix} must be an object")
            continue
        source = _required_text(
            edge.get("from"), f"{prefix}.from", errors, max_length=64
        )
        target = _required_text(
            edge.get("to"), f"{prefix}.to", errors, max_length=64
        )
        if source and source not in node_ids:
            errors.append(f"{prefix}.from must reference an existing node")
        if target and target not in node_ids:
            errors.append(f"{prefix}.to must reference an existing node")
        if source in adjacency and target in node_ids:
            adjacency[source].add(target)
        _required_text(
            edge.get("label"), f"{prefix}.label", errors, max_length=512
        )
        _optional_text(
            edge.get("condition"),
            f"{prefix}.condition",
            errors,
            max_length=2048,
        )
        if "attacker_controlled" in edge and not isinstance(
            edge["attacker_controlled"], bool
        ):
            errors.append(f"{prefix}.attacker_controlled must be a boolean")
    return adjacency


def _has_source_to_sink_path(
    source_ids: set[str], sink_ids: set[str], adjacency: dict[str, set[str]]
) -> bool:
    reachable = set(source_ids)
    pending = list(source_ids)
    while pending:
        current = pending.pop()
        if current in sink_ids:
            return True
        for target in adjacency.get(current, set()):
            if target not in reachable:
                reachable.add(target)
                pending.append(target)
    return False


def validate_trigger_graph_data(
    data: Any,
    *,
    expected_finding_id: str | None = None,
) -> list[str]:
    """Validate the bounded JSON schema used by the interactive Web graph."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["trigger graph must be a JSON object"]

    if (
        not isinstance(data.get("schema_version"), int)
        or isinstance(data.get("schema_version"), bool)
        or data.get("schema_version") != TRIGGER_GRAPH_SCHEMA_VERSION
    ):
        errors.append(
            f"schema_version must be {TRIGGER_GRAPH_SCHEMA_VERSION}"
        )
    finding_id = _required_text(
        data.get("finding_id"), "finding_id", errors, max_length=64
    )
    if expected_finding_id and finding_id and finding_id != expected_finding_id:
        errors.append(
            f"finding_id must match the Stage 5 vulnerability ID {expected_finding_id}"
        )
    _required_text(data.get("title"), "title", errors, max_length=512)
    _required_text(data.get("trigger"), "trigger", errors, max_length=4096)
    _required_text(
        data.get("evidence_basis"),
        "evidence_basis",
        errors,
        max_length=4096,
    )

    has_nodes, node_ids, source_ids, sink_ids = _validate_trigger_nodes(
        data.get("nodes"), errors
    )
    adjacency = _validate_trigger_edges(data.get("edges"), node_ids, errors)

    if has_nodes and not source_ids:
        errors.append("at least one trigger/source node is required")
    if has_nodes and not sink_ids:
        errors.append("at least one sink node is required")
    if source_ids and sink_ids and not _has_source_to_sink_path(
        source_ids, sink_ids, adjacency
    ):
        errors.append("the graph must contain a path from a trigger/source to a sink")
    return errors


def _regular_file_size(path: Path, filename: str) -> tuple[int | None, str | None]:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, f"missing {filename}"
    except OSError as exc:
        return None, f"cannot read {filename}: {exc}"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None, f"{filename} must be a regular file"
    return info.st_size, None


def load_trigger_graph(
    path: str,
    *,
    expected_finding_id: str | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Read and validate one bounded Stage 5 trigger graph file."""
    graph_path = Path(path)
    size, size_error = _regular_file_size(graph_path, TRIGGER_GRAPH_FILENAME)
    if size_error is not None or size is None:
        return None, [size_error or f"missing {TRIGGER_GRAPH_FILENAME}"]
    if size > MAX_TRIGGER_GRAPH_BYTES:
        return None, [f"trigger graph exceeds {MAX_TRIGGER_GRAPH_BYTES} bytes"]
    try:
        data = json.loads(graph_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, [f"missing {TRIGGER_GRAPH_FILENAME}"]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        return None, [f"cannot read {TRIGGER_GRAPH_FILENAME}: {exc}"]
    errors = validate_trigger_graph_data(
        data, expected_finding_id=expected_finding_id
    )
    return (data if not errors and isinstance(data, dict) else None), errors


def load_asan_report(path: str) -> tuple[str | None, list[str]]:
    """Read one bounded, complete AddressSanitizer evidence report."""
    report_path = Path(path)
    size, size_error = _regular_file_size(report_path, ASAN_REPORT_FILENAME)
    if size_error is not None or size is None:
        return None, [size_error or f"missing {ASAN_REPORT_FILENAME}"]
    if size <= 0:
        return None, [f"{ASAN_REPORT_FILENAME} must not be empty"]
    if size > MAX_ASAN_REPORT_BYTES:
        return None, [f"ASan report exceeds {MAX_ASAN_REPORT_BYTES} bytes"]
    try:
        report = report_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, [f"missing {ASAN_REPORT_FILENAME}"]
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"cannot read {ASAN_REPORT_FILENAME}: {exc}"]

    errors: list[str] = []
    if "ERROR: AddressSanitizer:" not in report:
        errors.append("ASan report must contain an AddressSanitizer ERROR record")
    if re.search(r"(?m)^\s*#0\s+", report) is None:
        errors.append("ASan report must contain a captured faulting stack")
    if "SUMMARY: AddressSanitizer:" not in report:
        errors.append("ASan report must contain the final AddressSanitizer SUMMARY")
    return (report if not errors else None), errors
