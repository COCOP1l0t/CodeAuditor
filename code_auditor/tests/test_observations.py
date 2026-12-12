from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from code_auditor.config import AuditConfig
from code_auditor.db import AuditStore
from code_auditor.observations import (
    OBSERVATION_KINDS,
    ObservationRecord,
    compute_observation_id,
    load_sidecar_report,
    normalize_conclusion,
    render_observations_mirror,
)


def _create_run(store: AuditStore, tmp_path: Path, name: str = "out") -> int:
    config = AuditConfig(
        target=str(tmp_path / "src"),
        output_dir=str(tmp_path / name),
        resume=False,
        trajectory_enabled=False,
    )
    return store.create_run(config)


def test_compute_observation_id_collapses_whitespace_and_case() -> None:
    assert normalize_conclusion("  Header   Length\n\tIs  UNBOUNDED ") == (
        "header length is unbounded"
    )
    id_a = compute_observation_id(
        42,
        "src/net/http.c",
        "read_header",
        "trust_boundary",
        "Header length is attacker-controlled and not clamped",
    )
    id_b = compute_observation_id(
        42,
        "src/net/http.c",
        "read_header",
        "TRUST_BOUNDARY",
        "  header   length\tis  ATTACKER-CONTROLLED\nand not clamped  ",
    )
    assert id_a == id_b
    assert id_a.startswith("obs-42-")
    assert len(id_a.split("-")[-1]) == 16

    # Changing any semantic dimension produces a distinct id.
    id_other_run = compute_observation_id(
        43,
        "src/net/http.c",
        "read_header",
        "trust_boundary",
        "Header length is attacker-controlled and not clamped",
    )
    id_other_fn = compute_observation_id(
        42,
        "src/net/http.c",
        "parse_body",
        "trust_boundary",
        "Header length is attacker-controlled and not clamped",
    )
    id_other_kind = compute_observation_id(
        42,
        "src/net/http.c",
        "read_header",
        "data_flow",
        "Header length is attacker-controlled and not clamped",
    )
    assert len({id_a, id_other_run, id_other_fn, id_other_kind}) == 4


def test_observation_record_from_raw_and_validation() -> None:
    assert OBSERVATION_KINDS == frozenset(
        {"contract", "trust_boundary", "data_flow", "dead_code", "already_investigated"}
    )
    rec = ObservationRecord.from_raw(
        7,
        {
            "file": "src/net/http.c",
            "function": "read_header",
            "lines": "118-164",
            "kind": "trust_boundary",
            "conclusion": "header length is attacker-controlled",
            "evidence": ["src/net/http.c:118-164"],
        },
        source_work_item="stage3:AU-3",
    )
    assert rec.observation_id.startswith("obs-7-")
    assert rec.file_path == "src/net/http.c"
    assert rec.function_name == "read_header"
    assert rec.source_work_item == "stage3:AU-3"
    as_dict = rec.to_dict()
    assert as_dict["evidence"] == ["src/net/http.c:118-164"]
    assert as_dict["file_path"] == "src/net/http.c"

    with pytest.raises(ValueError):
        ObservationRecord.from_raw(
            7,
            {
                "file": "src/a.c",
                "kind": "not_a_real_kind",
                "conclusion": "something",
            },
        )


def test_store_record_observation_idempotency_and_queries(tmp_path: Path) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    run_id = _create_run(store, tmp_path)

    rec1 = ObservationRecord.from_raw(
        run_id,
        {
            "file": "src/net/http.c",
            "function": "read_header",
            "lines": "118-164",
            "kind": "trust_boundary",
            "conclusion": "Header length is attacker-controlled",
            "evidence": ["src/net/http.c:118-164"],
        },
        source_work_item="stage3:AU-1",
    )
    # Same semantic observation with different casing/whitespace -> same id.
    rec2 = ObservationRecord.from_raw(
        run_id,
        {
            "file": "src/net/http.c",
            "function": "read_header",
            "lines": "118-164",
            "kind": "trust_boundary",
            "conclusion": "  header   length  is ATTACKER-CONTROLLED  ",
            "evidence": ["src/net/http.c:118-164", "src/net/http.c:140"],
        },
        source_work_item="stage3:AU-2",
    )
    rec_other = ObservationRecord.from_raw(
        run_id,
        {
            "file": "src/core/buf.c",
            "function": "append",
            "lines": "42-70",
            "kind": "data_flow",
            "conclusion": "copies n bytes without checking capacity",
            "evidence": ["src/core/buf.c:55"],
        },
        source_work_item="stage3:AU-2",
    )

    store.record_observation(run_id, rec1.to_dict())
    store.record_observation(run_id, rec2.to_dict())
    store.record_observation(run_id, rec_other.to_dict())

    all_obs = store.list_observations(run_id)
    assert len(all_obs) == 2

    http_obs = store.observations_for_file(run_id, "src/net/http.c")
    assert len(http_obs) == 1
    assert http_obs[0]["observation_id"] == rec1.observation_id
    assert http_obs[0]["evidence"] == ["src/net/http.c:118-164", "src/net/http.c:140"]
    assert http_obs[0]["source_work_item"] == "stage3:AU-2"

    buf_obs = store.observations_for_file(run_id, "src/core/buf.c")
    assert len(buf_obs) == 1
    assert buf_obs[0]["function_name"] == "append"

    # P0 backwards-compatible call shape still succeeds.
    store.record_observation(
        run_id,
        {
            "observation_id": "legacy-obs-1",
            "intent_id": "stage3",
            "subject_type": "analysis_unit",
            "subject_id": "AU-1",
            "kind": "contract",
            "payload": {"note": "legacy"},
        },
    )
    assert len(store.list_observations(run_id)) == 3


def test_store_work_edges_idempotency_and_filtering(tmp_path: Path) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    run_id = _create_run(store, tmp_path)

    store.record_work_edge(run_id, "analysis_unit", "AU-1", "finding", "AU-1-F-01", "produced")
    store.record_work_edge(run_id, "analysis_unit", "AU-1", "finding", "AU-1-F-01", "produced")
    store.record_work_edge(run_id, "analysis_unit", "AU-1", "file", "src/net/http.c", "covers")
    store.record_work_edge(run_id, "finding", "AU-1-F-01", "vulnerability", "V-01", "promoted_to")

    all_edges = store.list_work_edges(run_id)
    assert len(all_edges) == 3

    from_au1 = store.list_work_edges(run_id, src_id="AU-1")
    assert len(from_au1) == 2
    assert {edge["relation"] for edge in from_au1} == {"produced", "covers"}

    to_f1 = store.list_work_edges(run_id, dst_id="AU-1-F-01")
    assert len(to_f1) == 1
    assert to_f1[0]["src_type"] == "analysis_unit"
    assert to_f1[0]["dst_type"] == "finding"

    exact = store.list_work_edges(run_id, src_id="AU-1", dst_id="AU-1-F-01")
    assert len(exact) == 1
    assert exact[0]["relation"] == "produced"


def test_store_upgrades_legacy_p0_planner_tables_idempotently(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    # Bootstrap full base schema, then replace planner tables with P0 schemas.
    AuditStore(str(db_path))
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        DROP TABLE work_items;
        DROP TABLE planner_decisions;
        DROP TABLE observations;
        DROP TABLE work_edges;
        CREATE TABLE work_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            work_item_id TEXT NOT NULL,
            intent_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            stage INTEGER NOT NULL,
            subject_type TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            status TEXT NOT NULL,
            detail TEXT NOT NULL DEFAULT '',
            artifacts TEXT NOT NULL DEFAULT '[]',
            error TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            UNIQUE(run_id, work_item_id)
        );
        CREATE TABLE planner_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            decision_id TEXT NOT NULL,
            intent_ids TEXT NOT NULL DEFAULT '[]',
            reason TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            UNIQUE(run_id, decision_id)
        );
        CREATE TABLE observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            observation_id TEXT NOT NULL,
            intent_id TEXT NOT NULL,
            subject_type TEXT NOT NULL,
            subject_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            payload TEXT NOT NULL DEFAULT '{}',
            created_at REAL NOT NULL,
            UNIQUE(run_id, observation_id)
        );
        CREATE TABLE work_edges (
            run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            src_id TEXT NOT NULL,
            dst_id TEXT NOT NULL,
            relation TEXT NOT NULL,
            PRIMARY KEY(run_id, src_id, dst_id, relation)
        );
        """
    )
    conn.commit()
    conn.close()

    # Opening twice verifies migration is idempotent.
    store = AuditStore(str(db_path))
    store = AuditStore(str(db_path))
    run_id = _create_run(store, tmp_path)

    store.record_work_item(
        run_id,
        {
            "work_item_id": "stage3:AU-1",
            "intent_id": "intent-1",
            "kind": "hunt",
            "stage": 3,
            "subject_type": "analysis_unit",
            "subject_id": "AU-1",
            "status": "running",
        },
        attempts=1,
        max_attempts=3,
        depends_on=["stage2"],
        assigned_intent_id="intent-1",
        last_report={"status": "progress", "detail": "scanning"},
    )
    items = store.list_work_items(run_id)
    assert len(items) == 1
    assert items[0]["attempts"] == 1
    assert items[0]["max_attempts"] == 3
    assert items[0]["depends_on"] == ["stage2"]
    assert items[0]["assigned_intent_id"] == "intent-1"
    assert items[0]["last_report"] == {"status": "progress", "detail": "scanning"}

    store.record_planner_decision(
        run_id,
        {
            "decision_id": "decision-1",
            "intent_ids": ["intent-1"],
            "reason": "decompose fanout",
        },
        trigger={"work_item_id": "stage2", "report_status": "ready"},
        rule="decompose_fanout",
        suppressed=[{"candidate": "trace_flow:a.c", "reason": "max_depth=1"}],
        budget={"intents_used": 1, "max_intents": 64},
    )
    decisions = store.list_planner_decisions(run_id)
    assert len(decisions) == 1
    assert decisions[0]["rule"] == "decompose_fanout"
    assert decisions[0]["trigger"] == {"work_item_id": "stage2", "report_status": "ready"}
    assert decisions[0]["suppressed"] == [{"candidate": "trace_flow:a.c", "reason": "max_depth=1"}]
    assert decisions[0]["budget"] == {"intents_used": 1, "max_intents": 64}

    store.record_observation(
        run_id,
        {
            "file": "src/a.c",
            "function": "foo",
            "lines": "10-20",
            "kind": "contract",
            "conclusion": "caller must validate size",
            "evidence": ["src/a.c:10-20"],
            "source_work_item": "stage3:AU-1",
        },
    )
    assert len(store.observations_for_file(run_id, "src/a.c")) == 1

    store.record_work_edge(run_id, "analysis_unit", "AU-1", "file", "src/a.c", "covers")
    assert len(store.list_work_edges(run_id, src_id="AU-1")) == 1


def test_render_observations_mirror_deterministic_and_traversal_safe(tmp_path: Path) -> None:
    obs_a = ObservationRecord.from_raw(
        1,
        {
            "file": "src/net/http.c",
            "function": "read_header",
            "lines": "118-164",
            "kind": "trust_boundary",
            "conclusion": "header length is attacker-controlled",
            "evidence": ["src/net/http.c:118-164"],
        },
        source_work_item="stage3:AU-1",
    )
    obs_b = ObservationRecord.from_raw(
        1,
        {
            "file": "src/net/http.c",
            "function": None,
            "lines": None,
            "kind": "already_investigated",
            "conclusion": "static lookup tables are constant",
        },
        source_work_item="stage3:AU-1",
    )
    obs_c = ObservationRecord.from_raw(
        1,
        {
            "file": "src/core/buf.c",
            "function": "append",
            "lines": "20-40",
            "kind": "data_flow",
            "conclusion": "length flows to memcpy",
            "evidence": ["src/core/buf.c:35"],
        },
        source_work_item="stage3:AU-2",
    )

    out_1 = tmp_path / "run1"
    out_2 = tmp_path / "run2"
    files_1 = render_observations_mirror([obs_a, obs_b, obs_c], out_1)
    files_2 = render_observations_mirror([obs_c, obs_b, obs_a], out_2)

    rel_1 = {p.relative_to(out_1).as_posix(): p.read_text(encoding="utf-8") for p in files_1}
    rel_2 = {p.relative_to(out_2).as_posix(): p.read_text(encoding="utf-8") for p in files_2}
    assert rel_1 == rel_2
    assert set(rel_1.keys()) == {
        "observations/src/core/buf.c.md",
        "observations/src/net/http.c.md",
    }

    http_md = rel_1["observations/src/net/http.c.md"]
    assert "Read-only mirror" in http_md
    assert "# src/net/http.c" in http_md
    assert "## read_header" in http_md
    assert "## (file-level)" in http_md
    assert "`trust_boundary`" in http_md

    # Adversarial path-traversal inputs must never escape output_dir / "observations".
    out_sec = tmp_path / "sec"
    obs_root = (out_sec / "observations").resolve()
    adversarial = [
        {
            "observation_id": "obs-1-a",
            "file_path": "../../etc/passwd",
            "function_name": "leak",
            "kind": "trust_boundary",
            "conclusion": "traversal attempt 1",
        },
        {
            "observation_id": "obs-1-b",
            "file_path": "/etc/passwd",
            "function_name": "leak",
            "kind": "trust_boundary",
            "conclusion": "traversal attempt 2",
        },
        {
            "observation_id": "obs-1-c",
            "file_path": "src/../../../escape\\..\\file\x00.c",
            "function_name": "escape",
            "kind": "data_flow",
            "conclusion": "traversal attempt 3",
        },
        {
            "observation_id": "obs-1-d",
            "file_path": "../../..",
            "function_name": None,
            "kind": "dead_code",
            "conclusion": "empty after sanitization",
        },
    ]
    written = render_observations_mirror(adversarial, out_sec)
    assert len(written) == 4
    for path in written:
        resolved = path.resolve()
        assert resolved.is_relative_to(obs_root)
        assert resolved != obs_root
        assert resolved.is_file()


def test_load_sidecar_report_valid_missing_and_malformed(tmp_path: Path) -> None:
    # Missing file
    assert load_sidecar_report(tmp_path / "stage3-observations" / "AU-1.json") == ([], [])

    # Valid sidecar report (with non-dict entries filtered out)
    sidecar = tmp_path / "stage3-observations" / "AU-1.json"
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    sidecar.write_text(
        json.dumps(
            {
                "observations": [
                    {
                        "file": "src/net/http.c",
                        "function": "read_header",
                        "kind": "trust_boundary",
                        "conclusion": "unclamped length",
                    },
                    "not-a-dict",
                ],
                "followups": [
                    {"kind": "trace_flow", "reason": "length reaches memcpy"},
                    123,
                ],
            }
        ),
        encoding="utf-8",
    )
    obs, followups = load_sidecar_report(sidecar)
    assert len(obs) == 1
    assert obs[0]["file"] == "src/net/http.c"
    assert len(followups) == 1
    assert followups[0]["kind"] == "trace_flow"

    # Malformed JSON
    bad = tmp_path / "stage3-observations" / "AU-2.json"
    bad.write_text("{not valid json", encoding="utf-8")
    assert load_sidecar_report(bad) == ([], [])

    # Non-object JSON root
    arr = tmp_path / "stage3-observations" / "AU-3.json"
    arr.write_text("[]", encoding="utf-8")
    assert load_sidecar_report(arr) == ([], [])
