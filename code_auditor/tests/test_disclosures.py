from __future__ import annotations

import asyncio
import json
import os
import shutil
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from code_auditor.checkpoint import CheckpointManager
from code_auditor.config import AuditConfig
from code_auditor.disclosures import build_dedupe_key, extract_email_subject
from code_auditor.retention import write_retain_manifest_v2
from code_auditor.stages import stage6
from code_auditor.utils import extract_json_object
from code_auditor.validation.stage6 import validate_stage6_disclosure


def _finding(**overrides: object) -> dict[str, object]:
    finding: dict[str, object] = {
        "id": "H-01",
        "title": "Length underflow reaches memcpy",
        "location": "src/parser.c:parse_packet lines 10-24",
        "data_flow_trace": {
            "entry_point": "src/net.c:read_packet",
            "root_path": "src/parser.c",
            "sink": "memcpy(out, buf + offset, len - header_size)",
        },
        "cwe_id": ["CWE-191"],
        "vulnerability_class": ["integer underflow"],
        "trigger": "Send a packet whose length is smaller than the header.",
        "summary": "A crafted packet length underflows before memcpy.",
    }
    finding.update(overrides)
    return finding


def _write_stage4(output_dir: Path, vuln_id: str, finding: dict) -> Path:
    path = output_dir / "stage4-vulnerabilities" / f"{vuln_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(finding), encoding="utf-8")
    return path


def _write_stage5(output_dir: Path, vuln_id: str) -> Path:
    path = output_dir / "stage5-pocs" / vuln_id / "report.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"# {vuln_id}\n\n"
        "## Reproduction Status\n\nreproduced\n\n"
        "## Trigger\n\nSend a crafted packet.\n",
        encoding="utf-8",
    )
    return path


def _stage6_config(
    tmp_path: Path,
    *,
    known_disclosures: tuple[dict, ...] = (),
) -> tuple[AuditConfig, CheckpointManager, Path, Path]:
    target = tmp_path / "target"
    output_dir = target / "audit-output"
    target.mkdir(parents=True)
    output_dir.mkdir()
    config = AuditConfig(
        target=str(target),
        output_dir=str(output_dir),
        max_parallel=2,
        known_disclosures=known_disclosures,
    )
    return config, CheckpointManager(str(output_dir), resume=True), target, output_dir


def test_build_dedupe_key_ignores_run_local_fields() -> None:
    first = _finding(id="H-01", audited_commit="one")
    second = _finding(id="M-99", audited_commit="two")

    assert build_dedupe_key(first, "https://example.test/repo.git") == (
        build_dedupe_key(second, "https://example.test/repo.git")
    )


def test_build_dedupe_key_changes_with_stable_sink() -> None:
    changed = _finding(
        data_flow_trace={
            "entry_point": "src/net.c:read_packet",
            "root_path": "src/parser.c",
            "sink": "memmove(dst, src, len)",
        }
    )

    assert build_dedupe_key(_finding(), "") != build_dedupe_key(changed, "")


def test_stage6_skips_database_known_disclosure(tmp_path: Path, monkeypatch) -> None:
    finding = _finding()
    key = build_dedupe_key(finding, "")
    config, checkpoint, _target, output_dir = _stage6_config(
        tmp_path,
        known_disclosures=({"dedupe_key": key, "title": "Known"},),
    )
    _write_stage4(output_dir, "H-01", finding)
    report = _write_stage5(output_dir, "H-01")
    calls: list[str] = []

    async def fake_run_disclosure(report_path: str, *_args: object) -> str:
        calls.append(report_path)
        return report_path

    monkeypatch.setattr(stage6, "_run_disclosure", fake_run_disclosure)

    result = asyncio.run(stage6.run_stage6([str(report)], config, checkpoint))

    assert result == []
    assert calls == []


def test_stage6_deduplicates_current_input_and_only_writes_artifacts(
    tmp_path: Path, monkeypatch
) -> None:
    config, checkpoint, target, output_dir = _stage6_config(tmp_path)
    _write_stage4(output_dir, "H-01", _finding(id="H-01", title="First"))
    _write_stage4(output_dir, "H-02", _finding(id="H-02", title="Second"))
    first = _write_stage5(output_dir, "H-01")
    second = _write_stage5(output_dir, "H-02")
    calls: list[str] = []

    async def fake_run_disclosure(
        report_path: str, config: AuditConfig, *_args: object
    ) -> str:
        vuln_id = Path(report_path).parent.name
        calls.append(vuln_id)
        report = (
            Path(config.output_dir)
            / "stage6-disclosures"
            / vuln_id
            / "disclosure"
            / "report.md"
        )
        report.parent.mkdir(parents=True)
        report.write_text("# Disclosure\n", encoding="utf-8")
        return str(report)

    monkeypatch.setattr(stage6, "_run_disclosure", fake_run_disclosure)

    result = asyncio.run(
        stage6.run_stage6([str(first), str(second)], config, checkpoint)
    )

    assert len(result) == 1
    assert calls == ["H-01"]
    assert not hasattr(config, "discovered_path")
    assert list(target.rglob("*.html")) == []


def test_stage6_progress_counts_only_prepared_packages(
    tmp_path: Path, monkeypatch
) -> None:
    config, checkpoint, _target, output_dir = _stage6_config(tmp_path)
    first_finding = _finding(
        id="H-01",
        title="First disclosure",
        location="src/first.c:10",
        data_flow_trace={"entry_point": "first", "root_path": "src/first.c", "sink": "sink-one"},
        trigger="Trigger one",
    )
    second_finding = _finding(
        id="H-02",
        title="Second disclosure",
        location="src/second.c:20",
        data_flow_trace={"entry_point": "second", "root_path": "src/second.c", "sink": "sink-two"},
        trigger="Trigger two",
    )
    _write_stage4(output_dir, "H-01", first_finding)
    _write_stage4(output_dir, "H-02", second_finding)
    first = _write_stage5(output_dir, "H-01")
    second = _write_stage5(output_dir, "H-02")

    async def fake_run_disclosure(
        report_path: str, config: AuditConfig, *_args: object
    ) -> str | None:
        vuln_id = Path(report_path).parent.name
        if vuln_id == "H-02":
            raise ValueError("disclosure failed")
        report = (
            Path(config.output_dir)
            / "stage6-disclosures"
            / vuln_id
            / "disclosure"
            / "report.md"
        )
        report.parent.mkdir(parents=True)
        report.write_text("# Disclosure\n", encoding="utf-8")
        return str(report)

    class Progress:
        def __init__(self) -> None:
            self.updates: list[dict[str, object]] = []

        def update(self, **values: object) -> None:
            self.updates.append(values)

    async def keep_all_candidates(
        candidates: list[object], _existing: object, _config: object
    ) -> list[object]:
        return list(candidates)

    monkeypatch.setattr(stage6, "_run_disclosure", fake_run_disclosure)
    # This test exercises progress accounting, not semantic dedupe.  Keep both
    # candidates so a model-backed duplicate decision cannot collapse the count.
    monkeypatch.setattr(stage6, "_filter_semantic_duplicates", keep_all_candidates)
    progress = Progress()

    result = asyncio.run(
        stage6.run_stage6(
            [str(first), str(second)], config, checkpoint, progress=progress
        )
    )

    assert len(result) == 1
    assert progress.updates[-1] == {
        "items_done": 1,
        "items_total": 2,
        "detail": "Prepared 1/2 disclosure packages",
    }
    assert any("stage6:H-02" in error for error in config.task_errors)


def test_stage6_handles_missing_stage4_with_report_fallback(
    tmp_path: Path, monkeypatch
) -> None:
    config, checkpoint, _target, output_dir = _stage6_config(tmp_path)
    report = _write_stage5(output_dir, "H-01")

    async def fake_run_disclosure(
        report_path: str, config: AuditConfig, *_args: object
    ) -> str:
        result = (
            Path(config.output_dir)
            / "stage6-disclosures"
            / Path(report_path).parent.name
            / "disclosure"
            / "report.md"
        )
        result.parent.mkdir(parents=True)
        result.write_text("# Disclosure\n", encoding="utf-8")
        return str(result)

    monkeypatch.setattr(stage6, "_run_disclosure", fake_run_disclosure)

    result = asyncio.run(stage6.run_stage6([str(report)], config, checkpoint))

    assert len(result) == 1


@pytest.mark.parametrize(
    "prompt_error",
    [None, ValueError("missing template key"), OSError("unreadable template")],
)
def test_run_disclosure_exports_retained_files_and_cleans_up_scratch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    prompt_error: Exception | None,
) -> None:
    config, checkpoint, _target, output_dir = _stage6_config(tmp_path)
    config.poc_source_commit = "b" * 40
    report = _write_stage5(output_dir, "H-07")
    scratch_root = tmp_path / "fake-stage6-scratch"
    instances: list[object] = []

    class FakeScratch:
        def __init__(self, owner: AuditConfig, _task_name: str) -> None:
            self.owner = owner
            self.source_dir = scratch_root / "source"
            self.artifact_dir = scratch_root / "artifacts"
            self.input_dir = scratch_root / "inputs"
            self.closed = False
            instances.append(self)

        async def prepare(self, _target: str, _commit: str):  # type: ignore[no-untyped-def]
            self.prepared_commit = _commit
            self.source_dir.mkdir(parents=True)
            self.artifact_dir.mkdir(parents=True)
            self.input_dir.mkdir(parents=True)
            return self

        def audit_config(self, owner: AuditConfig) -> AuditConfig:
            return replace(
                owner,
                target=str(self.source_dir),
                output_dir=str(self.artifact_dir),
                poc_worktree=str(self.source_dir),
            )

        def copy_input_tree(self, source: str, name: str) -> Path:
            destination = self.input_dir / name
            shutil.copytree(source, destination)
            return destination

        def copy_input(self, source: str, name: str) -> Path:
            destination = self.input_dir / name
            shutil.copyfile(source, destination)
            return destination

        async def close(self) -> None:
            self.closed = True

    async def fake_run_agent(
        _prompt: str,
        work_config: AuditConfig,
        **_kwargs: object,
    ) -> str:
        disclosure = (
            Path(work_config.output_dir) / "stage6-disclosures" / "H-07" / "disclosure"
        )
        disclosure.mkdir(parents=True, exist_ok=True)
        reproduce = disclosure / "reproduce.sh"
        reproduce.write_text("#!/bin/sh\nexec echo reproduced\n", encoding="utf-8")
        reproduce.chmod(0o700)
        (disclosure / "report.md").write_text(
            "# Disclosure\n\n### Summary\nExample.\n\n### Details\nExample.\n\n"
            "### PoC\nExisting evidence.\n\n### Impact\nExample.\n",
            encoding="utf-8",
        )
        (disclosure / "email.txt").write_text(
            "Subject: Example\n\nBody.\n", encoding="utf-8"
        )
        with zipfile.ZipFile(disclosure / "disclosure.zip", "w") as archive:
            archive.write(disclosure / "report.md", "report.md")
            archive.write(reproduce, "reproduce.sh")
        (disclosure / "temporary-build.bin").write_bytes(b"disposable")
        manifest_path = disclosure / "retain-manifest.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "entrypoint": "reproduce.sh",
                    "files": [
                        {"path": "reproduce.sh", "role": "entrypoint"},
                        {"path": "report.md", "role": "report"},
                        {"path": "email.txt", "role": "disclosure"},
                        {"path": "disclosure.zip", "role": "disclosure"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        manifest_path.chmod(0o600)
        return "done"

    monkeypatch.setattr(stage6, "DockerScratch", FakeScratch)
    monkeypatch.setattr(stage6, "run_agent", fake_run_agent)

    if prompt_error is not None:
        def failed_prompt(*_args, **_kwargs):
            raise prompt_error

        monkeypatch.setattr(stage6, "load_prompt", failed_prompt)
        with pytest.raises(type(prompt_error), match=str(prompt_error)):
            asyncio.run(stage6._run_disclosure(str(report), config, checkpoint))
        assert instances and instances[0].closed is True
        assert not checkpoint.is_complete("stage6:H-07")
        return

    result = asyncio.run(stage6._run_disclosure(str(report), config, checkpoint))

    persistent = output_dir / "stage6-disclosures" / "H-07" / "disclosure"
    assert result == str(persistent / "report.md")
    assert sorted(path.name for path in persistent.iterdir()) == [
        "disclosure.zip",
        "email.txt",
        "report.md",
        "reproduce.sh",
        "retain-manifest.json",
    ]
    assert not (persistent / "temporary-build.bin").exists()
    assert instances and instances[0].closed is True  # type: ignore[attr-defined]
    assert instances[0].prepared_commit == "b" * 40  # type: ignore[attr-defined]
    assert checkpoint.is_complete("stage6:H-07")


def test_run_disclosure_without_sandbox_still_writes_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The local-worktree path must produce the same artifacts as the sandboxed one."""
    config, checkpoint, _target, output_dir = _stage6_config(tmp_path)
    config.sandbox_enabled = False
    report = _write_stage5(output_dir, "H-13")

    async def fake_run_agent(
        _prompt: str,
        work_config: AuditConfig,
        **_kwargs: object,
    ) -> str:
        disclosure = (
            Path(work_config.output_dir) / "stage6-disclosures" / "H-13" / "disclosure"
        )
        disclosure.mkdir(parents=True, exist_ok=True)
        reproduce = disclosure / "reproduce.sh"
        reproduce.write_text(
            "#!/bin/sh\nexec echo reproduced\n", encoding="utf-8"
        )
        os.chmod(reproduce, 0o700)
        (disclosure / "report.md").write_text(
            "# Disclosure\n\n### Summary\nExample.\n\n### Details\nExample.\n\n"
            "### PoC\nExisting evidence.\n\n### Impact\nExample.\n",
            encoding="utf-8",
        )
        (disclosure / "email.txt").write_text(
            "Subject: Example\n\nBody.\n", encoding="utf-8"
        )
        with zipfile.ZipFile(disclosure / "disclosure.zip", "w") as archive:
            archive.write(disclosure / "report.md", "report.md")
            archive.write(reproduce, "reproduce.sh")
        (disclosure / "retain-manifest.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "entrypoint": "reproduce.sh",
                    "files": [
                        {"path": "reproduce.sh", "role": "entrypoint"},
                        {"path": "report.md", "role": "report"},
                        {"path": "email.txt", "role": "disclosure"},
                        {"path": "disclosure.zip", "role": "disclosure"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        return "done"

    monkeypatch.setattr(stage6, "run_agent", fake_run_agent)

    result = asyncio.run(stage6._run_disclosure(str(report), config, checkpoint))

    persistent = output_dir / "stage6-disclosures" / "H-13" / "disclosure"
    assert result == str(persistent / "report.md")
    assert sorted(path.name for path in persistent.iterdir()) == [
        "disclosure.zip",
        "email.txt",
        "report.md",
        "reproduce.sh",
        "retain-manifest.json",
    ]
    assert checkpoint.is_complete("stage6:H-13")


def test_stage6_preserves_agent_error_when_scratch_cleanup_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config, checkpoint, _target, output_dir = _stage6_config(tmp_path)
    config.sandbox_enabled = True
    report = _write_stage5(output_dir, "H-12")
    scratch_root = tmp_path / "fake-stage6-cleanup-scratch"

    class FakeScratch:
        def __init__(self, owner: AuditConfig, _task_name: str) -> None:
            self.source_dir = scratch_root / "source"
            self.artifact_dir = scratch_root / "artifacts"
            self.input_dir = scratch_root / "inputs"

        async def prepare(self, _target: str, _commit: str):  # type: ignore[no-untyped-def]
            self.source_dir.mkdir(parents=True)
            self.artifact_dir.mkdir(parents=True)
            self.input_dir.mkdir(parents=True)
            return self

        def audit_config(self, owner: AuditConfig) -> AuditConfig:
            return replace(
                owner,
                target=str(self.source_dir),
                output_dir=str(self.artifact_dir),
                poc_worktree=str(self.source_dir),
            )

        def copy_input_tree(self, source: str, name: str) -> Path:
            destination = self.input_dir / name
            shutil.copytree(source, destination)
            return destination

        def copy_input(self, source: str, name: str) -> Path:
            destination = self.input_dir / name
            shutil.copyfile(source, destination)
            return destination

        async def close(self) -> None:
            raise RuntimeError("cleanup failed")

    async def failing_agent(*_args: object, **_kwargs: object) -> str:
        raise RuntimeError("agent failed")

    monkeypatch.setattr(stage6, "DockerScratch", FakeScratch)
    monkeypatch.setattr(stage6, "capture_repo_identity", lambda _target: {"commit": ""})
    monkeypatch.setattr(stage6, "run_agent", failing_agent)

    reports = asyncio.run(stage6.run_stage6([str(report)], config, checkpoint))

    assert reports == []
    assert len(config.task_errors) == 1
    assert "agent failed" in config.task_errors[0]
    assert "cleanup failed" not in config.task_errors[0]


@pytest.mark.parametrize("token_source", ["none", "candidate", "inventory"])
def test_semantic_dedupe_uses_database_metadata(
    tmp_path: Path, monkeypatch, token_source: str
) -> None:
    config, _checkpoint, _target, output_dir = _stage6_config(tmp_path)
    finding = _finding()
    code_identifier = "window.__TAURI_INTERNALS__.invoke"
    if token_source == "candidate":
        finding["summary"] = code_identifier
    finding_path = _write_stage4(output_dir, "H-01", finding)
    report = _write_stage5(output_dir, "H-01")
    candidate = stage6._load_candidate(str(report), config, "")
    assert candidate.finding_path == str(finding_path)
    prompts: list[str] = []

    async def fake_run_agent(prompt: str, *_args: object, **_kwargs: object) -> str:
        prompts.append(prompt)
        return json.dumps(
            {
                "decision": "duplicate",
                "matched_dedupe_key": "sha256:" + "a" * 64,
                "reason": "same sink and trigger",
            }
        )

    monkeypatch.setattr(stage6, "run_agent", fake_run_agent)
    existing = (
        {
            "dedupe_key": "sha256:" + "a" * 64,
            "title": "Existing database row",
            "location": finding["location"],
            "cwe": "CWE-191",
            "vulnerability_class": "integer underflow",
            "trigger": finding["trigger"],
            "summary": code_identifier if token_source == "inventory" else finding["summary"],
        },
    )

    result = asyncio.run(
        stage6._filter_semantic_duplicates([candidate], existing, config)
    )

    assert result == []
    assert "Existing database row" in prompts[0]
    if token_source != "none":
        assert code_identifier in prompts[0]


@pytest.mark.parametrize(
    "error", [ValueError("missing template key"), OSError("unreadable template")]
)
def test_stage6_continues_after_semantic_prompt_failure(
    tmp_path: Path, monkeypatch, caplog, error: Exception
) -> None:
    config, checkpoint, _, output = _stage6_config(tmp_path)
    candidates = []
    for ident in ("H-01", "H-02"):
        _write_stage4(
            output, ident, _finding(id=ident, title=ident, trigger=f"wording {ident}")
        )
        candidates.append(
            stage6._load_candidate(str(_write_stage5(output, ident)), config, "")
        )
    assert candidates[0].dedupe_key != candidates[1].dedupe_key
    original_load = stage6.load_prompt
    prepared = []

    def load_with_failure(name, substitutions):
        prepared.append(substitutions["candidate_title"])
        if len(prepared) == 1:
            raise error
        return original_load(name, substitutions)

    async def compare(prompt, *_args, **_kwargs):
        # The retained candidate must remain in the inventory for later items.
        assert candidates[0].dedupe_key in prompt
        return json.dumps({
            "decision": "duplicate",
            "matched_dedupe_key": candidates[0].dedupe_key,
            "reason": "Same root cause as the retained first candidate",
        })

    async def disclose(report_path, *_args):
        return report_path

    monkeypatch.setattr(stage6, "load_prompt", load_with_failure)
    monkeypatch.setattr(stage6, "run_agent", compare)
    monkeypatch.setattr(stage6, "_run_disclosure", disclose)
    config.known_disclosures = (
        {"dedupe_key": "sha256:" + "a" * 64, "title": "Historical"},
    )

    result = asyncio.run(stage6.run_stage6(
        [candidate.report_path for candidate in candidates], config, checkpoint
    ))

    assert result == [candidates[0].report_path]
    assert prepared == ["H-01", "H-02"]
    assert "prompt preparation failed" in caplog.text
    assert str(error) in caplog.text


def test_semantic_dedupe_propagates_cancellation(tmp_path: Path, monkeypatch) -> None:
    config, _, _, output = _stage6_config(tmp_path)
    _write_stage4(output, "H-01", _finding())
    candidate = stage6._load_candidate(str(_write_stage5(output, "H-01")), config, "")

    async def cancelled(*_args, **_kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(stage6, "run_agent", cancelled)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(stage6._filter_semantic_duplicates(
            [candidate], ({"dedupe_key": "known", "title": "Historical"},), config
        ))


@pytest.mark.parametrize(
    "response",
    [
        {
            "decision": "duplicate",
            "matched_dedupe_key": "sha256:" + "b" * 64,
            "reason": "hallucinated inventory key",
        },
        {
            "decision": "unknown",
            "matched_dedupe_key": "",
            "reason": "unsupported decision",
        },
        {
            "decision": "new",
            "matched_dedupe_key": "sha256:" + "a" * 64,
            "reason": "new must not reference an existing entry",
        },
    ],
)
def test_semantic_dedupe_fails_open_for_invalid_agent_decision(
    tmp_path: Path,
    monkeypatch,
    response: dict[str, str],
) -> None:
    config, _checkpoint, _target, output_dir = _stage6_config(tmp_path)
    finding = _finding()
    _write_stage4(output_dir, "H-01", finding)
    report = _write_stage5(output_dir, "H-01")
    candidate = stage6._load_candidate(str(report), config, "")
    existing = (
        {
            "dedupe_key": "sha256:" + "a" * 64,
            "title": "Existing database row",
            "location": finding["location"],
            "trigger": finding["trigger"],
            "summary": finding["summary"],
        },
    )

    async def fake_run_agent(*_args: object, **_kwargs: object) -> str:
        return json.dumps(response)

    monkeypatch.setattr(stage6, "run_agent", fake_run_agent)

    result = asyncio.run(
        stage6._filter_semantic_duplicates([candidate], existing, config)
    )

    assert result == [candidate]


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("Subject: Buffer overflow in parser\n\nBody\n", "Buffer overflow in parser"),
        ("subject: Lowercase subject\n", "Lowercase subject"),
        ("Subject: Folded\n continuation\n\nBody\n", "Folded continuation"),
        ("Subject: Short\nHi, I am reporting a problem\nRegards\n", "Short"),
        ("Subject: Short\nTo: security@example.test\n\nBody\n", "Short"),
    ],
)
def test_extract_email_subject(tmp_path: Path, content: str, expected: str) -> None:
    email = tmp_path / "email.txt"
    email.write_text(content, encoding="utf-8")

    assert extract_email_subject(str(email)) == expected


def test_extract_email_subject_handles_missing_or_absent_subject(
    tmp_path: Path,
) -> None:
    email = tmp_path / "email.txt"
    email.write_text("To: security@example.test\n\nBody\n", encoding="utf-8")

    assert extract_email_subject(str(email)) is None
    assert extract_email_subject(str(tmp_path / "missing.txt")) is None


def test_email_subject_in_body_is_not_a_header(tmp_path: Path) -> None:
    email = tmp_path / "email.txt"
    email.write_text("To: security@example.test\n\nSubject: quoted body\n")
    assert extract_email_subject(str(email)) is None


@pytest.mark.parametrize("historical", [False, True])
def test_semantic_dedupe_compares_current_batch(
    tmp_path: Path, monkeypatch, historical: bool
) -> None:
    config, _, _, output = _stage6_config(tmp_path)
    candidates = []
    for i in (1, 2):
        ident = f"H-0{i}"
        _write_stage4(output, ident, _finding(id=ident, trigger=f"wording {i}"))
        candidates.append(
            stage6._load_candidate(str(_write_stage5(output, ident)), config, "")
        )
    prompts = []

    async def compare(prompt, *_args, **_kwargs):
        prompts.append(prompt)
        if "wording 2" in prompt:
            assert candidates[0].dedupe_key in prompt
            return json.dumps(
                {
                    "decision": "duplicate",
                    "matched_dedupe_key": candidates[0].dedupe_key,
                    "reason": "Same report root cause",
                }
            )
        return json.dumps(
            {
                "decision": "new",
                "matched_dedupe_key": "",
                "reason": "Distinct from history",
            }
        )

    monkeypatch.setattr(stage6, "run_agent", compare)
    history = (
        ({"dedupe_key": "sha256:" + "a" * 64, "title": "Historical"},)
        if historical
        else ()
    )
    result = asyncio.run(
        stage6._filter_semantic_duplicates(candidates, history, config)
    )
    assert result == candidates[:1]
    assert len(prompts) == (2 if historical else 1)


def test_completed_stage6_with_missing_files_fails_without_agent(
    tmp_path: Path, monkeypatch
) -> None:
    config, checkpoint, _, output = _stage6_config(tmp_path)
    checkpoint.mark_complete("stage6:H-01")

    async def unexpected(*_args, **_kwargs):
        pytest.fail("No agent should run while rejecting a stale checkpoint")

    monkeypatch.setattr(stage6, "run_agent", unexpected)
    with pytest.raises(ValueError, match="Invalid completed artifacts"):
        asyncio.run(
            stage6._run_disclosure(
                str(output / "stage5-pocs/H-01/report.md"), config, checkpoint
            )
        )
    assert not checkpoint.is_complete("stage6:H-01")


@pytest.mark.parametrize(
    ("text", "decision"),
    [
        ('{"decision": "duplicate"}', "duplicate"),
        ('prefix{"decision": "duplicate"}suffix', "duplicate"),
        ('```json\n{"decision": "new"}\n```', "new"),
    ],
)
def test_extract_json_object(text: str, decision: str) -> None:
    result = extract_json_object(text)

    assert result is not None
    assert json.loads(result)["decision"] == decision


def test_extract_json_object_rejects_invalid_text() -> None:
    assert extract_json_object("no json here") is None


def test_extract_json_object_ignores_braces_inside_strings() -> None:
    text = 'Agent commentary: {"message":"literal } brace", "ok": true} trailing'
    assert extract_json_object(text) == '{"message":"literal } brace", "ok": true}'


def _write_reusable_stage5(output: Path, vuln_id: str = "H-01") -> Path:
    poc = output / "stage5-pocs" / vuln_id
    poc.mkdir(parents=True)
    report = poc / "report.md"
    report.write_text(
        f"# {vuln_id}\n\n## Reproduction Status\n\nreproduced\n\n"
        "## Observed Result\n\nreal output\n",
        encoding="utf-8",
    )
    reproduce = poc / "reproduce.sh"
    reproduce.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(reproduce, 0o700)
    graph = {
        "schema_version": 1,
        "finding_id": vuln_id,
        "title": "verified",
        "trigger": "attacker input",
        "evidence_basis": "runtime trace",
        "nodes": [
            {
                "id": "source",
                "function": "source",
                "location": "src/source.ts:1",
                "role": "source",
                "description": "receives input",
                "evidence": "trace",
                "key_parameters": [],
            },
            {
                "id": "sink",
                "function": "sink",
                "location": "src/sink.ts:2",
                "role": "sink",
                "description": "uses input",
                "evidence": "trace",
                "key_parameters": [],
            },
        ],
        "edges": [
            {
                "from": "source",
                "to": "sink",
                "label": "calls",
                "condition": "always",
                "attacker_controlled": True,
            }
        ],
    }
    (poc / "trigger-graph.json").write_text(json.dumps(graph), encoding="utf-8")
    write_retain_manifest_v2(
        poc,
        entrypoint="reproduce.sh",
        platform="linux",
        interpreter="sh",
        files=[("report.md", "report"), ("reproduce.sh", "entrypoint")],
    )
    return report


def test_stage5_evidence_reuse_checks_hashes(tmp_path: Path) -> None:
    config, _checkpoint, _target, output = _stage6_config(tmp_path)
    report = _write_reusable_stage5(output)

    ok, reason = stage6._stage5_evidence_status(str(report), config)
    assert ok is True
    assert "hashes are valid" in reason

    reproduce = report.parent / "reproduce.sh"
    reproduce.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    ok, reason = stage6._stage5_evidence_status(str(report), config)
    assert ok is False
    assert "manifest is invalid" in reason


def test_normalizes_disclosure_zip_to_root_and_refreshes_manifest(tmp_path: Path) -> None:
    disclosure = tmp_path / "disclosure"
    disclosure.mkdir()
    (disclosure / "report.md").write_text("# Report\n", encoding="utf-8")
    (disclosure / "email.txt").write_text("Subject: Test\n\nBody\n", encoding="utf-8")
    reproduce = disclosure / "reproduce.sh"
    reproduce.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(reproduce, 0o700)
    (disclosure / "evidence.txt").write_text("evidence\n", encoding="utf-8")
    with zipfile.ZipFile(disclosure / "disclosure.zip", "w") as archive:
        archive.write(disclosure / "report.md", "disclosure/report.md")
    (disclosure / "retain-manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "entrypoint": {
                    "path": "reproduce.sh",
                    "platform": "linux",
                    "interpreter": "sh",
                    "argv": [],
                },
                "files": [
                    {"path": "report.md", "role": "report"},
                    {"path": "email.txt", "role": "disclosure"},
                    {"path": "reproduce.sh", "role": "entrypoint"},
                    {"path": "evidence.txt", "role": "evidence"},
                    {"path": "disclosure.zip", "role": "disclosure"},
                ],
            }
        ),
        encoding="utf-8",
    )

    stage6._normalize_disclosure_package(str(disclosure))

    with zipfile.ZipFile(disclosure / "disclosure.zip") as archive:
        names = set(archive.namelist())
    assert "report.md" in names
    assert "reproduce.sh" in names
    assert "disclosure/report.md" not in names
    assert "email.txt" not in names
    manifest = json.loads((disclosure / "retain-manifest.json").read_text())
    assert manifest["schema_version"] == 2
    assert {item["path"] for item in manifest["files"]} == {
        "report.md",
        "email.txt",
        "reproduce.sh",
        "evidence.txt",
        "disclosure.zip",
    }


def test_run_disclosure_reuses_stage5_evidence_and_marks_policy_block(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config, checkpoint, target, output = _stage6_config(tmp_path)
    config.sandbox_enabled = False
    (target / "SECURITY.md").write_text(
        "We do not accept AI generated security reports. "
        "Submitting one causes an automatic ban.\n",
        encoding="utf-8",
    )
    report = _write_reusable_stage5(output, "H-01")
    prompts: list[str] = []

    async def fake_run_agent(
        prompt: str,
        work_config: AuditConfig,
        **_kwargs: object,
    ) -> str:
        prompts.append(prompt)
        disclosure = (
            Path(work_config.output_dir) / "stage6-disclosures" / "H-01" / "disclosure"
        )
        disclosure.mkdir(parents=True, exist_ok=True)
        (disclosure / "report.md").write_text(
            "# Disclosure\n\n### Summary\nExample.\n\n### Details\nReused evidence.\n\n"
            "### PoC\nRetained PoC.\n\n### Impact\nExample.\n",
            encoding="utf-8",
        )
        (disclosure / "email.txt").write_text(
            "Subject: Example\n\nAI-assisted report.\n", encoding="utf-8"
        )
        reproduce = disclosure / "reproduce.sh"
        reproduce.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(reproduce, 0o700)
        with zipfile.ZipFile(disclosure / "disclosure.zip", "w") as archive:
            archive.write(disclosure / "report.md", "report.md")
            archive.write(reproduce, "reproduce.sh")
        (disclosure / "retain-manifest.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "entrypoint": "reproduce.sh",
                    "files": [
                        {"path": "report.md", "role": "report"},
                        {"path": "email.txt", "role": "disclosure"},
                        {"path": "reproduce.sh", "role": "entrypoint"},
                        {"path": "disclosure.zip", "role": "disclosure"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        return "done"

    monkeypatch.setattr(stage6, "run_agent", fake_run_agent)
    result = asyncio.run(stage6._run_disclosure(str(report), config, checkpoint))

    assert result is not None
    assert "Reuse the Stage 5 retained report" in prompts[0]
    disclosure = output / "stage6-disclosures" / "H-01" / "disclosure"
    assert "X-CodeAuditor-Submission: blocked" in (
        disclosure / "email.txt"
    ).read_text(encoding="utf-8")
    policy = json.loads(
        (output / "stage6-disclosures" / "H-01" / "submission-policy.json").read_text()
    )
    assert policy["submission_ready"] is False
    assert validate_stage6_disclosure(str(disclosure)) == []


def test_normalize_disclosure_package_rejects_traversal_and_symlinks(tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP SECRET", encoding="utf-8")
    disclosure = tmp_path / "disclosure"
    disclosure.mkdir()
    (disclosure / "report.md").write_text("# Report\n", encoding="utf-8")
    (disclosure / "email.txt").write_text("Subject: Test\n\nBody\n", encoding="utf-8")
    repro = disclosure / "reproduce.sh"
    repro.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(repro, 0o700)
    symlink_file = disclosure / "leak.txt"
    symlink_file.symlink_to(secret)
    (disclosure / "retain-manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 2,
                "entrypoint": {
                    "path": "reproduce.sh",
                    "platform": "linux",
                    "interpreter": "sh",
                    "argv": [],
                },
                "files": [
                    {"path": "report.md", "role": "report"},
                    {"path": "email.txt", "role": "disclosure"},
                    {"path": "reproduce.sh", "role": "entrypoint"},
                    {"path": "../secret.txt", "role": "evidence"},
                    {"path": str(secret), "role": "evidence"},
                    {"path": "leak.txt", "role": "evidence"},
                ],
            }
        ),
        encoding="utf-8",
    )

    stage6._normalize_disclosure_package(str(disclosure))

    with zipfile.ZipFile(disclosure / "disclosure.zip") as archive:
        names = set(archive.namelist())
    assert names == {"report.md", "reproduce.sh"}
    manifest = json.loads((disclosure / "retain-manifest.json").read_text(encoding="utf-8"))
    manifest_paths = {item["path"] for item in manifest["files"]}
    assert manifest_paths == {"report.md", "email.txt", "reproduce.sh", "disclosure.zip"}
