from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from ..agent import run_with_validation
from ..checkpoint import CheckpointManager
from ..config import AuditConfig
from ..layout import checkpoint_key, stage1_paths
from ..logger import get_logger
from ..prompts import load_prompt
from ..stage_runtime import finalize_checkpoint
from ..utils import format_validation_issues
from ..validation.stage1 import validate_stage1_outputs
from ..wiki import build_wiki_context

logger = get_logger("stage1")
_TASK_KEY = checkpoint_key(1)


@dataclass
class Stage1Output:
    research_record_path: str
    auditing_focus_path: str
    vuln_criteria_path: str


async def run_stage1(
    config: AuditConfig,
    checkpoint: CheckpointManager,
) -> Stage1Output:
    paths = stage1_paths(config.output_dir)
    research_record_path = paths["record"]
    auditing_focus_path = paths["focus"]
    vuln_criteria_path = paths["criteria"]

    if checkpoint.is_complete(_TASK_KEY):
        issues = validate_stage1_outputs(
            research_record_path, auditing_focus_path, vuln_criteria_path
        )
        if not issues:
            logger.info("Stage 1 already complete and validated, loading existing output.")
            return Stage1Output(
                research_record_path=research_record_path,
                auditing_focus_path=auditing_focus_path,
                vuln_criteria_path=vuln_criteria_path,
            )
        # A file-existence checkpoint is not enough: a corrupt record or a
        # missing directive must trigger a re-run instead of silently degrading
        # the focus/criteria injected into Stages 2-4.
        logger.warning(
            "Stage 1: checkpointed output is invalid; rerunning.\n%s",
            format_validation_issues(issues),
        )

    today = datetime.now().strftime("%Y-%m-%d")
    start_date = (datetime.now() - timedelta(days=int(5 * 365.25))).strftime("%Y-%m-%d")

    prompt = load_prompt("stage1.md", {
        "target_path": config.target,
        "output_path": research_record_path,
        "auditing_focus_path": auditing_focus_path,
        "vuln_criteria_path": vuln_criteria_path,
        "today": today,
        "start_date": start_date,
        "user_instructions": config.scope or "No additional scope constraints.",
        "wiki_context": build_wiki_context(config, stage=1),
    })

    passed, _ = await run_with_validation(
        prompt=prompt,
        config=config,
        cwd=config.target,
        output_path=research_record_path,
        validator=lambda _path: validate_stage1_outputs(
            research_record_path, auditing_focus_path, vuln_criteria_path
        ),
        max_turns=200,
        log_file=paths["log"],
    )

    issues = validate_stage1_outputs(
        research_record_path, auditing_focus_path, vuln_criteria_path
    )
    valid = passed and not issues
    if not valid:
        # Do not record a completed checkpoint: the record file's existence is
        # the Stage 1 marker, so the next resume re-validates and re-runs.
        logger.warning(
            "Stage 1 validation did not fully pass; a resume will re-run it.\n%s",
            format_validation_issues(issues),
        )
    finalize_checkpoint(checkpoint, _TASK_KEY, valid=valid)
    logger.info("Stage 1 complete. Research record: %s", research_record_path)
    return Stage1Output(
        research_record_path=research_record_path,
        auditing_focus_path=auditing_focus_path,
        vuln_criteria_path=vuln_criteria_path,
    )
