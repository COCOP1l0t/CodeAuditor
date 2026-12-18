# CodeAuditor

Multi-stage code auditing agent using the Claude Agent SDK or the published `openai-codex` Python SDK. Given a target project, it researches security context → decomposes the codebase into analysis units → findings → vulnerabilities → PoC reproduction → disclosure preparation.

## Quick Reference

- **Language**: Python >=3.12
- **Package manager**: uv with `uv.lock` and the `uv_build` backend
- **Entry point**: `code-auditor` → Web UI via `code_auditor/__main__.py:main`
- **Agent backends**: Claude via `claude-code-sdk`; Codex via local Codex app server SDK

## Running

```bash
# Sync the locked environment (editable project install)
uv sync --locked

# Start the Web UI (default mode)
uv run code-auditor

# Common server options
uv run code-auditor --host 0.0.0.0 --port 8000

# Audit settings live in ~/.code_auditor/settings.json and the Web UI.
# Historical retention/cleanup commands remain available via --help.
```

## Testing

```bash
uv run pytest -q
```

Tests are under `code_auditor/tests/`; they do not make real agent calls.

Build source and wheel distributions with `uv build`.

## Architecture (7 stages)

| Stage | What it does | Parallelism |
|-------|-------------|-------------|
| 0 | Git pull + create output dirs | None (pure fs) |
| 1 | Security context research (git, web, SECURITY.md) | Single agent |
| 2 | Decompose project into analysis units (AUs) | Single agent |
| 3 | Bug discovery per AU | 1 agent per AU |
| 4 | Evaluate findings: real vuln? severity? | 1 agent per finding |
| 5 | PoC reproduction: build, exploit, capture evidence | 1 agent per vuln |
| 6 | Disclosure: report, email, minimal PoC, zip package | 1 agent per vuln |

## Key patterns

- **Prompt templates**: `code_auditor/prompts/stageN.md` with `__KEY__` placeholders, loaded via `prompts.py:load_prompt()`
- **Directive injection**: Stage 1 produces auditing focus and vulnerability criteria directives; injected into Stage 2 (scope/hot-spots), Stage 3 (both), and Stage 4 (vuln criteria only)
- **Validation + retry**: Each agent output is validated; on failure, a repair prompt is sent (up to `max_retries`)
- **Shared stage runtime**: `stage_runtime.py` owns validation/repair loops, checkpoint finalization, stage lifecycle spans, trajectory stage records, and progress/state persistence. New stages should use these helpers instead of reimplementing the loop.
- **Canonical layout/state**: `layout.py` defines stage directories and artifact paths; `.stage-state.json` stores persisted stage status for History while `.markers/` remains the resume mechanism.
- **Artifact contracts**: `contracts.py` defines shared Stage 3/4 field contracts, and contract tests keep prompt templates aligned with validators/readers.
- **Task failure surfacing**: Failed parallel sub-tasks are collected in `config.task_errors`; any failure marks the run `failed` with a summary in the `error` field. Agent error results (e.g. API 429 quota exhaustion) raise instead of passing silently, and non-retryable errors fail fast without retries. Web History offers Resume for cancelled, failed, and done-with-errors runs.
- **Model resolution**: The model id is resolved fresh on every agent call. The local CLI configuration is authoritative for the `local` provider mode (`~/.claude/settings.json` `env.ANTHROPIC_MODEL`, PoC stages prefer `ANTHROPIC_DEFAULT_OPUS_MODEL`; Codex reads `~/.codex/config.toml`), then the built-in default — a stored value never overrides it. Only an explicit per-call model (PoC stage selection) or a `custom` provider's own model takes precedence (`config.resolve_agent_model` / `select_poc_model`). Models actually used accumulate in `config.models_used` and are persisted to the run's `models_used` column for the Web UI.
- **Codex SDK**: `pyproject.toml` pins the published `openai-codex` Python SDK. Codex item payloads are Pydantic root models, so trajectory mapping unwraps `item.root` before reading tool type, command, arguments, and output.
- **Usage accounting**: Every agent invocation's token usage and dollar cost (Claude `ResultMessage`, Codex `tokenUsage` events) accumulate in `config.usage_stats` via `utils.record_agent_usage()` and are persisted to the run's `usage_stats` JSON column; shown in Web History and the run detail page. `prompt_tokens` is stored as one canonical total so cached input is not added twice. Codex trajectory updates are cumulative turn totals and are converted to per-step deltas before metrics are written.
- **Two-stage semantic dedupe**: Stage 4 performs a low-effort semantic pass before IDs and Stage 5, keeping one representative per root cause and moving duplicate pending findings to `stage4-vulnerabilities/_duplicates/`. Stage 6 still does a database-aware semantic pass over the reproduced representatives.
- **Disclosure evidence reuse and policy gate**: When Stage 5's report, trigger graph, retained manifest, sizes, and hashes validate, Stage 6 is instructed to reuse that evidence rather than rebuild and rerun the PoC. Stage 6 detects `SECURITY.md` submission restrictions; targets such as OpenCode that reject AI-generated reports get an internal-only email marker and `submission-policy.json` instead of a submission-ready draft. ZIP packages are normalized to a root layout and manifests are recomputed after policy edits.
- **Trajectory capture (ATIF v1.7)**: `trajectory.py` records every agent invocation as one ATIF-v1.7 document under `{output}/trajectories/`, mirroring the logical `agent.log` location (`stage5-pocs/H-12/agent.json`), plus a run-level `trajectories/trajectory.json` that references each child through `observation.results[].subagent_trajectory_ref[].trajectory_path`. The same root-document lifecycle is used by full audits, standalone latest-source Reproduce (`run_kind=reproduction`), and PoC Backfill (`run_kind=poc_backfill`). Tool results are attached to the step that declared the call, oversized results spill to a per-document `blobs/` (also capped by a per-invocation inline budget), credentials are redacted, and repeated invocations on one log (repair/resume) append to the same document while the parent references each child once (`extra.delegations`). A resumed run loads the existing root instead of replacing it, backfills unregistered same-session children, and merges prior `final_metrics` with the new usage. ATIF-invalid children land as `*.invalid.json` and are never referenced. `validate_trajectory()` gates every write, and `code-auditor --validate-trajectory PATH` batch-checks a results tree (including dangling `trajectory_path` refs). Disclosure permanent purge also removes the matching Stage 5/6 trajectory copies and prunes their refs. Capture is observational: failures log a warning and never fail the audit. `CODE_AUDITOR_TRAJECTORY=0` disables it; the run detail Results panel lists trajectories. See `docs/trajectory.md`.
- **Stage 5/6 isolation**: Docker modes use disposable per-task scratch directories with host-controlled launch wrappers. Settings select `docker-default`, `runc`, or optional `runsc`; a missing selected runtime fails without fallback. The local-worktree mode retains detached worktree execution. See `docs/sandbox.md` for boundaries and opt-in benign integration checks.
- **Container execution records**: The host writes per-launch runtime/image/exit/cleanup metadata and Agent logs under `{output}/.sandbox-executions/{scratch_id}/`, outside container mounts. Records carry Run/job ownership and survive scratch cleanup; resumed artifacts without records have unknown environments.
- **Checkpoint/resume**: `.markers/` tracks completed sub-tasks; Web resume reuses them
- **Parallel agents**: `utils.run_parallel_limited()` uses `asyncio.Semaphore` + `gather`
- **Output dir layout**: `{output}/stage{1-security-context,2-analysis-units,3-findings,4-vulnerabilities,5-pocs,6-disclosures}/`, `.markers/`
- **Recovery and budgets**: interrupted Web jobs auto-resume by default (`CODE_AUDITOR_AUTO_RESUME_INTERRUPTED=0` disables). Large clones can use `CODE_AUDITOR_GIT_CLONE_DEPTH` / `CODE_AUDITOR_GIT_CLONE_TIMEOUT_SECONDS`; full-history timeout automatically retries shallow depth 1. Stage 5 defaults to Critical/High only; the per-audit `full_analysis` option or `CODE_AUDITOR_FULL_ANALYSIS=1` reproduces every severity. `CODE_AUDITOR_MAX_STAGE5_VULNS` and `CODE_AUDITOR_MIN_STAGE5_CVSS` provide additional bounds. Agent usage is persisted incrementally, completed Stage timings survive resume, and Stage 6 performs one bounded delivery repair after static validation failures.
- **No Web account system**: the Web UI has no username/password, account, login, logout, or session authentication. It binds to `127.0.0.1` by default; remote exposure requires an explicit `--host` and an external access boundary. Provider API keys and the ephemeral terminal/folder-picker token are execution controls, not user identities.
- **Web settings boundary**: backend/log level, managed paths, and `max_concurrent_jobs` come only from `~/.code_auditor/settings.json`; browser requests cannot override them. Provider credentials (custom endpoint, API key, custom model) live in the SQLite `provider_settings` table with the API key encrypted at rest (Fernet, keyed by a `0600` file beside the database or `CODE_AUDITOR_SECRET_KEY`); the Web UI prompts the operator to download and store that key file (backup acknowledgement is tracked per key fingerprint), and `local` mode always uses the local CLI configuration for the model.
- **Logging tiers**: INFO is reserved for stage-level milestones (`Stage N: ...`); per-tool-call agent activity, subagent lifecycle, and per-file validation results log at DEBUG. Agent logs persist regardless of level; Docker invocations map the logical task log to a protected file under `.sandbox-executions/`.
- **Web multi-job model**: multiple audits run concurrently (capped by `max_concurrent_jobs`, default 4); jobs sharing a source repo mirror are mutually exclusive (409). Each job has its own `EventBus` and per-run SSE endpoints (`/api/audit/{run_id}/events`); one process-wide `WebLogHandler` routes log records to the owning job via `progress.CURRENT_JOB_KEY`. `GET /api/jobs` + `/api/jobs/events` drive the sidebar job list and History live badges
- **Web layout**: audits are created from the "New Audit" sidebar dialog; `#/` lands on History and every run row opens a detail page (`#/run/{id}`) with Stages, Logs, and Results — live via the run's own SSE stream when it has a running job, otherwise reconstructed from checkpoint markers (`server._run_stage_summary`) and `/api/history/{id}/results`
- **Web Wiki discovery**: optional Wikis are discovered from `~/.code_auditor/wiki/` and selected by opaque local name; `wiki_path` is not a Web config field
- **Disclosure storage boundary**: SQLite owns Disclosure metadata, review status, dedupe identity, and artifact indexes; Stage 5/6 reports remain filesystem artifacts and there is no registry-path setting
- **Disclosure quality**: Stage 6 compares each candidate with historical and same-batch retained metadata. Static document/CVSS/ZIP validation gates export and completion, including resumed checkpoints; failures do not trigger an automatic repair agent. Partial/negative Stage 5 results move only unreviewed stale records to triage, preserving other retained successful runs and human review metadata. See `docs/disclosure-review.md`.
- **Latest-source Reproduce**: the Web Reproduce tab selects an active Disclosure by stable identity, fetches and pins remote HEAD without switching the shared checkout, retests in the configured Stage 5/6 sandbox, and persists runtime outcome separately from Agent disposition. Successful runs produce a bounded local draft; Apply archives the active revision and updates local Disclosure artifacts without sending or publishing anything.
- **Disclosure recycle bin**: moving an entry to trash is recoverable for 30 days. Selected, all, and automatic permanent purge remove only registered, unshared Stage 5 PoC and Stage 6 `disclosure/` directories plus their `trajectories/stage{5,6}-*/<id>` copies, prune the run-level trajectory refs, and synchronize their database indexes; Stage 4 and non-disclosure logs remain.

## Project layout

```
code_auditor/
├── __main__.py            # Web server and maintenance-command entry point
├── config.py              # AuditConfig, AnalysisUnit, ValidationIssue dataclasses
├── contracts.py           # canonical Stage 3/4 JSON field contracts
├── cvss.py                # CVSS v3.1 vector/score consistency checks
├── layout.py              # canonical stage directory/artifact paths
├── stage_runtime.py       # shared validation/repair/checkpoint/stage lifecycle
├── stage_state.py         # persisted `.stage-state.json` lifecycle state
├── disclosures.py         # stable Disclosure identity + email metadata helpers
├── submission_policy.py   # SECURITY.md submission-policy detection & enforcement
├── semantic_dedupe.py     # Stage 4/6 semantic deduplication helpers
├── poc_artifacts.py       # Stage 5 trigger-graph, ASan report, and path validators
├── poc_backfill.py        # commit-pinned PoC recovery maintenance command
├── retention.py           # retained artifact manifest v1/v2 validation & export
├── review_cleanup.py      # retention/cleanup inspection & purge tooling
├── reproduction_review.py # latest-source retest analysis + bounded local draft
├── reproduction_status.py # Stage 5 reproduction status parser/predicates
├── observations.py        # shared cross-worker observations & markdown mirror
├── db.py                  # SQLite audit history: AuditStore entry point & provider settings
├── db_constants.py        # shared run status, run kind, and disclosure constants
├── db_schema.py           # SQLite DDL schema and incremental migration definitions
├── db_migrations.py       # AuditStore mixin for schema init, migrations, and identity backfills
├── db_runs.py             # AuditStore mixin for run lifecycle, artifact indexing, and AUs
├── db_reproductions.py    # AuditStore mixin for latest-source reproductions & terminal targets
├── db_disclosures.py      # AuditStore mixin for disclosure catalogue, trash/purge, and CVEs
├── db_scan.py             # output-dir artifact scanning, target_key, trajectory pruning
├── db_planner.py          # AuditStore mixin for planner journal, observations, outbox, metrics
├── secret_cipher.py       # Fernet at-rest encryption for provider API keys
├── orchestrator.py        # audit stage runner (legacy, static, fine, dynamic planners)
├── run_trajectory.py      # run-level ATIF trajectory lifecycle & child-ref backfill
├── planner/               # planner-worker architecture: planner, scheduler, blackboard,
│                          #   adapters, budget, policy, model_pool, outbox, replay
├── agent.py               # Claude/Codex SDK wrapper + validation retry loop
├── agent_runtime.py       # subprocess tracking & agent process marker isolation
├── sandbox.py             # Docker/gVisor scratch sandbox for Stage 5/6 execution
├── sandbox_command.py     # Docker CLI command builder and spec loader
├── sandbox_records.py     # host-side container execution records
├── runtime_capabilities.py # Docker/sandbox runtime preflight capability checks
├── process_supervisor/    # POSIX/Windows process-group/Job-Object supervisors
├── process_tree.py        # live process-tree snapshots for Web run detail view
├── secure_fs/             # POSIX/Windows private-file & regular-file checks
├── trajectory.py          # ATIF v1.7 trajectory capture: event mapping, redaction,
│                          #   blob spill, run/child document layout
├── trajectory_validation.py # ATIF v1.7 document & schema validator
├── prompts.py             # load_prompt() with __KEY__ substitution
├── checkpoint.py          # file/marker-based checkpoint/resume
├── repos.py               # Git URL → ~/.code_auditor/repo/ mirror (clone + reuse)
├── wiki.py / wikis.py     # local Wiki discovery and stage context injection
├── logger.py              # stdlib logging wrapper
├── utils.py               # run_parallel_limited, file helpers, severity sort
├── stages/                # stage0–stage6 (one file per stage)
├── parsing/               # stage2.py — extract structured data from agent output
├── validation/            # common.py + stage1–stage6 — validate agent output format
├── web/                   # FastAPI Web UI: server.py app factory/SSE/files, schemas.py,
│                          #   routes/ modular endpoint registrars, job.py + job_git.py
│                          #   multi-job registry (per-job EventBus, same-repo mutex),
│                          #   progress.py EventBus/SSE + ContextVar log routing,
│                          #   terminal/ POSIX/Windows PTY bridges, static/ vanilla-JS UI
└── tests/
code_auditor/prompts/      # stage1.md–stage6.md — prompt templates with __KEY__ placeholders
```
