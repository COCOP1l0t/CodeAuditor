# Planner + Worker Architecture for CodeAuditor

Status: P0, P0.5 hardening, P1, P2, and P3 implemented; `CODE_AUDITOR_PLANNER`
defaults to `legacy` (retained until real-agent A/B validation is signed off),
`static` enables the P0 coarse planner, `fine` (with optional
`CODE_AUDITOR_PLANNER_STAGES=3,4,5`) enables the P1 fine-grained planner, and
`dynamic` enables the P2 event-driven `DynamicPlanner`; P3 multi-model pool
routing, HITL outbox approval boundary, and Web UI planner/outbox observability
apply across planner modes
Date: 2026-12-12
Scope: `code_auditor/orchestrator.py`, `code_auditor/planner/*`, `code_auditor/observations.py`, `code_auditor/stages/*`, `code_auditor/stage_runtime.py`, `code_auditor/db.py`, `code_auditor/web/*`
References: ARTEX (`failsafe-security/artex`, upstream `RuoJi6/ARTEX`) and SuperAgent (`deepseek-ai/dsh-superagent-prototype`)

## Implementation Status (P0 / P0.5 / P1 / P2 / P3)

`CODE_AUDITOR_PLANNER` defaults to `legacy` (retained until real-agent A/B
validation is signed off). `static` selects the P0 coarse
`StaticPipelinePlanner -> Scheduler -> StageWorker` path, `fine` selects the P1
`FineGrainedPlanner -> Scheduler -> FineStageWorker` path, and `dynamic` selects
the P2 `DynamicPlanner -> Scheduler -> FineStageWorker` path (configurable per
stage via `CODE_AUDITOR_PLANNER_STAGES`, default `3,4,5`). All planner paths
share the same stage adapters, checkpoint keys, artifact writers, `stage_span`
lifecycle, P3 `ModelPool` / `UsageLedger` attribution, and HITL `OutboxGate`
disclosure proposal boundary.

Delivered:

- **P0 foundation**:
  - `code_auditor/planner/`: `intent.py`, `work_item.py`, `budget.py`,
    `policy.py`, `planner.py`, `scheduler.py`, `blackboard.py`, `adapters.py`.
  - `orchestrator._run_static_pipeline`; `_run_legacy_pipeline` retains the old
    seven-call sequence and both paths share the adapter layer.
  - Additive SQLite tables `intents`, `work_items`, `planner_decisions`,
    `observations`, and `work_edges`, plus `AuditStore` journal methods.
  - Web jobs attach their run id and store to the planner journal; CLI runs leave
    it unset and planner bookkeeping stays best-effort.
- **P0.5 hardening**:
  - `PlannerBudgetError` raised on budget exhaustion instead of silently dropping
    remaining stages.
  - `DispatchPolicy.evaluate` matches `depends_on` against work-item IDs
    (`completed_keys`) independently of `intent_id`, and rejects already-running,
    dropped, or failed keys/dependencies.
  - Full `WorkerReport` status handling (`ready`, `dropped`, `blocked`, error)
    and `continue_on_item_error` recording per-item failures into
    `config.task_errors`.
  - Terminal drop guard in `RunBlackboard.drop` preventing `DONE` or `FAILED`
    work items from being overwritten.
- **P1 fine-grained orchestration & shared observations** (behind
  `CODE_AUDITOR_PLANNER=fine`, `CODE_AUDITOR_PLANNER_STAGES=3,4,5`):
  - Concurrent `Scheduler` enforcing `Budget.max_parallel` with clean mid-flight
    cancellation (marking running items `SKIPPED`).
  - `FineGrainedPlanner` emitting per-AU `hunt`, per-finding `evaluate` +
    `stage4:dedupe` barrier, severity-gated per-vuln `reproduce`, and coarse
    Stage 6 `disclose`, with suppressed candidates logged in `planner_decisions`.
  - `StageLifecycleCoordinator` managing a single `stage_span` + `StageProgress`
    per stage across concurrent per-item workers and serialized Stage 5
    environment setup.
  - Shared observation memory persisted to SQLite `observations` and
    `work_edges`, loaded from sidecar JSON files, and rendered deterministically
    to `<output_dir>/observations/**/*.md` as a read-only mirror
    (`code_auditor/observations.py`).
  - Depth-gated `trace_flow` and `split_au` follow-up intents bounded by
    `Budget.max_depth`.
- **P2 event-driven re-planning, budget stop rules & deterministic replay**
  (behind `CODE_AUDITOR_PLANNER=dynamic`, `CODE_AUDITOR_PLANNER_STAGES=3,4,5`):
  - `DynamicPlanner` in `code_auditor/planner/planner.py` implementing four
    explicit deterministic re-planning rules:
    1. `dynamic_trace_flow`: multi-hop `trace_flow` chains accumulating
       `parent_depth + 1` up to `Budget.max_depth`, suppressing deeper hops into
       `planner_decisions.suppressed`.
    2. `dynamic_split_au`: `split_au` emitting child AU paths hunted in Stage 3
       and suppressing further splits once `target_au_count` is reached.
    3. `dynamic_stage4_variant`: Stage 4 worker `variant` follow-ups evaluated
       (`stage4:variant:*`) before the `stage4:dedupe` barrier so dedupe
       receives variant artifacts.
    4. `dynamic_stage5_retest`: dropped or failed Stage 5 `reproduce` items
       triggering strategy-rotated `stage5:<vuln_id>:retest:<attempt>` intents
       up to `max_retest_attempts`, handing reproduced reports to Stage 6
       `disclose` and settling cleanly on exhaustion.
  - Hard budget stop rules (`max_intents`, `max_depth`, `max_agent_calls`,
    `max_wall_seconds`) raising `PlannerBudgetError` and recording a
    `rule="budget_stop"` decision with `budget_snapshot` in SQLite
    `planner_decisions`.
  - Deterministic replay and structural comparison in
    `code_auditor/planner/replay.py` (`replay_from_store`, `replay_from_records`,
    `ReplayPlanner`, `normalize_decisions_for_determinism`,
    `normalize_work_items_for_determinism`).
- **P3 multi-model worker pool, HITL outbox & Web UI observability**:
  - Multi-model pool routing and attribution in
    `code_auditor/planner/model_pool.py` (`ModelPool`, `ModelSpec`,
    `IntentMetrics`, `UsageLedger`), routing triage intents (`context`,
    `decompose`, `evaluate`, `dedupe`) and PoC intents (`reproduce`, `retest`,
    `disclose`) via `CODE_AUDITOR_TRIAGE_MODEL`, `CODE_AUDITOR_POC_MODEL`,
    `CODE_AUDITOR_MODEL_POOL` JSON, and explicit per-intent
    `constraints["model"]` overrides; non-mutating `_config_for_intent` in
    `code_auditor/planner/adapters.py`; SQLite `intent_metrics` persistence and
    `summarize_intent_metrics_by_model` aggregation in `code_auditor/db.py`.
  - HITL outbox approval boundary in `code_auditor/planner/outbox.py`
    (`OutboxGate`, `OutboxAction`, `OutboxStatus`, `OutboxApprovalError`)
    backed by SQLite `outbox_actions`, enforcing "prepare, do not send":
    workers only propose `pending` actions, execution requires explicit
    persisted `approved` status, and Stage 6 disclosures automatically propose
    `pending` `disclosure_send` actions via
    `orchestrator._propose_disclosure_outbox_actions`.
  - Web API endpoints in `code_auditor/web/server.py`
    (`GET /api/runs/{run_id}/planner`, `GET /api/runs/{run_id}/outbox`,
    `POST /api/runs/{run_id}/outbox/{action_id}/decide`) and Web UI views for
    work graph, planner decisions, per-model attribution, and outbox approvals.

Verification:

- `code_auditor/tests/test_planner.py`: P0 intent validation, work-item
  transitions, budgets, planner order, dispatch gates, journal idempotency,
  legacy/static artifact parity, resume, cancellation, failure recording, and
  `task_errors` parity.
- `code_auditor/tests/test_planner_fine.py`: P0.5 hardening (`PlannerBudgetError`,
  work-item-ID `depends_on` matching, terminal drop guard, mode/stage resolution),
  P1 bounded `max_parallel` concurrency, mid-flight cancellation,
  `continue_on_item_error` into `config.task_errors`, end-to-end fine-grained
  Stage 3/4/5 + coarse Stage 6 pipeline with SQLite `observations`/`work_edges`,
  depth-gated `trace_flow` follow-ups, `observations/**/*.md` mirror, dropped
  false positives, and fine checkpoint resume.
- `code_auditor/tests/test_planner_dynamic.py`: P2 `DynamicPlanner` rules
  (`dynamic_trace_flow` multi-hop depth accumulation & suppression,
  `dynamic_split_au` child hunting & `target_au_count` suppression,
  `dynamic_stage4_variant` pre-dedupe evaluation & artifact handoff,
  `dynamic_stage5_retest` on drop/fail, Stage 6 handoff, and exhaustion
  settlement), `max_intents` / `max_wall_seconds` `budget_stop` SQLite decision
  recording, end-to-end `CODE_AUDITOR_PLANNER=dynamic` via `orchestrator.run_audit`,
  cross-run determinism (`normalize_decisions_for_determinism`,
  `normalize_work_items_for_determinism`), and exact work-item order replay via
  `replay_from_store` and `ReplayPlanner.from_store`.
- `code_auditor/tests/test_planner_p3.py`: P3 `ModelPool.from_config` routing
  (`CODE_AUDITOR_TRIAGE_MODEL`, `CODE_AUDITOR_POC_MODEL`,
  `CODE_AUDITOR_MODEL_POOL`, explicit `constraints["model"]` override),
  concurrency-safe `_config_for_intent`, end-to-end `Scheduler` + `ModelPool` +
  `UsageLedger` + SQLite `intent_metrics` / `summarize_intent_metrics_by_model`
  across `ready`/`dropped`/`failed` items, `OutboxGate` idempotency and
  sync/async approval enforcement (`OutboxApprovalError`, single-execution,
  failure recording), end-to-end `CODE_AUDITOR_PLANNER=dynamic` disclosure
  outbox proposal + model attribution, and FastAPI `TestClient` coverage of
  `/api/runs/{run_id}/planner` and `/api/runs/{run_id}/outbox*`.
- `code_auditor/tests/test_observations.py`: observation normalization, sidecar
  loading, SQLite persistence, and deterministic mirror rendering.
- Parity, fine-grained, dynamic, and P3 end-to-end tests use fake stage
  operations exercising the real adapter, lifecycle, blackboard, model pool,
  outbox, and SQLite journal code; a real-agent A/B run remains a separate
  integration validation before changing the `legacy` default.

Known limits & follow-up:

- `CODE_AUDITOR_PLANNER` retains `legacy` as its default until real-agent A/B
  validation is signed off.
- Stage 6 (`disclose`) remains coarse-grained.

## 1. Problem Statement

CodeAuditor is a fixed seven-stage pipeline. `orchestrator._run_audit_stages` calls
`run_stage0` through `run_stage6` in a hard-coded order; each stage loads a prompt,
runs an agent, validates the produced files, repairs failures, and writes a
checkpoint. Stages 3 through 6 fan out one agent per analysis unit (AU), finding,
or vulnerability with `run_parallel_limited`.

That design gives strong reproducibility and evidence discipline, but it cannot
express three things the audit needs:

1. **Dynamic work creation.** Stage 2 discovers AUs only after it runs, so the
   number of Stage 3 workers is unknown when the pipeline starts. The same is true
   for findings in Stage 4 and vulnerabilities in Stage 5.
2. **Re-planning from new facts.** A Stage 3 worker can discover a cross-file data
   flow that deserves a deeper follow-up, or a Stage 4 worker can discover a variant
   that deserves its own evaluation. The current pipeline has no place to put that
   work: it was not in the static plan, so it is dropped.
3. **Shared observation memory.** AUs are analyzed independently. Knowledge such as
   "this function is safe", "this module trusts its caller", or "this path is only
   reachable under feature X" is re-derived or lost. `plan/observation-memory.md`
   and `plan/vulnerability-hunting-bias.md` already document the resulting gaps
   (cross-AU data flow, one-shot analysis, absence detection).

A planner + worker architecture addresses those gaps. ARTEX and SuperAgent are two
working references: ARTEX uses a goal agent, an event-driven planner, concurrent
workers, and a shared exploration graph; SuperAgent uses an orchestrator that only
routes work and per-ticket worker sessions that own the technical work, gated by
deterministic authorization and human approval.

The proposal is **not** to replace the pipeline with a free-form autonomous planner.
CodeAuditor's value is an auditable evidence chain: validated JSON contracts,
checkpointed resume, sandbox-isolated reproduction, retention manifests, and a
disclosure gate. The target is a **deterministic planner + typed workers + shared
blackboard** that preserves every one of those invariants.

## 2. Goals and Non-Goals

### Goals

- Make "what work exists and what runs next" an explicit, inspectable object
  (`Intent`, `WorkItem`) instead of hard-coded calls in the orchestrator.
- Support dynamic fan-out: the planner creates `hunt` intents after `decompose`
  reports AUs, `evaluate` intents after `hunt` reports findings, and so on.
- Support controlled re-planning: a worker report can carry facts and follow-up
  requests, and the planner decides whether to emit more intents.
- Put a shared blackboard behind every worker: files, AUs, findings, vulnerabilities,
  PoCs, disclosures, observations, edges, and planner decisions.
- Keep all existing artifact contracts, validators, checkpoints, sandbox behavior,
  retention, disclosure policy, and trajectory capture unchanged.
- Make the planner's decisions deterministic and auditable; record every emitted
  and suppressed intent.
- Allow a phased migration with a behavior-preserving first step.

### Non-Goals

- Replacing Stage 3-6 agents with a single general-purpose agent.
- Letting the planner read code, design exploits, or write artifacts. Only workers
  produce artifacts, matching SuperAgent's orchestrator/worker separation.
- Unbounded exploration loops. Every run has hard budgets and stop rules.
- Changing the Web UI, existing SQLite history tables/semantics, or disclosure
  semantics in P0. P0 only adds planner-journal tables.
- Adopting ARTEX's live-target tooling (MITM proxy, OAST, browser MCP) as part of
  this design. Those belong to a possible future live-target mode.

## 3. Current Architecture (As-Is)

Control flow:

```
run_audit
  -> _run_audit_stages
       stage 0  run_setup                (pure filesystem)
       stage 1  run_stage1               (single agent: research)
       stage 2  run_stage2               (single agent: triage + AU files)
       stage 3  run_stage3               (one agent per AU, parallel)
       stage 4  run_stage4               (one agent per finding, parallel)
       stage 5  run_stage5               (one agent per selected vulnerability, parallel)
       stage 6  run_stage6               (one agent per reproduced vulnerability, parallel)
```

Shared runtime pieces that the planner must preserve:

| Concern | Current owner | Contract |
| --- | --- | --- |
| Validation + repair | `stage_runtime.repair_until_valid` | validate, then bounded repair agent |
| Checkpoint finalize | `stage_runtime.finalize_checkpoint` | `mark_complete` or `clear` |
| Stage lifecycle | `stage_runtime.stage_span` | trajectory record, `StageStateStore`, `ProgressReporter` |
| Stage keys | `layout.checkpoint_key` | `stage3:AU-1`, `stage5:H-01`, ... |
| Artifact contracts | `contracts.py`, `validation/stageN.py` | required fields, severities, JSON shape |
| Parallelism | `utils.run_parallel_limited` | bounded concurrency, settled results only |
| Failure accounting | `config.task_errors` | any failed sub-task fails the run |
| Resume | `checkpoint.CheckpointManager` | `.markers/` plus output-file fallbacks |
| Persistence | `db.AuditStore` | runs, findings, vulnerabilities, pocs, disclosures, analysis_units |
| Evidence | `retention.py`, `sandbox.py`, `submission_policy.py` | hashes, manifests, isolation, policy gate |
| Trajectory | `orchestrator._start_run_trajectory`, `trajectory.py` | run-level ATIF doc + child docs |

The pipeline is a **static DAG with intra-stage fan-out**. Stage 2 is the only
stage that produces a plan artifact (`triage.json` plus `AU-*.json`), and Stage 4
is the only stage with a semantic dedupe pass (`stage4._semantic_dedupe_pending`).
There is no object that represents "the next unit of work".

## 4. Reference Architectures

### 4.1 ARTEX

ARTEX is an autonomous multi-agent pentester. Its README describes:

```
Operator/API -> Goals Agent (objective & constraints)
             -> Event-Driven Planner (maintains the exploration graph, emits Intents)
             -> Concurrent Workers (1-50, multi-model pool)
             -> Shell / Python / Skills / Browser MCP / OAST / MITM proxy
             -> PostgreSQL Exploration Graph (assets, facts, findings, intelligence, PoCs)
```

The important ideas:

- **Goal object.** A goals agent converts an operator request into an objective and
  constraints.
- **Event-driven planner.** The planner keeps planning as the graph changes; it does
  not emit one fixed plan up front.
- **Intent as the unit of dispatch.** Workers execute intents, not stages.
- **Shared graph as coordination.** Workers write assets, facts, intelligence, and
  PoCs back to the graph; the planner reads the graph to decide what is next.
- **Human steering.** A main conversation agent can pause, resume, or re-steer.

Code anchors: `agent/goals.go`, `agent/planner.go`, `agent/worker.go`,
`agent/mainagent.go`, `agent/coldgraph.go`.

### 4.2 SuperAgent

SuperAgent (the `dsh-superagent-prototype`) is a proactive coding agent with a
strict planner/worker split:

- **Main Session / orchestrator** evaluates triggers, accepts and dispatches tickets,
  routes messages, and replies. Its prompt explicitly forbids technical work:
  "do not read code or logs, assess technical scope, design a solution or
  investigate blockers yourself."
- **Executor Session / worker** owns the technical work in one ticket directory:
  "read context, assess scope, choose an approach and verify results."
- **Deterministic Gate before model judgement.** Authorization is a rule check
  before the model assessment, not a model decision.
- **Ticket / Assignment / Report state machine.** Source -> Trigger -> Thread ->
  Eval -> Decision/Mandate -> Ticket -> Assignment -> Report -> Attention -> Outbox.
- **Human-in-the-loop.** External or irreversible actions wait in an Outbox.

Code anchors: `docs/001-domain.md`, `docs/003-execution.md`,
`prompts/orchestrator.md`, `prompts/worker.md`.

### 4.3 What We Borrow, What We Reject

| Idea | Adopt? | How it maps to CodeAuditor |
| --- | --- | --- |
| Explicit planner separate from workers | Yes | `planner/` package; workers wrap `stages/stageN.py` |
| Planner does not do technical work | Yes | Planner emits intents and decisions only |
| Intent / work item as unit of dispatch | Yes | `Intent` + `WorkItem`; keyed by existing checkpoint keys |
| Shared blackboard / exploration graph | Yes | Filesystem artifacts + new SQLite tables |
| Event-driven re-planning | Yes, bounded | Worker reports can request follow-ups; planner gates them |
| Deterministic gate before model judgement | Yes | `DispatchPolicy` checks scope, severity, budget, authorization |
| Multi-model worker pool | Later | P3; cheap model for triage, strong model for PoC |
| HITL outbox | Later | P3; reuse the existing disclosure "prepare but do not send" boundary |
| Live-target tooling (OAST, MITM) | No | Out of scope; CodeAuditor is an offline audit pipeline |
| Unbounded autonomous exploration | No | Hard budgets and stop rules |

## 5. Target Architecture (To-Be)

### 5.1 Layers

1. **Deterministic runtime (unchanged).** Sandbox, agent runtime, validators,
   checkpoint/resume, retention, disclosure/submission policy, trajectory, SQLite,
   Web.
2. **Blackboard / work graph (new).** A read model over existing artifacts plus new
   `work_items`, `intents`, `planner_decisions`, `observations`, and `work_edges`.
3. **Planner (new).** A deterministic rules engine that reads the blackboard and the
   budget and emits intents. It may use a model for prioritization in later phases,
   but it never does technical work and never writes artifacts.
4. **Scheduler (new).** Executes intents subject to dependencies, concurrency, retries,
   and budgets.
5. **Workers (new adapters, existing logic).** Typed executors that wrap the current
   stage functions and return a structured `WorkerReport`.
6. **Human-in-the-loop (later).** An outbox for external or irreversible actions,
   built on the existing disclosure "prepare, do not send" boundary.

### 5.2 Control Flow

```
Goal/Scope/ThreatModel (Stage 1 artifact)
        |
        v
Blackboard  <-----------------------------+
  ^   |                                   |
  |   v                                   |
Planner --(Intent)--> Scheduler --(dispatch)--> Worker
  ^                                              |
  |                                              v
  +-------- PlannerDecision <---- WorkerReport + Artifacts
```

### 5.3 ASCII Diagram

```
                +--------------------------------+
                | Goal / Scope / Threat Model     |  (Stage 1 output)
                +---------------+----------------+
                                |
                                v
                +--------------------------------+
                |            Planner              |
                |  - reads blackboard + budget    |
                |  - emits intents / re-plans     |
                |  - deterministic gate           |
                |  - writes decisions only        |
                +--------+---------------+--------+
          hunt/evaluate  |               |  reproduce/disclose
                         v               v
              +----------------+  +----------------+
              | Worker: Hunt   |  | Worker: Eval   |  ... typed workers
              | per AU         |  | per finding    |
              +-------+--------+  +-------+--------+
                      | Report + Artifact   |
                      v                     v
              +--------------------------------------+
              |      Blackboard / Work Graph          |
              | files, AUs, findings, vulns, PoCs,    |
              | disclosures, observations, edges,     |
              | intent log, planner decisions         |
              +------------------+-------------------+
                                 v
              +--------------------------------------+
              | Deterministic runtime (unchanged)     |
              | validators, repair, checkpoints,      |
              | sandbox, retention, disclosure gate,  |
              | trajectory, SQLite/Web               |
              +--------------------------------------+
```

## 6. Domain Model

### 6.1 Intent

An `Intent` is a request to do one unit of work. It is produced by the planner and
consumed by the scheduler.

```json
{
  "intent_id": "intent-<run>-<sequence>",
  "run_id": 42,
  "kind": "hunt",
  "stage": 3,
  "subject": {"type": "analysis_unit", "id": "AU-3"},
  "inputs": {
    "au_file_path": "/out/stage2-analysis-units/AU-3.json",
    "auditing_focus_path": "/out/stage1-security-context/auditing-focus.md",
    "vuln_criteria_path": "/out/stage1-security-context/vulnerability-criteria.md"
  },
  "constraints": {
    "max_turns": 200,
    "model": null,
    "sandbox": null,
    "severity_floor": null
  },
  "depends_on": [],
  "priority": 50,
  "idempotency_key": "stage3:AU-3",
  "created_by": "planner:static",
  "created_at": "2026-12-12T10:00:00Z"
}
```

Rules:

- `kind` is a closed enum. P0 uses `setup`, `context`, `decompose`, `hunt`,
  `evaluate`, `dedupe`, `reproduce`, `disclose`. Later phases add `trace_flow`,
  `split_au`, `retest`.
- `subject` names the object the work is about. The subject id is the existing AU,
  finding, or vulnerability id.
- `idempotency_key` is `layout.checkpoint_key(stage, subject_id)` where the stage
  supports it. This is deliberate: the planner reuses the exact key that
  `CheckpointManager` already understands, so resume has one source of truth.
- `constraints` carries the per-intent budget and runtime choices, not global
  configuration.

### 6.2 WorkItem

A `WorkItem` is the durable record of an intent's lifecycle. Intents are immutable;
work items change state.

```json
{
  "work_item_id": "stage3:AU-3",
  "run_id": 42,
  "kind": "hunt",
  "stage": 3,
  "subject_type": "analysis_unit",
  "subject_id": "AU-3",
  "status": "running",
  "attempts": 1,
  "max_attempts": 2,
  "depends_on": ["stage2"],
  "assigned_intent_id": "intent-42-0007",
  "artifacts": ["stage3-findings/AU-3-F-01.json"],
  "last_report": {"status": "progress", "detail": "reading parser.c"},
  "created_at": "2026-12-12T10:00:00Z",
  "updated_at": "2026-12-12T10:04:00Z"
}
```

Status values: `pending`, `running`, `blocked`, `done`, `failed`, `skipped`.

### 6.3 WorkerReport

Workers never mutate the pipeline directly. They return a report; the scheduler and
planner decide what happens next.

```json
{
  "work_item_id": "stage3:AU-3",
  "intent_id": "intent-42-0007",
  "status": "ready",
  "detail": "2 findings written",
  "artifacts": [
    "stage3-findings/AU-3-F-01.json",
    "stage3-findings/AU-3-F-02.json"
  ],
  "facts": [
    {
      "kind": "data_flow",
      "from": "src/net/http.c:read_header",
      "to": "src/core/buf.c:append",
      "note": "length reaches append without an upper bound"
    }
  ],
  "observations": [
    {
      "file": "src/net/http.c",
      "function": "read_header",
      "lines": "118-164",
      "kind": "trust_boundary",
      "conclusion": "header length is attacker-controlled and not clamped"
    }
  ],
  "followups": [
    {"kind": "trace_flow", "reason": "length may reach memcpy in buf.c"}
  ],
  "error": null,
  "usage": {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
}
```

Report status values: `progress`, `waiting`, `ready`, `blocked`, `failed`, `dropped`.

- `ready` means the artifact contract passed validation.
- `blocked` means a human or external condition is needed.
- `failed` means a retryable or terminal worker error; the scheduler applies
  `max_attempts`.
- `dropped` means the worker deliberately produced no artifact (for example a
  false-positive Stage 4 finding).

### 6.4 Observation

Observations are the shared memory that the current AU-isolated pipeline lacks. The
shape follows `plan/observation-memory.md`: file granularity, function-level
sections, conclusions only.

```json
{
  "observation_id": "obs-<run>-<hash>",
  "file": "src/net/http.c",
  "function": "read_header",
  "lines": "118-164",
  "kind": "trust_boundary",
  "conclusion": "header length is attacker-controlled and not clamped",
  "evidence": ["src/net/http.c:118-164"],
  "source_work_item": "stage3:AU-3"
}
```

`kind` is one of `contract`, `trust_boundary`, `data_flow`, `dead_code`,
`already_investigated`.

### 6.5 PlannerDecision

Every planner step is recorded so the run is auditable and replayable.

```json
{
  "decision_id": "decision-42-0031",
  "run_id": 42,
  "trigger": {"work_item_id": "stage2", "report_status": "ready"},
  "rule": "decompose_fanout",
  "emitted_intents": ["intent-42-0004", "intent-42-0005"],
  "suppressed": [
    {"candidate": "trace_flow:src/core/buf.c", "reason": "max_depth=1"}
  ],
  "budget_snapshot": {
    "intents_used": 12,
    "max_intents": 400,
    "depth": 1,
    "max_depth": 3
  },
  "created_at": "2026-12-12T10:02:00Z"
}
```

### 6.6 ID and Idempotency Rules

- `Intent.idempotency_key` equals the existing checkpoint key whenever one exists.
- `WorkItem.work_item_id` equals the same key, so a work item and a checkpoint
  marker cannot disagree.
- `(run_id, work_item_id)` is unique.
- Re-emitting an intent with the same idempotency key is a no-op if the work item is
  `done` or `running`.
- `intent_id` and `decision_id` are per-run monotonic sequence numbers, not random,
  so a replayed run produces the same order modulo timestamps.
- `Observation.observation_id` is a hash of `(run_id, file, function, kind,
  normalised conclusion)`, so duplicate observations collapse.

## 7. Planner Interface

### 7.1 Planner Protocol

```python
class Planner(Protocol):
    def initial_plan(
        self, state: BlackboardView, budget: Budget
    ) -> list[Intent]: ...

    def on_report(
        self,
        report: WorkerReport,
        state: BlackboardView,
        budget: Budget,
    ) -> list[Intent]: ...

    def is_done(self, state: BlackboardView) -> bool: ...
```

The planner is synchronous and deterministic. It reads a `BlackboardView` (a
snapshot) and returns intents. It never calls an agent and never writes artifacts.

### 7.2 Budget

```python
@dataclass(frozen=True)
class Budget:
    max_intents: int
    max_depth: int
    max_parallel: int
    max_agent_calls: int
    max_wall_seconds: int
    max_stage5_vulns: int
    min_stage5_cvss: float
    max_turns_per_worker: int
```

Defaults should be derived from the existing configuration so P0 changes nothing:

- `max_parallel` -> `AuditConfig.max_parallel`
- `max_stage5_vulns` -> `CODE_AUDITOR_MAX_STAGE5_VULNS`
- `min_stage5_cvss` -> `CODE_AUDITOR_MIN_STAGE5_CVSS`
- `max_turns_per_worker` -> the per-stage `max_turns` already passed to `run_agent`

`max_depth` and `max_intents` are new guards for re-planning. In P0 they are unused
because the static plan is a finite DAG.

### 7.3 DispatchPolicy (Deterministic Gate)

Before an intent is dispatched, the scheduler applies a deterministic policy:

1. **Scope gate.** The subject must be inside the configured scope
   (`AuditConfig.scope`, Stage 2 `triage.json` selection).
2. **Authorization gate.** Stage 5/6 must have a registered sandbox/runtime
   (`runtime_capabilities.require_stage56_execution`) and must not exceed the
   configured budget.
3. **Severity gate.** `reproduce` intents use the same rule as
   `orchestrator._select_stage5_vulnerabilities`: Critical/High by default, full
   analysis when enabled, CVSS floor and max-item cap from the environment.
4. **Evidence gate.** `disclose` intents require a Stage 5 report whose reproduction
   status and trigger graph validate (`validation/stage5.validate_stage5_trigger_graph`).
5. **Budget gate.** Reject if `max_intents`, `max_depth`, `max_agent_calls`, or
   `max_wall_seconds` would be exceeded.
6. **Idempotency gate.** Reject if the work item is already `done` or `running`.

This mirrors SuperAgent's deterministic `Gate` and ARTEX's scope guard. The model
never gets to authorize its own work.

### 7.4 StaticPipelinePlanner (P0)

`StaticPipelinePlanner` reproduces the current pipeline exactly. It is a deterministic
state machine, not an LLM:

```
initial_plan        -> [setup, context, decompose]
on_report(stage0)   -> []
on_report(stage1)   -> []
on_report(stage2)   -> [hunt(AU-1), ..., hunt(AU-n)]        # fan-out
on_report(stage3)   -> []                                   # wait for all hunts
on_report(stage4)   -> []                                   # wait for all evaluates
on_report(dedupe)   -> [reproduce(v) for v in selected]
on_report(stage5)   -> [disclose(v) for v in reproduced]
on_report(stage6)   -> []
is_done             -> all work items done, no pending intents
```

The `hunt` fan-out happens after `decompose` reports its AU files, exactly as
`orchestrator` reads `analysis_units` today. The `evaluate` fan-out happens after all
`hunt` work items settle, exactly as `run_stage4` receives `bug_files` today. The
`reproduce` set is filtered by the same severity policy. The `disclose` set is
filtered by the same evidence status checks.

### 7.5 DynamicPlanner (P2)

The dynamic planner adds rules on top of the static plan:

- A `trace_flow` follow-up becomes a `hunt`-like intent scoped to the named files
  and functions, with its own `max_depth` budget.
- A `split_au` follow-up creates smaller `hunt` intents for an AU that is too large
  or too heterogeneous.
- A Stage 4 variant (same root cause, different sink) can become a new `evaluate`
  intent instead of being discarded as a duplicate.
- A Stage 5 failure can become a `reproduce` retry with a different strategy, within
  `max_attempts`.

Every rule is explicit, named in the `PlannerDecision.rule` field, and bounded by
the budget. There is no free-form "planner decides anything" loop.

## 8. Scheduler

The scheduler is a small async loop:

```
while not planner.is_done(state):
    ready = [i for i in pending_intents if deps_done(i)]
    ready = [i for i in ready if dispatch_policy.allow(i, state, budget)]
    for batch in chunks(ready, budget.max_parallel):
        reports = await gather(run_intent(i) for i in batch)
        for report in reports:
            state.record(report)
            pending_intents += planner.on_report(report, state, budget)
    if no progress and no running:
        break  # fail the run with a clear reason
```

Scheduling rules:

- Dependencies are work-item ids (`stage3:AU-1` depends on `stage2`).
- Concurrency is bounded by `Budget.max_parallel`, which defaults to
  `AuditConfig.max_parallel`.
- Cancellation propagates to running workers and marks their work items `skipped`.
- A worker exception is recorded in `config.task_errors`, matching current failure
  semantics.
- The scheduler never starts an intent whose idempotency key is already `done` or
  `running`.

## 9. Blackboard / Store

### 9.1 Storage Boundary

Keep the existing rule: **SQLite owns metadata and state; filesystem owns artifacts.**
Do not move Stage 5/6 reports, PoCs, or disclosure packages into SQLite.

New tables:

```sql
CREATE TABLE IF NOT EXISTS work_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    work_item_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    stage INTEGER NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 2,
    depends_on TEXT NOT NULL DEFAULT '[]',
    assigned_intent_id TEXT,
    artifacts TEXT NOT NULL DEFAULT '[]',
    last_report TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(run_id, work_item_id)
);

CREATE TABLE IF NOT EXISTS intents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    intent_id TEXT NOT NULL,
    work_item_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    dispatched_at REAL,
    UNIQUE(run_id, intent_id)
);

CREATE TABLE IF NOT EXISTS planner_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    decision_id TEXT NOT NULL,
    trigger TEXT NOT NULL,
    rule TEXT NOT NULL,
    emitted TEXT NOT NULL DEFAULT '[]',
    suppressed TEXT NOT NULL DEFAULT '[]',
    budget TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    UNIQUE(run_id, decision_id)
);

CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    observation_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    function_name TEXT,
    lines TEXT,
    kind TEXT NOT NULL,
    conclusion TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '[]',
    source_work_item TEXT,
    created_at REAL NOT NULL,
    UNIQUE(run_id, observation_id)
);

CREATE TABLE IF NOT EXISTS work_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    src_type TEXT NOT NULL,
    src_id TEXT NOT NULL,
    dst_type TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    relation TEXT NOT NULL
);
```

Indexes: `work_items(run_id, status)`, `intents(run_id, status)`,
`observations(run_id, file_path)`, `work_edges(run_id, src_id)`,
`work_edges(run_id, dst_id)`.

### 9.2 Read Model

`BlackboardView` composes:

- the run's `AuditConfig` (scope, threat model, budgets);
- Stage 1 directives (`auditing-focus.md`, `vulnerability-criteria.md`);
- Stage 2 `triage.json` and `AU-*.json`;
- Stage 3 findings (validated JSON);
- Stage 4 vulnerabilities and `_duplicates`;
- Stage 5 PoC reports and reproduction status;
- Stage 6 disclosure packages;
- `work_items`, `intents`, `planner_decisions`, `observations`, `work_edges`.

It exposes typed accessors (`analysis_units()`, `findings_for(au_id)`,
`vulnerabilities()`, `observations_for(file)`, `pending_intents()`) so the planner
does not parse the filesystem directly.

### 9.3 Why Not a Full Graph Database

The current store is SQLite plus files. A graph database would add deployment and
migration cost without changing the planner's decisions. `work_edges` is enough for
the relations that matter (file -> AU, finding -> AU, vulnerability -> finding,
observation -> file/function, intent -> work item). If the graph grows beyond that,
a dedicated store can be revisited later.

## 10. Worker Adapters

### 10.1 Worker Protocol

```python
class Worker(Protocol):
    kind: str

    async def execute(
        self, intent: Intent, ctx: WorkerContext
    ) -> WorkerReport: ...
```

`WorkerContext` carries the `AuditConfig`, `CheckpointManager`, `StageStateStore`,
`ProgressReporter`, trajectory recorder, and sandbox factory. This is the same set
of dependencies the current stage functions receive.

### 10.2 Stage Mapping

| Intent kind | Existing implementation | Artifact contract |
| --- | --- | --- |
| `setup` | `stages/stage0.run_setup` | output directory |
| `context` | `stages/stage1.run_stage1` | `stage1-security-context/` |
| `decompose` | `stages/stage2.run_stage2` | `triage.json`, `AU-*.json` |
| `hunt` | `stages/stage3.run_stage3` (per AU) | `AU-*-F-*.json` |
| `evaluate` | `stages/stage4.run_stage4` (per finding) | `stage4-vulnerabilities/` |
| `dedupe` | `stages/stage4._semantic_dedupe_pending` | `_duplicates/`, `semantic-dedupe.json` |
| `reproduce` | `stages/stage5.run_stage5` (per vuln) | PoC report, trigger graph, retained manifest |
| `disclose` | `stages/stage6.run_stage6` (per vuln) | disclosure package |

### 10.3 Coarse vs Fine-Grained Intents

P0 has two viable granularities. The design recommends starting coarse and moving
fine-grained in P1:

- **Coarse P0 (lowest risk).** One intent per stage (`context`, `decompose`, ..., `disclose`).
  The worker adapter calls the existing `run_stageN`, which keeps its internal
  fan-out. The planner reproduces the DAG at stage granularity. This proves the
  planner/scheduler/blackboard plumbing without touching stage logic.
- **Fine-grained P1.** Split `run_stage3/4/5/6` into per-item workers so the planner
  emits one intent per AU/finding/vulnerability. This enables dynamic scheduling,
  per-item re-planning, and work-graph visibility.

The fine-grained change is mechanical: the loops in
`stages/stage3.run_stage3`, `stage4.run_stage4`, `stage5.run_stage5`, and
`stage6.run_stage6` already call a per-item function
(`_run_unit`, `_run_finding`, ...). Those functions become worker bodies.

## 11. Deterministic Gate and Human-in-the-Loop

- The `DispatchPolicy` is the only authority for starting work. It is deterministic
  and logged in `planner_decisions`.
- Stage 5/6 keep `runtime_capabilities.require_stage56_execution`, sandbox image
  pinning, resource checks, and host-written execution records.
- Stage 6 keeps `submission_policy` and the "prepare, do not send" boundary. In P3,
  an `Outbox` can add explicit human approval for any future send/publish action.
- The planner must never bypass a gate by inventing a new intent kind. New kinds
  require a corresponding policy entry and a test.

## 12. Migration Plan

### P0: Planner abstraction, behavior unchanged

Deliverables:

- `code_auditor/planner/` package with `intent.py`, `work_item.py`, `budget.py`,
  `policy.py`, `planner.py`, `scheduler.py`, `blackboard.py`.
- `StaticPipelinePlanner` at stage granularity.
- Worker adapters wrapping `run_stage0` ... `run_stage6`.
- New SQLite tables plus `AuditStore` methods.
- `CODE_AUDITOR_PLANNER=legacy|static` feature flag (default `legacy` until P0 is
  proven, then `static`).
- `orchestrator.run_audit` chooses the legacy path or the planner path.

Exit criteria and P0 status:

- All existing `pytest` tests pass. Status: 759 passed, 7 skipped, with one
  environment-only failure caused by the missing `openai-codex` dependency; see
  the full-suite evidence above.
- A fixture run produces byte-identical artifacts under both modes. Status:
  pass with fake stage operations. A real-agent parity run is still a useful
  follow-up validation.
- Resume, cancel, and `task_errors` behavior match the legacy path. Status:
  pass via `test_static_mode_resume_reuses_checkpoints_and_journal_rows`,
  `test_static_mode_cancel_skips_work_item_and_fails_stage`, and
  `test_task_errors_are_identical_between_modes`.
- `planner_decisions` contains one deterministic entry per stage transition.
  Status: pass via `test_static_mode_journals_decisions_and_work_items`.

The P0 scheduler is deliberately sequential and coarse-grained. Fine-grained
work, observation writes, and budget enforcement for internal fan-out belong to
P1/P2.

### P1: Shared memory and fine-grained intents

Deliverables:

- Per-AU, per-finding, per-vulnerability intents.
- `observations` and `work_edges` populated by workers.
- `trace_flow` and `split_au` intents with `max_depth` budgets.
- A rendered observation mirror under `observations/` for human reading.

Exit criteria:

- Cross-AU data-flow fixtures produce `trace_flow` intents.
- A large AU can be split without violating `target_au_count`.
- Cost increase is bounded and reported per run.

### P2: Event-driven re-planning

Deliverables:

- `DynamicPlanner` rules for follow-ups, variants, and retries.
- Budget and stop rules (`max_intents`, `max_depth`, `max_wall_seconds`).
- Planner decision replay from `planner_decisions`.

Exit criteria:

- Injected new facts produce new intents, and the run stops cleanly at budget.
- Replaying a run's intents reproduces the same work-item order.

### P3: Multi-model pool and HITL

Deliverables:

- Per-intent model selection (cheap triage model, strong PoC model).
- Outbox for external/irreversible actions.
- Web UI view of the work graph and planner decisions.

Exit criteria:

- Cost and latency are attributable per intent and per model.
- No external action happens without the configured approval boundary.

## 13. P0 Detailed Design

### 13.1 New Package Layout

```
code_auditor/planner/
    __init__.py
    intent.py          # Intent dataclass + schema validation
    work_item.py       # WorkItem, WorkerReport, status enums
    budget.py          # Budget, defaults from AuditConfig/env
    policy.py          # DispatchPolicy, severity gate, evidence gate
    blackboard.py      # RunContext, RunBlackboard, BlackboardView, PlannerJournal
    planner.py         # Planner protocol + StaticPipelinePlanner
    scheduler.py       # async scheduler loop
    adapters.py        # StageWorker adapters for stage0..stage6
```

### 13.2 Feature Flag

```python
context = _prepare_run_context(config, reporter)
planner_mode = resolve_planner_mode()  # CODE_AUDITOR_PLANNER, default "legacy"
if planner_mode == "static":
    await _run_static_pipeline(context)
else:
    await _run_legacy_pipeline(context)
```

The legacy path stays until P0 passes its exit criteria. This is the strangler
pattern: the new path grows beside the old one and replaces it only when proven.

### 13.3 Preserving stage_span, Progress, and Trajectory

The scheduler must reproduce the current lifecycle exactly:

- `setup`/`context`/... each open a `stage_span(config, reporter, state_store, stage, description)`.
- Workers report `items_done`/`items_total` through `StageProgress.update`.
- Failures call `state_store.fail` and `reporter.fail_stage` through `stage_span`.
- The run-level trajectory uses `_start_run_trajectory` / `_finish_run_trajectory`
  unchanged.

The simplest way to guarantee this in P0 is to keep `stage_span` inside the stage
worker adapters, so the lifecycle code is not reimplemented.

### 13.4 Byte-Identical Guarantee

For P0, the planner path must not change:

- prompt text or `load_prompt` substitutions;
- `run_agent` arguments (`cwd`, `max_turns`, `model`, `sandbox`, `log_file`);
- validation and repair behavior;
- artifact paths and filenames;
- checkpoint keys and marker names;
- database writes.

Verification: `test_legacy_and_static_modes_produce_identical_artifacts` runs
both modes with fake stage operations, then compares every artifact byte
(excluding `.stage-state.json`, `.markers/`, and `trajectories/`). This proves
the adapter, planner, scheduler, and journal layers do not alter the stage
output contract. It is not a substitute for a real-agent A/B audit, which
remains a follow-up validation.

## 14. Test Checklist

### Unit tests

- `Intent` rejects unknown `kind`, missing `idempotency_key`, and invalid `stage`.
- `WorkItem` status transitions are enforced; `done` cannot return to `running`.
- `Budget` defaults derive from `AuditConfig` and environment variables.
- `DispatchPolicy` applies scope, severity, evidence, budget, and idempotency gates.
- `StaticPipelinePlanner` emits the expected sequence for a fixture blackboard.
- Re-emitting the same idempotency key is a no-op.

### Contract tests

- `tests/test_contracts.py` passes unchanged; `contracts.py` field lists are still
  the single source of truth.
- Every worker's artifacts still pass `validation/stageN.py`.
- `WorkerReport` schema rejects an artifact outside the expected stage directory.

### Integration tests

- Full pipeline with a fake agent: legacy and static modes produce the same artifacts.
- Resume after each stage: no duplicate agent calls, identical final artifacts.
- Cancel mid-stage: running work items become `skipped`, no orphan processes,
  `task_errors` matches legacy.
- Non-retryable agent error: run fails fast, no retries, clear error.
- Stage 5 severity gate: only Critical/High by default; full analysis reproduces all.
- Stage 6 evidence gate: a missing trigger graph blocks `disclose`.

P0 status: fake-agent parity, resume, cancellation, `task_errors` parity,
journal idempotency, and failed-work-item recording are implemented in
`code_auditor/tests/test_planner.py`. Stage 5 severity selection and Stage 6
evidence checks remain covered by the existing stage tests. Fine-grained
determinism, replay, observation collapse, and scheduler performance tests are
P1/P2 work.

### Determinism tests

- Two runs of the same fixture produce identical `planner_decisions` (ignoring
  timestamps) and identical `work_items` (ignoring timestamps).
- Replaying the intent log reproduces the same work-item order.
- Observation ids collapse duplicates deterministically.

### Performance tests

- Scheduler respects `max_parallel` under a synthetic 100-item workload.
- `max_intents` and `max_wall_seconds` stop a runaway dynamic plan.

## 15. Risks and Mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Non-determinism | Evidence chain is not reproducible | Deterministic static planner in P0; decision log; replayable intents |
| Cost explosion | Unexpected model spend | Hard budgets (`max_intents`, `max_depth`, `max_agent_calls`, `max_wall_seconds`); severity gate |
| Contract drift | DB/Web/disclosure break | Planner never writes artifacts; workers pass existing validators; contract tests |
| Resume complexity | Duplicate work or lost results | Idempotency key = existing checkpoint key; unique `(run_id, work_item_id)` |
| Authorization bypass | Unauthorized testing or disclosure | Deterministic `DispatchPolicy`; sandbox and submission policy unchanged |
| Over-abstraction | More code than value | Coarse P0 first; only add fine-grained intents after P0 proves the plumbing |
| Hidden coupling | Stage functions assume orchestrator context | Worker adapters own `stage_span`; stage functions stay unchanged in P0 |

## 16. Open Questions

1. **P0 granularity.** Resolved: coarse (one intent per stage) is implemented;
   fine-grained per-AU/finding/vulnerability intents are the P1 target.
2. **Observation storage.** Recommend SQLite rows plus a rendered
   `observations/*.md` mirror. Confirm the mirror is required for human review.
3. **Planner model use.** Keep P0/P1 deterministic. Consider a model-assisted
   prioritizer only in P2, behind a flag and with a deterministic fallback.
4. **Web UI.** Work-graph and decision views are P3. Confirm whether the existing
   run detail page should show a minimal intent list earlier.
5. **Graph store.** `work_edges` is sufficient for the planned relations; revisit a
   dedicated store only if the graph grows beyond that.

## Appendix A: JSON Schemas

### A.1 Intent

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["intent_id", "run_id", "kind", "stage", "subject", "idempotency_key"],
  "properties": {
    "intent_id": {"type": "string"},
    "run_id": {"type": "integer"},
    "kind": {
      "enum": ["setup", "context", "decompose", "hunt", "evaluate", "dedupe", "reproduce", "disclose", "trace_flow", "split_au", "retest"]
    },
    "stage": {"type": "integer", "minimum": 0, "maximum": 6},
    "subject": {
      "type": "object",
      "required": ["type", "id"],
      "properties": {
        "type": {"enum": ["run", "analysis_unit", "finding", "vulnerability", "flow", "file"]},
        "id": {"type": "string"}
      }
    },
    "inputs": {"type": "object"},
    "constraints": {"type": "object"},
    "depends_on": {"type": "array", "items": {"type": "string"}},
    "priority": {"type": "integer"},
    "idempotency_key": {"type": "string"},
    "created_by": {"type": "string"},
    "created_at": {"type": "string"}
  }
}
```

### A.2 WorkerReport

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["work_item_id", "intent_id", "status"],
  "properties": {
    "work_item_id": {"type": "string"},
    "intent_id": {"type": "string"},
    "status": {"enum": ["progress", "waiting", "ready", "blocked", "failed", "dropped"]},
    "detail": {"type": "string"},
    "artifacts": {"type": "array", "items": {"type": "string"}},
    "facts": {"type": "array", "items": {"type": "object"}},
    "observations": {"type": "array", "items": {"type": "object"}},
    "followups": {"type": "array", "items": {"type": "object"}},
    "error": {"type": ["string", "null"]},
    "usage": {"type": "object"}
  }
}
```

## Appendix B: Intent Sequences

P0 (implemented, coarse):

```
setup -> context -> decompose -> hunt -> evaluate -> reproduce -> disclose -> done
```

Each stage is one intent. The existing intra-stage fan-out remains inside
`run_stage3` through `run_stage6`.

P1 target (fine-grained):

```
setup
  -> context
    -> decompose
      -> hunt(AU-1) ... hunt(AU-n)          # fan-out after decompose
        -> (all hunts settle)
          -> evaluate(F-*) ... evaluate(F-*) # fan-out after hunts
            -> (all evaluates settle)
              -> dedupe
                -> reproduce(V-*) ...         # severity gate
                  -> (all reproduces settle)
                    -> disclose(V-*) ...      # evidence gate
                      -> done
```

## Appendix C: Mapping From Current Code

| Current code | Planner/worker equivalent |
| --- | --- |
| `orchestrator._run_audit_stages` | `StaticPipelinePlanner` transitions + `Scheduler` |
| `orchestrator._select_stage5_vulnerabilities` | re-export of `planner.policy.select_stage5_vulnerabilities`; used by the `reproduce` adapter |
| `stages/stage3.run_stage3` fan-out | one `hunt` intent per AU (P1) or one stage intent (P0) |
| `stages/stage4.run_stage4` fan-out | one `evaluate` intent per finding (P1) |
| `stage4._semantic_dedupe_pending` | `dedupe` intent |
| `stages/stage5.run_stage5` fan-out | one `reproduce` intent per selected vulnerability |
| `stages/stage6.run_stage6` fan-out | one `disclose` intent per reproduced vulnerability |
| `stage_runtime.stage_span` | kept inside worker adapters |
| `layout.checkpoint_key` | `Intent.idempotency_key` / `WorkItem.work_item_id` |
| `checkpoint.CheckpointManager` | resume source; work-item status mirrors it |
| `config.task_errors` | scheduler failure accounting |
| `db.analysis_units` | blackboard AU source + `seed_analysis_units` reuse |
| `retention.py` / `submission_policy.py` | unchanged deterministic gates |
