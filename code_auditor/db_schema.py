"""SQLite DDL schema and incremental column-migration maps for :mod:`code_auditor.db`."""

from __future__ import annotations

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    output_dir TEXT NOT NULL,
    wiki_path TEXT,
    backend TEXT,
    model TEXT,
    max_parallel INTEGER,
    target_au_count INTEGER,
    full_analysis INTEGER NOT NULL DEFAULT 0,
    log_level TEXT,
    status TEXT NOT NULL,
    run_kind TEXT NOT NULL DEFAULT 'audit',
    error TEXT DEFAULT '',
    started_at REAL,
    ended_at REAL,
    duration_seconds REAL NOT NULL DEFAULT 0,
    active_started_at REAL,
    duration_known INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL,
    findings_count INTEGER DEFAULT 0,
    vulns_count INTEGER DEFAULT 0,
    pocs_reproduced_count INTEGER DEFAULT 0,
    disclosures_count INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL,
    au_id TEXT,
    title TEXT,
    location TEXT,
    vulnerability_class TEXT,
    root_cause TEXT,
    preliminary_severity TEXT,
    raw_json TEXT NOT NULL,
    UNIQUE(run_id, finding_key)
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    vuln_id TEXT NOT NULL,
    severity TEXT,
    cvss_score REAL,
    title TEXT,
    location TEXT,
    trigger TEXT,
    cwe_ids TEXT,
    vulnerability_class TEXT,
    entry_point TEXT,
    sink TEXT,
    propagation_chain TEXT,
    neutralizing_checks TEXT,
    prerequisites TEXT,
    impact TEXT,
    code_snippet TEXT,
    dedupe_key TEXT,
    raw_json TEXT NOT NULL,
    UNIQUE(run_id, vuln_id)
);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_run ON vulnerabilities(run_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_dedupe ON vulnerabilities(dedupe_key);
CREATE TABLE IF NOT EXISTS pocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    vuln_id TEXT NOT NULL,
    status TEXT NOT NULL,
    report_path TEXT,
    trigger_graph_path TEXT,
    asan_report_path TEXT,
    UNIQUE(run_id, vuln_id)
);
CREATE INDEX IF NOT EXISTS idx_pocs_run ON pocs(run_id);
CREATE TABLE IF NOT EXISTS disclosures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    vuln_id TEXT NOT NULL,
    report_path TEXT,
    email_path TEXT,
    zip_path TEXT,
    trigger_graph_path TEXT,
    asan_report_path TEXT,
    UNIQUE(run_id, vuln_id)
);
CREATE INDEX IF NOT EXISTS idx_disclosures_run ON disclosures(run_id);
CREATE TABLE IF NOT EXISTS disclosed_bugs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    title TEXT,
    location TEXT,
    cwe TEXT,
    vulnerability_class TEXT,
    trigger TEXT,
    summary TEXT,
    repo_url TEXT,
    audited_commit TEXT,
    audit_finished_date TEXT,
    model_backend TEXT,
    review_status TEXT,
    artifact_links TEXT NOT NULL DEFAULT '[]',
    deleted_at REAL,
    updated_at REAL,
    UNIQUE(project, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_disclosed_status ON disclosed_bugs(review_status);
CREATE INDEX IF NOT EXISTS idx_disclosed_project ON disclosed_bugs(project);
CREATE TABLE IF NOT EXISTS reproduction_runs (
    job_key TEXT PRIMARY KEY,
    disclosure_id INTEGER REFERENCES disclosed_bugs(id) ON DELETE SET NULL,
    project TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    source_run_id INTEGER,
    source_vuln_id TEXT,
    repo_url TEXT,
    base_commit TEXT,
    target_ref TEXT,
    tested_commit TEXT,
    state TEXT NOT NULL,
    outcome TEXT,
    disposition TEXT,
    evidence_level TEXT,
    summary TEXT,
    source_analysis TEXT,
    disclosure_update TEXT,
    backend TEXT,
    model TEXT,
    sandbox_mode TEXT,
    sandbox_runtime TEXT,
    output_dir TEXT NOT NULL,
    result_path TEXT,
    assessment_path TEXT,
    retest_report_path TEXT,
    draft_path TEXT,
    error TEXT DEFAULT '',
    started_at REAL NOT NULL,
    ended_at REAL,
    applied_at REAL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reproduction_disclosure
    ON reproduction_runs(project, dedupe_key, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_reproduction_state
    ON reproduction_runs(state, started_at DESC);
CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    year INTEGER NOT NULL,
    cvss_score REAL,
    severity TEXT,
    project_url TEXT,
    cve_url TEXT NOT NULL,
    reference_links TEXT NOT NULL DEFAULT '[]',
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cves_project ON cves(project);
CREATE TABLE IF NOT EXISTS cve_links (
    cve_id TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    dedupe_key TEXT NOT NULL,
    PRIMARY KEY(cve_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_cve_links_dedupe ON cve_links(dedupe_key);
CREATE TABLE IF NOT EXISTS analysis_units (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    au_id TEXT NOT NULL,
    description TEXT,
    files TEXT,
    focus TEXT,
    raw_json TEXT NOT NULL,
    target_key TEXT DEFAULT '',
    UNIQUE(run_id, au_id)
);
CREATE INDEX IF NOT EXISTS idx_analysis_units_run ON analysis_units(run_id);
CREATE INDEX IF NOT EXISTS idx_analysis_units_target_key ON analysis_units(target_key);
CREATE TABLE IF NOT EXISTS provider_settings (
    backend TEXT PRIMARY KEY CHECK(backend IN ('claude', 'codex')),
    mode TEXT NOT NULL DEFAULT 'local' CHECK(mode IN ('local', 'custom')),
    base_url TEXT NOT NULL DEFAULT '',
    api_key TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    updated_at REAL
);
CREATE TABLE IF NOT EXISTS intents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    intent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    stage INTEGER NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL DEFAULT 'static',
    created_at REAL NOT NULL,
    UNIQUE(run_id, intent_id)
);
CREATE INDEX IF NOT EXISTS idx_intents_run ON intents(run_id);
CREATE TABLE IF NOT EXISTS work_items (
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
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 2,
    depends_on TEXT NOT NULL DEFAULT '[]',
    assigned_intent_id TEXT,
    last_report TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(run_id, work_item_id)
);
CREATE INDEX IF NOT EXISTS idx_work_items_run ON work_items(run_id);
CREATE TABLE IF NOT EXISTS planner_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    decision_id TEXT NOT NULL,
    intent_ids TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL DEFAULT '',
    trigger TEXT,
    rule TEXT,
    suppressed TEXT NOT NULL DEFAULT '[]',
    budget TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    UNIQUE(run_id, decision_id)
);
CREATE INDEX IF NOT EXISTS idx_planner_decisions_run ON planner_decisions(run_id);
CREATE TABLE IF NOT EXISTS observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    observation_id TEXT NOT NULL,
    intent_id TEXT NOT NULL DEFAULT '',
    subject_type TEXT NOT NULL DEFAULT '',
    subject_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    file_path TEXT NOT NULL DEFAULT '',
    function_name TEXT,
    lines TEXT,
    conclusion TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '[]',
    source_work_item TEXT,
    created_at REAL NOT NULL,
    UNIQUE(run_id, observation_id)
);
CREATE INDEX IF NOT EXISTS idx_observations_run ON observations(run_id);
CREATE TABLE IF NOT EXISTS work_edges (
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    src_type TEXT NOT NULL DEFAULT '',
    src_id TEXT NOT NULL,
    dst_type TEXT NOT NULL DEFAULT '',
    dst_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    PRIMARY KEY(run_id, src_type, src_id, dst_type, dst_id, relation)
);
CREATE TABLE IF NOT EXISTS outbox_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    action_id TEXT NOT NULL,
    work_item_id TEXT,
    action_kind TEXT NOT NULL,
    target TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    reviewer TEXT,
    decision_note TEXT,
    result TEXT,
    error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE(run_id, action_id)
);
CREATE INDEX IF NOT EXISTS idx_outbox_actions_run ON outbox_actions(run_id);
CREATE INDEX IF NOT EXISTS idx_outbox_actions_run_status
    ON outbox_actions(run_id, status);
CREATE TABLE IF NOT EXISTS intent_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    intent_id TEXT NOT NULL,
    work_item_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    stage INTEGER NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    latency_ms REAL NOT NULL DEFAULT 0.0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0.0,
    created_at REAL NOT NULL,
    UNIQUE(run_id, intent_id)
);
CREATE INDEX IF NOT EXISTS idx_intent_metrics_run ON intent_metrics(run_id);
CREATE INDEX IF NOT EXISTS idx_intent_metrics_run_model
    ON intent_metrics(run_id, model);
"""

# Extra run columns added after the initial schema; migrated via
# ALTER TABLE in AuditStore._init_schema for existing databases.
_RUN_EXTRA_COLUMNS = {
    "repo_name": "\"repo_name\" TEXT DEFAULT ''",
    "repo_url": "\"repo_url\" TEXT DEFAULT ''",
    "branch": "\"branch\" TEXT DEFAULT ''",
    "commit": "\"commit\" TEXT DEFAULT ''",
    "dirty": '"dirty" INTEGER DEFAULT 0',
    "submodules": "\"submodules\" TEXT DEFAULT '[]'",
    "target_key": "\"target_key\" TEXT DEFAULT ''",
    "backends_used": "\"backends_used\" TEXT DEFAULT '[]'",
    "models_used": "\"models_used\" TEXT DEFAULT '[]'",
    "usage_stats": "\"usage_stats\" TEXT DEFAULT '{}'",
    "duration_seconds": '"duration_seconds" REAL NOT NULL DEFAULT 0',
    "active_started_at": '"active_started_at" REAL',
    "duration_known": '"duration_known" INTEGER NOT NULL DEFAULT 1',
    "run_kind": "\"run_kind\" TEXT NOT NULL DEFAULT 'audit'",
    "full_analysis": '"full_analysis" INTEGER NOT NULL DEFAULT 0',
    # A terminal maintenance run may carry a non-fatal cleanup note. Keep it
    # separate from ``error`` so the History badge does not report a completed
    # batch as ``done ⚠`` while retaining the diagnostic for the detail view.
    "warning": "\"warning\" TEXT DEFAULT ''",
}

_WORK_ITEMS_EXTRA_COLUMNS = {
    "attempts": '"attempts" INTEGER NOT NULL DEFAULT 0',
    "max_attempts": '"max_attempts" INTEGER NOT NULL DEFAULT 2',
    "depends_on": "\"depends_on\" TEXT NOT NULL DEFAULT '[]'",
    "assigned_intent_id": '"assigned_intent_id" TEXT',
    "last_report": '"last_report" TEXT',
}

_PLANNER_DECISIONS_EXTRA_COLUMNS = {
    "trigger": '"trigger" TEXT',
    "rule": '"rule" TEXT',
    "suppressed": "\"suppressed\" TEXT NOT NULL DEFAULT '[]'",
    "budget": "\"budget\" TEXT NOT NULL DEFAULT '{}'",
}

_OBSERVATIONS_EXTRA_COLUMNS = {
    "file_path": "\"file_path\" TEXT NOT NULL DEFAULT ''",
    "function_name": '"function_name" TEXT',
    "lines": '"lines" TEXT',
    "conclusion": "\"conclusion\" TEXT NOT NULL DEFAULT ''",
    "evidence": "\"evidence\" TEXT NOT NULL DEFAULT '[]'",
    "source_work_item": '"source_work_item" TEXT',
}

_WORK_EDGES_EXTRA_COLUMNS = {
    "src_type": "\"src_type\" TEXT NOT NULL DEFAULT ''",
    "dst_type": "\"dst_type\" TEXT NOT NULL DEFAULT ''",
}

_DISCLOSED_BUGS_V2_SCHEMA = """
CREATE TABLE disclosed_bugs_v2 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    title TEXT,
    location TEXT,
    cwe TEXT,
    vulnerability_class TEXT,
    trigger TEXT,
    summary TEXT,
    repo_url TEXT,
    audited_commit TEXT,
    audit_finished_date TEXT,
    model_backend TEXT,
    review_status TEXT,
    artifact_links TEXT NOT NULL DEFAULT '[]',
    deleted_at REAL,
    updated_at REAL,
    UNIQUE(project, dedupe_key)
)
"""
