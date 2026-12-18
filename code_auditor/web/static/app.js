"use strict";

// ── Stage metadata ─────────────────────────────────────────────────────────
const STAGE_INFO = {
  0: ["Init", "Git clone + output directory setup"],
  1: ["Context", "Security context research"],
  2: ["Decompose", "Decompose codebase into analysis units"],
  3: ["Discover", "Bug discovery per analysis unit"],
  4: ["Evaluate", "Evaluate findings as vulnerabilities"],
  5: ["PoC", "Proof-of-concept reproduction"],
  6: ["Disclose", "Disclosure package preparation"],
};

const STATUS_LABEL = {
  pending: "Pending",
  running: "Running",
  done: "Complete",
  failed: "Failed",
};

// ── DOM handles ─────────────────────────────────────────────────────────────
const $ = (id) => document.getElementById(id);
const form = $("audit-form");
const logPane = $("log-pane");
const jobList = $("job-list");
const jobStatusPanel = $("job-status-panel");
const btnStart = $("btn-start");
const formError = $("form-error");
const stagesTbody = document.querySelector("#stages-table tbody");
const resultsPanel = $("results-panel");
const viewerPanel = $("viewer-panel");
const reproductionForm = $("reproduction-form");
const reproductionLogPane = $("reproduction-log-pane");
const reproductionBtnStart = $("r-btn-start");
const reproductionBtnStop = $("r-btn-stop");
const reproductionFormError = $("r-form-error");
const reproductionResultsPanel = $("reproduction-results-panel");
const reproductionViewerPanel = $("reproduction-viewer-panel");

// Active and recently finished jobs, keyed by job_key ("<run_id>" for audits,
// "repro-…" for reproductions). Populated from /api/jobs at boot and kept
// current by the /api/jobs/events lifecycle stream; busy entries only are
// meaningful for liveness checks.
const activeJobs = new Map();
const durationKnownByRun = new Map();
const inferredMaintenanceJobKeys = new Set();
const historyState = { offset: 0, limit: 25, total: 0 };
let historySearchTimer = null;
let historyServerFiltering = null;
// Run id currently streamed into the run detail page's Stages/Logs panels.
let liveDetailRunId = null;
// Run id currently displayed on the run detail page (live or static).
let detailRunId = null;
let detailEventSource = null;
let processTreeTimer = null;
let processTreeRunId = null;
let processTreePending = false;
let processTreeGeneration = 0;
let processTreeSignature = null;
let selectedProcessPid = null;
// Reproduction job currently attached to the Reproduction view.
let activeReproKey = null;
let reproEventSource = null;
let reproductionCandidates = [];
let pendingReproductionSelection = null;
let agentSettings = null;
let managedResultsDir = "";
let terminalToken = "";
let terminalEnabled = false;
let dashboardSummaryAvailable = false;
let terminalSequence = 0;
const terminalSessions = new Map();
let cveImportCandidates = [];
let disclosureEditingEntry = null;
let cveDialogMode = "import";
let cveEditingId = "";
let cveLoadSequence = 0;
let disclosureEditSequence = 0;
let disclosureCvesReady = false;
const BUSY_JOB_STATES = new Set(["restoring", "running"]);

const disclosureSort = { key: "", direction: "ascending" };
const cveSort = { key: "", direction: "ascending" };
const TRIGGER_GRAPH_ARTIFACT = "Stage 5 Trigger Graph";
const ASAN_REPORT_ARTIFACT = "Stage 5 ASan Report";
const DISCLOSURE_MISSING_REASONS = Object.freeze({
  terminal: "No validated retained Stage 5/6 reproducer is registered.",
  graph: "No validated runtime trigger-graph.json is registered.",
  asan: "No captured ASan report is registered; ASan may not apply or may have produced no report.",
});
const SVG_NS = "http://www.w3.org/2000/svg";
const TRIGGER_GRAPH_ROLES = new Set([
  "trigger",
  "source",
  "propagation",
  "guard",
  "sink",
  "source-and-sink",
]);
let triggerGraphLoadSequence = 0;
let asanReportLoadSequence = 0;
let lastAuditLogAt = 0;
let lastAuditHeartbeatAt = 0;
let lastAgentEventAt = 0;
let auditHeartbeatPending = false;
const activeAgentLogOffsets = new Map();
const completedStageNotifications = new Set();
const MAX_LOG_PANE_CHARS = 200000;
const MAX_LOG_PANE_ENTRIES = 2000;
const LOG_RENDER_INTERVAL_MS = 100;
const AGENT_LOG_FALLBACK_CHARS = 20000;
const PROCESS_TREE_REFRESH_MS = 2000;
const logBuffers = new Map();
const tableCollator = new Intl.Collator(undefined, {
  numeric: true,
  sensitivity: "base",
});

function busyJobs() {
  return [...activeJobs.values()].filter((j) => BUSY_JOB_STATES.has(j.state));
}

function busyJobForRun(runId) {
  const job = activeJobs.get(String(runId));
  return job && BUSY_JOB_STATES.has(job.state) ? job : null;
}

function busyReproductionJob() {
  return busyJobs().find((j) => j.kind === "reproduction") || null;
}

// FastAPI reports validation failures as an object or a list of error objects
// (``{"detail": [...]}``). Rendering that into a template literal yields
// "[object Object]" instead of the reason, so flatten it before display.
function errorDetail(detail) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((item) => (item && (item.msg || item.detail)) || String(item))
      .join("; ");
  }
  if (detail && typeof detail === "object") {
    return detail.msg || detail.detail || JSON.stringify(detail);
  }
  return "";
}

// ── Config form ─────────────────────────────────────────────────────────────
async function loadConfig() {
  try {
    const res = await fetch("/api/config", {
      credentials: "same-origin",
      cache: "no-store",
    });
    const cfg = await res.json();
    if (!res.ok) {
      throw new Error(cfg.detail || `Config request failed (${res.status})`);
    }
    const d = cfg.defaults || {};
    managedResultsDir = cfg.results_dir || "";
    terminalToken = cfg.terminal_token || "";
    terminalEnabled = cfg.terminal_enabled === true && terminalToken !== "";
    dashboardSummaryAvailable = cfg.capabilities?.dashboard_summary === true;
    if (managedResultsDir) {
      $("import-output-dir").placeholder =
        `${managedResultsDir}/project/audit-output-commit`;
    }
    if (d.max_parallel) $("f-max-parallel").value = d.max_parallel;
    $("f-config-path").textContent =
      cfg.config_path || "~/.code_auditor/settings.json";
  } catch (e) {
    formError.textContent = `Failed to load config: ${e}`;
    reproductionFormError.textContent = `Failed to load config: ${e}`;
  }
}

async function refreshTerminalToken() {
  const res = await fetch("/api/config", {
    credentials: "same-origin",
    cache: "no-store",
  });
  let cfg = {};
  try {
    cfg = await res.json();
  } catch (_) {
    // The status below remains useful when a proxy returns a non-JSON error.
  }
  if (!res.ok) {
    throw new Error(cfg.detail || `Config request failed (${res.status})`);
  }
  const refreshedToken = cfg.terminal_token || "";
  if (cfg.terminal_enabled !== true || !refreshedToken) {
    terminalEnabled = false;
    terminalToken = "";
    throw new Error("The server did not enable PoC terminals for this session.");
  }
  terminalEnabled = true;
  terminalToken = refreshedToken;
  return refreshedToken;
}

function agentBackendLabel(backend) {
  return backend === "codex" ? "Codex SDK" : "Claude Agent SDK";
}

function sandboxKindLabel(settings) {
  const mode = settings?.sandbox_mode || "docker-networked";
  if (mode === "local-worktree") return "Local worktree · no sandbox";
  const runtime =
    (settings?.sandbox_runtime || "docker-default") === "runsc"
      ? "gVisor"
      : "Docker";
  return mode === "docker-isolated"
    ? `${runtime} · offline`
    : `${runtime} · networked`;
}

function formatBytes(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value < 0) return "unknown";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let scaled = value;
  let unit = 0;
  while (scaled >= 1024 && unit < units.length - 1) {
    scaled /= 1024;
    unit += 1;
  }
  return `${scaled.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function updateAgentSettingsSummary() {
  if (!agentSettings) return;
  const backend = agentSettings.backend || "claude";
  const provider = (agentSettings.providers || {})[backend] || {};
  const providerSummary = provider.mode === "custom"
    ? `${agentBackendLabel(backend)} · ${provider.model || "custom provider"}`
    : `${agentBackendLabel(backend)} · local CLI configuration`;
  const summary = `${providerSummary} · ${sandboxKindLabel(agentSettings)}`;
  $("agent-settings-summary").textContent = summary;
  $("f-agent-summary").textContent = summary;
  renderDashboardRuntime();
}

async function loadAgentSettings() {
  const res = await fetch("/api/settings", { cache: "no-store" });
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  agentSettings = data;
  updateAgentSettingsSummary();
  renderSecretKeyRow();
  return data;
}

// ── Provider encryption key backup ──────────────────────────────────────────
const secretKeyDialog = $("secret-key-dialog");

function renderSecretKeyRow() {
  const info = (agentSettings && agentSettings.secret_key) || {};
  $("s-secret-key-row").hidden = !info.file_available;
}

async function acknowledgeSecretKeyBackup() {
  const res = await fetch("/api/settings/secret-key/backup-ack", {
    method: "POST",
  });
  if (res.ok) {
    const data = await res.json();
    if (agentSettings) agentSettings.secret_key = data.secret_key;
    renderSecretKeyRow();
  }
  return res.ok;
}

async function downloadSecretKeyFile() {
  const errorBox = $("secret-key-error");
  errorBox.textContent = "";
  try {
    const res = await fetch("/api/settings/secret-key", { cache: "no-store" });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.detail || `HTTP ${res.status}`);
    }
    const text = await res.text();
    const blob = new Blob([text], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "code-auditor-secret-key.key";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    // Downloading the file is the backup action; stop prompting for this key.
    await acknowledgeSecretKeyBackup();
    secretKeyDialog.close();
  } catch (error) {
    errorBox.textContent = `Could not download the key: ${error.message || error}`;
  }
}

function maybePromptSecretKeyBackup(info) {
  if (!info || !info.prompt_required) return;
  $("secret-key-path").textContent =
    "The key file stays on the server; keep your downloaded copy somewhere safe.";
  $("secret-key-error").textContent = "";
  if (!secretKeyDialog.open) secretKeyDialog.showModal();
}

$("btn-secret-key-download").addEventListener("click", downloadSecretKeyFile);
$("btn-download-secret-key").addEventListener("click", downloadSecretKeyFile);
$("btn-secret-key-ack").addEventListener("click", async () => {
  await acknowledgeSecretKeyBackup();
  secretKeyDialog.close();
});
$("btn-secret-key-later").addEventListener("click", () => secretKeyDialog.close());

function renderAgentSettingsForm() {
  if (!agentSettings) return;
  const backend = $("s-backend").value;
  const provider = (agentSettings.providers || {})[backend] || {
    mode: "local",
    base_url: "",
    model: "",
    api_key_configured: false,
  };
  $("s-mode").value = provider.mode || "local";
  $("s-base-url").value = provider.base_url || "";
  $("s-model").value = provider.model || "";
  $("s-api-key").value = "";
  $("s-clear-key").checked = false;
  $("s-clear-key-label").hidden = !provider.api_key_configured;
  $("s-api-key").placeholder = provider.api_key_configured
    ? "Stored key (leave blank to keep)"
    : "Enter API key";
  const storedMode = agentSettings.sandbox_mode || "docker-networked";
  const kind = sandboxKindFromSettings(agentSettings);
  $("s-sandbox-network").value =
    storedMode === "docker-isolated" ? "isolated" : "networked";
  for (const input of document.querySelectorAll('input[name="sandbox-kind"]')) {
    input.checked = input.value === kind;
  }
  updateSandboxNetworkAvailability();
  updateAgentSettingsMode();
  void loadSandboxCapability(backend);
}

// The persisted settings keep two orthogonal fields (sandbox_mode for
// networked/isolated/local-worktree and sandbox_runtime for docker-default/
// runsc). The dialog presents the single sandbox choice a reader reasons about
// and derives both fields from it.
function sandboxKindFromSettings(settings) {
  const mode = settings?.sandbox_mode || "docker-networked";
  if (mode === "local-worktree") return "local-worktree";
  return settings?.sandbox_runtime || "docker-default";
}

function selectedSandboxKind() {
  const checked = document.querySelector('input[name="sandbox-kind"]:checked');
  return checked ? checked.value : "docker-default";
}

function sandboxRuntimeForKind(kind) {
  if (kind === "local-worktree") {
    return agentSettings?.sandbox_runtime || "docker-default";
  }
  return kind;
}

// One sandbox choice maps onto the two persisted settings fields. The local
// worktree sends no runtime so the remembered container runtime survives a
// round trip through that mode.
function sandboxSubmissionFields(kind, network) {
  if (kind === "local-worktree") {
    return { sandbox_mode: "local-worktree" };
  }
  return {
    sandbox_mode: network === "isolated" ? "docker-isolated" : "docker-networked",
    sandbox_runtime: sandboxRuntimeForKind(kind),
  };
}

// Container networking only means something for the Docker and gVisor
// sandboxes; the local worktree has no container network to configure.
function updateSandboxNetworkAvailability() {
  const container = selectedSandboxKind() !== "local-worktree";
  $("s-sandbox-network-label").hidden = !container;
  $("s-sandbox-network").disabled = !container;
}

let sandboxCapabilityRequest = 0;

// Only the sandbox kind that was just probed is marked unavailable. gVisor can
// be missing while the Docker default still works (and vice versa), so
// blanket-disabling every container option would hide a usable sandbox.
function setSandboxKindAvailable(kind, available) {
  const input = document.querySelector(
    `input[name="sandbox-kind"][value="${kind}"]`
  );
  if (!input) return;
  input.disabled = !available;
  input
    .closest("[data-sandbox-kind]")
    ?.classList.toggle("is-unavailable", !available);
}

async function loadSandboxCapability(backend) {
  const request = ++sandboxCapabilityRequest;
  const kind = selectedSandboxKind();
  const runtime = sandboxRuntimeForKind(kind);
  setSandboxKindAvailable(kind, true);
  $("s-sandbox-status").dataset.state = "checking";
  $("s-sandbox-status").textContent = kind === "local-worktree"
    ? "Checking host worktree support on this server…"
    : "Checking Docker, image, scratch disk, and Agent runtime on this server…";
  try {
    const res = await fetch(
      `/api/sandbox/capability?backend=${encodeURIComponent(backend)}&runtime=${encodeURIComponent(runtime)}`,
      { cache: "no-store" }
    );
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(errorDetail(data.detail, `HTTP ${res.status}`));
    if (request !== sandboxCapabilityRequest) return;
    const runtimes = data.runtimes || {};
    for (const runtimeName of ["docker-default", "runc", "runsc"]) {
      setSandboxKindAvailable(
        runtimeName,
        runtimes[runtimeName]?.available === true
      );
    }
    setSandboxKindAvailable(
      "local-worktree",
      data.local_worktree?.available === true
    );
    const capability = kind === "local-worktree"
      ? (data.local_worktree || {})
      : (runtimes[kind] || {});
    if (!capability.available && data.local_worktree?.available === true) {
      const localInput = document.querySelector(
        'input[name="sandbox-kind"][value="local-worktree"]'
      );
      if (localInput) localInput.checked = true;
      updateSandboxNetworkAvailability();
    }
    $("s-sandbox-status").dataset.state = capability.available ? "ready" : "unavailable";
    $("s-sandbox-status").textContent = capability.available
      ? `${capability.reason}${kind === "local-worktree" ? "" : ` Free scratch space: ${formatBytes(capability.free_bytes || 0)}.`}`
      : `Sandbox unavailable: ${capability.reason || "environment check failed"}`;
  } catch (error) {
    if (request !== sandboxCapabilityRequest) return;
    setSandboxKindAvailable(kind, false);
    $("s-sandbox-status").dataset.state = "unavailable";
    $("s-sandbox-status").textContent =
      `Sandbox check failed: ${error.message || error}`;
  }
}

function updateAgentSettingsMode() {
  const local = $("s-mode").value === "local";
  const backend = $("s-backend").value;
  const provider = ((agentSettings || {}).providers || {})[backend] || {};
  $("s-custom-fields").hidden = local;
  $("s-local-hint").hidden = !local;
  $("s-local-hint").textContent = backend === "codex"
    ? "Uses the local Codex CLI login and ~/.codex/config.toml through the Codex app-server."
    : "Uses the local Claude Code login and settings through the Claude Agent SDK.";
  $("s-base-url").required = !local;
  $("s-model").required = !local;
  $("s-api-key").required =
    !local && (!provider.api_key_configured || $("s-clear-key").checked);
}

const settingsDialog = $("settings-dialog");
$("btn-settings").addEventListener("click", async () => {
  $("settings-error").textContent = "";
  try {
    await loadAgentSettings();
    $("s-backend").value = agentSettings.backend || "claude";
    renderAgentSettingsForm();
    settingsDialog.showModal();
  } catch (error) {
    $("agent-settings-summary").textContent = `Settings unavailable: ${error}`;
  }
});
$("btn-settings-cancel").addEventListener("click", () => settingsDialog.close());
$("s-backend").addEventListener("change", renderAgentSettingsForm);
$("s-mode").addEventListener("change", updateAgentSettingsMode);
for (const input of document.querySelectorAll('input[name="sandbox-kind"]')) {
  input.addEventListener("change", () => {
    updateSandboxNetworkAvailability();
    void loadSandboxCapability($("s-backend").value);
  });
}
$("s-clear-key").addEventListener("change", updateAgentSettingsMode);

$("settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const errorBox = $("settings-error");
  const saveButton = $("btn-settings-save");
  errorBox.textContent = "";
  const body = {
    backend: $("s-backend").value,
    mode: $("s-mode").value,
    base_url: $("s-base-url").value.trim(),
    model: $("s-model").value.trim(),
    clear_api_key: $("s-clear-key").checked,
  };
  const sandboxKind = document.querySelector('input[name="sandbox-kind"]:checked');
  if (!sandboxKind || sandboxKind.disabled) {
    errorBox.textContent = "Select an available Stage 5/6 sandbox.";
    return;
  }
  Object.assign(
    body,
    sandboxSubmissionFields(sandboxKind.value, $("s-sandbox-network").value)
  );
  const apiKey = $("s-api-key").value;
  if (apiKey) body.api_key = apiKey;
  saveButton.disabled = true;
  try {
    const res = await fetch("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(errorDetail(data.detail) || `HTTP ${res.status}`);
    }
    agentSettings = data;
    updateAgentSettingsSummary();
    renderSecretKeyRow();
    const updatedJobs = Number(data.active_jobs_updated || 0);
    if (updatedJobs > 0) {
      $("agent-settings-summary").textContent +=
        ` · ${updatedJobs} active job${updatedJobs === 1 ? "" : "s"} updated`;
      window.setTimeout(() => {
        if (agentSettings === data) updateAgentSettingsSummary();
      }, 5000);
    }
    settingsDialog.close();
    // A newly created key file must be backed up before it is relied upon.
    if (data.secret_key_created) {
      maybePromptSecretKeyBackup(data.secret_key);
    }
  } catch (error) {
    errorBox.textContent = `Failed to save settings: ${error.message || error}`;
  } finally {
    saveButton.disabled = false;
  }
});

// ── Dashboard ──────────────────────────────────────────────────────────────
let dashboardLoadSequence = 0;

function dashboardAgentLabel() {
  if (!agentSettings) return "Unavailable";
  const backend = agentSettings.backend || "claude";
  const provider = (agentSettings.providers || {})[backend] || {};
  if (provider.mode === "custom") {
    return `${agentBackendLabel(backend)} · ${provider.model || "custom provider"}`;
  }
  return `${agentBackendLabel(backend)} · local CLI`;
}

function renderDashboardRuntime() {
  $("dashboard-agent").textContent = dashboardAgentLabel();
  $("dashboard-sandbox").textContent = sandboxKindLabel(agentSettings);
}

function dashboardStatusLabel(status) {
  return {
    done: "Complete",
    running: "Running",
    failed: "Failed",
    cancelled: "Cancelled",
    imported: "Imported",
    superseded: "Superseded",
    unreviewed: "Unreviewed",
    reported: "Reported",
    confirmed: "Confirmed",
    rejected: "Rejected",
    duplicated: "Duplicated",
    triage: "Triage",
    bug: "Bug",
    slop: "Slop",
  }[status] || status;
}

function renderDashboardStatusList(containerId, counts, preferredOrder) {
  const container = $(containerId);
  const keys = [
    ...preferredOrder,
    ...Object.keys(counts || {}).filter((key) => !preferredOrder.includes(key)),
  ];
  const visible = keys.filter((key) => Number(counts?.[key] || 0) > 0);
  const total = visible.reduce((sum, key) => sum + Number(counts[key] || 0), 0);
  if (!visible.length) {
    container.innerHTML = `<p class="dim">No records available yet.</p>`;
    return;
  }
  container.innerHTML = visible
    .map((status) => {
      const count = Number(counts[status] || 0);
      const width = Math.max(2, (count / total) * 100);
      return (
        `<div class="dashboard-status-row" data-status="${escapeHtml(status)}">` +
        `<span class="dashboard-status-label">${escapeHtml(dashboardStatusLabel(status))}</span>` +
        `<span class="dashboard-status-track" aria-hidden="true">` +
        `<span class="dashboard-status-fill" style="width:${width.toFixed(1)}%"></span></span>` +
        `<strong class="dashboard-status-count">${escapeHtml(count)}</strong></div>`
      );
    })
    .join("");
}

function renderDashboardRecentRuns(runs) {
  const container = $("dashboard-recent-runs");
  if (!runs.length) {
    container.innerHTML = `<p class="dim">No audit runs recorded yet.</p>`;
    return;
  }
  container.innerHTML = runs
    .map((run) => {
      const commit = run.commit ? String(run.commit).slice(0, 7) : "no commit";
      const reproduced = Number(run.reproduced_vulns_count || 0);
      return (
        `<a class="dashboard-recent-run" href="#/run/${escapeHtml(run.id)}">` +
        `<span class="dashboard-run-identity">` +
        `<span class="dashboard-run-name">${escapeHtml(repoDisplay(run))}</span>` +
        `<span class="dashboard-run-meta">${escapeHtml(runKindLabel(run))} #${escapeHtml(run.id)} · ${escapeHtml(commit)}</span>` +
        `</span>` +
        `<span class="badge badge-${escapeHtml(run.status)}">${escapeHtml(run.status)}</span>` +
        `<span class="dashboard-run-result"><strong>${escapeHtml(reproduced)}</strong> reproduced</span>` +
        `<span class="dashboard-run-time">${escapeHtml(fmtTime(run.started_at || run.created_at))}</span>` +
        `</a>`
      );
    })
    .join("");
}

function updateDashboardActiveJobs(jobs = busyJobs()) {
  const active = jobs.filter((job) => BUSY_JOB_STATES.has(job.state));
  $("dashboard-active").textContent = String(active.length);
  const audits = active.filter((job) => (job.kind || "audit") === "audit").length;
  const reproductions = active.filter((job) => job.kind === "reproduction").length;
  const maintenance = active.filter((job) => job.kind === "maintenance").length;
  const parts = [];
  if (audits) parts.push(`${audits} audit${audits === 1 ? "" : "s"}`);
  if (reproductions) {
    parts.push(`${reproductions} reproduction${reproductions === 1 ? "" : "s"}`);
  }
  if (maintenance) parts.push(`${maintenance} maintenance`);
  $("dashboard-active-detail").textContent = active.length
    ? parts.join(" · ")
    : "No jobs running";
}

async function loadDashboardCompatibilityData() {
  const paths = [
    "/api/history?limit=500",
    "/api/jobs",
    "/api/disclosures",
    "/api/cves",
    "/api/disclosures/trash",
    "/api/repos",
  ];
  const responses = await Promise.all(
    paths.map((path) => fetch(path, { cache: "no-store" }))
  );
  const failed = responses.find((response) => !response.ok);
  if (failed) throw new Error(`HTTP ${failed.status}`);
  const [history, jobs, disclosures, cves, trash, repositories] =
    await Promise.all(responses.map((response) => response.json()));
  const runCounts = {};
  let reproduced = 0;
  for (const run of history.runs || []) {
    const status = run.status || "unknown";
    runCounts[status] = Number(runCounts[status] || 0) + 1;
    reproduced += Number(run.reproduced_vulns_count || 0);
  }
  const disclosureCounts = disclosures.counts || {};
  return {
    runs: {
      total: history.total || 0,
      counts: runCounts,
      reproduced,
    },
    recent_runs: (history.runs || []).slice(0, 6),
    jobs: jobs.jobs || [],
    disclosures: {
      total: Object.values(disclosureCounts).reduce(
        (sum, count) => sum + Number(count || 0),
        0
      ),
      counts: disclosureCounts,
    },
    cves: { total: cves.total || 0 },
    trash: { total: trash.total || 0 },
    repositories: { total: (repositories.repos || []).length },
  };
}

async function fetchDashboardData() {
  if (!dashboardSummaryAvailable) return loadDashboardCompatibilityData();
  const res = await fetch("/api/dashboard", { cache: "no-store" });
  if (res.ok) return res.json();
  if (res.status === 404) return loadDashboardCompatibilityData();
  const error = await res.json().catch(() => ({}));
  throw new Error(error.detail || `HTTP ${res.status}`);
}

async function loadDashboard() {
  const sequence = ++dashboardLoadSequence;
  $("dashboard-error").textContent = "";
  try {
    const data = await fetchDashboardData();
    if (sequence !== dashboardLoadSequence) return;

    const runs = data.runs || {};
    const runCounts = runs.counts || {};
    const disclosures = data.disclosures || {};
    const disclosureCounts = disclosures.counts || {};
    $("dashboard-audits").textContent = String(runs.total || 0);
    const attention = Number(runCounts.failed || 0) + Number(runCounts.cancelled || 0);
    $("dashboard-audits-detail").textContent =
      `${Number(runCounts.done || 0)} complete · ${attention} need attention`;
    $("dashboard-reproduced").textContent = String(runs.reproduced || 0);
    $("dashboard-disclosures").textContent = String(disclosures.total || 0);
    $("dashboard-disclosures-detail").textContent =
      `${Number(disclosureCounts.reported || 0)} reported · ` +
      `${Number(disclosureCounts.confirmed || 0)} confirmed`;
    $("dashboard-cves").textContent = String(data.cves?.total || 0);
    $("dashboard-repositories").textContent = String(data.repositories?.total || 0);
    $("dashboard-trash").textContent = String(data.trash?.total || 0);
    updateDashboardActiveJobs(data.jobs || []);
    renderDashboardRecentRuns(data.recent_runs || []);
    renderDashboardStatusList(
      "dashboard-run-health",
      runCounts,
      ["done", "running", "failed", "cancelled", "imported"]
    );
    renderDashboardStatusList(
      "dashboard-disclosure-status",
      disclosureCounts,
      ["unreviewed", "triage", "reported", "confirmed", "bug", "duplicated", "rejected", "slop"]
    );
    renderDashboardRuntime();
    $("dashboard-updated").textContent =
      `Updated ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
  } catch (error) {
    if (sequence !== dashboardLoadSequence) return;
    $("dashboard-updated").textContent = "Dashboard unavailable";
    $("dashboard-error").textContent = `Failed to load dashboard: ${error.message || error}`;
    $("dashboard-recent-runs").innerHTML = `<p class="dim">Recent runs unavailable.</p>`;
  }
}

$("dashboard-new-audit").addEventListener("click", () => $("btn-new-audit").click());
$("dashboard-settings").addEventListener("click", () => $("btn-settings").click());

// ── Cloned repositories ─────────────────────────────────────────────────────
async function loadRepos() {
  const select = $("f-repo-select");
  try {
    const res = await fetch("/api/repos");
    const data = await res.json();
    select.innerHTML = `<option value="">— select a repository —</option>`;
    for (const repo of data.repos || []) {
      const opt = document.createElement("option");
      opt.value = repo.name;
      opt.textContent = repo.name;
      select.appendChild(opt);
    }
    const local = document.createElement("option");
    local.value = "__local__";
    local.textContent = "Choose a local code folder…";
    select.appendChild(local);
    const clone = document.createElement("option");
    clone.value = "__clone__";
    clone.textContent = "Clone a new repository URL…";
    select.appendChild(clone);
  } catch {
    // repo list unavailable; the select simply stays empty
  }
}

let localDirectoryToken = "";

async function loadWikis() {
  const select = $("f-wiki-select");
  try {
    const res = await fetch("/api/wikis");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    select.innerHTML = `<option value="">— none —</option>`;
    for (const wiki of data.wikis || []) {
      const opt = document.createElement("option");
      opt.value = wiki.name;
      opt.textContent = wiki.name;
      select.appendChild(opt);
    }
  } catch {
    select.innerHTML = `<option value="">— none —</option>`;
  }
}

async function updateRepositoryChoice() {
  const repository = $("f-repo-select").value;
  const cloning = repository === "__clone__";
  const choosingLocal = repository === "__local__";
  const gitUrlInput = $("f-git-url");
  gitUrlInput.disabled = !cloning;
  gitUrlInput.required = cloning;
  if (!cloning) gitUrlInput.value = "";
  $("f-local-directory-label").hidden = !choosingLocal;
  if (!choosingLocal) {
    localDirectoryToken = "";
    $("f-local-directory-path").value = "";
  }
  if (!repository || cloning || choosingLocal) {
    $("repo-runs").hidden = true;
    return;
  }
  await loadRepoRuns(repository);
}

$("f-repo-select").addEventListener("change", updateRepositoryChoice);

$("btn-choose-local-directory").addEventListener("click", async () => {
  const button = $("btn-choose-local-directory");
  const originalLabel = button.textContent;
  formError.textContent = "";
  button.disabled = true;
  button.textContent = "Choosing…";
  try {
    const res = await fetch("/api/local-directories/select", {
      method: "POST",
      headers: { "X-CodeAuditor-Token": terminalToken },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      formError.textContent = data.detail || `Folder picker failed (HTTP ${res.status})`;
      return;
    }
    if (data.cancelled) return;
    localDirectoryToken = data.token || "";
    $("f-local-directory-path").value = data.path || "";
  } catch (error) {
    formError.textContent = `Folder picker failed: ${error}`;
  } finally {
    button.disabled = false;
    button.textContent = originalLabel;
  }
});

// ── New Audit dialog ────────────────────────────────────────────────────────
const newAuditDialog = $("new-audit-dialog");
$("btn-new-audit").addEventListener("click", async () => {
  formError.textContent = "";
  await Promise.all([loadRepos(), loadWikis()]);
  updateRepositoryChoice();
  newAuditDialog.showModal();
});
$("btn-new-audit-cancel").addEventListener("click", () => newAuditDialog.close());

let repoRunsRequestSeq = 0;

async function loadRepoRuns(repository) {
  const box = $("repo-runs");
  const requestId = ++repoRunsRequestSeq;
  try {
    const res = await fetch(
      `/api/history?limit=5&repository=${encodeURIComponent(repository)}`
    );
    const data = await res.json();
    if (requestId !== repoRunsRequestSeq) return;
    const runs = data.runs || [];
    if (runs.length === 0) {
      box.innerHTML = `<span class="dim">No previous audits recorded for this repository.</span>`;
      box.hidden = false;
      return;
    }
    const items = runs
      .map(
        (r) =>
          `<li><a href="#/run/${escapeHtml(r.id)}">Run #${escapeHtml(r.id)}</a> ` +
          `<span class="badge badge-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span> ` +
          `${escapeHtml(fmtTime(r.started_at || r.created_at))} — ` +
          `${escapeHtml(r.reproduced_vulns_count)} reproduced vulnerabilities</li>`
      )
      .join("");
    box.innerHTML = `<h3>Previous audits of this repository</h3><ul>${items}</ul>`;
    box.hidden = false;
  } catch {
    box.hidden = true;
  }
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  formError.textContent = "";
  const body = {};
  const repository = $("f-repo-select").value;
  const gitUrl = $("f-git-url").value.trim();
  if (!repository) {
    formError.textContent = "Select a managed repository, local folder, or remote Git URL.";
    return;
  }
  if (repository === "__clone__") {
    if (!gitUrl || gitUrl.length > 2048) {
      formError.textContent = "Provide a valid HTTPS or SSH Git repository URL.";
      return;
    }
    body.git_url = gitUrl;
  } else if (repository === "__local__") {
    if (!localDirectoryToken) {
      formError.textContent = "Choose a local code folder first.";
      return;
    }
    body.local_directory = localDirectoryToken;
  } else {
    body.repository = repository;
  }
  const maxParallel = Number($("f-max-parallel").value);
  if (!Number.isInteger(maxParallel) || maxParallel < 1 || maxParallel > 16) {
    formError.textContent = "Max parallel agents must be an integer from 1 to 16.";
    return;
  }
  body.max_parallel = maxParallel;
  body.full_analysis = $("f-full-analysis").checked;
  const wiki = $("f-wiki-select").value;
  if (wiki) body.wiki = wiki;

  const startButtonLabel = btnStart.textContent;
  btnStart.disabled = true;
  btnStart.textContent = "Starting…";
  try {
    const res = await fetch("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      formError.textContent = err.detail || `Start failed (HTTP ${res.status})`;
      return;
    }
    const data = await res.json();
    applyJobStatus(data);
    newAuditDialog.close();
    // The new run is tracked in History; open its detail page (which shows
    // Stages, Logs, and Results live) when the row already exists.
    location.hash = data.run_id ? `#/run/${data.run_id}` : "#/history";
  } catch (err) {
    formError.textContent = `Start failed: ${err}`;
  } finally {
    btnStart.disabled = false;
    btnStart.textContent = startButtonLabel;
  }
});

// ── Standalone reproduction ────────────────────────────────────────────────
async function loadReproductionCandidates() {
  const currentTarget = $("r-target-select").value;
  const currentBug = $("r-bug-select").value;
  try {
    const res = await fetch("/api/reproduction/candidates");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    reproductionCandidates = data.candidates || [];
    populateReproductionTargets(currentTarget, currentBug);
    if (pendingReproductionSelection) {
      const index = reproductionCandidates.findIndex(
        (candidate) =>
          candidate.project === pendingReproductionSelection.project &&
          candidate.dedupe_key === pendingReproductionSelection.dedupeKey
      );
      if (index >= 0) {
        $("r-target-select").value = reproductionTargetKey(reproductionCandidates[index]);
        populateReproductionBugs(String(index));
      }
      pendingReproductionSelection = null;
    }
  } catch (e) {
    reproductionCandidates = [];
    $("r-target-select").innerHTML =
      `<option value="">— targets unavailable —</option>`;
    $("r-bug-select").innerHTML =
      `<option value="">— candidates unavailable —</option>`;
    $("r-target-select").disabled = true;
    $("r-bug-select").disabled = true;
    $("r-bug-count").textContent = "Could not load candidates.";
    reproductionFormError.textContent = `Failed to load candidates: ${e}`;
    renderReproductionCandidate();
  }
}

async function loadReproductionHistory() {
  const tbody = document.querySelector("#reproduction-history-table tbody");
  tbody.innerHTML = `<tr><td colspan="7" class="dim">Loading…</td></tr>`;
  try {
    const res = await fetch("/api/reproduction/history");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const entries = data.entries || [];
    tbody.innerHTML = "";
    for (const entry of entries) {
      const tr = document.createElement("tr");
      const action = document.createElement("button");
      action.type = "button";
      action.className = "btn btn-compact";
      action.textContent = "View";
      action.addEventListener("click", () => {
        disconnectReproEvents();
        activeReproKey = entry.job_key;
        reproductionBtnStop.disabled = true;
        $("r-btn-download-agent-log").href =
          `/api/reproduction/${entry.job_key}/agent-log?download=true`;
        loadReproductionResults();
      });
      tr.innerHTML =
        `<td>${escapeHtml(fmtTime(entry.started_at))}</td>` +
        `<td>${escapeHtml(entry.project || "—")}</td>` +
        `<td><code>${escapeHtml((entry.tested_commit || "").slice(0, 12) || "—")}</code></td>` +
        `<td>${escapeHtml(entry.outcome || "—")}</td>` +
        `<td>${escapeHtml(entry.disposition || "—")}</td>` +
        `<td>${escapeHtml(entry.state || "—")}</td><td></td>`;
      const actions = tr.lastElementChild;
      actions.appendChild(action);
      if (entry.draft_path && !entry.applied_at && entry.state === "done") {
        const apply = document.createElement("button");
        apply.type = "button";
        apply.className = "btn btn-compact btn-start";
        apply.textContent = "Apply draft";
        apply.addEventListener("click", async () => {
          if (!window.confirm(
            "Replace the active local Disclosure package with this validated draft? The current package will be archived as a revision."
          )) return;
          apply.disabled = true;
          try {
            const response = await fetch(
              `/api/reproduction/${entry.job_key}/apply`, { method: "POST" }
            );
            const body = await response.json().catch(() => ({}));
            if (!response.ok) throw new Error(body.detail || `HTTP ${response.status}`);
            await Promise.all([loadReproductionHistory(), loadDisclosures()]);
          } catch (error) {
            reproductionFormError.textContent = `Apply failed: ${error}`;
            apply.disabled = false;
          }
        });
        actions.appendChild(apply);
      }
      tbody.appendChild(tr);
    }
    if (!entries.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="dim">No latest-source reproductions recorded.</td></tr>`;
    }
  } catch (error) {
    tbody.innerHTML = `<tr><td colspan="7" class="error">Failed to load: ${escapeHtml(String(error))}</td></tr>`;
  }
}

function reproductionTargetKey(candidate) {
  return candidate.project || candidate.repo_name || "";
}

function populateReproductionTargets(preferredTarget = "", preferredBug = "") {
  const select = $("r-target-select");
  const targets = new Map();
  for (const candidate of reproductionCandidates) {
    const key = reproductionTargetKey(candidate);
    if (!targets.has(key)) {
      targets.set(
        key,
        candidate.repo_name || baseName(candidate.target) || "Unknown target"
      );
    }
  }
  select.innerHTML = `<option value="">— select a target project —</option>`;
  for (const [value, label] of targets) {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = label;
    opt.title = value;
    select.appendChild(opt);
  }
  select.disabled = targets.size === 0;
  if (preferredTarget && targets.has(preferredTarget)) {
    select.value = preferredTarget;
  }
  populateReproductionBugs(preferredBug);
}

function populateReproductionBugs(preferredBug = "") {
  const target = $("r-target-select").value;
  const select = $("r-bug-select");
  select.innerHTML = `<option value="">— select a Disclosure —</option>`;
  reproductionCandidates.forEach((candidate, index) => {
    if (reproductionTargetKey(candidate) !== target) {
      return;
    }
    const opt = document.createElement("option");
    opt.value = String(index);
    opt.textContent =
      `${candidate.vuln_id || "Disclosure"}: ` +
      `${candidate.title || "Untitled vulnerability"}` +
      (candidate.can_reproduce ? "" : " · unavailable");
    opt.disabled = !candidate.can_reproduce;
    opt.title = (candidate.unavailable_reasons || []).join(" ");
    select.appendChild(opt);
  });
  select.disabled = !target || select.options.length === 1;
  if (
    preferredBug &&
    [...select.options].some((option) => option.value === preferredBug)
  ) {
    select.value = preferredBug;
  }
  const count = reproductionCandidates.filter(
    (candidate) =>
      (!target || reproductionTargetKey(candidate) === target)
  ).length;
  const scope = target ? " in this project" : " available";
  $("r-bug-count").textContent =
    `${count} Disclosure record${count === 1 ? "" : "s"}${scope}`;
  renderReproductionCandidate();
}

function selectedReproductionCandidate() {
  const value = $("r-bug-select").value;
  if (value === "") return null;
  return reproductionCandidates[Number(value)] || null;
}

function renderReproductionCandidate() {
  const candidate = selectedReproductionCandidate();
  const meta = $("r-bug-meta");
  if (!candidate) {
    meta.hidden = true;
    meta.innerHTML = "";
    updateReproductionStartAvailability();
    return;
  }
  const values = [
    ["Disclosure status", candidate.review_status || "unreviewed"],
    ["Vulnerability", candidate.vuln_id],
    ["Original PoC status", candidate.poc_status || "unknown"],
    ["Severity", candidate.severity || "—"],
    ["CVSS", candidate.cvss_score ?? "—"],
    ["Original audited commit", candidate.audited_commit || candidate.commit || "—"],
    ["Latest tested commit", candidate.latest_reproduction?.tested_commit || "not tested"],
    ["Latest outcome", candidate.latest_reproduction?.outcome || "not tested"],
    ["Location", candidate.location || "—"],
  ];
  meta.innerHTML = values
    .map(
      ([key, value]) =>
        `<span class="meta-key">${escapeHtml(key)}</span>` +
        `<span class="meta-val">${escapeHtml(String(value))}</span>`
    )
    .join("");
  meta.hidden = false;
  updateReproductionStartAvailability();
}

$("r-target-select").addEventListener("change", () => {
  populateReproductionBugs();
});
$("r-bug-select").addEventListener("change", renderReproductionCandidate);

function updateReproductionStartAvailability() {
  // The Reproduction view can follow one reproduction job at a time.
  reproductionBtnStart.disabled =
    busyReproductionJob() !== null ||
    selectedReproductionCandidate() === null ||
    !selectedReproductionCandidate().can_reproduce;
}

reproductionForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  reproductionFormError.textContent = "";
  const candidate = selectedReproductionCandidate();
  if (!candidate) {
    reproductionFormError.textContent = "Select an available Disclosure vulnerability.";
    return;
  }
  const body = {
    project: candidate.project,
    dedupe_key: candidate.dedupe_key,
  };
  try {
    const res = await fetch("/api/reproduction", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      reproductionFormError.textContent =
        err.detail || `Start failed (HTTP ${res.status})`;
      return;
    }
    const data = await res.json();
    applyJobStatus(data);
    attachReproductionJob(data);
  } catch (err) {
    reproductionFormError.textContent = `Start failed: ${err}`;
  }
});

reproductionBtnStop.addEventListener("click", async () => {
  if (!activeReproKey) return;
  try {
    await fetch(`/api/reproduction/${activeReproKey}/stop`, { method: "POST" });
  } catch {
    // the job's event stream will reconcile state
  }
});

// ── Job registry / sidebar job list ─────────────────────────────────────────
function applyJobStatus(status) {
  if (!status || !status.job_key) return;
  activeJobs.set(String(status.job_key), status);
  renderJobList();
  updateResumeButtons();
  updateDashboardActiveJobs();
}

function jobDisplayLabel(job) {
  const backend = job.backend ? ` · ${agentBackendLabel(job.backend)}` : "";
  if (job.kind === "reproduction") {
    const candidate = job.reproduction_candidate || {};
    return candidate.vuln_id
      ? `repro ${candidate.vuln_id}${backend}`
      : `repro ${String(job.job_key).slice(0, 12)}${backend}`;
  }
  if (job.kind === "maintenance") {
    return `Maintenance #${job.run_id ?? "?"}${backend}`;
  }
  return `Run #${job.run_id ?? "?"}${backend}`;
}

function renderJobList() {
  const busy = busyJobs();
  jobStatusPanel.dataset.state = busy.length ? "running" : "idle";
  jobList.innerHTML = "";
  if (!busy.length) {
    const idle = document.createElement("span");
    idle.className = "badge badge-idle";
    idle.textContent = "idle";
    jobList.appendChild(idle);
    return;
  }
  for (const job of busy) {
    const item = document.createElement(
      job.kind === "audit" && job.run_id ? "a" : "span"
    );
    item.className = "job-list-item";
    if (item.tagName === "A") item.href = `#/run/${job.run_id}`;
    if (job.controllable === false) {
      item.title = "Managed by an external maintenance process";
    }
    const badge = document.createElement("span");
    badge.className = `badge badge-${job.state}`;
    badge.textContent = job.state;
    badge.title = job.error || "";
    const label = document.createElement("span");
    label.className = "job-list-label";
    label.textContent = jobDisplayLabel(job);
    const elapsed = document.createElement("span");
    elapsed.className = "job-list-elapsed dim";
    elapsed.textContent = fmtRunDuration(job);
    item.append(badge, label, elapsed);
    jobList.appendChild(item);
  }
}

async function refreshJobSnapshot({ reloadHistory = false } = {}) {
  try {
    const res = await fetch("/api/jobs", { cache: "no-store" });
    if (!res.ok) return;
    const data = await res.json();
    const seen = new Set();
    for (const job of data.jobs || []) {
      if (!job?.job_key || !BUSY_JOB_STATES.has(job.state)) continue;
      const key = String(job.job_key);
      seen.add(key);
      activeJobs.set(key, job);
      if (job.kind === "maintenance" && job.controllable === false) {
        inferredMaintenanceJobKeys.delete(key);
      }
    }
    for (const [key, job] of activeJobs) {
      if (seen.has(key)) continue;
      if (data.external_maintenance_supported || job.controllable !== false) {
        activeJobs.delete(key);
        inferredMaintenanceJobKeys.delete(key);
      }
    }
    renderJobList();
    updateResumeButtons();
    updateReproductionStartAvailability();
    updateDashboardActiveJobs();
    if (reloadHistory && !$("view-history").hidden) loadHistory();
  } catch {
    // The global lifecycle stream and the next snapshot retry remain available.
  }
}

async function stopRunAudit(runId) {
  try {
    await fetch(`/api/audit/${runId}/stop`, { method: "POST" });
  } catch {
    // the job's event stream will reconcile state
  }
}

// Central handler for run-tagged lifecycle events (from /api/jobs/events and
// from each per-job event stream). Idempotent: both streams deliver the same
// events when a run detail page is open.
function handleJobLifecycleEvent(ev) {
  const key = String(ev.job_key || (ev.run_id != null ? ev.run_id : ""));
  if (!key) return;
  const prev = activeJobs.get(key) || {};
  const terminal = !BUSY_JOB_STATES.has(ev.status);
  if (terminal) {
    activeJobs.delete(key);
  } else {
    activeJobs.set(key, {
      ...prev,
      job_key: key,
      kind: ev.kind || prev.kind || "audit",
      state: ev.status,
      error: ev.error || "",
      run_id: ev.run_id ?? prev.run_id ?? null,
      backend: ev.backend || prev.backend || "",
      model: ev.model ?? prev.model ?? null,
      provider_mode: ev.provider_mode || prev.provider_mode || "",
      backends_used: ev.backends_used ?? prev.backends_used ?? [],
      models_used: ev.models_used ?? prev.models_used ?? [],
      started_at: ev.started_at || prev.started_at || 0,
      duration_seconds: ev.duration_seconds ?? prev.duration_seconds ?? 0,
      active_started_at: ev.active_started_at ?? prev.active_started_at ?? 0,
      duration_known: ev.duration_known ?? prev.duration_known ?? true,
    });
  }
  renderJobList();
  updateResumeButtons();
  updateReproductionStartAvailability();
  updateDashboardActiveJobs();
  if (terminal && !$("view-dashboard").hidden) loadDashboard();
  if (!$("view-history").hidden) loadHistory();
  if (ev.kind === "reproduction") {
    if (terminal && key === activeReproKey) finishReproductionJob(ev);
    return;
  }
  const runId = ev.run_id != null ? Number(ev.run_id) : null;
  if (
    (ev.backend_switched || ev.agent_history_updated) &&
    runId !== null &&
    detailRunId === runId
  ) {
    updateRunAgentHistoryMeta(runId, ev);
  }
  if (runId !== null && detailRunId === runId) {
    if (ev.status === "running") {
      startAuditProcessTree(runId);
    } else {
      stopAuditProcessTree();
    }
  }
  if (terminal && runId !== null && liveDetailRunId === runId) {
    // The run page we are watching just ended: switch it to the static view.
    disconnectDetailEvents();
    liveDetailRunId = null;
    loadRunDetail(runId);
  }
}

// ── Reproduction live wiring ────────────────────────────────────────────────
function attachReproductionJob(status) {
  if (!status || !status.job_key) return;
  disconnectReproEvents();
  activeReproKey = String(status.job_key);
  completedStageNotifications.clear();
  resetReproductionStage();
  clearLogBuffer(reproductionLogPane);
  reproductionResultsPanel.hidden = true;
  reproductionViewerPanel.hidden = true;
  for (const s of status.stages || []) {
    updateReproductionStage(s.stage, s.status, s.detail);
    updateReproductionProgress(s.stage, s.items_done, s.items_total);
  }
  reproductionBtnStop.disabled = !BUSY_JOB_STATES.has(status.state);
  updateReproductionStartAvailability();
  $("r-btn-download-agent-log").href =
    `/api/reproduction/${activeReproKey}/agent-log?download=true`;
  connectReproEvents(activeReproKey);
}

function finishReproductionJob(ev) {
  reproductionBtnStop.disabled = true;
  if (ev.status && ev.status !== "running") {
    const activeRow = [0, 5, 6].find((stage) =>
      $(`reproduction-stage-row-${stage}`).classList.contains("stage-running")
    ) ?? 6;
    updateReproductionStage(
      activeRow,
      ev.status === "done" ? "done" : ev.status,
      ev.error || undefined
    );
  }
  loadReproductionResults();
  loadReproductionCandidates();
  loadReproductionHistory();
  updateReproductionStartAvailability();
  // The per-job SSE stream never completes server-side; close it now that the
  // job is terminal so replayed events cannot re-run these three fetches for
  // the rest of the session. This helper only runs for the active reproduction.
  disconnectReproEvents();
}

function disconnectReproEvents() {
  if (reproEventSource) {
    reproEventSource.close();
    reproEventSource = null;
  }
}

function connectReproEvents(jobKey) {
  disconnectReproEvents();
  const source = new EventSource(`/api/reproduction/${jobKey}/events`);
  reproEventSource = source;
  source.onmessage = (msg) => {
    let ev;
    try {
      ev = JSON.parse(msg.data);
    } catch {
      return;
    }
    if (source !== reproEventSource) return;
    if (ev.type === "log") {
      if (String(ev.message || "").includes(" Agent: ")) {
        lastAgentEventAt = Date.now();
      }
      appendLogToPane(reproductionLogPane, ev.message);
    } else if (ev.type === "stage") {
      if ([0, 5, 6].includes(ev.stage)) {
        updateReproductionStage(ev.stage, ev.status, ev.detail);
      }
      if (ev.status === "done") {
        notifyStageCompleted("reproduction", ev.stage, ev.detail, jobKey);
      }
    } else if (ev.type === "progress") {
      if ([0, 5, 6].includes(ev.stage)) {
        updateReproductionProgress(ev.stage, ev.items_done, ev.items_total, ev.detail);
      }
    } else if (ev.type === "job") {
      handleJobLifecycleEvent(ev);
    }
  };
  source.onerror = () => {
    // EventSource auto-reconnects; nothing to do.
  };
}

function resetStages() {
  stagesTbody.innerHTML = "";
  for (const n of Object.keys(STAGE_INFO)) {
    const [name, desc] = STAGE_INFO[n];
    const tr = document.createElement("tr");
    tr.id = `stage-row-${n}`;
    tr.innerHTML =
      `<td>${n}</td><td>${name}</td><td class="stage-desc">${desc}</td>` +
      `<td class="stage-status">${STATUS_LABEL.pending}</td><td class="stage-progress"></td>`;
    stagesTbody.appendChild(tr);
  }
}

function updateStage(n, status, detail) {
  const row = $(`stage-row-${n}`);
  if (!row) return;
  row.querySelector(".stage-status").textContent = STATUS_LABEL[status] || status;
  row.className = `stage-${status}`;
  if (detail) row.querySelector(".stage-desc").textContent = detail;
}

function updateProgress(n, done, total, detail) {
  const row = $(`stage-row-${n}`);
  if (!row) return;
  const cell = row.querySelector(".stage-progress");
  cell.textContent = total > 0 ? `${done}/${total}` : "";
  if (detail) row.querySelector(".stage-desc").textContent = detail;
}

function resetReproductionStage() {
  const descriptions = {
    0: "Fetch and pin remote HEAD",
    5: "Retest the selected vulnerability",
    6: "Analyze and prepare Disclosure update",
  };
  for (const stage of [0, 5, 6]) {
    const row = $(`reproduction-stage-row-${stage}`);
    row.className = "";
    row.querySelector(".stage-desc").textContent = descriptions[stage];
    row.querySelector(".stage-status").textContent = STATUS_LABEL.pending;
    row.querySelector(".stage-progress").textContent = "";
  }
}

function updateReproductionStage(stage, status, detail) {
  const row = $(`reproduction-stage-row-${stage}`);
  if (!row) return;
  row.querySelector(".stage-status").textContent =
    STATUS_LABEL[status] || status;
  row.className = `stage-${status}`;
  if (detail) row.querySelector(".stage-desc").textContent = detail;
}

function updateReproductionProgress(stage, done, total, detail) {
  const row = $(`reproduction-stage-row-${stage}`);
  if (!row) return;
  row.querySelector(".stage-progress").textContent =
    total > 0 ? `${done}/${total}` : "";
  if (detail) row.querySelector(".stage-desc").textContent = detail;
}

function stageNotificationKey(kind, stage, scope) {
  return `${kind || "audit"}:${scope || ""}:${stage}`;
}

function rememberCompletedStage(kind, stage, scope) {
  completedStageNotifications.add(stageNotificationKey(kind, stage, scope));
}

function dismissNotification(item) {
  if (item?.isConnected) item.remove();
  if ($("notification-list").children.length === 0) {
    $("notification-center").hidden = true;
  }
}

function notifyStageCompleted(kind, stage, detail, scope) {
  const key = stageNotificationKey(kind, stage, scope);
  if (completedStageNotifications.has(key)) return;
  completedStageNotifications.add(key);

  const metadata = STAGE_INFO[stage] || [`Stage ${stage}`, "Stage completed"];
  const item = document.createElement("article");
  item.className = "notification-item";
  item.setAttribute("role", "status");

  const title = document.createElement("strong");
  title.className = "notification-item-title";
  title.textContent = `Stage ${stage} complete · ${metadata[0]}`;
  const description = document.createElement("span");
  description.className = "notification-item-detail";
  description.textContent = detail || metadata[1];
  const timestamp = document.createElement("time");
  timestamp.className = "notification-item-time";
  timestamp.textContent = new Date().toLocaleTimeString();
  const dismiss = document.createElement("button");
  dismiss.type = "button";
  dismiss.className = "notification-item-dismiss";
  dismiss.setAttribute("aria-label", "Dismiss notification");
  dismiss.textContent = "×";
  dismiss.addEventListener("click", () => dismissNotification(item));

  item.append(title, description, timestamp, dismiss);
  const list = $("notification-list");
  list.prepend(item);
  while (list.children.length > 5) list.lastElementChild.remove();
  $("notification-center").hidden = false;
  window.setTimeout(() => dismissNotification(item), 12000);
}

$("btn-clear-notifications").addEventListener("click", () => {
  $("notification-list").replaceChildren();
  $("notification-center").hidden = true;
});

// ── Logs (SSE) ──────────────────────────────────────────────────────────────
function logBufferFor(pane) {
  let state = logBuffers.get(pane);
  if (!state) {
    state = {
      entries: [],
      head: 0,
      chars: 0,
      trimmed: false,
      nodes: [],
      nodeHead: 0,
      notice: null,
      renderTimer: 0,
    };
    logBuffers.set(pane, state);
  }
  return state;
}

const LOG_TRIM_NOTICE = "[older Web logs trimmed — full log remains available]\n";

// True while there is buffered text or trimmed entries the pane has not
// reconciled yet. Used to avoid scheduling no-op renders on an idle log.
function logBufferHasPendingWork(state) {
  return (
    state.nodeHead < state.head ||
    state.nodeHead + state.nodes.length < state.entries.length ||
    (state.trimmed && state.notice === null)
  );
}

function renderLogBuffer(pane, state) {
  state.renderTimer = 0;
  // Log lines are appended as individual text nodes and only removed from the
  // front. Rewriting the whole pane on a timer (the previous approach) forced
  // a full relayout of up to MAX_LOG_PANE_CHARS of text ten times a second,
  // which made a busy run page flicker and pinned a CPU core.
  while (state.nodes.length && state.nodeHead < state.head) {
    state.nodes.shift().remove();
    state.nodeHead += 1;
  }
  if (!state.nodes.length) {
    state.nodeHead = Math.max(state.nodeHead, state.head);
  }
  if (state.trimmed && state.notice === null) {
    state.notice = document.createTextNode(LOG_TRIM_NOTICE);
    pane.insertBefore(state.notice, pane.firstChild);
  }
  const pinnedToBottom =
    pane.scrollHeight - pane.scrollTop - pane.clientHeight < 36;
  let appended = false;
  while (state.nodeHead + state.nodes.length < state.entries.length) {
    const node = document.createTextNode(
      state.entries[state.nodeHead + state.nodes.length]
    );
    state.nodes.push(node);
    pane.appendChild(node);
    appended = true;
  }
  if (appended && pinnedToBottom) pane.scrollTop = pane.scrollHeight;
  if (logBufferHasPendingWork(state)) {
    scheduleLogRender(pane, state);
  }
}

function scheduleLogRender(pane, state) {
  if (state.renderTimer) return;
  state.renderTimer = window.setTimeout(
    () => renderLogBuffer(pane, state),
    LOG_RENDER_INTERVAL_MS
  );
}

function clearLogBuffer(pane) {
  const state = logBufferFor(pane);
  if (state.renderTimer) window.clearTimeout(state.renderTimer);
  state.entries = [];
  state.head = 0;
  state.chars = 0;
  state.trimmed = false;
  state.nodes = [];
  state.nodeHead = 0;
  state.notice = null;
  state.renderTimer = 0;
  pane.replaceChildren();
}

function appendLogToPane(pane, message) {
  const state = logBufferFor(pane);
  let entry = `${String(message ?? "")}\n`;
  if (entry.length > MAX_LOG_PANE_CHARS) {
    entry = entry.slice(-MAX_LOG_PANE_CHARS);
    state.trimmed = true;
  }
  state.entries.push(entry);
  state.chars += entry.length;
  while (
    state.entries.length - state.head > MAX_LOG_PANE_ENTRIES ||
    state.chars > MAX_LOG_PANE_CHARS
  ) {
    const removed = state.entries[state.head];
    state.head += 1;
    state.chars -= removed.length;
    state.trimmed = true;
  }
  if (state.head > 1024 && state.head > state.entries.length / 2) {
    // Compact the source array. Drop the rendered nodes for trimmed entries
    // first so ``nodeHead`` can shift by the same amount and stay aligned.
    while (state.nodes.length && state.nodeHead < state.head) {
      state.nodes.shift().remove();
      state.nodeHead += 1;
    }
    const shift = state.head;
    state.entries = state.entries.slice(state.head);
    state.head = 0;
    state.nodeHead = Math.max(0, state.nodeHead - shift);
  }
  if (logBufferHasPendingWork(state)) {
    scheduleLogRender(pane, state);
  }
  return state;
}

async function pollActiveAgentLog() {
  const requestedRunId = liveDetailRunId;
  if (requestedRunId === null) return false;
  if (Date.now() - lastAgentEventAt < 15000) return false;
  const res = await fetch(`/api/history/${requestedRunId}/agent-log`);
  if (!res.ok) return false;
  const text = await res.text();
  if (liveDetailRunId !== requestedRunId) return false;
  const path = res.headers.get("X-CodeAuditor-Log-Path") || "agent.log";
  const knownPath = activeAgentLogOffsets.has(path);
  const previousLength = knownPath
    ? Math.min(activeAgentLogOffsets.get(path) || 0, text.length)
    : Math.max(0, text.length - AGENT_LOG_FALLBACK_CHARS);
  activeAgentLogOffsets.set(path, text.length);
  if (text.length <= previousLength) return false;
  const addition = text
    .slice(previousLength)
    .slice(-AGENT_LOG_FALLBACK_CHARS)
    .trimEnd();
  if (!addition) return false;
  appendLogToPane(logPane, `[${path}] ${addition}`);
  lastAuditLogAt = Date.now();
  return true;
}

// ── Audit Run process tree ─────────────────────────────────────────────────
function processStateLabel(state) {
  return (
    {
      R: "running",
      S: "sleeping",
      D: "disk wait",
      T: "stopped",
      t: "tracing",
      Z: "zombie",
      X: "dead",
      I: "idle",
    }[state] || state || "unknown"
  );
}

function showProcessCommand(process) {
  selectedProcessPid = process.pid;
  $("process-command-title").textContent = `${process.name} · PID ${process.pid}`;
  $("process-command").textContent = process.command || `[${process.name}]`;
  $("process-command-panel").hidden = false;
  document.querySelectorAll(".process-tree-node").forEach((node) => {
    node.classList.toggle(
      "process-tree-node-selected",
      Number(node.dataset.pid) === selectedProcessPid
    );
  });
}

function appendProcessNode(parent, process) {
  const item = document.createElement("li");
  item.className = "process-tree-item";
  item.setAttribute("role", "none");

  const button = document.createElement("button");
  button.type = "button";
  button.className = "process-tree-node";
  button.dataset.pid = String(process.pid);
  button.setAttribute("role", "treeitem");
  button.setAttribute("aria-label", `${process.name}, PID ${process.pid}`);
  if (process.pid === selectedProcessPid) {
    button.classList.add("process-tree-node-selected");
  }

  const name = document.createElement("span");
  name.className = "process-tree-name";
  name.textContent = process.name;
  const pid = document.createElement("span");
  pid.className = "process-tree-pid";
  pid.textContent = `PID ${process.pid}`;
  const state = document.createElement("span");
  state.className = `process-tree-state process-tree-state-${process.state}`;
  state.textContent = processStateLabel(process.state);
  button.append(name, pid, state);
  button.addEventListener("click", () => showProcessCommand(process));
  item.appendChild(button);

  if (Array.isArray(process.children) && process.children.length) {
    button.setAttribute("aria-expanded", "true");
    const children = document.createElement("ul");
    children.className = "process-tree-list process-tree-children";
    children.setAttribute("role", "group");
    for (const child of process.children) appendProcessNode(children, child);
    item.appendChild(children);
  }
  parent.appendChild(item);
}

function findProcessByPid(processes, pid) {
  for (const process of processes) {
    if (process.pid === pid) return process;
    const child = findProcessByPid(process.children || [], pid);
    if (child) return child;
  }
  return null;
}

function renderAuditProcessTree(payload, runId) {
  const roots = Array.isArray(payload.roots) ? payload.roots : [];
  const total = Number(payload.total) || 0;
  const tree = $("process-tree");
  const empty = $("process-tree-empty");
  $("process-tree-count").textContent = `(${total})`;
  empty.hidden = total !== 0;
  tree.hidden = total === 0;

  if (total === 0) {
    selectedProcessPid = null;
    $("process-command-panel").hidden = true;
    if (processTreeSignature !== `${runId}|0`) {
      processTreeSignature = `${runId}|0`;
      tree.replaceChildren();
    }
    return;
  }

  // The process tree poll runs every PROCESS_TREE_REFRESH_MS. Skip the DOM
  // rebuild when the payload is unchanged so a long run does not re-render the
  // whole tree twice a second for no reason.
  const signature = `${runId}|${total}|${JSON.stringify(roots)}`;
  if (signature === processTreeSignature) return;
  processTreeSignature = signature;

  tree.replaceChildren();
  const runRoot = document.createElement("div");
  runRoot.className = "process-run-root";
  runRoot.textContent = `Audit Run #${runId}`;
  tree.appendChild(runRoot);
  const list = document.createElement("ul");
  list.className = "process-tree-list process-tree-roots";
  list.setAttribute("role", "group");
  for (const process of roots) appendProcessNode(list, process);
  tree.appendChild(list);

  if (selectedProcessPid !== null) {
    const selected = findProcessByPid(roots, selectedProcessPid);
    if (selected) {
      showProcessCommand(selected);
    } else {
      selectedProcessPid = null;
      $("process-command-panel").hidden = true;
    }
  }
}

async function pollAuditProcessTree() {
  if (processTreeRunId === null || processTreePending) return;
  const runId = processTreeRunId;
  const generation = processTreeGeneration;
  processTreePending = true;
  try {
    const res = await fetch(`/api/audit/${runId}/processes`, {
      cache: "no-store",
    });
    if (generation !== processTreeGeneration || runId !== processTreeRunId) return;
    if (res.status === 404 || res.status === 409) {
      stopAuditProcessTree();
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    renderAuditProcessTree(await res.json(), runId);
  } catch (error) {
    if (generation !== processTreeGeneration || runId !== processTreeRunId) return;
    $("process-tree").hidden = true;
    $("process-tree-empty").hidden = false;
    $("process-tree-empty").textContent = `Process tree unavailable: ${error}`;
  } finally {
    if (generation === processTreeGeneration) processTreePending = false;
  }
}

function startAuditProcessTree(runId) {
  const numericRunId = Number(runId);
  if (processTreeRunId === numericRunId && processTreeTimer !== null) {
    $("process-tree-panel").hidden = false;
    return;
  }
  stopAuditProcessTree();
  processTreeRunId = numericRunId;
  $("process-tree-panel").hidden = false;
  $("process-tree-empty").textContent = "No child processes are active right now.";
  pollAuditProcessTree();
  processTreeTimer = window.setInterval(
    pollAuditProcessTree,
    PROCESS_TREE_REFRESH_MS
  );
}

function stopAuditProcessTree() {
  if (processTreeTimer !== null) {
    window.clearInterval(processTreeTimer);
    processTreeTimer = null;
  }
  processTreeGeneration += 1;
  processTreeRunId = null;
  processTreePending = false;
  processTreeSignature = null;
  selectedProcessPid = null;
  $("process-tree-panel").hidden = true;
  $("process-tree").replaceChildren();
  $("process-tree-empty").hidden = true;
  $("process-command-panel").hidden = true;
}

async function pollDetailHeartbeat() {
  if (liveDetailRunId === null || auditHeartbeatPending) return;
  const runId = liveDetailRunId;
  auditHeartbeatPending = true;
  try {
    const res = await fetch(`/api/audit/${runId}/status`);
    // The user may have navigated to another run while this request was in
    // flight; a stale response must not retarget the process-tree poller.
    if (liveDetailRunId !== runId) return;
    if (!res.ok) {
      if (res.status !== 404 && res.status !== 409) {
        // 401 (expired session) or a transient 5xx is not proof the job is
        // gone; keep the live view and try again on the next heartbeat.
        return;
      }
      // The job is gone (finished and pruned): reload the page as static.
      liveDetailRunId = null;
      disconnectDetailEvents();
      loadRunDetail(runId);
      return;
    }
    const status = await res.json();
    if (liveDetailRunId !== runId) return;
    applyJobStatus(status);
    if (status.state === "running") {
      startAuditProcessTree(runId);
    } else {
      stopAuditProcessTree();
    }
    if (!BUSY_JOB_STATES.has(status.state)) {
      handleJobLifecycleEvent({
        type: "job",
        job_key: status.job_key,
        kind: status.kind,
        status: status.state,
        error: status.error,
        run_id: status.run_id,
      });
      return;
    }
    const runningStage = (status.stages || []).find(
      (stage) => stage.status === "running"
    );
    const now = Date.now();
    const appendedAgentLog = runningStage
      ? await pollActiveAgentLog()
      : false;
    if (
      runningStage &&
      !appendedAgentLog &&
      now - lastAuditLogAt >= 15000 &&
      now - lastAuditHeartbeatAt >= 15000
    ) {
      const elapsed = Math.max(0, Math.round(runningStage.elapsed || 0));
      appendLogToPane(
        logPane,
        `[live] Run #${liveDetailRunId} is active — Stage ${runningStage.stage}: ` +
          `${runningStage.detail || "running"} (${elapsed}s elapsed)`
      );
      lastAuditHeartbeatAt = now;
    }
  } catch {
    // EventSource reconnection remains authoritative; heartbeat is a fallback.
  } finally {
    auditHeartbeatPending = false;
  }
}

// ── Run detail live stream (one per open live run page) ─────────────────────
function disconnectDetailEvents() {
  if (detailEventSource) {
    detailEventSource.close();
    detailEventSource = null;
  }
}

function connectDetailEvents(runId) {
  disconnectDetailEvents();
  const source = new EventSource(`/api/audit/${runId}/events`);
  detailEventSource = source;
  source.onmessage = (msg) => {
    let ev;
    try {
      ev = JSON.parse(msg.data);
    } catch {
      return;
    }
    if (source !== detailEventSource) return;
    if (ev.type === "log") {
      if (String(ev.message || "").includes(" Agent: ")) {
        lastAgentEventAt = Date.now();
      }
      appendLogToPane(logPane, ev.message);
      lastAuditLogAt = Date.now();
    } else if (ev.type === "stage") {
      updateStage(ev.stage, ev.status, ev.detail);
      if (ev.status === "done") {
        notifyStageCompleted("audit", ev.stage, ev.detail, runId);
      }
    } else if (ev.type === "progress") {
      updateProgress(ev.stage, ev.items_done, ev.items_total, ev.detail);
    } else if (ev.type === "job") {
      handleJobLifecycleEvent(ev);
    }
  };
  source.onerror = () => {
    // EventSource auto-reconnects; nothing to do.
  };
}

// ── Global job lifecycle stream (sidebar + History badges) ──────────────────
function connectGlobalJobEvents() {
  const source = new EventSource("/api/jobs/events");
  source.onmessage = (msg) => {
    let ev;
    try {
      ev = JSON.parse(msg.data);
    } catch {
      return;
    }
    if (ev.type === "job") handleJobLifecycleEvent(ev);
  };
  source.onerror = () => {
    // EventSource auto-reconnects; nothing to do.
  };
}

// ── Results ─────────────────────────────────────────────────────────────────
async function viewLatestAgentLog(preferReproduction = false) {
  const panel = preferReproduction ? reproductionViewerPanel : viewerPanel;
  const title = preferReproduction
    ? $("reproduction-viewer-title")
    : $("viewer-title");
  const content = preferReproduction
    ? $("reproduction-viewer-content")
    : $("viewer-content");
  let url = null;
  if (preferReproduction) {
    if (activeReproKey) {
      url = `/api/reproduction/${activeReproKey}/agent-log`;
    }
  } else if (detailRunId !== null) {
    url = `/api/history/${detailRunId}/agent-log`;
  }
  if (!url) {
    title.textContent = "Latest Agent log";
    content.textContent = "No job is selected.";
    panel.hidden = false;
    return;
  }
  try {
    const res = await fetch(url);
    const text = await res.text();
    const path = res.headers.get("X-CodeAuditor-Log-Path") || "Latest Agent log";
    title.textContent = path;
    content.textContent = res.ok ? text : `Error: ${text}`;
  } catch (error) {
    title.textContent = "Latest Agent log";
    content.textContent = `Error: ${error}`;
  }
  panel.hidden = false;
  panel.scrollIntoView({ behavior: "smooth" });
}

$("btn-full-agent-log").addEventListener("click", () => viewLatestAgentLog(false));
$("r-btn-full-agent-log").addEventListener("click", () => viewLatestAgentLog(true));

const trajectoryView = {
  runId: null,
  index: null,
  document: null,
  documentPath: "__root__",
  selectedStepId: null,
  actualTime: true,
  expanded: false,
  query: "",
  cache: new Map(),
};

function trajectoryContentText(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    return value.map((item) => trajectoryContentText(item)).filter(Boolean).join("\n");
  }
  if (typeof value === "object") {
    if (typeof value.text === "string") return value.text;
    if (typeof value.content === "string") return value.content;
    if (typeof value.message === "string") return value.message;
    return JSON.stringify(value);
  }
  return String(value);
}

function trajectoryPretty(value) {
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function trajectoryPreview(value, limit = 150) {
  const text = trajectoryContentText(value).replace(/\s+/g, " ").trim();
  if (!text) return "—";
  return text.length > limit ? `${text.slice(0, limit)}…` : text;
}

function trajectoryStepKind(step) {
  const source = String(step?.source || "agent").toLowerCase();
  if (source === "agent" && Array.isArray(step.tool_calls) && step.tool_calls.length) {
    return "tool";
  }
  return ["user", "system", "agent"].includes(source) ? source : "agent";
}

function trajectoryStepLabel(step) {
  const tools = Array.isArray(step?.tool_calls) ? step.tool_calls : [];
  if (tools.length) {
    return tools.map((call) => call.function_name || "tool").join(", ");
  }
  const message = trajectoryContentText(step?.message);
  if (message) return trajectoryPreview(message, 90);
  return step?.source === "system" ? "system event" : "agent step";
}

function trajectoryStepSearchText(step) {
  return JSON.stringify(step || {}).toLowerCase();
}

function trajectoryDurationMs(step) {
  const metrics = step?.metrics;
  const extra = metrics && typeof metrics === "object" ? metrics.extra : null;
  for (const value of [extra?.duration_ms, metrics?.duration_ms]) {
    if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
      return value;
    }
  }
  return 0;
}

function trajectoryTimestampMs(step) {
  const value = Date.parse(String(step?.timestamp || ""));
  return Number.isFinite(value) ? value : null;
}

function trajectoryDocumentStats(document) {
  const steps = Array.isArray(document?.steps) ? document.steps : [];
  const toolCalls = steps.reduce(
    (count, step) => count + (Array.isArray(step.tool_calls) ? step.tool_calls.length : 0),
    0,
  );
  const metrics = document?.final_metrics && typeof document.final_metrics === "object"
    ? document.final_metrics
    : {};
  const tokens = Number(metrics.total_prompt_tokens || 0) + Number(metrics.total_completion_tokens || 0);
  const cost = Number(metrics.total_cost_usd || 0);
  return { steps: steps.length, toolCalls, tokens, cost };
}

function trajectoryTimingRows(steps) {
  const timestamps = steps.map(trajectoryTimestampMs);
  const valid = trajectoryView.actualTime && timestamps.every((value) => value !== null);
  if (!valid) {
    return steps.map((_step, index) => ({
      start: index,
      end: index + 1,
      duration: 1,
    }));
  }
  const starts = timestamps.slice();
  const durations = steps.map(trajectoryDurationMs);
  const ends = starts.map((start, index) => {
    if (durations[index] > 0) return start + durations[index];
    const next = starts[index + 1];
    return next !== undefined && next > start ? next : start + 1;
  });
  return starts.map((start, index) => ({
    start,
    end: Math.max(ends[index], start + 1),
    duration: Math.max(ends[index] - start, 1),
  }));
}

function renderTrajectoryStats(document) {
  const stats = trajectoryDocumentStats(document);
  const chips = [
    `${stats.steps} steps`,
    `${stats.toolCalls} tools`,
    `${stats.tokens.toLocaleString()} tokens`,
  ];
  if (stats.cost > 0) chips.push(`$${stats.cost.toFixed(4)}`);
  const runtime = document?.final_metrics?.wall_time_seconds;
  if (typeof runtime === "number" && runtime > 0) chips.push(`${runtime.toFixed(1)}s`);
  $("trajectory-stats").innerHTML = chips
    .map((text) => `<span class="trajectory-stat">${escapeHtml(text)}</span>`)
    .join("");
}

function renderTrajectoryTimeline(document) {
  const timeline = $("trajectory-timeline");
  const steps = Array.isArray(document?.steps) ? document.steps : [];
  if (!steps.length) {
    timeline.innerHTML = '<div class="trajectory-empty">No trajectory steps.</div>';
    return;
  }
  const rows = trajectoryTimingRows(steps);
  const domainStart = Math.min(...rows.map((row) => row.start));
  const domainEnd = Math.max(...rows.map((row) => row.end));
  const domain = Math.max(domainEnd - domainStart, 1);
  timeline.innerHTML = rows
    .map((row, index) => {
      const step = steps[index];
      const kind = trajectoryStepKind(step);
      const left = ((row.start - domainStart) / domain) * 100;
      const width = Math.max((row.duration / domain) * 100, 0.6);
      const title = `${trajectoryStepLabel(step)} · ${row.duration}${trajectoryView.actualTime ? "ms" : " slot"}`;
      return `
        <div class="trajectory-time-row">
          <span class="trajectory-time-label" title="${escapeHtml(trajectoryStepLabel(step))}">
            #${escapeHtml(String(step.step_id || index + 1))} ${escapeHtml(step.source || "agent")}
          </span>
          <span class="trajectory-time-track">
            <button type="button" class="trajectory-time-span source-${kind} ${Array.isArray(step.tool_calls) && step.tool_calls.length ? "has-tools" : ""} ${trajectoryView.selectedStepId === step.step_id ? "is-selected" : ""}"
                    data-trajectory-step="${escapeHtml(String(step.step_id || index + 1))}"
                    style="left:${left.toFixed(3)}%;width:${width.toFixed(3)}%"
                    title="${escapeHtml(title)}"></button>
          </span>
        </div>`;
    })
    .join("");
}

function renderTrajectoryLedger(document) {
  const ledger = $("trajectory-ledger");
  const steps = Array.isArray(document?.steps) ? document.steps : [];
  const query = trajectoryView.query.trim().toLowerCase();
  const visible = steps.filter((step) => !query || trajectoryStepSearchText(step).includes(query));
  if (!visible.length) {
    ledger.innerHTML = `<div class="trajectory-empty">${steps.length ? "No matching steps." : "No trajectory steps."}</div>`;
    return;
  }
  ledger.innerHTML = "";
  for (const step of visible) {
    const stepId = Number(step.step_id || 0);
    const kind = trajectoryStepKind(step);
    const tools = Array.isArray(step.tool_calls) ? step.tool_calls : [];
    const results = Array.isArray(step.observation?.results) ? step.observation.results : [];
    const metrics = step.metrics && typeof step.metrics === "object" ? step.metrics : {};
    const tokenCount = Number(metrics.prompt_tokens || 0) + Number(metrics.completion_tokens || 0);
    const duration = trajectoryDurationMs(step);
    const row = document.createElement("button");
    row.type = "button";
    row.className = `trajectory-row ${trajectoryView.selectedStepId === stepId ? "is-selected" : ""}`;
    row.dataset.trajectoryStep = String(stepId);
    row.setAttribute("role", "listitem");
    row.innerHTML = `
      <span class="trajectory-index">#${stepId}</span>
      <span class="trajectory-kind trajectory-kind-${kind}">${escapeHtml(kind)}</span>
      <span class="trajectory-row-main">
        <span class="trajectory-row-title">${escapeHtml(trajectoryStepLabel(step))}</span>
        <span class="trajectory-row-preview">${escapeHtml(trajectoryPreview(step.message || (tools.length ? tools.map((call) => call.arguments) : results.map((result) => result.content))))}</span>
      </span>
      <span class="trajectory-row-meta">${duration ? `${duration}ms` : ""}${duration && tokenCount ? " · " : ""}${tokenCount ? `${tokenCount} tok` : ""}</span>`;
    ledger.appendChild(row);
    for (const call of tools) {
      const subrow = document.createElement("div");
      subrow.className = `trajectory-subrow ${trajectoryView.expanded || query ? "" : "is-hidden"}`;
      subrow.innerHTML = `<span>└</span><strong>${escapeHtml(call.function_name || "tool")}</strong><span>${escapeHtml(trajectoryPreview(call.arguments, 110))}</span>`;
      ledger.appendChild(subrow);
    }
  }
}

function renderTrajectoryInspector() {
  const inspector = $("trajectory-inspector");
  const step = Array.isArray(trajectoryView.document?.steps)
    ? trajectoryView.document.steps.find((item) => item.step_id === trajectoryView.selectedStepId)
    : null;
  if (!step) {
    inspector.innerHTML = '<div class="trajectory-inspector-empty">Select a step to inspect its message, tool calls, results, and metrics.</div>';
    return;
  }
  const tools = Array.isArray(step.tool_calls) ? step.tool_calls : [];
  const results = Array.isArray(step.observation?.results) ? step.observation.results : [];
  const meta = [
    `step ${step.step_id}`,
    step.source || "agent",
    step.timestamp || "no timestamp",
    trajectoryDurationMs(step) ? `${trajectoryDurationMs(step)}ms` : "duration unknown",
  ];
  inspector.innerHTML = `
    <div class="trajectory-inspector-header">
      <h3>Step #${escapeHtml(String(step.step_id || "?"))}</h3>
      <span class="trajectory-kind trajectory-kind-${trajectoryStepKind(step)}">${escapeHtml(step.source || "agent")}</span>
    </div>
    <div class="trajectory-inspector-meta">
      ${meta.map((text) => `<span class="trajectory-stat">${escapeHtml(text)}</span>`).join("")}
    </div>
    ${step.message ? `<section class="trajectory-inspector-section"><h4>Message</h4><pre>${escapeHtml(trajectoryPretty(step.message))}</pre></section>` : ""}
    ${step.reasoning_content ? `<section class="trajectory-inspector-section"><h4>Reasoning</h4><pre>${escapeHtml(trajectoryPretty(step.reasoning_content))}</pre></section>` : ""}
    ${tools.length ? `<section class="trajectory-inspector-section"><h4>Tool calls</h4>${tools.map((call) => `<div class="trajectory-tool-card"><strong>${escapeHtml(call.function_name || "tool")}</strong><pre>${escapeHtml(trajectoryPretty(call.arguments || {}))}</pre></div>`).join("")}</section>` : ""}
    ${results.length ? `<section class="trajectory-inspector-section"><h4>Results</h4>${results.map((result) => `<pre>${escapeHtml(trajectoryPretty(result.content ?? result))}</pre>`).join("")}</section>` : ""}
    ${step.metrics ? `<section class="trajectory-inspector-section"><h4>Metrics</h4><pre>${escapeHtml(trajectoryPretty(step.metrics))}</pre></section>` : ""}
    ${step.extra ? `<section class="trajectory-inspector-section"><h4>Extra</h4><pre>${escapeHtml(trajectoryPretty(step.extra))}</pre></section>` : ""}
  `;
}

function renderTrajectoryDocument() {
  renderTrajectoryStats(trajectoryView.document);
  renderTrajectoryTimeline(trajectoryView.document);
  renderTrajectoryLedger(trajectoryView.document);
  renderTrajectoryInspector();
}

function selectTrajectoryStep(stepId) {
  trajectoryView.selectedStepId = Number(stepId);
  renderTrajectoryTimeline(trajectoryView.document);
  renderTrajectoryLedger(trajectoryView.document);
  renderTrajectoryInspector();
}

async function loadTrajectoryDocument(path) {
  const runId = trajectoryView.runId;
  if (path === "__root__") return trajectoryView.index?.root || null;
  const key = `${runId}:${path}`;
  if (trajectoryView.cache.has(key)) return trajectoryView.cache.get(key);
  const filePath = `trajectories/${path}`;
  const res = await fetch(
    `/api/history/${encodeURIComponent(runId)}/file?path=${encodeURIComponent(filePath)}`,
    { cache: "no-store" },
  );
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const document = JSON.parse(await res.text());
  if (trajectoryView.runId === runId) {
    trajectoryView.cache.set(key, document);
  }
  return document;
}

async function showTrajectoryDocument(path) {
  const expectedRunId = trajectoryView.runId;
  trajectoryView.documentPath = path;
  trajectoryView.selectedStepId = null;
  const doc = await loadTrajectoryDocument(path);
  if (trajectoryView.runId !== expectedRunId || trajectoryView.documentPath !== path) return;
  trajectoryView.document = doc;
  renderTrajectoryDocument();
}

let trajectoryLoadSeq = 0;

async function loadTrajectoryVisualization(runId) {
  const panel = $("trajectory-visualizer-panel");
  const requestId = ++trajectoryLoadSeq;
  trajectoryView.runId = String(runId);
  trajectoryView.index = null;
  trajectoryView.document = null;
  trajectoryView.selectedStepId = null;
  trajectoryView.cache.clear();
  try {
    const res = await fetch(`/api/history/${encodeURIComponent(runId)}/trajectory`, {
      cache: "no-store",
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const index = await res.json();
    if (requestId !== trajectoryLoadSeq) return;
    const children = Array.isArray(index.children) ? index.children : [];
    if (!index.root && !children.length) {
      panel.hidden = true;
      return;
    }
    trajectoryView.index = index;
    const select = $("trajectory-document-select");
    select.innerHTML = "";
    if (index.root) {
      select.appendChild(new Option("Run overview · trajectory.json", "__root__"));
    }
    for (const child of children) {
      const suffix = child.valid === false ? " · invalid" : child.steps ? ` · ${child.steps} steps` : "";
      select.appendChild(new Option(`${child.path}${suffix}`, child.path));
    }
    const first = index.root ? "__root__" : children[0]?.path;
    if (!first) {
      panel.hidden = true;
      return;
    }
    select.value = first;
    await showTrajectoryDocument(first);
    if (requestId !== trajectoryLoadSeq) return;
    panel.hidden = false;
  } catch {
    if (requestId === trajectoryLoadSeq) {
      panel.hidden = true;
    }
  }
}

$("trajectory-document-select")?.addEventListener("change", async (event) => {
  try {
    await showTrajectoryDocument(event.target.value);
  } catch (error) {
    $("trajectory-ledger").innerHTML = `<div class="trajectory-empty">Could not load trajectory: ${escapeHtml(String(error))}</div>`;
  }
});

$("trajectory-search")?.addEventListener("input", (event) => {
  trajectoryView.query = String(event.target.value || "");
  renderTrajectoryLedger(trajectoryView.document);
});

$("trajectory-actual-time")?.addEventListener("change", (event) => {
  trajectoryView.actualTime = Boolean(event.target.checked);
  renderTrajectoryTimeline(trajectoryView.document);
});

$("btn-trajectory-expand")?.addEventListener("click", (event) => {
  trajectoryView.expanded = !trajectoryView.expanded;
  event.currentTarget.textContent = trajectoryView.expanded ? "Collapse all" : "Expand all";
  renderTrajectoryLedger(trajectoryView.document);
});

$("btn-trajectory-refresh")?.addEventListener("click", () => {
  if (trajectoryView.runId) void loadTrajectoryVisualization(trajectoryView.runId);
});

$("trajectory-ledger")?.addEventListener("click", (event) => {
  const row = event.target.closest("[data-trajectory-step]");
  if (row) selectTrajectoryStep(row.dataset.trajectoryStep);
});

$("trajectory-timeline")?.addEventListener("click", (event) => {
  const span = event.target.closest("[data-trajectory-step]");
  if (span) selectTrajectoryStep(span.dataset.trajectoryStep);
});

async function loadRunResults(run) {
  const viewer = (path) => viewHistoryFile(run.id, path);
  try {
    const res = await fetch(`/api/history/${run.id}/results`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    $("results-output-dir").textContent = `Output: ${baseName(data.output_dir)}`;
    fillFileList("results-vulnerabilities", data.vulnerabilities, viewer);
    fillFileList("results-pocs", data.poc_reports, viewer);
    fillFileList("results-disclosures", data.disclosures, viewer);
    fillFileList("results-agent-logs", data.agent_logs, viewer);
    fillFileList("results-trajectories", data.trajectories, viewer);
    resultsPanel.hidden = false;
    await loadTrajectoryVisualization(run.id);
  } catch {
    resultsPanel.hidden = true;
    $("trajectory-visualizer-panel").hidden = true;
  }
}

function fillFileList(id, files, viewer) {
  const ul = $(id);
  ul.innerHTML = "";
  const count = $(`${id}-count`);
  if (count) count.textContent = `(${(files || []).length})`;
  for (const f of files || []) {
    const li = document.createElement("li");
    const a = document.createElement("a");
    a.href = "#";
    a.textContent = f;
    a.addEventListener("click", (e) => {
      e.preventDefault();
      viewer(f);
    });
    li.appendChild(a);
    ul.appendChild(li);
  }
  if (!files || files.length === 0) {
    const li = document.createElement("li");
    li.textContent = "—";
    li.className = "dim";
    ul.appendChild(li);
  }
}

async function loadReproductionResults() {
  if (!activeReproKey) return;
  try {
    const res = await fetch(`/api/reproduction/${activeReproKey}/results`);
    if (!res.ok) return;
    const data = await res.json();
    $("reproduction-results-output-dir").textContent =
      `Output: ${data.output_dir}`;
    fillFileList(
      "reproduction-vulnerabilities",
      data.vulnerabilities,
      viewReproductionFile
    );
    fillFileList("reproduction-pocs", data.poc_reports, viewReproductionFile);
    fillFileList(
      "reproduction-agent-logs",
      data.agent_logs,
      viewReproductionFile
    );
    fillFileList(
      "reproduction-review-files",
      [...(data.reproduction_result || []), ...(data.reproduction_review || [])],
      viewReproductionFile
    );
    reproductionResultsPanel.hidden = false;
  } catch {
    // no reproduction results available
  }
}

async function viewReproductionFile(path) {
  if (!activeReproKey) return;
  try {
    const res = await fetch(
      `/api/reproduction/${activeReproKey}/results/file?path=${encodeURIComponent(path)}`
    );
    const text = await res.text();
    $("reproduction-viewer-title").textContent = path;
    $("reproduction-viewer-content").textContent =
      res.ok ? text : `Error: ${text}`;
    reproductionViewerPanel.hidden = false;
    reproductionViewerPanel.scrollIntoView({ behavior: "smooth" });
  } catch (e) {
    $("reproduction-viewer-title").textContent = path;
    $("reproduction-viewer-content").textContent = `Error: ${e}`;
    reproductionViewerPanel.hidden = false;
  }
}

// ── History view ────────────────────────────────────────────────────────────

function baseName(path) {
  if (!path) return "—";
  const parts = String(path).replace(/\/+$/, "").split("/");
  return parts[parts.length - 1] || path;
}

function repoDisplay(run) {
  return run.repo_name || baseName(run.target);
}

function runKind(run) {
  if (run?.run_kind === "maintenance") return "maintenance";
  // Compatibility with a Web worker started before run_kind was added.
  if (String(run?.output_dir || "").endsWith("-poc-backfill")) {
    return "maintenance";
  }
  return "audit";
}

function runKindLabel(run) {
  return runKind(run) === "maintenance" ? "Maintenance" : "Audit";
}

function fmtTime(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString();
}

function fmtDurationSeconds(seconds) {
  const secs = Math.max(0, Math.round(Number(seconds) || 0));
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  const s = secs % 60;
  if (h) return `${h}h ${m}m ${s}s`;
  if (m) return `${m}m ${s}s`;
  return `${s}s`;
}

function fmtRunDuration(run) {
  let durationKnown = run?.duration_known;
  if (
    durationKnown == null &&
    (run?.kind || "audit") === "audit" &&
    run?.run_id != null
  ) {
    durationKnown = durationKnownByRun.get(String(run.run_id));
  }
  if (durationKnown === false || Number(durationKnown) === 0) {
    return "N/A";
  }
  let seconds = Math.max(0, Number(run?.duration_seconds) || 0);
  const activeStartedAt = Number(run?.active_started_at) || 0;
  if (!run?.started_at && !activeStartedAt && seconds === 0) return "—";
  if (activeStartedAt) {
    seconds += Math.max(0, Date.now() / 1000 - activeStartedAt);
  }
  return fmtDurationSeconds(seconds);
}

function severityBadge(sev) {
  sev = (sev || "").toLowerCase();
  if (!sev) return "—";
  const span = document.createElement("span");
  span.className = `sev-badge sev-${sev}`;
  span.textContent = sev;
  return span;
}

function parseJsonList(text) {
  if (Array.isArray(text)) return text.map(String);
  try {
    const v = JSON.parse(text || "[]");
    return Array.isArray(v) ? v : [String(v)];
  } catch {
    return [];
  }
}

function backendsUsedDisplay(run) {
  const backends = parseJsonList(run.backends_used);
  const effective = backends.length ? backends : run.backend ? [run.backend] : [];
  return effective.map(agentBackendLabel).join(", ");
}

function modelsUsedDisplay(run) {
  const models = parseJsonList(run.models_used);
  return models.length ? models.join(", ") : run.model || "";
}

function updateRunAgentHistoryMeta(runId, job) {
  if (detailRunId !== Number(runId)) return;
  const values = new Map([
    ["Backends used", backendsUsedDisplay(job) || "—"],
    ["Models used", modelsUsedDisplay(job) || "—"],
  ]);
  for (const keyNode of document.querySelectorAll("#run-meta .meta-key")) {
    const value = values.get(keyNode.textContent);
    const valueNode = keyNode.nextElementSibling;
    if (value !== undefined && valueNode?.classList.contains("meta-val")) {
      valueNode.textContent = value;
    }
  }
}

function fmtTokenCount(n) {
  if (!Number.isFinite(n) || n <= 0) return "0";
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)}k`;
  return String(Math.round(n));
}

function parseJsonObject(text) {
  try {
    const v = JSON.parse(text || "{}");
    return v && typeof v === "object" && !Array.isArray(v) ? v : {};
  } catch {
    return {};
  }
}

function usageStatsDisplay(run) {
  const stats = typeof run.usage_stats === "object" && run.usage_stats !== null
    ? run.usage_stats
    : parseJsonObject(run.usage_stats);
  const input = Number(stats.input_tokens || 0);
  const output = Number(stats.output_tokens || 0);
  const cost = Number(stats.cost_usd || 0);
  const parts = [];
  if (input || output) {
    parts.push(`${fmtTokenCount(input)} in / ${fmtTokenCount(output)} out`);
  }
  if (cost > 0) {
    parts.push(`$${cost.toFixed(2)}`);
  }
  return parts.join(" · ");
}

function setResumeMessage(message, isError = false) {
  for (const id of ["history-message", "run-resume-message"]) {
    const node = $(id);
    if (!node) continue;
    node.textContent = message;
    node.classList.toggle("error", isError);
    node.classList.toggle("dim", !isError);
    if (message && isError && !node.closest("[hidden]")) {
      node.scrollIntoView({ block: "nearest" });
    }
  }
}

function updateResumeButtons() {
  document.querySelectorAll("[data-resume-run]").forEach((button) => {
    // Only the run's own active job blocks resuming it; other jobs running
    // concurrently are fine (the server rejects same-repository conflicts).
    button.disabled = busyJobForRun(button.dataset.resumeRun) !== null;
  });
}

async function resumeCancelledAudit(runId, button) {
  if (busyJobForRun(runId)) {
    setResumeMessage(`Run #${runId} already has a running job.`, true);
    return;
  }
  if (!window.confirm(
    `Continue Run #${runId} using its existing output and checkpoints?`
  )) return;

  setResumeMessage("");
  if (button) button.disabled = true;
  try {
    const res = await fetch(`/api/history/${runId}/resume`, { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setResumeMessage(data.detail || `Resume failed (HTTP ${res.status})`, true);
      if (button) button.disabled = false;
      return;
    }
    applyJobStatus(data);
    // Stay on the run detail page: it now shows the live Stages/Logs.
    if (location.hash === `#/run/${runId}`) {
      loadRunDetail(runId);
    } else {
      location.hash = `#/run/${runId}`;
    }
  } catch (error) {
    setResumeMessage(`Resume failed: ${error}`, true);
    if (button) button.disabled = false;
  }
}

let _loadingHistory = false;
let _pendingHistoryLoad = false;

function historyFilterValues() {
  return {
    query: $("history-search").value.trim(),
    status: $("history-status").value,
  };
}

function historyRunMatches(run, filters) {
  if (filters.status && run.status !== filters.status) return false;
  if (!filters.query) return true;
  const haystack = [
    run.id,
    run.repo_name,
    run.target,
    run.output_dir,
    run.commit,
    run.backend,
    run.backends_used,
    run.models_used,
  ].join(" ").toLocaleLowerCase();
  return haystack.includes(filters.query.toLocaleLowerCase());
}

function externalMaintenanceJob(run) {
  return {
    job_key: String(run.id),
    kind: "maintenance",
    state: "running",
    error: run.error || "",
    target: run.target || "",
    output_dir: run.output_dir || "",
    started_at: run.started_at || 0,
    duration_seconds: run.duration_seconds || 0,
    active_started_at: run.active_started_at || 0,
    duration_known: run.duration_known ?? true,
    run_id: run.id,
    backend: run.backend || "",
    model: run.model || null,
    backends_used: parseJsonList(run.backends_used),
    models_used: parseJsonList(run.models_used),
    usage_stats: parseJsonObject(run.usage_stats),
    controllable: false,
    source: "history-compatibility",
  };
}

function syncLegacyMaintenanceJobs(runs) {
  const visibleRunning = new Set();
  for (const run of runs) {
    if (run.status !== "running" || runKind(run) !== "maintenance") continue;
    const key = String(run.id);
    visibleRunning.add(key);
    if (!activeJobs.has(key) || activeJobs.get(key)?.controllable === false) {
      activeJobs.set(key, externalMaintenanceJob(run));
      inferredMaintenanceJobKeys.add(key);
    }
  }
  for (const key of inferredMaintenanceJobKeys) {
    if (!visibleRunning.has(key)) {
      inferredMaintenanceJobKeys.delete(key);
      activeJobs.delete(key);
    }
  }
}

function updateHistoryPagination() {
  const total = historyState.total;
  const start = total ? historyState.offset + 1 : 0;
  const end = Math.min(historyState.offset + historyState.limit, total);
  const page = total ? Math.floor(historyState.offset / historyState.limit) + 1 : 1;
  const pages = Math.max(1, Math.ceil(total / historyState.limit));
  $("history-count").textContent = total
    ? `${start}–${end} of ${total} runs`
    : "0 runs";
  $("history-page-label").textContent = `Page ${page} of ${pages}`;
  $("history-prev").disabled = historyState.offset === 0;
  $("history-next").disabled = end >= total;
}

async function loadHistory() {
  if (_loadingHistory) {
    _pendingHistoryLoad = true;
    return;
  }
  _loadingHistory = true;
  _pendingHistoryLoad = false;
  const tbody = document.querySelector("#history-table tbody");
  const tableShell = document.querySelector(".history-table-shell");
  tableShell.setAttribute("aria-busy", "true");
  try {
    const filters = historyFilterValues();
    const params = new URLSearchParams({
      limit: String(historyState.limit),
      offset: String(historyState.offset),
    });
    if (filters.query) params.set("q", filters.query);
    if (filters.status) params.set("status", filters.status);
    const res = await fetch(`/api/history?${params}`, { cache: "no-store" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(errorDetail(data.detail, `HTTP ${res.status}`));

    historyServerFiltering = data.capabilities?.server_filtering === true;
    let runs = data.runs || [];
    let total = Number(data.total || 0);
    if (!historyServerFiltering) {
      const legacyRes = await fetch("/api/history?limit=500", { cache: "no-store" });
      const legacy = await legacyRes.json();
      if (!legacyRes.ok) throw new Error(legacy.detail || `HTTP ${legacyRes.status}`);
      const legacyRuns = legacy.runs || [];
      syncLegacyMaintenanceJobs(legacyRuns);
      const filtered = legacyRuns.filter((run) =>
        historyRunMatches(run, filters)
      );
      total = filtered.length;
      runs = filtered.slice(
        historyState.offset,
        historyState.offset + historyState.limit
      );
    }

    historyState.total = total;
    if (total && historyState.offset >= total) {
      historyState.offset = Math.floor((total - 1) / historyState.limit) * historyState.limit;
      _pendingHistoryLoad = true;
      return;
    }

    tbody.replaceChildren();
    for (const run of runs) {
      durationKnownByRun.set(String(run.id), run.duration_known);
      const tr = document.createElement("tr");
      tr.className = "run-row";
      const liveJob = busyJobForRun(run.id);
      if (liveJob) tr.classList.add("run-live");
      if (liveJob?.controllable === false) tr.classList.add("run-external");
      const displayStatus = liveJob?.state || run.status;
      const cells = [
        run.id,
        { kind: "target" },
        { kind: "commit" },
        fmtTime(run.started_at || run.created_at),
        run.status === "imported" ? "—" : fmtRunDuration(liveJob || run),
        { kind: "status" },
        backendsUsedDisplay(liveJob || run) || "—",
        usageStatsDisplay(run) || "—",
        { kind: "reproduced" },
      ];
      for (const c of cells) {
        const td = document.createElement("td");
        if (c && c.kind === "target") {
          td.textContent = repoDisplay(run);
          td.title = run.target || repoDisplay(run);
        } else if (c && c.kind === "commit") {
          if (run.commit) {
            td.textContent = run.commit.slice(0, 7) + (run.dirty ? "*" : "");
            td.title = `${run.repo_name || ""} ${run.commit}${run.dirty ? " (dirty)" : ""}`;
            td.className = "commit-cell";
          } else {
            td.textContent = "—";
          }
        } else if (c && c.kind === "status") {
          const badge = document.createElement("span");
          badge.className = `badge badge-${displayStatus}`;
          badge.textContent = displayStatus;
          td.appendChild(badge);
          if (run.status === "done" && run.error) {
            const warn = document.createElement("span");
            warn.textContent = " ⚠";
            warn.title = run.error;
            td.appendChild(warn);
          }
        } else if (c && c.kind === "reproduced") {
          const counts = run.disclosure_counts || {};
          const reproduced = Number(run.reproduced_vulns_count || 0);
          const linked = Number(counts.active || 0);
          const trashed = Number(counts.trashed || 0);
          const missing = Number(counts.missing || 0);
          td.textContent = `${reproduced} · ${linked} linked`;
          td.title =
            `${reproduced} reproduced; ${linked} active Disclosure; ` +
            `${trashed} in recycle bin; ${missing} missing`;
          td.className = "numeric-cell";
        } else {
          td.textContent = c ?? "—";
          if (typeof c === "string" && c !== "—") td.title = c;
        }
        tr.appendChild(td);
      }
      const actionCell = document.createElement("td");
      actionCell.className = "history-action";
      if (liveJob && liveJob.controllable !== false && runKind(run) === "audit") {
        const stopButton = document.createElement("button");
        stopButton.type = "button";
        stopButton.className = "btn btn-stop";
        stopButton.textContent = "Stop";
        stopButton.title = "Cancel this running audit";
        stopButton.addEventListener("click", (event) => {
          event.stopPropagation();
          stopRunAudit(run.id);
        });
        actionCell.appendChild(stopButton);
      } else if (liveJob?.controllable === false) {
        const external = document.createElement("span");
        external.className = "history-external";
        external.textContent = "External";
        external.title = "This maintenance run is managed by an external process.";
        actionCell.appendChild(external);
      } else if (
        runKind(run) === "audit" &&
        (run.status === "cancelled" ||
          run.status === "failed" ||
          (run.status === "done" && run.error))
      ) {
        const resumeButton = document.createElement("button");
        resumeButton.type = "button";
        resumeButton.className = "btn btn-resume";
        resumeButton.dataset.resumeRun = String(run.id);
        resumeButton.textContent = "Resume";
        resumeButton.title = "Continue from the existing audit checkpoints";
        resumeButton.addEventListener("click", (event) => {
          event.stopPropagation();
          resumeCancelledAudit(run.id, resumeButton);
        });
        actionCell.appendChild(resumeButton);
      } else {
        actionCell.textContent = "—";
      }
      tr.appendChild(actionCell);
      tr.addEventListener("click", () => {
        location.hash = `#/run/${run.id}`;
      });
      tbody.appendChild(tr);
    }
    renderJobList();
    updateDashboardActiveJobs();
    updateHistoryPagination();
    if (runs.length === 0) {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td colspan="10" class="dim">No runs match the current filters.</td>`;
      tbody.appendChild(tr);
    }
  } catch (e) {
    tbody.innerHTML =
      `<tr><td colspan="10" class="error">Failed to load history: ` +
      `${escapeHtml(String(e))}</td></tr>`;
  } finally {
    tableShell.setAttribute("aria-busy", "false");
    _loadingHistory = false;
    if (_pendingHistoryLoad) {
      loadHistory();
    }
  }
}

function resetHistoryPageAndLoad() {
  historyState.offset = 0;
  loadHistory();
}

$("history-search").addEventListener("input", () => {
  clearTimeout(historySearchTimer);
  historySearchTimer = setTimeout(resetHistoryPageAndLoad, 220);
});
$("history-search").addEventListener("search", resetHistoryPageAndLoad);
$("history-status").addEventListener("change", resetHistoryPageAndLoad);
$("history-page-size").addEventListener("change", () => {
  historyState.limit = Number($("history-page-size").value) || 25;
  resetHistoryPageAndLoad();
});
$("history-prev").addEventListener("click", () => {
  historyState.offset = Math.max(0, historyState.offset - historyState.limit);
  loadHistory();
});
$("history-next").addEventListener("click", () => {
  if (historyState.offset + historyState.limit >= historyState.total) return;
  historyState.offset += historyState.limit;
  loadHistory();
});

$("btn-import").addEventListener("click", async () => {
  $("import-error").textContent = "";
  const outputDir = $("import-output-dir").value.trim();
  if (!outputDir || outputDir.length > 4096) {
    $("import-error").textContent = "A valid managed output directory is required.";
    return;
  }
  if (
    managedResultsDir &&
    outputDir.startsWith("/") &&
    outputDir !== managedResultsDir &&
    !outputDir.startsWith(`${managedResultsDir}/`)
  ) {
    $("import-error").textContent =
      `Import paths must stay under ${managedResultsDir}.`;
    return;
  }
  try {
    const res = await fetch("/api/history/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ output_dir: outputDir }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      $("import-error").textContent = err.detail || `Import failed (HTTP ${res.status})`;
      return;
    }
    const data = await res.json();
    $("import-output-dir").value = "";
    $("import-error").textContent = "";
    const ok = $("import-ok");
    ok.textContent = `Imported ${data.imported} run(s).`;
    setTimeout(() => (ok.textContent = ""), 8000);
    historyState.offset = 0;
    await loadHistory();
  } catch (e) {
    $("import-error").textContent = `Import failed: ${e}`;
  }
});

// ── Run detail view ─────────────────────────────────────────────────────────
// A run detail rebuild is not re-entrant. `loadRunDetail` opens the run's SSE
// stream and the heartbeat/lifecycle paths call it again from that stream's
// terminal event, so a resumed run that fails moments after starting used to
// ping-pong: rebuild -> connect -> replayed terminal event -> rebuild. Each
// pass also re-ran the history/status/process-tree fetches, which saturated
// both the page and the server. Coalesce callers per run and rate-limit the
// rebuild; the pending pass is scheduled, never dropped, so the page still
// settles on the correct live/static state.
const DETAIL_RELOAD_MIN_INTERVAL_MS = 400;
let detailLoadRunId = null;
let detailLoadInFlight = false;
let detailReloadTimer = null;
let detailReloadPendingRunId = null;
let detailLoadSeq = 0;
const detailLoadCompletedAt = new Map();

function cancelScheduledRunDetailReload() {
  if (detailReloadTimer !== null) {
    window.clearTimeout(detailReloadTimer);
    detailReloadTimer = null;
  }
  detailReloadPendingRunId = null;
}

function scheduleRunDetailReload(runId) {
  const numericId = String(runId);
  detailReloadPendingRunId = numericId;
  if (detailReloadTimer !== null) {
    window.clearTimeout(detailReloadTimer);
    detailReloadTimer = null;
  }
  const last = detailLoadCompletedAt.get(numericId) || 0;
  const wait = Math.max(0, DETAIL_RELOAD_MIN_INTERVAL_MS - (Date.now() - last));
  detailReloadTimer = window.setTimeout(() => {
    detailReloadTimer = null;
    const targetId = detailReloadPendingRunId || numericId;
    detailReloadPendingRunId = null;
    void loadRunDetail(targetId);
  }, wait);
}

async function loadRunDetail(runId) {
  const requested = String(runId);
  if (detailLoadInFlight) {
    // Coalesce a repeated request for the run already loading; a request for a
    // different run must still be honoured, so it becomes the pending pass.
    scheduleRunDetailReload(requested);
    return;
  }
  detailLoadInFlight = true;
  detailLoadRunId = requested;
  const loadSeq = ++detailLoadSeq;
  try {
    await reloadRunDetail(runId, loadSeq);
  } finally {
    detailLoadInFlight = false;
    detailLoadCompletedAt.set(requested, Date.now());
  }
}

async function reloadRunDetail(runId, loadSeq = ++detailLoadSeq) {
  stopAuditProcessTree();
  $("trajectory-visualizer-panel").hidden = true;
  const plannerPanel = $("planner-panel");
  if (plannerPanel) plannerPanel.hidden = true;
  const resumeButton = $("btn-run-resume");
  resumeButton.hidden = true;
  resumeButton.dataset.resumeRun = "";
  resumeButton.onclick = null;
  const stopButton = $("btn-run-stop");
  stopButton.hidden = true;
  stopButton.onclick = null;
  setResumeMessage("");
  let run;
  try {
    const res = await fetch(`/api/history/${runId}`);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(errorDetail(err.detail, `HTTP ${res.status}`));
    }
    run = await res.json();
    if (loadSeq !== detailLoadSeq || $("view-run-detail").hidden) return;
    durationKnownByRun.set(String(run.id), run.duration_known);
  } catch (e) {
    if (loadSeq !== detailLoadSeq || $("view-run-detail").hidden) return;
    $("run-detail-title").textContent = `Run #${runId}`;
    $("run-meta").innerHTML = `<span class="error">Failed to load: ${escapeHtml(String(e))}</span>`;
    return;
  }

  // Decide whether this run has a live job: then the Stages/Logs panels
  // follow its per-run SSE stream; otherwise they show recorded artifacts.
  detailRunId = run.id;
  let status = null;
  try {
    const res = await fetch(`/api/audit/${run.id}/status`);
    if (res.ok) status = await res.json();
  } catch {
    status = null;
  }
  if (loadSeq !== detailLoadSeq || $("view-run-detail").hidden) return;
  if (status) {
    status.duration_known ??= run.duration_known;
    applyJobStatus(status);
  }
  const isLive =
    !!status &&
    BUSY_JOB_STATES.has(status.state) &&
    (status.kind || "audit") === "audit";

  // Stages and Logs only make sense while the audit is actually running;
  // finished runs show their recorded Results instead.
  $("stages-panel").hidden = !isLive;
  $("logs-panel").hidden = !isLive;
  disconnectDetailEvents();
  liveDetailRunId = null;
  if (isLive) {
    liveDetailRunId = run.id;
    stopButton.hidden = false;
    stopButton.onclick = () => stopRunAudit(run.id);
    completedStageNotifications.clear();
    lastAgentEventAt = 0;
    activeAgentLogOffsets.clear();
    resetStages();
    for (const s of status.stages || []) {
      if (s.status === "done") rememberCompletedStage("audit", s.stage, run.id);
      updateStage(s.stage, s.status, s.detail);
      updateProgress(s.stage, s.items_done, s.items_total);
    }
    // The per-run SSE backlog replays this run's recent log entries.
    clearLogBuffer(logPane);
    $("btn-download-agent-log").href =
      `/api/history/${run.id}/agent-log?download=true`;
    resultsPanel.hidden = true;
    viewerPanel.hidden = true;
    void loadTrajectoryVisualization(run.id);
    if (status.state === "running") startAuditProcessTree(run.id);
    connectDetailEvents(run.id);
  } else {
    await loadRunResults(run);
    if (loadSeq !== detailLoadSeq || $("view-run-detail").hidden) return;
  }

  $("run-detail-title").textContent = `Run #${run.id} — ${repoDisplay(run)}`;
  if (
    !isLive &&
    runKind(run) === "audit" &&
    (run.status === "cancelled" ||
      run.status === "failed" ||
      (run.status === "done" && run.error))
  ) {
    resumeButton.hidden = false;
    resumeButton.dataset.resumeRun = String(run.id);
    resumeButton.disabled = busyJobForRun(run.id) !== null;
    resumeButton.onclick = () => resumeCancelledAudit(run.id, resumeButton);
  }
  let submodules = [];
  try {
    submodules = JSON.parse(run.submodules || "[]");
  } catch {
    submodules = [];
  }
  const meta = [
    ["Type", runKindLabel(run)],
    ["Status", run.status],
    ["Error", run.error ? (run.error.length > 300 ? run.error.slice(0, 300) + "…" : run.error) : "—"],
    ["Warning", run.warning ? (run.warning.length > 300 ? run.warning.slice(0, 300) + "…" : run.warning) : "—"],
    ["Target", repoDisplay(run)],
    ["Repo", run.repo_name || "—"],
    ["Branch", run.branch || "—"],
    [
      "Commit",
      run.commit
        ? `${run.commit.slice(0, 10)}${run.dirty ? " (dirty)" : ""}`
        : "—",
    ],
    [
      "Submodules",
      submodules.length
        ? submodules.map((s) => `${s.path}@${(s.commit || "").slice(0, 7)}`).join(", ")
        : "—",
    ],
    ["Output", baseName(run.output_dir)],
    ["Backends used", backendsUsedDisplay(isLive ? status : run) || "—"],
    ["Models used", modelsUsedDisplay(isLive ? status : run) || "—"],
    ["Tokens / Cost", usageStatsDisplay(run) || "—"],
    ["Started", fmtTime(run.started_at)],
    ["Ended", fmtTime(run.ended_at)],
    [
      "Duration",
      run.status === "imported" ? "—" : fmtRunDuration(isLive ? status : run),
    ],
    ["Reproduced vulnerabilities", String(run.reproduced_vulns_count ?? (run.vulnerabilities || []).length)],
  ];
  $("run-meta").innerHTML = meta
    .map(([k, v]) => `<span class="meta-key">${escapeHtml(k)}</span><span class="meta-val">${escapeHtml(v)}</span>`)
    .join("");
  if ((run.related_run_ids || []).length > 0) {
    const links = run.related_run_ids
      .map(
        (id) =>
          `<a href="#/run/${escapeHtml(id)}" class="related-run-link">` +
          `Run #${escapeHtml(id)}</a>`
      )
      .join(" ");
    const merged = run.target_key
      ? ` · <a href="#/target/${encodeURIComponent(run.target_key)}" class="related-run-link">merged view</a>`
      : "";
    $("run-meta").innerHTML +=
      `<span class="meta-key">Same target</span><span class="meta-val">${links}${merged}</span>`;
  }

  const atbody = document.querySelector("#run-aus-table tbody");
  atbody.innerHTML = "";
  for (const au of run.analysis_units || []) {
    const files = parseJsonList(au.files);
    const tr = document.createElement("tr");
    tr.innerHTML =
      `<td>${escapeHtml(au.au_id)}</td><td>${files.length}</td>` +
      `<td>${escapeHtml(au.focus) || "—"}</td><td>${escapeHtml(au.description) || "—"}</td>`;
    atbody.appendChild(tr);
    const filesRow = document.createElement("tr");
    filesRow.className = "details-row";
    filesRow.innerHTML =
      `<td colspan="4"><details><summary>files</summary>` +
      `<div class="kv">${files.map(escapeHtml).join("<br>") || "—"}</div>` +
      `</details></td>`;
    atbody.appendChild(filesRow);
  }
  const ausPanel = atbody.closest("section");
  if (ausPanel) ausPanel.hidden = (run.analysis_units || []).length === 0;

  const vtbody = document.querySelector("#run-vulns-table tbody");
  vtbody.innerHTML = "";
  // Only vulnerabilities whose PoC reproduced are listed here.
  const allVulns = run.vulnerabilities || [];
  const dlLink = (path, label) =>
    `<a href="/api/history/${run.id}/file?path=${encodeURIComponent(path)}&download=true" download>${label}</a>`;
  for (const v of allVulns) {
    const tr = document.createElement("tr");
    const cwes = parseJsonList(v.cwe_ids).join(", ");
    const localDisclosure = v.disclosure_report_path
      ? dlLink(v.disclosure_report_path, "report") +
        (v.disclosure_zip_path ? ` ${dlLink(v.disclosure_zip_path, "zip")}` : "")
      : "—";
    const linked = v.disclosure;
    let registryDisclosure = "";
    if (v.disclosure_state === "active" && linked) {
      registryDisclosure =
        `<span class="badge badge-disc-${escapeHtml(linked.review_status)}">` +
        `${escapeHtml(linked.review_status)}</span> ` +
        `<a href="#/disclosures" data-disclosure-open="${escapeHtml(linked.dedupe_key)}">Open</a>`;
    } else if (v.disclosure_state === "trashed" && linked) {
      registryDisclosure =
        `<span class="badge badge-disc-rejected">in recycle bin</span> ` +
        `<a href="#/trash" data-disclosure-trash="${escapeHtml(linked.dedupe_key)}">Open</a>`;
    } else if (v.disclosure_missing_reason === "not_registered") {
      registryDisclosure =
        `<span class="dim">Registry missing</span> ` +
        `<button type="button" class="btn btn-compact" ` +
        `data-disclosure-register="${escapeHtml(v.vuln_id)}">Add</button>`;
    } else {
      registryDisclosure = `<span class="dim">Not created</span>`;
    }
    const disclosure =
      `<div class="run-disclosure-state">${registryDisclosure}</div>` +
      `<div class="run-disclosure-files">${localDisclosure}</div>`;
    tr.innerHTML =
      `<td>${escapeHtml(v.vuln_id)}</td><td class="sev-cell"></td><td>${escapeHtml(v.cvss_score ?? "—")}</td>` +
      `<td>${escapeHtml(cwes) || "—"}</td><td>${escapeHtml(v.title) || "—"}</td>` +
      `<td>${escapeHtml(v.poc_status) || "—"} ${terminalButtonHtml(run.id, v.vuln_id, v.title)}</td>` +
      `<td>${disclosure}</td>`;
    tr.querySelector(".sev-cell").appendChild(severityBadge(v.severity));
    vtbody.appendChild(tr);
    const details = document.createElement("tr");
    details.className = "details-row";
    details.innerHTML =
      `<td colspan="7"><details><summary>details</summary>` +
      `<div class="kv">Location: ${escapeHtml(v.location) || "—"}</div>` +
      `<div class="kv">Trigger: ${escapeHtml(v.trigger) || "—"}</div>` +
      `<div class="kv">Impact: ${escapeHtml(v.impact) || "—"}</div>` +
      `<div class="kv">Disclosure identity: ${escapeHtml(v.disclosure_project) || "—"} · ` +
      `<code>${escapeHtml(v.dedupe_key) || "—"}</code></div>` +
      (linked
        ? `<div class="kv">Current Disclosure title: ${escapeHtml(linked.title) || "—"}</div>`
        : "") +
      (v.poc_report_path
        ? `<div class="kv">PoC report: <a href="#" data-file="${escapeHtml(v.poc_report_path)}">${escapeHtml(v.poc_report_path)}</a></div>`
        : "") +
      `<pre class="raw-json">${escapeHtml(v.raw_json)}</pre></details></td>`;
    vtbody.appendChild(details);
  }
  if (allVulns.length === 0) {
    vtbody.innerHTML = `<tr><td colspan="7" class="dim">No reproduced vulnerabilities recorded.</td></tr>`;
  }

  // Wire file links to the history file endpoint.
  document.querySelectorAll("#view-run-detail a[data-file]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      viewHistoryFile(runId, a.getAttribute("data-file"));
    });
  });
  document.querySelectorAll("#view-run-detail [data-disclosure-open]").forEach((a) => {
    a.addEventListener("click", () => {
      disclosureFilter = "";
      $("disclosure-project").value = "";
      $("disclosure-search").value = a.dataset.disclosureOpen;
    });
  });
  document.querySelectorAll("#view-run-detail [data-disclosure-trash]").forEach((a) => {
    a.addEventListener("click", () => {
      $("trash-project").value = "";
      $("trash-search").value = a.dataset.disclosureTrash;
    });
  });
  document.querySelectorAll("#view-run-detail [data-disclosure-register]").forEach((button) => {
    button.addEventListener("click", async () => {
      button.disabled = true;
      setResumeMessage("Adding Disclosure to the registry…");
      try {
        const res = await fetch("/api/disclosures/from-history", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            run_id: Number(runId),
            vuln_id: button.dataset.disclosureRegister,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        await loadRunDetail(runId);
        setResumeMessage("Disclosure added to the registry.");
      } catch (error) {
        setResumeMessage(`Could not add Disclosure: ${error.message || error}`, true);
        button.disabled = false;
      }
    });
  });
  wireTerminalButtons($("view-run-detail"));
  void loadPlannerPanel(run.id);
}

let plannerLoadSeq = 0;

function setPlannerStatusMessage(message, isError = false) {
  const el = $("planner-status-message");
  if (!el) return;
  el.textContent = message || "";
  el.classList.toggle("error", Boolean(isError && message));
  el.classList.toggle("dim", !isError);
}

function plannerStatusBadgeClass(status) {
  const normalized = String(status || "").toLowerCase();
  if (normalized === "done" || normalized === "completed" || normalized === "approved" || normalized === "executed") {
    return "badge-done";
  }
  if (normalized === "running" || normalized === "in_progress" || normalized === "pending") {
    return "badge-running";
  }
  if (normalized === "failed" || normalized === "rejected" || normalized === "error") {
    return "badge-failed";
  }
  return "badge-idle";
}

function renderPlannerPanel(runId, data) {
  const panel = $("planner-panel");
  if (!panel) return;

  const workItems = Array.isArray(data.work_items) ? data.work_items : [];
  const workEdges = Array.isArray(data.work_edges) ? data.work_edges : [];
  const decisions = Array.isArray(data.decisions) ? data.decisions : [];
  const observations = Array.isArray(data.observations) ? data.observations : [];
  const metricsByModel =
    data.metrics_by_model && typeof data.metrics_by_model === "object"
      ? data.metrics_by_model
      : {};
  const modelEntries = Object.entries(metricsByModel);
  const outboxActions = Array.isArray(data.outbox_actions) ? data.outbox_actions : [];
  const pendingOutbox = outboxActions.filter((a) => a.status === "pending").length;

  const hasAnyData =
    workItems.length > 0 ||
    workEdges.length > 0 ||
    decisions.length > 0 ||
    observations.length > 0 ||
    modelEntries.length > 0 ||
    outboxActions.length > 0;
  panel.hidden = !hasAnyData;
  if (!hasAnyData) return;

  const summaryItems = [
    { label: "Work items", value: workItems.length, highlight: false },
    { label: "Edges", value: workEdges.length, highlight: false },
    { label: "Decisions", value: decisions.length, highlight: false },
    { label: "Observations", value: observations.length, highlight: false },
    { label: "Pending outbox", value: pendingOutbox, highlight: pendingOutbox > 0 },
  ];
  const summaryEl = $("planner-summary");
  if (summaryEl) {
    summaryEl.innerHTML = summaryItems
      .map(
        (item) =>
          `<span class="planner-stat${item.highlight ? " planner-stat-warn" : ""}">` +
          `${escapeHtml(item.label)}: <strong>${escapeHtml(String(item.value))}</strong></span>`
      )
      .join("");
  }

  const wiBody = document.querySelector("#planner-work-items-table tbody");
  if (wiBody) {
    if (workItems.length === 0) {
      wiBody.innerHTML = `<tr><td colspan="6" class="dim">No work items recorded.</td></tr>`;
    } else {
      wiBody.innerHTML = workItems
        .map((item) => {
          const subject = item.subject_id
            ? item.subject_type
              ? `${item.subject_type}:${item.subject_id}`
              : item.subject_id
            : "—";
          const attempts = `${item.attempts ?? 0}/${item.max_attempts ?? 0}`;
          const badgeClass = plannerStatusBadgeClass(item.status);
          return (
            `<tr>` +
            `<td><code>${escapeHtml(item.work_item_id)}</code></td>` +
            `<td>${escapeHtml(item.stage)}</td>` +
            `<td>${escapeHtml(item.kind || "—")}</td>` +
            `<td><code>${escapeHtml(subject)}</code></td>` +
            `<td><span class="badge ${escapeHtml(badgeClass)}">${escapeHtml(item.status || "—")}</span></td>` +
            `<td>${escapeHtml(attempts)}</td>` +
            `</tr>`
          );
        })
        .join("");
    }
  }

  const edgesList = $("planner-work-edges");
  if (edgesList) {
    if (workEdges.length === 0) {
      edgesList.innerHTML = `<li class="dim">No work-graph edges recorded.</li>`;
    } else {
      edgesList.innerHTML = workEdges
        .map(
          (edge) =>
            `<li><code>${escapeHtml(edge.src_id)}</code> &rarr; <code>${escapeHtml(edge.dst_id)}</code> ` +
            `<span class="dim">(${escapeHtml(edge.relation)})</span></li>`
        )
        .join("");
    }
  }

  const decBody = document.querySelector("#planner-decisions-table tbody");
  if (decBody) {
    if (decisions.length === 0) {
      decBody.innerHTML = `<tr><td colspan="5" class="dim">No planner decisions recorded.</td></tr>`;
    } else {
      decBody.innerHTML = decisions
        .map((dec) => {
          const emitted = Array.isArray(dec.intent_ids) ? dec.intent_ids.length : 0;
          const suppressed = Array.isArray(dec.suppressed) ? dec.suppressed.length : 0;
          return (
            `<tr>` +
            `<td><code>${escapeHtml(dec.decision_id)}</code></td>` +
            `<td>${escapeHtml(dec.rule || "—")}</td>` +
            `<td>${escapeHtml(dec.reason || "—")}</td>` +
            `<td>${escapeHtml(String(emitted))}</td>` +
            `<td>${escapeHtml(String(suppressed))}</td>` +
            `</tr>`
          );
        })
        .join("");
    }
  }

  const modelBody = document.querySelector("#planner-models-table tbody");
  if (modelBody) {
    if (modelEntries.length === 0) {
      modelBody.innerHTML = `<tr><td colspan="5" class="dim">No per-model intent metrics recorded.</td></tr>`;
    } else {
      modelBody.innerHTML = modelEntries
        .map(([model, stats]) => {
          const intents = Number(stats?.intents ?? 0);
          const latencyMs = Number(stats?.total_latency_ms ?? 0);
          const inTok = Number(stats?.input_tokens ?? 0);
          const outTok = Number(stats?.output_tokens ?? 0);
          const costUsd = Number(stats?.cost_usd ?? 0);
          return (
            `<tr>` +
            `<td><code>${escapeHtml(model || "(unknown)")}</code></td>` +
            `<td>${escapeHtml(String(intents))}</td>` +
            `<td>${escapeHtml(latencyMs.toFixed(1))}</td>` +
            `<td>${escapeHtml(`${inTok.toLocaleString()} / ${outTok.toLocaleString()}`)}</td>` +
            `<td>${escapeHtml(`$${costUsd.toFixed(4)}`)}</td>` +
            `</tr>`
          );
        })
        .join("");
    }
  }

  const outboxBody = document.querySelector("#planner-outbox-table tbody");
  if (outboxBody) {
    if (outboxActions.length === 0) {
      outboxBody.innerHTML = `<tr><td colspan="6" class="dim">No HITL outbox actions queued.</td></tr>`;
    } else {
      outboxBody.innerHTML = outboxActions
        .map((action) => {
          const badgeClass = plannerStatusBadgeClass(action.status);
          const isPending = action.status === "pending";
          const actionCell = isPending
            ? `<div class="planner-outbox-actions">` +
              `<button type="button" class="btn btn-compact btn-outbox-approve" ` +
              `data-outbox-action="${escapeHtml(action.action_id)}" data-outbox-decision="approved">Approve</button>` +
              `<button type="button" class="btn btn-compact btn-outbox-reject" ` +
              `data-outbox-action="${escapeHtml(action.action_id)}" data-outbox-decision="rejected">Reject</button>` +
              `</div>`
            : `<span class="dim">${escapeHtml(action.decision_note || action.error || "—")}</span>`;
          return (
            `<tr>` +
            `<td><code>${escapeHtml(action.action_id)}</code></td>` +
            `<td>${escapeHtml(action.action_kind || "—")}</td>` +
            `<td><code>${escapeHtml(action.target || "—")}</code></td>` +
            `<td><span class="badge ${escapeHtml(badgeClass)}">${escapeHtml(action.status || "—")}</span></td>` +
            `<td>${escapeHtml(action.reviewer || "—")}</td>` +
            `<td>${actionCell}</td>` +
            `</tr>`
          );
        })
        .join("");

      outboxBody.querySelectorAll("button[data-outbox-action]").forEach((btn) => {
        btn.addEventListener("click", () => {
          void submitOutboxDecision(
            runId,
            btn.dataset.outboxAction,
            btn.dataset.outboxDecision,
            btn.closest("tr")
          );
        });
      });
    }
  }
}

async function submitOutboxDecision(runId, actionId, decision, rowEl) {
  const reviewerInput = $("planner-outbox-reviewer");
  const noteInput = $("planner-outbox-note");
  const reviewer = (reviewerInput ? reviewerInput.value : "").trim();
  const note = (noteInput ? noteInput.value : "").trim();
  if (!reviewer) {
    setPlannerStatusMessage("Enter a reviewer name before deciding an outbox action.", true);
    if (reviewerInput) reviewerInput.focus();
    return;
  }
  const rowButtons = rowEl ? Array.from(rowEl.querySelectorAll("button[data-outbox-action]")) : [];
  rowButtons.forEach((b) => {
    b.disabled = true;
  });
  setPlannerStatusMessage(`Submitting ${decision} for ${actionId}…`);
  try {
    const res = await fetch(
      `/api/runs/${encodeURIComponent(runId)}/outbox/${encodeURIComponent(actionId)}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision, reviewer, note }),
      }
    );
    const payload = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(payload.detail || `HTTP ${res.status}`);
    }
    if (noteInput) noteInput.value = "";
    await loadPlannerPanel(runId);
    setPlannerStatusMessage(`Outbox action ${actionId} marked ${decision}.`);
  } catch (error) {
    setPlannerStatusMessage(
      `Could not update outbox action ${actionId}: ${error.message || error}`,
      true
    );
    rowButtons.forEach((b) => {
      b.disabled = false;
    });
  }
}

async function loadPlannerPanel(runId) {
  if (runId === null || runId === undefined || runId === "") return;
  const seq = ++plannerLoadSeq;
  try {
    const res = await fetch(`/api/runs/${encodeURIComponent(runId)}/planner`);
    if (seq !== plannerLoadSeq || String(detailRunId) !== String(runId)) return;
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `HTTP ${res.status}`);
    }
    const data = await res.json();
    if (seq !== plannerLoadSeq || String(detailRunId) !== String(runId)) return;
    setPlannerStatusMessage("");
    renderPlannerPanel(runId, data);
  } catch (error) {
    if (seq !== plannerLoadSeq || String(detailRunId) !== String(runId)) return;
    const panel = $("planner-panel");
    if (panel && !panel.hidden) {
      setPlannerStatusMessage(
        `Failed to load planner state: ${error.message || error}`,
        true
      );
    }
  }
}

const plannerRefreshBtn = $("btn-planner-refresh");
if (plannerRefreshBtn) {
  plannerRefreshBtn.addEventListener("click", () => {
    if (detailRunId !== null && detailRunId !== undefined) {
      void loadPlannerPanel(detailRunId);
    }
  });
}

function escapeHtml(text) {
  // textContent/innerHTML escapes only &, <, > and \u00a0 — not quotes — so it
  // is unsafe in the attribute-value positions this helper feeds. Escape the
  // full HTML metacharacter set explicitly.
  return String(text ?? "").replace(
    /[&<>"']/g,
    (char) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[char]
  );
}

async function viewHistoryFile(runId, path) {
  const panel = $("history-viewer-panel");
  try {
    const res = await fetch(
      `/api/history/${runId}/file?path=${encodeURIComponent(path)}`
    );
    const text = await res.text();
    $("history-viewer-title").textContent = path;
    $("history-viewer-content").textContent = res.ok ? text : `Error: ${text}`;
    panel.hidden = false;
    panel.scrollIntoView({ behavior: "smooth" });
  } catch (e) {
    $("history-viewer-title").textContent = path;
    $("history-viewer-content").textContent = `Error: ${e}`;
    panel.hidden = false;
  }
}

// ── Target merged view ──────────────────────────────────────────────────────
async function loadTargetView(targetKey) {
  let data;
  try {
    const res = await fetch(`/api/target/${encodeURIComponent(targetKey)}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    data = await res.json();
  } catch (e) {
    $("target-title").textContent = "Target";
    $("target-meta").innerHTML = `<span class="error">Failed to load: ${escapeHtml(String(e))}</span>`;
    return;
  }
  const runs = data.runs || [];
  const first = runs[0] || {};
  $("target-title").textContent =
    `Target: ${repoDisplay(first)} @ ${(first.commit || "").slice(0, 10)}`;
  const totalVulns = (data.vulnerabilities || []).length;
  const totalAus = (data.analysis_units || []).length;
  const meta = [
    ["Repo", first.repo_name || "—"],
    ["Branch", first.branch || "—"],
    ["Commit", first.commit ? first.commit.slice(0, 10) : "—"],
    [
      "Runs",
      runs
        .map(
          (r) =>
            `<a href="#/run/${escapeHtml(r.id)}" class="related-run-link">` +
            `#${escapeHtml(r.id)}</a>`
        )
        .join(" "),
    ],
    ["Reproduced vulnerabilities", String(totalVulns)],
    ["Merged analysis units", String(totalAus)],
  ];
  $("target-meta").innerHTML = meta
    .map(([k, v]) => `<span class="meta-key">${escapeHtml(k)}</span><span class="meta-val">${k === "Runs" ? v : escapeHtml(v)}</span>`)
    .join("");

  $("target-vuln-count").textContent = `(${totalVulns} across ${runs.length} runs)`;
  const tbody = document.querySelector("#target-vulns-table tbody");
  tbody.innerHTML = "";
  for (const v of data.vulnerabilities || []) {
    const tr = document.createElement("tr");
    const cwes = parseJsonList(v.cwe_ids).join(", ");
    tr.innerHTML =
      `<td><a href="#/run/${escapeHtml(v.run_id)}" class="related-run-link">#${escapeHtml(v.run_id)}</a></td>` +
      `<td>${escapeHtml(v.vuln_id)}</td><td class="sev-cell"></td>` +
      `<td>${escapeHtml(v.cvss_score ?? "—")}</td><td>${escapeHtml(cwes) || "—"}</td>` +
      `<td>${escapeHtml(v.title) || "—"}</td>` +
      `<td>${escapeHtml(v.poc_status) || "—"} ${terminalButtonHtml(v.run_id, v.vuln_id, v.title)}</td>`;
    tr.querySelector(".sev-cell").appendChild(severityBadge(v.severity));
    tbody.appendChild(tr);
  }
  if (totalVulns === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="dim">No reproduced vulnerabilities recorded.</td></tr>`;
  }
  wireTerminalButtons($("view-target"));

  $("target-au-count").textContent = `(${totalAus} distinct units)`;
  const auTbody = document.querySelector("#target-aus-table tbody");
  auTbody.innerHTML = "";
  for (const au of data.analysis_units || []) {
    const files = parseJsonList(au.files);
    const sourceRuns = [
      ...new Set((au.source_units || []).map((source) => source.run_id)),
    ];
    const sourceLinks = sourceRuns
      .map(
        (id) =>
          `<a href="#/run/${escapeHtml(id)}" class="related-run-link">` +
          `#${escapeHtml(id)}</a>`
      )
      .join(" ");
    const tr = document.createElement("tr");
    tr.innerHTML =
      `<td>${escapeHtml(au.au_id)}</td><td>${sourceLinks || "—"}</td><td>${files.length}</td>` +
      `<td>${escapeHtml(au.focus) || "—"}</td><td>${escapeHtml(au.description) || "—"}</td>`;
    auTbody.appendChild(tr);
    const filesRow = document.createElement("tr");
    filesRow.className = "details-row";
    filesRow.innerHTML =
      `<td colspan="5"><details><summary>files</summary>` +
      `<div class="kv">${files.map(escapeHtml).join("<br>") || "—"}</div>` +
      `</details></td>`;
    auTbody.appendChild(filesRow);
  }
  if (totalAus === 0) {
    auTbody.innerHTML = `<tr><td colspan="5" class="dim">No analysis units recorded.</td></tr>`;
  }
}

function sortedTableEntries(entries, state, valueFor) {
  if (!state.key) return [...entries];
  return entries
    .map((entry, index) => ({ entry, index }))
    .sort((left, right) => {
      const a = valueFor(left.entry, state.key);
      const b = valueFor(right.entry, state.key);
      const aEmpty = a === null || a === undefined || a === "";
      const bEmpty = b === null || b === undefined || b === "";
      if (aEmpty !== bEmpty) return aEmpty ? 1 : -1;
      let compared = 0;
      if (typeof a === "number" && typeof b === "number") {
        compared = a - b;
      } else {
        compared = tableCollator.compare(String(a ?? ""), String(b ?? ""));
      }
      if (compared === 0) return left.index - right.index;
      return state.direction === "descending" ? -compared : compared;
    })
    .map(({ entry }) => entry);
}

function updateSortIndicators(tableId, state) {
  const table = $(tableId);
  for (const button of table.querySelectorAll(".sort-button")) {
    const th = button.closest("th");
    th.setAttribute(
      "aria-sort",
      button.dataset.sort === state.key ? state.direction : "none"
    );
  }
}

function wireSortableTable(tableId, state, reload) {
  const table = $(tableId);
  for (const button of table.querySelectorAll(".sort-button")) {
    button.addEventListener("click", () => {
      const key = button.dataset.sort;
      if (state.key === key) {
        state.direction =
          state.direction === "ascending" ? "descending" : "ascending";
      } else {
        state.key = key;
        state.direction = "ascending";
      }
      updateSortIndicators(tableId, state);
      reload();
    });
  }
  updateSortIndicators(tableId, state);
}

function wireResizableTable(tableId) {
  const table = $(tableId);
  if (!table || table.classList.contains("resizable-table")) return;
  const headers = [...(table.tHead?.rows[0]?.cells || [])];
  if (headers.length < 2) return;
  let colgroup = table.querySelector(":scope > colgroup");
  if (!colgroup) {
    colgroup = document.createElement("colgroup");
    headers.forEach(() => colgroup.appendChild(document.createElement("col")));
    table.insertBefore(colgroup, table.tHead);
  }
  const columns = [...colgroup.children];
  if (columns.length !== headers.length) return;

  if (!table.parentElement.classList.contains("table-shell")) {
    const shell = document.createElement("div");
    shell.className = "table-shell";
    shell.tabIndex = 0;
    shell.setAttribute(
      "aria-label",
      table.closest("section")?.querySelector("h2")?.textContent.trim() || "Table"
    );
    table.before(shell);
    shell.appendChild(table);
  }
  table.classList.add("resizable-table");
  table.style.setProperty("--table-column-count", headers.length);

  const columnWidths = () =>
    headers.map((header) => header.getBoundingClientRect().width);

  const applyWidths = (widths) => {
    const total = widths.reduce((sum, width) => sum + width, 0);
    if (total <= 0) return;
    // Freeze the measured auto layout only after a manual adjustment. Ratios
    // keep the user's allocation responsive to the available viewport width.
    table.classList.add("resizable-table--manual");
    columns.forEach((column, index) => {
      column.style.width = `${(widths[index] / total) * 100}%`;
    });
  };

  const resetWidths = () => {
    table.classList.remove("resizable-table--manual");
    columns.forEach((column) => column.style.removeProperty("width"));
  };

  const resizeBoundary = (index, startWidths, delta) => {
    const widths = [...startWidths];
    const direction = delta >= 0 ? 1 : -1;
    const growing = direction > 0 ? index : index + 1;
    let remaining = Math.abs(delta);
    // Borrow from further columns when the immediate neighbour is already at
    // its minimum (for example AU next to Files), keeping every divider useful.
    for (
      let donor = direction > 0 ? index + 1 : index;
      donor >= 0 && donor < widths.length && remaining > 0;
      donor += direction
    ) {
      const minimum = Math.min(56, startWidths[donor]);
      const taken = Math.min(remaining, Math.max(0, widths[donor] - minimum));
      widths[donor] -= taken;
      widths[growing] += taken;
      remaining -= taken;
    }
    applyWidths(widths);
  };

  headers.slice(0, -1).forEach((header, index) => {
    const resizer = document.createElement("span");
    resizer.className = "column-resizer";
    resizer.tabIndex = 0;
    resizer.setAttribute("role", "separator");
    resizer.setAttribute("aria-orientation", "vertical");
    resizer.setAttribute(
      "aria-label",
      `Resize ${header.textContent.trim() || "selection"} column`
    );
    resizer.title = "Drag or use arrow keys to resize; double-click or press Home for automatic widths";
    header.appendChild(resizer);
    resizer.addEventListener("click", (event) => event.stopPropagation());

    resizer.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      event.preventDefault();
      event.stopPropagation();
      const startX = event.clientX;
      const startWidths = columnWidths();
      resizer.setPointerCapture(event.pointerId);
      document.body.classList.add("column-resizing");

      const move = (moveEvent) => {
        if (moveEvent.pointerId !== event.pointerId) return;
        resizeBoundary(index, startWidths, moveEvent.clientX - startX);
      };
      const finish = (finishEvent) => {
        if (finishEvent.pointerId !== event.pointerId) return;
        resizer.removeEventListener("pointermove", move);
        resizer.removeEventListener("pointerup", finish);
        resizer.removeEventListener("pointercancel", finish);
        resizer.removeEventListener("lostpointercapture", finish);
        if (resizer.hasPointerCapture(event.pointerId)) {
          resizer.releasePointerCapture(event.pointerId);
        }
        document.body.classList.remove("column-resizing");
      };
      resizer.addEventListener("pointermove", move);
      resizer.addEventListener("pointerup", finish);
      resizer.addEventListener("pointercancel", finish);
      resizer.addEventListener("lostpointercapture", finish);
    });

    resizer.addEventListener("keydown", (event) => {
      if (event.key === "Home") {
        event.preventDefault();
        resetWidths();
        return;
      }
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      resizeBoundary(
        index,
        columnWidths(),
        event.key === "ArrowLeft" ? -12 : 12
      );
    });

    resizer.addEventListener("dblclick", (event) => {
      event.preventDefault();
      event.stopPropagation();
      resetWidths();
    });
  });
}

function disclosureSortValue(entry, key) {
  const values = {
    status: entry.review_status,
    project: entry.project,
    title: entry.title,
    cve: (entry.cves || []).map((cve) => cve.cve_id).join(" "),
    cwe: entry.cwe,
    commit: entry.audited_commit,
    date: entry.audit_finished_date,
  };
  return values[key] ?? "";
}

function cveSortValue(entry, key) {
  const severityRank = { low: 1, medium: 2, high: 3, critical: 4 };
  const values = {
    cve: entry.cve_id,
    project: entry.project,
    score: entry.cvss_score,
    severity: severityRank[entry.severity] || 0,
    public: (entry.references || [])
      .map((reference) => `${reference.label} ${reference.url}`)
      .join(" ") || entry.cve_url,
    local: (entry.local_disclosures || [])
      .map((disclosure) => disclosure.title || disclosure.dedupe_key)
      .join(" "),
  };
  return values[key] ?? "";
}

function disclosureArtifactUrl(entry, artifact) {
  if (!entry || !Number.isInteger(artifact?.index)) return "";
  const params = new URLSearchParams({
    project: entry.project,
    dedupe_key: entry.dedupe_key,
    artifact: String(artifact.index),
  });
  return `/api/disclosures/artifact?${params}`;
}

function evidenceReference(entries, label) {
  for (const entry of entries || []) {
    const artifact = (entry.artifacts || []).find((item) => item.label === label);
    if (artifact) return { entry, artifact };
  }
  return null;
}

function appendEvidenceActionButtons(container, entries, title) {
  const graphReference = evidenceReference(entries, TRIGGER_GRAPH_ARTIFACT);
  const graphButton = document.createElement("button");
  graphButton.type = "button";
  graphButton.className = "btn btn-graph";
  graphButton.textContent = "Graph";
  graphButton.disabled = graphReference === null;
  graphButton.title = graphReference
    ? "Open the interactive PoC trigger graph"
    : DISCLOSURE_MISSING_REASONS.graph;
  graphButton.setAttribute(
    "aria-label",
    graphReference
      ? `Open trigger graph for ${title}`
      : `Graph unavailable for ${title}: ${DISCLOSURE_MISSING_REASONS.graph}`
  );
  if (graphReference) {
    graphButton.addEventListener("click", () =>
      openTriggerGraph(
        graphReference.entry,
        graphReference.artifact,
        title
      )
    );
  }
  container.appendChild(graphButton);

  const asanReference = evidenceReference(entries, ASAN_REPORT_ARTIFACT);
  const asanButton = document.createElement("button");
  asanButton.type = "button";
  asanButton.className = "btn btn-asan";
  asanButton.textContent = "ASan";
  asanButton.disabled = asanReference === null;
  asanButton.title = asanReference
    ? "Open the captured AddressSanitizer report"
    : DISCLOSURE_MISSING_REASONS.asan;
  asanButton.setAttribute(
    "aria-label",
    asanReference
      ? `Open ASan report for ${title}`
      : `ASan unavailable for ${title}: ${DISCLOSURE_MISSING_REASONS.asan}`
  );
  if (asanReference) {
    asanButton.addEventListener("click", () =>
      openAsanReport(asanReference.entry, asanReference.artifact, title)
    );
  }
  container.appendChild(asanButton);
}

function createSvgElement(tag, attributes = {}) {
  const element = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attributes)) {
    element.setAttribute(name, String(value));
  }
  return element;
}

function graphText(value, fallback = "—") {
  return typeof value === "string" && value.trim() ? value.trim() : fallback;
}

function shortenedGraphText(value, length) {
  const text = graphText(value, "");
  return text.length > length ? `${text.slice(0, length - 1)}…` : text;
}

function appendGraphDetail(details, label, value) {
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  dd.textContent = graphText(value);
  details.append(dt, dd);
}

function renderTriggerGraphNodeDetails(graph, node) {
  const details = $("trigger-graph-details");
  details.replaceChildren();
  const heading = document.createElement("h3");
  heading.textContent = graphText(node.function);
  const role = document.createElement("span");
  const roleName = TRIGGER_GRAPH_ROLES.has(node.role) ? node.role : "propagation";
  role.className = `badge graph-role graph-role-${roleName}`;
  role.textContent = roleName;
  const fields = document.createElement("dl");
  appendGraphDetail(fields, "Location", node.location);
  appendGraphDetail(fields, "Function logic", node.description);
  appendGraphDetail(fields, "Runtime evidence", node.evidence);
  appendGraphDetail(fields, "PoC trigger", graph.trigger);
  appendGraphDetail(fields, "Evidence basis", graph.evidence_basis);
  details.append(heading, role, fields);

  const parameterHeading = document.createElement("h4");
  parameterHeading.textContent = "Key parameters";
  details.appendChild(parameterHeading);
  const parameterList = document.createElement("div");
  parameterList.className = "graph-parameter-list";
  for (const parameter of node.key_parameters || []) {
    const item = document.createElement("div");
    item.className = "graph-parameter";
    const name = document.createElement("strong");
    name.textContent = graphText(parameter.name);
    item.appendChild(name);
    for (const [label, value] of [
      ["Value", parameter.value],
      ["Origin", parameter.origin],
      ["Security role", parameter.security_role],
      ["Meaning", parameter.description],
    ]) {
      if (!graphText(value, "")) continue;
      const line = document.createElement("span");
      line.textContent = `${label}: ${value}`;
      item.appendChild(line);
    }
    parameterList.appendChild(item);
  }
  if (!parameterList.childElementCount) {
    const empty = document.createElement("p");
    empty.className = "dim";
    empty.textContent = "No key parameters were recorded for this frame.";
    parameterList.appendChild(empty);
  }
  details.appendChild(parameterList);
}

function triggerGraphLayout(graph) {
  const nodeById = new Map(graph.nodes.map((node) => [node.id, node]));
  const outgoing = new Map(graph.nodes.map((node) => [node.id, []]));
  const indegree = new Map(graph.nodes.map((node) => [node.id, 0]));
  for (const edge of graph.edges) {
    if (!nodeById.has(edge.from) || !nodeById.has(edge.to)) continue;
    outgoing.get(edge.from).push(edge.to);
    indegree.set(edge.to, indegree.get(edge.to) + 1);
  }
  const depths = new Map();
  const queue = graph.nodes
    .filter((node) => indegree.get(node.id) === 0)
    .map((node) => node.id);
  for (const nodeId of queue) depths.set(nodeId, 0);
  let cursor = 0;
  while (cursor < queue.length) {
    const nodeId = queue[cursor++];
    for (const target of outgoing.get(nodeId)) {
      depths.set(target, Math.max(depths.get(target) || 0, depths.get(nodeId) + 1));
      indegree.set(target, indegree.get(target) - 1);
      if (indegree.get(target) === 0) queue.push(target);
    }
  }
  let fallbackDepth = Math.max(0, ...depths.values()) + 1;
  for (const node of graph.nodes) {
    if (!depths.has(node.id)) depths.set(node.id, fallbackDepth++);
  }
  const levels = new Map();
  for (const node of graph.nodes) {
    const depth = depths.get(node.id);
    if (!levels.has(depth)) levels.set(depth, []);
    levels.get(depth).push(node);
  }
  return { nodeById, levels };
}

function renderTriggerGraph(graph) {
  if (
    !graph ||
    graph.schema_version !== 1 ||
    !Array.isArray(graph.nodes) ||
    !graph.nodes.length ||
    graph.nodes.length > 128 ||
    !Array.isArray(graph.edges) ||
    graph.edges.length > 256
  ) {
    throw new Error("The trigger graph does not match the supported schema.");
  }
  const ids = new Set();
  for (const node of graph.nodes) {
    if (!node || typeof node.id !== "string" || ids.has(node.id)) {
      throw new Error("The trigger graph contains invalid or duplicate node IDs.");
    }
    ids.add(node.id);
  }

  const svg = $("trigger-graph-svg");
  svg.replaceChildren();
  const { nodeById, levels } = triggerGraphLayout(graph);
  const nodeWidth = 246;
  const nodeHeight = 88;
  const horizontalGap = 54;
  const verticalGap = 76;
  const padding = 40;
  const orderedLevels = [...levels.entries()].sort((a, b) => a[0] - b[0]);
  const maxLevelSize = Math.max(...orderedLevels.map(([, nodes]) => nodes.length));
  const width = Math.max(
    760,
    padding * 2 + maxLevelSize * nodeWidth + (maxLevelSize - 1) * horizontalGap
  );
  const height = Math.max(
    420,
    padding * 2 + orderedLevels.length * nodeHeight +
      (orderedLevels.length - 1) * verticalGap
  );
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("width", String(width));
  svg.setAttribute("height", String(height));

  const definitions = createSvgElement("defs");
  const marker = createSvgElement("marker", {
    id: "trigger-graph-arrow",
    markerWidth: 8,
    markerHeight: 8,
    refX: 7,
    refY: 4,
    orient: "auto",
    markerUnits: "strokeWidth",
  });
  marker.appendChild(createSvgElement("path", { d: "M0,0 L8,4 L0,8 z", fill: "#566474" }));
  definitions.appendChild(marker);
  svg.appendChild(definitions);

  const positions = new Map();
  orderedLevels.forEach(([, nodes], depth) => {
    const levelWidth = nodes.length * nodeWidth + (nodes.length - 1) * horizontalGap;
    const startX = (width - levelWidth) / 2;
    nodes.forEach((node, index) => {
      positions.set(node.id, {
        x: startX + index * (nodeWidth + horizontalGap),
        y: padding + depth * (nodeHeight + verticalGap),
      });
    });
  });

  for (const edge of graph.edges) {
    const source = positions.get(edge.from);
    const target = positions.get(edge.to);
    if (!source || !target) continue;
    const x1 = source.x + nodeWidth / 2;
    const y1 = source.y + nodeHeight;
    const x2 = target.x + nodeWidth / 2;
    const y2 = target.y;
    const middle = (y1 + y2) / 2;
    const path = createSvgElement("path", {
      d: `M${x1},${y1} C${x1},${middle} ${x2},${middle} ${x2},${y2}`,
      class: edge.attacker_controlled
        ? "trigger-graph-edge trigger-graph-edge-attacker"
        : "trigger-graph-edge",
      "marker-end": "url(#trigger-graph-arrow)",
    });
    const title = createSvgElement("title");
    title.textContent = [edge.label, edge.condition].filter(Boolean).join(" — ");
    path.appendChild(title);
    svg.appendChild(path);
    const label = createSvgElement("text", {
      x: (x1 + x2) / 2,
      y: middle - 6,
      class: "trigger-graph-edge-label",
    });
    label.textContent = shortenedGraphText(edge.label, 32);
    svg.appendChild(label);
  }

  let selectedGroup = null;
  const selectNode = (node, group) => {
    selectedGroup?.classList.remove("trigger-graph-node-selected");
    selectedGroup = group;
    group.classList.add("trigger-graph-node-selected");
    renderTriggerGraphNodeDetails(graph, node);
  };
  const groupsByNodeId = new Map();
  for (const node of graph.nodes) {
    const position = positions.get(node.id);
    const role = TRIGGER_GRAPH_ROLES.has(node.role) ? node.role : "propagation";
    const group = createSvgElement("g", {
      class: `trigger-graph-node trigger-graph-node-${role}`,
      transform: `translate(${position.x},${position.y})`,
      role: "button",
      tabindex: 0,
      "aria-label": `${node.function}, ${role}`,
    });
    group.appendChild(createSvgElement("rect", {
      width: nodeWidth,
      height: nodeHeight,
      rx: 4,
    }));
    for (const [textValue, y, className] of [
      [shortenedGraphText(node.function, 35), 25, "trigger-graph-node-function"],
      [role, 48, "trigger-graph-node-role"],
      [shortenedGraphText(node.location, 41), 69, "trigger-graph-node-location"],
    ]) {
      const text = createSvgElement("text", { x: 13, y, class: className });
      text.textContent = textValue;
      group.appendChild(text);
    }
    group.addEventListener("click", () => selectNode(node, group));
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        selectNode(node, group);
        event.preventDefault();
      }
    });
    svg.appendChild(group);
    groupsByNodeId.set(node.id, group);
  }
  const preferred = graph.nodes.find((node) =>
    ["trigger", "source", "source-and-sink"].includes(node.role)
  ) || graph.nodes[0];
  const preferredGroup = groupsByNodeId.get(preferred.id);
  if (preferredGroup) selectNode(nodeById.get(preferred.id), preferredGroup);
}

async function openTriggerGraph(entry, artifact, title) {
  const sequence = ++triggerGraphLoadSequence;
  const dialog = $("trigger-graph-dialog");
  $("trigger-graph-title").textContent = `PoC trigger graph — ${title}`;
  $("trigger-graph-meta").textContent = `${entry.project} · ${entry.dedupe_key}`;
  $("trigger-graph-message").textContent = "Loading trigger graph…";
  $("trigger-graph-layout").hidden = true;
  if (!dialog.open) dialog.showModal();
  try {
    const res = await fetch(disclosureArtifactUrl(entry, artifact));
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const contentLength = Number(res.headers.get("content-length") || 0);
    if (contentLength > 2 * 1024 * 1024) throw new Error("Graph artifact is too large.");
    const graph = await res.json();
    if (sequence !== triggerGraphLoadSequence) return;
    renderTriggerGraph(graph);
    $("trigger-graph-message").textContent =
      `${graph.nodes.length} functions · ${graph.edges.length} call edges`;
    $("trigger-graph-layout").hidden = false;
  } catch (error) {
    if (sequence !== triggerGraphLoadSequence) return;
    $("trigger-graph-message").textContent =
      `Unable to display trigger graph: ${error.message || error}`;
  }
}

async function openAsanReport(entry, artifact, title) {
  const sequence = ++asanReportLoadSequence;
  const dialog = $("asan-report-dialog");
  $("asan-report-title").textContent = `AddressSanitizer report — ${title}`;
  $("asan-report-meta").textContent = `${entry.project} · ${entry.dedupe_key}`;
  $("asan-report-message").textContent = "Loading ASan report…";
  $("asan-report-content").hidden = true;
  if (!dialog.open) dialog.showModal();
  try {
    const res = await fetch(disclosureArtifactUrl(entry, artifact));
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const contentLength = Number(res.headers.get("content-length") || 0);
    if (contentLength > 8 * 1024 * 1024) throw new Error("ASan report is too large.");
    const report = await res.text();
    if (sequence !== asanReportLoadSequence) return;
    if (report.length > 8 * 1024 * 1024) throw new Error("ASan report is too large.");
    $("asan-report-content").textContent = report;
    $("asan-report-content").hidden = false;
    $("asan-report-message").textContent =
      `${report.split(/\r?\n/).length} lines · captured Stage 5 evidence`;
  } catch (error) {
    if (sequence !== asanReportLoadSequence) return;
    $("asan-report-message").textContent =
      `Unable to display ASan report: ${error.message || error}`;
  }
}

$("btn-trigger-graph-close").addEventListener("click", () => {
  triggerGraphLoadSequence += 1;
  $("trigger-graph-dialog").close();
});

$("btn-asan-report-close").addEventListener("click", () => {
  asanReportLoadSequence += 1;
  $("asan-report-dialog").close();
});

// ── Disclosures view ────────────────────────────────────────────────────────
const DISCLOSED_STATUSES = [
  "unreviewed",
  "reported",
  "confirmed",
  "rejected",
  "duplicated",
  "triage",
  "bug",
  "slop",
];
let disclosureFilter = "";
let disclosureLoadSequence = 0;
let disclosureSearchTimer = null;
let trashLoadSequence = 0;
let trashSearchTimer = null;
let trashVisibleEntries = [];
const trashSelectedEntries = new Map();

async function loadDisclosures() {
  const sequence = ++disclosureLoadSequence;
  const project = $("disclosure-project").value;
  const search = $("disclosure-search").value.trim();
  const params = new URLSearchParams();
  if (disclosureFilter) params.set("status", disclosureFilter);
  if (project) params.set("project", project);
  if (search) params.set("q", search);
  const tbody = document.querySelector("#disclosures-table tbody");
  tbody.innerHTML = "";
  try {
    const res = await fetch(`/api/disclosures?${params}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (sequence !== disclosureLoadSequence) return;
    renderDisclosureChips(data.counts || {});
    renderProjectOptions(data.projects || []);
    const entries = sortedTableEntries(
      data.entries || [],
      disclosureSort,
      disclosureSortValue
    );
    updateSortIndicators("disclosures-table", disclosureSort);
    $("disclosure-count").textContent = search
      ? `${entries.length} match${entries.length === 1 ? "" : "es"}`
      : `${entries.length} record${entries.length === 1 ? "" : "s"}`;
    for (const e of entries) {
      const cves = (e.cves || [])
        .map((cve) => externalLinkHtml(cve.cve_id, cve.cve_url))
        .join("");
      const poc = e.terminal
        ? disclosureTerminalButtonHtml(e)
        : e.poc
          ? terminalButtonHtml(e.poc.run_id, e.poc.vuln_id, e.poc.title)
          : unavailableActionButtonHtml(
              "Terminal",
              "btn-terminal",
              DISCLOSURE_MISSING_REASONS.terminal
            );
      const tr = document.createElement("tr");
      tr.className = "record-row";
      tr.innerHTML =
        `<td class="status-cell"></td><td class="project-cell">${escapeHtml(e.project)}</td>` +
        `<td class="title-cell">${escapeHtml(e.title) || "—"}</td>` +
        `<td class="identity-cell"><span class="table-link-list">${cves || "—"}</span></td>` +
        `<td class="cwe-cell">${escapeHtml(e.cwe) || "—"}</td>` +
        `<td class="commit-cell">${escapeHtml((e.audited_commit || "").slice(0, 7)) || "—"}</td>` +
        `<td class="date-cell">${escapeHtml(e.audit_finished_date) || "—"}</td>` +
        `<td class="action-cell"><div class="row-actions">${poc}</div></td>`;
      const select = document.createElement("select");
      select.className = `status-select badge-disc-${e.review_status}`;
      for (const s of DISCLOSED_STATUSES) {
        const opt = document.createElement("option");
        opt.value = s;
        opt.textContent = s;
        if (s === e.review_status) opt.selected = true;
        select.appendChild(opt);
      }
      select.addEventListener("change", () =>
        changeDisclosureStatus(e.project, e.dedupe_key, select.value)
      );
      const cell = tr.querySelector(".status-cell");
      const statusControl = document.createElement("div");
      statusControl.className = "status-control";
      statusControl.appendChild(select);
      cell.appendChild(statusControl);
      const actionContainer = tr.querySelector(".row-actions");
      appendEvidenceActionButtons(
        actionContainer,
        [e],
        e.title || e.dedupe_key
      );
      const reproduceButton = document.createElement("button");
      reproduceButton.type = "button";
      reproduceButton.className = "btn btn-reproduce";
      reproduceButton.textContent = "Reproduce";
      reproduceButton.setAttribute(
        "aria-label",
        `Reproduce ${e.title || e.dedupe_key} on the latest source`
      );
      reproduceButton.addEventListener("click", () => {
        pendingReproductionSelection = {
          project: e.project,
          dedupeKey: e.dedupe_key,
        };
        // Assigning the hash fires hashchange, which runs route() once. Calling
        // route() here as well double-fetches candidates and races the target
        // selection, so let the hashchange handler do it.
        location.hash = "#/reproduction";
      });
      actionContainer.appendChild(reproduceButton);
      const editButton = document.createElement("button");
      editButton.type = "button";
      editButton.className = "btn btn-edit";
      editButton.textContent = "Edit";
      editButton.setAttribute("aria-label", `Edit ${e.title || e.dedupe_key}`);
      editButton.addEventListener("click", () => openDisclosureEditDialog(e));
      actionContainer.appendChild(editButton);
      const deleteButton = document.createElement("button");
      deleteButton.type = "button";
      deleteButton.className = "btn btn-delete";
      deleteButton.textContent = "Delete";
      deleteButton.setAttribute(
        "aria-label",
        `Move ${e.title || e.dedupe_key} to the recycle bin`
      );
      deleteButton.addEventListener("click", () =>
        moveDisclosureToTrash(e, deleteButton)
      );
      actionContainer.appendChild(deleteButton);
      tbody.appendChild(tr);

      const details = document.createElement("tr");
      details.className = "details-row";
      const artifacts = (e.artifacts || [])
        .map((artifact) => disclosureArtifactLinkHtml(e, artifact))
        .filter(Boolean)
        .join(" · ");
      const unavailableReasons = disclosureUnavailableReasons(e);
      const unavailable = unavailableReasons.length
        ? `<div class="kv evidence-unavailable">Unavailable actions: ${escapeHtml(unavailableReasons.join(" · "))}</div>`
        : "";
      const latestReproduction = e.latest_reproduction
        ? `<div class="kv">Latest retest: ${escapeHtml(e.latest_reproduction.outcome || e.latest_reproduction.state || "unknown")} at ` +
          `<code>${escapeHtml((e.latest_reproduction.tested_commit || "").slice(0, 12) || "unresolved")}</code>` +
          `${e.latest_reproduction.disposition ? ` · Agent: ${escapeHtml(e.latest_reproduction.disposition)}` : ""}</div>`
        : `<div class="kv">Latest retest: not tested</div>`;
      const historySources = (e.history_sources || [])
        .map(
          (source) =>
            `<a href="#/run/${escapeHtml(source.run_id)}">Run #${escapeHtml(source.run_id)}` +
            ` · ${escapeHtml(source.vuln_id)}</a>`
        )
        .join("");
      details.innerHTML =
        `<td colspan="8"><details><summary>details</summary>` +
        `<div class="kv">${escapeHtml(e.summary) || "—"}</div>` +
        `<div class="kv">Location: ${escapeHtml(e.location) || "—"}</div>` +
        `<div class="kv">Trigger: ${escapeHtml(e.trigger) || "—"}</div>` +
        `<div class="kv">Repo: ${externalLinkHtml(e.repo_url, e.repo_url) || "—"} · ` +
        `backend: ${escapeHtml(e.model_backend) || "legacy record (not recorded)"}</div>` +
        `<div class="kv disclosure-history">History: ` +
        `<span class="table-link-list">${historySources || "No reproduced Run is linked"}</span></div>` +
        `<div class="kv">Artifacts: ${artifacts || "—"}</div>` +
        latestReproduction +
        unavailable +
        `</details></td>`;
      tbody.appendChild(details);
    }
    if (entries.length === 0) {
      tbody.innerHTML = search
        ? `<tr><td colspan="8" class="dim">No disclosures match “${escapeHtml(search)}”.</td></tr>`
        : disclosureFilter || project
          ? `<tr><td colspan="8" class="dim">No disclosures match the selected filters.</td></tr>`
          : `<tr><td colspan="8" class="dim">No Disclosure records are available yet.</td></tr>`;
    }
    wireTerminalButtons($("view-disclosures"));
  } catch (err) {
    if (sequence !== disclosureLoadSequence) return;
    $("disclosure-count").textContent = "Unavailable";
    tbody.innerHTML =
      `<tr><td colspan="8" class="error">Failed to load: ` +
      `${escapeHtml(String(err))}</td></tr>`;
  }
}

function disclosureArtifactLinkHtml(entry, artifact) {
  if (!Number.isInteger(artifact.index) || !artifact.label) return "";
  const url = disclosureArtifactUrl(entry, artifact);
  if (!url) return "";
  return (
    `<a href="${escapeHtml(url)}" ` +
    `target="_blank" rel="noopener noreferrer">${escapeHtml(artifact.label)}</a>`
  );
}

function renderDisclosureChips(counts) {
  const box = $("disclosure-chips");
  box.innerHTML = "";
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  const all = [["", `all ${total}`], ...DISCLOSED_STATUSES.map((s) => [s, `${s} ${counts[s] || 0}`])];
  for (const [value, label] of all) {
    const btn = document.createElement("button");
    btn.className = "chip" + (disclosureFilter === value ? " chip-active" : "");
    btn.textContent = label;
    btn.addEventListener("click", () => {
      disclosureFilter = value;
      loadDisclosures();
    });
    box.appendChild(btn);
  }
}

function renderProjectOptions(projects) {
  const select = $("disclosure-project");
  const current = select.value;
  select.innerHTML = `<option value="">All projects</option>`;
  for (const p of projects) {
    const opt = document.createElement("option");
    opt.value = p;
    opt.textContent = p;
    if (p === current) opt.selected = true;
    select.appendChild(opt);
  }
}

$("disclosure-project").addEventListener("change", loadDisclosures);

$("disclosure-search").addEventListener("input", () => {
  clearTimeout(disclosureSearchTimer);
  disclosureSearchTimer = setTimeout(loadDisclosures, 220);
});

$("disclosure-search").addEventListener("search", () => {
  clearTimeout(disclosureSearchTimer);
  loadDisclosures();
});

async function changeDisclosureStatus(project, dedupeKey, status) {
  try {
    const res = await fetch("/api/disclosures/status", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ project, dedupe_key: dedupeKey, status }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      $("disclosures-msg").textContent = err.detail || `Update failed (HTTP ${res.status})`;
    }
  } catch (e) {
    $("disclosures-msg").textContent = `Update failed: ${e}`;
  }
  await loadDisclosures();
}

async function moveDisclosureToTrash(entry, button) {
  const title = entry.title || entry.dedupe_key;
  if (!window.confirm(
    `Move “${title}” to the recycle bin? After 30 days, its linked Stage 5 PoC and Stage 6 Disclosure artifacts will be permanently deleted.`
  )) return;
  button.disabled = true;
  try {
    const res = await fetch("/api/disclosures/trash", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        project: entry.project,
        dedupe_key: entry.dedupe_key,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    $("disclosures-msg").textContent =
      `Moved “${title}” to the recycle bin for ${data.retention_days || 30} days.`;
    await Promise.all([loadDisclosures(), loadTrash()]);
  } catch (error) {
    $("disclosures-msg").textContent =
      `Delete failed: ${error.message || error}`;
    button.disabled = false;
  }
}

// ── Disclosure recycle bin ────────────────────────────────────────────────
function updateTrashNavigation(total) {
  const count = $("trash-nav-count");
  count.textContent = String(total || 0);
  count.hidden = !total;
}

function renderTrashProjectOptions(projects) {
  const select = $("trash-project");
  const current = select.value;
  select.innerHTML = `<option value="">All projects</option>`;
  for (const project of projects) {
    const option = document.createElement("option");
    option.value = project;
    option.textContent = project;
    option.selected = project === current;
    select.appendChild(option);
  }
}

function trashDeadline(entry) {
  const seconds = Math.max(0, Number(entry.purge_at || 0) - Date.now() / 1000);
  const days = Math.ceil(seconds / 86400);
  return `${fmtTime(entry.purge_at)} · ${days} day${days === 1 ? "" : "s"} left`;
}

function trashSelectionKey(entry) {
  return `${entry.project}\n${entry.dedupe_key}`;
}

function clearTrashSelection() {
  trashVisibleEntries = [];
  trashSelectedEntries.clear();
  updateTrashSelectionControls();
}

function updateTrashSelectionControls() {
  const selected = trashSelectedEntries.size;
  const button = $("trash-purge-selected");
  button.disabled = selected === 0;
  button.textContent = selected ? `Delete selected (${selected})` : "Delete selected";
  const selectAll = $("trash-select-all");
  const selectedVisible = trashVisibleEntries.filter((entry) =>
    trashSelectedEntries.has(trashSelectionKey(entry))
  ).length;
  selectAll.disabled = trashVisibleEntries.length === 0;
  selectAll.checked =
    trashVisibleEntries.length > 0 && selectedVisible === trashVisibleEntries.length;
  selectAll.indeterminate = selectedVisible > 0 && selectedVisible < trashVisibleEntries.length;
}

async function loadTrash() {
  const sequence = ++trashLoadSequence;
  const project = $("trash-project").value;
  const search = $("trash-search").value.trim();
  const params = new URLSearchParams();
  if (project) params.set("project", project);
  if (search) params.set("q", search);
  const tbody = document.querySelector("#trash-table tbody");
  tbody.innerHTML = "";
  clearTrashSelection();
  try {
    const res = await fetch(`/api/disclosures/trash?${params}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (sequence !== trashLoadSequence) return;
    const entries = data.entries || [];
    trashVisibleEntries = entries;
    updateTrashNavigation(data.total || 0);
    renderTrashProjectOptions(data.projects || []);
    $("trash-purge-all").disabled = !(data.total || 0);
    $("trash-count").textContent = search || project
      ? `${data.matches || 0} of ${data.total || 0} records`
      : `${data.total || 0} record${data.total === 1 ? "" : "s"}`;
    for (const entry of entries) {
      const row = document.createElement("tr");
      row.className = "record-row";
      row.innerHTML =
        `<td class="selection-cell"></td>` +
        `<td class="date-cell">${escapeHtml(fmtTime(entry.deleted_at))}</td>` +
        `<td class="date-cell">${escapeHtml(trashDeadline(entry))}</td>` +
        `<td class="project-cell">${escapeHtml(entry.project)}</td>` +
        `<td class="title-cell">${escapeHtml(entry.title) || "—"}</td>` +
        `<td><span class="badge badge-disc-${escapeHtml(entry.review_status)}">` +
        `${escapeHtml(entry.review_status)}</span></td>` +
        `<td class="action-cell"><div class="row-actions"></div></td>`;
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.className = "trash-row-select";
      checkbox.setAttribute(
        "aria-label",
        `Select ${entry.title || entry.dedupe_key} for permanent deletion`
      );
      checkbox.addEventListener("change", () => {
        const key = trashSelectionKey(entry);
        if (checkbox.checked) trashSelectedEntries.set(key, entry);
        else trashSelectedEntries.delete(key);
        updateTrashSelectionControls();
      });
      row.querySelector(".selection-cell").appendChild(checkbox);
      const restore = document.createElement("button");
      restore.type = "button";
      restore.className = "btn btn-restore";
      restore.textContent = "Restore";
      restore.setAttribute(
        "aria-label",
        `Restore ${entry.title || entry.dedupe_key}`
      );
      restore.addEventListener("click", () => restoreDisclosure(entry, restore));
      row.querySelector(".row-actions").appendChild(restore);
      tbody.appendChild(row);
    }
    if (entries.length === 0) {
      tbody.innerHTML = search || project
        ? `<tr><td colspan="7" class="dim">No deleted disclosures match the selected filters.</td></tr>`
        : `<tr><td colspan="7" class="dim">The recycle bin is empty.</td></tr>`;
    }
    updateTrashSelectionControls();
  } catch (error) {
    if (sequence !== trashLoadSequence) return;
    $("trash-count").textContent = "Unavailable";
    tbody.innerHTML =
      `<tr><td colspan="7" class="error">Failed to load: ` +
      `${escapeHtml(String(error))}</td></tr>`;
  }
}

async function restoreDisclosure(entry, button) {
  button.disabled = true;
  try {
    const res = await fetch("/api/disclosures/restore", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        project: entry.project,
        dedupe_key: entry.dedupe_key,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    $("trash-msg").textContent = `Restored “${entry.title || entry.dedupe_key}”.`;
    await Promise.all([loadTrash(), loadDisclosures()]);
  } catch (error) {
    $("trash-msg").textContent =
      `Restore failed: ${error.message || error}`;
    button.disabled = false;
  }
}

async function purgeAllTrash() {
  const button = $("trash-purge-all");
  const total = Number($("trash-nav-count").textContent) || 0;
  if (!total) return;
  if (!window.confirm(
    `Permanently delete all ${total} record${total === 1 ? "" : "s"} in the recycle bin? ` +
    `Their linked Stage 5 PoC and Stage 6 Disclosure artifacts will also be deleted. This cannot be undone.`
  )) return;
  button.disabled = true;
  try {
    const res = await fetch("/api/disclosures/trash/purge", { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    const removed = data.removed || 0;
    clearTrashSelection();
    $("trash-msg").textContent =
      `Permanently deleted ${removed} record${removed === 1 ? "" : "s"}.`;
    await Promise.all([loadTrash(), loadDisclosures()]);
  } catch (error) {
    $("trash-msg").textContent =
      `Empty recycle bin failed: ${error.message || error}`;
    button.disabled = false;
  }
}

async function purgeSelectedTrash() {
  const entries = [...trashSelectedEntries.values()];
  if (!entries.length) return;
  if (!window.confirm(
    `Permanently delete ${entries.length} selected record${entries.length === 1 ? "" : "s"}? ` +
    `Their linked Stage 5 PoC and Stage 6 Disclosure artifacts will also be deleted. This cannot be undone.`
  )) return;
  const button = $("trash-purge-selected");
  button.disabled = true;
  try {
    const res = await fetch("/api/disclosures/trash/purge-selected", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        entries: entries.map((entry) => ({
          project: entry.project,
          dedupe_key: entry.dedupe_key,
        })),
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    const removed = data.removed || 0;
    clearTrashSelection();
    $("trash-msg").textContent =
      `Permanently deleted ${removed} selected record${removed === 1 ? "" : "s"}.`;
    await Promise.all([loadTrash(), loadDisclosures()]);
  } catch (error) {
    $("trash-msg").textContent =
      `Delete selected failed: ${error.message || error}`;
    updateTrashSelectionControls();
  }
}

async function refreshTrashCount() {
  try {
    const res = await fetch("/api/disclosures/trash");
    if (!res.ok) return;
    const data = await res.json();
    updateTrashNavigation(data.total || 0);
  } catch {
    // The full recycle-bin view reports detailed errors when opened.
  }
}

$("trash-project").addEventListener("change", loadTrash);
$("trash-select-all").addEventListener("change", (event) => {
  const checked = event.currentTarget.checked;
  for (const entry of trashVisibleEntries) {
    const key = trashSelectionKey(entry);
    if (checked) trashSelectedEntries.set(key, entry);
    else trashSelectedEntries.delete(key);
  }
  document.querySelectorAll("#trash-table .trash-row-select").forEach((checkbox) => {
    checkbox.checked = checked;
  });
  updateTrashSelectionControls();
});
$("trash-purge-selected").addEventListener("click", purgeSelectedTrash);
$("trash-purge-all").addEventListener("click", purgeAllTrash);
$("trash-search").addEventListener("input", () => {
  clearTimeout(trashSearchTimer);
  trashSearchTimer = setTimeout(loadTrash, 220);
});
$("trash-search").addEventListener("search", () => {
  clearTimeout(trashSearchTimer);
  loadTrash();
});

async function openDisclosureEditDialog(entry) {
  const sequence = ++disclosureEditSequence;
  disclosureEditingEntry = entry;
  disclosureCvesReady = entry.review_status !== "confirmed";
  $("disclosure-edit-identity").textContent =
    `${entry.project} · ${entry.dedupe_key}`;
  $("disclosure-edit-field-title").value = entry.title || "";
  $("disclosure-edit-field-cwe").value = entry.cwe || "";
  $("disclosure-edit-field-location").value = entry.location || "";
  $("disclosure-edit-field-vulnerability-class").value =
    entry.vulnerability_class || "";
  $("disclosure-edit-field-trigger").value = entry.trigger || "";
  $("disclosure-edit-field-summary").value = entry.summary || "";
  $("disclosure-edit-field-repo-url").value = entry.repo_url || "";
  $("disclosure-edit-field-commit").value = entry.audited_commit || "";
  $("disclosure-edit-field-audit-date").value =
    /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(entry.audit_finished_date || "")
      ? entry.audit_finished_date
      : "";
  $("disclosure-edit-field-backend").value = entry.model_backend || "";
  $("disclosure-edit-message").textContent = "";
  const cveField = $("disclosure-edit-cves-field");
  const cveSelect = $("disclosure-edit-cves");
  const submit = $("btn-disclosure-edit-submit");
  cveField.hidden = entry.review_status !== "confirmed";
  cveSelect.innerHTML = "";
  submit.disabled = entry.review_status === "confirmed";
  const dialog = $("disclosure-edit-dialog");
  if (!dialog.open) dialog.showModal();
  if (entry.review_status !== "confirmed") return;

  $("disclosure-edit-message").textContent = "Loading project CVEs…";
  try {
    const params = new URLSearchParams({ project: entry.project });
    const res = await fetch(`/api/cves?${params}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (sequence !== disclosureEditSequence || disclosureEditingEntry !== entry) {
      return;
    }
    const selectedIds = new Set((entry.cves || []).map((cve) => cve.cve_id));
    const available = data.entries || [];
    const availableIds = new Set(available.map((cve) => cve.cve_id));
    for (const cve of available) {
      const option = document.createElement("option");
      option.value = cve.cve_id;
      option.textContent =
        `${cve.cve_id} · ${cve.cvss_score ?? "no CVSS"} · ${cve.severity || "unrated"}`;
      option.selected = selectedIds.has(cve.cve_id);
      cveSelect.appendChild(option);
    }
    for (const cve of entry.cves || []) {
      if (availableIds.has(cve.cve_id)) continue;
      const option = document.createElement("option");
      option.value = cve.cve_id;
      option.textContent = `${cve.cve_id} · current association`;
      option.selected = true;
      cveSelect.appendChild(option);
    }
    disclosureCvesReady = true;
    submit.disabled = false;
    $("disclosure-edit-message").textContent =
      `${cveSelect.options.length} project CVEs available.`;
  } catch (error) {
    if (sequence !== disclosureEditSequence) return;
    $("disclosure-edit-message").textContent =
      `Failed to load CVEs: ${error.message || error}`;
    submit.disabled = true;
  }
}

$("btn-disclosure-edit-cancel").addEventListener("click", () => {
  disclosureEditSequence += 1;
  $("disclosure-edit-dialog").close();
  disclosureEditingEntry = null;
  disclosureCvesReady = false;
});

$("disclosure-edit-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!disclosureEditingEntry) return;
  const message = $("disclosure-edit-message");
  if (disclosureEditingEntry.review_status === "confirmed" && !disclosureCvesReady) {
    message.textContent = "Wait for the project CVE list to finish loading.";
    return;
  }
  const payload = {
    project: disclosureEditingEntry.project,
    dedupe_key: disclosureEditingEntry.dedupe_key,
    title: $("disclosure-edit-field-title").value,
    cwe: $("disclosure-edit-field-cwe").value,
    location: $("disclosure-edit-field-location").value,
    vulnerability_class: $("disclosure-edit-field-vulnerability-class").value,
    trigger: $("disclosure-edit-field-trigger").value,
    summary: $("disclosure-edit-field-summary").value,
    repo_url: $("disclosure-edit-field-repo-url").value,
    audited_commit: $("disclosure-edit-field-commit").value,
    audit_finished_date: $("disclosure-edit-field-audit-date").value,
    model_backend: $("disclosure-edit-field-backend").value,
  };
  if (disclosureEditingEntry.review_status === "confirmed") {
    payload.cve_ids = [...$("disclosure-edit-cves").selectedOptions].map(
      (option) => option.value
    );
  }
  message.textContent = "Saving…";
  try {
    const res = await fetch("/api/disclosures", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    $("disclosure-edit-dialog").close();
    disclosureEditingEntry = null;
    disclosureCvesReady = false;
    $("disclosures-msg").textContent = "Disclosure updated.";
    await Promise.all([loadDisclosures(), loadCves()]);
  } catch (error) {
    message.textContent = `Update failed: ${error.message || error}`;
  }
});

// ── CVE catalogue ──────────────────────────────────────────────────────────
async function loadCves() {
  const sequence = ++cveLoadSequence;
  const project = $("cve-project").value;
  const params = new URLSearchParams();
  if (project) params.set("project", project);
  const tbody = document.querySelector("#cves-table tbody");
  tbody.innerHTML = "";
  try {
    const res = await fetch(`/api/cves?${params}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (sequence !== cveLoadSequence) return;
    renderCveProjectOptions(data.projects || []);
    const entries = sortedTableEntries(data.entries || [], cveSort, cveSortValue);
    updateSortIndicators("cves-table", cveSort);
    $("cve-count").textContent =
      `${entries.length} local CVE${entries.length === 1 ? "" : "s"}`;
    for (const cve of entries) {
      const publicLinks = [
        externalLinkHtml("CVE record", cve.cve_url),
        ...(cve.references || []).map((reference) =>
          externalLinkHtml(reference.label, reference.url)
        ),
      ].filter(Boolean);
      const disclosures = (cve.local_disclosures || [])
        .map(
          (entry) =>
            `<a href="#/disclosures" class="related-run-link" ` +
            `title="${escapeHtml(entry.title || "Local Disclosure")}">` +
            `${escapeHtml(entry.review_status || "local")} Disclosure</a>`
        )
        .join("");
      const terminals = (cve.pocs || [])
        .map(
          (poc) =>
            `<span class="cve-poc">Run #${escapeHtml(poc.run_id)} / ` +
            `${escapeHtml(poc.vuln_id)} ${terminalButtonHtml(poc.run_id, poc.vuln_id, poc.title)}</span>`
        )
        .join("");
      const local = [disclosures, terminals].filter(Boolean).join("") || "—";
      const tr = document.createElement("tr");
      tr.className = "record-row";
      tr.innerHTML =
        `<td class="identity-cell">${externalLinkHtml(cve.cve_id, cve.cve_url)}</td>` +
        `<td class="project-cell">${externalLinkHtml(cve.project, cve.project_url) || escapeHtml(cve.project)}</td>` +
        `<td class="numeric-cell">${escapeHtml(cve.cvss_score ?? "/")}</td>` +
        `<td class="identity-cell"><span class="sev-badge sev-${escapeHtml(cve.severity || "unknown")}">` +
        `${escapeHtml(cve.severity || "/")}</span></td>` +
        `<td><div class="table-link-list">${publicLinks.join("") || "—"}</div></td>` +
        `<td><div class="table-link-list table-link-list-local">${local}</div></td>` +
        `<td class="action-cell"><div class="row-actions"></div></td>`;
      const actionContainer = tr.querySelector(".row-actions");
      appendEvidenceActionButtons(
        actionContainer,
        cve.local_disclosures || [],
        cve.cve_id
      );
      const editButton = document.createElement("button");
      editButton.type = "button";
      editButton.className = "btn btn-edit";
      editButton.textContent = "Edit";
      editButton.setAttribute("aria-label", `Edit ${cve.cve_id}`);
      editButton.addEventListener("click", () => openCveDialog(cve));
      actionContainer.appendChild(editButton);
      tbody.appendChild(tr);
    }
    if (entries.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="dim">No CVEs match this project.</td></tr>`;
    }
    wireTerminalButtons($("view-cves"));
  } catch (err) {
    if (sequence !== cveLoadSequence) return;
    tbody.innerHTML =
      `<tr><td colspan="7" class="error">Failed to load CVEs: ` +
      `${escapeHtml(String(err))}</td></tr>`;
  }
}

function renderCveProjectOptions(projects) {
  const select = $("cve-project");
  const current = select.value;
  select.innerHTML = `<option value="">All projects</option>`;
  for (const project of projects) {
    const option = document.createElement("option");
    option.value = project;
    option.textContent = project;
    if (project === current) option.selected = true;
    select.appendChild(option);
  }
}

$("cve-project").addEventListener("change", loadCves);

wireSortableTable("disclosures-table", disclosureSort, loadDisclosures);
wireSortableTable("cves-table", cveSort, loadCves);
document.querySelectorAll("table[id]").forEach((table) => wireResizableTable(table.id));

function addCveReferenceRow(reference = {}) {
  const row = document.createElement("div");
  row.className = "cve-reference-row";
  row.innerHTML =
    `<label>Label<input class="cve-reference-label" maxlength="256" ` +
    `placeholder="Upstream advisory"></label>` +
    `<label>URL<input class="cve-reference-url" type="url" maxlength="2048" ` +
    `placeholder="https://example.org/advisory"></label>` +
    `<button type="button" class="btn btn-compact cve-reference-remove">Remove</button>`;
  row.querySelector(".cve-reference-label").value = reference.label || "";
  row.querySelector(".cve-reference-url").value = reference.url || "";
  row.querySelector(".cve-reference-remove").addEventListener("click", () =>
    row.remove()
  );
  $("cve-reference-list").appendChild(row);
}

function renderCveReferenceRows(references) {
  $("cve-reference-list").innerHTML = "";
  for (const reference of references.length ? references : [{}]) {
    addCveReferenceRow(reference);
  }
}

function collectCveReferences() {
  const references = [];
  for (const row of $("cve-reference-list").querySelectorAll(".cve-reference-row")) {
    const label = row.querySelector(".cve-reference-label").value.trim();
    const url = row.querySelector(".cve-reference-url").value.trim();
    if (!label && !url) continue;
    if (!label || !url) {
      throw new Error("Each disclosure site needs both a label and URL.");
    }
    references.push({ label, url });
  }
  return references;
}

let cveDialogRequestSeq = 0;

async function openCveDialog(cve = null) {
  const requestId = ++cveDialogRequestSeq;
  cveDialogMode = cve ? "edit" : "import";
  cveEditingId = cve?.cve_id || "";
  const message = $("cve-import-message");
  const select = $("cve-disclosures");
  const dialog = $("cve-import-dialog");
  const submit = $("btn-cve-import-submit");
  $("cve-import-form").reset();
  $("cve-import-title").textContent = cve ? "Edit CVE" : "Import CVE";
  submit.textContent = cve ? "Save changes" : "Import";
  submit.disabled = true;
  $("cve-id").readOnly = Boolean(cve);
  if (cve) {
    $("cve-id").value = cve.cve_id || "";
    $("cve-score").value = cve.cvss_score ?? "";
    $("cve-severity").value = cve.severity || "";
    $("cve-url").value = cve.cve_url || "";
    $("cve-project-url").value = cve.project_url || "";
  }
  renderCveReferenceRows(cve?.references || []);
  if (!dialog.open) dialog.showModal();
  message.textContent = "Loading local Disclosure reports…";
  select.innerHTML = "";
  try {
    const res = await fetch("/api/cves/candidates");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (requestId !== cveDialogRequestSeq) return;
    cveImportCandidates = data.entries || [];
    select.innerHTML = "";
    for (const entry of cveImportCandidates) {
      const option = document.createElement("option");
      option.value = entry.dedupe_key;
      option.textContent =
        `${entry.project} · ${entry.review_status} · ${entry.title || entry.dedupe_key}`;
      if (cve?.dedupe_keys?.includes(entry.dedupe_key)) option.selected = true;
      select.appendChild(option);
    }
    message.textContent = cveImportCandidates.length
      ? `${cveImportCandidates.length} local reports available.`
      : "No local Stage 6 Disclosure reports are available.";
    submit.disabled = cveImportCandidates.length === 0;
  } catch (error) {
    if (requestId !== cveDialogRequestSeq) return;
    message.textContent = `Failed to load Disclosure reports: ${error}`;
    submit.disabled = true;
  }
}

function updateCveProjectUrl() {
  const selectedKeys = new Set(
    [...$("cve-disclosures").selectedOptions].map((option) => option.value)
  );
  const selected = cveImportCandidates.filter((entry) =>
    selectedKeys.has(entry.dedupe_key)
  );
  const urls = [...new Set(selected.map((entry) => entry.repo_url).filter(Boolean))];
  if (urls.length === 1 && !$("cve-project-url").value) {
    $("cve-project-url").value = urls[0];
  }
}

$("btn-cve-import").addEventListener("click", () => openCveDialog());
$("btn-cve-import-cancel").addEventListener("click", () => {
  $("cve-import-dialog").close();
  cveDialogMode = "import";
  cveEditingId = "";
});
$("btn-cve-reference-add").addEventListener("click", () => addCveReferenceRow());
$("cve-disclosures").addEventListener("change", updateCveProjectUrl);
$("cve-id").addEventListener("blur", () => {
  const cveId = $("cve-id").value.trim().toUpperCase();
  $("cve-id").value = cveId;
  if (/^CVE-[0-9]{4}-[0-9]{4,}$/.test(cveId) && !$("cve-url").value) {
    $("cve-url").value = `https://www.cve.org/CVERecord?id=${cveId}`;
  }
});

$("cve-import-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const message = $("cve-import-message");
  const dedupeKeys = [...$("cve-disclosures").selectedOptions].map(
    (option) => option.value
  );
  if (!dedupeKeys.length) {
    message.textContent = "Select at least one local Disclosure report.";
    return;
  }
  const scoreText = $("cve-score").value.trim();
  let references;
  try {
    references = collectCveReferences();
  } catch (error) {
    message.textContent = error.message || String(error);
    return;
  }
  const payload = {
    cve_id: $("cve-id").value.trim(),
    dedupe_keys: dedupeKeys,
    cvss_score: scoreText === "" ? null : Number(scoreText),
    severity: $("cve-severity").value,
    cve_url: $("cve-url").value.trim(),
    project_url: $("cve-project-url").value.trim(),
    references,
  };
  const editing = cveDialogMode === "edit";
  message.textContent = editing ? "Saving…" : "Importing…";
  try {
    const endpoint = editing
      ? `/api/cves/${encodeURIComponent(cveEditingId)}`
      : "/api/cves";
    const res = await fetch(endpoint, {
      method: editing ? "PUT" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    $("cve-import-dialog").close();
    $("cve-import-form").reset();
    cveDialogMode = "import";
    cveEditingId = "";
    await Promise.all([loadCves(), loadDisclosures()]);
  } catch (error) {
    message.textContent = `${editing ? "Update" : "Import"} failed: ${error.message || error}`;
  }
});

function externalLinkHtml(label, url) {
  try {
    const parsed = new URL(String(url || ""));
    if (!['https:', 'http:'].includes(parsed.protocol)) return "";
    return (
      `<a href="${escapeHtml(parsed.href)}" target="_blank" rel="noopener noreferrer">` +
      `${escapeHtml(label)}</a>`
    );
  } catch {
    return "";
  }
}

// ── Interactive PoC terminal tabs ─────────────────────────────────────────
function terminalButtonHtml(runId, vulnId, title) {
  return (
    `<button type="button" class="btn btn-terminal poc-terminal-button" ` +
    `data-terminal-run="${escapeHtml(runId)}" ` +
    `data-terminal-vuln="${escapeHtml(vulnId)}" ` +
    `data-terminal-title="${escapeHtml(title || vulnId)}">Terminal</button>`
  );
}

function unavailableActionButtonHtml(label, className, reason) {
  return (
    `<button type="button" class="btn ${escapeHtml(className)}" disabled ` +
    `title="${escapeHtml(reason)}" ` +
    `aria-label="${escapeHtml(`${label} unavailable: ${reason}`)}">` +
    `${escapeHtml(label)}</button>`
  );
}

function disclosureUnavailableReasons(entry) {
  const labels = new Set((entry.artifacts || []).map((artifact) => artifact.label));
  const reasons = [];
  if (!entry.terminal && !entry.poc) {
    reasons.push(`Terminal — ${DISCLOSURE_MISSING_REASONS.terminal}`);
  }
  if (!labels.has(TRIGGER_GRAPH_ARTIFACT)) {
    reasons.push(`Graph — ${DISCLOSURE_MISSING_REASONS.graph}`);
  }
  if (!labels.has(ASAN_REPORT_ARTIFACT)) {
    reasons.push(`ASan — ${DISCLOSURE_MISSING_REASONS.asan}`);
  }
  return reasons;
}

function disclosureTerminalButtonHtml(entry) {
  const terminal = entry.terminal || {};
  return (
    `<button type="button" class="btn btn-terminal poc-terminal-button" ` +
    `data-terminal-project="${escapeHtml(entry.project)}" ` +
    `data-terminal-dedupe="${escapeHtml(entry.dedupe_key)}" ` +
    `data-terminal-vuln="${escapeHtml(terminal.vuln_id)}" ` +
    `data-terminal-title="${escapeHtml(terminal.title || entry.title || terminal.vuln_id)}">` +
    `Terminal</button>`
  );
}

function wireTerminalButtons(root) {
  root.querySelectorAll(".poc-terminal-button:not([data-wired])").forEach((button) => {
    button.dataset.wired = "true";
    button.addEventListener("click", () =>
      openPocTerminal(
        Number(button.dataset.terminalRun || 0),
        button.dataset.terminalVuln,
        button.dataset.terminalTitle,
        button.dataset.terminalProject || "",
        button.dataset.terminalDedupe || ""
      )
    );
  });
}

function showTerminalDock() {
  const dock = $("terminal-dock");
  const splitter = $("terminal-splitter");
  dock.hidden = false;
  splitter.hidden = false;
  requestAnimationFrame(() => clampTerminalDockHeight());
}

function hideTerminalDock() {
  $("terminal-dock").hidden = true;
  $("terminal-splitter").hidden = true;
}

function setTerminalDockHeight(requestedHeight) {
  const workspace = $("workspace");
  const dock = $("terminal-dock");
  const splitter = $("terminal-splitter");
  const shortViewport = workspace.clientHeight <= 600;
  const minHeight = matchMedia("(max-width: 760px)").matches ? 180 : 200;
  const minContentHeight = shortViewport
    ? 160
    : (matchMedia("(max-width: 760px)").matches ? 180 : 220);
  const maxHeight = Math.max(
    minHeight,
    workspace.clientHeight - minContentHeight - splitter.offsetHeight
  );
  const height = Math.min(maxHeight, Math.max(minHeight, requestedHeight));
  dock.style.height = `${Math.round(height)}px`;
  splitter.setAttribute("aria-valuemax", String(Math.round(maxHeight)));
  splitter.setAttribute("aria-valuenow", String(Math.round(height)));
  return height;
}

function clampTerminalDockHeight() {
  const dock = $("terminal-dock");
  if (dock.hidden) return;
  setTerminalDockHeight(dock.getBoundingClientRect().height);
}

function setupTerminalSplitter() {
  const splitter = $("terminal-splitter");
  const dock = $("terminal-dock");
  let resizeState = null;

  splitter.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    resizeState = {
      pointerId: event.pointerId,
      startY: event.clientY,
      startHeight: dock.getBoundingClientRect().height,
    };
    splitter.setPointerCapture(event.pointerId);
    document.body.classList.add("terminal-resizing");
    event.preventDefault();
  });
  splitter.addEventListener("pointermove", (event) => {
    if (!resizeState || event.pointerId !== resizeState.pointerId) return;
    setTerminalDockHeight(
      resizeState.startHeight + resizeState.startY - event.clientY
    );
  });
  const finishResize = (event) => {
    if (!resizeState || event.pointerId !== resizeState.pointerId) return;
    if (splitter.hasPointerCapture(event.pointerId)) {
      splitter.releasePointerCapture(event.pointerId);
    }
    resizeState = null;
    document.body.classList.remove("terminal-resizing");
  };
  splitter.addEventListener("pointerup", finishResize);
  splitter.addEventListener("pointercancel", finishResize);
  splitter.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
    const direction = event.key === "ArrowUp" ? 1 : -1;
    setTerminalDockHeight(dock.getBoundingClientRect().height + direction * 24);
    event.preventDefault();
  });
  window.addEventListener("resize", clampTerminalDockHeight);
}

function activatePocTerminal(sessionKey) {
  for (const [key, session] of terminalSessions) {
    const active = key === sessionKey;
    session.tab.classList.toggle("terminal-tab-active", active);
    session.tabButton.setAttribute("aria-selected", String(active));
    session.tabButton.tabIndex = active ? 0 : -1;
    session.panel.hidden = !active;
  }
  const session = terminalSessions.get(sessionKey);
  if (session) {
    requestAnimationFrame(() => {
      session.fit();
      session.term.focus();
    });
  }
}

function openPocTerminal(runId, vulnId, title, project = "", dedupeKey = "") {
  if (!terminalEnabled || !terminalToken) {
    window.alert("The server did not enable PoC terminals for this session.");
    return;
  }
  if (typeof window.Terminal !== "function") {
    window.alert("The terminal renderer could not be loaded.");
    return;
  }

  const isDisclosure = project !== "" && dedupeKey !== "";
  const sessionKey = isDisclosure
    ? `disclosure:${dedupeKey}`
    : `${runId}:${vulnId}`;
  if (terminalSessions.has(sessionKey)) {
    showTerminalDock();
    activatePocTerminal(sessionKey);
    return;
  }

  terminalSequence += 1;
  const dock = $("terminal-dock");
  const tabs = $("terminal-tabs");
  const panels = $("terminal-panels");
  const tabId = `terminal-tab-${terminalSequence}`;
  const panelId = `terminal-panel-${terminalSequence}`;
  const tab = document.createElement("div");
  tab.className = "terminal-tab";
  tab.innerHTML =
    `<button type="button" class="terminal-tab-button" id="${tabId}" role="tab" ` +
    `aria-controls="${panelId}" aria-selected="false">` +
    `<strong>${escapeHtml(vulnId)}</strong><span>${isDisclosure ? "Disclosure" : `Run #${escapeHtml(runId)}`}</span></button>` +
    `<button type="button" class="terminal-tab-close" ` +
    `aria-label="Close ${escapeHtml(vulnId)} terminal">×</button>`;
  const panel = document.createElement("article");
  panel.className = "terminal-panel";
  panel.id = panelId;
  panel.setAttribute("role", "tabpanel");
  panel.setAttribute("aria-labelledby", tabId);
  panel.hidden = true;
  panel.innerHTML =
    `<header class="terminal-session-header"><strong>${escapeHtml(title || vulnId)}</strong>` +
    `<div class="terminal-session-meta"><span class="terminal-cwd">Connecting…</span>` +
    `<button type="button" class="btn terminal-refresh" ` +
    `aria-label="Refresh ${escapeHtml(vulnId)} terminal" ` +
    `title="End the current shell and start a new one">Refresh</button></div></header>` +
    `<div class="terminal-host" id="terminal-${terminalSequence}"></div>`;
  tabs.appendChild(tab);
  panels.appendChild(panel);
  showTerminalDock();

  const tabButton = tab.querySelector(".terminal-tab-button");
  const host = panel.querySelector(".terminal-host");
  const cwd = panel.querySelector(".terminal-cwd");
  const refreshButton = panel.querySelector(".terminal-refresh");
  const term = new window.Terminal({
    cursorBlink: true,
    convertEol: false,
    scrollback: 5000,
    fontFamily: getComputedStyle(host).fontFamily,
    fontSize: 13,
    theme: {
      background: "#0d1117",
      foreground: "#e6edf3",
      cursor: "#58d6eb",
      selectionBackground: "#264f78",
    },
  });
  const fit = () => {
    if (!host.isConnected || panel.hidden) return;
    const cols = Math.max(40, Math.floor((host.clientWidth - 18) / 8));
    const rows = Math.max(5, Math.floor((host.clientHeight - 14) / 17));
    if (cols !== term.cols || rows !== term.rows) term.resize(cols, rows);
  };
  const session = { tab, tabButton, panel, term, fit, close: null, refresh: null };
  terminalSessions.set(sessionKey, session);
  activatePocTerminal(sessionKey);
  term.open(host);
  fit();
  const observer = new ResizeObserver(fit);
  observer.observe(host);

  const scheme = location.protocol === "https:" ? "wss" : "ws";
  const socketUrl = (token) => isDisclosure
    ? `${scheme}://${location.host}/ws/disclosure-terminal?${new URLSearchParams({
        project,
        dedupe_key: dedupeKey,
        token,
      })}`
    : `${scheme}://${location.host}/ws/terminal/${encodeURIComponent(runId)}/` +
      `${encodeURIComponent(vulnId)}?token=${encodeURIComponent(token)}`;
  let socket = null;
  let connectionAttempt = 0;
  let closed = false;

  const connect = async ({ refreshToken = false } = {}) => {
    const attempt = ++connectionAttempt;
    const previousSocket = socket;
    socket = null;
    if (
      previousSocket &&
      (previousSocket.readyState === WebSocket.OPEN ||
        previousSocket.readyState === WebSocket.CONNECTING)
    ) {
      previousSocket.close(1000, "Terminal refreshed");
    }
    cwd.textContent = refreshToken ? "Refreshing…" : "Connecting…";
    term.options.cursorBlink = true;

    let token = terminalToken;
    if (refreshToken) {
      try {
        token = await refreshTerminalToken();
      } catch (error) {
        if (closed || attempt !== connectionAttempt) return;
        cwd.textContent = "Refresh failed";
        term.options.cursorBlink = false;
        term.writeln(`\r\n[terminal refresh failed: ${error.message}]`);
        return;
      }
    }
    if (closed || attempt !== connectionAttempt) return;

    const nextSocket = new WebSocket(socketUrl(token));
    socket = nextSocket;
    nextSocket.binaryType = "arraybuffer";
    nextSocket.addEventListener("open", () => {
      if (closed || attempt !== connectionAttempt || socket !== nextSocket) return;
      nextSocket.send(JSON.stringify({
        type: "resize",
        cols: term.cols,
        rows: term.rows,
      }));
    });
    nextSocket.addEventListener("message", (event) => {
      if (closed || attempt !== connectionAttempt || socket !== nextSocket) return;
      if (typeof event.data === "string") {
        try {
          const message = JSON.parse(event.data);
          if (message.type === "ready") {
            cwd.textContent = message.cwd;
            tab.title = message.cwd;
            if (!panel.hidden) term.focus();
          } else if (message.type === "error") {
            term.writeln(`\r\n[terminal error: ${message.detail}]`);
          }
        } catch {
          term.write(event.data);
        }
        return;
      }
      term.write(new Uint8Array(event.data));
    });
    nextSocket.addEventListener("close", (event) => {
      if (closed || attempt !== connectionAttempt || socket !== nextSocket) return;
      const reason = event.reason ? `: ${event.reason}` : "";
      cwd.textContent = event.code === 1000
        ? `Session closed${reason}`
        : `Connection failed (${event.code}${reason})`;
      term.options.cursorBlink = false;
      if (event.code !== 1000) {
        term.writeln(`\r\n[terminal closed (${event.code}${reason})]`);
      }
    });
    nextSocket.addEventListener("error", () => {
      if (closed || attempt !== connectionAttempt || socket !== nextSocket) return;
      term.writeln("\r\n[terminal connection failed; use Refresh to retry]");
    });
  };

  term.onData((data) => {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: "input", data }));
    }
  });
  term.onResize(({ cols, rows }) => {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: "resize", cols, rows }));
    }
  });

  const close = () => {
    if (closed) return;
    closed = true;
    connectionAttempt += 1;
    const order = [...terminalSessions.keys()];
    const index = order.indexOf(sessionKey);
    const nextKey = order[index + 1] || order[index - 1] || "";
    observer.disconnect();
    if (
      socket &&
      (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)
    ) {
      socket.close(1000, "Closed by user");
    }
    term.dispose();
    terminalSessions.delete(sessionKey);
    tab.remove();
    panel.remove();
    if (terminalSessions.size === 0) {
      hideTerminalDock();
    } else if (nextKey) {
      activatePocTerminal(nextKey);
    }
  };
  const refresh = () => {
    term.writeln("\r\n[refreshing terminal; current shell will be replaced]");
    void connect({ refreshToken: true });
  };
  tabButton.addEventListener("click", () => activatePocTerminal(sessionKey));
  tab.querySelector(".terminal-tab-close").addEventListener("click", close);
  refreshButton.addEventListener("click", refresh);
  session.close = close;
  session.refresh = refresh;
  void connect();
}

$("btn-terminal-dock-close").addEventListener("click", () => {
  [...terminalSessions.values()].forEach((session) => session.close());
});
setupTerminalSplitter();

// ── Hash routing ────────────────────────────────────────────────────────────
function route() {
  const hash = location.hash || "#/";
  const runMatch = hash.match(/^#\/run\/(\d+)$/);
  const targetMatch = hash.match(/^#\/target\/(.+)$/);
  const views = {
    dashboard: $("view-dashboard"),
    history: $("view-history"),
    reproduction: $("view-reproduction"),
    detail: $("view-run-detail"),
    disclosures: $("view-disclosures"),
    trash: $("view-trash"),
    cves: $("view-cves"),
    target: $("view-target"),
  };
  const tabs = document.querySelectorAll("#tabs .tab");

  for (const v of Object.values(views)) v.hidden = true;
  tabs.forEach((t) => t.classList.remove("tab-active"));

  if (!runMatch) {
    // Leaving the run detail page: cancel pending reloads and stop streaming.
    cancelScheduledRunDetailReload();
    ++detailLoadSeq;
    disconnectDetailEvents();
    stopAuditProcessTree();
    liveDetailRunId = null;
    detailRunId = null;
  }
  if (!hash.startsWith("#/reproduction")) {
    disconnectReproEvents();
    activeReproKey = null;
  }

  if (runMatch) {
    views.detail.hidden = false;
    tabs.forEach((t) => {
      if (t.dataset.route === "history") t.classList.add("tab-active");
    });
    loadRunDetail(runMatch[1]);
    return;
  }

  if (targetMatch) {
    views.target.hidden = false;
    tabs.forEach((t) => {
      if (t.dataset.route === "history") t.classList.add("tab-active");
    });
    let targetKey = targetMatch[1];
    try {
      targetKey = decodeURIComponent(targetMatch[1]);
    } catch {
      // Keep raw key if URL encoding is malformed instead of throwing URIError.
    }
    loadTargetView(targetKey);
  } else if (hash.startsWith("#/reproduction")) {
    views.reproduction.hidden = false;
    tabs.forEach((t) => {
      if (t.dataset.route === "reproduction") t.classList.add("tab-active");
    });
    loadReproductionCandidates();
    loadReproductionHistory();
    const repro = busyReproductionJob();
    if (repro && repro.job_key !== activeReproKey) {
      attachReproductionJob(repro);
    } else if (!repro) {
      updateReproductionStartAvailability();
    }
  } else if (hash.startsWith("#/disclosures")) {
    views.disclosures.hidden = false;
    tabs.forEach((t) => {
      if (t.dataset.route === "disclosures") t.classList.add("tab-active");
    });
    loadDisclosures();
  } else if (hash.startsWith("#/trash")) {
    views.trash.hidden = false;
    tabs.forEach((t) => {
      if (t.dataset.route === "trash") t.classList.add("tab-active");
    });
    loadTrash();
  } else if (hash.startsWith("#/cves")) {
    views.cves.hidden = false;
    tabs.forEach((t) => {
      if (t.dataset.route === "cves") t.classList.add("tab-active");
    });
    loadCves();
  } else if (hash.startsWith("#/history")) {
    views.history.hidden = false;
    tabs.forEach((t) => {
      if (t.dataset.route === "history") t.classList.add("tab-active");
    });
    loadHistory();
  } else {
    views.dashboard.hidden = false;
    tabs.forEach((t) => {
      if (t.dataset.route === "dashboard") t.classList.add("tab-active");
    });
    loadDashboard();
  }
}

window.addEventListener("hashchange", route);

// ── Scroll-to-top button ────────────────────────────────────────────────────
function initScrollTopButton() {
  const contentPane = $("content-pane");
  const btn = $("btn-scroll-top");
  if (!contentPane || !btn) return;

  const threshold = 200;
  const update = () => {
    if (contentPane.scrollTop > threshold) {
      btn.hidden = false;
    } else {
      btn.hidden = true;
    }
  };

  contentPane.addEventListener("scroll", update, { passive: true });
  btn.addEventListener("click", () => {
    contentPane.scrollTo({ top: 0, behavior: "smooth" });
  });
  update();
}

// ── Boot ────────────────────────────────────────────────────────────────────
async function startApplication() {
  resetStages();
  resetReproductionStage();
  await Promise.all([
    loadConfig(),
    loadAgentSettings().catch((error) => {
      $("agent-settings-summary").textContent = `Settings unavailable: ${error}`;
    }),
  ]);
  await refreshJobSnapshot();
  route();
  // Ask for a key-file backup when the key was created without an interactive
  // save (for example by migrating a legacy settings.json provider).
  if (agentSettings) maybePromptSecretKeyBackup(agentSettings.secret_key);
  await Promise.all([loadRepos(), loadWikis(), refreshTrashCount()]);
  connectGlobalJobEvents();
  initScrollTopButton();
  window.setInterval(pollDetailHeartbeat, 10000);
  // Refresh external maintenance state and elapsed times between SSE events.
  window.setInterval(
    () => refreshJobSnapshot({ reloadHistory: true }),
    30000
  );
}

startApplication();
