const panel = document.querySelector(".companion");
const list = document.querySelector("#alert-list");
const empty = document.querySelector("#empty-state");
const notice = document.querySelector("#feed-notice");
const hideWindow = document.querySelector("#hide-window");
const modePopover = document.querySelector("#mode-popover");
const modeConfirm = document.querySelector("#mode-confirm");
const modeCancel = document.querySelector("#mode-cancel");
const modeFeedback = document.querySelector("#mode-feedback");
const telemetryBadge = document.querySelector("#telemetry-backend");
let telemetry;
const quarantineButton = document.querySelector("#quarantine-button");
const isolatedBanner = document.querySelector("#isolated-banner");
const networkFeedback = document.querySelector("#network-feedback");
const networkDialog = document.querySelector("#network-confirm");
const networkApply = document.querySelector("#network-apply");
let networkStatus;
let networkBusy = false;
let networkRevision = 0;
let networkAction;
const postureScore = document.querySelector("#posture-score");
const postureStatus = document.querySelector("#posture-status");
const postureChecks = document.querySelector("#posture-checks");
const exportButton = document.querySelector("#export-report");
const exportToast = document.querySelector("#export-toast");
let postureReport;
const licenseBadge = document.querySelector("#license-badge");
const licenseDialog = document.querySelector("#license-dialog");
const licenseDetails = document.querySelector("#license-details");
const licenseMachine = document.querySelector("#license-machine");
const copyMachine = document.querySelector("#copy-machine");
const licenseForm = document.querySelector("#license-form");
const licenseKey = document.querySelector("#license-key");
const licenseFeedback = document.querySelector("#license-feedback");
const submitLicense = document.querySelector("#submit-license");
const tierLabels = { community: "Community", pro: "Pro", enterprise: "Enterprise" };
let licenseStatus;
let licenseRevision = 0;

function hasPro() {
  return licenseStatus?.tier === "pro" || licenseStatus?.tier === "enterprise";
}

function renderLicense(status) {
  licenseStatus = status;
  const tier = tierLabels[status?.tier] || "Community";
  licenseBadge.textContent = tier;
  licenseBadge.title = "Manage Sentinel license";
  panel.dataset.paid = String(hasPro());
  licenseMachine.value = status?.machine_id || "Unavailable";
  copyMachine.disabled = !status?.machine_id;
  licenseDetails.replaceChildren();
  if (status?.sub) {
    const date = status.exp == null ? null : new Date(status.exp * 1000);
    const expiry = date
      ? Number.isNaN(date.getTime()) ? "Unix timestamp " + status.exp : date.toISOString().slice(0, 10) + " UTC"
      : "Perpetual";
    for (const [label, value] of [["Tier", tier], ["Subscriber", status.sub], ["Seats", status.seats], ["Expiration", expiry]]) {
      licenseDetails.append(node("dt", "", label), node("dd", "", value));
    }
  }
}

async function openLicense() {
  if (licenseDialog.open) return;
  licenseFeedback.textContent = "";
  licenseDialog.showModal();
  const revision = licenseRevision;
  try {
    const status = await invoke("get_license_status");
    if (revision === licenseRevision) renderLicense(status);
  } catch (error) {
    if (revision === licenseRevision) licenseFeedback.textContent = message(error);
  }
}

licenseBadge.addEventListener("click", () => void openLicense());
document.querySelector("#close-license").addEventListener("click", () => licenseDialog.close());
licenseDialog.addEventListener("close", () => { licenseKey.value = ""; });
copyMachine.addEventListener("click", async () => {
  if (!licenseStatus?.machine_id) return;
  try {
    await navigator.clipboard.writeText(licenseStatus.machine_id);
    licenseFeedback.textContent = "Machine ID copied.";
  } catch {
    licenseMachine.select();
    licenseFeedback.textContent = document.execCommand("copy")
      ? "Machine ID copied."
      : "Machine ID selected. Use your system copy shortcut.";
  }
});
licenseForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (submitLicense.disabled) return;
  const key = licenseKey.value.trim();
  if (!key) return;
  ++licenseRevision;
  submitLicense.disabled = true;
  licenseFeedback.textContent = "Verifying license…";
  try {
    const status = await invoke("activate_license", { key });
    if (status?.type !== "license_status") throw new Error("Unexpected activation response.");
    renderLicense(status);
    licenseKey.value = "";
    licenseFeedback.textContent = tierLabels[status.tier] + " activated.";
    renderPosture();
  } catch (error) {
    licenseFeedback.textContent = message(error);
  } finally {
    ++licenseRevision;
    submitLicense.disabled = false;
  }
});

const customRuleStatus = document.querySelector("#custom-rule-status");
const reloadRulesButton = document.querySelector("#reload-custom-rules");
let reloadingRules = false;
let customRuleRevision = 0;

function renderRuleStatus(report) {
  if (report?.type !== "custom_rules_status") {
    customRuleStatus.textContent = "Custom rules unavailable";
    reloadRulesButton.disabled = true;
    return;
  }
  const count = report.active_rules;
  const skipped = report.skipped_rules ? " · " + report.skipped_rules + " skipped" : "";
  customRuleStatus.textContent = count + (count === 1 ? " active custom rule" : " active custom rules") + skipped;
  reloadRulesButton.disabled = reloadingRules;
}

reloadRulesButton.addEventListener("click", async () => {
  reloadingRules = true;
  const revision = ++customRuleRevision;
  reloadRulesButton.disabled = true;
  customRuleStatus.textContent = "Reloading custom rules…";
  try {
    const report = await invoke("reload_custom_rules");
    reloadingRules = false;
    customRuleRevision = revision + 1;
    renderRuleStatus(report);
  } catch (error) {
    reloadingRules = false;
    customRuleRevision = revision + 1;
    customRuleStatus.textContent = message(error);
    reloadRulesButton.disabled = false;
  }
});
let lastPosture;
let exporting = false;
let toastTimer;
const headings = {
  badge: document.querySelector("#mode-badge"),
  title: document.querySelector("#pulse-title"),
  detail: document.querySelector("#pulse-detail"),
  total: document.querySelector("#total-alerts"),
  suspended: document.querySelector("#suspended-count"),
  resolved: document.querySelector("#resolved-count"),
  count: document.querySelector("#timeline-count"),
  empty: document.querySelector("#empty-message"),
};

const modes = {
  connecting: ["Connecting", "Connecting…", "Checking the local daemon."],
  active_defense: ["Active Defense", "Active defense", "Monitoring processes and canary tripwires."],
  audit_only: ["Audit Only", "Audit only", "Monitoring and recording threats without suspending processes."],
  offline: ["Daemon Offline", "Daemon offline", "Waiting for the local daemon to respond."],
};
const severities = new Set(["critical", "high", "low", "info"]);
const numberFormat = new Intl.NumberFormat();
const dateFormat = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
const expanded = new Set();
const busy = new Set();
const resolved = new Map();
const actionErrors = new Map();

let mode = "connecting";
let stats;
let recent = [];
let feedReady = false;
let feedError = "";
let statusError = "";
let windowError = "";
let confirming;
let polling = false;
let changingMode = false;
let modeRevision = 0;
let lastFeed;

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function invoke(command, args) {
  const send = window.__TAURI__?.core?.invoke;
  if (!send) return Promise.reject(new Error("Open Sentinel in the desktop app to connect."));
  return send(command, args);
}

function message(error) {
  return error instanceof Error ? error.message : String(error);
}

function formatCount(count) {
  return Number.isFinite(count) ? numberFormat.format(count) : "—";
}

function renderPulse() {
  const [badge, title, detail] = modes[mode];
  panel.dataset.mode = mode;
  headings.badge.textContent = badge;
  const connected = mode === "audit_only" || mode === "active_defense";
  headings.badge.disabled = !connected || changingMode;
  modeConfirm.disabled = !connected || changingMode;
  modeConfirm.textContent = changingMode
    ? "Switching…"
    : mode === "audit_only" ? "Enable Active Defense" : "Switch to Audit Only";
  if (!connected) closeModePopover(false);
  renderNetwork();
  renderPosture();
  headings.title.textContent = title;
  headings.detail.textContent = statusError || detail;
  telemetryBadge.hidden = !connected || !telemetry?.backend_name;
  telemetryBadge.textContent = telemetry?.backend_name ?? "";
  telemetryBadge.title = telemetry?.fallback_reason ?? "";
  telemetryBadge.dataset.kernel = String(telemetry?.is_kernel_mode === true);
  headings.total.textContent = formatCount(stats?.total_alerts);
  headings.suspended.textContent = formatCount(stats?.suspended_pids?.length);
  const resumed = stats?.resumed_processes;
  const terminated = stats?.terminated_processes;
  headings.resolved.textContent = formatCount(Number.isFinite(resumed) && Number.isFinite(terminated) ? resumed + terminated : undefined);
  headings.resolved.title = Number.isFinite(resumed) && Number.isFinite(terminated)
    ? formatCount(resumed) + " resumed, " + formatCount(terminated) + " terminated since the daemon started"
    : "Processes resumed or terminated since the daemon started";
}

function processFor(event) {
  return event?.SuspiciousExecutionChain?.child ??
    event?.RapidEnumerationBurst?.process ??
    event?.CanaryTriggered?.process ??
    event?.ProcessSpawned?.process ??
    event?.SuspiciousEgress?.process;
}

function pidFor(event) {
  if (event?.CustomRuleMatched) return event.CustomRuleMatched.pid;
  return processFor(event)?.pid ?? event?.RansomwareBehaviorDetected?.pid ??
    event?.PersistenceModified?.pid;
}

function contextFor(event, process) {
  const custom = event?.CustomRuleMatched;
  if (custom) return [custom.process_name, custom.rule?.author, custom.rule?.description].filter(Boolean).join(" · ");
  const download = event?.MaliciousDownloadDetected?.report;
  if (download) return download.target.split(/[\\/]/).pop();
  const startup = event?.PersistenceModified;
  if (startup) return startup.mechanism + " · " + (startup.entry_name || "(default)");
  const ransomware = event?.RansomwareBehaviorDetected;
  if (ransomware) return ransomware.indicator + " · " + ransomware.details;
  const injection = event?.PromptInjectionDetected;
  if (injection) return injection.source + " · " + injection.matched_pattern;
  const chain = event?.SuspiciousExecutionChain;
  if (chain) return chain.parent_name + " → " + (process?.name || "Child process");
  if (event?.RapidEnumerationBurst) {
    return formatCount(event.RapidEnumerationBurst.entry_count) + " reconnaissance commands in 2 seconds";
  }
  const path = event?.CanaryTriggered?.path;
  const locker = event?.CanaryTriggered?.locker_pid;
  if (typeof path === "string" && locker) {
    return path.split(/[\\/]/).pop() + " · Open by PID " + locker + " (unverified)";
  }
  if (typeof path === "string") return path.split(/[\\/]/).pop();
  return process?.name;
}

function eventTime(timestamp) {
  const millis = Number(timestamp?.secs_since_epoch) * 1000 + Number(timestamp?.nanos_since_epoch ?? 0) / 1e6;
  const time = node("time", "", "Time unavailable");
  const date = new Date(millis);
  if (Number.isFinite(date.getTime())) {
    time.dateTime = date.toISOString();
    time.textContent = dateFormat.format(date);
  }
  return time;
}

function detailLine(label, value) {
  const paragraph = node("p");
  paragraph.append(node("strong", "", label), document.createTextNode(" " + value));
  return paragraph;
}

function triageDetails(id, report) {
  if (!report) {
    const pending = node("p", "triage triage-pending");
    const dot = node("span", "pending-dot");
    dot.setAttribute("aria-hidden", "true");
    pending.append(dot, document.createTextNode("Analyzing threat telemetry..."));
    return pending;
  }
  const details = node("details", "triage");
  details.open = expanded.has(id);
  details.addEventListener("toggle", () => {
    if (details.open) expanded.add(id);
    else expanded.delete(id);
  });
  const summary = node("summary", "", "AI Forensic Triage");
  summary.dataset.focus = "triage";
  const body = node("div", "triage-body");
  const risk = node("div", "risk-row");
  const gauge = node("meter");
  gauge.min = 0;
  gauge.max = 100;
  gauge.value = report.risk_score;
  gauge.setAttribute("aria-label", "Risk score");
  risk.append(node("strong", "", "Risk"), gauge, node("span", "", report.risk_score + "/100"));
  body.append(
    risk,
    detailLine("Attack pattern", report.attack_pattern),
    node("p", "", report.plain_english_summary),
    detailLine("Recommended action", report.recommended_action),
  );
  details.append(summary, body);
  return details;
}

function eligibleAlerts() {
  const eligible = new Map();
  if (!feedReady || (mode !== "active_defense" && mode !== "audit_only")) return eligible;
  const suspended = new Set(stats?.suspended_pids ?? []);
  for (const { alert } of recent) {
    const pid = pidFor(alert.event);
    if (suspended.has(pid) && !eligible.has(pid) && alert.action_taken === "suspended") {
      eligible.set(pid, alert.id);
    }
  }
  return eligible;
}

const memoryInspections = new Map();
const expandedMemory = new Set();

function alertCard({ alert, triage_report }, eligible) {
  const { id } = alert;
  const process = processFor(alert.event);
  const pid = pidFor(alert.event);
  const severity = String(alert.severity).toLowerCase();
  const card = node("li", "alert-card");
  card.dataset.alertId = id;
  card.dataset.severity = severities.has(severity) ? severity : "info";

  const meta = node("div", "alert-meta");
  const identity = node("div", "alert-identity");
  identity.append(node("span", "severity", card.dataset.severity.toUpperCase()));
  if (Number.isInteger(pid)) identity.append(node("span", "alert-pid", "PID " + pid));
  meta.append(identity, eventTime(alert.timestamp));
  card.append(meta, node("h3", "alert-title", alert.title));
  const context = contextFor(alert.event, process);
  if (context) card.append(node("p", "alert-context", context));
  const inspection = alert.event?.ArtifactInspected?.report;
  const download = alert.event?.MaliciousDownloadDetected?.report;
  const startup = alert.event?.PersistenceModified;
  if (inspection || download) card.append(inspectionCard(inspection || download, false));
  if (startup) {
    const target = node("div", "artifact-inspection");
    target.append(detailLine("Startup target", startup.target_command || "No command recorded"));
    card.append(target);
  }
  if (!inspection) card.append(triageDetails(id, triage_report));
  const egress = alert.event?.SuspiciousEgress;
  if (egress) {
    if (egress.reason) card.append(node("p", "alert-context", egress.reason));
    const remote = remoteAddress(egress.destination);
    if (remote) {
      if (isIpv4(remote)) card.append(enrichmentPanel(remote, "ipv4"));
      const area = node("div", "actions");
      const blocked = networkStatus?.blocked_ips?.includes(remote);
      area.append(actionButton(blocked ? "IP Blocked" : "Block IP", "block-ip", false,
        blocked || !networkStatus || networkBusy || mode === "offline", () => confirmNetwork({
          command: "block_remote_ip",
          args: { ip: remote },
          title: "Block " + remote + "?",
          detail: "Sentinel will block traffic to and from this address. Other connections to it will also stop.",
          label: "Block IP",
        })));
      card.append(area);
    }
  }

  const memory = memoryInspections.get(id);
  if (memory?.report || alert.memory_scan) {
    card.append(memoryDetails(id, memory?.report || alert.memory_scan));
  }
  if (memory?.error) {
    const error = node("p", "action-note", memory.error);
    error.setAttribute("role", "status");
    card.append(error);
  }

  const result = resolved.get(id);
  const error = actionErrors.get(id);
  const actionable = eligible.get(pid) === id && !result;
  if (actionable || result || error) {
    const area = node("div", "action-area");
    if (result || error) {
      const note = node("p", "action-note", result || error);
      note.setAttribute("role", "status");
      area.append(note);
    }
    if (actionable) renderActions(area, id, pid);
    card.append(area);
  }
  return card;
}

function memoryDetails(id, report) {
  const details = node("details", "memory-report");
  details.open = expandedMemory.has(id);
  details.addEventListener("toggle", () => {
    if (details.open) expandedMemory.add(id);
    else expandedMemory.delete(id);
  });
  details.append(node("summary", "", "Memory inspection · PID " + report.pid));
  if (report.unavailable_reason) details.append(node("p", "", report.unavailable_reason));
  if (report.scanned_regions > 0) {
    details.append(node("p", "", report.scanned_regions + " regions reviewed · " +
      report.rwx_regions + " RWX · risk " + report.risk_score + "/100"));
  }
  if (report.scanned_bytes > 0) details.append(node("p", "", report.scanned_bytes.toLocaleString() + " bytes sampled"));
  if (report.findings?.length) {
    const findings = node("ul", "artifact-findings");
    for (const finding of report.findings) {
      findings.append(node("li", "", finding.indicator + " · " + finding.region_base +
        " · " + finding.region_size + " bytes" + (finding.excerpt ? " · " + finding.excerpt : "")));
    }
    details.append(findings);
  } else if (!report.unavailable_reason) {
    details.append(node("p", "", "No indicators in the sampled memory."));
  }
  return details;
}

async function inspectMemory(id, pid) {
  memoryInspections.set(id, { pending: true });
  renderFeed(id, "memory");
  try {
    const report = await invoke("scan_process_memory", { pid });
    if (report?.type !== "memory_scan_result" || report.pid !== pid) {
      throw new Error("Sentinel returned an unexpected memory inspection reply.");
    }
    memoryInspections.set(id, { report });
    expandedMemory.add(id);
  } catch (error) {
    memoryInspections.set(id, { error: message(error) });
  }
  renderFeed(id, "memory");
}

function actionButton(label, key, danger, disabled, handler) {
  const button = node("button", danger ? "danger" : "", label);
  button.type = "button";
  button.dataset.focus = key;
  button.disabled = disabled;
  button.addEventListener("click", handler);
  return button;
}

function renderActions(area, id, pid) {
  const actions = node("div", "actions");
  const inspecting = Boolean(memoryInspections.get(id)?.pending);
  const pending = busy.has(pid) || inspecting;
  if (confirming === id) {
    area.append(node("p", "action-note", "Terminate PID " + pid + "? The process will exit immediately."));
    actions.append(
      actionButton("Cancel", "cancel", false, pending, () => {
        confirming = undefined;
        renderFeed(id, "terminate");
      }),
      actionButton("Confirm termination", "confirm", true, pending, () => runAction(id, pid, true)),
    );
  } else {
    area.append(node("p", "action-note", "PID " + pid + " suspended"));
    actions.append(
      actionButton(inspecting ? "Inspecting…" : "Inspect Memory", "memory", false, pending, () => inspectMemory(id, pid)),
      actionButton("Resume Process", "resume", false, pending, () => runAction(id, pid, false)),
      actionButton("Terminate Threat", "terminate", true, pending, () => {
        confirming = id;
        actionErrors.delete(id);
        renderFeed(id, "cancel");
      }),
    );
  }
  area.append(actions);
}

function renderFeed(focusId, focusKey) {
  const eligible = eligibleAlerts();
  if (confirming && !Array.from(eligible.values()).includes(confirming)) confirming = undefined;
  const signature = JSON.stringify([recent, Array.from(eligible), confirming, Array.from(busy), Array.from(resolved), Array.from(actionErrors), Array.from(memoryInspections), networkStatus?.blocked_ips, Boolean(networkStatus), networkBusy, mode]);
  if (signature !== lastFeed) {
    const focused = document.activeElement;
    focusId ??= focused?.closest("[data-alert-id]")?.dataset.alertId;
    focusKey ??= focused?.dataset.focus;
    list.replaceChildren(...recent.map(entry => alertCard(entry, eligible)));
    if (focusId && focusKey) {
      const card = Array.from(list.children).find(child => child.dataset.alertId === focusId);
      Array.from(card?.querySelectorAll("[data-focus]") ?? [])
        .find(element => element.dataset.focus === focusKey)?.focus({ preventScroll: true });
    }
    lastFeed = signature;
  }
  list.hidden = recent.length === 0;
  empty.hidden = recent.length !== 0;
  headings.count.textContent = recent.length ? formatCount(recent.length) + " recent" : "";
  headings.empty.textContent = mode === "offline"
    ? "Activity will appear when the daemon reconnects."
    : feedReady ? "All quiet — monitoring processes & canary tripwires" : "Waiting for activity…";
  notice.textContent = windowError || feedError;
  notice.hidden = !notice.textContent;
}

async function runAction(id, pid, terminate) {
  if (busy.has(pid) || eligibleAlerts().get(pid) !== id || resolved.has(id) ||
      (terminate && confirming !== id)) return;
  busy.add(pid);
  actionErrors.delete(id);
  renderFeed();
  try {
    await invoke(terminate ? "kill_suspended_process" : "resume_suspended_process", { pid });
    resolved.set(id, terminate ? "PID " + pid + " terminated." : "PID " + pid + " resumed.");
    if (confirming === id) confirming = undefined;
  } catch (error) {
    actionErrors.set(id, message(error));
    if (confirming === id) confirming = undefined;
  } finally {
    busy.delete(pid);
    renderFeed();
    void refresh();
  }
}

async function refresh() {
  if (polling || changingMode) return;
  polling = true;
  const revision = modeRevision;
  try {
    const networkPoll = networkRevision;
    const ruleRevision = customRuleRevision;
    const currentLicenseRevision = licenseRevision;
    const [status, feed, network, posture, customRules] = await Promise.allSettled([
      invoke("get_daemon_status"),
      invoke("fetch_recent_alerts", { limit: 20 }),
      invoke("get_network_status"),
      invoke("get_posture_report"),
      invoke("get_custom_rules_status"),
    ]);
    if (revision !== modeRevision) return;
    const statusLive = status.status === "fulfilled" &&
      (status.value?.mode === "active_defense" || status.value?.mode === "audit_only");
    mode = statusLive ? status.value.mode : "offline";
    const latestLicense = statusLive ? status.value.license
      : await invoke("get_license_status").catch(() => undefined);
    if (revision !== modeRevision) return;
    if (!submitLicense.disabled && currentLicenseRevision === licenseRevision) {
      renderLicense(latestLicense);
    }
    if (!reloadingRules && ruleRevision === customRuleRevision) {
      renderRuleStatus(statusLive && customRules.status === "fulfilled" ? customRules.value : undefined);
    }
    statusError = status.status === "rejected" ? message(status.reason) : "";
    stats = statusLive ? status.value.stats : undefined;
    telemetry = statusLive ? status.value.telemetry : undefined;
    postureReport = statusLive && posture.status === "fulfilled" &&
      posture.value?.type === "posture_report" ? posture.value : undefined;
    if (networkPoll === networkRevision && network.status === "fulfilled" &&
        network.value?.type === "network_status") {
      networkStatus = network.value;
    }
    feedReady = feed.status === "fulfilled" && Array.isArray(feed.value?.alerts);
    if (feedReady) {
      recent = feed.value.alerts;
      const ids = new Set(recent.map(({ alert }) => alert.id));
      for (const id of expanded) if (!ids.has(id)) expanded.delete(id);
      for (const id of resolved.keys()) if (!ids.has(id)) resolved.delete(id);
      for (const id of actionErrors.keys()) if (!ids.has(id)) actionErrors.delete(id);
      for (const id of memoryInspections.keys()) if (!ids.has(id)) memoryInspections.delete(id);
      for (const id of expandedMemory) if (!ids.has(id)) expandedMemory.delete(id);
    }
    feedError = !statusLive
      ? recent.length ? "Daemon offline. Showing the last received alerts." : ""
      : feedReady ? "" : "Recent alerts are temporarily unavailable.";
    renderPulse();
    renderFeed();
  } finally {
    polling = false;
  }
}

const mitreCard = document.querySelector("#mitre-card");
const mitreStatus = document.querySelector("#mitre-status");
const mitreTactics = document.querySelector("#mitre-tactics");
let mitreLoading = false;
let lastMitreReport;

async function refreshMitre() {
  if (!mitreCard.open || mitreLoading) return;
  mitreLoading = true;
  try {
    const report = await invoke("get_mitre_coverage");
    if (report?.type !== "mitre_coverage" || !Array.isArray(report.tactics)) {
      throw new Error("Coverage report unavailable");
    }
    mitreStatus.textContent = "Historical hits reflect stored alerts.";
    const signature = JSON.stringify(report);
    if (signature === lastMitreReport) return;
    lastMitreReport = signature;
    mitreTactics.replaceChildren();
    for (const tactic of report.tactics) {
      const item = node("li", "mitre-tactic");
      item.append(node("strong", "", tactic.tactic));
      item.append(node("span", "mitre-hits", tactic.historical_hits + (tactic.historical_hits === 1 ? " hit" : " hits")));
      for (const defense of tactic.defenses) {
        const label = defense.rule + (defense.technique_id ? " · " + defense.technique_id : "");
        item.append(node("span", defense.active ? "mitre-active" : "mitre-inactive",
          (defense.active ? "" : "Off · ") + label));
      }
      if (!tactic.defenses.length) item.append(node("span", "mitre-inactive", "No mapped rule"));
      mitreTactics.append(item);
    }
  } catch {
    mitreStatus.textContent = "Detection coverage is unavailable.";
    mitreTactics.replaceChildren();
    lastMitreReport = undefined;
  } finally {
    mitreLoading = false;
  }
}

mitreCard.addEventListener("toggle", () => { void refreshMitre(); });
setInterval(() => { void refreshMitre(); }, 15000);

function renderPosture() {
  exportButton.disabled = exporting || (hasPro() && (mode === "offline" || mode === "connecting"));
  exportButton.textContent = exporting ? "Exporting…" : hasPro() ? "Export Report" : "Export Report · Pro";
  const signature = JSON.stringify(postureReport);
  if (signature === lastPosture && postureReport) return;
  lastPosture = signature;
  postureScore.textContent = postureReport ? postureReport.score + " / 100" : "—";
  postureStatus.textContent = postureReport
    ? "Grade " + postureReport.grade
    : mode === "connecting" ? "Waiting for checks…" : "Posture checks unavailable.";
  postureChecks.replaceChildren();
  for (const check of postureReport?.checks ?? []) {
    const item = node("li", check.passed ? "posture-passed" : "");
    const title = node("strong", "", (check.passed ? "✓ " : "○ ") + check.title);
    const points = node("span", "posture-points", (check.passed ? check.weight : 0) + " / " + check.weight);
    item.append(title, points);
    if (check.recommendation) item.append(node("p", "", check.recommendation));
    postureChecks.append(item);
  }
}

exportButton.addEventListener("click", async () => {
  if (!hasPro()) { await openLicense(); return; }
  if (exporting) return;
  exporting = true;
  renderPosture();
  window.clearTimeout(toastTimer);
  exportToast.hidden = true;
  try {
    const result = await invoke("export_forensic_bundle");
    if (result?.type !== "forensic_bundle_exported" || typeof result.path !== "string") {
      throw new Error("Sentinel returned an unexpected export response.");
    }
    exportToast.textContent = "Report saved to " + result.path;
  } catch (error) {
    exportToast.textContent = "Export failed. " + message(error);
  } finally {
    exporting = false;
    renderPosture();
    exportToast.hidden = false;
    toastTimer = window.setTimeout(() => { exportToast.hidden = true; }, 12000);
  }
});

function remoteAddress(endpoint) {
  if (typeof endpoint !== "string") return null;
  if (endpoint.startsWith("[")) {
    const end = endpoint.indexOf("]");
    return end > 1 ? endpoint.slice(1, end) : null;
  }
  const end = endpoint.lastIndexOf(":");
  return end > 0 ? endpoint.slice(0, end) : null;
}

function renderNetwork() {
  const partial = networkStatus?.quarantine === "partial";
  const isolated = partial || networkStatus?.quarantine === "active";
  isolatedBanner.hidden = !isolated;
  isolatedBanner.textContent = partial ? "PARTIALLY ISOLATED" : "ISOLATED";
  quarantineButton.textContent = networkBusy ? "Applying…" : isolated ? "Restore Network" : "Isolate Host";
  quarantineButton.disabled = !networkStatus || networkBusy || mode === "offline" || changingMode;
}

function confirmNetwork(action) {
  if (!networkStatus || networkBusy || mode === "offline") return;
  networkAction = action;
  document.querySelector("#network-confirm-title").textContent = action.title;
  document.querySelector("#network-confirm-copy").textContent = mode === "audit_only"
    ? "Audit Only will simulate this change. " + action.detail
    : action.detail;
  networkApply.textContent = mode === "audit_only" ? "Simulate" : action.label;
  networkDialog.showModal();
}

quarantineButton.addEventListener("click", () => {
  const enabled = !["active", "partial"].includes(networkStatus?.quarantine);
  confirmNetwork({
    command: "set_host_quarantine",
    args: { enabled },
    title: enabled ? "Isolate this host?" : "Restore external network access?",
    detail: enabled
      ? "External connections will be blocked. Loopback and private LAN traffic will stay available."
      : "Sentinel will remove its quarantine rules. Individual IP blocks will stay in place.",
    label: enabled ? "Isolate Host" : "Restore Network",
  });
});
document.querySelector("#network-cancel").addEventListener("click", () => networkDialog.close());
networkApply.addEventListener("click", async () => {
  const action = networkAction;
  networkDialog.close();
  if (!action || networkBusy) return;
  networkBusy = true;
  networkRevision++;
  networkFeedback.textContent = "";
  renderPulse();
  renderFeed();
  try {
    const result = await invoke(action.command, action.args);
    if (result?.type !== "network_status") throw new Error("Network status unavailable.");
    networkStatus = result;
    networkFeedback.textContent = result.dry_run
      ? "Simulated. Firewall unchanged."
      : action.command === "block_remote_ip" ? "IP blocked." : result.quarantine === "active" ? "External traffic blocked." : "Quarantine removed.";
  } catch (error) {
    networkFeedback.textContent = message(error);
  } finally {
    networkBusy = false;
    networkRevision++;
    renderPulse();
    renderFeed();
    void refresh();
  }
});

function closeModePopover(restoreFocus) {
  modePopover.hidden = true;
  headings.badge.setAttribute("aria-expanded", "false");
  if (restoreFocus && !headings.badge.disabled) headings.badge.focus();
}

headings.badge.addEventListener("click", () => {
  if (!modePopover.hidden) {
    closeModePopover(false);
    return;
  }
  modeFeedback.hidden = true;
  modePopover.hidden = false;
  headings.badge.setAttribute("aria-expanded", "true");
  modeCancel.focus();
});
modeCancel.addEventListener("click", () => closeModePopover(true));
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && !modePopover.hidden) closeModePopover(true);
});

modeConfirm.addEventListener("click", async () => {
  if (changingMode || (mode !== "audit_only" && mode !== "active_defense")) return;
  const auditOnly = mode === "active_defense";
  changingMode = true;
  modeRevision += 1;
  modeFeedback.hidden = true;
  renderPulse();
  let succeeded = false;
  try {
    const status = await invoke("set_daemon_mode", { auditOnly });
    if (status?.type !== "pong" || (status.mode !== "audit_only" && status.mode !== "active_defense")) {
      throw new Error("Sentinel returned an unexpected protection mode.");
    }
    mode = status.mode;
    stats = status.stats;
    telemetry = status.telemetry;
    statusError = "";
    succeeded = true;
  } catch (error) {
    modeFeedback.textContent = message(error);
    modeFeedback.hidden = false;
  } finally {
    changingMode = false;
    renderPulse();
    renderFeed();
    if (succeeded) closeModePopover(true);
    else modeConfirm.focus();
    void refresh();
  }
});

hideWindow.addEventListener("click", async () => {
  try {
    await window.__TAURI__.window.getCurrentWindow().hide();
    windowError = "";
  } catch (error) {
    windowError = "Could not minimize to the tray. " + message(error);
  }
  renderFeed();
});

const chatForm = document.querySelector("#chat-form");
const chatDrawer = document.querySelector("#chat-drawer");
const chatThread = document.querySelector("#chat-thread");
const chatInput = document.querySelector("#chat-question");
const chatSend = document.querySelector("#chat-send");
const chatSuggestions = document.querySelectorAll(".chat-suggestions button");
let asking = false;

function scrollChat() {
  chatThread.scrollTop = chatThread.scrollHeight;
}

async function ask(question) {
  question = question.trim();
  if (asking || !question) return;
  chatDrawer.hidden = false;
  chatDrawer.open = true;
  if (new TextEncoder().encode(question).length > 1000) {
    chatThread.append(node("p", "chat-message chat-error", "That question is too long. Please shorten it."));
    scrollChat();
    return;
  }
  asking = true;
  chatSend.disabled = true;
  for (const chip of chatSuggestions) chip.disabled = true;
  chatInput.value = "";
  const thinking = node("p", "chat-message chat-thinking");
  const pulse = node("span", "pending-dot");
  pulse.setAttribute("aria-hidden", "true");
  thinking.append(pulse, document.createTextNode("Thinking…"));
  chatThread.append(node("p", "chat-message chat-question", question), thinking);
  scrollChat();
  try {
    const reply = await invoke("ask_sentinel", { question });
    if (reply?.type !== "chat_reply" || typeof reply.answer !== "string") {
      throw new Error("Sentinel returned an unexpected reply.");
    }
    const answer = node("div", "chat-message chat-answer");
    answer.append(node("p", "", reply.answer));
    if (typeof reply.executed_sql === "string") {
      const audit = node("details", "hunt-audit");
      const count = reply.matched_rows ?? 0;
      audit.append(node("summary", "", "View SQL · " + count + (count === 1 ? " result row" : " result rows")));
      audit.append(node("pre", "", reply.executed_sql));
      answer.append(audit);
    }
    thinking.replaceWith(answer);
  } catch (error) {
    thinking.replaceWith(node("p", "chat-message chat-error", message(error)));
    if (!chatInput.value) chatInput.value = question;
  } finally {
    asking = false;
    chatSend.disabled = false;
    for (const chip of chatSuggestions) chip.disabled = false;
    scrollChat();
  }
}

const capabilityLabels = {
  process_injection: "Process Injection",
  ransomware_encryption: "Ransomware Encryption",
  network_c2: "Network C2",
  persistence_registry: "Registry Persistence",
  credential_access: "Credential Access",
  anti_analysis: "Anti-Analysis",
  packed_section: "Packed Section",
};

function binaryList(title, entries) {
  const details = node("details", "binary-list");
  details.append(node("summary", "", title + " (" + entries.length + ")"));
  const list = node("ul", "artifact-findings");
  for (const entry of entries) {
    list.append(node("li", "", entry));
  }
  details.append(list);
  return details;
}

function binaryBreakdown(binary) {
  const details = node("section", "binary-breakdown");
  details.append(node("h4", "", "Static binary analysis"));
  details.append(node("p", "artifact-score", binary.binary_format + " · " + binary.architecture));
  if (Number.isSafeInteger(binary.entry_point) && binary.entry_point > 0) {
    const label = binary.binary_format === "PE" ? "Entry point RVA" : "Entry point";
    details.append(detailLine(label, "0x" + binary.entry_point.toString(16)));
  }
  if (binary.detected_capabilities.length) {
    const badges = node("ul", "binary-capabilities");
    badges.setAttribute("aria-label", "Possible capabilities");
    for (const capability of binary.detected_capabilities) {
      badges.append(node("li", "", capabilityLabels[capability] || capability));
    }
    details.append(badges, node("p", "artifact-score", "These static indicators can also appear in legitimate software."));
  } else {
    details.append(node("p", "artifact-score", "No tracked binary capabilities detected."));
  }
  if (binary.suspicious_imports.length) details.append(binaryList("Suspicious imports", binary.suspicious_imports));
  if (binary.extracted_iocs.length) details.append(binaryList("Embedded indicators", binary.extracted_iocs));
  if (binary.sections.length) details.append(binaryList("Sections", binary.sections));
  return details;
}

const enrichmentViews = new Map();

function isIpv4(value) {
  return /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(value);
}

function enrichmentPanel(ioc, kind) {
  const key = kind + ":" + ioc;
  const panel = node("section", "enrichment-panel");
  const button = node("button", "enrichment-button", "Enrich IOC");
  button.type = "button";
  button.title = "Check this indicator with configured threat intelligence sources";
  const result = node("div", "enrichment-result");
  result.setAttribute("role", "status");
  panel.append(button, result);

  function update() {
    const state = enrichmentViews.get(key);
    button.disabled = Boolean(state?.pending);
    button.textContent = state?.pending ? "Enriching…" : "Enrich IOC";
    result.replaceChildren();
    if (state?.error) result.append(node("p", "", state.error));
    const report = state?.report;
    if (!report) return;
    result.append(node("strong", "", report.reputation_label));
    if (report.total_engines > 0) {
      result.append(node("p", "", report.malicious_votes + "/" + report.total_engines + " engines malicious · VirusTotal"));
    }
    if (report.sources_queried?.length) result.append(node("p", "artifact-score", report.sources_queried.join(" · ")));
    if (report.tags?.length) {
      const tags = node("ul", "binary-capabilities");
      for (const tag of report.tags) tags.append(node("li", "", tag));
      result.append(tags);
    }
    if (report.ai_assessment) result.append(detailLine("AI assessment", report.ai_assessment));
  }

  button.addEventListener("click", () => {
    if (enrichmentViews.get(key)?.pending) return;
    const state = {};
    state.pending = (async () => {
      try {
        const report = await invoke("enrich_ioc", { ioc, iocType: kind });
        if (report?.type !== "enrichment_result") throw new Error("Unexpected enrichment response.");
        state.report = report;
      } catch (error) {
        state.error = message(error);
      } finally {
        state.pending = undefined;
        update();
      }
    })();
    enrichmentViews.set(key, state);
    update();
  });
  update();
  void enrichmentViews.get(key)?.pending?.then(update);
  return panel;
}

function artifactIndicator(report) {
  if (/^[a-f0-9]{64}$/i.test(report.sha256 ?? "") &&
      !report.findings?.some(finding => finding.includes("SHA-256 covers that prefix"))) {
    return [report.sha256, "sha256"];
  }
  if (report.artifact_type === "url") {
    try {
      const url = new URL(report.target);
      if (!["http:", "https:"].includes(url.protocol)) return null;
      if (isIpv4(url.hostname)) return [url.hostname, "ipv4"];
      if (url.hostname.includes(".") && !url.hostname.includes(":")) return [url.hostname, "domain"];
    } catch {
      // Stored reports can contain a redacted target.
    }
  }
  return null;
}

function inspectionCard(report, showTarget = true) {
  const card = node("article", "artifact-inspection");
  const heading = node("div", "artifact-heading");
  const verdicts = { safe: "Safe", suspicious: "Suspicious", dangerous: "Dangerous" };
  const verdict = node("span", "artifact-verdict", verdicts[report.verdict] || "Unknown");
  verdict.dataset.verdict = report.verdict;
  heading.append(node("strong", "", "Artifact inspection"), verdict);
  card.append(heading, node("p", "artifact-score", "Static risk score " + report.risk_score + "/100"));
  if (showTarget) card.append(node("p", "artifact-target", report.target));
  if (report.sha256) card.append(detailLine("SHA-256", report.sha256));
  if (report.findings?.length) {
    const findings = node("ul", "artifact-findings");
    for (const finding of report.findings) findings.append(node("li", "", finding));
    card.append(findings);
  } else {
    card.append(node("p", "", "No static indicators found. This check cannot establish that an artifact is safe."));
  }
  if (report.reverse_engineering) {
    const proDetails = binaryBreakdown(report.reverse_engineering);
    proDetails.classList.add("paid-inspection");
    const upgrade = node("button", "license-badge inspection-upgrade", "Advanced binary details · Pro");
    upgrade.type = "button";
    upgrade.addEventListener("click", () => void openLicense());
    card.append(proDetails, upgrade);
  }
  const indicator = artifactIndicator(report);
  if (indicator) card.append(enrichmentPanel(...indicator));
  if (report.ai_summary) card.append(detailLine("AI advice", report.ai_summary));
  else if (showTarget) card.append(node("p", "artifact-score", "AI advice unavailable."));
  return card;
}

async function inspectArtifact(target, isFile) {
  chatDrawer.hidden = false;
  chatDrawer.open = true;
  const pending = node("p", "chat-message chat-thinking", "Inspecting " + (isFile ? "file" : "link") + "…");
  chatThread.append(pending);
  scrollChat();
  try {
    const report = await invoke("inspect_artifact", { target, isFile });
    if (report?.type !== "artifact_report_result") {
      throw new Error("Sentinel returned an unexpected inspection response.");
    }
    pending.replaceWith(inspectionCard(report));
    void refresh();
  } catch (error) {
    pending.replaceWith(node("p", "chat-message chat-error", message(error)));
  }
  scrollChat();
}

function pastedLink(text) {
  const trimmed = text.trim();
  if (/^https?:\/\/\S+$/i.test(trimmed)) return trimmed;
  return trimmed.match(/https?:\/\/[^\s<>"']+/i)?.[0].replace(/[.,;!?)]*$/, "");
}

chatInput.addEventListener("paste", event => {
  const text = event.clipboardData?.getData("text") || "";
  const link = pastedLink(text);
  if (!link) return;
  // Keep a link-only paste out of the chat message.
  if (link === text.trim()) event.preventDefault();
  void inspectArtifact(link, false);
});

const webview = window.__TAURI__?.webview?.getCurrentWebview();
if (webview) {
  webview.onDragDropEvent(async ({ payload }) => {
    panel.classList.toggle("artifact-drop-active", payload.type === "enter" || payload.type === "over");
    if (payload.type === "drop") {
      for (const target of payload.paths) await inspectArtifact(target, true);
    }
  }).catch(error => {
    const hint = document.querySelector(".sandbox-hint");
    hint.textContent = "File drop unavailable. Paste a link to inspect it.";
    console.warn(message(error));
  });
}

chatForm.addEventListener("submit", event => {
  event.preventDefault();
  const text = chatInput.value.trim();
  const link = pastedLink(text);
  if (link && link === text) {
    chatInput.value = "";
    void inspectArtifact(link, false);
  } else {
    void ask(text);
  }
});
for (const chip of chatSuggestions) {
  chip.addEventListener("click", () => void ask(chip.textContent));
}
chatDrawer.addEventListener("toggle", scrollChat);

window.addEventListener("focus", refresh);
window.setInterval(refresh, 2000);
void refresh();
