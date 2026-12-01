"use strict";

const state = {
  configured: false,
  sessionId: null,
  customer: null,
  outcomes: null,
  eventSource: null,
  consoleEntries: [],
  sessionExpiresAt: null,
  sessionTimer: null,
  sessionSyncTimer: null,
  sessionSyncing: false,
  redirecting: false,
  sessionChannel: null,
  activeRequests: 0,
  extensionAvailable: false,
  warningStatusCheckedAt: 0,
};

// Only an explicit Stay request can extend the backend-owned deadline.
const SESSION_SYNC_INTERVAL_MS = 60000;
const SESSION_WARNING_SECONDS = 300;
const SESSION_CHANNEL_NAME = "l2-credential-session";

const elements = {};

document.addEventListener("DOMContentLoaded", () => {
  [
    "notice", "searchForm", "identifier", "searchButton", "searchResetButton", "reviewSection",
    "formattedCustomerDetails", "customerCards", "deletionBlock",
    "deletionWarning", "deleteButton", "outcomeSection",
    "outcomeCards", "commentsSection", "commentsText", "copyCommentsButton",
    "wrapUpButton", "resetButton",
    "console", "clearConsoleButton", "rawToggle", "connectionDot",
    "connectionStatus", "consolePanel", "toggleConsoleButton",
    "mixedPolicyDialog", "mixedPolicyYesButton", "mixedPolicyNoButton",
    "deleteConfirmDialog", "deleteConfirmYesButton", "deleteConfirmNoButton",
    "strataReminderDialog", "strataPolicyNumbers", "strataReminderDoneButton",
    "sessionPanel", "sessionStatus", "endSessionButton",
    "sessionWarning", "stayButton",
    "deletionSummarySection", "deletionSummaryText", "deletionSummaryCopy",
  ].forEach((id) => {
    elements[id] = document.getElementById(id);
  });

  elements.searchForm.addEventListener("submit", searchCustomer);
  elements.searchResetButton.addEventListener("click", resetSearchInput);
  elements.deletionSummaryCopy.append(createCopyIconButton(
    () => copyText(elements.deletionSummaryText.textContent, "deletion summary"),
    "Copy deletion summary"
  ));
  elements.deleteButton.addEventListener("click", requestDeletion);
  elements.deleteConfirmYesButton.addEventListener("click", () => {
    if (!elements.deleteConfirmDialog.open) return;
    closeDeleteConfirmDialog();
    deleteCustomer(false);
  });
  elements.deleteConfirmNoButton.addEventListener("click", () => {
    closeDeleteConfirmDialog();
    elements.deleteButton.focus();
  });
  elements.deleteConfirmDialog.addEventListener("cancel", (event) => event.preventDefault());
  elements.strataReminderDoneButton.addEventListener("click", closeStrataReminder);
  elements.strataReminderDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    closeStrataReminder();
  });
  elements.mixedPolicyYesButton.addEventListener("click", confirmMixedPolicyClosure);
  elements.mixedPolicyNoButton.addEventListener("click", declineMixedPolicyClosure);
  // The closure decision must be made explicitly with Yes or No.
  elements.mixedPolicyDialog.addEventListener("cancel", (event) => event.preventDefault());
  elements.resetButton.addEventListener("click", resetWorkflow);
  elements.wrapUpButton.addEventListener("click", wrapUp);
  elements.copyCommentsButton.addEventListener("click", copyComments);
  elements.clearConsoleButton.addEventListener("click", clearConsole);
  elements.rawToggle.addEventListener("change", renderConsole);
  elements.toggleConsoleButton.addEventListener("click", toggleConsole);
  elements.endSessionButton.addEventListener("click", endCredentialSession);
  elements.stayButton.addEventListener("click", stayInSession);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") syncCredentialSession();
  });
  if ("BroadcastChannel" in window) {
    state.sessionChannel = new BroadcastChannel(SESSION_CHANNEL_NAME);
    state.sessionChannel.addEventListener("message", syncCredentialSession);
  }

  connectConsole();
  loadConfigurationStatus();
});

async function apiRequest(url, options = {}) {
  const isWork = ["/api/v1/search", "/api/v1/delete", "/api/v1/session/purge"].includes(url);
  if (isWork) {
    state.activeRequests += 1;
    syncCredentialSession();
  }
  try {
    const response = await fetch(url, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {}),
      },
    });
    if (!response.ok) {
      let detail = `Request failed with HTTP ${response.status}`;
      let payload = null;
      try {
        payload = await response.json();
        if (payload.detail) {
          detail = Array.isArray(payload.detail)
            ? payload.detail.map((item) => item.msg).join("; ")
            : payload.detail;
        }
      } catch (error) {
        if (!(error instanceof SyntaxError)) throw error;
      }
      const failure = new Error(detail);
      if (response.status === 401 && payload?.reauthentication_required) {
        failure.reauthentication = true;
        redirectToSetup(payload.reason);
      }
      throw failure;
    }
    return response.json();
  } finally {
    if (isWork) {
      state.activeRequests -= 1;
      elements.sessionWarning.hidden = true;
      syncCredentialSession();
    }
  }
}

async function loadConfigurationStatus() {
  try {
    applySessionStatus(await apiRequest("/api/v1/credentials/status"));
  } catch (error) {
    if (error.reauthentication) return;
    state.configured = false;
    elements.searchButton.disabled = true;
    showNotice(error.message, "error");
  }
}

function applySessionStatus(status) {
  if (!status.active) {
    redirectToSetup(status.reason);
    return;
  }
  if (!state.configured) {
    state.configured = true;
    elements.searchButton.disabled = false;
  }
  state.sessionExpiresAt = Date.now() + status.remaining_seconds * 1000;
  state.extensionAvailable = status.extension_available;
  elements.sessionPanel.hidden = false;
  renderSessionCountdown();
  if (!state.sessionTimer) {
    state.sessionTimer = window.setInterval(renderSessionCountdown, 1000);
  }
  if (!state.sessionSyncTimer) {
    state.sessionSyncTimer = window.setInterval(
      syncCredentialSession,
      SESSION_SYNC_INTERVAL_MS
    );
  }
}

async function syncCredentialSession() {
  if (state.sessionSyncing || state.redirecting) return;
  state.sessionSyncing = true;
  try {
    applySessionStatus(await apiRequest("/api/v1/credentials/status"));
  } catch (error) {
    // Keep the last known countdown; the next sync or action will recheck.
  } finally {
    state.sessionSyncing = false;
  }
}

function renderSessionCountdown() {
  if (state.sessionExpiresAt === null) return;
  const remaining = Math.max(
    0,
    Math.floor((state.sessionExpiresAt - Date.now()) / 1000)
  );
  if (remaining === 0) {
    elements.sessionStatus.textContent = "Credential session: checking...";
    syncCredentialSession();
    return;
  }
  const warning = remaining <= SESSION_WARNING_SECONDS;
  elements.sessionStatus.textContent = `Credential session: ${formatDuration(remaining)} remaining`;
  if (
    warning && state.activeRequests > 0
    && Date.now() - state.warningStatusCheckedAt >= 1000
  ) {
    state.warningStatusCheckedAt = Date.now();
    syncCredentialSession();
  }
  elements.sessionStatus.title = `Expires at ${new Date(state.sessionExpiresAt).toLocaleTimeString()}. Only Stay during an active request adds 10 minutes.`;
  elements.sessionWarning.hidden = !(
    warning && state.extensionAvailable && state.activeRequests > 0
  );
  elements.sessionStatus.className = warning
    ? "rounded-full border border-amber-300 bg-amber-50 px-3 py-1 text-sm font-semibold text-amber-800"
    : "rounded-full border border-slate-300 bg-slate-50 px-3 py-1 text-sm font-medium text-slate-700";
}

function formatDuration(totalSeconds) {
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours) return `${hours}h ${String(minutes).padStart(2, "0")}m`;
  if (minutes) return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
  return `${seconds}s`;
}

function redirectToSetup(reason) {
  if (state.redirecting) return;
  state.redirecting = true;
  purgeFrontendState();
  window.clearInterval(state.sessionTimer);
  window.clearInterval(state.sessionSyncTimer);
  if (state.eventSource) state.eventSource.close();
  state.sessionChannel?.postMessage({ type: "session-ended" });
  const query = reason ? `?reason=${encodeURIComponent(reason)}` : "";
  window.location.replace(`/setup${query}`);
}

async function stayInSession() {
  setBusy(elements.stayButton, true, "Extending...");
  try {
    applySessionStatus(await apiRequest("/api/v1/credentials/extend", {
      method: "POST",
      body: "{}",
    }));
    elements.sessionWarning.hidden = true;
  } catch (error) {
    if (!error.reauthentication) showNotice(error.message, "error");
  } finally {
    setBusy(elements.stayButton, false, "Stay for 10 minutes");
  }
}

async function endCredentialSession() {
  setBusy(elements.endSessionButton, true, "Ending...");
  try {
    await apiRequest("/api/v1/credentials/clear", {
      method: "POST",
      body: "{}",
    });
  } catch (error) {
    if (!error.reauthentication) {
      showNotice(error.message, "error");
      setBusy(elements.endSessionButton, false, "End credential session");
      return;
    }
  }
  purgeFrontendState();
  redirectToSetup("cleared");
}

async function searchCustomer(event) {
  event.preventDefault();
  if (!state.configured) {
    await syncCredentialSession();
    if (!state.configured) return;
  }

  setBusy(elements.searchButton, true, "Searching...");
  hideNotice();
  resetWorkflowAfterSearch();
  try {
    const result = await apiRequest("/api/v1/search", {
      method: "POST",
      body: JSON.stringify({ identifier: elements.identifier.value.trim() }),
    });
    state.sessionId = result.session_id;
    state.customer = result.customer;
    renderCustomer(result.customer);
    elements.reviewSection.hidden = false;
    elements.reviewSection.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    let displayMessage = error.message;
    let noticeKind = "error";
    
    if (error.message.includes("received 0")) {
      displayMessage = "Email not registered";
      noticeKind = "warning";
    }
    
    showNotice(displayMessage, noticeKind);
  } finally {
    setBusy(elements.searchButton, false, "Search");
    elements.searchButton.disabled = !state.configured;
  }
}

function requestDeletion() {
  if (!state.sessionId || !state.customer?.deletion_allowed) return;
  if (state.customer.requires_confirmation) {
    elements.mixedPolicyDialog.showModal();
    elements.mixedPolicyNoButton.focus();
    return;
  }
  elements.deleteConfirmDialog.showModal();
  elements.deleteConfirmNoButton.focus();
}

function closeDeleteConfirmDialog() {
  if (elements.deleteConfirmDialog.open) elements.deleteConfirmDialog.close();
}

function confirmMixedPolicyClosure() {
  closeMixedPolicyDialog();
  deleteCustomer(true);
}

function declineMixedPolicyClosure() {
  closeMixedPolicyDialog();
  elements.deleteButton.focus();
}

function closeMixedPolicyDialog() {
  if (elements.mixedPolicyDialog.open) elements.mixedPolicyDialog.close();
}

async function deleteCustomer(confirmed) {
  if (!state.sessionId || !state.customer?.deletion_allowed) return;
  const sessionId = state.sessionId;
  setBusy(elements.deleteButton, true, "Deleting and verifying...");
  hideNotice();
  try {
    const result = await apiRequest("/api/v1/delete", {
      method: "POST",
      body: JSON.stringify({ session_id: sessionId, confirmed }),
    });
    state.outcomes = result.outcomes;
    renderOutcomes(result.outcomes);
    renderDeletionSummary(result.outcomes);
    renderComments(result.completion_comment);
    elements.outcomeSection.hidden = false;
    elements.outcomeSection.scrollIntoView({ behavior: "smooth", block: "start" });
    if (state.sessionId === sessionId) {
      showStrataReminder(state.customer?.cmd?.strata_policy_numbers);
    }
  } catch (error) {
    showNotice(error.message, "error");
    elements.deleteButton.disabled = false;
  } finally {
    if (elements.outcomeSection.hidden) {
      setBusy(elements.deleteButton, false, deletionButtonLabel());
    } else {
      elements.deleteButton.textContent = deletionResultLabel(state.outcomes);
      elements.deleteButton.disabled = true;
    }
  }
}

function showStrataReminder(policyNumbers) {
  if (!policyNumbers?.length) return;
  elements.strataPolicyNumbers.replaceChildren(...policyNumbers.map((number) => {
    const item = document.createElement("li");
    item.textContent = number;
    return item;
  }));
  elements.strataReminderDialog.showModal();
  elements.strataReminderDoneButton.focus();
}

function closeStrataReminder() {
  if (elements.strataReminderDialog.open) elements.strataReminderDialog.close();
  elements.strataPolicyNumbers.replaceChildren();
}

async function wrapUp() {
  setBusy(elements.wrapUpButton, true, "Purging...");
  try {
    await purgeWorkflowState();
    showNotice("Session wrapped up. All customer data has been cleared.", "success");
  } catch (error) {
    showNotice(error.message, "error");
    setBusy(elements.wrapUpButton, false, "Wrap Up");
  }
}

async function resetWorkflow() {
  setBusy(elements.resetButton, true, "Resetting...");
  try {
    await purgeWorkflowState();
    hideNotice();
  } catch (error) {
    showNotice(error.message, "error");
    setBusy(elements.resetButton, false, "Reset");
  }
}

function resetSearchInput() {
  elements.identifier.value = "";
  elements.identifier.focus();
}

async function purgeWorkflowState() {
  await apiRequest("/api/v1/session/purge", {
    method: "POST",
    body: "{}",
  });
  purgeFrontendState();
}

function renderCustomer(customer) {
  elements.formattedCustomerDetails.replaceChildren(
    createFormattedDetailsCard(customer)
  );
  elements.customerCards.replaceChildren(
    createSystemCard("ForgeRock", [
      ["Customer full name", customer.forgerock.full_name],
      ["Username", customer.forgerock.username],
      ["FRID", customer.forgerock.frid],
      ["Digital Id", customer.forgerock.digital_id],
      ["Account creation date", customer.forgerock.account_creation_date],
      ["Last login", customer.forgerock.last_login],
      ["frUnindexedString1", customer.forgerock.fr_unindexed_string1],
    ]),
    createSystemCard("CMDM", cmdRows(customer.cmd)),
    createSystemCard("CDL", cdlRows(customer.cdl))
  );

  elements.deletionBlock.hidden = customer.deletion_allowed;
  elements.deletionBlock.textContent = customer.deletion_block_reason || "";
  elements.deletionWarning.textContent = customer.deletion_warning || "";
  elements.deletionWarning.hidden = !customer.deletion_warning;
  elements.deleteButton.disabled = !customer.deletion_allowed;
  elements.deleteButton.textContent = deletionButtonLabel();
}

function deletionButtonLabel() {
  return state.customer?.deletion_mode === "cmd_cdl"
    ? "Delete from CMDM and CDL"
    : "Confirm Delete";
}

function cmdRows(cmd) {
  if (cmd.status === "no_records") {
    return [["Status", cmd.message || "FRID not found in CMDM"]];
  }
  if (cmd.status === "error" || cmd.status === "ambiguous") {
    return [
      ["Status", cmd.message || "CMDM lookup failed"],
      ...(cmd.frids || []).map((frid, index) => [`FRID ${index + 1}`, frid]),
    ];
  }
  const rows = [
    ["GUID", cmd.guid],
    ["Customer full name", cmd.full_name],
    ["FRID", cmd.frid],
  ];
  if (!cmd.active_policies.length) {
    rows.push(["Active Policies", "Has No Active Policies"]);
  } else {
    cmd.active_policies.forEach((policy, index) => {
      rows.push([
        `Active Policy ${index + 1}`,
        policyDisplayValue(policy),
      ]);
    });
  }
  rows.push(...cmdInactiveVixaRows(cmd), ...cmdBeamRows(cmd));
  return rows;
}

function cmdInactiveVixaRows(cmd, separator = "\n") {
  return (cmd.inactive_vixa_policies || []).map((policy, index) => [
    `Inactive VIXA Policy ${index + 1}`,
    [policyDisplayValue(policy), policy.contract_status]
      .filter(Boolean)
      .join(separator),
  ]);
}

function cmdBeamRows(cmd) {
  const rows = (cmd.beam_policy_numbers || []).map((number) => [
    "BEAM Policy",
    `${number} is a BEAM Policy`,
  ]);
  if (cmd.beam_lookup_error) {
    rows.push(["BEAM policy lookup failed", cmd.beam_lookup_error]);
  }
  return rows;
}

function policyDisplayValue(policy) {
  const details = [policy.product_code, policy.contract_role_type, policy.contract_source_system]
    .map((value) => value?.trim())
    .filter(Boolean)
    .map((value) => `(${value})`)
    .join(" ");
  return details ? `${policy.contract_number}\n${details}` : policy.contract_number;
}

function cdlRows(cdl, formatted = false) {
  if (cdl.status === "no_records") {
    return [["Status", cdl.message || "FRID not found in CDL"]];
  }
  if (cdl.status === "error") {
    return [["Status", cdl.message || "CDL lookup failed"]];
  }
  const rows = [["UserId", cdl.user_id]];
  if (!cdl.policy_numbers.length) {
    rows.push(["Policy Association", "No policy associations"]);
  } else {
    cdl.policy_numbers.forEach((policyNumber, index) => {
      const details = cdl.policy_details?.[policyNumber];
      const status = details?.status || "Status unavailable";
      const association = formatted
        ? `${policyNumber} (${status})`
        : `${policyNumber} - ${status}`;
      const beam = details?.product_identifier === "BEAM" ? " - BEAM" : "";
      rows.push([`Policy Association ${index + 1}`, `${association}${beam}`]);
    });
  }
  return rows;
}

function createSystemCard(title, rows) {
  const card = document.createElement("article");
  card.className = [
    "group relative min-w-0 rounded-xl border border-slate-200 bg-white p-5",
    "shadow-sm transition duration-200 hover:-translate-y-1",
    "hover:border-[#ffd301] hover:shadow-lg focus-within:border-[#ffd301]",
  ].join(" ");

  const header = document.createElement("div");
  header.className = "mb-4 flex items-center justify-between gap-3";
  const heading = document.createElement("h3");
  heading.className = "text-lg font-bold text-slate-900";
  heading.textContent = title;
  const copyButton = document.createElement("button");
  copyButton.type = "button";
  copyButton.className = "rounded-md border border-slate-300 px-2.5 py-1 text-xs font-semibold text-slate-600 hover:bg-yellow-50 hover:text-yellow-700";
  copyButton.textContent = "Copy";
  header.append(heading, copyButton);

  const content = document.createElement("dl");
  content.className = "space-y-3 text-sm";
  rows.forEach(([label, rawValue]) => {
    const wrapper = document.createElement("div");
    wrapper.className = "flex items-center gap-3 rounded-lg bg-slate-50 p-3";
    const valueBlock = document.createElement("div");
    valueBlock.className = "min-w-0 flex-1";
    const term = document.createElement("dt");
    term.className = "text-xs font-bold uppercase tracking-wide text-slate-500";
    term.textContent = label;
    const description = document.createElement("dd");
    description.className = "mt-1 select-text whitespace-pre-wrap break-words font-medium text-slate-900";
    description.textContent = displayValue(rawValue);
    const valueCopyButton = createCopyIconButton(
      async () => copyText(displayValue(rawValue), `${label} value`),
      `Copy ${label}`
    );
    valueBlock.append(term, description);
    wrapper.append(valueBlock, valueCopyButton);
    content.append(wrapper);
  });

  copyButton.addEventListener("click", async () => {
    const text = rows
      .map(([label, value]) => `${label}: ${displayValue(value)}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(`${title}\n${text}`);
      copyButton.textContent = "Copied";
      window.setTimeout(() => {
        copyButton.textContent = "Copy";
      }, 1500);
    } catch (error) {
      showNotice(`Unable to copy ${title} details.`, "error");
    }
  });

  card.append(header, content);
  return card;
}

function createFormattedDetailsCard(customer) {
  const cmd = customer.cmd;
  let formattedCmdRows;
  if (cmd.status !== "found") {
    formattedCmdRows = cmd.status === "ambiguous"
      ? cmdRows(cmd)
      : [["Status", cmd.message || "CMDM lookup failed"]];
  } else {
    let fridDisplay = cmd.frid;
    if (cmd.frid && customer.forgerock.frid) {
      if (cmd.frid === customer.forgerock.frid) {
        fridDisplay = `${cmd.frid} (${customer.forgerock.username})`;
      } else {
        fridDisplay = `${cmd.frid} (FRID do not match)`;
      }
    }
    formattedCmdRows = [
      ["Customer full name", cmd.full_name],
      ["GUID", cmd.guid],
      ...cmd.active_policies.map((policy, index) => [
        `Active Policy ${index + 1}`,
        policyDisplayValue(policy),
      ]),
      ["FRID", fridDisplay],
    ];
    if (!cmd.active_policies.length) {
      formattedCmdRows.splice(2, 0, [
        "Active Policies",
        "Has No Active Policies",
      ]);
    }
    formattedCmdRows.push(...cmdInactiveVixaRows(cmd, " "), ...cmdBeamRows(cmd));
  }
  const formattedCdlRows = customer.cdl.status === "found"
    ? cdlRows(customer.cdl, true)
    : [["Status", customer.cdl.message || "CDL lookup failed"]];
  const sections = [
    ["ForgeRock", [
      ["Username", customer.forgerock.username],
      ["FRID", customer.forgerock.frid],
      ["Customer full name", customer.forgerock.full_name],
      ["Digital Id", customer.forgerock.digital_id],
      ["Account creation date", customer.forgerock.account_creation_date],
      ["Last login", customer.forgerock.last_login],
      ["frUnindexedString1", customer.forgerock.fr_unindexed_string1],
    ]],
    ["CMDM", formattedCmdRows],
    ["CDL", formattedCdlRows],
  ];
  const text = sections.map(([system, rows]) => (
    `${system}: ${rows.map(([label, value]) => {
      const text = displayValue(value);
      const isCmdPolicy = system === "CMDM" && /^(Active|Inactive VIXA) Policy \d+$/.test(label);
      return `${label}: ${isCmdPolicy ? text : text.replaceAll("\n", " ")}`;
    }).join(", ")}`
  )).join("\n\n");
  return createCopyableTextPanel("Formatted customer details", text);
}

function createCopyableTextPanel(title, text) {
  const card = document.createElement("article");
  card.className = "rounded-xl border border-slate-200 bg-slate-50 p-5";
  const header = document.createElement("div");
  header.className = "mb-4 flex items-center justify-between gap-3";
  const heading = document.createElement("h3");
  heading.className = "text-lg font-bold";
  heading.textContent = title;
  const description = title.toLowerCase();
  const copyButton = createCopyIconButton(
    () => copyText(text, description),
    `Copy ${description}`
  );
  header.append(heading, copyButton);
  const pre = document.createElement("pre");
  pre.className = "whitespace-pre-wrap break-words font-sans text-sm text-slate-800";
  pre.textContent = text;
  card.append(header, pre);
  return card;
}

function createCopyIconButton(onClick, label) {
  const button = document.createElement("button");
  button.type = "button";
  button.title = "copy";
  button.setAttribute("aria-label", label);
  button.className = "flex-shrink-0 rounded-md border border-slate-300 p-2 text-slate-600 hover:bg-yellow-50 hover:text-yellow-700";
  button.innerHTML = [
    '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none"',
    ' stroke="currentColor" stroke-width="2" class="h-4 w-4">',
    '<rect x="9" y="9" width="11" height="11" rx="2"></rect>',
    '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9',
    'a2 2 0 0 1 2 2v1"></path></svg>',
  ].join("");
  button.addEventListener("click", onClick);
  return button;
}

async function copyText(text, description) {
  try {
    await navigator.clipboard.writeText(text);
    showNotice(`Copied ${description}.`, "success");
  } catch (error) {
    showNotice(`Unable to copy ${description}.`, "error");
  }
}

function renderOutcomes(outcomes) {
  elements.outcomeCards.replaceChildren();
  outcomes.forEach((outcome) => {
    const card = document.createElement("article");
    const skipped = outcome.status === "skipped";
    const successful = outcome.status === "success";
    card.className = `rounded-lg border p-4 ${
      skipped
        ? "border-amber-200 bg-amber-50"
        : successful
        ? "border-emerald-200 bg-emerald-50"
        : "border-red-200 bg-red-50"
    }`;
    const row = document.createElement("div");
    row.className = "flex items-center justify-between gap-4";
    const title = document.createElement("h3");
    title.className = "font-bold";
    title.textContent = outcome.system;
    const badge = document.createElement("span");
    badge.className = `rounded-full px-3 py-1 text-xs font-bold ${
      skipped
        ? "bg-amber-500 text-slate-950"
        : successful
        ? "bg-emerald-600 text-white"
        : "bg-red-600 text-white"
    }`;
    badge.textContent = skipped
      ? "SKIPPED"
      : successful
      ? "SUCCESS"
      : outcome.requires_manual_intervention
      ? "FAILED - MANUAL INTERVENTION"
      : "FAILED";
    row.append(title, badge);
    const message = document.createElement("p");
    message.className = "mt-2 text-sm";
    message.textContent = outcome.message;
    card.append(row, message);
    elements.outcomeCards.append(card);
  });
}

function deletionResultLabel(outcomes) {
  if (outcomes.some((outcome) => outcome.status === "failed")) {
    return "Finished - Manual Intervention Required";
  }
  if (outcomes.some((outcome) => outcome.status === "success")) {
    return "Deletion Complete";
  }
  return "Finished - No Changes Required";
}

function renderComments(comment) {
  elements.commentsText.textContent = comment || "";
  elements.commentsSection.hidden = !comment;
}

function renderDeletionSummary(outcomes) {
  const systems = [["CMD", "CMDM"], ["CDL", "CDL"], ["ForgeRock", "ForgeRock"]]
    .filter(([system]) => outcomes.some((outcome) => (
      outcome.system === system && outcome.status === "success"
      && outcome.deleted && outcome.verified
    )))
    .map(([, label]) => label);
  let summary = "";
  if (systems.length) {
    const names = systems.length === 1
      ? systems[0]
      : `${systems.slice(0, -1).join(", ")} and ${systems[systems.length - 1]}`;
    const customer = state.customer.forgerock;
    summary = `FRID: "${customer.frid}" ("${customer.username}") - Deleted from ${names}`;
  }
  elements.deletionSummaryText.textContent = summary;
  elements.deletionSummarySection.hidden = !summary;
}

async function copyComments() {
  try {
    await navigator.clipboard.writeText(elements.commentsText.textContent);
    elements.copyCommentsButton.textContent = "Copied";
    window.setTimeout(() => {
      elements.copyCommentsButton.textContent = "Copy";
    }, 1500);
  } catch (error) {
    showNotice("Unable to copy comments.", "error");
  }
}

function connectConsole() {
  if (state.eventSource) state.eventSource.close();
  const source = new EventSource("/api/v1/stream");
  state.eventSource = source;
  source.addEventListener("connected", () => setConnectionState(true));
  source.addEventListener("request", (event) => {
    const data = JSON.parse(event.data);
    state.consoleEntries.push(data);
    if (state.consoleEntries.length > 500) state.consoleEntries.shift();
    appendConsoleEntry(data);
  });
  source.addEventListener("clear", clearConsole);
  source.onerror = () => setConnectionState(false);
}

function appendConsoleEntry(entry) {
  document.getElementById("consoleEmpty")?.remove();
  const wrapper = document.createElement("div");
  wrapper.className = "rounded border border-slate-300 bg-slate-50 p-2";
  const line = document.createElement("div");
  line.className = "break-all text-slate-700";
  line.append(document.createTextNode(
    `[${entry.timestamp}] [${entry.method}] [${entry.endpoint}] -> `
  ));
  const status = document.createElement("span");
  status.className = typeof entry.status === "number" && entry.status < 400
    ? "text-emerald-600 font-bold"
    : "text-red-600 font-bold";
  status.textContent = `[${entry.status}]`;
  line.append(status, document.createTextNode(` (${entry.latency_ms} ms)`));
  wrapper.append(line);
  if (elements.rawToggle.checked) {
    if (entry.request_payload) {
      const requestHeader = document.createElement("div");
      requestHeader.className = "mt-2 text-xs font-bold text-slate-500 uppercase";
      requestHeader.textContent = "Request Payload:";
      wrapper.append(requestHeader);
      const requestPre = document.createElement("pre");
      requestPre.className = "max-h-48 overflow-auto whitespace-pre-wrap break-words border border-slate-300 bg-white p-2 text-slate-600 text-xs";
      requestPre.textContent = formatValue(entry.request_payload);
      wrapper.append(requestPre);
    }
    if (entry.payload) {
      const responseHeader = document.createElement("div");
      responseHeader.className = "mt-2 text-xs font-bold text-slate-500 uppercase";
      responseHeader.textContent = "Response Payload:";
      wrapper.append(responseHeader);
      const responsePre = document.createElement("pre");
      responsePre.className = "max-h-48 overflow-auto whitespace-pre-wrap break-words border border-slate-300 bg-white p-2 text-slate-600 text-xs";
      responsePre.textContent = formatValue(entry.payload);
      wrapper.append(responsePre);
    }
  }
  elements.console.append(wrapper);
  elements.console.scrollTop = elements.console.scrollHeight;
}

function renderConsole() {
  elements.console.replaceChildren();
  if (!state.consoleEntries.length) {
    const empty = document.createElement("p");
    empty.id = "consoleEmpty";
    empty.className = "text-slate-500";
    empty.textContent = "Waiting for API activity...";
    elements.console.append(empty);
    return;
  }
  state.consoleEntries.forEach(appendConsoleEntry);
}

function clearConsole() {
  state.consoleEntries.splice(0, state.consoleEntries.length);
  renderConsole();
}

function setConnectionState(connected) {
  elements.connectionStatus.textContent = connected ? "Connected" : "Reconnecting";
  elements.connectionDot.className = `h-2 w-2 rounded-full ${
    connected ? "bg-emerald-400" : "bg-amber-400"
  }`;
}

function resetWorkflowAfterSearch() {
  state.sessionId = null;
  state.customer = null;
  state.outcomes = null;
  elements.reviewSection.hidden = true;
  elements.outcomeSection.hidden = true;
  elements.deletionBlock.hidden = true;
  elements.deletionBlock.textContent = "";
  elements.deletionWarning.hidden = true;
  elements.deletionWarning.textContent = "";
  closeMixedPolicyDialog();
  closeDeleteConfirmDialog();
  closeStrataReminder();
  elements.deleteButton.disabled = false;
  elements.deleteButton.textContent = "Confirm Delete";
  elements.commentsSection.hidden = true;
  elements.commentsText.textContent = "";
  elements.deletionSummarySection.hidden = true;
  elements.deletionSummaryText.textContent = "";
  elements.customerCards.replaceChildren();
  elements.formattedCustomerDetails.replaceChildren();
  elements.outcomeCards.replaceChildren();
}

function purgeFrontendState() {
  state.sessionId = null;
  state.customer = null;
  state.outcomes = null;
  elements.identifier.value = "";
  elements.reviewSection.hidden = true;
  elements.outcomeSection.hidden = true;
  elements.deletionBlock.hidden = true;
  elements.deletionBlock.textContent = "";
  elements.deletionWarning.hidden = true;
  elements.deletionWarning.textContent = "";
  closeMixedPolicyDialog();
  closeDeleteConfirmDialog();
  closeStrataReminder();
  elements.customerCards.replaceChildren();
  elements.formattedCustomerDetails.replaceChildren();
  elements.outcomeCards.replaceChildren();
  elements.commentsSection.hidden = true;
  elements.commentsText.textContent = "";
  elements.deletionSummarySection.hidden = true;
  elements.deletionSummaryText.textContent = "";
  elements.deleteButton.disabled = false;
  elements.deleteButton.textContent = "Confirm Delete";
  setBusy(elements.resetButton, false, "Reset");
  setBusy(elements.wrapUpButton, false, "Wrap Up");
  clearConsole();
  elements.identifier.focus();
}

function showNotice(message, kind) {
  const classes = {
    error: "border-red-300 bg-red-50 text-red-800",
    warning: "border-amber-300 bg-amber-50 text-amber-800",
    success: "border-emerald-300 bg-emerald-50 text-emerald-800",
  };
  elements.notice.className = `mb-5 rounded-lg border px-4 py-3 text-sm ${classes[kind]}`;
  elements.notice.textContent = message;
  elements.notice.hidden = false;
}

function hideNotice() {
  elements.notice.hidden = true;
  elements.notice.textContent = "";
}

function setBusy(button, busy, text) {
  button.disabled = busy;
  button.textContent = text;
}

function displayValue(value) {
  if (value === null) return "null";
  if (value === undefined || value === "") return "Unavailable";
  return String(value);
}

function formatValue(data) {
  if (data === null) return "null";
  if (data === undefined || data === "") return "Unavailable";
  if (typeof data === "string") return data;
  return JSON.stringify(data, null, 2);
}

function toggleConsole() {
  elements.consolePanel.hidden = !elements.consolePanel.hidden;
  elements.toggleConsoleButton.textContent = elements.consolePanel.hidden ? "Show Console" : "Hide Console";
}
