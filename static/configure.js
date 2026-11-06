"use strict";

const state = {
  sessionActive: null,
  sessionChannel: null,
  statusRequest: 0,
  apiDefaults: null,
};

const fields = [
  "frServiceAccountId", "frPrivateJwk",
  "cmdLookupPassword", "cmdDeletePassword", "cdlClientId", "cdlClientSecret",
  "requestTimeout", "verifyDelay",
  "commentTemplate",
];

const elements = {};

// Credential fields: never pre-filled, and cleared after submission.
const SECRET_FIELDS = [
  "frServiceAccountId", "frPrivateJwk",
  "cmdLookupPassword", "cmdDeletePassword", "cdlClientId", "cdlClientSecret",
];

const SESSION_END_MESSAGES = {
  absolute_timeout: "Your credential session expired. Fill the credentials from LastPass to start a new session.",
  cleared: "Your credential session was ended. Fill the credentials from LastPass to start a new session.",
  replaced: "Your credential session was replaced by a newer one. Fill the credentials from LastPass to start a new session.",
};

document.addEventListener("DOMContentLoaded", async () => {
  fields.forEach((id) => {
    elements[id] = document.getElementById(id);
  });
  elements.form = document.getElementById("settingsForm");
  elements.error = document.getElementById("settingsError");
  elements.notice = document.getElementById("settingsNotice");
  elements.save = document.getElementById("saveSettingsButton");
  elements.commentHelpButton = document.getElementById("commentHelpButton");
  elements.commentHelpText = document.getElementById("commentHelpText");
  
  elements.form.addEventListener("submit", saveConfiguration);
  document.querySelectorAll("[data-toggle-password]").forEach((button) => {
    setPasswordToggleState(button, false);
    button.addEventListener("click", () => togglePasswordVisibility(button));
  });
  elements.commentHelpButton.addEventListener("click", toggleCommentHelp);
  document.addEventListener("click", closeCommentHelpOnOutsideClick);
  document.addEventListener("keydown", closeCommentHelpOnEscape);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") refreshSessionStatus();
  });
  window.addEventListener("pageshow", refreshSessionStatus);
  if ("BroadcastChannel" in window) {
    state.sessionChannel = new BroadcastChannel("l2-credential-session");
    state.sessionChannel.addEventListener("message", refreshSessionStatus);
  }
  window.setInterval(refreshSessionStatus, 60000);
  
  await loadConfiguration();
});

const EYE_ICON = '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"></path><circle cx="12" cy="12" r="3"></circle>';
const EYE_OFF_ICON = '<path d="M17.9 17.9A10.9 10.9 0 0 1 12 19c-6.4 0-10-7-10-7a18.5 18.5 0 0 1 5.1-5.9M9.9 5.2A9.7 9.7 0 0 1 12 5c6.4 0 10 7 10 7a18.6 18.6 0 0 1-2.2 3.2M1 1l22 22"></path><path d="M14.1 14.1a3 3 0 1 1-4.2-4.2"></path>';

function setPasswordToggleState(button, visible) {
  const label = button.getAttribute("aria-label").replace(/^(Show|Hide) /, "");
  button.setAttribute("aria-label", `${visible ? "Hide" : "Show"} ${label}`);
  button.setAttribute("aria-pressed", String(visible));
  button.title = visible ? "Hide password" : "Show password";
  button.innerHTML = `<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="h-4 w-4">${visible ? EYE_OFF_ICON : EYE_ICON}</svg>`;
}

function togglePasswordVisibility(button) {
  const input = document.getElementById(button.dataset.togglePassword);
  const visible = input.type === "password";
  input.type = visible ? "text" : "password";
  setPasswordToggleState(button, visible);
}

function toggleCommentHelp(event) {
  event.stopPropagation();
  const willOpen = elements.commentHelpText.hidden;
  elements.commentHelpText.hidden = !willOpen;
  elements.commentHelpButton.setAttribute("aria-expanded", String(willOpen));
}

function closeCommentHelp() {
  elements.commentHelpText.hidden = true;
  elements.commentHelpButton.setAttribute("aria-expanded", "false");
}

function closeCommentHelpOnOutsideClick(event) {
  if (
    !elements.commentHelpText.hidden
    && !elements.commentHelpText.contains(event.target)
  ) {
    closeCommentHelp();
  }
}

function closeCommentHelpOnEscape(event) {
  if (event.key === "Escape" && !elements.commentHelpText.hidden) {
    closeCommentHelp();
    elements.commentHelpButton.focus();
  }
}

async function request(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  if (!response.ok) {
    let detail = `Request failed with HTTP ${response.status}`;
    try {
      const payload = await response.json();
      if (payload.detail) {
        detail = Array.isArray(payload.detail)
          ? payload.detail.map((item) => `${item.loc?.slice(-1)[0] || "field"}: ${item.msg}`).join("; ")
          : payload.detail;
      }
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
    }
    throw new Error(detail);
  }
  return response.json();
}

async function loadConfiguration() {
  const requestId = ++state.statusRequest;
  setBusy(true);
  try {
    const result = await request("/api/v1/setup");
    state.apiDefaults = result.defaults;
    for (const [section, keys] of Object.entries({
      forgerock: ["base_url", "token_path", "realm", "lookup_path", "delete_path", "client_id", "scope"],
      cmd: ["base_url", "lookup_path", "delete_url", "lookup_username", "delete_username", "source_name"],
      cdl: ["base_url", "token_url", "lookup_path", "delete_path", "tenant_header_name", "tenant_id"],
    })) {
      if (keys.some((key) => typeof state.apiDefaults?.[section]?.[key] !== "string"
        || !state.apiDefaults[section][key].trim())) {
        state.apiDefaults = null;
        throw new Error(`Missing ${section} API settings in config/api-defaults.json.`);
      }
    }
    populateDefaults(result.defaults);
    if (result.settings) populateSettings(result.settings);
    if (requestId === state.statusRequest) showSessionStatus(result.session);
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
    elements.save.disabled = !state.apiDefaults;
  }
}

function showSessionStatus(session) {
  const ended = state.sessionActive === true && !session.active;
  if (ended) clearSecretFields();
  state.sessionActive = session.active;
  const reason = SESSION_END_MESSAGES[session.reason]
    ? session.reason
    : new URLSearchParams(window.location.search).get("reason")
      || (ended ? "cleared" : null);
  if (session.active) {
    showNotice(
      "A credential session is already active. Submitting will replace it with a new session.",
      "success"
    );
  } else if (SESSION_END_MESSAGES[reason]) {
    showNotice(SESSION_END_MESSAGES[reason], "warning");
  } else {
    showNotice(
      "Fill the credential fields from LastPass and submit to start a temporary credential session.",
      "info"
    );
  }
}

async function refreshSessionStatus() {
  const requestId = ++state.statusRequest;
  try {
    const session = await request("/api/v1/credentials/status");
    if (requestId === state.statusRequest) showSessionStatus(session);
  } catch (error) {
    if (requestId !== state.statusRequest) return;
    showNotice("Unable to confirm credential session status.", "warning");
    showError(error.message);
  }
}

async function saveConfiguration(event) {
  event.preventDefault();
  hideError();
  if (!state.apiDefaults) {
    showError("API defaults are unavailable. Check config/api-defaults.json and reload this page.");
    return;
  }
  const invalid = fields
    .map((id) => elements[id])
    .find((field) => !field.checkValidity());
  if (invalid) {
    const label = invalid.labels?.[0]?.childNodes?.[0]?.textContent?.trim()
      || "Configuration field";
    showError(`${label}: ${invalid.validationMessage}`, invalid);
    return;
  }

  let configuration;
  try {
    configuration = collectConfiguration();
  } catch (error) {
    showError(error.message, elements.frPrivateJwk);
    return;
  }

  setBusy(true);
  let started = false;
  try {
    await request("/api/v1/credentials", {
      method: "POST",
      body: JSON.stringify(configuration),
    });
    started = true;
  } catch (error) {
    showError(error.message);
  } finally {
    configuration = null;
    if (!started) setBusy(false);
  }
  if (started) {
    clearSecretFields();
    if ("BroadcastChannel" in window) {
      const channel = new BroadcastChannel("l2-credential-session");
      channel.postMessage({ type: "session-started" });
      channel.close();
    }
    showNotice("Credential session started. Opening the application...", "success");
    window.location.replace("/");
  }
}

function clearSecretFields() {
  SECRET_FIELDS.forEach((id) => {
    elements[id].value = "";
  });
  document.querySelectorAll("[data-toggle-password]").forEach((button) => {
    document.getElementById(button.dataset.togglePassword).type = "password";
    setPasswordToggleState(button, false);
  });
}

// Accepts the JWK as filled by the LastPass extension or pasted: single-line
// or multi-line JSON, or JSON saved in LastPass as a quoted string. The error
// never echoes the value.
function parsePrivateJwk(text) {
  const invalid = new Error(
    "ForgeRock private JWK must be the JSON object, for example {\"kty\":\"RSA\",...}."
  );
  let parsed;
  try {
    parsed = JSON.parse(text);
    if (typeof parsed === "string") parsed = JSON.parse(parsed.trim());
  } catch (error) {
    throw invalid;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw invalid;
  return parsed;
}

function collectConfiguration() {
  const privateJwk = parsePrivateJwk(value("frPrivateJwk"));
  return {
    forgerock: {
      ...state.apiDefaults.forgerock,
      service_account_id: value("frServiceAccountId"),
      private_jwk: privateJwk,
    },
    cmd: {
      ...state.apiDefaults.cmd,
      lookup_password: value("cmdLookupPassword"),
      delete_password: value("cmdDeletePassword"),
    },
    cdl: {
      ...state.apiDefaults.cdl,
      client_id: value("cdlClientId"),
      client_secret: value("cdlClientSecret"),
    },
    request_timeout_seconds: Number(value("requestTimeout")),
    verify_delay_seconds: Number(value("verifyDelay")),
    comment_template: value("commentTemplate"),
  };
}

function populateSettings(settings) {
  setValues({
    requestTimeout: settings.request_timeout_seconds,
    verifyDelay: settings.verify_delay_seconds,
    commentTemplate: settings.comment_template,
  });
}

function populateDefaults(defaults) {
  setValues({
    commentTemplate: defaults.comment_template,
  });
}

function setValues(values) {
  Object.entries(values).forEach(([id, fieldValue]) => {
    if (fieldValue !== undefined && fieldValue !== null) {
      elements[id].value = fieldValue;
    }
  });
}

function showError(message, field = null) {
  elements.error.textContent = message;
  elements.error.hidden = false;
  if (field) {
    field.focus();
    field.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

function hideError() {
  elements.error.hidden = true;
  elements.error.textContent = "";
}

function showNotice(message, kind) {
  const classes = {
    success: "border-emerald-300 bg-emerald-50 text-emerald-800",
    info: "border-blue-300 bg-blue-50 text-blue-800",
    warning: "border-amber-300 bg-amber-50 text-amber-800",
  };
  elements.notice.className = `mb-5 rounded-lg border px-4 py-3 text-sm ${classes[kind]}`;
  elements.notice.textContent = message;
  elements.notice.hidden = false;
}

function setBusy(busy) {
  elements.save.disabled = busy;
  elements.save.textContent = busy ? "Starting session..." : "Save Credentials and Start Session";
}

function value(id) {
  return elements[id].value.trim();
}
