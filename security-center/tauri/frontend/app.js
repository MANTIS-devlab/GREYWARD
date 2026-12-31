const startupMark = (name) => window.__greywardStartupMark?.(name);
const startupMarkOnce = (name) => window.__greywardStartupMarkOnce?.(name);
startupMark("app_script_start");
const app = document.querySelector("#app");
function renderStartupFailure(error) {
  if (!app) return;
  const localize = (key, fallback) => globalThis.GREYWARD_I18N?.t?.(key) || fallback;
  if (window.__greywardStartupInteractive && app.querySelector(".content-frame")) {
    console.error("Security Center view failed", error);
    const frame = app.querySelector(".content-frame");
    frame.innerHTML = contextNavigation(currentPage) + pageFailure(null, localize("view.interrupted", "View interrupted. Refresh to check the current state."));
    bindPageLinks();
    frame.querySelector("[data-retry]")?.addEventListener("click", () => loadPage(currentPage, {force:true}));
    return;
  }
  const detail = String(error?.message || error || localize("startup.unknownError", "Unknown startup error"));
  app.innerHTML = `<main style="display:grid;min-height:100vh;place-items:center;padding:32px;background:#000;color:#edf5f8;font:16px/1.5 sans-serif"><section style="max-width:580px;padding:28px;border:1px solid #4b5c65;border-radius:16px;background:rgba(26,34,40,.9)"><p style="margin:0;color:#b9d8e6">GREYWARD ${localize("app.name", "Security Center")}</p><h1 style="margin:10px 0">${localize("startup.title", "Security Center could not start")}</h1><p>${localize("startup.copy", "Restart Security Center. Your security services continue to run independently.")}</p><details><summary>${localize("startup.technical", "Technical details")}</summary><pre style="white-space:pre-wrap">${detail.replace(/[&<>]/g, (character) => ({"&":"&amp;","<":"&lt;",">":"&gt;"}[character]))}</pre></details></section></main>`;
}
window.addEventListener("error", (event) => renderStartupFailure(event.error || event.message));
window.addEventListener("unhandledrejection", (event) => renderStartupFailure(event.reason));
const i18n = window.GREYWARD_I18N;
const t = (key, values) => i18n?.t(key, values) ?? key;
const copy = (key, values) => t(key, values);
const applicationSecurity = window.GREYWARD_APPLICATION_SECURITY.create({request: invokeBounded});
const guardQueries = {applications: "", resources: ""};

const behavioral = window.GREYWARD_BEHAVIORAL.create({request: invokeBounded, onScan: async path => {
  const request = requestSequence + 1;
  await loadPage("files", {force:true});
  if (currentPage === "files" && requestSequence === request)
    await startFileSecurityScan("FILE", path, app.querySelector("[data-file-scan-file]"));
}, onDetections: async path => {
  const request = requestSequence + 1;
  await loadPage("files", {force:true});
  if (currentPage !== "files" || requestSequence !== request) return;
  const row = Array.from(app.querySelectorAll(".file-detection-row"))
    .find(item => item.dataset.detectionPath === path);
  const target = row || app.querySelector(".file-detection-list");
  if (target) {
    for (let parent = target.closest("details"); parent; parent = parent.parentElement?.closest("details"))
      parent.open = true;
    target.tabIndex = -1;
    target.focus({preventScroll:true});
    target.scrollIntoView({block:"center"});
  }
}, onContain: async event_id => {
  const request = requestSequence + 1;
  await loadPage("network-rules", {force: true});
  if (currentPage === "network-rules" && requestSequence === request)
    await networkRules.reviewCommands([{operation:"contain",event_id}]);
}, onChange: channel => {
  loadPage(currentPage,{force:true});
}});
let networkSeveritySort = false;
const pages = ["overview", "system", "network", "privacy", "updates", "files", "applications", "protected-data", "devices", "evidence", "activity", "threats", "history", "recovery", "network-rules"];
const pageAliases = Object.freeze({protection: "evidence", system: "evidence"});
const pageParents = Object.freeze({devices: "system", evidence: "system", threats: "network", "network-rules": "network"});
const primaryNav = [
  ["overview", "nav.overview", "overview", ""],
  ["applications", "route.apps", "applications", "workspace.protection"],
  ["protected-data", "guard.resources.title", "lock", "workspace.protection"],
  ["files", "workspace.files", "files", "workspace.protection"],
  ["network", "nav.network", "network", "workspace.protection"],
  ["system", "workspace.system", "system", "workspace.protection"],
  ["activity", "network.activity.title", "activity", "workspace.monitor"],
  ["history", "history.title", "history", "workspace.monitor"],
  ["updates", "nav.updates", "updates", "workspace.maintain"],
  ["recovery", "workspace.recovery", "recovery", "workspace.maintain"],
  ["privacy", "workspace.privacy", "privacy", "workspace.preferences"],
];
const pageNameKeys = Object.freeze({
  "network-rules": "network.rules.title", overview: "nav.overview", system: "workspace.system", network: "nav.network", privacy: "workspace.privacy", updates: "nav.updates",
  files: "workspace.files", activity: "network.activity.title", threats: "network.threats", applications: "route.apps", "protected-data": "guard.resources.title", devices: "route.devices", evidence: "system.checks.title", history: "history.title", recovery: "workspace.recovery",
});
const normalizePage = (page) => pageAliases[String(page || "").trim().toLowerCase()] || String(page || "").trim().toLowerCase();
const pageName = (page) => t(pageNameKeys[page] || pageNameKeys[normalizePage(page)] || "nav.overview");

let currentPage = "overview";
let requestSequence = 0;
let updatePoll = null;
let guardExpiryTimer = null;
let assessmentTimer = null;
let stopGuardWatch = null;
let updateRequestBusy = false;
let eventsBound = false;
const pageCache = new Map();
const pageDataRequests = new Map();
const PAGE_CACHE_TTL_MS = 5000;
// Only derived posture presentations are safe to reuse briefly. Mutable
// surfaces (permissions, network policy, scans, updates, privacy, and device
// trust) must collect a current backend projection whenever they are opened.
const PAGE_CACHE_REUSE_ROUTES = new Set(["overview", "evidence"]);
const HISTORY_QUERY_DEBOUNCE_MS = 250;
const NETWORK_HISTORY_PAGE_SIZE = 120;
const UPDATE_PAGE_SIZE = 100;
const UPDATE_ACTIVE_PHASES = Object.freeze(["AUTHENTICATING", "RESOLVING", "DOWNLOADING", "INSTALLING", "VERIFYING", "CHECKPOINTING", "PREPARING_RESTART", "UPDATING_APPLICATIONS", "UPDATING_FIRMWARE", "UPDATING_SECURITY", "RESTARTING"]);
const UPDATE_TERMINAL_PHASES = Object.freeze(["COMPLETE", "CANCELLED", "FAILED"]);
const UPDATE_PHASE_PRESENTATION = Object.freeze({
  CHECKING: {stateKey: "updates.phase.checking", messageKey: "updates.message.reading", action: "none", busy: true, progress: true},
  HELD: {stateKey: "updates.phase.held", messageKey: "updates.message.held", action: "check", busy: false, progress: false},
  REVIEW: {stateKey: "updates.phase.review", messageKey: "updates.message.hold", action: "check", busy: false, progress: false},
  CURRENT: {stateKey: "updates.phase.current", messageKey: "updates.message.current", action: "check", busy: false, progress: false},
  AVAILABLE: {stateKey: "updates.phase.available", messageKey: "updates.message.review", action: "apply", busy: false, progress: false},
  IDLE: {stateKey: "updates.phase.idle", messageKey: "updates.message.idle", action: "check", busy: false, progress: false},
  RESOLVED: {stateKey: "updates.phase.resolved", messageKey: "updates.message.review", action: "apply", busy: false, progress: false},
  AUTHENTICATING: {stateKey: "updates.phase.authenticating", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  RESOLVING: {stateKey: "updates.phase.resolving", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  DOWNLOADING: {stateKey: "updates.phase.downloading", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  INSTALLING: {stateKey: "updates.phase.installing", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  VERIFYING: {stateKey: "updates.phase.verifying", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  CHECKPOINTING: {stateKey: "updates.phase.checkpointing", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  PREPARING_RESTART: {stateKey: "updates.phase.preparing_restart", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  UPDATING_APPLICATIONS: {stateKey: "updates.phase.updating_applications", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  UPDATING_FIRMWARE: {stateKey: "updates.phase.updating_firmware", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  UPDATING_SECURITY: {stateKey: "updates.phase.updating_security", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  RESTARTING: {stateKey: "updates.phase.restarting", messageKey: "updates.message.running", action: "cancel-or-none", busy: true, progress: true},
  READY_TO_RESTART: {stateKey: "updates.phase.ready_to_restart", messageKey: "updates.message.restart", action: "restart", busy: false, progress: false},
  COMPLETE: {stateKey: "updates.phase.complete", messageKey: "updates.message.completed", action: "check", busy: false, progress: false},
  CANCELLED: {stateKey: "updates.phase.cancelled", messageKey: "updates.message.cancelled", action: "check", busy: false, progress: false},
  FAILED: {stateKey: "updates.phase.failed", messageKey: "updates.message.failed", action: "check", busy: false, progress: false},
  DEGRADED: {stateKey: "updates.phase.degraded", messageKey: "updates.message.degraded", action: "check", busy: false, progress: false},
  UNAVAILABLE: {stateKey: "updates.phase.unavailable", messageKey: "updates.message.unavailable", action: "check", busy: false, progress: false},
});
let historyQueryTimer = null;
let historyQuerySequence = 0;
let fileContextDismissed = false;
let fileContextActionPending = false;
const privacyState = {feedback: "", exportPath: "", profilePending: null, localActionPending: false, feedbackScope: "local"};
const fileSecurityState = {starting: false, operationId: null, polling: null, pollDelayMs: 900, requestBusy: false, feedback: ""};
const deviationState = {feedback: "", acknowledged: new Set()};
const DEFAULT_NETWORK_ACTIVITY_FILTERS = Object.freeze({
  search: "", decision: "ALL", protocol: "ALL", port: "", window: "30m",
  start: "", end: "", pid: "", application: "", destination: "", rule: "",
  destinationIp: "", destinationHost: "", processKey: "", origin: "", direction: "",
});
function networkActivityDefaultFilters() { return {...DEFAULT_NETWORK_ACTIVITY_FILTERS}; }
const networkActivityState = {
  historyLoading: false,
  historyError: "",
  historyQuery: null,
  historyPages: [null],
  liveGap: false,
  liveBacklog: false,
  sessionId: null,
  nextSequence: 0,
  events: [],
  summary: null,
  receivedAt: null,
  filters: networkActivityDefaultFilters(),
  expanded: new Set(),
  paused: false,
  frozen: null,
  pending: 0,
  requestBusy: false,
  assessmentRefreshAt: 0,
  mode: "live",
  historyEvents: [],
  historyCursor: null,
  historyState: "AVAILABLE",
  renderedListMarkup: null,
  renderedSummaryMarkup: null,
  renderedProtocolOptions: null,
};
const networkActionState = {feedback: "", changingZone: false};
let focusedThreatEventId = "";
const recoveryOperationLabels = Object.freeze({
  create_recovery_point: ["backup.queue.localPoint", "backup.queue.localPointCopy"],
  cleanup_recovery_points: ["backup.queue.cleanup", "backup.queue.cleanupCopy"],
  configure_backup: ["backup.queue.setup", "backup.queue.setupCopy"],
  backup_now: ["backup.queue.personal", "backup.queue.personalCopy"],
  verify_backup: ["backup.queue.verify", "backup.queue.verifyCopy"],
});

const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (character) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[character]));
const networkRules = globalThis.GREYWARD_NETWORK_RULES?.create({request: invokeBounded, esc, icon, identity: networkIdentityMark, t});
const invoke = (command, args) => {
  const api = window.__TAURI_INTERNALS__;
  return api?.invoke ? api.invoke(command, args) : Promise.reject(new Error(copy("feedback.ipcUnavailable")));
};
let requestAdapter;
function invokeBounded(command, args, timeoutMs = 10000) {
  requestAdapter ||= window.GREYWARD_REQUESTS.create({
    invoke, setTimer: (callback, delay) => window.setTimeout(callback, delay),
    clearTimer: (timer) => window.clearTimeout(timer),
    timeoutMessage: () => copy("feedback.requestTimeout"),
    observe: (name) => { if (Array.isArray(window.__greywardPerformanceCalls)) window.__greywardPerformanceCalls.push(String(name)); },
  });
  return requestAdapter(command, args, timeoutMs);
}

function icon(name) {
  const paths = {
    plus: '<path d="M12 5v14M5 12h14"/>',
    overview: '<path d="M4 12.2 12 5l8 7.2v7.3H4z"/><path d="M9.3 19.5v-5h5.4v5"/>',
    network: '<circle cx="5" cy="12" r="1.8"/><circle cx="19" cy="6" r="1.8"/><circle cx="19" cy="18" r="1.8"/><path d="m6.7 11.3 10.5-4.6M6.7 12.8l10.5 4.5"/>',
    applications: '<rect x="4" y="4" width="6" height="6" rx="1.25"/><rect x="14" y="4" width="6" height="6" rx="1.25"/><rect x="4" y="14" width="6" height="6" rx="1.25"/><rect x="14" y="14" width="6" height="6" rx="1.25"/>',
    devices: '<path d="M12 20V4m-2.5 2.5L12 4l2.5 2.5M12 15l-5-4V8m5 4 5-3V6"/><circle cx="7" cy="6" r="1.5"/><rect x="15.5" y="3" width="3" height="3" rx=".5"/><circle cx="12" cy="19" r="2"/>',
    evidence: '<path d="M6.2 3.5h8.2l3.4 3.5v13.5H6.2z"/><path d="M14.2 3.5v4h3.6M9 12h6M9 15.5h6"/>',
    system: '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9" y="9" width="6" height="6" rx="1"/><path d="M9 3v3m6-3v3M9 18v3m6-3v3M3 9h3m-3 6h3m12-6h3m-3 6h3"/>',
    files: '<path d="M6 3h8l4 4v14H6zM14 3v5h4"/><circle cx="11" cy="13" r="2.5"/><path d="m13 15 2 2"/>',
    updates: '<path d="M12 15V4m-4 4 4-4 4 4M5 14v5a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-5"/>',
    privacy: '<path d="M3 12s3.5-6 9-6 9 6 9 6-3.5 6-9 6-9-6-9-6z"/><circle cx="12" cy="12" r="2.5"/>',
    history: '<path d="M5 6.5A8 8 0 1 1 4 14M4 3v4h4M12 7v5l3 2"/>',
    isolation: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 7h18"/><rect x="8" y="11" width="8" height="6" rx="1"/>',
    script: '<path d="m8 7-5 5 5 5m8-10 5 5-5 5M14 4l-4 16"/>',
    package: '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9M8 5.25l8 4.5"/>',
    cloud: '<path d="M6 18a4 4 0 0 1-.5-8A6.5 6.5 0 0 1 18 9a4.5 4.5 0 0 1 0 9z"/>',
    browser: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M6 6.5h.01M9 6.5h.01"/>',
    terminal: '<rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
    resolver: '<rect x="4" y="3" width="16" height="7" rx="1.5"/><rect x="4" y="14" width="16" height="7" rx="1.5"/><path d="M12 10v4M8 6.5h.01M8 17.5h.01M12 6.5h4M12 17.5h4"/>',
    clock: '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/>',
    pause: '<path d="M8 5v14M16 5v14"/>',
    play: '<path d="m8 4 12 8-12 8z"/>',
    cancel: '<path d="m6 6 12 12M18 6 6 18"/>',
    arrow: '<path d="M5 12h13M13 6.5 18.5 12 13 17.5"/>',
    chevron: '<path d="m9 6 6 6-6 6"/>',
    shield: '<path d="M12 3.1 19.2 6v5.1c0 4.7-2.9 8.1-7.2 10-4.3-1.9-7.2-5.3-7.2-10V6z"/><path d="m9.1 12 2 2 4-4"/>',
    activity: '<path d="M4 12h3l2-5 3.2 10 2.1-5H20"/>',
    export: '<path d="M12 3v11M8 10l4 4 4-4M5 18.5h14"/>',
    clean: '<path d="M5.5 7.5h13M9.5 7.5V5h5v2.5M8 10.5v7M12 10.5v7M16 10.5v7M7 7.5l.8 12h8.4l.8-12"/>',
    lock: '<rect x="5.5" y="10.4" width="13" height="9" rx="1.6"/><path d="M8.5 10.4V7.5a3.5 3.5 0 0 1 7 0v2.9"/>',
    file: '<path d="M6.5 3.5h7.6l3.4 3.4v13.6h-11z"/><path d="M14 3.7v4h3.7M9 12h6M9 15.5h4"/>',
    folder: '<path d="M3 7V5.5A1.5 1.5 0 0 1 4.5 4H9l2 3h8.5A1.5 1.5 0 0 1 21 8.5v10a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5z"/>',
    travel: '<path d="M5 7.5h14v12H5z"/><path d="M8 7.5V5h8v2.5M8.5 12h7M12 9.5v5"/>',
    refresh: '<path d="M19 8.5A7.5 7.5 0 1 0 20 13"/><path d="M19 4.5v4h-4"/>',
    warning: '<path d="m12 4 8 15H4z"/><path d="M12 9v4M12 16.5h.01"/>',
    check: '<path d="m5 12 4.2 4.2L19 6.5"/>',
    recovery: '<rect x="4" y="5" width="16" height="14" rx="2"/><path d="M4 10h16M9 14h6M9 3h6"/>',
    key: '<circle cx="8" cy="9" r="4"/><path d="m11 12 8 8m-4-4 2-2m-5-1 2-2"/>',
    search: '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/>',
    globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.8 12h16.4M12 3.5c2.1 2.3 3.2 5.1 3.2 8.5s-1.1 6.2-3.2 8.5c-2.1-2.3-3.2-5.1-3.2-8.5S9.9 5.8 12 3.5z"/>',
  };
  return `<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name] || paths.overview}</svg>`;
}

function identitySeed(value) {
  return String(value || "unknown").trim().toLowerCase().replace(/[^a-z0-9]+/g, " ").trim() || "unknown";
}
function identityInitial(value) {
  const words = identitySeed(value).split(" ").filter(Boolean);
  return (words.length > 1 ? words[0][0] + words[1][0] : words[0].slice(0, 2)).toUpperCase();
}
function identityColor(value) {
  let hash = 0;
  for (const character of identitySeed(value)) hash = ((hash << 5) - hash + character.charCodeAt(0)) | 0;
  return Math.abs(hash) % 6;
}
const localNetworkIcons = {
  application: {
    firefox: "firefox", brave: "brave", chrome: "googlechrome", chromium: "googlechrome",
    safari: "safari", opera: "opera", tor: "torbrowser", curl: "curl", docker: "docker",
    podman: "podman", flatpak: "flatpak", electron: "electron", terminal: "gnometerminal",
    bash: "gnubash", python: "python", npm: "npm", rust: "rust", go: "go", ruby: "ruby",
    php: "php", tauri: "tauri", gnome: "gnome", wikipedia: "wikipedia", youtube: "youtube",
  },
  destination: {
    apple: "apple", cloudflare: "cloudflare", duckduckgo: "duckduckgo", github: "github",
    google: "google", youtube: "youtube", wikipedia: "wikipedia", mozilla: "mozilla",
    "cppreference.com": "cplusplus", fedora: "fedora", debian: "debian", ubuntu: "ubuntu",
    opensuse: "opensuse", redhat: "redhat", npm: "npm",
  },
};
function localNetworkIcon(kind, values) {
  const candidates = (Array.isArray(values) ? values : [values])
    .filter(Boolean)
    .map((value) => String(value).toLowerCase().replace(/[^a-z0-9.+-]+/g, " "));
  const known = localNetworkIcons[kind] || {};
  for (const [needle, slug] of Object.entries(known)) {
    if (candidates.some((candidate) => candidate === needle || candidate.includes(needle))) return slug;
  }
  const catalog = window.GREYWARD_NETWORK_ICON_CATALOG || {};
  for (const candidate of candidates) {
    const compact = candidate.replace(/[^a-z0-9]/g, "");
    if (catalog[compact]) return catalog[compact];
    for (const token of candidate.split(/[^a-z0-9]+/).filter(Boolean)) {
      if (catalog[token]) return catalog[token];
    }
  }
  return "";
}
function networkIdentityMark(kind, values) {
  const candidate = Array.isArray(values) ? values.find(Boolean) : values;
  const className = "network-identity-logo network-identity-logo-" + kind;
  // Recognized artwork identifies a brand; fallback symbols describe function.
  const basename = String(candidate || "").split("/").pop();
  const serviceGlyph = {"systemd-resolved": "resolver", "chronyd": "clock"}[basename];
  const glyph = kind === "application" ? serviceGlyph || "applications" : "globe";
  const localIcon = localNetworkIcon(kind, values);
  const visual = localIcon
    ? `<img src="./assets/network-icons/${localIcon}.svg" alt="" draggable="false">`
    : icon(glyph);
  return `<span class="${className}${localIcon ? " has-local-icon" : " network-identity-fallback"}" aria-hidden="true" title="${esc(identityInitial(candidate))}">${visual}</span>`;
}

function stateLabel(value) {
  const normalized = String(value || "UNAVAILABLE").toUpperCase().replace(/[ -]/g, "_");
  const labels = {
    ACTION_REQUIRED: "state.actionRequired", NOT_APPLICABLE: "state.notApplicable", STALE: "state.stale", ATTENTION: "state.reviewNeeded", REVIEW_NEEDED: "state.reviewNeeded",
    SECURE: "state.secure", PROTECTED: "state.protected", UNAVAILABLE: "state.unavailable", UNKNOWN: "state.unknown",
    AVAILABLE: "state.available", SCOPED: "state.scoped", COMPLETED: "state.completed", SUCCESSFUL: "state.completed",
    PARTIAL: "state.partial", CANCELLED: "state.cancelled", INTERRUPTED: "state.interrupted", FAILED: "state.failed", RUNNING: "state.working", READY: "state.ready", BLOCKED: "state.blocked",
    VERIFIED: "state.verified", STAGED: "state.staged", NOT_CONFIGURED: "state.notConfigured",
    DESTINATION_UNAVAILABLE: "state.destinationUnavailable", NOT_RUN_YET: "state.notRunYet",
    CURRENT: "state.current", OUTDATED: "state.outdated", DEGRADED: "state.degraded", OPERATING: "state.active",
    ACTIVE: "state.active", INACTIVE: "state.inactive", DISABLED: "state.inactive", ERROR: "state.unavailable",
    DETECTED: "file.state.detected", QUARANTINED: "file.state.quarantined", RESTORED: "file.state.restored",
    SOURCE_MISSING: "file.state.sourceMissing", DELETED: "file.state.deleted", QUARANTINE_FAILED: "file.state.quarantineFailed", RESTORE_FAILED: "file.state.restoreFailed",
    DELETE_PENDING: "file.state.deletePending", DELETE_FAILED: "file.state.deleteFailed", SCANNING: "file.state.scanning", FINALIZING: "file.state.finalizing", QUEUED: "file.state.queued",
  };
  if (labels[normalized]) return copy(labels[normalized]);
  return normalized.replace(/_/g, " ");
}
function tone(value) {
  const normalized = String(value || "unknown").toLowerCase();
  if (["positive", "review", "critical", "uncertain", "muted"].includes(normalized)) return normalized;
  if (["secure", "protected", "current", "healthy", "complete", "success", "operating", "allowed"].includes(normalized)) return "positive";
  if (["review", "review needed", "needs attention", "attention", "outdated", "degraded", "available"].includes(normalized)) return "review";
  if (["action", "action required", "action_required", "threat", "failed", "error", "denied"].includes(normalized)) return "critical";
  if (["unknown", "stale", "checking", "running", "pending"].includes(normalized)) return "uncertain";
  return "muted";
}
function status(value, valueTone = value, options = {}) {
  const label = options.canonical ? stateLabel(value) : String(value || "UNKNOWN").replace(/_/g, " ");
  return `<span class="status status-${tone(valueTone)}"${options.markerOnly ? ` aria-label="${esc(label)}" title="${esc(label)}"` : ""}><i aria-hidden="true"></i>${options.markerOnly ? "" : `<span>${esc(label)}</span>`}</span>`;
}
// Local navigation only. No search terms or security records leave this dialog.
function showPageFinder() {
  if (document.querySelector("dialog[open]")) return;
  const dialog = document.createElement("dialog");
  dialog.className = "page-finder";
  dialog.setAttribute("aria-label", t("find.title"));
  dialog.innerHTML = `<label>${icon("search")}<input type="search" autofocus
    autocomplete="off" spellcheck="false" aria-label="${esc(t("find.title"))}" placeholder="${esc(t("find.title"))}"></label>
    <div class="finder-results"></div><footer><span role="status"></span>
    <button class="text-button" type="button">${esc(t("ui.cancel"))} <kbd>Esc</kbd></button></footer>`;
  const input = dialog.querySelector("input"), list = dialog.querySelector(".finder-results");
  const fold = value => value.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
  const routes = [...primaryNav.map(([id, label, glyph]) => [normalizePage(id), id === "system" ? "route.evidence" : label, glyph]),
    ["devices","workspace.devices","devices"], ["network-rules","network.rules.title","network"], ["threats","network.threats","shield"]];
  // Destinations only. The finder never executes a security operation.
  const jumps = [
    ["inspect", "file.tools.title", "file", "files", "#safe-open-path"],
    ["detections", "jump.vault", "shield", "files", "#file-findings > details"],
    ["permissions", "guard.flatpak.title", "applications", "applications", ".guard-provider-permissions"],
    ["locks", "locks.title", "lock", "protected-data", ".folder-locks"],
    ["connections", "connections.title", "globe", "privacy", ".connection-panel"],
    ["sensors", "privacy.notifications.title", "privacy", "privacy", ".sensor-preference"],
    ["profile", "design.privacy.choose", "network", "privacy", ".privacy-profile"],
    ["data", "jump.data", "export", "privacy", ".privacy-contract"],
    ["tpm", "jump.tpm", "system", "devices", "#tpm-guide-title"],
    ["backup", "backup.panel.title", "recovery", "recovery", ".recovery-v1-panel:last-child"],
  ];
  function filter() {
    const query = fold(input.value).trim();
    const keys = query.split(/\s+/);
    const matches = (query ? [...jumps, ...routes] : routes).filter(([id, key, , parent]) => {
      const corpus = fold([copy(key), id, t("find." + id), parent && pageName(parent)].filter(Boolean).join(" "));
      return keys.every(term => corpus.includes(term));
    });
    list.innerHTML = matches.map(([id,key,glyph,parent]) => `<button value="${id}" type="button">
      ${icon(glyph)}<span>${esc(copy(key))}</span>${parent ? `<small>${esc(pageName(parent))}</small>` : ""}${icon("arrow")}</button>`).join("");
    list.scrollTop = 0;
    dialog.querySelector('[role="status"]').textContent = matches.length ? t("find.count", {count:matches.length}) : t("find.empty");
  }
  input.addEventListener("input", filter);
  list.addEventListener("click", event => {
    const button = event.target.closest("button");
    if (button) dialog.close(button.value);
  });
  dialog.querySelector("footer button").onclick = () => dialog.close();
  dialog.addEventListener("keydown", event => {
    if (event.isComposing) return;
    if (event.key === "Enter" && event.target === input) {
      event.preventDefault();
      list.firstElementChild?.click();
    } else if (["ArrowDown", "ArrowUp"].includes(event.key)) {
      event.preventDefault();
      const down = event.key === "ArrowDown";
      const next = event.target === input ? (down ? list.firstElementChild : list.lastElementChild)
        : list.contains(event.target) ? (down ? event.target.nextElementSibling : event.target.previousElementSibling) : input;
      (next || input).focus();
    }
  });
  dialog.onclose = () => {
    const target = dialog.returnValue;
    dialog.remove();
    const jump = jumps.find(([id]) => id === target);
    if (jump) void loadPage(jump[3], {focusTarget:jump[4]});
    else if (target && routes.some(([id]) => id === target)) void loadPage(target);
  };
  filter();
  document.body.append(dialog);
  dialog.showModal();
}
function primaryNavMarkup() {
  let group;
  return primaryNav.map(([id, labelKey, glyph, section]) => {
    const active = currentPage === normalizePage(id) || pageParents[currentPage] === id;
    const heading = section && section !== group ? `<div class="nav-group-label">${esc(t(section))}</div>` : "";
    group = section;
    return `${heading}<button class="nav-item ${active ? "active" : ""}" data-page="${id}" aria-label="${esc(t(labelKey))}" title="${esc(t(labelKey))}" aria-current="${active ? "page" : "false"}"><span class="nav-icon">${icon(glyph)}</span><span>${esc(t(labelKey))}</span></button>`;
  }).join("");
}
function shell(content, options = {}) {
  return `<div class="app-shell" aria-busy="${options.busy ? "true" : "false"}"><aside class="security-index"><div class="index-brand"><img src="./greyward-security-center.svg" alt=""><div><strong>GREYWARD</strong><span>${esc(t("app.name"))}</span></div></div><button class="find-page" aria-keyshortcuts="Control+k" aria-label="${esc(t("find.title"))}" title="${esc(t("find.title"))}">${icon("search")}<span>${esc(t("find.go"))}</span><kbd>Ctrl K</kbd></button><nav class="nav-list" aria-label="${esc(t("app.sections"))}">${primaryNavMarkup()}</nav></aside><main class="workspace"><div class="content-frame">${content}</div><div class="action-status app-action-status" data-live-status role="status" aria-live="polite" aria-atomic="true">${esc(deviationState.feedback)}</div></main></div>`;
}
// Keep the desktop chrome and navigation mounted. Provider reads replace only
// their route content; listeners, focus and sidebar paint survive navigation.
function mountPage(content, options = {}) {
  const root = app.querySelector(".app-shell"), frame = app.querySelector(".content-frame");
  if (!root || !frame) { app.innerHTML = shell(content, options); return; }
  // :focus can stop matching while the webview is in the background.
  const tab = document.activeElement?.closest(".context-navigation [data-page]")?.dataset.page;
  frame.innerHTML = content;
  if (tab) frame.querySelector(`.context-navigation [data-page="${CSS.escape(tab)}"]`)?.focus({preventScroll:true});
  root.setAttribute("aria-busy", options.busy ? "true" : "false");
  app.querySelectorAll(".nav-item").forEach(button => {
    const active = currentPage === normalizePage(button.dataset.page) || pageParents[currentPage] === button.dataset.page;
    button.classList.toggle("active", active);
    button.setAttribute("aria-current", active ? "page" : "false");
  });
  const status = app.querySelector("[data-live-status]");
  if (status) status.textContent = deviationState.feedback;
}
function pageHeader(eyebrow, title, copy, action = "") {
  return `<header class="page-header"><div class="page-heading"><div class="page-heading-row"><h1>${esc(title)}</h1></div>${copy ? `<p>${esc(copy)}</p>` : ""}</div>${action ? `<div class="page-header-action">${action}</div>` : ""}</header>`;
}
function actionButton(label, detail, kind = "secondary", attrs = "", glyph = "arrow") {
  return `<button class="action-button ${kind}" ${attrs} title="${esc(detail || label)}"><span class="action-icon">${icon(glyph)}</span><span class="action-label">${esc(label)}</span></button>`;
}
function statusRow(row, compact = false, action = "") {
  const safeRow = row || {label_key: "ui.unavailable", value: "UNAVAILABLE", detail_key: "ui.unavailableCopy"};
  const values = safeRow.copy_values || {};
  const label = copy(safeRow.label_key || "", values) || safeRow.label || copy("ui.unavailable");
  const value = copy(safeRow.value_key || "", values) || safeRow.value || copy("state.unknown");
  const detail = copy(safeRow.detail_key || "", values) || safeRow.detail || copy("ui.unavailableCopy");
  const end = action ? `<div class="status-row-end">${status(value, safeRow.tone)}${action}</div>` : status(value, safeRow.tone);
  return `<article class="status-row ${compact ? "compact" : ""}"><div class="status-row-main"><span class="status-label">${esc(label)}</span><p>${esc(detail)}</p></div>${end}</article>`;
}
function emptyState(title, copy, glyph = "shield", kind = "quiet") {
  return `<div class="empty-state ${kind}"><span class="empty-icon">${icon(glyph)}</span><div><strong>${esc(title)}</strong><p>${esc(copy)}</p></div></div>`;
}
function errorState(title, copy, retry = true) {
  return `<section class="state-panel error-state"><span class="state-panel-icon">${icon("warning")}</span><div><div class="eyebrow">${esc(t("error.eyebrow"))}</div><h2>${esc(title)}</h2><p>${esc(copy)}</p></div>${retry ? actionButton(t("ui.retry"), t("error.retry.detail"), "primary", "data-retry", "refresh") : ""}</section>`;
}
function loadingState(label = t("loading.status")) {
  return `<div class="loading-state" role="status"><span>${esc(label)}</span></div>`;
}
function technicalDisclosure(title, count, content) {
  return `<details class="technical-disclosure"><summary><span>${esc(title)}</span>${count ? `<span class="section-meta">${esc(count)}</span>` : ""}</summary><div class="technical-disclosure-content">${content}</div></details>`;
}
function findingMarkup(finding, index) {
  const values = finding.copy_values || {};
  const title = copy(finding.title_key || "", values) || finding.title || copy("overview.finding.unnamed");
  const summary = copy(finding.summary_key || "", values) || finding.summary || copy("overview.finding.noSummary");
  const context = copy(finding.context_key || "", values) || finding.context || copy("overview.finding.noContext");
  const action = finding.destination === "updates"
    ? "data-review-updates"
    : `data-page="${esc(normalizePage(finding.destination || "system"))}"`;
  return `<button class="finding-row" ${action}><span class="finding-copy"><strong>${esc(title)}</strong><span>${esc(summary)}</span><small>${esc(context)}</small></span><span class="finding-state">${status(finding.state || "REVIEW NEEDED", finding.tone, {canonical:true})}${icon("arrow")}</span></button>`;
}
function domainMarkup(domain, index) {
  const destination = domain.destination || "protection";
  const nameKey = domain.name_key || "";
  const glyph = nameKey === "evidence.domain.network" ? "network" : nameKey === "evidence.domain.applications" ? "applications" : nameKey === "evidence.domain.devices" ? "devices" : nameKey === "evidence.domain.privacy" ? "privacy" : nameKey === "evidence.domain.system" ? "system" : "lock";
  const values = domain.copy_values || {};
  const name = copy(nameKey, values) || domain.name || copy("overview.domain.unnamed");
  const generic = ["overview.domain.secure", "overview.domain.protected", undefined, ""].includes(domain.context_key);
  const context = generic && Number.isSafeInteger(domain.checks)
    ? copy("overview.domain.checks", {count:domain.checks})
    : copy(domain.context_key || "", values) || domain.context || copy("overview.domain.noContext");
  return `<button class="domain-row" data-domain-row="${index}" data-page="${esc(destination)}"><span class="domain-name"><span class="domain-icon">${icon(glyph)}</span><strong>${esc(name)}</strong></span><span class="domain-context">${esc(context)}</span><span class="domain-meta">${esc(Number.isSafeInteger(domain.checks) ? copy("overview.domain.checks", {count: domain.checks}) : "")}</span><span class="domain-state">${status(domain.state, domain.tone, {canonical:true})}${icon("arrow")}</span></button>`;
}
function activityMarkup(item) {
  return `<article class="activity-row"><span class="activity-icon">${icon("activity")}</span><div class="activity-copy"><strong>${esc(item.title || copy("activity.unnamed"))}</strong><p class="activity-detail">${esc(item.detail || "")}</p></div><time class="activity-time">${esc(localizedTime(item.occurred_at, ""))}</time></article>`;
}
function localizedTime(value, fallback = copy("ui.unavailable")) {
  if (!value) return fallback;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  localizedTime.formatter ??= new Intl.DateTimeFormat(globalThis.GREYWARD_I18N?.locale || [], {dateStyle: "medium", timeStyle: "short"});
  return localizedTime.formatter.format(date);
}
function deviationAction(row) {
  const accepted = row.accepted_deviation === true;
  if (!accepted && !["REVIEW NEEDED", "ACTION REQUIRED", "UNAVAILABLE"].includes(String(row.state || "").toUpperCase())) return "";
  if (row.can_ignore !== true) {
    if (deviationState.acknowledged.has(row.check_id)) return '<span class="section-meta">' + esc(copy("evidence.deviation.acknowledged")) + '</span>';
    return '<button class="text-button evidence-deviation" data-acknowledge-check="' + esc(row.check_id) + '">' + esc(copy("evidence.deviation.acknowledge")) + '</button>';
  }
  const label = accepted ? copy("evidence.deviation.restore") : copy("evidence.deviation.ignore");
  return `<button class="text-button evidence-deviation" data-deviation-id="${esc(row.check_id)}" data-deviation-accepted="${accepted ? "false" : "true"}">${label} ${icon("arrow")}</button>`;
}

function evidenceValues(row) {
  const values = {...(row?.copy_values || {})};
  if (values.missing) values.missing = String(values.missing).split("|").filter(Boolean).map((key) => copy(key)).join(", ");
  return values;
}
function evidenceCopy(row, key, fallback) {
  return copy(row?.[key] || fallback, evidenceValues(row));
}
function firmwareSecurityAttributesMarkup(row) {
  const encoded = row?.copy_values?.firmware_attributes;
  if (!encoded) return "";
  let attributes = [];
  try { attributes = JSON.parse(encoded); } catch (error) { return ""; }
  if (!Array.isArray(attributes) || !attributes.length) return "";
  const actionCopy = {
    "action-config-fw": "firmware.attribute.action.firmware",
    "action-config-os": "firmware.attribute.action.system",
    "action-contact-oem": "firmware.attribute.action.oem",
  };
  const rows = attributes.map((attribute) => {
    const name = String(attribute.name || attribute.id || copy("ui.unknown"));
    const measured = String(attribute.result || copy("ui.unknown"));
    const expected = String(attribute.expected || copy("firmware.attribute.expectedUnknown"));
    const summary = String(attribute.summary || "");
    const description = String(attribute.description || "");
    const actions = (Array.isArray(attribute.flags) ? attribute.flags : [])
      .map((flag) => actionCopy[flag]).filter(Boolean).map((key) => copy(key));
    return `<li><strong>${esc(name)}</strong>${summary ? `<p>${esc(summary)}</p>` : ""}<small>${esc(copy("firmware.attribute.observed", {measured, expected}))}</small>${description ? `<p>${esc(description)}</p>` : ""}${actions.length ? `<small>${esc(copy("firmware.attribute.next", {actions: actions.join(", ")}))}</small>` : ""}</li>`;
  }).join("");
  return `<section class="firmware-attribute-list"><h3>${esc(copy("firmware.attribute.title", {count: attributes.length}))}</h3><ul>${rows}</ul></section>`;
}
function evidenceNextStep(row) {
  const remediation = row?.remediation;
  if (!remediation?.route || !remediation?.action_key) {
    return `<span class="evidence-next-copy">${esc(evidenceCopy(row, "no_remediation_key", "evidence.remediation.noDirect"))}</span>`;
  }
  if (row.check_id === "system.security-updates" && remediation.route === "updates") {
    return `<button class="text-button evidence-next-action" data-review-updates>${esc(copy(remediation.action_key, evidenceValues(row)))} ${icon("arrow")}</button>`;
  }
  return `<button class="text-button evidence-next-action" data-page="${esc(remediation.route)}">${esc(copy(remediation.action_key, evidenceValues(row)))} ${icon("arrow")}</button>`;
}
function evidenceResolutionMarkup(row) {
  return `<article class="evidence-resolution-card tone-${tone(row.tone)}"><div class="evidence-resolution-top"><div class="evidence-resolution-title"><strong>${esc(evidenceCopy(row, "title_key", "system.checks.unnamed"))}</strong></div>${status(row.state, row.tone, {canonical:true})}${row.accepted_deviation ? `<span class="section-meta">${esc(copy("evidence.limitation.accepted"))}</span>` : ""}</div><div class="evidence-resolution-summary"><p>${esc(evidenceCopy(row, "summary_key", "system.checks.noSummary"))}</p>${row.check_id === "system.firmware.hsi" ? firmwareSecurityAttributesMarkup(row) : ""}</div><div class="evidence-next-step"><p>${esc(evidenceCopy(row, "recommendation_key", "system.checks.noAction"))}</p><div class="evidence-next-actions">${evidenceNextStep(row)}${deviationAction(row)}</div></div></article>`;
}
function evidenceTechnicalMarkup(row) {
  const technical = row.technical || {};
  const technicalRecord = `<dl><div><dt>${esc(copy("system.checks.reference"))}</dt><dd><code>${esc(technical.reference || row.check_id || copy("ui.unavailable"))}</code></dd></div><div><dt>${esc(copy("system.checks.technicalReason"))}</dt><dd><code>${esc(technical.reason_code || copy("ui.unavailable"))}</code></dd></div><div><dt>${esc(copy("system.checks.observed"))}</dt><dd>${esc(localizedTime(technical.observed_at))}</dd></div><div><dt>${esc(copy("system.checks.freshUntil"))}</dt><dd>${esc(localizedTime(technical.fresh_until))}</dd></div></dl>`;
  return `<article class="evidence-row tone-${tone(row.tone)}"><div class="evidence-row-top"><strong>${esc(evidenceCopy(row, "title_key", "system.checks.unnamed"))}</strong>${status(row.state, row.tone, {canonical:true})}${row.accepted_deviation ? `<span class="section-meta">${esc(copy("evidence.limitation.accepted"))}</span>` : ""}</div><p>${esc(evidenceCopy(row, "summary_key", "system.checks.noSummary"))}</p><small>${esc(evidenceCopy(row, "recorded_result_key", "system.checks.notRecorded"))} \u00b7 ${esc(t("system.checks.evidenceCount", {count: row.evidence_count ?? 0}))}</small><p>${esc(evidenceCopy(row, "recommendation_key", "system.checks.noAction"))}</p>${technicalDisclosure(copy("system.checks.technicalRecord"), "", technicalRecord)}${deviationAction(row)}</article>`;
}

let tpmGuideReadThisSession = false;
async function markTpmGuideRead(button) {
  const note = app.querySelector("[data-tpm-guide-state]");
  button.disabled = true;
  try {
    await invokeBounded("mark_tpm_guide_read", undefined, 3000);
    tpmGuideReadThisSession = true;
    pageCache.delete("overview");
    if (note?.isConnected) note.textContent = copy("devices.tpm.read");
    button.hidden = true;
  } catch {
    if (note?.isConnected) note.textContent = copy("devices.tpm.readFailed");
    button.disabled = false;
  }
}
function tpmGuideMarkup(capability, read) {
  const guideRead = read || tpmGuideReadThisSession;
  const label = {Available: "detected", Missing: "missing", Unusable: "unusable"}[capability] || "unknown";
  return `<section class="plain-section feature-section" id="tpm-guide" aria-labelledby="tpm-guide-title"><div class="feature-heading"><span class="feature-icon">${icon("devices")}</span><div><h2 id="tpm-guide-title" tabindex="-1">${esc(copy("devices.tpm.title"))}</h2><p class="section-meta">${esc(copy(`devices.tpm.${label}`))}</p></div></div><p>${esc(copy("devices.tpm.about"))}</p><p>${esc(copy("devices.tpm.enable"))}</p><p>${esc(copy("devices.tpm.enrollment"))}</p><p class="section-meta" data-tpm-guide-state role="status">${esc(guideRead ? copy("devices.tpm.read") : copy("devices.tpm.optional"))}</p>${guideRead ? "" : `<button class="text-button" data-tpm-guide-read>${esc(copy("devices.tpm.markRead"))}</button>`}</section>`;
}
// These deadlines come from the native evaluator. A fresh Guard heartbeat
// does not renew the system snapshot it accompanies.
function assessmentDeadline(route, data) {
  if (route === "overview") return Date.parse((data?.overview || data)?.posture?.fresh_until);
  const sections = data?.sections;
  if (!Array.isArray(sections) || !sections.length) return NaN;
  return Math.min(...sections.map(section => !Array.isArray(section?.rows) || !section.rows.length
    ? NaN : Math.min(...section.rows.map(row => Date.parse(row?.technical?.fresh_until)))));
}
function assessmentCurrent(route, data) {
  const overview = data?.overview || data;
  const observed = Date.parse(route === "overview" ? overview?.posture?.evaluated_at : data?.generated_at);
  const now = Date.now();
  return observed <= now && now < assessmentDeadline(route, data)
    && (route !== "overview" || (Array.isArray(overview?.domains) && overview.domains.length > 0));
}
// The six domain observations form a perimeter, never a numeric score.
// Preserve the order of the adjacent, fully labelled domain list.
function domainEmblem(domains) {
  const size = domains.length;
  const point = (angle, radius) => [70 + radius * Math.sin(angle), 70 - radius * Math.cos(angle)].map(x => x.toFixed(2)).join(" ");
  const pointAt = (index, radius) => point(2 * Math.PI * index / size, radius);
  const segments = size < 3 ? "" : domains.map((domain, index) => {
    const color = tone(domain.tone || domain.state);
    const label = copy(domain.name_key || "", domain.copy_values || {}) || domain.name || copy("overview.domain.unnamed");
    return `<g class="signal-${color}" data-domain-segment="${index}"><title>${esc(label)} · ${esc(stateLabel(domain.state))}</title>
      <path d="M${pointAt(index+.025,57)} A57 57 0 0 1 ${pointAt(index+.975,57)}" stroke="currentColor" stroke-width="18" opacity=".055"/>
      <path d="M${pointAt(index+.026,57)} A57 57 0 0 1 ${pointAt(index+.974,57)}" stroke="currentColor" stroke-width="3" stroke-linecap="round"/></g>`;
  }).join("");
  return `<div class="domain-emblem" aria-hidden="true">
    <svg viewBox="0 0 140 140" fill="none" focusable="false">
      <circle cx="70" cy="70" r="47" stroke="currentColor" opacity=".18"/>${segments}
    </svg><img src="./greyward-security-center.svg" alt="">
  </div>`;
}
function overviewMarkup(data, digest = {}, guard = {}) {
  const overview = data.overview || data;
  const systemPosture = overview.posture || {state:"UNAVAILABLE", tone:"unavailable", message_key:"overview.posture.unavailable.message", care_key:"overview.posture.unavailable.care", evaluated_at:copy("ui.unknown")};
  if (!assessmentCurrent("overview", overview)) {
    return pageHeader(copy("overview.eyebrow"), t("nav.overview"), "",
      actionButton(t("ui.refresh"), copy("overview.refresh.detail"), "secondary", "data-refresh", "refresh"))
      + emptyState(t("checks.missing"), t("checks.missingCopy"), "evidence");
  }
  const posture = applicationView.overviewPosture(systemPosture, guard);
  const digestFindings = Array.isArray(digest.unresolved_findings) ? digest.unresolved_findings.map((item) => ({...item, state:"REVIEW NEEDED", tone:"review", summary:item.summary, context:copy("overview.digest.context"), destination:item.destination || "evidence"})) : [];
  const existingFindings = (overview.priority_findings || []).length ? overview.priority_findings : digestFindings;
  const findings = posture !== systemPosture ? [{title_key: "guard.overview.title", summary_key: "guard.overview.incomplete", destination: "protected-data"}, ...existingFindings] : existingFindings;
  const domains = applicationView.overviewDomains(overview.domains || [], guard);
  const next = findings[0];
  const remainingFindings = findings.slice(1);
  const postureValues = posture.copy_values || {};
  const postureMessage = posture !== systemPosture ? copy("guard.overview.incomplete") : posture.state === "REVIEW NEEDED" && posture.tone !== "action" ? copy(next ? "overview.posture.review.next" : "overview.reviewChecks") : copy(posture.message_key || "", postureValues) || posture.message || copy("overview.posture.unavailable.message");
  const nextValues = next?.copy_values || {};
  const nextTitle = next ? (copy(next.title_key || "", nextValues) || next.title || copy("overview.finding.unnamed")) : "";
  const nextSummary = next ? (copy(next.summary_key || "", nextValues) || next.summary || copy("overview.finding.noSummary")) : "";
  const limited = Number(overview.metrics?.unavailable) > 0 || domains.some(domain =>
    ["UNKNOWN", "UNAVAILABLE", "STALE"].includes(domain.state));
  const settled = !limited && ["PROTECTED", "SECURE"].includes(posture.state)
    && domains.some(domain => ["PROTECTED","SECURE"].includes(domain.state))
    && domains.every(domain => ["PROTECTED","SECURE","NOT APPLICABLE"].includes(domain.state));
  const nextAction = next?.destination === "updates"
    ? "data-review-updates"
    : `data-page="${esc(normalizePage(next?.destination || "system"))}"`;
  const systemLink = `<button class="text-button" data-page="system">${esc(copy("overview.domains.action"))} ${icon("arrow")}</button>`;
  const reviewLabel = copy("overview.reviewAction", {name: nextTitle});
  const decision = next
    ? `<div class="brief-decision"><div class="eyebrow">${esc(t("overview.next"))}</div><h2>${esc(nextTitle)}</h2><p>${esc(nextSummary)}</p>${actionButton(copy("overview.reviewShort"), reviewLabel, "primary", `${nextAction} aria-label="${esc(reviewLabel)}"`, "arrow")}</div>`
    : settled ? `<div class="brief-link">${systemLink}</div>` : `<div class="brief-decision review"><div class="eyebrow">${esc(t("overview.next"))}</div><h2>${esc(copy(posture.state === "UNAVAILABLE" ? "overview.unavailable.title" : limited ? "overview.limited.title" : "overview.reviewChecks"))}</h2>${actionButton(t("overview.viewSystem"), copy("overview.viewSystem.detail"), "secondary", 'data-page="system"', "shield")}</div>`;
  const findingsSection = remainingFindings.length ? `<section class="overview-section priority-section"><div class="section-heading"><div><div class="eyebrow">${esc(copy("overview.more.eyebrow"))}</div><h2>${esc(copy(remainingFindings.length === 1 ? "overview.more.one" : "overview.more.count", {count: remainingFindings.length}))}</h2></div></div><div class="finding-list">${remainingFindings.map((finding, index) => findingMarkup(finding, index + 2)).join("")}</div></section>` : "";
  const setupNote = (tpmGuideReadThisSession || overview.tpm_guide_read !== false) ? "" : `<section class="overview-protection"><span class="guard-item-icon" aria-hidden="true">${icon("devices")}</span><div><strong>${esc(copy("devices.tpm.intro"))}</strong><p>${esc(copy("devices.tpm.optional"))}</p></div><button class="text-button" data-tpm-guide-open>${esc(copy("devices.tpm.learn"))} ${icon("arrow")}</button></section>`;
  const administration = `<section class="overview-protection"><span class="guard-item-icon" aria-hidden="true">${icon("terminal")}</span><div><strong>${esc(copy("administration.title"))}</strong><p>${esc(copy("administration.copy"))}</p><p id="administration-status" role="status"></p></div>${actionButton(copy("administration.open"), "", "secondary", "data-administration-open disabled", "terminal")}</section>`;
  return `${pageHeader(copy("overview.eyebrow"), t("nav.overview"), "", actionButton(t("ui.refresh"), copy("overview.refresh.detail"), "secondary", "data-refresh", "refresh"))}<section class="overview-brief tone-${tone(posture.tone)}${settled && !next ? " settled" : ""}">${domainEmblem(domains)}<div class="brief-main"><div class="brief-state"><div class="eyebrow">${esc(copy("design.overview.scope"))}</div><h2>${esc(copy(`design.posture.${posture.tone === "action" ? "action" : posture.state === "SECURE" ? "secure" : posture.state === "PROTECTED" ? "protected" : posture.state === "REVIEW NEEDED" ? "review" : "unavailable"}`))}</h2></div>${posture.state === "REVIEW NEEDED" && posture.tone !== "action" ? "" : `<p>${esc(postureMessage)}</p>`}<div class="brief-context"><span>${esc(["SECURE","PROTECTED"].includes(posture.state) && !limited ? "" : copy(posture.care_key || "", postureValues) || posture.care || copy("overview.posture.unavailable.care"))}</span><time>${esc(t("ui.checked", {time: localizedTime(posture.evaluated_at, copy("ui.unknown"))}))}</time></div></div>${decision}</section><section class="incident-brief" aria-live="polite" aria-busy="true"><div class="case-heading">${esc(copy("loading.history"))}</div></section><div data-overview-findings>${findingsSection}</div><section id="guard-overview" aria-live="polite">${applicationView.overviewSummary(guard)}</section><div class="overview-lower product-overview"><section class="overview-section domain-section"><div class="section-heading"><div><h2>${esc(copy("overview.domains.title"))}</h2></div>${next ? systemLink : ""}</div><div class="domain-list">${domains.map(domainMarkup).join("")}</div></section>${setupNote}${administration}${overviewActivitySection(overview, digest)}</div>`;
}function plainSection(eyebrow, title, rows, glyph) { return `<section class="plain-section"><div class="section-heading"><div><div class="eyebrow">${esc(eyebrow)}</div><h2>${esc(title)}</h2></div></div>${rows.length ? rows.map((row) => statusRow(row, true)).join("") : emptyState(copy("ui.unavailable"), copy("ui.unavailableCopy"), glyph)}</section>`; }

function secureDnsMarkup(dns) {
  const state = String(dns.effective_policy || "UNAVAILABLE");
  const transport = String(dns.effective_transport || "UNKNOWN");
  const mode = String(dns.desired_policy || "");
  const toneName = state === "SecureProvider" ? "positive" : ["VPNOwned", "Disconnected"].includes(state) ? "neutral" : ["CompatibilityFallback", "NetworkDefault"].includes(state) ? "review" : "unavailable";
  const options = [["Automatic", "network.dns.mode.automatic"], ["Privacy", "network.dns.mode.privacy"], ["NetworkDefault", "network.dns.mode.networkDefault"]].map(([value, labelKey]) => `<option value="${value}"${value === mode ? " selected" : ""}>${esc(copy(labelKey))}</option>`).join("");
  const choices = [["quad9","Quad9"],["controld","Control D"],["adguard","AdGuard"]];
  const chain = (Array.isArray(dns.provider_order) ? dns.provider_order : []).map((value) => (choices.find(([id]) => id === value)?.[1] || value)).join(" \u2192 ");
  const stateKey = {Disconnected:"network.dns.state.offline", NetworkDefault:"network.dns.state.network", SecureProvider:"network.dns.state.secure", VPNOwned:"network.dns.state.vpn", CompatibilityFallback:"network.dns.state.fallback"}[state] || "network.dns.state.unavailable";
  const detail = state === "Disconnected" ? copy("network.dns.detail.offline")
    : state === "NetworkDefault" ? copy("network.dns.detail.network")
    : toneName === "unavailable" ? copy("dns.noObservation") : dns.degradation_reason ? copy("network.dns.detail.degraded") : (dns.effective_owner === "VPN" ? copy("network.dns.detail.vpn") : copy(dns.public_scope === "system" && state === "SecureProvider" ? "network.dns.detail.split" : "network.dns.detail.measured"));
  const facts = state !== "SecureProvider" ? "" : `<p>${esc(copy("network.dns.facts", {transport, validation:dns.validation || copy("network.dns.unknown"), provider:choices.find(([id]) => id === dns.provider)?.[1] || copy("network.dns.unknown")}))}</p>`;
  const configured = ["Automatic", "Privacy", "NetworkDefault"].includes(mode);
  const readOnly = !configured || dns.runtime_mutation !== "ENABLED";
  const preferred = dns.configured_provider || dns.provider_order?.[0];
  const editable = !readOnly && choices.some(([id]) => id === preferred);
  const providerControl = editable ? `<label for="secure-dns-provider">${esc(copy("network.dns.preferred"))}</label><select id="secure-dns-provider" data-secure-dns-provider>${choices.map(([id,label]) => `<option value="${id}"${preferred === id ? " selected" : ""}>${label}</option>`).join("")}</select>` : "";
  const warning = dns.continuity === "DEGRADED" ? `<p role="status">${esc(copy("network.dns.continuity"))}</p>` : "";
  return `<section class="secure-dns-panel tone-${toneName}"><div><div class="eyebrow">${esc(copy("network.dns.eyebrow"))}</div><h3>${esc(copy(stateKey))}</h3><p>${esc(detail)}</p><div class="secure-dns-facts"><span><b>${esc(copy("network.dns.configuredMode"))}</b> ${esc(copy({Automatic:"network.dns.mode.automatic", Privacy:"network.dns.mode.privacy", NetworkDefault:"network.dns.mode.networkDefault"}[mode] || "network.dns.unknown"))}</span><span><b>${esc(copy("network.dns.failoverChain"))}</b> ${esc(chain || copy("network.dns.unknown"))}</span></div>${technicalDisclosure(copy("network.dns.resolverDetails"), "", facts)}</div><div class="secure-dns-controls"><label for="secure-dns-mode">${esc(copy("network.dns.modeLabel"))}</label><select id="secure-dns-mode" data-secure-dns-mode${readOnly ? ' disabled aria-disabled="true"' : ""}>${configured ? "" : `<option selected disabled>${esc(copy("network.dns.unknown"))}</option>`}${options}</select>${providerControl}${warning}<button class="text-button" data-secure-dns-retry${readOnly ? ' disabled aria-disabled="true"' : ""}>${esc(copy("network.dns.retry"))} ${icon("refresh")}</button><small>${esc(readOnly ? copy("network.dns.readOnly") : copy("network.dns.verifyAfterChange"))}</small></div></section>`;
}

function networkEvidenceDeadline(route, data, now = Date.now()) {
  if (route === "network") {
    const generated = Date.parse(data?.generated_at);
    const expires = Date.parse(data?.fresh_until);
    return generated <= now && expires > now ? Math.min(expires, generated + 30000) : NaN;
  }
  if (route === "threats" && data?.enabled === true && ["READY", "EMPTY"].includes(data.state)) {
    const updated = Date.parse(data.last_successful_update);
    if (updated <= now) return updated + 86400000;
  }
  return NaN;
}
function networkProtectionMarkup(data) {
  const checked = localizedTime(data.generated_at);
  if (!(networkEvidenceDeadline("network", data) > Date.now())) {
    return pageHeader(copy("network.protection.eyebrow"), copy("network.protection"), "",
      actionButton(copy("ui.refresh"), copy("network.protection.refresh"), "secondary", "data-refresh", "refresh"))
      + emptyState(copy("network.protection.unavailable"), copy("network.protection.expired", {time:checked}), "network");
  }
  const opensnitch = data.opensnitch || {};
  const linkState = String(opensnitch.state || "UNAVAILABLE").toUpperCase();
  const healthState = String(opensnitch.health?.state || "UNKNOWN").toUpperCase();
  const policy = data.policy || {};
  const policyState = ["LOADED", "DEGRADED", "STALE"].includes(policy.state) ? policy.state : "UNAVAILABLE";
  const defaultAction = ["allow", "deny", "reject"].includes(policy.default_action) ? policy.default_action : "unknown";
  const policyKnown = policy.ok === true && defaultAction !== "unknown" && Number.isSafeInteger(policy.custom_rules) && policy.custom_rules >= 0;
  const policyConfirmed = policyKnown && policyState === "LOADED" && policy.recovery_degraded === false;
  const policyDetail = policyKnown
    ? copy("network.policy.summary", {action:copy("network.policy." + defaultAction), count:policy.custom_rules})
    : copy("network.policy.unavailable");
  const policyStatus = statusRow({label:copy("network.policy.label"), value:copy("network.policy." + policyState.toLowerCase()),
    tone:policyConfirmed ? "positive" : "review",
    detail:policyDetail + (policy.recovery_degraded ? " · " + copy("network.policy.recovery") : "")}, true);
  const healthFreshness = String(opensnitch.health?.freshness || "UNKNOWN").toUpperCase();
  const firewalld = data.firewalld || {};
  const dns = data.secure_dns || {};
  const applications = Array.isArray(data.applications) ? data.applications : [];
  // GREYWARD policy is rendered once, by the complete Rules manager. Keep
  // unsupported engine-owned rules in this read-only provider disclosure.
  const rules = (Array.isArray(data.rules) ? data.rules : []).filter(rule => rule.source !== "GREYWARD");
  const mutationAvailable = linkState === "OPERATING" && opensnitch.capabilities?.rule_mutation === "TYPED_POLICY";
  const firewallState = String(firewalld.state || "UNAVAILABLE").toUpperCase();
  const dnsState = String(dns.effective_policy || "UNAVAILABLE");
  const firewallZone = String(firewalld.zone || "").trim().toUpperCase();
  const firewallUnavailable = firewallState !== "AVAILABLE" ||
    !["PUBLIC","TRUSTED","HOME","WORK","DROP","BLOCK","EXTERNAL","DMZ"].includes(firewallZone);
  const dnsDegraded = !["SecureProvider", "VPNOwned"].includes(dnsState) || Boolean(dns.degradation_reason);
  const opensnitchDegraded = linkState === "DEGRADED" || healthState === "DEGRADED" || healthFreshness === "STALE";
  const serviceUnknown = !["OPERATING","DEGRADED"].includes(linkState)
    || !["IDLE","ACTIVE","DEGRADED"].includes(healthState)
    || !["FRESH","STALE"].includes(healthFreshness);
  const overallState = serviceUnknown || firewallUnavailable ? "UNAVAILABLE"
    : opensnitchDegraded || dnsDegraded || !policyConfirmed || opensnitch.health?.healthy !== true ? "NEEDS ATTENTION" : "PROTECTED";
  const connectionHeadline = overallState === "PROTECTED" ? copy("network.protection.protected") : overallState === "NEEDS ATTENTION" ? copy("network.protection.attention") : copy("network.protection.unavailable");
  const healthLabel = serviceUnknown ? copy("network.protection.visibility.unavailable")
    : opensnitchDegraded || opensnitch.health?.healthy !== true ? copy("network.protection.visibility.degraded")
    : copy(healthState === "IDLE" ? "network.protection.visibility.ready" : "network.protection.visibility.active");
  const statusMessage = serviceUnknown ? copy("network.protection.detail.unavailable")
    : firewallUnavailable ? copy("network.protection.firewallUnavailable")
    : opensnitchDegraded || opensnitch.health?.healthy !== true ? (opensnitch.health?.detail || opensnitch.detail || copy("network.protection.detail.degraded"))
    : !policyConfirmed ? copy("policy.review")
    : dnsDegraded ? copy("network.protection.detail.dnsDegraded", {reason: dns.degradation_reason || copy("network.dns.unknown")})
    : copy("network.protection.detail.active");
  const zone = String(firewalld.zone || "").trim().toLowerCase();
  const zoneControls = zone === "trusted"
    ? `<span class="network-zone-current">${esc(copy("network.protection.trustedActive"))}</span>${actionButton(copy("network.protection.restorePublic"), copy("network.protection.restorePublicDetail"), "secondary", 'data-zone="public"', "network")}`
    : zone === "public"
      ? `${actionButton(copy("network.protection.trust"), copy("network.protection.trustDetail"), "secondary", 'data-zone="trusted"', "lock")}<span class="network-zone-current">${esc(copy("network.protection.publicActive"))}</span>`
      : `${actionButton(copy("network.protection.trust"), copy("network.protection.trustDetail"), "secondary", 'data-zone="trusted"', "lock")}${actionButton(copy("network.protection.restorePublic"), copy("network.protection.restorePublicDetail"), "secondary", 'data-zone="public"', "network")}`;
  const controls = firewalld.interface && firewalld.connection && firewalld.profile_uuid && !firewallUnavailable
    ? `<div class="action-stack" data-zone-profile="${esc(firewalld.profile_uuid)}" data-zone-interface="${esc(firewalld.interface)}" data-expected-zone="${esc(zone)}"><strong><bdi>${esc(firewalld.connection)}</bdi> · ${esc(firewalld.interface)}</strong>${zoneControls}</div>`
    : emptyState(copy("network.protection.noConnection"), copy("network.protection.noConnectionCopy"), "network");
  const missingApps = !applications.length && (serviceUnknown || !Array.isArray(data.applications));
  const missingRules = !rules.length && (serviceUnknown || !Array.isArray(data.rules));
  const appRows = applications.length ? applications.map((item) => `<article class="network-app-row"><div class="network-app-title">${networkIdentityMark("application", [item.application, item.executable])}<div><strong>${esc(item.application || copy("network.protection.unknownApplication"))}</strong><small>${esc(item.executable || copy("network.protection.pathUnavailable"))}</small></div></div><div class="network-app-metrics"><span><b>${esc(item.allowed ?? 0)}</b> ${esc(copy("network.protection.allowed"))}</span><span><b>${esc(item.blocked ?? 0)}</b> ${esc(copy("network.protection.blocked"))}</span><span><b>${esc(item.unknown ?? 0)}</b> ${esc(copy("network.protection.unknown"))}</span></div><div class="network-app-destinations">${(item.destinations || []).slice(0, 4).map((destination) => `<span class="network-destination-chip">${networkDestinationIdentity(destination)}<span>${esc(destination)}</span></span>`).join("") || `<span>${esc(copy("network.protection.noDestination"))}</span>`}</div>${mutationAvailable && item.executable ? `<div class="network-app-actions"><button class="text-button" data-network-set data-application="${esc(item.executable)}" data-network-action="allow">${esc(copy("network.protection.alwaysAllow"))} ${icon("arrow")}</button><button class="text-button" data-network-set data-application="${esc(item.executable)}" data-network-action="deny">${esc(copy("network.protection.alwaysBlock"))} ${icon("arrow")}</button></div>` : ""}</article>`).join("") : emptyState(
    missingApps ? copy("network.protection.visibility.unavailable") : copy("network.protection.noActivity"),
    missingApps ? copy("network.protection.detail.unavailable") : copy("network.protection.noActivityCopy"),
    "applications",
  );
  const ruleRows = rules.length ? rules.map((rule) => `<article class="network-rule-row"><div><strong>${esc(rule.name || copy("network.protection.connectionRule"))}</strong><p class="network-rule-scope"><span class="network-activity-identity">${networkIdentityMark("application", rule.scope?.application)}<span>${esc(rule.scope?.application || copy("network.protection.allApplications"))}</span></span>${rule.scope?.destination ? ` \u00b7 <span class="network-activity-identity">${networkDestinationIdentity(rule.scope.destination.host || rule.scope.destination.ip || copy("network.protection.noDestination"))}<span>${esc(rule.scope.destination.host || rule.scope.destination.ip || copy("network.protection.noDestination"))}${rule.scope.destination.port ? `:${esc(rule.scope.destination.port)}` : ""}</span></span>` : ""}</p></div>${status(rule.action || "UNKNOWN", rule.action === "ALLOW" ? "allowed" : "review")}${rule.mutable ? `<button class="text-button" data-network-remove data-rule-id="${esc(rule.id)}" title="${esc(copy("network.protection.removeRuleDetail"))}">${esc(copy("network.protection.removeRule"))} ${icon("clean")}</button>` : `<span class="network-readonly">${esc(copy("network.protection.managedElsewhere"))}</span>`}</article>`).join("") : emptyState(copy(missingRules ? "network.protection.visibility.unavailable" : "network.protection.noRules"), copy(missingRules ? "network.protection.noRulesUnavailable" : "network.protection.noRulesCopy"), "shield");
  const capabilityDetails = `${statusRow({label:copy("network.protection.capability.installed"),value:opensnitch.capabilities?.installed ? "INSTALLED" : "UNAVAILABLE",tone:opensnitch.capabilities?.installed ? "positive" : "unavailable",detail:copy("network.protection.capability.installedDetail")}, true)}${statusRow({label:copy("network.protection.capability.activity"),value:opensnitch.capabilities?.activity && linkState === "OPERATING" ? "AVAILABLE" : "UNAVAILABLE",tone:opensnitch.capabilities?.activity && linkState === "OPERATING" ? "positive" : "unavailable",detail:copy("network.protection.capability.activityDetail")}, true)}${statusRow({label:copy("network.protection.capability.rules"),value:mutationAvailable ? "AVAILABLE" : "UNAVAILABLE",tone:mutationAvailable ? "positive" : "unavailable",detail:mutationAvailable ? copy("network.protection.capability.rulesAvailable") : copy("network.protection.capability.rulesUnavailable")}, true)}`;
  const actionStatus = data.probe_feedback || networkActionState.feedback || (opensnitch.capabilities?.interactive_prompts === "DEFERRED" ? copy("network.protection.interactiveDeferred") : statusMessage);
  return `${pageHeader(copy("network.protection.eyebrow"), copy("network.protection"), copy("network.protection.copy"), actionButton(copy("ui.refresh"), copy("network.protection.refresh"), "secondary", "data-refresh", "refresh") + actionButton(copy("network.protection.test"), copy("network.protection.testDetail"), "secondary", "data-network-probe", "network"))}<section class="network-protection-hero tone-${tone(overallState)}"><div><h2>${esc(connectionHeadline)}</h2><p>${esc(overallState === "PROTECTED" ? copy("network.protection.detail.protected") : overallState === "UNAVAILABLE" ? copy("design.network.unavailable") : copy("design.network.attention"))}</p><small>${esc(copy("network.protection.checked", {time:checked}))}</small></div></section>${policyStatus}<section class="network-protection-grid"><article class="network-capability-card"><div class="eyebrow">${esc(copy("network.protection.appControl"))}</div><h3>${esc(healthLabel)}</h3>${technicalDisclosure(copy("ui.technical"), "", `<p>${esc(statusMessage)}</p>`)}<button class="text-button" data-page="activity">${esc(copy("network.protection.viewActivity"))} ${icon("arrow")}</button></article><article class="network-capability-card"><div class="eyebrow">${esc(copy("network.protection.firewallControl"))}</div><h3>${esc(firewalld.zone || copy("network.protection.noZone"))}</h3><p>${esc(copy("network.protection.firewallBoundary"))}</p><div class="network-card-actions">${controls}</div></article></section>${secureDnsMarkup(dns)}<div class="network-action-status" id="network-action-status" role="status" aria-live="polite">${esc(actionStatus)}</div><section class="plain-section network-applications-section"><div class="section-heading"><div><div class="eyebrow">${esc(copy("network.protection.appControl"))}</div><h2>${esc(copy("network.protection.observedApplications"))}</h2></div><span class="section-meta">${esc(missingApps ? "—" : applications.length)}</span></div><div class="network-app-list">${appRows}</div></section><section class="plain-section"><button class="text-button" data-page="network-rules">${esc(copy("network.rules.title"))} ${icon("arrow")}</button></section>${technicalDisclosure(copy("network.protection.savedRules"), rules.length, `<div class="network-rule-list">${ruleRows}</div>`)}${technicalDisclosure(copy("network.protection.capability"), "", capabilityDetails)}`;
}
function threatEventMarkup(item, focused = false) {
  const destination = item.destination || {};
  const threat = item.threat || {};
  const eventId = String(item.event_id || "");
  const exception = item.executable && destination.ip && destination.port
    ? `<button class="text-button" data-threat-exception data-application="${esc(item.executable)}" data-threat-ip="${esc(destination.ip)}" data-threat-port="${esc(destination.port)}">${esc(copy("network.threats.allow"))} ${icon("arrow")}</button>`
    : "";
  return `<article class="network-threat-event${focused ? " is-focused" : ""}" data-threat-event="${esc(eventId)}"><div><strong>${esc(item.application || copy("network.protection.unknownApplication"))}</strong><p>${esc(destination.ip || copy("network.protection.noDestination"))}:${esc(destination.port || "")}</p><small>${esc(copy("network.threats.time"))} \u00b7 ${esc(localizedTime(item.occurred_at, copy("network.activity.unknownTime")))}</small>${threat.malware ? `<small>${esc(copy("network.threats.malware"))}: ${esc(threat.malware)}</small>` : ""}</div>${exception}</article>`;
}
function threatProtectionMarkup(data) {
  const threat = data || {};
  const reported = String(threat.state || "UNKNOWN").toUpperCase();
  const age = Date.now() - Date.parse(threat.last_successful_update);
  const count = Number.isSafeInteger(threat.indicator_count) && threat.indicator_count >= 0 ? threat.indicator_count : null;
  const valid = reported === "DISABLED" ? threat.enabled === false :
    threat.enabled === true && ["READY", "EMPTY", "STALE"].includes(reported);
  const state = !valid ? "UNAVAILABLE" : reported === "DISABLED" ? reported :
    !(age >= 0 && age < 86400000) || reported === "STALE" ? "STALE" :
    count === null || (reported === "EMPTY") !== (count === 0) ? "UNAVAILABLE" : reported;
  const unknown = state === "UNAVAILABLE";
  const missing = () => emptyState(copy("ui.unavailable"), copy("network.threats.unavailable"), "network");
  if (unknown && !threat.recent_blocked_connections?.length && !threat.exceptions?.length) {
    return pageHeader(copy("network.threats.eyebrow"), copy("network.threats"), copy("network.threats.copy"),
      actionButton(copy("ui.refresh"), copy("network.protection.refresh"), "secondary", "data-refresh", "refresh"))
      + emptyState(copy("network.threats.unavailable"), copy("feed.noReport"), "network");
  }
  const recent = Array.isArray(threat.recent_blocked_connections) ? threat.recent_blocked_connections : [];
  const exceptions = Array.isArray(threat.exceptions) ? threat.exceptions : [];
  const exceptionRows = !exceptions.length && (unknown || !Array.isArray(threat.exceptions)) ? missing() : exceptions.length ? exceptions.map((rule) => `<article class="network-rule-row"><div><strong>${esc(rule.name || copy("network.threats.exceptions"))}</strong><p>${esc(rule.scope?.application || copy("network.protection.unknownApplication"))} \u00b7 ${esc(rule.scope?.destination?.ip || "")}:${esc(rule.scope?.destination?.port || "")}</p><small>${esc(copy(rule.enabled && rule.expires_at * 1000 > Date.now() ? "network.threats.limited" : "network.threats.inactive"))}</small></div><button class="text-button" data-network-remove data-rule-id="${esc(rule.id)}">${esc(copy("network.threats.revoke"))} ${icon("clean")}</button></article>`).join("") : emptyState(copy("network.threats.noExceptions"), copy("network.threats.noExceptionsCopy"), "shield");
  const recentRows = !recent.length && (unknown || !Array.isArray(threat.recent_blocked_connections)) ? missing() : recent.length ? recent.map((item) => threatEventMarkup(item, String(item.event_id) === focusedThreatEventId)).join("") : emptyState(copy("network.threats.empty"), copy("network.threats.emptyCopy"), "network");
  const statusText = state === "DISABLED" ? copy("network.threats.disabled") : state === "STALE" ? copy("feed.stale") : state === "EMPTY" ? copy("feed.empty") : state === "READY" ? copy("feed.loaded") : copy("network.threats.unavailable");
  const refreshWarning = threat.last_error && ["READY", "EMPTY"].includes(state)
    ? '<p role="status">' + esc(copy("feed.retained")) + '</p>' : "";
  const toggle = unknown ? "" : actionButton(state === "DISABLED" ? copy("network.threats.enable") : copy("network.threats.disable"), copy("network.threats.action"), state === "DISABLED" ? "primary" : "secondary", `data-threat-toggle="${state === "DISABLED"}"`, state === "DISABLED" ? "shield" : "clean");
  return `${pageHeader(copy("network.threats.eyebrow"), copy("network.threats"), copy("network.threats.copy"), actionButton(copy("ui.refresh"), copy("network.protection.refresh"), "secondary", "data-refresh", "refresh"))}<section class="network-threat-hero tone-${tone(state)}"><div><div class="eyebrow">${esc(copy("network.threats.state"))}</div><h2>${esc(state === "EMPTY" ? copy("feed.noEntries") : state === "READY" ? copy("feed.ready") : stateLabel(state))}</h2><p>${esc(statusText)}</p>${refreshWarning}<div class="network-card-actions">${toggle}</div></div><div class="network-threat-facts"><span><b>${esc(copy("network.threats.provider"))}</b> Feodo</span><span><b>${esc(copy("network.threats.indicators"))}</b> ${esc(unknown ? copy("ui.unavailable") : count ?? copy("ui.unavailable"))}</span><span><b>${esc(copy("network.threats.lastUpdate"))}</b> ${esc(localizedTime(threat.last_successful_update, copy("ui.unavailable")))}</span></div></section><div class="network-action-status" id="network-action-status" role="status" aria-live="polite">${esc(networkActionState.feedback || (focusedThreatEventId ? copy("network.threats.focused") : ""))}</div><section class="plain-section"><div class="section-heading"><div><h2>${esc(copy("network.threats.recent"))}</h2></div><span class="section-meta">${esc((unknown && !recent.length) || !Array.isArray(threat.recent_blocked_connections) ? "—" : recent.length)}</span></div><div class="network-threat-list">${recentRows}</div></section><section class="plain-section"><div class="section-heading"><div><h2>${esc(copy("network.threats.exceptions"))}</h2></div><span class="section-meta">${esc((unknown && !exceptions.length) || !Array.isArray(threat.exceptions) ? "—" : exceptions.length)}</span></div><div class="network-rule-list">${exceptionRows}</div></section>`;
}
function networkActivityDestination(item) {
  const destination = item?.destination || {};
  const host = destination.host || destination.ip || copy("network.activity.unknownDestination");
  return {
    host,
    ip: destination.ip || "",
    port: Number(destination.port || 0),
    country_code: destination.country_code || "",
    country_confidence: destination.country_confidence || "NONE",
    country_converged: destination.country_converged !== false,
    country_source_count: Number(destination.country_source_count || 0),
    country_source: destination.country_source || "LOCAL",
    country_availability: destination.country_availability || "UNKNOWN",
    country_sources: Array.isArray(destination.country_sources) ? destination.country_sources : [],
  };
}
// Country markers are based only on backend metadata from local sources. A
// domain suffix is not evidence of endpoint location. The backend may retain
// its deterministic best match when local sources disagree.
function networkCountrySignal(destination) {
  const object = destination && typeof destination === "object" ? destination : {};
  const value = object.country_code;
  const candidate = String(value || "").toUpperCase();
  const code = /^[A-Z]{2}$/.test(candidate) && Object.hasOwn(globalThis.GREYWARD_COUNTRY_FLAGS || {}, candidate) ? candidate : "";
  const confidenceValue = String(object.country_confidence || "NONE").toUpperCase();
  const confidence = ["HIGH", "MEDIUM", "LOW", "VERY_LOW"].includes(confidenceValue) ? confidenceValue : code ? "MEDIUM" : "NONE";
  const source = String(object.country_source || (code ? "LOCAL" : "NONE")).toUpperCase();
  if (!code) return {code: "", label: copy("network.activity.country.unknown"), confidence, source, converged: false, flag: ""};
  let label = code;
  try {
    networkCountrySignal.names ??= new Intl.DisplayNames([i18n.locale || "en"], {type: "region"});
    label = networkCountrySignal.names.of(code) || code;
  } catch (_) { /* Older WebViews can still show the ISO code in the tooltip. */ }
  return {code, label, confidence, source, converged: object.country_converged !== false};
}
function networkCountryFlagSvg(code) {
  const catalog = globalThis.GREYWARD_COUNTRY_FLAGS || {};
  if (/^[A-Z]{2}$/.test(code) && Object.hasOwn(catalog, code)) {
    return `<img class="network-country-flag-art" data-country="${code}" src="./assets/country-flags/${catalog[code]}.svg" alt="" draggable="false">`;
  }
  return '<svg class="network-country-flag-art" data-country="UN" viewBox="0 0 30 20" aria-hidden="true"><rect width="30" height="20" rx="2" fill="#25333d"/><circle cx="15" cy="10" r="6" fill="none" stroke="#b7c6d0" stroke-width="1.2"/><path d="M9 10h12M15 4c2 2 3 4 3 6s-1 4-3 6c-2-2-3-4-3-6s1-4 3-6zM10.2 6.2c2 1 7 1 9.6 0M10.2 13.8c2-1 7-1 9.6 0" fill="none" stroke="#b7c6d0" stroke-width=".7"/></svg>';
}
function networkCountryFlag(destination) {
  const signal = networkCountrySignal(destination);
  let label = copy("network.activity.country.unknown");
  if (signal.code) {
    const confidence = copy(`network.activity.country.confidence.${signal.confidence.toLowerCase()}`);
    if (signal.source === "DOMAIN_SUFFIX") {
      label = copy("network.activity.country.domainHint", {country: signal.label}) + ` \u00b7 ${confidence}`;
    } else {
      const base = copy("network.activity.country.inferred", {country: signal.label});
      label = signal.converged || signal.confidence !== "LOW"
        ? `${base} \u00b7 ${confidence}`
        : copy("network.activity.country.conflict", {country: signal.label, confidence});
    }
  }
  const visual = signal.code ? networkCountryFlagSvg(signal.code) : networkCountryFlagSvg("UN");
  const sources = Array.isArray(destination?.country_sources) ? destination.country_sources : [];
  for (const item of sources.filter((item) => item?.available)) {
    label += ` \u00b7 ${copy(`network.activity.country.source.${item.source}`)}`;
    const age = Number(item.age_days);
    if (item.age_days != null && Number.isFinite(age) && age >= 0)
      label += ` \u00b7 ${copy("network.activity.country.fileAge", {days: Math.floor(age)})}`;
    if (item.freshness === "STALE") label += ` \u00b7 ${copy("network.activity.country.stale")}`;
  }
  return `<span class="network-country-flag${signal.code ? "" : " network-country-flag-unknown"}" role="img" aria-label="${esc(label)}" title="${esc(label)}">${visual}</span>`;
}
function networkDestinationIdentity(host) {
  const destination = host && typeof host === "object" ? host : {host};
  return `${networkIdentityMark("destination", destination.host)}${networkCountryFlag(destination)}`;
}
function isInboundNetworkEvent(item) {
  return item?.details?.direction === "INBOUND"
    || (!item?.details?.direction && (item?.source === "firewalld" || item?.source === "sshd"));
}
function networkActivityMeta(item) {
  const destination = networkActivityDestination(item);
  const protocol = String(item?.protocol || "").trim().toUpperCase();
  const meta = [];
  const direction = item.details?.direction || (isInboundNetworkEvent(item) ? "INBOUND" : "");
  const directionKey = {INBOUND: "incoming", OUTBOUND: "outgoing", FORWARDED: "forwarded", LOCAL: "local", UNKNOWN: "directionUnknown"}[direction];
  if (directionKey) meta.push(copy(`network.history.${directionKey}`));
  if (protocol) meta.push(protocol);
  if (destination.port) meta.push(copy("network.activity.portValue", {port: destination.port}));
  return meta.join(" \u00b7 ") || copy("network.activity.detailsUnavailable");
}
function networkActivityFiltersAreDefault() {
  const filters = networkActivityState.filters;
  return Object.entries(DEFAULT_NETWORK_ACTIVITY_FILTERS).every(([key, value]) => filters[key] === value);
}
function pruneNetworkExpansions() {
  const ids = new Set(networkActivityState.events.map(event => event.event_id));
  networkActivityState.expanded = new Set([...networkActivityState.expanded].filter(id => ids.has(id)));
}
function networkActivitySource() {
  return networkActivityState.mode === "history" ? networkActivityState.historyEvents : (networkActivityState.frozen?.events ?? networkActivityState.events);
}
async function readNetworkActivity(sinceSequence=0) {
  return invokeBounded("get_network_activity", {sinceSequence: sinceSequence, limit:256},12000).catch(()=>({state:"UNAVAILABLE",reset:true,session_id:null,events:[],summary:{}}));
}
function networkActivityProtocols() {
  const protocols = new Set(networkActivitySource().map((item) => String(item.protocol || "").toUpperCase()).filter(Boolean));
  if (networkActivityState.mode === "history") ["TCP", "UDP", "ICMP", "ICMPV6"].forEach(protocol => protocols.add(protocol));
  if (networkActivityState.filters.protocol !== "ALL") protocols.add(networkActivityState.filters.protocol);
  return [...protocols].sort();
}
function networkActivityStatusText() {
  if (networkActivityState.mode === "history") {
    if (networkActivityState.historyLoading) return copy("network.history.searching");
    if (networkActivityState.historyError) return networkActivityState.historyError;
    return copy("network.history.loaded", {count: networkActivityState.historyEvents.length});
  }
  const observation = networkObservation(networkActivityState);
  const status = networkActivityState.paused ? copy("network.activity.updatesPaused")
    : !observation.usable ? copy("network.activity.state.unavailable")
    : copy("network.activity.updating");
  return [
    status,
    networkActivityState.paused && (!observation.usable || observation.reported !== "OPERATING")
      ? copy(observation.usable && observation.reported === "DEGRADED" ? "network.activity.state.delayed" : "network.activity.state.unavailable") : "",
    networkActivityState.pending ? copy("network.activity.newEvents", {count: networkActivityState.pending}) : "",
    networkActivityState.liveBacklog ? copy("network.history.catchUp") : "",
    networkActivityState.liveGap ? copy("network.history.gap") : "",
  ].filter(Boolean).join(" · ");
}
function networkActivityProtocolOptionsMarkup(protocols) {
  return `<option value="ALL">${esc(copy("network.activity.protocol.all"))}</option>${protocols.map((protocol) => `<option value="${esc(protocol)}"${networkActivityState.filters.protocol === protocol ? " selected" : ""}>${esc(protocol)}</option>`).join("")}`;
}
function networkHistoryFiltersMarkup() {
  if (networkActivityState.mode !== "history") return "";
  const filters = networkActivityState.filters;
  const origins = [["", "anySource"], ["application", "applicationSource"], ["firewalld", "firewallSource"], ["sshd", "sshSource"], ["conntrack", "kernelSource"]];
  const origin = `<label><span>${esc(copy("network.history.source"))}</span><select data-activity-history-field="origin">${origins.map(([key,label]) =>
    `<option value="${key}"${filters.origin === key ? " selected" : ""}>${esc(copy(`network.history.${label}`))}</option>`).join("")}</select></label>`;
  const directions = [["", "anyDirection"], ["INBOUND","incoming"], ["OUTBOUND","outgoing"], ["FORWARDED","forwarded"], ["LOCAL","local"], ["UNKNOWN","directionUnknown"]];
  const direction = `<label><span>${esc(copy("network.history.direction"))}</span><select data-activity-history-field="direction">${directions.map(([key,label]) =>
    `<option value="${key}"${filters.direction === key ? " selected" : ""}>${esc(copy(`network.history.${label}`))}</option>`).join("")}</select></label>`;
  const input = (key, label, type = "text", attributes = "") =>
    `<label><span>${esc(copy(label))}</span><input data-activity-history-field="${key}" type="${type}" value="${esc(filters[key])}" ${attributes}></label>`;
  return `<details class="network-history-filters" data-activity-advanced${Object.entries(DEFAULT_NETWORK_ACTIVITY_FILTERS).slice(5).some(([key, value]) => filters[key] !== value) ? " open" : ""}><summary>${esc(copy("network.history.filters"))}</summary><div class="network-history-fields">
    ${input("start", "network.history.from", "datetime-local")}
    ${input("end", "network.history.to", "datetime-local")}
    ${origin}
    ${direction}
    ${input("application", "network.history.application", "text", 'maxlength="160"')}
    ${input("destination", "network.history.destination", "text", 'maxlength="240"')}
    ${input("pid", "network.history.pid", "text", 'inputmode="numeric" maxlength="10"')}
    ${input("rule", "network.history.rule", "text", 'maxlength="160"')}
    ${input("destinationIp", "network.history.exactIp", "text", 'maxlength="64"')}
    ${input("destinationHost", "network.history.exactHost", "text", 'maxlength="240"')}
    ${input("processKey", "network.history.processKey", "text", 'maxlength="160"')}
  </div><small>${esc(copy("network.history.retention"))}</small></details>`;
}
function networkForensicEvidence(item, destination) {
  const id = String(item.event_id || "");
  if (!id) return "";
  const field = (key, value) => value == null || value === "" ? "" :
    `<div><dt>${esc(copy(key))}</dt><dd>${esc(value)}</dd></div>`;
  const pivot = (key, value, label) => !value ? "" :
    `<button class="text-button" type="button" data-activity-pivot="${key}" data-pivot-value="${esc(value)}" data-pivot-time="${esc(item.occurred_at || "")}">${esc(copy(label))}</button>`;
  const processKey = item.process_key || item.details?.process_key;
  const inbound = isInboundNetworkEvent(item);
  const details = item.details || {};
  const stages = {INGRESS: "filterIngress", EGRESS: "filterEgress", FORWARD: "filterForward", LOCAL_EGRESS: "filterLocalEgress"};
  const phase = {SYN_SENT: "tcpHandshake", SYN_SENT2: "tcpHandshake", SYN_RECV: "tcpHandshake",
    ESTABLISHED: "tcpEstablished", FIN_WAIT: "tcpClosing", CLOSE_WAIT: "tcpClosing",
    TIME_WAIT: "tcpClosing", LAST_ACK: "tcpClosing", CLOSE: "tcpClosed"}[details.transport_state];
  const stage = stages[details.filter_stage];
  const ingressDetails = (inbound ? field("network.history.peerPort", details.peer_port) : "") +
    field("network.history.localIp", details.local_ip) + field("network.history.interface", details.interface) +
    field("network.history.flowFrom", details.origin_ip) + field("network.history.flowTo", details.target_ip) +
    field("network.history.filterStage", stage ? copy(`network.history.${stage}`) : null) +
    field("network.history.transportState", phase ? copy(`network.history.${phase}`) : details.transport_state) +
    field("network.history.peerResponse", typeof details.reply_seen === "boolean"
      ? copy(details.reply_seen ? "network.history.replySeen" : "network.history.replyNotSeen") : null) +
    field("network.history.trackingEnded", details.tracking_ended ? copy("network.history.trackingEndedCopy") : null) +
    field("network.history.transportTime", details.transport_observed_at ? localizedTime(details.transport_observed_at, "") : null) +
    field("network.history.evidenceSources", Array.isArray(details.evidence_sources) ? details.evidence_sources.join(", ") : null);
  return `<section class="network-forensic"><h4>${esc(copy("network.history.evidence"))}</h4>
    <dl>${field("network.history.eventId", id)}${field("network.history.recordedTime", item.occurred_at)}
    ${field("network.history.executable", item.executable)}${field("network.history.pid", item.pid || item.details?.pid)}
    ${field("network.history.processKey", processKey)}${field("network.history.session", item.session_id)}${ingressDetails}</dl>
    <div class="inline-actions">
      ${pivot("application", item.application, "network.history.pivotApp")}
      ${destination.ip ? pivot("destinationIp", destination.ip, "network.history.pivotEndpoint") : pivot("destinationHost", destination.host, "network.history.pivotDestination")}
      ${pivot("processKey", processKey, "network.history.pivotProcess")}
      ${networkActivityState.mode === "history" ? `<button class="text-button" type="button" data-activity-related="${esc(id)}">${esc(copy("network.history.related"))}</button>` : ""}
    </div><div data-activity-related-results role="status"></div></section>`;
}
function networkActivityToolbarMarkup() {
  const filters = networkActivityState.filters;
  const windowControl = networkActivityState.mode === "history" ? `<label><span class="sr-only">${esc(copy("network.activity.historyRange"))}</span><select data-activity-window><option value="30m"${filters.window === "30m" ? " selected" : ""}>${esc(copy("network.activity.range.thirtyMinutes"))}</option><option value="6h"${filters.window === "6h" ? " selected" : ""}>${esc(copy("network.activity.range.sixHours"))}</option><option value="24h"${filters.window === "24h" ? " selected" : ""}>${esc(copy("network.activity.range.twentyFourHours"))}</option><option value="7d"${filters.window === "7d" ? " selected" : ""}>${esc(copy("network.activity.range.sevenDays"))}</option><option value="custom"${filters.window === "custom" ? " selected" : ""}>${esc(copy("network.history.custom"))}</option></select></label>` : "";
  const mode = `<div class="activity-mode" role="group" aria-label="${esc(copy("network.activity.mode"))}"><button class="text-button ${networkActivityState.mode === "live" ? "active" : ""}" data-activity-mode="live" aria-pressed="${networkActivityState.mode === "live" ? "true" : "false"}">${esc(copy("network.activity.live"))}</button><button class="text-button ${networkActivityState.mode === "history" ? "active" : ""}" data-activity-mode="history" aria-pressed="${networkActivityState.mode === "history" ? "true" : "false"}">${esc(copy("network.activity.history"))}</button></div>`;
  return `<div class="network-activity-toolbar" data-activity-toolbar data-activity-mode-state="${esc(networkActivityState.mode)}">${mode}<label class="network-activity-search"><span class="sr-only">${esc(copy("network.activity.search"))}</span><input type="search" data-activity-search placeholder="${esc(copy("network.activity.searchPlaceholder"))}" value="${esc(filters.search)}"></label><label><span class="sr-only">${esc(copy("network.activity.decision"))}</span><select data-activity-decision><option value="ALL">${esc(copy("network.activity.decision.all"))}</option><option value="ALLOWED"${filters.decision === "ALLOWED" ? " selected" : ""}>${esc(copy("network.activity.decision.allowed"))}</option><option value="BLOCKED"${filters.decision === "BLOCKED" ? " selected" : ""}>${esc(copy("network.activity.decision.blocked"))}</option><option value="UNKNOWN"${filters.decision === "UNKNOWN" ? " selected" : ""}>${esc(copy("network.activity.decision.unknown"))}</option></select></label><label><span class="sr-only">${esc(copy("network.activity.protocol"))}</span><select data-activity-protocol>${networkActivityProtocolOptionsMarkup(networkActivityProtocols())}</select></label><label><span class="sr-only">${esc(copy("network.activity.detail.port"))}</span><input inputmode="numeric" data-activity-port placeholder="${esc(copy("network.activity.detail.port"))}" value="${esc(filters.port)}"></label>${windowControl}<button class="text-button" type="button" data-activity-clear${networkActivityFiltersAreDefault() ? " disabled" : ""}>${esc(copy("network.activity.clearFilters"))}</button><span class="network-activity-toolbar-status" data-activity-status role="status" aria-live="polite" aria-atomic="true">${esc(networkActivityStatusText())}</span>${networkHistoryFiltersMarkup()}${networkActivityState.mode === "history" ? `<small class="network-activity-window-note" style="grid-column:1/-1">${esc(copy("network.history.sourcesCopy"))}</small>` : ""}</div>`;
}
function syncNetworkActivityControls() {
  if (currentPage !== "activity") return;
  const pauseButton = app.querySelector("[data-activity-pause]");
  if (pauseButton) {
    const label = copy(networkActivityState.paused ? "network.activity.resume" : "network.activity.pause");
    const iconSlot = pauseButton.querySelector(".action-icon");
    const labelSlot = pauseButton.querySelector(".action-label");
    if (iconSlot) iconSlot.innerHTML = icon(networkActivityState.paused ? "play" : "pause");
    if (labelSlot) labelSlot.textContent = label;
    pauseButton.title = copy("network.activity.pauseDetail");
    pauseButton.setAttribute("aria-pressed", String(networkActivityState.paused));
  }
  const toolbar = app.querySelector("[data-activity-toolbar]");
  if (!toolbar) return;
  if (toolbar.dataset.activityModeState !== networkActivityState.mode) {
    toolbar.outerHTML = networkActivityToolbarMarkup();
    bindNetworkActivityContent();
    return;
  }
  const filters = networkActivityState.filters;
  const search = toolbar.querySelector("[data-activity-search]");
  const decision = toolbar.querySelector("[data-activity-decision]");
  const protocol = toolbar.querySelector("[data-activity-protocol]");
  const port = toolbar.querySelector("[data-activity-port]");
  const windowControl = toolbar.querySelector("[data-activity-window]");
  if (search && search.value !== filters.search) search.value = filters.search;
  if (decision && decision.value !== filters.decision) decision.value = filters.decision;
  if (protocol) {
    const options = networkActivityProtocolOptionsMarkup(networkActivityProtocols());
    if (networkActivityState.renderedProtocolOptions !== options) {
      protocol.innerHTML = options;
      networkActivityState.renderedProtocolOptions = options;
    }
    if (protocol.value !== filters.protocol) protocol.value = filters.protocol;
  }
  if (port && port.value !== filters.port) port.value = filters.port;
  if (windowControl && windowControl.value !== filters.window) windowControl.value = filters.window;
  toolbar.querySelectorAll("[data-activity-history-field]").forEach(input => {
    const value = filters[input.dataset.activityHistoryField] || "";
    if (input.value !== value) input.value = value;
  });
  toolbar.querySelectorAll("[data-activity-mode]").forEach((button) => {
    const active = button.dataset.activityMode === networkActivityState.mode;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  const clear = toolbar.querySelector("[data-activity-clear]");
  if (clear) clear.disabled = networkActivityFiltersAreDefault();
  const statusElement = toolbar.querySelector("[data-activity-status]");
  if (statusElement) statusElement.textContent = networkActivityStatusText();
}
function networkActivityMatches(item) {
  if(item.observed_attempt && !behavioral.focus()) {
    const seconds=networkActivityState.mode!=="history"?1800:({"30m":1800,"6h":21600,"24h":86400,"7d":604800}[networkActivityState.filters.window]||1800);
    const anchor = networkActivityState.mode === "live" && networkActivityState.frozen?.receivedAt;
    if(Date.parse(item.occurred_at)<(anchor || Date.now())-seconds*1000)return false;
  }
  // Persisted History rows already match the server query. Applying a
  // second textual search would hide fields only present in saved evidence.
  if (networkActivityState.mode === "history" && !item.observed_attempt) return true;
  const destination = networkActivityDestination(item);
  const search = networkActivityState.filters.search.trim().toLowerCase();
  const haystack = [item.application, item.executable, destination.host, destination.ip, item.protocol, item.rule_name, item.source].join(" ").toLowerCase();
  if (search && !haystack.includes(search)) return false;
  if (networkActivityState.filters.decision !== "ALL" && item.decision !== networkActivityState.filters.decision) return false;
  if (networkActivityState.filters.protocol !== "ALL" && String(item.protocol || "").toUpperCase() !== networkActivityState.filters.protocol) return false;
  if (networkActivityState.filters.port && String(destination.port) !== networkActivityState.filters.port) return false;
  return true;
}
function activityDecisionClass(value) {
  return String(value || "UNKNOWN").toLowerCase();
}
function networkActivityDecisionLabel(value) {
  const labels = {ALLOWED: "network.activity.decision.allowed", BLOCKED: "network.activity.decision.blocked", UNKNOWN: "network.activity.decision.unknown"};
  return copy(labels[String(value || "UNKNOWN").toUpperCase()] || "network.activity.decision.unknown");
}
function networkActivityRowMarkup(item) {
  const eventId = String(item.event_id || `event-${item.sequence || "unknown"}`);
  const expanded = networkActivityState.expanded.has(eventId) || Boolean(behavioral.focus() && item.behavioral?.incident_id===behavioral.focus());
  const destination = networkActivityDestination(item);
  const decision = String(item.decision || "UNKNOWN").toUpperCase();
  const kernelVerdict = item.source === "conntrack" && decision === "ALLOWED";
  const localEgress = kernelVerdict && item.details?.filter_stage === "LOCAL_EGRESS";
  const decisionLabel = localEgress ? copy("network.history.localEgressPassed") :
    item.source === "conntrack" && decision === "UNKNOWN" && item.details?.snapshot
      ? copy("network.history.tableEntry") : networkActivityDecisionLabel(decision);
  const decisionInfo = kernelVerdict
    ? copy(localEgress ? "network.history.localEgressHint" : "network.history.kernelAllowedHint") : "";
  const inbound = isInboundNetworkEvent(item);
  const unscored = ["conntrack", "sshd", "firewalld"].includes(item.source);
  const mutationAvailable = !inbound && !unscored && !item.observed_attempt && !networkActivityState.paused && networkActivityState.mutationAvailable && Boolean(item.executable);
  const dnsBypass = mutationAvailable && [53, 853].includes(Number(destination.port));
  const actions = mutationAvailable && (destination.host || destination.ip) ? `<div class="network-activity-actions"><button class="text-button" data-network-set data-application="${esc(item.executable)}" data-network-host="${esc(destination.host || "")}" data-network-ip="${esc(destination.ip || "")}" data-network-port="${esc(destination.port || "")}" data-network-protocol="${esc(item.protocol || "")}" data-network-action="allow">${esc(copy("network.protection.alwaysAllow"))} ${icon("arrow")}</button>${dnsBypass ? `<button class="text-button" data-network-set data-network-dns-bypass="true" data-application="${esc(item.executable)}" data-network-port="${esc(destination.port || "")}" data-network-protocol="${esc(item.protocol || "")}" data-network-action="allow">${esc(copy("network.protection.allowDnsBypass"))} ${icon("arrow")}</button>` : ""}<button class="text-button" data-network-set data-application="${esc(item.executable)}" data-network-host="${esc(destination.host || "")}" data-network-ip="${esc(destination.ip || "")}" data-network-port="${esc(destination.port || "")}" data-network-protocol="${esc(item.protocol || "")}" data-network-action="deny">${esc(copy("network.protection.alwaysBlock"))} ${icon("arrow")}</button></div>` : "";
  const occurredAt = localizedTime(item.occurred_at, copy("network.activity.unknownTime"));
  const destinationDetail = `<span class="network-activity-destination-detail">${networkCountryFlag(destination)}<span>${esc(destination.host)}${destination.ip && destination.host !== destination.ip ? ` \u00b7 ${esc(destination.ip)}` : ""}</span></span>`;
  const details = `<div class="network-activity-details"${expanded ? "" : " hidden"}><div><span>${esc(copy(inbound ? "network.history.peer" : "network.activity.detail.destination"))}</span><strong>${destinationDetail}</strong></div><div><span>${esc(copy("network.activity.detail.protocol"))}</span><strong>${esc(String(item.protocol || copy("network.activity.unknown")).toUpperCase())}</strong></div><div><span>${esc(copy("network.activity.detail.port"))}</span><strong>${esc(destination.port || copy("network.activity.unknown"))}</strong></div><div><span>${esc(copy("network.activity.detail.rule"))}</span><strong>${esc(item.rule_name || item.details?.rule_name || item.rule_id || copy("network.activity.noMatchedRule"))}</strong></div><div><span>${esc(copy("network.activity.detail.source"))}</span><strong>${esc(item.source || copy("network.activity.unknown"))}</strong></div><div><span>${esc(copy("network.activity.detail.observed"))}</span><strong>${esc(occurredAt)}</strong></div>${networkForensicEvidence(item, destination)}${item.behavioral && !unscored ? behavioral.inspection(item.behavioral,item.behavioral_case) : ""}${actions}</div>`;
  return `<article class="network-activity-row${expanded ? " is-expanded" : ""}" data-activity-event="${esc(eventId)}"><button class="network-activity-row-main" type="button" data-activity-toggle="${esc(eventId)}" aria-expanded="${expanded ? "true" : "false"}"><span class="network-activity-identity network-activity-application">${networkIdentityMark("application", [item.application, item.executable])}<strong>${esc(item.application || copy(item.source === "conntrack" ? "network.history.kernelFlow" : "network.protection.unknownApplication"))}</strong></span><span class="network-activity-identity network-activity-destination">${networkDestinationIdentity(destination)}<strong>${esc(destination.host)}</strong></span><span class="network-decision ${activityDecisionClass(decision)}"${decisionInfo ? ` title="${esc(decisionInfo)}"` : ""}>${esc(decisionLabel)}</span>${unscored ? `<span title="${esc(copy("network.history.inboundUnscored"))}">—</span>` : behavioral.networkBadge(item.behavioral)}<span class="network-activity-meta">${esc(networkActivityMeta(item))}</span><time>${esc(occurredAt)}</time><span class="network-activity-expand" aria-hidden="true">${icon("chevron")}</span></button>${details}</article>`;
}
function networkActivityRowsMarkup() {
  const source = networkActivitySource();
  const events = source.filter(networkActivityMatches);
  events.sort((a,b)=>networkSeveritySort?(b.behavioral?.score??-1)-(a.behavioral?.score??-1):Date.parse(b.occurred_at||0)-Date.parse(a.occurred_at||0));
  if (networkActivityState.mode === "history" && !events.length && networkActivityState.historyLoading) return `<p class="network-activity-window-note">${esc(copy("network.history.searching"))}</p>`;
  if (networkActivityState.mode === "history" && networkActivityState.historyState !== "AVAILABLE" && !events.length) return emptyState(copy("network.activity.historyUnavailable"), networkActivityState.historyError || copy("network.activity.historyUnavailableCopy"), "activity");
  if (!events.length) {
    const history = networkActivityState.mode === "history";
    const view = networkActivityState.frozen || networkActivityState;
    if (!history && !source.length && !networkObservation(view).usable) {
      return emptyState(copy("network.activity.state.unavailable"), view.detail || copy("network.activity.detail.unavailable"), "activity");
    }
    if (source.length || (history && !networkActivityFiltersAreDefault())) {
      return emptyState(copy("network.activity.noMatch"), copy("network.activity.noMatchCopy"), "activity");
    }
    return emptyState(copy(history ? "network.activity.noHistory" : "network.activity.noRecent"), copy(history ? "network.activity.noHistoryCopy" : "network.activity.noRecentCopy"), "activity");
  }
  const visible = networkActivityState.mode === "history" ? events : events.slice(0, 120);
  const note = networkActivityState.mode === "live" && events.length > visible.length ? `<p class="network-activity-window-note">${esc(copy("network.activity.newestCount", {shown: visible.length, total: events.length}))}</p>` : "";
  const more = networkActivityState.mode === "history"
    ? `<div class="network-activity-more">${networkActivityState.historyPages.length > 1
      ? `<button class="text-button" type="button" data-activity-newer>${esc(copy("network.history.newer"))}</button>` : ""}
      ${networkActivityState.historyCursor
        ? actionButton(copy("network.history.older"), copy("network.activity.loadOlderDetail"), "secondary", "data-activity-load-more", "arrow") : ""}</div>`
    : "";
  return visible.map(networkActivityRowMarkup).join("") + note + more;
}
function networkActivitySummaryMarkup() {
  const view = networkActivityState.frozen || networkActivityState;
  const summary = view.summary || {};
  const paused = Boolean(networkActivityState.frozen);
  const {reported, measured, complete, usable} = networkObservation(view);
  const state = paused ? "PAUSED" : !usable ? "UNAVAILABLE" :
    !complete || networkActivityState.liveGap ? "DEGRADED" : reported;
  const headline = copy(paused ? "flow.paused" : state === "OPERATING" ? "network.activity.state.active"
    : state === "DEGRADED" ? "network.activity.state.delayed" : "network.activity.state.unavailable");
  const detail = paused ? copy("flow.frozen") : !usable ? copy("network.activity.detail.unavailable")
    : state === "DEGRADED" ? copy("flow.partial")
    : copy(view.unifiedSnapshot ? "network.history.unifiedActive" : "network.activity.detail.operating");
  const count = value => usable && measured(value) ? value : "—";
  const chart = usable && Array.isArray(summary.buckets) && summary.buckets.length ? globalThis.GREYWARD_ACTIVITY_CHART.preview(summary,copy,esc) : "";
  return `<section class="network-activity-summary"${networkActivityState.mode === "history" ? " hidden" : ""} data-state="${esc(state)}"><article class="network-activity-health"><div class="eyebrow">${esc(copy("network.activity.observation"))}</div><h2>${esc(headline)}</h2><p>${esc(detail)}</p>${status(headline, state === "OPERATING" ? "positive" : state === "DEGRADED" ? "review" : "unknown")}</article><article class="network-summary-card"><span>${esc(copy("network.activity.observed"))}</span><strong>${esc(count(summary.total))}</strong><small>${esc(copy("network.activity.lastThirtyMinutes"))}</small></article><article class="network-summary-card is-allowed"><span>${esc(copy("network.activity.decision.allowed"))}</span><strong>${esc(count(summary.allowed))}</strong><small>${esc(copy("network.activity.observedDecisions"))}</small></article><article class="network-summary-card${Number(summary.blocked) > 0 ? " is-blocked" : ""}"><span>${esc(copy("network.activity.decision.blocked"))}</span><strong>${esc(count(summary.blocked))}</strong><small>${esc(copy("network.activity.observedDecisions"))}</small></article>${chart}</section>`;
}
function networkObservation(view) {
  const summary = view.summary || {};
  const reported = String(view.state || "UNAVAILABLE").toUpperCase();
  const measured = n => Number.isSafeInteger(n) && n >= 0;
  const complete = [summary.total, summary.allowed, summary.blocked, summary.unknown].every(measured);
  const inconsistent = complete && summary.allowed + summary.blocked + summary.unknown !== summary.total;
  const usable = ["OPERATING","DEGRADED"].includes(reported) && !inconsistent;
  return {reported, measured, complete, usable};
}
function networkSeveritySortLabel() {
  return `${copy("network.activity.legend.risk")} ${networkSeveritySort ? "↓" : "↕"}`;
}
function networkActivityLegendMarkup() {
  return `<div class="network-activity-legend" aria-label="${esc(copy("network.activity.legend"))}">
  <span>${esc(copy("network.activity.legend.application"))}</span><span>${esc(copy("network.activity.legend.destination"))}</span>
  <span>${esc(copy("network.activity.legend.decision"))}</span><button class="network-intelligence-sort" type="button" data-network-severity-sort aria-pressed="${networkSeveritySort}" title="${esc(copy("network.activity.legend.sortRisk"))}">${esc(networkSeveritySortLabel())}</button>
  <span>${esc(copy("network.activity.legend.connection"))}</span><span>${esc(copy("network.activity.legend.time"))}</span><span></span></div>`;
}
function syncNetworkActivityData(payload, {trackPending = false} = {}) {
  if (!payload || typeof payload !== "object" || !Array.isArray(payload.events)) payload = {state:"UNAVAILABLE"};
  const sessionId = payload.session_id || null;
  const hadSession = Boolean(networkActivityState.sessionId);
  const sessionChanged = Boolean(networkActivityState.sessionId && sessionId && networkActivityState.sessionId !== sessionId);
  if (payload.state === "UNAVAILABLE" && !sessionId) {
    // Keep the current cursor and rows across a transient read failure.
    networkActivityState.state = "UNAVAILABLE";
    networkActivityState.detail = payload.detail || copy("network.activity.detail.unavailable");
    networkActivityState.mutationAvailable = false;
    return 0;
  }
  networkActivityState.liveBacklog = payload.has_more === true;
  // Unified reads replace the whole bounded window. A gap on an older
  // window must not survive a fresh, complete snapshot forever.
  networkActivityState.liveGap = payload.gap === true || sessionChanged ||
    (!payload.reset && networkActivityState.liveGap);
  const incoming = Array.isArray(payload.events) ? payload.events.filter((event) => event && event.event_id) : [];
  let addedCount = 0;
  if (!networkActivityState.sessionId || sessionChanged || payload.reset) {
    const previousIds = new Set(networkActivityState.events.map(event => event.event_id));
    addedCount = sessionChanged || !hadSession ? incoming.length : incoming.filter(event => !previousIds.has(event.event_id)).length;
    networkActivityState.events = incoming;
    if (sessionChanged && !networkActivityState.paused) networkActivityState.expanded.clear();
    if (trackPending && networkActivityState.paused) networkActivityState.pending += addedCount;
  } else {
    const events = new Map(networkActivityState.events.map((event) => [event.event_id, event]));
    incoming.forEach((event) => {
      if (!events.has(event.event_id)) addedCount += 1;
      events.set(event.event_id, event);
    });
    networkActivityState.events = [...events.values()].sort((left, right) => Number(right.sequence || 0) - Number(left.sequence || 0)).slice(0, 4096);
    if (trackPending && networkActivityState.paused) networkActivityState.pending += addedCount;
  }
  networkActivityState.sessionId = sessionId;
  networkActivityState.unifiedSnapshot = payload.unified_snapshot === true;
  networkActivityState.nextSequence = Number(payload.next_sequence ?? networkActivityState.nextSequence ?? 0);
  networkActivityState.summary = payload.summary || null;
  networkActivityState.receivedAt = Date.now();
  networkActivityState.state = payload.state || "UNAVAILABLE";
  networkActivityState.detail = payload.detail || copy("network.activity.detail.unavailable");
  networkActivityState.mutationAvailable = payload.state === "OPERATING" && payload.rule_mutation === "TYPED_POLICY";
  if (!networkActivityState.paused) pruneNetworkExpansions();
  return addedCount;
}
function renderNetworkActivityView({renderRows = true} = {}) {
  if (currentPage !== "activity") return;
  const active = document.activeElement;
  const list = app.querySelector("[data-network-activity-list]");
  const listMarkup = renderRows ? networkActivityRowsMarkup() : null;
  const focusedRow = list?.contains(active) ? active?.closest?.('[data-activity-event]') : null;
  const focusedId = focusedRow?.dataset.activityEvent;
  const focusIndex = focusedRow ? [...focusedRow.querySelectorAll('button,a')].indexOf(active) : -1;
  const editing = list?.contains(active) && active?.matches?.('input,textarea,select,[contenteditable="true"]');
  if (renderRows && list && !editing && listMarkup !== networkActivityState.renderedListMarkup) {
    const scrollPosition = readPageScrollPosition();
    list.innerHTML = listMarkup;
    networkActivityState.renderedListMarkup = listMarkup;
    applyPageScroll(scrollPosition);
    bindNetworkActivityContent();
    if (focusedId) {
      const row = [...list.querySelectorAll('[data-activity-event]')].find(element => element.dataset.activityEvent === focusedId);
      const controls = row ? [...row.querySelectorAll('button,a')] : [];
      (controls[focusIndex] || row?.querySelector('[data-activity-toggle]'))?.focus({preventScroll: true});
    }
  }
  const summary = app.querySelector(".network-activity-summary");
  const summaryMarkup = networkActivitySummaryMarkup();
  if (summary && summaryMarkup !== networkActivityState.renderedSummaryMarkup) {
    const chartFocused = active?.hasAttribute?.("data-activity-chart");
    summary.outerHTML = summaryMarkup;
    if (chartFocused) app.querySelector("[data-activity-chart]")?.focus({preventScroll:true});
    networkActivityState.renderedSummaryMarkup = summaryMarkup;
  }
  const observation=app.querySelector('[data-network-behavioral-status]');
  if(observation && !networkActivityState.paused) {observation.innerHTML="";behavioral.bind(app);}
  syncNetworkActivityControls();
}
async function refreshNetworkActivity() {
  if (networkActivityState.mode !== "live" || networkActivityState.requestBusy || currentPage !== "activity" || document.hidden) return;
  networkActivityState.requestBusy = true;
  const visit = requestSequence;
  const isCurrent = () => currentPage === "activity" && requestSequence === visit && networkActivityState.mode === "live" && !document.hidden;
  try {
    // Process evidence can arrive after its connection record. Refresh the
    // bounded current window periodically even when no new sequence exists.
    let result = await readNetworkActivity(networkActivityState.nextSequence);
    if (!isCurrent()) return;
    if (networkActivityState.sessionId && result.session_id
        && networkActivityState.sessionId !== result.session_id && !result.reset) {
      result = await readNetworkActivity(0);
      if (!isCurrent()) return;
    }
    syncNetworkActivityData(result, {trackPending: true});
    const snapshotDue = !networkActivityState.assessmentRefreshAt || Date.now() - networkActivityState.assessmentRefreshAt >= 15000;
    if (!result.has_more && result.session_id && snapshotDue) {
      networkActivityState.assessmentRefreshAt = Date.now();
      const snapshot = result.reset ? result : await readNetworkActivity(0);
      if (!isCurrent()) return;
      if (snapshot.session_id === networkActivityState.sessionId) {
        const assessed = new Map((snapshot.events || []).map(item => [item.event_id, item.behavioral]));
        networkActivityState.events = networkActivityState.events.map(item =>
          assessed.has(item.event_id) ? {...item, behavioral: assessed.get(item.event_id)} : item);
      }
    }
    renderNetworkActivityView({renderRows: !networkActivityState.paused});
  } catch (error) {
    if (!isCurrent()) return;
    networkActivityState.state = "UNAVAILABLE";
    networkActivityState.detail = actionError(error, copy("network.activity.refreshAction"));
    networkActivityState.mutationAvailable = false;
    renderNetworkActivityView({renderRows: !networkActivityState.paused});
  } finally {
    networkActivityState.requestBusy = false;
  }
}
function startNetworkActivityPolling() {
  if (currentPage !== "activity") return;
  if (updatePoll) { window.clearInterval(updatePoll); updatePoll = null; }
  if (networkActivityState.mode !== "live") return;
  // Initial route load, Live and visibility resume each own their first read.
  networkActivityState.assessmentRefreshAt = 0;
  updatePoll = window.setInterval(refreshNetworkActivity, 2000);
}
function buildNetworkHistoryQuery(filters, now) {
  const iso = value => new Date(Math.floor(value / 1000) * 1000).toISOString().replace(".000Z", "Z");
  const seconds = {"30m": 1800, "6h": 21600, "24h": 86400, "7d": 604800}[filters.window] || 1800;
  const to = filters.window === "custom" && filters.end ? Date.parse(filters.end) : now;
  const from = filters.window === "custom" && filters.start ? Date.parse(filters.start) : to - seconds * 1000;
  if (!Number.isFinite(from) || !Number.isFinite(to) || from > to) throw new Error(copy("network.history.dateError"));
  if (filters.port && (+filters.port < 1 || +filters.port > 65535)) throw new Error(copy("network.history.portError"));
  if (filters.pid && (+filters.pid < 1 || +filters.pid > 2147483647)) throw new Error(copy("network.history.pidError"));
  return {
    from: iso(from), to: iso(to), limit: NETWORK_HISTORY_PAGE_SIZE,
    decision: filters.decision === "ALL" ? undefined : filters.decision,
    protocol: filters.protocol === "ALL" ? undefined : filters.protocol,
    port: filters.port || undefined, search: filters.search.trim() || undefined,
    application: filters.application.trim() || undefined,
    destination: filters.destination.trim() || undefined,
    pid: filters.pid || undefined, rule_name: filters.rule.trim() || undefined,
    destination_ip: filters.destinationIp.trim() || undefined,
    destination_host: filters.destinationHost.trim() || undefined,
    process_key: filters.processKey.trim() || undefined,
    network_origin: filters.origin || undefined,
    direction: filters.direction || undefined,
  };
}
async function loadNetworkHistory(expectedSequence = null, direction = "") {
  if (direction && (historyQueryTimer || networkActivityState.historyLoading || !networkActivityState.historyQuery)) return;
  if (expectedSequence !== null && expectedSequence !== historyQuerySequence) return;
  const querySequence = ++historyQuerySequence;
  const isCurrent = () => querySequence === historyQuerySequence && currentPage === "activity" && networkActivityState.mode === "history";
  networkActivityState.historyLoading = true;
  networkActivityState.historyError = "";
  if (!direction) {
    networkActivityState.historyCursor = null;
    networkActivityState.historyEvents = [];
    networkActivityState.historyPages = [null];
    networkActivityState.historyQuery = null;
  }
  renderNetworkActivityView();
  try {
    const pages = networkActivityState.historyPages;
    const cursor = direction === "older" ? networkActivityState.historyCursor :
      direction === "newer" ? pages.at(-2) : null;
    if ((direction === "older" && !cursor) || (direction === "newer" && pages.length < 2)) return;
    const query = direction ? networkActivityState.historyQuery : buildNetworkHistoryQuery(networkActivityState.filters, Date.now());
    const result = await invokeBounded("get_network_history", {filters: {...query, cursor: cursor || undefined}}, 12000);
    if (!isCurrent()) return;
    if (result?.source_state?.state !== "AVAILABLE" || !Array.isArray(result.events)) {
      throw new Error(copy("network.activity.historyUnavailableCopy"));
    }
    if (direction === "older") pages.push(cursor);
    else if (direction === "newer") pages.pop();
    networkActivityState.historyQuery = query;
    networkActivityState.historyEvents = result.events;
    networkActivityState.historyCursor = result?.next_cursor || null;
    networkActivityState.historyState = "AVAILABLE";
    networkActivityState.expanded.clear();
  } catch (error) {
    if (isCurrent()) {
      networkActivityState.historyError = error.message || copy("network.activity.historyUnavailableCopy");
      if (!direction) networkActivityState.historyState = "UNAVAILABLE";
    }
  } finally {
    if (isCurrent()) {
      networkActivityState.historyLoading = false;
      renderNetworkActivityView();
      if (direction && !networkActivityState.historyError) {
        app.querySelector("[data-activity-toggle]")?.focus({preventScroll: false});
      }
    }
  }
}
function scheduleNetworkHistoryLoad() {
  if (historyQueryTimer) window.clearTimeout(historyQueryTimer);
  const querySequence = ++historyQuerySequence;
  historyQueryTimer = window.setTimeout(() => {
    historyQueryTimer = null;
    loadNetworkHistory(querySequence);
  }, HISTORY_QUERY_DEBOUNCE_MS);
}
function pivotNetworkHistory(button) {
  const key = button.dataset.activityPivot;
  if (!["application", "destinationIp", "destinationHost", "processKey"].includes(key)) return;
  const timestamp = Date.parse(button.dataset.pivotTime);
  if (!Number.isFinite(timestamp)) return;
  const localTime = value => new Date(value - new Date(value).getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  networkActivityState.filters = {
    ...networkActivityDefaultFilters(), window: "custom",
    start: localTime(timestamp - 300000), end: localTime(timestamp + 360000),
    [key]: button.dataset.pivotValue,
  };
  networkActivityState.mode = "history";
  behavioral.focus("");
  cancelNetworkHistoryLoad();
  startNetworkActivityPolling();
  void loadNetworkHistory();
  const advanced = app.querySelector("[data-activity-advanced]");
  if (advanced) advanced.open = true;
}
async function showRelatedNetworkEvidence(button) {
  const id = button.dataset.activityRelated;
  const box = button.closest(".network-forensic")?.querySelector("[data-activity-related-results]");
  if (!box || !id) return;
  button.disabled = true;
  box.textContent = copy("network.history.searching");
  try {
    const data = await invokeBounded("get_related_telemetry", {eventId: id, options: {limit: 12}}, 12000);
    if (!box.isConnected) return;
    if (data?.source_state?.state !== "AVAILABLE") throw new Error(copy("network.activity.historyUnavailableCopy"));
    const seed = data.events.find(event => event.event_id === id);
    const related = data.events.filter(event => event.event_id !== id);
    box.innerHTML = related.length ? `<ul>${related.map(event => {
      const relation = seed?.relations?.find(value => value.event_id === event.event_id);
      return `<li><strong>${esc(event.event_type || event.category)} · ${esc(event.event_id)}</strong>
        <span>${esc(event.occurred_at)} · ${esc(event.source || "")}</span>
        <span>${esc([relation?.relation, relation?.confidence, relation?.basis].filter(Boolean).join(" · "))}</span></li>`;
    }).join("")}</ul>` : esc(copy("network.history.noRelated"));
  } catch (error) {
    if (box.isConnected) box.textContent = error.message || copy("network.activity.historyUnavailableCopy");
  } finally {
    button.disabled = false;
  }
}
function cancelNetworkHistoryLoad() {
  if (historyQueryTimer) window.clearTimeout(historyQueryTimer);
  historyQueryTimer = null;
  historyQuerySequence += 1;
  networkActivityState.historyLoading = false;
}
function bindNetworkActivityContent() {
  behavioral.bind(app);
  const severitySort = app.querySelector('[data-network-severity-sort]');
  if (severitySort) severitySort.onclick = () => {
    networkSeveritySort = !networkSeveritySort;
    severitySort.textContent = networkSeveritySortLabel();
    severitySort.setAttribute("aria-pressed", String(networkSeveritySort));
    renderNetworkActivityView();
  };
  const bindOnce = (element, event, handler) => {
    if (!element || element.dataset.activityBound === "true") return;
    element.dataset.activityBound = "true";
    element.addEventListener(event, handler);
  };
  bindOnce(app.querySelector("[data-activity-search]"), "input", (event) => { networkActivityState.filters.search = event.currentTarget.value; if (networkActivityState.mode === "history") scheduleNetworkHistoryLoad(); else renderNetworkActivityView(); });
  bindOnce(app.querySelector("[data-activity-decision]"), "change", (event) => { networkActivityState.filters.decision = event.currentTarget.value; if (networkActivityState.mode === "history") loadNetworkHistory(); else renderNetworkActivityView(); });
  bindOnce(app.querySelector("[data-activity-protocol]"), "change", (event) => { networkActivityState.filters.protocol = event.currentTarget.value; if (networkActivityState.mode === "history") loadNetworkHistory(); else renderNetworkActivityView(); });
  bindOnce(app.querySelector("[data-activity-port]"), "input", (event) => { networkActivityState.filters.port = event.currentTarget.value.replace(/[^0-9]/g, ""); event.currentTarget.value = networkActivityState.filters.port; if (networkActivityState.mode === "history") scheduleNetworkHistoryLoad(); else renderNetworkActivityView(); });
  bindOnce(app.querySelector("[data-activity-window]"), "change", (event) => {
    networkActivityState.filters.window = event.currentTarget.value;
    const advanced = app.querySelector("[data-activity-advanced]");
    if (advanced && event.currentTarget.value === "custom") advanced.open = true;
    loadNetworkHistory();
  });
  app.querySelectorAll("[data-activity-history-field]").forEach(input => bindOnce(input, "change", () => {
    const key = input.dataset.activityHistoryField;
    if (key === "pid") input.value = input.value.replace(/[^0-9]/g, "");
    networkActivityState.filters[key] = input.value;
    if (["start", "end"].includes(key)) networkActivityState.filters.window = "custom";
    loadNetworkHistory();
  }));
  bindOnce(app.querySelector("[data-activity-clear]"), "click", () => { networkActivityState.filters = networkActivityDefaultFilters(); if (networkActivityState.mode === "history") loadNetworkHistory(); else renderNetworkActivityView(); });
  app.querySelectorAll("[data-activity-mode]").forEach((button) => bindOnce(button, "click", async (event) => { networkActivityState.mode = event.currentTarget.dataset.activityMode; startNetworkActivityPolling(); if (networkActivityState.mode === "history") await loadNetworkHistory(); else { cancelNetworkHistoryLoad(); renderNetworkActivityView(); void refreshNetworkActivity(); } }));
  bindOnce(app.querySelector("[data-activity-load-more]"), "click", () => loadNetworkHistory(historyQuerySequence, "older"));
  bindOnce(app.querySelector("[data-activity-newer]"), "click", () => loadNetworkHistory(historyQuerySequence, "newer"));
  app.querySelectorAll("[data-activity-pivot]").forEach(button => bindOnce(button, "click", () => pivotNetworkHistory(button)));
  app.querySelectorAll("[data-activity-related]").forEach(button => bindOnce(button, "click", () => showRelatedNetworkEvidence(button)));
  bindOnce(app.querySelector("[data-activity-pause]"), "click", () => { networkActivityState.paused = !networkActivityState.paused;
    if (networkActivityState.paused) {
      const {events, summary, state, detail, unifiedSnapshot} = networkActivityState;
      networkActivityState.frozen = {events: events.slice(), summary, state, detail, unifiedSnapshot, receivedAt: networkActivityState.receivedAt};
    } else {
      networkActivityState.frozen = null;
      networkActivityState.pending = 0;
      pruneNetworkExpansions();
    }
    renderNetworkActivityView({renderRows: true}); });
  app.querySelectorAll("[data-network-set]").forEach((button) => bindOnce(button, "click", () => setNetworkRule(button)));
  app.querySelectorAll("[data-threat-exception]").forEach((button) => bindOnce(button, "click", () => setThreatException(button)));
  app.querySelectorAll("[data-threat-toggle]").forEach((button) => bindOnce(button, "click", () => setThreatProtectionEnabled(button)));
  app.querySelectorAll("[data-activity-toggle]").forEach((button) => bindOnce(button, "click", () => {
    const id = button.dataset.activityToggle;
    const expanded = networkActivityState.expanded.has(id);
    if (expanded) networkActivityState.expanded.delete(id); else networkActivityState.expanded.add(id);
    const row = button.closest("[data-activity-event]");
    const details = row?.querySelector(".network-activity-details");
    if (details) details.hidden = expanded;
    row?.classList.toggle("is-expanded", !expanded);
    button.setAttribute("aria-expanded", String(!expanded));
    renderNetworkActivityView();
  }));
}
function networkActivityMarkup(data, embedded = false) {
  // A new DOM cannot reuse the previous page's last incremental diff.
  networkActivityState.renderedListMarkup = null;
  networkActivityState.renderedSummaryMarkup = null;
  networkActivityState.renderedProtocolOptions = null;
  syncNetworkActivityData(data);
  const pauseLabel = networkActivityState.paused ? copy("network.activity.resume") : copy("network.activity.pause");
  const pause = actionButton(pauseLabel, copy("network.activity.pauseDetail"), "secondary", `data-activity-pause aria-pressed="${networkActivityState.paused ? "true" : "false"}"`, networkActivityState.paused ? "play" : "pause");
  const header = embedded ? `<div class="section-heading"><div><h2>${esc(copy("network.activity.title"))}</h2><p>${esc(copy("network.activity.copy"))}</p></div>${pause}</div>`
    : pageHeader(copy("network.activity.eyebrow"), copy("network.activity.title"), copy("network.activity.copy"), pause + actionButton(copy("ui.refresh"), copy("network.activity.refreshDetail"), "secondary", "data-refresh", "refresh"));
  return `${header}${networkActivitySummaryMarkup()}<section class="plain-section network-activity-workspace">${networkActivityToolbarMarkup()}${networkActivityLegendMarkup()}<p class="network-location-credit">${esc(copy("activity.location"))} · <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">DB-IP</a> · CC BY 4.0 · ${esc(copy("activity.scale"))}</p><div data-network-behavioral-status></div><div class="network-activity-list" data-network-activity-list>${networkActivityRowsMarkup()}</div></section><div class="network-action-status" id="network-action-status" role="status" aria-live="polite">${esc(networkActionState.feedback || "")}</div>`;
}
function securityHistoryMarkup(data) {
  return `${pageHeader(copy("workspace.monitor"), copy("history.title"), copy("history.copy"), actionButton(copy("ui.refresh"), copy("guard.activity.refresh"), "secondary", "data-refresh", "refresh"))}${securityHistory.markup(data)}`;
}
function recoveryProductMarkup(data) {
  return `${pageHeader(copy("workspace.maintain"), copy("workspace.recovery"), copy("workspace.recovery.copy"), actionButton(copy("ui.refresh"), copy("ui.refresh"), "secondary", "data-refresh", "refresh"))}${recoveryMarkup(data)}`;
}
function applicationAccessLabel(value) {
  const labels = {
    SCOPED: "applications.access.scoped", NETWORK: "applications.access.network", PERSONAL_FILES: "applications.access.personalFiles",
    HOST_FILES: "applications.access.hostFiles", DEVICES: "applications.access.devices", ALL_DEVICES: "applications.access.allDevices",
    DESKTOP_SERVICES: "applications.access.desktopServices", ADDITIONAL_FILES: "applications.access.additionalFiles",
  };
  return copy(labels[String(value || "SCOPED").toUpperCase()] || "applications.access.scoped");
}
function bindPermissionsFilter() {
  const panel = app.querySelector("[data-provider-inventory]");
  const input = panel?.querySelector("[data-permission-search]");
  if (!input) return;
  const toggle = panel.querySelector("[data-permission-review]");
  const output = panel.querySelector("[data-permission-count]");
  const rows = [...panel.querySelectorAll(".application-inventory-row")];
  const fold = value => value.normalize("NFD").replace(/\p{M}/gu, "").toLocaleLowerCase();
  const labels = rows.map(row => fold(row.textContent));
  const apply = () => {
    const terms = fold(input.value).trim().split(/\s+/);
    let count = 0;
    rows.forEach((row, i) => {
      row.hidden = (toggle.checked && row.dataset.review !== "true") || !terms.every(term => labels[i].includes(term));
      if (!row.hidden) count++;
    });
    const narrowed = toggle.checked || input.value.trim() !== "";
    const heading = panel.querySelector("[data-permission-heading]");
    if (heading) heading.hidden = narrowed;
    panel.querySelector("[data-permission-clear]").disabled = !narrowed;
    output.textContent = narrowed ? (count ? copy("permissions.count", {count,total:rows.length}) : copy("permissions.empty")) : "";
  };
  input.oninput = toggle.onchange = apply;
  panel.querySelector("[data-permission-clear]").onclick = () => {
    input.value = ""; toggle.checked = false; apply(); input.focus();
  };
  apply();
}
function applicationsMarkup(data) {
  const rows = [...(data.apps || [])].sort((a, b) => Number(b.access_state === "REVIEW_NEEDED") - Number(a.access_state === "REVIEW_NEEDED"));
  const total = Number(data.inventory_total ?? rows.length);
  const shown = Number(data.shown_count ?? rows.length);
  const reviewNeeded = Number(data.review_needed_count ?? rows.filter((item) => item.access_state === "REVIEW_NEEDED").length);
  const inventoryState = String(data.inventory_state || (rows.length ? "AVAILABLE" : "UNAVAILABLE")).toUpperCase();
  const inventory = rows.length ? `<div class="inventory-list">${rows.map((item) => {
    const reportedCategories = Array.isArray(item.access_categories) && item.access_categories.length ? item.access_categories : null;
    const access = reportedCategories ? reportedCategories.map(applicationAccessLabel).join(" \u00b7 ") : copy("applications.access.unavailable");
    const review = Array.isArray(item.review_reasons) ? item.review_reasons.map(applicationAccessLabel) : [];
    const technical = item.technical || {};
    const rawPermissions = technical.effective_permissions || [];
    const commit = technical.identity_state === "AVAILABLE" && /^[a-f0-9]{64}$/.test(technical.deployment_commit || "") ? technical.deployment_commit : "";
    const reference = [technical.app_id, technical.arch, technical.branch].every(Boolean)
      ? [technical.app_id, technical.arch, technical.branch].join("/") : technical.app_id;
    const detail = `<p>${esc(copy("applications.technical.identifier"))}: <code>${esc(reference || copy("ui.unavailable"))}</code></p><p>${esc(copy("applications.technical.deployment"))} <code style="overflow-wrap:anywhere">${esc(commit || copy("ui.unavailable"))}</code></p><p>${esc(copy("applications.technical.scope"))}: ${esc(technical.scope || copy("ui.unavailable"))}</p><p>${esc(copy("applications.technical.source"))}: ${esc(technical.origin || copy("ui.unavailable"))} \u00b7 ${esc(technical.version || copy("ui.unavailable"))}</p><p>${esc(copy("applications.technical.runtime"))}: ${esc(technical.runtime || copy("ui.unavailable"))}</p><p>${esc(copy("applications.technical.permissions"))}: ${rawPermissions.length ? rawPermissions.map(esc).join(" \u00b7 ") : esc(copy("applications.technical.none"))}</p>`;
    const reviewCopy = review.length ? copy("applications.review.copy", {access: review.join(", ")}) : reportedCategories ? copy("applications.scoped.copy") : copy("applications.access.unavailableCopy");
    const needsReview = item.access_state === "REVIEW_NEEDED";
    const stateCopy = needsReview ? copy("state.reviewNeeded") : reportedCategories ? copy("state.scoped") : copy("state.unavailable");
    return `<article class="inventory-row application-inventory-row" data-review="${needsReview}" data-view-key="${esc(`${reference || item.name}:${technical.scope || ""}:${commit}`)}"><div><strong>${esc(item.name || copy("applications.unnamed"))}</strong><span>${esc(access)}</span><small>${esc(reviewCopy)}</small></div><span class="${needsReview ? "risk-label" : reportedCategories ? "safe-label" : "risk-label"}">${esc(stateCopy)}</span>${technicalDisclosure(copy("ui.technical"), "", detail)}</article>`;
  }).join("")}</div>` : emptyState(
    inventoryState === "PARTIAL" ? copy("applications.partial.title") : inventoryState === "UNAVAILABLE" ? copy("applications.unavailable.title") : copy("applications.empty.title"),
    inventoryState === "PARTIAL" ? copy("applications.partial.copy") : inventoryState === "UNAVAILABLE" ? copy("applications.unavailable.copy") : copy("applications.empty.copy"),
    "applications",
  );
  const countLabel = inventoryState === "PARTIAL" ? copy("applications.inventory.partialCount", {shown}) : copy("applications.inventory.count", {shown, total});
  const reviewCopy = inventoryState === "PARTIAL" ? copy("applications.inventory.partialReview", {count: reviewNeeded}) : copy("applications.inventory.review", {count: reviewNeeded});
  const filter = rows.length > 1 ? `<div class="permission-tools">
    <input type="search" data-permission-search aria-label="${esc(copy("permissions.search"))}" placeholder="${esc(copy("permissions.search"))}" autocomplete="off" spellcheck="false">
    <label><input type="checkbox" data-permission-review> ${esc(copy("permissions.only"))}</label>
    <button class="text-button" data-permission-clear disabled>${esc(copy("permissions.reset"))}</button>
    <span role="status" data-permission-count></span></div>` : "";
  const heading = inventoryState === "UNAVAILABLE" || (!rows.length && inventoryState !== "PARTIAL") ? "" :
    `<div class="section-heading" data-permission-heading><div><h3>${esc(countLabel)}</h3><p>${esc(reviewCopy)}</p></div></div>`;
  return `<section class="plain-section inventory-section">${filter}${heading}${inventory}</section>${technicalDisclosure(copy("design.applications.runtime"), "", `<div class="two-column">${plainSection(copy("applications.isolation.eyebrow"), copy("applications.isolation.title"), data.overview || [], "applications")}${plainSection(copy("applications.integration.eyebrow"), copy("applications.integration.title"), data.portal || [], "shield")}</div>`)}`;
}

function recoveryTime(value) {
  return localizedTime(value, copy("backup.time.notRecorded"));
}

let guardResourceLabel = "";
let guardResourceCategory = "CUSTOM";
function guardSummary(data) { return applicationView.summary(data); }
function guardInventoryMarkup(data, kind = "applications") {
  return applicationView.inventory(data, kind, {resourceLabel: guardResourceLabel,
    resourceCategory: guardResourceCategory, query: guardQueries[kind]});
}
function filterGuardInventory() {
  const kind = currentPage === "protected-data" ? "resources" : "applications";
  const input = app.querySelector("[data-guard-search-input]");
  if (!input) return;
  guardQueries[kind] = input.value;
  const fold = value => value.normalize("NFD").replace(/\p{M}/gu, "").toLocaleLowerCase();
  const query = fold(guardQueries[kind].trim());
  const rows = [...app.querySelectorAll("[data-guard-search]")];
  for (const row of rows) {
    const hide = !fold(row.dataset.guardSearch).includes(query);
    if (row.hidden !== hide) row.hidden = hide;
  }
  app.querySelectorAll(".guard-category").forEach(group => {
    const visible = group.querySelectorAll("[data-guard-search]:not([hidden])").length;
    group.hidden = visible === 0;
    const badge = group.querySelector(".section-heading .section-meta");
    if (badge) badge.textContent = String(visible);
  });
  const empty = app.querySelector(".guard-no-results");
  if (empty) empty.hidden = !rows.length || rows.some(row => !row.hidden);
}
function applicationProductMarkup(data) {
  // Provider permissions keep their own evidence and semantics. Do not merge
  // installations by a display name or invent enforcement for a Flatpak row.
  const permissions = data.providerPending ? loadingState(copy("loading.applications")) : applicationsMarkup(data);
  return `${pageHeader(copy("guard.protection"), copy("route.apps"), copy("guard.applications.copy"), actionButton(copy("applications.openSoftware"), copy("applications.openSoftware.detail"), "secondary", "data-open-software", "applications") + actionButton(copy("ui.refresh"), copy("applications.refresh.detail"), "secondary", "data-refresh", "refresh"))}${guardInventoryMarkup(data.guard)}<section class="guard-provider-permissions"><div class="section-heading"><div><h2>${esc(copy("guard.flatpak.title"))}</h2><p>${esc(copy("guard.flatpak.copy"))}</p></div><span class="ui-icon">${icon("applications")}</span></div><div data-provider-inventory>${permissions}</div></section>`;
}
let lockBusy = false, lockFeedback = "";
function folderLocksMarkup(data) {
  const snapshot = data?.locks;
  const rows = applicationSecurity.locksCurrent(snapshot) ? snapshot.rows : null;
  const label = key => esc(copy("locks." + key));
  const suggested = rows && rows.length < 32 && snapshot.privateFolder;
  const button = (operation, id = "") => {
    const quick = operation === "LOCK" && (id === "private" || id === "protected");
    const primary = quick || (operation === "LOCK" && !suggested);
    const glyph = quick ? icon("lock") : operation === "LOCK" ? icon("plus") : "";
    return `<button class="action-button ${primary ? "primary" : "secondary"}" data-folder-action="${operation}" data-folder-id="${esc(id)}" ${lockBusy ? "disabled" : ""}>${glyph}${label(quick ? "quick" : operation)}</button>`;
  };
  return `<section class="folder-locks" aria-labelledby="locks-title">
    <header><span class="guard-item-icon" aria-hidden="true">${icon("lock")}</span>
    <div><h2 id="locks-title">${label("title")}</h2><p>${label("scope")}</p></div>
    ${rows && rows.length < 32 ? button("LOCK") : ""}</header>
    ${suggested ? `<div class="lock-row">
      <span class="guard-item-icon" aria-hidden="true">${icon("folder")}</span>
      <div><strong dir="auto">~/${esc(suggested)}</strong><p>${label("private")}</p></div>
      ${button("LOCK",suggested === "Protected Folder" ? "protected" : "private")}</div>` : ""}
    ${!rows ? '<p class="lock-warning">' + label("UNAVAILABLE") + '</p>' :
      !rows.length && !suggested ? '<p>' + label("empty") + '</p>' : rows.map(row => `<div class="lock-row">
        <span class="guard-badge ${row.state === "LOCKED" ? "is-verified" : "lock-warning"}">${label(row.state)}</span>
        <div><strong dir="auto">~/${esc(row.folder)}</strong>${row.state === "REVIEW" ? "<p>" + label("review") + "</p>" : ""}</div>
        ${row.state === "REVIEW" ? button("REPAIR",row.id) : ""}${button("RELEASE",row.id)}</div>`).join("")}
    <details><summary>${label("rules")}</summary><p>${label("help")}</p></details>
    <div role="status" id="lock-feedback">${lockFeedback ? label(lockFeedback) : ""}</div></section>`;
}
async function reviewFolder(button) {
  if (lockBusy || currentPage !== "protected-data") return;
  const sequence = requestSequence, action = button.dataset.folderAction;
  const active = () => sequence === requestSequence && currentPage === "protected-data";
  lockBusy = true;
  app.querySelectorAll("[data-folder-action]").forEach(b => b.disabled = true);
  let result = "";
  try {
    lockFeedback = "REVIEWING";
    setStatus("#lock-feedback", copy("locks.REVIEWING"));
    const review = await invokeBounded("review_folder", {action, id:button.dataset.folderId || null}, 200000);
    if (!review) return;
    const approve = active() && await confirmAction(copy("locks." + action), copy("locks.confirm." + action),
      copy("locks." + action), action === "RELEASE", [
        [copy("locks.folder"), "~/" + review.folder], [copy("locks.count"), review.entries],
        [copy("guard.review.authorization"), copy("locks.auth")],
      ]) && active();
    if (approve) {
      lockFeedback = "AUTHORIZE";
      setStatus("#lock-feedback", copy("locks.AUTHORIZE"));
    }
    result = await invokeBounded("finish_folder_review", {token:review.token, approve}, 55000);
  } catch (error) {
    result = ["CHANGED","UNSUPPORTED"].includes(error) ? error : "UNAVAILABLE";
  } finally {
    lockBusy = false;
    applicationSecurity.invalidateFolders();
    lockFeedback = active() ? result : "";
    if (currentPage === "protected-data" || currentPage === "overview") await loadPage(currentPage, {force:true});
  }
}

function protectedDataMarkup(data) {
  return `${pageHeader(copy("guard.protection"), copy("guard.resources.title"), copy("guard.resources.copy"), actionButton(copy("ui.refresh"), copy("guard.resources.refresh"), "secondary", "data-refresh", "refresh"))}${folderLocksMarkup(data)}${guardInventoryMarkup(data, "resources")}`;
}

async function showGuardDetail(button) {
  const request = requestSequence, route = currentPage;
  beginButton(button, copy("loading.status"));
  try {
    const result = await applicationSecurity.detail(button.dataset.guardKind, button.dataset.guardDetail);
    if (!result || request !== requestSequence || route !== currentPage) return;
    const item = result.projection?.resource || result.projection?.application;
    const guardData = pageCache.get(route)?.data;
    const workflows = applicationView.accessRecords(guardData?.guard || guardData);
    const identity = item?.record?.identity;
    const grants = workflows?.grants.filter(grant => identity ? grant.installation_ref === identity.installation_ref : grant.resources.includes(item?.resource_ref));
    const panel = app.querySelector("#guard-detail");
    if (!panel) return;
    panel.hidden = false;
    panel.dataset.reference = result.reference;
    panel.innerHTML = item ? applicationView.detail(item, button.dataset.guardKind, grants, workflows?.capabilities?.policy_changes === true)
      : `<article class="guard-detail" tabindex="-1"><h2>${esc(copy("guard.unavailable"))}</h2><p>${esc(copy("guard.unavailable.copy"))}</p><button class="text-button" data-guard-close>${esc(copy("guard.close"))}</button></article>`;
    const close = () => { applicationSecurity.cancelDetail(); panel.hidden = true; panel.innerHTML = ""; if (button.isConnected) button.focus({preventScroll: true}); };
    panel.querySelector("[data-guard-close]")?.addEventListener("click", close);
    panel.onkeydown = event => { if (event.key === "Escape") { event.preventDefault(); close(); } };
    panel.querySelector("article").focus({preventScroll: true});
    panel.scrollIntoView({block: "nearest", behavior: "instant"});
    panel.querySelector("[data-page]")?.addEventListener("click", event => loadPage(event.currentTarget.dataset.page));
    panel.querySelector("[data-guard-grant]")?.addEventListener("click", event => runGuardReview("grant", event.currentTarget));
    panel.querySelectorAll("[data-guard-revoke]").forEach(control => control.addEventListener("click", event => runGuardReview("revocation", event.currentTarget)));
    if (item) {
      const history = await applicationSecurity.events(item.record?.identity?.installation_ref);
      if (request !== requestSequence || route !== currentPage || app.querySelector("#guard-detail")?.dataset.reference !== result.reference || !app.querySelector("#guard-detail-events")) return;
      const relevant = item.resource_ref && history ? {...history, events: (history.events || []).filter(event => event.details?.resource_refs?.includes(item.resource_ref))} : history;
      if (relevant) relevant.presentation_context = {links: false,
        resources: item.resource_ref ? {[item.resource_ref]: item.label} : {},
        applications: item.record?.identity ? {[item.record.identity.installation_ref]: item.record.identity.display_name} : {}};
      app.querySelector("#guard-detail-events").innerHTML = guardEventsMarkup(relevant);
    }
  } finally { endButton(button); }
}
function guardEventsMarkup(history) { return applicationView.events(history); }

async function runGuardReview(kind, button) {
  const route = currentPage, sequence = requestSequence;
  const value = pageCache.get(route)?.data;
  let data = value?.guard || value;
  let records = applicationView.accessRecords(data);
  if (!records) {
    try { data = await applicationSecurity.load(route === "protected-data" ? "resources" : "applications"); }
    catch (_) { setStatus("#guard-action-status", copy("guard.refreshRequired")); return; }
    if (route !== currentPage || sequence !== requestSequence) return;
    records = applicationView.accessRecords(data);
  }
  if (!records || (kind !== "revocation" && records.capabilities?.policy_changes !== true)) {
    setStatus("#guard-action-status", copy("guard.refreshRequired")); return;
  }
  const revision = records.policy_revision;
  const args = kind === "registration" ? {revision, label: app.querySelector("#guard-resource-label")?.value.trim(), category: guardResourceCategory}
    : kind === "grant" ? {revision, resourceRefs: [button.dataset.guardGrant]}
      : {revision, grantRef: button.dataset.guardRevoke};
  beginButton(button, copy("guard.reviewing"));
  let ticket, consumed = false;
  try {
    ticket = await applicationSecurity.review(kind, args);
    if (!ticket) return;
    if (route !== currentPage || sequence !== requestSequence) { await applicationSecurity.cancel(ticket); return; }
    const summary = ticket.value.kind === "GRANT" ? ticket.value.preview.review : ticket.value.preview;
    let tool = "";
    if (kind !== "registration") {
      const detail = await applicationSecurity.detail("applications", summary.installation_ref);
      const identity = detail?.projection?.application?.record?.identity;
      if (kind === "grant" && (!identity || identity.installation_ref !== summary.installation_ref || identity.generation !== summary.generation)) throw new Error("Review identity unavailable");
      tool = identity?.display_name || copy("guard.reviewedTool");
      if (route !== currentPage || sequence !== requestSequence) return;
    }
    const labels = summary.resource_refs?.map(ref => (live.resources || []).find(item => item.resource_ref === ref)?.label || ref.slice(-12)).join(", ") || summary.resource?.label || "";
    const description = `${tool ? tool + ". " : ""}${labels}. ${copy(kind === "grant" ? "guard.grantWarning" : kind === "revocation" ? "guard.revokeWarning" : "guard.registrationWarning")}`;
    const accepted = await confirmAction(copy(`guard.review.${kind}`), description,
      copy(kind === "revocation" ? "guard.revoke" : "guard.confirm"), kind === "revocation", [
        ...(tool ? [[copy("guard.review.tool"), tool]] : []),
        [copy("guard.review.resources"), labels || copy("guard.selectedResources")],
        [copy("guard.review.effect"), copy(`guard.review.effect.${kind}`)],
        ...(kind === "grant" ? [[copy("guard.review.profile"), copy(`guard.toolProfile.${ticket.value.preview.tool_profile}`)]] : []),
        [copy("guard.review.authorization"), copy("guard.review.authorization.copy")],
      ]);
    if (!accepted || route !== currentPage || sequence !== requestSequence) { await applicationSecurity.cancel(ticket); return; }
    consumed = true;
    const result = await applicationSecurity.apply(ticket, result => {
      if (route === currentPage) setStatus("#guard-action-status", copy(`guard.operation.${result.outcome}`));
    });
    if (result.outcome !== "COMPLETED") throw new Error(copy("guard.operationFailure"));
    ["applications", "protected-data", "overview", "activity"].forEach(page => pageCache.delete(page));
    if (route === currentPage) { await loadPage(route, {force: true}); setStatus("#guard-action-status", copy("guard.operation.COMPLETED")); }
  } catch (_) { if (route === currentPage) setStatus("#guard-action-status", copy(kind === "grant" && !ticket ? "guard.grantUnavailable" : "guard.operationFailure")); }
  finally {
    if (ticket && !consumed) await applicationSecurity.cancel(ticket).catch(() => {});
    endButton(button);
  }
}
async function runGuardLaunch(button) {
  const route = currentPage, sequence = requestSequence;
  beginButton(button, copy("guard.reviewing"));
  let ticket;
  try {
    ticket = await applicationSecurity.prepareLaunch();
    if (!ticket) return;
    if (route !== currentPage || sequence !== requestSequence) return;
    const accepted = await confirmAction(copy("guard.run"), copy("guard.run.copy"), copy("guard.run.confirm"));
    if (!accepted || route !== currentPage || sequence !== requestSequence) return;
    await applicationSecurity.startLaunch(ticket);
    ["applications", "activity"].forEach(page => pageCache.delete(page));
    if (route === currentPage) setStatus("#guard-action-status", copy("guard.run.started"));
  } catch (_) { if (route === currentPage) setStatus("#guard-action-status", copy("guard.run.failed")); }
  finally { if (ticket) applicationSecurity.discardLaunch(ticket); endButton(button); }
}

async function loadMoreGuard(button) {
  const route = currentPage, request = requestSequence;
  const before = pageCache.get(route)?.data;
  beginButton(button, copy("loading.status"));
  try {
    const next = await applicationSecurity.more(button.dataset.guardMore, before.guard || before);
    if (route !== currentPage || request !== requestSequence) return;
    // A real policy change replaces the control. Never revive that page.
    if (!button.isConnected) return;
    const data = route === "applications" ? {...pageCache.get(route)?.data, guard: next} : next;
    const view = captureViewState();
    pageCache.set(route, {data, loadedAt: Date.now()});
    app.querySelector(".content-frame").innerHTML = renderContent(route, data);
    bindContent(); restoreViewState(view);
  } catch (_) { setStatus("#guard-action-status", copy("guard.refreshRequired")); }
  finally { endButton(button); }
}
function backupProblemCopy(problem) {
  const labels = {
    CHECK_PASSPHRASE: "backup.problem.passphrase", CHECK_DESTINATION: "backup.problem.destination",
    DESTINATION_IN_HOME: "backup.configure.choose", DESTINATION_INVALID: "backup.problem.destination",
    DESTINATION_NOT_WRITABLE: "backup.problem.destination", DESTINATION_NOT_MOUNTED: "backup.configure.choose",
    DESTINATION_MOUNT_VALIDATION: "backup.problem.destination", DESTINATION_MOUNT_PROVIDER: "backup.problem.destination",
    DESTINATION_IDENTITY_MISSING: "backup.configure.choose",
    DESTINATION_CHANGED: "backup.problem.destination", REPOSITORY_MISMATCH: "backup.problem.retry",
    REPOSITORY_INACCESSIBLE: "backup.problem.retry", REPOSITORY_UNAVAILABLE: "backup.problem.repositoryMissing",
    SOURCE_UNREADABLE: "backup.problem.partial", INTERRUPTED: "backup.problem.interrupted",
    TRY_LATER: "backup.problem.later", SERVICE_UNAVAILABLE: "backup.problem.unavailable", TRY_AGAIN: "backup.problem.retry",
  };
  return copy(labels[String(problem || "TRY_AGAIN").toUpperCase()] || "backup.problem.retry");
}
function recoveryQueueItem(command, data) {
  const recovery = data.recovery_v1 || {};
  const points = Array.isArray(recovery.points) ? recovery.points : [];
  const backup = data.backup || {};
  const operation = backup.operation || {};
  const available = backup.destination_available === true && backup.repository_available === true;
  const unavailable = backup.destination_available === true ? "REPOSITORY_UNAVAILABLE" : backup.destination_problem;
  const operationFor = (kind) => String(operation.kind || "").toUpperCase() === kind ? {
    state: String(operation.state || "READY").toUpperCase(),
    detail: (() => {
      const operationState = String(operation.state || "READY").toUpperCase();
      const label = kind === "VERIFY" ? copy("backup.verify") : kind === "RESTORE" ? copy("backup.restore") : copy("backup.now");
      if (operationState === "FAILED") return backupProblemCopy(operation.problem);
      if (operationState === "COMPLETED") return copy("backup.operation.completed", {kind: label});
      if (operationState === "PREPARING" || operationState === "QUEUED") return copy("backup.operation.preparing", {kind: label});
      return copy("backup.operation.active", {kind: label});
    })(),
  } : null;
  if (command === "create_recovery_point") {
    if (recovery.ok === false) return {state: "BLOCKED", detail: copy("backup.recovery.unavailable")};
    return points.some((point) => point.status === "valid") ? {state: "COMPLETED", detail: copy("backup.recovery.available")} : {state: "READY", detail: copy("backup.recovery.ready")};
  }
  if (command === "cleanup_recovery_points") {
    if (recovery.ok === false) return {state: "BLOCKED", detail: copy("backup.recovery.unavailable")};
    return {state: "READY", detail: points.length > 3 ? copy("backup.recovery.cleanupReady") : copy("backup.recovery.cleanupIdle")};
  }
  if (command === "configure_backup") {
    if (backup.ok === false) return {state: "BLOCKED", detail: copy("backup.configure.unavailable")};
    if (backup.configured === true && available) return {state: "COMPLETED", detail: copy("backup.configure.configured")};
    if (backup.configured === true) return {state: "BLOCKED", detail: backupProblemCopy(unavailable)};
    return {state: "READY", detail: copy("backup.configure.choose")};
  }
  if (command === "backup_now") {
    if (backup.configured !== true) return {state: "BLOCKED", detail: copy("backup.configure.required")};
    if (!available) return {state: "BLOCKED", detail: backupProblemCopy(unavailable)};
    const current = operationFor("BACKUP"); if (current) return current;
    if (backup.last_backup_status === "SUCCESSFUL") return {state: "COMPLETED", detail: backup.last_retention_status === "FAILED" ? copy("backup.latest.retentionRetry") : copy("backup.latest.completed")};
    if (backup.last_backup_status === "FAILED") return {state: "FAILED", detail: backupProblemCopy(backup.last_backup_problem)};
    return {state: "READY", detail: copy("backup.latest.ready")};
  }
  if (backup.configured !== true || !available) return {state: "BLOCKED", detail: backup.configured === true ? backupProblemCopy(unavailable) : copy("backup.configure.required")};
  const current = operationFor("VERIFY"); if (current) return current;
  if (backup.last_check_status === "VERIFIED") return {state: "COMPLETED", detail: copy("backup.verify.passed")};
  if (backup.last_check_status === "FAILED") return {state: "FAILED", detail: backupProblemCopy(backup.last_check_problem)};
  return {state: "READY", detail: copy("backup.verify.ready")};
}
function recoveryQueueMarkup(data) {
  const commands = Object.keys(recoveryOperationLabels).filter((command) => ["RUNNING", "PREPARING", "QUEUED"].includes(String(recoveryQueueItem(command, data).state).toUpperCase()));
  if (!commands.length) return "";
  const rows = commands.map((command) => {
    const [labelKey, descriptionKey] = recoveryOperationLabels[command];
    const label = copy(labelKey); const description = copy(descriptionKey);
    const item = recoveryQueueItem(command, data);
    const state = String(item.state || "UNKNOWN").toUpperCase();
    const stateTone = state === "COMPLETED" ? "positive" : state === "FAILED" ? "critical" : state === "RUNNING" ? "uncertain" : state === "BLOCKED" ? "unknown" : "review";
    const progress = ["RUNNING", "PREPARING", "QUEUED"].includes(state) ? `<div class="recovery-operation-progress" role="progressbar" aria-label="${esc(copy("backup.queue.progress", {name: label}))}"><span></span></div>` : "";
    return `<article class="recovery-operation-row state-${esc(state.toLowerCase())}" aria-label="${esc(label)}: ${esc(state)}"><span class="recovery-operation-copy"><strong>${esc(label)}</strong><small>${esc(description)}</small><em>${esc(item.detail || "")}</em></span><span class="recovery-operation-state">${status(stateLabel(state), stateTone)}</span>${progress}</article>`;
  }).join("");
  return `<section class="recovery-operation-queue"><div class="section-heading"><div><div class="eyebrow">${esc(copy("backup.queue.eyebrow"))}</div><h2>${esc(copy("backup.queue.title"))}</h2></div><span class="section-meta">${esc(copy("backup.queue.operations", {count: commands.length}))}</span></div><div class="recovery-operation-list">${rows}</div></section>`;
}
function recoveryMarkup(data) {
  const recovery = data.recovery_v1 || {};
  const recoveryUnavailable = recovery.ok !== true || !Array.isArray(recovery.points);
  const points = recoveryUnavailable ? [] : (recovery.points || []);
  const backup = data.backup || {};
  const backupUnavailable = backup.ok !== true || typeof backup.configured !== "boolean"
    || (backup.configured && typeof backup.destination_available !== "boolean");
  const backupDestinationUnavailable = !backupUnavailable && backup.configured === true && backup.destination_available === false;
  const repositoryMissing = !backupUnavailable && backup.configured === true && backup.destination_available === true && backup.repository_available !== true;
  const backupReady = !backupUnavailable && backup.configured === true && backup.destination_available === true && backup.repository_available === true;
  const latest = points.find((point) => point.status === "valid");
  const recoveryProblem = copy(recovery.problem === "ROOT_NOT_BTRFS" ? "backup.recovery.unsupported" : "backup.recovery.unavailable");
  const bootArchiveLabel = {
    CAPTURED: "backup.recovery.bootCaptured",
    MISSING: "backup.recovery.bootMissing",
    NOT_CAPTURED: "backup.recovery.bootLegacy",
  };
  const pointRows = points.length
    ? points.map((point) => `<article class="recovery-point-row"><div><strong>${esc(point.reason === "pre-update" ? copy("backup.recovery.point.preUpdate") : copy("backup.recovery.point.manual"))}</strong><p>${esc(recoveryTime(point.created_at))} \u00b7 ${esc(copy("backup.recovery.point.snapshots", {count: (point.snapshots || []).length}))}${Object.hasOwn(bootArchiveLabel, point.boot_files) ? " · " + esc(copy(bootArchiveLabel[point.boot_files])) : ""}</p><p>${esc(copy(point.continuity === "RECORDED" ? "backup.receipt.recorded" : point.continuity === "PARTIAL" ? "backup.receipt.partial" : "backup.receipt.missing"))}</p>${point.status === "valid" && point.boot_files === "CAPTURED" ? `<button class="text-button" data-compare-point="${esc(point.id)}">${esc(copy("backup.compare.start"))}</button><div role="status" class="policy-comparison"></div>` : ""}</div>${status(point.status === "valid" ? "AVAILABLE" : "INCOMPLETE", point.status === "valid" ? "positive" : "review")}</article>`).join("")
    : emptyState(recoveryUnavailable ? copy("backup.recovery.pointsUnavailable") : copy("backup.recovery.noPoints"), recoveryUnavailable ? recoveryProblem : copy("backup.recovery.createPrompt"), "recovery");
  const backupState = backupUnavailable ? "UNAVAILABLE" : !backup.configured ? "NOT CONFIGURED" : backupDestinationUnavailable ? "DESTINATION UNAVAILABLE" : repositoryMissing ? copy("backup.repository.unavailable") : backup.last_backup_status === "SUCCESSFUL" ? "SUCCESSFUL" : backup.last_backup_status === "PARTIAL" ? copy("backup.status.partialLabel") : backup.last_backup_status === "FAILED" ? "FAILED" : "NOT RUN YET";
  const backupTone = backupUnavailable || !backup.configured || backupDestinationUnavailable || repositoryMissing ? "unknown" : backup.last_backup_status === "SUCCESSFUL" ? "positive" : backup.last_backup_status === "FAILED" ? "critical" : "review";
  const recoveryActionAttrs = recoveryUnavailable ? 'disabled aria-disabled="true"' : "data-recovery-create";
  const backupConfigureAttrs = backupUnavailable ? 'disabled aria-disabled="true"' : "data-backup-configure";
  const backupConfigureLabel = backup.configured === true ? copy("backup.configure.change") : copy("backup.configure.setup");
  const backupConfigureDetail = backup.configured === true ? copy("backup.configure.changeDetail") : copy("backup.configure.setupDetail");
  const backupCanStart = backupReady;
  const backupNowAttrs = backupCanStart ? "data-backup-now" : 'disabled aria-disabled="true"';
  const backupNowLabel = copy("backup.panel.now");
  const backupNowDetail = copy("backup.panel.nowDetail");
  const backupVerifyAttrs = backupReady ? "data-backup-verify" : 'disabled aria-disabled="true"';
  const backupRestoreAttrs = backupReady ? "data-backup-restore" : 'disabled aria-disabled="true"';
  const restorePanel = `<div id="recovery-restore-picker" class="recovery-restore-picker" hidden><div class="eyebrow">${esc(copy("backup.restore.eyebrow"))}</div><label for="recovery-restore-version" hidden id="recovery-restore-version-label">${esc(copy("backup.restore.version"))} <select id="recovery-restore-version"></select></label><form id="recovery-restore-search" class="inline-actions"><input id="recovery-restore-query" type="search" maxlength="160" aria-label="${esc(copy("backup.restore.search"))}" placeholder="${esc(copy("backup.restore.search"))}"><button class="text-button" type="submit">${esc(copy("backup.restore.searchAction"))}</button><button class="text-button" type="button" data-restore-up hidden>${esc(copy("backup.restore.up"))}</button></form><p id="recovery-restore-folder" class="section-meta"></p><p id="recovery-restore-summary" class="section-meta"></p><p id="recovery-restore-count" class="section-meta"></p><button class="text-button" type="button" data-restore-clear-selection disabled>${esc(copy("backup.restore.clearSelection"))}</button><div id="recovery-file-list" class="recovery-file-list"></div><div class="inline-actions"><button class="text-button" type="button" data-restore-prev hidden>${esc(copy("backup.restore.previous"))}</button><button class="text-button" type="button" data-restore-next hidden>${esc(copy("backup.restore.next"))}</button>${actionButton(copy("backup.restore.selectedAction"), copy("backup.restore.selectedAction.detail"), "primary", "data-recovery-restore-confirm", "arrow")}<button class="text-button" data-recovery-restore-cancel>${esc(copy("ui.cancel"))}</button></div></div>`;
  const integrityLabel = backupUnavailable ? copy("backup.verify.unavailable") : backup.last_check_status === "VERIFIED" ? copy("backup.verify.lastPassed", {time: recoveryTime(backup.last_check_at)}) : backup.last_check_status === "FAILED" ? copy("backup.verify.failed") : copy("backup.verify.notVerified");
  const backupDestination = backupUnavailable ? copy("backup.verify.unavailable") : backup.destination || copy("backup.panel.notConfigured");
  const backupActionStatus = backup.operation?.problem === "INTERRUPTED" ? backupProblemCopy("INTERRUPTED") : backupUnavailable ? copy("backup.configure.unavailable") : !backup.configured ? copy("backup.status.choose") : backupDestinationUnavailable ? backupProblemCopy(backup.destination_problem) : repositoryMissing ? backupProblemCopy("REPOSITORY_UNAVAILABLE") : backup.last_backup_status === "SUCCESSFUL" ? backup.last_retention_status === "FAILED" ? copy("backup.status.retentionRetry") : copy("backup.status.completed") : ["FAILED", "PARTIAL"].includes(backup.last_backup_status) ? backupProblemCopy(backup.last_backup_problem) : copy("backup.status.notRun");
  const scope = Array.isArray(backup.sources) && backup.sources.length ? backup.sources.map((source) => esc(source)).join(" \u00b7 ") : copy("backup.panel.noScope");
  const retention = backup.retention ? copy("backup.panel.retention", {daily: backup.retention.daily || 0, weekly: backup.retention.weekly || 0}) : copy("backup.panel.retentionUnavailable");
  const cleanupAvailable = !recoveryUnavailable && (points.length > 3 || points.some((point) => point.status === "failed"));
  const cleanupControl = cleanupAvailable ? `<button class="text-button" data-recovery-cleanup>${esc(copy("backup.recovery.cleanup"))} ${icon("clean")}</button>` : "";
  return `${recoveryQueueMarkup(data)}<div class="recovery-workspaces"><section class="recovery-v1-panel"><div class="recovery-v1-heading"><div><div class="eyebrow">${esc(copy("backup.recovery.localEyebrow"))}</div><h2>${esc(copy("backup.recovery.title"))}</h2><p>${esc(copy("backup.recovery.copy"))}</p></div>${recoveryUnavailable ? status(stateLabel("UNAVAILABLE"), "unknown") : latest ? status(stateLabel("AVAILABLE"), "positive") : points.length ? status(copy("recovery.incomplete"), "review") : status(copy("recovery.noPoint"), "muted")}</div><div class="recovery-facts"><div><span>${esc(copy("backup.recovery.latest"))}</span><strong>${esc(recoveryUnavailable ? copy("backup.verify.unavailable") : latest ? recoveryTime(latest.created_at) : copy("backup.recovery.notCreated"))}</strong></div><div><span>${esc(copy("backup.recovery.retention"))}</span><strong>${esc(recoveryUnavailable ? copy("backup.verify.unavailable") : copy("backup.recovery.retentionValue"))}</strong></div><div><span>${esc(copy("backup.recovery.home"))}</span><strong>${esc(recoveryUnavailable ? copy("backup.verify.unavailable") : copy("backup.recovery.homeExcluded"))}</strong></div></div><div class="recovery-actions">${actionButton(copy("backup.recovery.create"), copy("backup.recovery.createDetail"), "primary", recoveryActionAttrs, "recovery")}${cleanupControl}</div><div id="recovery-point-status" class="action-status" role="status" aria-live="polite"></div><details class="technical-disclosure"><summary><span>${esc(copy("backup.recovery.availablePoints"))}</span><span class="section-meta">${esc(recoveryUnavailable ? "—" : points.length)}</span></summary><div class="recovery-point-list">${pointRows}</div></details></section><section class="recovery-v1-panel"><div class="recovery-v1-heading"><div><div class="eyebrow">${esc(copy("backup.panel.eyebrow"))}</div><h2>${esc(copy("backup.panel.title"))}</h2><p>${esc(copy("backup.panel.copy"))}</p></div>${status(repositoryMissing || backup.last_backup_status === "PARTIAL" && backupReady ? backupState : stateLabel(backupState), backupTone)}</div><div class="recovery-facts"><div><span>${esc(copy("backup.panel.destination"))}</span><strong>${esc(backupDestination)}</strong></div><div><span>${esc(copy("backup.panel.lastBackup"))}</span><strong>${esc(backupUnavailable ? copy("backup.verify.unavailable") : recoveryTime(backup.last_backup_at))}</strong></div><div><span>${esc(copy("backup.panel.integrity"))}</span><strong>${esc(integrityLabel)}</strong></div></div><div class="recovery-actions">${actionButton(backupConfigureLabel, backupConfigureDetail, backupReady ? "secondary" : "primary", backupConfigureAttrs, "folder")}${actionButton(backupNowLabel, backupNowDetail, backupReady ? "primary" : "secondary", backupNowAttrs, "export")}${actionButton(copy("backup.verify"), copy("backup.panel.verifyDetail"), "secondary", backupVerifyAttrs, "check")}${actionButton(copy("backup.restore"), copy("backup.panel.restoreDetail"), "secondary", backupRestoreAttrs, "file")}</div><div id="backup-action-status" class="action-status" role="status" aria-live="polite">${backupActionStatus}</div>${restorePanel}<details class="technical-disclosure"><summary><span>${esc(copy("backup.panel.scope"))}</span></summary><div class="technical-disclosure-content"><p>${scope} \u00b7 ${esc(retention)} \u00b7 ${esc(copy("backup.panel.noSystemFiles"))}</p></div></details></section></div>`;
}
let usbReviewPending = false;
let usbFeedback = "";
function usbFeatures(item) {
  const keys = new Set(["input","storage","network","camera","media","printer","hub","card","audio","wireless","vendor","other"]);
  const features = Array.isArray(item.features) ? item.features.filter(key=>keys.has(key)) : [];
  return features.map(key=>copy("usb.interface."+key)).join(" · ") || copy("devices.history.externalDevice");
}

function usbConnection(item, running) {
  const access = ["BLOCKED","REJECTED","DEVICE_RULE","GENERAL_RULE","CURRENT"].includes(item.access) ? item.access : "UNKNOWN";
  const review = running && access === "BLOCKED" && /^[a-f0-9]{32}$/.test(item.reference);
  const title = esc(item.name || copy("devices.history.externalDevice"));
  const button = mode => `<button class="action-button secondary" data-usb-review="${mode}" data-attachment="${item.reference}" ${usbReviewPending ? "disabled" : ""}>${esc(copy("usb."+mode))}</button>`;
  return `<article class="usb-connection">
    <span class="activity-icon">${icon("devices")}</span>
    <div><strong><bdi>${title}</bdi></strong><p>${esc(usbFeatures(item))}</p></div>
    <span class="usb-access" data-access="${access}">${esc(copy("usb.access."+access))}</span>
    ${review ? `<div class="usb-actions">${button("once")}${item.can_persist === true ? button("always") : ""}</div>` : ""}
    </article>`;
}

async function reviewUsb(button) {
  if (usbReviewPending || !button.isConnected) return;
  const row = button.closest(".usb-connection");
  const permanent = button.dataset.usbReview === "always";
  const reference = button.dataset.attachment;
  if (!row || !/^[a-f0-9]{32}$/.test(reference)) return;
  const confirmed = await confirmAction(copy("usb.review"), copy(permanent ? "usb.future" : "usb.session"),
    copy(permanent ? "usb.always" : "usb.once"), false, [
      [copy("usb.device"), row.querySelector("bdi").textContent],
      [copy("usb.interfaces"), row.querySelector("p").textContent]]);
  if (!confirmed || !button.isConnected || usbReviewPending || currentPage !== "devices") return;
  usbReviewPending = true;
  app.querySelectorAll("[data-usb-review]").forEach(node=>{node.disabled=true;});
  usbFeedback=copy("usb.waiting");
  setStatus("[data-usb-message]", usbFeedback);
  const result = await invokeBounded("review_usb_device",{reference, permanent},165000).catch(()=>"INDETERMINATE");
  usbReviewPending=false;
  const outcome=["COMPLETE","CANCELLED","STALE","DENIED","UNAVAILABLE"].includes(result) ? result : "INDETERMINATE";
  usbFeedback=copy("usb.result."+outcome);
  pageCache.delete("devices");
  if (currentPage === "devices") await loadPage("devices",{force:true});
}

function devicesMarkup(data) {
  const history=data.device_history || {}, summary=history.summary || {};
  const measured=summary.source_state === "AVAILABLE" && Array.isArray(summary.new_unknown)
    && Number.isSafeInteger(summary.new_unknown_count) && summary.new_unknown_count >= 0;
  const live=Array.isArray(history.live_devices) && summary.connected_external === history.live_devices.length;
  const service=data.usb?.find(row=>row.label==="USBGUARD")?.value;
  const running=service==="RUNNING";
  const state=running && live ? "running" : service==="STOPPED" ? "stopped" : "unavailable";
  const deviceRows=!live ? emptyState(copy("devices.usb.unavailable"),copy("devices.usb.unavailableCopy"),"devices")
    : history.live_devices.map(item=>usbConnection(item,running)).join("") ||
      emptyState(copy("devices.history.empty"),copy("devices.history.emptyCopy"),"devices");
  const records = measured ? summary.new_unknown : [];
  const recent = records.map(item=>`<article class="activity-row device-history-row">
    <span class="activity-icon">${icon("devices")}</span><div><strong><bdi>${esc(item.name || copy("devices.history.unknownDevice"))}</bdi></strong>
    <p>${esc(copy(item.connected ? "devices.history.firstSeenCurrent" : "devices.history.firstSeenLast",
      {time:localizedTime(item.first_seen),first:localizedTime(item.first_seen),last:localizedTime(item.last_seen)}))}</p></div></article>`).join("");
  const message = usbFeedback;
  if (!usbReviewPending) usbFeedback="";
  const heading=live ? copy("devices.history.connected",{count:summary.connected_external}) : copy("devices.usb.connectedTitle");
  return `${pageHeader(copy("devices.eyebrow"),copy("route.devices"),copy("devices.copy"),
      actionButton(t("ui.refresh"),copy("devices.refresh.detail"),"secondary","data-refresh","refresh"))}
    <div class="action-status" data-usb-message role="status">${esc(message)}</div>
    <section class="device-history-section usb-current">
      <div class="section-heading"><h2>${esc(heading)}</h2><span class="usb-service" data-state="${state}">${esc(copy("usb."+state))}</span></div>
      ${deviceRows}
      ${live && Number.isFinite(Date.parse(history.observed_at)) ? `<p class="usb-asof">${esc(copy("usb.checked",{time:localizedTime(history.observed_at)}))}</p>` : ""}
    </section>
    <details class="technical-disclosure usb-history"><summary>${esc(copy("devices.history.newUnknown"))} · ${esc(measured ? summary.new_unknown_count : copy("state.unavailable"))}</summary>
      ${recent || emptyState(copy(measured?"devices.history.noNew":"devices.history.unavailable"),
        copy(measured?"devices.history.noNewCopy":"devices.history.unavailableCopy"),"devices")}
    </details>${tpmGuideMarkup(data.tpm, data.tpm_guide_read)}`;
}

function evidenceMarkup(data) {
  const sections = Array.isArray(data.sections) ? data.sections : [];
  const rows = sections.flatMap(section => Array.isArray(section?.rows) ? section.rows : []);
  const applicable = rows.filter(row => row?.state !== "NOT APPLICABLE");
  const header = pageHeader(t("system.checks.eyebrow"), t("system.checks.title"), t("system.checks.copy"),
    actionButton(t("ui.refresh"), copy("evidence.refresh.detail"), "secondary", "data-refresh", "refresh"));
  if (!applicable.length || !assessmentCurrent("evidence", data)) {
    return header + emptyState(t("checks.missing"), t("checks.missingCopy"), "evidence");
  }
  const findings = applicable.filter(row => row.accepted_deviation !== true
    && !["SECURE", "PROTECTED"].includes(row.state))
    .sort((a, b) => Number(b.state === "ACTION REQUIRED") - Number(a.state === "ACTION REQUIRED"));
  const limitations = applicable.some(row => row.accepted_deviation === true);
  const protectedCount = rows.filter((row) => ["SECURE", "PROTECTED"].includes(row.state)).length;
  const resolution = findings.length ? findings.map(evidenceResolutionMarkup).join("") : emptyState(t(limitations ? "checks.limits" : "system.checks.noFindings"), t(limitations ? "checks.limitsCopy" : "system.checks.noFindings.copy"), "shield");
  const groups = sections.length ? sections.map((section) => {
    const domain = copy(section.domain || "evidence.domain.unknown");
    return `<details class="evidence-group"><summary><span><span class="eyebrow">${esc(domain)}</span><strong>${esc(copy("evidence.domainChecks", {domain}))}</strong></span><span class="section-meta">${esc(copy("evidence.checkCount", {count: section.count ?? section.rows?.length ?? "—"}))}</span></summary><div class="evidence-rows">${(section.rows || []).map(evidenceTechnicalMarkup).join("")}</div></details>`;
  }).join("") : emptyState(copy("evidence.none.title"), copy("evidence.none.copy"), "evidence");
  return `${header}<div class="action-status deviation-action-status" role="status" aria-live="polite"></div><section class="evidence-banner"><span class="feature-icon">${icon("evidence")}</span><div><strong>${esc(copy("design.checks.assessment"))}</strong><p>${esc(copy("evidence.checked", {time: localizedTime(data.generated_at)}))}</p></div></section><section class="evidence-resolution"><div class="section-heading"><div>${findings.length ? `<div class="eyebrow">${esc(t("system.checks.resolve"))}</div>` : ""}<h2>${findings.length ? esc(t("system.checks.findings", {count: findings.length, suffix: findings.length === 1 ? "" : "s"})) : esc(t(limitations ? "checks.reviewed" : "system.checks.allClear"))}</h2>${findings.length ? `<p>${esc(t("system.checks.resolve.copy"))}</p>` : ""}</div><div class="evidence-summary"><span><b>${esc(findings.length)}</b> ${esc(t("system.checks.toReview"))}</span><span>${esc(t("system.checks.protected"))} · <b>${esc(protectedCount)}</b></span></div></div><div class="evidence-resolution-list">${resolution}</div></section><details class="technical-disclosure evidence-all-checks"><summary><span>${esc(t("system.checks.all"))}</span><span class="section-meta">${esc(copy("evidence.checkCount", {count: rows.length}))}</span></summary>${technicalDisclosure(copy("evidence.policy"), "", `<code>${esc(data.policy_profile || copy("ui.unavailable"))}</code>`)}<div class="evidence-groups">${groups}</div></details>`;
}

function fileSecurityOperationMarkup(operation) {
  const state = String(operation?.state || "UNAVAILABLE").toUpperCase();
  const active = ["QUEUED", "SCANNING", "FINALIZING"].includes(state);
  const clean = state === "COMPLETED" && operation.detection_count === 0 && operation.error_count === 0
    && operation.skipped_count === 0 && Number.isSafeInteger(operation.files_inspected) && operation.files_inspected > 0;
  const detected = Number.isSafeInteger(operation.detection_count) && operation.detection_count > 0;
  const label = state === "SCANNING" ? copy(operation.mode === "SYSTEM" ? "file.scan.systemWorking" : "file.scan.selectionWorking") : state === "COMPLETED" ? copy("file.scan.completed") : stateLabel(state);
  const detail = active ? copy("file.scan.workingCopy")
    : state === "COMPLETED" ? detected ? copy("file.operation.detectedCopy") : copy(clean ? "file.operation.cleanCopy" : "scan.incomplete")
      : state === "PARTIAL" ? copy("file.operation.partialCopy")
        : state === "CANCELLED" ? copy("file.operation.cancelledCopy")
          : state === "INTERRUPTED" ? copy("file.operation.interruptedCopy")
            : state === "FAILED" || state === "UNAVAILABLE" ? copy("file.operation.failedCopy")
              : copy("file.scan.reviewCopy");
  const cancel = active ? `<button class="text-button" data-file-scan-cancel="${esc(operation.operation_id)}">${esc(copy("file.operation.cancel"))} ${icon("cancel")}</button>` : "";
  const scanKind = operation.mode === "SYSTEM" ? copy("file.operation.systemEyebrow") : operation.mode === "FOLDER" ? copy("file.operation.folderEyebrow") : copy("file.operation.fileEyebrow");
  const scope = operation.scope?.label || scanKind;
  const timestamp = active ? operation.started_at : operation.ended_at || operation.started_at;
  const whenLabel = active ? copy("file.operation.started") : copy("file.operation.completed");
  const operationTone = detected ? "critical" : clean ? "positive" : active || ["COMPLETED", "PARTIAL"].includes(state) ? "review" : state === "CANCELLED" ? "muted" : "critical";
  const skipped = Number(operation.skipped_count || 0) > 0 ? `<span>${esc(copy("file.operation.skipped", {count: operation.skipped_count}))}</span>` : "";
  return `<article class="file-security-operation ${active ? "is-active" : ""}" data-file-operation="${esc(operation.operation_id || "")}"><div class="operation-heading"><div><div class="eyebrow">${esc(active ? copy("file.operation.currentEyebrow") : copy("file.operation.lastEyebrow"))}</div><h3>${esc(label)}</h3><p>${esc(detail)}</p><p class="section-meta"><b>${esc(copy("file.operation.scope"))}</b> ${esc(scope)} \u00b7 <b>${esc(whenLabel)}</b> ${esc(recoveryTime(timestamp))}</p></div>${status(state, operationTone, {canonical:true})}</div>${active ? `<div class="progress-block indeterminate" role="progressbar" aria-label="${esc(label)}"><div class="progress-track"><span></span></div></div>` : ""}<div class="file-operation-counts"><span>${esc(copy("file.operation.inspected", {count: operation.files_inspected ?? "—"}))}</span><span>${esc(copy(operation.detection_count === 1 ? "scan.oneDetection" : "file.operation.detections", {count: operation.detection_count ?? "—"}))}</span><span>${esc(copy("file.operation.errors", {count: operation.error_count ?? "—"}))}</span>${skipped}</div>${cancel}</article>`;
}

function formatDefinitionAge(seconds) {
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`;
  const days = Math.floor(seconds / 86400), hours = Math.floor(seconds % 86400 / 3600);
  return [days && `${days} ${i18n.locale === "fr" ? "j" : "d"}`, (!days || hours) && `${hours} h`].filter(Boolean).join(" ");
}

function filesMarkup(data) {
  const loading = data.loading === true;
  const detectionsAvailable = !loading && (data.detections_state ?? data.state) === "AVAILABLE" && Array.isArray(data.detections);
  const detections = detectionsAvailable ? data.detections : [];
  const database = data.clamav;
  const verified = database?.definitions_state === "CURRENT"
    && Number.isSafeInteger(database.database_age_seconds)
    && database.database_age_seconds >= 0 && database.database_age_seconds <= 604800;
  const clamavState = database?.status === "CURRENT" && !verified ? "UNAVAILABLE" :
    String(database?.status || "UNAVAILABLE").toUpperCase();
  const scanAvailable = !loading && data.state === "AVAILABLE" && clamavState === "CURRENT" && Boolean(data.clamav?.engine_version);
  const arrival = !loading && data.arrival_scanning;
  const watching = arrival?.state === "WATCHING";
  const arrivalState = watching ? copy("file.watching") : stateLabel(arrival?.state);
  const queue = Number.isSafeInteger(arrival?.pending) && arrival.pending >= 0
    ? ` · ${arrival.pending} ${copy("file.arrivalPending")}` : "";
  const arrivalSummary = arrival ? `<div class="arrival-status">
    <strong>${esc(copy("file.arrivalState"))}</strong><span>${esc(arrivalState + queue)}</span>
    ${!watching && arrival.detail ? `<p>${esc(arrival.detail)}</p>` : ""}
  </div>` : "";
  const age = database?.database_age_seconds;
  const definitionAge = Number.isSafeInteger(age) && age >= 0
    ? formatDefinitionAge(age) : copy("ui.unavailable");
  const scannerFacts = (rows) => `<dl class="scanner-facts">${rows.map(([label, value]) =>
    `<div><dt>${esc(copy(label))}</dt><dd>${esc(value)}</dd></div>`).join("")}</dl>`;
  const clamav = loading
    ? scannerFacts([["file.definitions", copy("file.reading")], ["file.lastUpdate", copy("file.checkingStatus")]])
    : database
    ? scannerFacts([
        ["file.definitions", stateLabel(clamavState)],
        ["file.lastUpdate", localizedTime(database.database_timestamp)],
        ["file.updater", stateLabel(database.update_service_state)],
      ]) + (database.update_failure_state ? `<p class="muted">${esc(copy("file.updateRetry"))}</p>` : "")
      + technicalDisclosure(copy("file.scannerDetails"), "", [
        copy("file.engineDatabase", {engine: database.engine_version || copy("ui.unavailable"), database: database.database_version || copy("ui.unavailable")}),
        copy("file.definitionAge", {age: definitionAge}), database.detail, watching && arrival.detail,
      ].filter(Boolean).map(line => `<p>${esc(line)}</p>`).join(""))
    : emptyState(copy("file.scannerUnavailable"), copy("file.scannerUnavailableCopy"), "shield");
  const admin = data.administrator === true;
  const renderDetection = (item) => {
    const state = item.state === "DETECTED" && !item.quarantine_id && item.source_status === "MISSING" ? "SOURCE_MISSING" : String(item.state || "DETECTED").toUpperCase();
    const scanPath = state === "RESTORED" ? item.restore_staging_path :
      state === "DETECTED" && item.source_status === "PRESENT" ? item.original_path : null;
    const rescan = scanPath && scanAvailable && !data.active_scan && !fileSecurityState.starting
      ? `<button class="text-button" data-file-recheck="${esc(scanPath)}">${esc(copy("file.action.recheck"))} ${icon("refresh")}</button>`
      : "";
    const action = !admin ? "" : ["DETECTED", "QUARANTINE_FAILED"].includes(state)
      ? `<button class="text-button" data-file-quarantine="${esc(item.detection_id)}">${esc(copy("file.action.quarantine"))} ${icon("arrow")}</button>`
      : ["QUARANTINED", "RESTORE_FAILED"].includes(state)
        ? `<button class="text-button" data-file-restore="${esc(item.detection_id)}">${esc(copy("file.action.restore"))} ${icon("arrow")}</button><button class="text-button danger-text" data-file-delete="${esc(item.detection_id)}">${esc(copy("file.action.delete"))} ${icon("clean")}</button>`
        : state === "RESTORED"
          ? `<button class="text-button danger-text" data-file-delete="${esc(item.detection_id)}">${esc(copy("file.action.deleteCopy"))} ${icon("clean")}</button>`
        : ["DELETE_FAILED", "DELETE_PENDING"].includes(state)
          ? `<button class="text-button danger-text" data-file-delete="${esc(item.detection_id)}">${esc(copy("file.action.retryDelete"))} ${icon("clean")}</button>`
        : "";
    const reviewed = item.allowed_until && Date.parse(item.allowed_until) > Date.now();
    const eligible = admin && item.state === "DETECTED" && !item.quarantine_id
      && /^[a-f0-9]{64}$/.test(item.file_hash || "") && (reviewed || (item.source_status === "PRESENT" && item.exception_eligible === true
        && item.detection_name && item.detection_name !== "Known threat" && item.detection_name.length < 160));
    const review = eligible ? `<button class="text-button" data-file-review="${esc(item.detection_id)}"
      data-digest="${esc(item.file_hash)}" data-decision="${reviewed ? "REVOKE" : "ALLOW_24H"}"
      data-signature="${esc(item.detection_name)}" data-source="${esc(item.original_path)}">${esc(copy(reviewed ? "file.review.revoke" : "file.review.allow"))}</button>` : "";
    const durableDetail = reviewed ? " · " + copy("file.review.until", {time: localizedTime(item.allowed_until)})
      : state === "RESTORED" && item.restore_staging_path
      ? ` \u00b7 ${copy("file.restore.stagedAt", {path: item.restore_staging_path})}`
      : state.endsWith("FAILED") ? ` \u00b7 ${copy("file.action.notCompleted")}` : "";
    return `<article class="quarantine-row file-detection-row" data-detection-path="${esc(item.original_path || "")}"><div><strong>${esc(item.detection_name || copy("file.detection.unnamed"))}</strong><p>${esc(item.original_path || copy("file.detection.pathUnavailable"))}</p><small>${esc(copy("file.detection.detectedAt", {time: localizedTime(item.detected_at)}))} \u00b7 ${esc(item.scanner_version || "ClamAV")}${esc(durableDetail)}</small></div>${status(state, state === "DETECTED" || state === "QUARANTINED" ? "review" : state.endsWith("FAILED") ? "critical" : "muted", {canonical:true})}<div class="file-detection-actions">${action}${rescan}${review}</div></article>`;
  };
  const handled = (item) => ["QUARANTINED", "DELETED"].includes(String(item.state || "").toUpperCase());
  const allowed = detections.filter(item => item.allowed_until && Date.parse(item.allowed_until) > Date.now());
  const pendingDetections = detections.filter((item) => !handled(item) && !allowed.includes(item));
  const resolvedDetections = detections.filter(handled);
  const reviewCount = Number.isSafeInteger(data.detection_review_count)
    ? Math.max(data.detection_review_count, pendingDetections.length)
    : pendingDetections.length;
  const detectionRows = !detectionsAvailable
    ? emptyState(copy(loading ? "file.detections.loading" : "file.detections.unavailable"), copy(loading ? "ui.readingEvidence" : "file.detections.unavailableCopy"), "file")
    : reviewCount ? pendingDetections.map(renderDetection).join("") + (reviewCount > pendingDetections.length
      ? `<p class="section-meta">${esc(copy("file.detections.additional", {count: reviewCount - pendingDetections.length}))}</p>` : "")
      : emptyState(copy("file.detections.none"), copy("file.detections.noneCopy"), "file");
  const active = data.active_scan || null;
  const latest = data.latest_scan || null;
  const operation = active || latest ? fileSecurityOperationMarkup(active || latest) :
    loading ? emptyState(copy("file.reading"), copy("file.checkingStatus"), "activity") :
    data.state === "AVAILABLE" ? emptyState(copy("file.scan.none"), copy("file.scan.noneCopy"), "activity") :
    emptyState(copy("file.scan.statusUnavailable"), copy("scan.noReport"), "activity");
  const activity = (data.activity || []).filter((item) => /threat|scan|quarantine|restore|delete|safe open|sanit/i.test(`${item.title || ""} ${item.detail || ""}`));
  const safeOpen = `<div class="safe-open-controls"><input id="safe-open-path" type="text" placeholder="${esc(copy("file.safeOpen.placeholder"))}" aria-label="${esc(copy("file.safeOpen.pathLabel"))}">${actionButton(copy("file.safeOpen.choose"), copy("file.safeOpen.chooseDetail"), "secondary", "data-safe-open-pick", "folder")}${actionButton(copy("file.safeOpen.open"), copy("file.safeOpen.openDetail"), "primary", "data-safe-open", "lock")}</div><div class="workflow-feedback"><div id="safe-open-status" class="action-status" role="status" aria-live="polite">${esc(copy("file.safeOpen.noneSelected"))}</div><div class="inline-actions"><button class="text-button" data-provenance>${esc(copy("file.safeOpen.details"))} ${icon("arrow")}</button><button class="text-button" data-sanitize>${esc(copy("file.safeOpen.sanitize"))} ${icon("arrow")}</button></div><div id="provenance-status" class="action-status" role="status" aria-live="polite"></div></div>`;
  const protectionState = active && !reviewCount ? copy("scan.busy") : loading ? copy("file.protection.checking") : reviewCount ? copy("file.protection.review") : clamavState === "INITIALIZING" ? copy("file.protection.initializing") : clamavState === "UPDATING" ? copy("file.protection.updating") : !scanAvailable ? copy("file.protection.unavailable") : copy("file.protection.ready");
  const protectionCopy = active && !reviewCount ? copy("scan.busyCopy") : loading ? copy("file.protection.checkingCopy") : reviewCount ? copy("file.protection.reviewCopy") : clamavState === "INITIALIZING" ? copy("file.protection.initializingCopy") : clamavState === "UPDATING" ? copy("file.protection.updatingCopy") : !scanAvailable ? (data.state === "UNAVAILABLE" ? copy("file.protection.unavailableState") : copy("file.protection.updateRequired")) : copy("file.protection.readyCopy");
  const scanAttrs = scanAvailable && !active && !fileSecurityState.starting ? "" : 'disabled aria-disabled="true"';
  const unavailableHint = scanAvailable || loading ? "" : `<p class="action-status" role="status">${esc(copy("file.protection.disabledHint"))}</p>`;
  const scanActions = `<div class="file-scan-actions">${actionButton(copy("files.scanFile"), copy("file.scan.fileDetail"), "primary", `${scanAttrs} data-file-scan-file`, "file")}${actionButton(copy("files.scanFolder"), copy("file.scan.folderDetail"), "secondary", `${scanAttrs} data-file-scan-folder`, "folder")}${admin ? actionButton(copy("files.scanSystem"), copy("file.scan.systemDetail"), "secondary", `${scanAttrs} data-file-scan-system`, "shield") : data.state === "AVAILABLE" ? `<p class="scan-access-note">${icon("lock")}${esc(copy("file.adminHint"))}</p>` : ""}</div>`;
  const scanFeedback = `<div id="file-security-action-status" class="action-status" role="status" aria-live="polite">${esc(fileSecurityState.feedback)}</div>${unavailableHint}`;
  const scanSurface = `<section class="plain-section file-scan-surface"><div id="file-security-operation">${operation}</div></section>`;
  return `${pageHeader(copy("file.eyebrow"), copy("file.title"), copy("file.copy"), actionButton(copy("ui.refresh"), copy("file.refresh.detail"), "secondary", "data-refresh", "refresh"))}<section class="file-security-hero" data-scanner="${loading ? "loading" : reviewCount ? "review" : active ? "busy" : scanAvailable ? "current" : "unavailable"}"><div><div class="eyebrow">${esc(copy("file.protection.eyebrow"))}</div><h2>${esc(protectionState)}</h2><p>${esc(protectionCopy)}</p>${arrivalSummary}</div><div class="file-security-definitions">${clamav}</div>${scanActions}</section><div class="file-shortcuts"><button type="button" class="text-button" data-inspect-file>${icon("file")}${esc(copy("file.tools.title"))}${icon("arrow")}</button><span>${esc(copy("jump.inspectHint"))}</span>${resolvedDetections.length ? `<button type="button" class="text-button" data-vault>${icon("lock")}${esc(copy("jump.vault"))}${icon("arrow")}</button>` : ""}</div>${scanFeedback}${active ? scanSurface : ""}<section id="file-findings" class="plain-section"><div class="section-heading"><div><div class="eyebrow">${esc(copy("file.detections.eyebrow"))}</div><h2>${esc(copy("file.detections.title"))}</h2></div>${detectionsAvailable ? `<span class="section-meta">${esc(reviewCount)}</span>` : ""}</div><div class="file-detection-list">${detectionRows}</div>${allowed.length ? `<section class="plain-section"><h3>${esc(copy("file.review.title"))}</h3><p class="section-meta">${esc(copy("file.review.detail"))}</p>${allowed.map(renderDetection).join("")}</section>` : ""}${resolvedDetections.length ? technicalDisclosure(copy("design.files.resolved"), resolvedDetections.length, resolvedDetections.map(renderDetection).join("")) : ""}</section>${active ? "" : scanSurface}${technicalDisclosure(copy("file.tools.title"), "", `<div class="file-inspection"><div><h2>${esc(copy("file.tools.heading"))}</h2><p>${esc(copy("file.tools.copy"))}</p></div>${safeOpen}</div>`)}${technicalDisclosure(copy("file.activity.title"), activity.length, activity.length ? `<div class="activity-list">${activity.map(activityMarkup).join("")}</div>` : emptyState(copy("file.activity.none"), copy("file.activity.noneCopy"), "activity"))}`;
}

const connectionProviders = new Map([
  ["GeoClue", ["location", "privacy"]], ["DB-IP", ["country", "network"]],
  ["DNS", ["resolver", "resolver"]], ["Feodo", ["feodo", "shield"]],
  ["ClamAV", ["clam", "files"]], ["GitHub", ["github", "package"]],
  ["Flathub", ["flathub", "applications"]], ["NTP", ["clock", "clock"]]
]);

function connectionsMarkup(data) {
  const snapshot = data.connections || {};
  const labels = key => esc(copy("connections." + key));
  const state = ["current", "stale"].includes(snapshot.state) ? snapshot.state : "unavailable";
  const recent = state === "current";
  const rows = (data.disclosures || []).filter(item => connectionProviders.has(item.component)).map(item => {
    const [key, glyph] = connectionProviders.get(item.component);
    const match = snapshot.last?.[key];
    const valid = ["ALLOWED", "BLOCKED"].includes(match?.decision) && Number.isFinite(Date.parse(match?.at));
    const status = valid ? labels(match.decision === "ALLOWED" ? "allow" : "block") : labels(recent ? "empty" : "unknown");
    const detail = (label, text) => `<div><dt>${esc(copy(label))}</dt><dd>${text}</dd></div>`;
    return `<details class="connection-entry">
      <summary><span class="connection-icon">${icon(glyph)}</span>
        <span class="connection-name"><strong>${esc(item.component)}</strong><small>${labels(key + ".purpose")}</small></span>
        <span class="connection-when ${valid && recent ? "is-observed" : ""}">${status}${valid ? `<small>${esc(localizedTime(match.at))}</small>` : ""}</span>${icon("chevron")}</summary>
      <dl>${detail("connections.host", esc(item.endpoints))}
          ${detail("privacy.disclosure.trigger", labels(key + ".trigger"))}
          ${detail("privacy.disclosure.data", labels("upstream") + " " + labels(key + ".data"))}
          ${detail("connections.controls", labels(key + ".controls"))}</dl></details>`;
  }).join("");
  const country = snapshot.country;
  const known = typeof country?.enabled === "boolean";
  const writable = known && country.writable === true;
  const toggle = country?.enabled ? "pause" : "resume";
  const resolver = {adguard:"AdGuard", quad9:"Quad9", controld:"Control D"}[snapshot.resolver];
  const temporary = typeof snapshot.temporary === "boolean" ? labels(snapshot.temporary ? "yes" : "no") : labels("unknown");
  const heading = labels(state);
  return `<section class="connection-panel" aria-labelledby="connection-title">
    <div class="connection-heading"><div><div class="eyebrow">${labels("caption")}</div><h2 id="connection-title">${labels("title")}</h2></div>
      <button class="text-button" data-page="activity">${labels("activity")} ${icon("arrow")}</button></div>
    <div class="connection-facts"><div>${icon("resolver")}<span>${labels("resolver")}<strong>${typeof resolver === "string" && snapshot.transport === "DoT" ? esc(resolver) + " · DNS over TLS" : labels("unknown")}</strong></span></div>
      <div>${icon("network")}<span>${labels("temporary")}<strong>${temporary}</strong></span></div>
      <button class="text-button" data-page="network">${labels("dns")} ${icon("arrow")}</button></div>
    <div class="connection-setting"><div><h3>${labels("auto")}</h3><p>${labels("autoCopy")}</p>
      <small role="status" data-country-status>${privacyState.countryBusy ? labels("pending") : (privacyState.countryFeedback ? esc(privacyState.countryFeedback) + " · " : "") + labels(known ? country.enabled ? "on" : "paused" : "unknown")}</small></div>
      ${writable ? `<button class="secondary" data-country-refresh="${toggle}" ${privacyState.countryBusy ? "disabled" : ""}>${labels(toggle)}</button>` : ""}</div>
    <div class="connection-caption" data-readout="${state}"><h3>${heading}</h3><p>${labels("info")}</p></div>
    <div class="connection-list">${rows || labels("unavailable")}</div><p class="connection-retention">${labels("retain")}</p>
  </section>`;
}

async function changeCountryRefresh(button) {
  if (privacyState.countryBusy || !["pause","resume"].includes(button.dataset.countryRefresh)) return;
  const enabled = button.dataset.countryRefresh === "resume";
  const label = copy(enabled ? "connections.resume" : "connections.pause");
  if (!await confirmAction(label, copy("connections.confirm"), label) || !button.isConnected || privacyState.countryBusy) return;
  privacyState.countryBusy = true;
  privacyState.countryFeedback = "";
  beginButton(button, copy("connections.pending"));
  setStatus("[data-country-status]", copy("connections.pending"));
  try {
    const result = await invokeBounded("set_country_refresh", {enabled}, 130000);
    if (result?.ok !== true || result.enabled !== enabled) throw new Error();
    privacyState.countryFeedback = copy("connections.saved");
  } catch {
    privacyState.countryFeedback = copy("connections.failed");
  } finally {
    privacyState.countryBusy = false;
    pageCache.delete("privacy");
    if (currentPage === "privacy") {
      await loadPage("privacy", {force:true});
      app.querySelector("[data-country-refresh]")?.focus({preventScroll:true});
    }
    privacyState.countryFeedback = "";
  }
}

function privacyHistoryLabel(data) {
  return data.activity_state !== "AVAILABLE"
    ? copy("privacy.history.unavailable")
    : copy("privacy.history.summary", {count: (data.activity || []).length, max: data.max_activity_items || 0, days: data.retention_days || 0});
}

function sensorPreferenceMarkup(preferences) {
  const available = typeof preferences?.sensor_start === "boolean";
  const label = esc(copy("privacy.notifications.sensorStart"));
  return `<section class="sensor-preference">
    <div><h2>${esc(copy("privacy.notifications.title"))}</h2>
      ${available ? `<label for="sensor-start">${label}</label>` : `<span>${label}</span>`}
      <p id="sensor-explanation">${esc(copy("privacy.notifications.sensorCopy"))}</p>
    </div>
    ${available ? `<input id="sensor-start" role="switch" aria-describedby="sensor-explanation" type="checkbox" data-sensor-start-notifications ${preferences.sensor_start ? "checked" : ""}>` : ""}
    <p data-notification-preferences-status role="status" aria-live="polite">${available ? "" : esc(copy("privacy.notifications.unavailable"))}</p>
  </section>`;
}

function privacyMarkup(data) {
  const local = (data.local || []).map((row) => statusRow(row, true)).join("") || emptyState(copy("privacy.local.unavailable"), copy("privacy.local.unavailableCopy"), "privacy");
  const profileFacts = [data.identity, data.firewall, data.vpn, data.public_ip].filter(Boolean).map((row) => statusRow(row, true)).join("");
  const disclosures = (data.disclosures || []).filter(item => !connectionProviders.has(item.component)).map((item) => technicalDisclosure(item.component || copy("privacy.disclosure.service"), item.state || "", `<dl><div><dt>${esc(copy("privacy.disclosure.purpose"))}</dt><dd>${esc(item.purpose || copy("privacy.disclosure.notSupplied"))}</dd></div><div><dt>${esc(copy("privacy.disclosure.endpoints"))}</dt><dd>${esc(item.endpoints || copy("privacy.disclosure.none"))}</dd></div><div><dt>${esc(copy("privacy.disclosure.trigger"))}</dt><dd>${esc(item.trigger || copy("privacy.disclosure.notSupplied"))}</dd></div><div><dt>${esc(copy("privacy.disclosure.data"))}</dt><dd>${esc(item.data_disclosed || copy("privacy.disclosure.notSupplied"))}</dd></div><div><dt>${esc(copy("privacy.disclosure.retention"))}</dt><dd>${esc(item.retention || copy("privacy.disclosure.notSupplied"))}</dd></div>${item.disable_route ? `<div><dt>${esc(copy("privacy.disclosure.disable"))}</dt><dd>${esc(item.disable_route)}</dd></div>` : ""}</dl>`)).join("");
  const historyLabel = privacyHistoryLabel(data);
  const profile = String(data.profile?.value || "UNKNOWN").toLowerCase();
  const profileKey = `privacy.profile.${profile}`;
  const profileLabel = copy(profileKey) === profileKey ? copy("state.unknown") : copy(profileKey);
  const normalizedProfile = profile.toUpperCase();
  const profilePending = privacyState.profilePending || "";
  const profileBusy = Boolean(profilePending);
  const localBusy = Boolean(privacyState.localActionPending);
  const actionBusy = profileBusy || localBusy;
  const profileButton = (value, labelKey, detailKey, glyph) => `<button class="profile-choice" data-profile="${value}" aria-pressed="${value.toUpperCase() === normalizedProfile}"${actionBusy ? ' disabled aria-disabled="true"' : ''}><span class="profile-choice-heading"><span class="action-label">${esc(copy(labelKey))}</span>${value.toUpperCase() === normalizedProfile ? `<small>${esc(copy("design.privacy.current"))}</small>` : ""}</span><span class="profile-choice-copy">${esc(copy(`design.privacy.${value.toLowerCase()}`))}</span></button>`;
  return `${pageHeader(copy("privacy.eyebrow"), copy("nav.privacy"), "", actionButton(copy("ui.refresh"), copy("privacy.refresh.detail"), "secondary", "data-refresh", "refresh"))}${connectionsMarkup(data)}${sensorPreferenceMarkup(data.notification_preferences)}<section class="plain-section privacy-profile" data-privacy-profile-state data-profile-current="${esc(normalizedProfile)}" data-profile-pending="${esc(profilePending)}" aria-busy="${profileBusy ? "true" : "false"}"><div class="section-heading"><div><div class="eyebrow">${esc(copy("privacy.profile.eyebrow"))}</div><h2>${esc(copy("design.privacy.choose"))}</h2><p>${esc(copy("design.privacy.scope"))}</p></div></div><div class="profile-commands">${profileButton("Standard", "privacy.profile.standard", "privacy.profile.standardDetail", "network")}${profileButton("Private", "privacy.profile.private", "privacy.profile.privateDetail", "privacy")}${profileButton("Travel", "privacy.profile.travel", "privacy.profile.travelDetail", "travel")}</div><div id="profile-action-status" class="action-status" role="status" aria-live="polite">${esc(privacyState.feedbackScope === "profile" ? privacyState.feedback : "")}</div><div class="privacy-observed"><h3>${esc(copy("design.privacy.measured"))}</h3><div class="profile-facts">${profileFacts}</div></div></section><section class="privacy-contract"><div><div class="eyebrow">${esc(copy("privacy.local.eyebrow"))}</div><h2>${esc(copy("privacy.local.title"))}</h2><p>${esc(copy("privacy.local.copy"))}</p></div>${technicalDisclosure(copy("design.privacy.localDetails"), "", local)}<aside><div class="eyebrow">${esc(copy("privacy.history.eyebrow"))}</div><p>${esc(historyLabel)}</p><div id="action-status" data-privacy-action-status class="action-status" role="status" aria-live="polite">${esc(privacyState.feedbackScope === "local" ? privacyState.feedback : "")}</div><div class="action-stack">${actionButton(copy("privacy.export"), copy("privacy.export.detail"), "primary", `data-action="export"${actionBusy ? " disabled aria-disabled=\"true\"" : ""}`, "export")}${actionButton(copy("privacy.clear"), copy("privacy.clear.detail"), "secondary", `data-action="clear"${actionBusy ? " disabled aria-disabled=\"true\"" : ""}`, "clean")}</div></aside></section><section class="plain-section"><div class="section-heading"><div><div class="eyebrow">${esc(copy("privacy.disclosure.eyebrow"))}</div><h2>${esc(copy("connections.other"))}</h2></div></div>${disclosures || emptyState(copy("privacy.disclosure.empty"), copy("privacy.disclosure.emptyCopy"), "privacy")}</section>`;
}

function updateProviderAvailability(data) {
  const states = Object.values(data?.providers || {}).map((item) => String(item?.state || "UNKNOWN").toUpperCase());
  const transactionStates = Array.isArray(data?.transaction?.provider_results)
    ? data.transaction.provider_results.map((item) => String(item?.state || "UNKNOWN").toUpperCase()).filter((state) => ["DEGRADED", "UNAVAILABLE"].includes(state))
    : [];
  states.push(...transactionStates);
  const unavailable = states.filter((state) => state === "UNAVAILABLE").length;
  const degraded = states.filter((state) => state === "DEGRADED").length;
  const available = states.filter(state => state === "AVAILABLE").length;
  if (!states.length || unavailable === states.length) return "UNAVAILABLE";
  if (degraded || unavailable || available !== states.length) return "DEGRADED";
  return "AVAILABLE";
}

function updateTransactionHasProviderFailure(data) {
  return Array.isArray(data?.transaction?.provider_results)
    && data.transaction.provider_results.some((item) => ["DEGRADED", "UNAVAILABLE"].includes(String(item?.state || "").toUpperCase()));
}

let reviewedFirmware = null;
let firmwareTimer = null;
let updateCommandBusy = false;

function updatePresentation(data) {
  const transaction = data?.transaction || {};
  const phase = String(transaction.phase || "IDLE").toUpperCase();
  const records = Array.isArray(data?.records) ? data.records : [];
  const held = records.filter(item => item?.metadata?.compatibility_hold === true);
  const available = records.filter(item => item?.update_available === true && !item.metadata?.compatibility_hold);
  const ordinaryCount = available.filter(item => item.category !== "firmware").length;
  const driverIssues = records.filter((item) => item?.metadata?.driver_support === true && item?.metadata?.resolution === "UNRESOLVED");
  const snapshotRefreshing = data?.snapshot_refreshing === true;
  const providerState = updateProviderAvailability(data);
  const transactionProviderFailure = updateTransactionHasProviderFailure(data);
  let state = phase;
  // This is the single precedence rule for the Updates surface. A live check
  // or transaction is current work; availability then outranks old terminals.
  if (snapshotRefreshing) state = "CHECKING";
  else if (UPDATE_ACTIVE_PHASES.includes(phase)) state = phase;
  else if (phase === "READY_TO_RESTART") state = "READY_TO_RESTART";
  else if (phase === "FAILED" || transaction.error) state = "FAILED";
  else if (available.length) state = phase === "RESOLVED" ? "RESOLVED" : "AVAILABLE";
  else if (!Array.isArray(data?.records) || data?.snapshot_error || transactionProviderFailure || ["DEGRADED", "UNAVAILABLE"].includes(providerState)) {
    state = providerState === "UNAVAILABLE" ? "UNAVAILABLE" : "DEGRADED";
  }
  else if (driverIssues.length) state = "REVIEW";
  else if (held.length) {
    const securityHold = held.some(item => item.security_relevance === "SECURITY_FIX");
    state = securityHold && !["QUIET","NOTIFY"].includes(data.update_window) ? "REVIEW" : "HELD";
  }
  else if (phase === "COMPLETE") state = "COMPLETE";
  else if (phase === "CANCELLED") state = "CANCELLED";
  else if (phase === "IDLE") state = "CURRENT";
  const presentation = UPDATE_PHASE_PRESENTATION[state] || UPDATE_PHASE_PRESENTATION.IDLE;
  const overdue = ["AVAILABLE", "RESOLVED"].includes(state) && data.update_window === "REVIEW"
    && available.some(item => item.provider === "DNF5" && item.category === "system");
  const action = state === "FAILED" && transaction.restart_required === "REQUIRED"
    ? "restart"
    : presentation.action === "apply" && !available.some(item => item.category !== "firmware")
      ? "check"
      : presentation.action;
  return {
    ...presentation,
    stateKey: overdue ? "updates.phase.review" : presentation.stateKey,
    action,
    phase,
    state,
    available,
    held, ordinaryCount,
    availableCount: available.length,
    driverIssues,
    providerState,
    snapshotRefreshing,
    transactionActive: UPDATE_ACTIVE_PHASES.includes(phase),
    terminal: UPDATE_TERMINAL_PHASES.includes(phase) || ["CURRENT", "HELD", "REVIEW", "AVAILABLE", "DEGRADED", "UNAVAILABLE"].includes(state),
    progressKey: snapshotRefreshing ? "updates.phase.checking" : presentation.stateKey,
  };
}

function refreshOverviewDetails(request) {
  void readOverviewIncidents(request);
  invokeBounded("get_overview_activity", undefined, 5000)
    .then(value => updateOverviewActivity(value, request))
    .catch(() => updateOverviewActivity({activity: [], activity_state: "UNAVAILABLE"}, request));
}

async function readOverviewIncidents(sequence) {
  const target = app.querySelector(".incident-brief");
  if (!target) return;
  const value = await invokeBounded("get_behavioral_intelligence",
    {filters: {view:"incident_brief", limit:1}}, 5000).catch(() => null);
  if (currentPage !== "overview" || requestSequence !== sequence || !target.isConnected) return;
  target.innerHTML = window.GREYWARD_BEHAVIORAL.incidentBrief(value);
  target.setAttribute("aria-busy", "false");
  target.onclick = event => {
    const button = event.target.closest("[data-open-case],[data-brief-history]");
    if (button) void followSecurityNavigation("history|" + (button.dataset.openCase || ""));
  };
}

function overviewActivitySection(overview, digest = {}) {
  const digestState = digest.source_state?.state;
  const state = digestState && digestState !== "AVAILABLE" ? digestState
    : Array.isArray(digest.recent_activity) ? "AVAILABLE" : overview.activity_state || "UNAVAILABLE";
  const activity = state === "AVAILABLE" ? overviewActivity(overview, digest) : [];
  const body = state === "LOADING" ? `<div role="status">${emptyState(copy("loading.status"), copy("ui.readingEvidence"), "activity")}</div>`
    : state !== "AVAILABLE" ? emptyState(copy("overview.activity.unavailable.title"), copy("overview.activity.unavailable.copy"), "activity")
    : activity.length ? `<div class="activity-list">${activity.slice(0, 5).map(activityMarkup).join("")}</div>`
    : emptyState(copy("overview.activity.empty.title"), copy("overview.activity.empty.copy"), "activity");
  return `<details class="technical-disclosure overview-section activity-section"><summary><span>${esc(copy("overview.activity.title"))}</span></summary>${body}</details>`;
}
function updateOverviewActivity(value, sequence) {
  if (currentPage !== "overview" || requestSequence !== sequence) return;
  const cached = pageCache.get("overview"), target = app.querySelector(".activity-section");
  if (!cached || !target) return;
  cached.data = {...cached.data, ...value};
  // Retain the disclosure itself so its focus/open state survives this read.
  const template = document.createElement("template");
  template.innerHTML = overviewActivitySection(cached.data, cached.data.security_digest || {});
  const next = template.content.querySelector(".activity-section");
  target.querySelectorAll(":scope > :not(summary)").forEach(node => node.remove());
  [...next.children].filter(node => node.tagName !== "SUMMARY").forEach(node => target.append(node));
}

function overviewActivity(overview, digest) {
  // An empty authoritative digest is a valid result, not a request for old history.
  return Array.isArray(digest.recent_activity)
    ? digest.recent_activity.map((item) => ({...item, detail: item.summary}))
    : (overview.activity || []);
}

function updateHistoryMarkup(items) {
  const ordered = [...items].sort((a, b) => (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0));
  const row = (item) => `<article class="activity-row update-history-row" data-update-history-row><span class="activity-icon">${icon("updates")}</span><div><strong>${esc(item.name || item.identity || copy("updates.history.unnamed"))}</strong><p>${esc(updateHistoryVersionLine(item))} \u00b7 ${esc(copy(updateHistoryResultKey(item.result)))}</p><small>${esc(item.provider || copy("updates.item.system"))}${item.source ? ` \u00b7 ${esc(item.source)}` : ""}</small></div><time>${esc(localizedTime(item.timestamp, copy("ui.unknown")))}</time></article>`;
  return ordered.slice(0, 5).map(row).join("")
    + (ordered.length > 5 ? technicalDisclosure(copy("updates.history.older"), ordered.length - 5, ordered.slice(5).map(row).join("")) : "");
}

function updateHistoryResultKey(result) {
  const normalized = String(result || "UNKNOWN").toUpperCase();
  return normalized === "SUCCESS" ? "updates.history.result.success" : normalized === "FAILURE" ? "updates.history.result.failure" : normalized === "CANCELLED" ? "updates.history.result.cancelled" : "updates.history.result.unknown";
}

function updateHistoryVersionLine(item) {
  const previous = item?.previous_version;
  const next = item?.new_version;
  if (previous && next) return copy("updates.history.versions", {previous, next});
  if (next) return copy("updates.history.resultOnly", {next});
  if (previous) return copy("updates.history.previousOnly", {previous});
  return copy("updates.history.versionsUnavailable");
}

function updatesMarkup(data) {
  const transaction = data.transaction || {};
  const presentation = updatePresentation(data);
  const {driverIssues, snapshotRefreshing} = presentation;
  const firmwareItems = presentation.available.filter(item => item.category === "firmware");
  const available = presentation.available.filter(item => item.category !== "firmware");
  const firmwareOnly = firmwareItems.length && !available.length && ["AVAILABLE","RESOLVED"].includes(presentation.state);
  if (reviewedFirmware && (!firmwareItems.length || presentation.busy || presentation.action === "restart"
      || Date.now() >= reviewedFirmware.deadline || performance.now() >= reviewedFirmware.until)) discardFirmwareReview();
  const heroState = copy(firmwareOnly ? "firmware.only" : presentation.stateKey);
  const prepared = presentation.state === "READY_TO_RESTART" && /^dnf5-[0-9]{1,39}$/.test(transaction.id);
  const recheck = prepared ? actionButton(copy("updates.recheck"), copy("updates.recheck.detail"), "secondary",
    `data-update-recheck="${esc(transaction.id)}"`, "refresh") : "";
  const heroMessage = prepared && transaction.error ? transaction.error
    : presentation.state === "FAILED" && transaction.error
    ? transaction.error
    : presentation.state === "READY_TO_RESTART" && transaction.recovery_point_status === "VALID"
      ? copy("updates.message.restartSafe")
      : presentation.transactionActive && transaction.current_item
        ? transaction.current_item
        : presentation.state === "REVIEW" && driverIssues.length
          ? copy("updates.driver.unresolvedCount", {count: driverIssues.length})
          : copy(firmwareOnly ? "firmware.separate" : presentation.messageKey);
  const action = presentation.action === "none" ? actionButton(copy("updates.action.checking"), copy("updates.action.checkingDetail"), "secondary", 'disabled aria-disabled="true"', "updates")
    : presentation.action === "apply" ? actionButton(copy("updates.action.all"), copy("updates.action.allDetail"), "primary", "data-update-apply", "updates")
      : presentation.action === "restart" ? actionButton(copy("updates.restart"), copy("updates.action.restartDetail"), "primary", "data-update-restart", "updates")
        : presentation.action === "cancel-or-none" && transaction.cancellable === true ? actionButton(copy("ui.cancel"), copy("updates.action.cancelDetail"), "secondary", "data-update-cancel", "clean")
          : presentation.action === "cancel-or-none" ? `<span>${esc(copy("updates.message.notCancellable"))}</span>`
            : actionButton(copy("updates.check"), copy("updates.action.checkDetail"), "secondary", "data-update-resolve", "updates");
  const percent = progressPercent(transaction);
  const progress = presentation.progress ? `<div class="progress-block ${percent !== null && presentation.transactionActive ? "" : "indeterminate"}" role="progressbar" aria-label="${esc(copy(presentation.progressKey))}" aria-valuemin="0" aria-valuemax="100"${percent !== null && presentation.transactionActive ? ` aria-valuenow="${percent}"` : ""}><div class="progress-track"><span${percent !== null && presentation.transactionActive ? ` style="width:${percent}%"` : ""}></span></div><p role="status" aria-live="polite">${esc(copy(presentation.progressKey))}</p></div>` : "";
  const reviewAllowed = !presentation.busy && presentation.action !== "restart";
  const firmwareReview = firmwareItems.length ? `<section class="update-manifest firmware-offers">
    <div class="section-heading"><h2>${esc(copy("firmware.section"))}</h2></div>
    ${!firmwareOnly ? `<p>${esc(copy("firmware.separate"))}</p>` : ""}
    ${reviewAllowed ? `<div data-firmware-panel>${firmwareReviewMarkup()}</div>` : ""}
    ${technicalDisclosure(copy("firmware.discovery"), firmwareItems.length, firmwareItems.map(item =>
      `<article class="update-row"><div><h3>${esc(item.name || copy("ui.unknown"))}</h3>
        <p>${esc(copy("updates.item.versions",{current:item.current_version || copy("ui.unknown"),
          available:item.available_version || copy("ui.unknown"),restart:""}))}</p></div></article>`).join(""))}
    </section>` : "";
  const providerRows = Object.entries(data.providers || {}).map(([name, item]) => statusRow({label:name, value:item.state || "UNKNOWN", tone:item.state, detail:item.reason || copy("updates.provider.noDetails")}, true)).join("");
  const providerResultRows = Array.isArray(transaction.provider_results) ? transaction.provider_results.map((item) => {
    const state = String(item?.state || "UNKNOWN").toUpperCase();
    const detail = [item?.reason, item?.detail].filter(Boolean).join(" ") || copy("updates.provider.noDetails");
    return statusRow({label:`${item?.provider || copy("updates.item.system")} \u00b7 last operation`, value:state, tone:state === "SUCCESS" ? "positive" : state === "DEGRADED" || state === "UNAVAILABLE" ? "review" : "muted", detail}, true);
  }).join("") : "";
  const groups = updatePackageGroups(available);
  const sections = Object.entries(groups).filter(([, items]) => items.length);
  const updateRows = sections.map(([key, items], index) => {
    const pages = [];
    for (let start = 0; start < items.length; start += UPDATE_PAGE_SIZE) {
      const end = Math.min(start + UPDATE_PAGE_SIZE, items.length);
      const range = items.length > UPDATE_PAGE_SIZE ? `${start + 1}–${end} / ${items.length}` : items.length;
      const first = !index && !start;
      const defer = !first && available.length > UPDATE_PAGE_SIZE;
      pages.push(`<details class="technical-disclosure package-group" data-view-key="packages-${key}-${start}" data-package-group="${key}"${first ? " open" : ""}${defer ? ` data-package-offset="${start}"` : ""}>
        <summary><span>${esc(copy("updates.group." + key))}</span><span class="section-meta">${range}</span></summary>
        <div>${defer ? "" : items.slice(start, end).map(packageRow).join("")}</div>
      </details>`);
    }
    return pages.join("");
  }).join("");
  const driverIssueRows = driverIssues.map((item) => `<article class="update-row"><div><span class="eyebrow">${esc(copy("updates.driver.reviewEyebrow"))}</span><h3>${esc(item.name || copy("updates.item.unnamed"))}</h3></div>${status("REVIEW", "review", {canonical:true})}<p>${esc(copy("updates.driver.unresolved"))}</p></article>`).join("");
  const history = Array.isArray(data.history) ? updateHistoryMarkup(data.history)
    : emptyState(copy("updates.history.unavailable"), copy("updates.history.retry"), "history");
  const availableSection = available.length
    ? `<section class="update-manifest"><div class="section-heading"><div><h2>${esc(copy("updates.available.count", {count: available.length}))}</h2></div></div>${updateRows}</section>`
    : "";
  const driverIssueSection = driverIssues.length
    ? `<section class="update-manifest"><div class="section-heading"><div><div class="eyebrow">${esc(copy("updates.driver.eyebrow"))}</div><h2>${esc(copy("updates.driver.unresolvedCount", {count: driverIssues.length}))}</h2></div></div>${driverIssueRows}</section>`
    : "";
  const heldSection = presentation.held.length ? technicalDisclosure(copy("updates.held"), presentation.held.length,
    `<p>${esc(copy("updates.held.detail"))}</p>` + presentation.held.map(packageRow).join("")) : "";
  const coverageGap = available.length && (presentation.providerState !== "AVAILABLE" || data.snapshot_error)
    ? `<p class="source-warning">${esc(copy("updates.message.degraded"))}</p>` : "";
  const sources = (providerRows || providerResultRows) ? `${providerRows}${providerResultRows}` : emptyState(copy("updates.sources.empty"), copy("updates.sources.emptyCopy"), "updates");
  const diagnostic = transaction.details && ["FAILED", "DEGRADED"].includes(presentation.state)
    ? `<details class="technical-disclosure update-diagnostic"><summary>${esc(copy("updates.diagnostic.title"))}</summary><p>${esc(transaction.details)}</p></details>`
    : "";
  return `${pageHeader(copy("updates.eyebrow"), copy("nav.updates"), "", actionButton(copy("ui.refresh"), copy("updates.refresh.detail"), "secondary", "data-updates-refresh", "refresh"))}<section class="transaction-field" data-update-state="${esc(presentation.state)}" data-update-available-count="${available.length}"><div><div class="eyebrow">${esc(copy("updates.status.eyebrow"))}</div><h2>${esc(heroState)}</h2><p data-update-status role="status" aria-live="polite">${esc(heroMessage)}</p>${coverageGap}${progress}${diagnostic}</div><aside>${action}${recheck}${!prepared && presentation.ordinaryCount ? `<span>${esc(copy(presentation.ordinaryCount === 1 ? "updates.oneReady" : "updates.available.short", {count: presentation.ordinaryCount}))}</span>` : ""}</aside></section>${firmwareReview}${availableSection}${heldSection}${driverIssueSection}${technicalDisclosure(copy("updates.sources.title"), Object.keys(data.providers || {}).length, sources)}<section class="plain-section journal-section"><div class="section-heading"><div><div class="eyebrow">${esc(copy("updates.history.eyebrow"))}</div><h2>${esc(copy("updates.history.title"))}</h2></div></div>${history || emptyState(copy("updates.history.empty"), copy("updates.history.emptyCopy"), "activity")}</section>`;
}

function progressPercent(transaction) {
  const value = transaction.progress;
  return Number.isFinite(value) && value >= 0 && value <= 100 ? value : null;
}

function updatePackageGroups(available) {
  // A package can be held, or have separate firmware approval. Only group
  // items covered by Update all. Provider decisions stay authoritative.
  const groups = {security: [], apps: [], system: []};
  for (const item of available) {
    const group = item.security_relevance === "SECURITY_FIX" ? "security"
      : item.category === "application" ? "apps" : "system";
    groups[group].push(item);
  }
  return groups;
}

function packageRow(item) {
  const version = (item, value) => (item.provider === "DNF5"
    ? String(value || "").replace(/^0:/, "") : value) || copy("ui.unknown");
  const driver = item.metadata?.driver_support === true;
  const source = driver ? copy("updates.driver.eyebrow")
    : `${item.category || copy("updates.item.unnamed")} · ${item.provider || copy("updates.item.system")}`;
  const advisory = item.security_relevance === "SECURITY_FIX" && Array.isArray(item.metadata?.advisories)
    ? item.metadata.advisories.find(entry => entry?.type === "security" && typeof entry.name === "string")
    : null;
  const hold = item.metadata?.compatibility_hold && item.metadata.hold_source;
  const reason = hold === "DESKTOP" ? copy("updates.held.desktop")
    : hold === "DNF5" ? copy("updates.held.solver") : "";
  const detail = advisory ? advisory.name : item.provider === "Flatpak"
    ? [item.source, item.metadata?.branch].filter(Boolean).join(" · ") : "";
  const current = version(item, item.current_version), next = version(item, item.available_version);
  const change = driver
    ? esc(copy("updates.driver.required", {package: item.metadata.package_name || copy("ui.unknown")}))
    : `<span class="sr-only">${esc(copy("updates.item.versions", {current, available: next, restart: ""}))}</span>
       <span class="package-change" aria-hidden="true"><span>${esc(current)}</span><span>→</span><strong>${esc(next)}</strong></span>`;
  return `<article class="update-row package-row">
    <div><h3>${esc(item.name || copy("updates.item.unnamed"))}</h3>
    <span class="package-source">${esc(source)}${detail ? " · " + esc(detail) : ""}${reason ? " · " + esc(reason) : ""}</span></div>
    <p>${change}${item.reboot_required === true ? esc(copy("updates.item.restart")) : ""}</p>
  </article>`;
}

// Large inventories provide native summaries immediately. Materialize a closed
// page once, from the same reviewed snapshot, without another provider call.
function bindPackagePages() {
  const deferred = app.querySelectorAll("details[data-package-offset]");
  if (!deferred.length) return;
  const snapshot = pageCache.get("updates")?.data;
  if (!snapshot) return;
  let groups;
  for (const page of deferred) {
    const populate = () => {
      if (!page.open || !page.isConnected) return;
      groups ??= updatePackageGroups(updatePresentation(snapshot).available.filter(item => item.category !== "firmware"));
      const start = Number(page.dataset.packageOffset);
      page.querySelector("div").innerHTML = groups[page.dataset.packageGroup].slice(start, start + UPDATE_PAGE_SIZE).map(packageRow).join("");
      page.removeEventListener("toggle", populate);
    };
    page.addEventListener("toggle", populate);
    populate();
  }
}

function contextNavigation(page) {
  const systemPages = ["system", "devices", "evidence"];
  if (systemPages.includes(page)) {
    const items = [["evidence", "route.evidence"], ["devices", "workspace.devices"]];
    return `<nav class="context-navigation" aria-label="${esc(t("system.title"))}">${items.map(([id, key]) => `<button class="${page === id ? "active" : ""}" data-page="${id}" aria-current="${page === id ? "page" : "false"}">${esc(t(key))}</button>`).join("")}</nav>`;
  }
  if (["network", "threats", "network-rules"].includes(page)) {
    const items = [["network", "network.protection"], ["network-rules", "network.rules.title"], ["threats", "network.threats"]];
    return `<nav class="context-navigation" aria-label="${esc(t("nav.network"))}">${items.map(([id, key]) => `<button class="${page === id ? "active" : ""}" data-page="${id}" aria-current="${page === id ? "page" : "false"}">${esc(t(key))}</button>`).join("")}</nav>`;
  }
  return "";
}
function renderContent(page, data) {
  const route = normalizePage(page);
  let content;
  if (route === "overview") content = overviewMarkup(data.overview || data, data.security_digest || {}, data.guard);
  else if (route === "network") content = networkProtectionMarkup(data);
  else if (route === "network-rules") content = networkRules ? networkRules.markup() : pageFailure("Network rule editor is unavailable.");
  else if (route === "applications") content = applicationProductMarkup(data);
  else if (route === "protected-data") content = protectedDataMarkup(data);
  else if (route === "devices") content = devicesMarkup(data);
  else if (route === "evidence") content = evidenceMarkup(data);
  else if (route === "files") content = filesMarkup(data);
  else if (route === "privacy") content = privacyMarkup(data);
  else if (route === "updates") content = updatesMarkup(data);
  else if (route === "activity") content = networkActivityMarkup(data);
  else if (route === "history") content = securityHistoryMarkup(data);
  else if (route === "recovery") content = recoveryProductMarkup(data);
  else if (route === "threats") content = threatProtectionMarkup(data);
  else content = overviewMarkup(data);
  if (["applications", "protected-data"].includes(route)) armGuardExpiry(route, data);
  return `${contextNavigation(route)}${content}`;
}

function clearGuardExpiry() {
  if (guardExpiryTimer) window.clearTimeout(guardExpiryTimer);
  guardExpiryTimer = null;
}

function scheduleGuardExpiry(route, value, repaint) {
  clearGuardExpiry();
  const deadlines = [value.coverage, value.envelope].filter(applicationSecurity.live)
    .map(item => Date.parse(item.fresh_until));
  if (applicationSecurity.locksCurrent(value.locks)) deadlines.push(value.locks.checked + 20000);
  if (!deadlines.length) return;
  const sequence = requestSequence;
  guardExpiryTimer = window.setTimeout(() => {
    guardExpiryTimer = null;
    if (currentPage !== route) return;
    if (requestSequence !== sequence) {
      // An in-place refresh kept the old page visible past its lease.
      // Withdraw it without issuing another read or cancelling the pending one.
      mountPage(pageLoading(route), {busy:true});
      bindPageLinks();
      return;
    }
    repaint();
  }, Math.max(0, Math.min(...deadlines) - Date.now()) + 2);
}

function armGuardExpiry(route, data) {
  scheduleGuardExpiry(route, data.guard || data, () => {
    const frame = app.querySelector(".content-frame");
    if (!frame) return;
    const view = captureViewState();
    // A pending/failed provider refresh cannot extend cached evidence. Lose
    // expired authority; the visible-route watcher will request a fresh read.
    frame.innerHTML = renderContent(route, data);
    bindContent(); restoreViewState(view);
    // Expiring passive evidence is not a failed owner operation. The
    // updated panel already reports unavailable evidence in place.
  });
}

function updateGuardWorkspace(route, sequence, data) {
  if (currentPage !== route || requestSequence !== sequence || document.hidden) return;
  const previous = pageCache.get(route)?.data;
  pageCache.set(route, {data, loadedAt: Date.now()});
  const frame = app.querySelector(".content-frame");
  if (!frame) return;
  const before = previous?.guard || previous, after = data.guard || data;
  // Unchanged fresh evidence keeps search, open detail, focus and forms intact.
  // A changed or previously expired projection must repaint its actual state.
  if (previous && previous.providerPending === data.providerPending
      && applicationSecurity.live(before?.coverage) && applicationSecurity.live(before?.envelope)
      && applicationSecurity.presentationKey(before) === applicationSecurity.presentationKey(after)) {
    armGuardExpiry(route, data);
    return;
  }
  const state = captureViewState(), scroll = readPageScrollPosition();
  frame.innerHTML = renderContent(route, data);
  bindContent(); restoreViewState(state); applyPageScroll(scroll);
}

function updateGuardOverview(value, sequence) {
  if (currentPage !== "overview" || requestSequence !== sequence) return;
  const target = app.querySelector("#guard-overview");
  if (!target) return;
  const cached = pageCache.get("overview");
  const previous = cached?.data?.guard;
  const unchanged = previous && applicationSecurity.live(previous.coverage)
    && applicationSecurity.live(value?.coverage)
    && applicationSecurity.presentationKey(previous) === applicationSecurity.presentationKey(value);
  if (cached) cached.data = {...cached.data, guard: value};
  if (cached && !unchanged) {
    const template = document.createElement("template");
    template.innerHTML = overviewMarkup(cached.data.overview || cached.data, cached.data.security_digest || {}, value);
    // Replace the domain heading together with its list. Its action changes
    // position when a finding displaces the healthy overview shortcut.
    let view;
    for (const selector of [".overview-brief", "[data-overview-findings]", ".domain-section", "#guard-overview"]) {
      const current = app.querySelector(selector);
      const next = template.content.querySelector(selector);
      if (!current || !next || current.isEqualNode(next)) continue;
      view ??= captureViewState();
      current.replaceWith(next);
      next.querySelectorAll("[data-review-updates]").forEach(button => button.addEventListener("click", reviewUpdates));
      next.querySelectorAll("[data-page]").forEach(button => button.addEventListener("click", () => loadPage(button.dataset.page)));
    }
    if (view) restoreViewState(view);
  }
  scheduleGuardExpiry("overview", value, () => {
    const renewed = {...value};
    if (!applicationSecurity.live(value.coverage)) renewed.coverage = {source_state:{state:"UNAVAILABLE"}};
    if (!applicationSecurity.locksCurrent(value.locks)) renewed.locks = null;
    updateGuardOverview(renewed, sequence);
  });
}

function watchGuardWorkspace(route, sequence) {
  if (stopGuardWatch) stopGuardWatch();
  stopGuardWatch = applicationSecurity.watch(route === "overview" ? "coverage" : route === "protected-data" ? "resources" : "applications", value => {
    if (currentPage !== route || requestSequence !== sequence) return;
    if (route === "overview") {
      updateGuardOverview(value, sequence);
    } else {
      const existing = pageCache.get(route)?.data;
      if (existing) updateGuardWorkspace(route, sequence, route === "applications" ? {...existing, guard: value} : value);
    }
  }, () => !document.hidden && !lockBusy && currentPage === route && requestSequence === sequence,
    () => app.querySelectorAll(".guard-items [data-guard-search]").length);
}

function getPageData(page, force = false) {
  const key = page === "history" ? `history:${JSON.stringify(securityHistory.filters())}` : page;
  if (force) pageDataRequests.delete(key);
  const existing = pageDataRequests.get(key);
  if (existing) return existing;
  const initialOverview = page === "overview" && !window.__greywardStartupOverviewRequested;
  if (initialOverview) {
    window.__greywardStartupOverviewRequested = true;
    startupMarkOnce("initial_overview_request_start");
  }
  const request = page === "network-rules" ? networkRules.load()
    : page === "protected-data" ? applicationSecurity.load("resources")
    : page === "applications" ? applicationSecurity.load("applications").then(guard => ({guard, providerPending: true}))
    : page === "history" ? securityHistory.read(force)
    : page === "recovery" ? invokeBounded("get_recovery_workspace", undefined, 25000)
    : page === "activity" ? readNetworkActivity()
        .catch(() => ({state: "UNAVAILABLE", reset: true, session_id: null, events: [], summary: {}}))
    : page === "privacy" ? Promise.all([invokeBounded("get_privacy", undefined, 12000), invokeBounded("get_notification_preferences", undefined, 5000).catch(() => null),
        invokeBounded("get_privacy_connections", undefined, 4000).catch(() => null)
      ]).then(([data, preferences, connections]) => ({...data, notification_preferences: preferences, connections}))
    : page === "overview"
      ? Promise.all([invokeBounded("get_overview", undefined, 9000), applicationSecurity.overview()])
        .then(([overview, guard]) => ({...overview, guard}))
      : invokeBounded(page === "files" ? "get_filesecurity" : page === "network" ? "get_network_protection" : page === "threats" ? "get_threat_protection" : `get_${page}`, undefined, 12000);
  pageDataRequests.set(key, request);
  if (initialOverview) {
    request.then(
      () => startupMarkOnce("initial_overview_request_complete"),
      () => startupMarkOnce("initial_overview_request_failed"),
    );
  }
  request.finally(() => {
    if (pageDataRequests.get(key) === request) pageDataRequests.delete(key);
  }).catch(() => {});
  return request;
}
async function refreshUpdates() {
  if (currentPage !== "updates" || document.hidden || updateRequestBusy?.visit === requestSequence) return;
  const token = {visit:requestSequence};
  updateRequestBusy = token;
  const current = () => updateRequestBusy === token && currentPage === "updates"
    && !document.hidden && token.visit === requestSequence;
  try {
    const data = await invokeBounded("get_updates", undefined, 12000);
    if (!current()) return;
    const previous = pageCache.get("updates")?.data;
    pageCache.set("updates", {data, loadedAt: Date.now()});
    const frame = app.querySelector(".content-frame");
    if (frame && !retainUpdateView(frame, previous, data)) {
      const viewState = captureViewState();
      frame.innerHTML = renderContent("updates", data);
      restoreViewState(viewState);
      bindContent();
    }
    if (!updatePresentation(data).busy) stopUpdatePolling();
  } catch (_) {
    if (!current()) return;
    discardFirmwareReview();
    pageCache.delete("updates");
    mountPage(pageFailure(null, copy("updates.readbackLost")));
    bindContent();
    // Recover on the next poll without resubmitting the operation.
  } finally {
    if (updateRequestBusy === token) updateRequestBusy = false;
  }
}
// Do not rebuild the package list for a native download tick. Only the
// transient counters below may differ. New authority, errors, actions, or
// package evidence always take the normal rendering path.
function retainUpdateView(frame, previous, data) {
  if (!previous || updateCommandBusy || reviewedFirmware || !frame.querySelector("[data-update-state]")) return false;
  const stable = snapshot => {
    const transaction = {...snapshot.transaction};
    for (const key of ["progress", "processed", "total", "downloaded", "download_total", "updated_at", "current_item"]) {
      delete transaction[key];
    }
    return JSON.stringify({...snapshot, transaction});
  };
  if (stable(previous) !== stable(data)) return false;
  const before = previous.transaction || {}, next = data.transaction || {};
  if (before.current_item === next.current_item && before.progress === next.progress) return true;
  if (!updatePresentation(data).transactionActive) return false;
  const message = frame.querySelector("[data-update-status]");
  const bar = frame.querySelector(".transaction-field [role=progressbar]");
  const track = bar?.querySelector(".progress-track span");
  if (!message || !track || (before.current_item !== next.current_item && !next.current_item)) return false;
  if (before.current_item !== next.current_item) message.textContent = next.current_item;
  const percent = progressPercent(next);
  bar.classList.toggle("indeterminate", percent === null);
  if (percent === null) bar.removeAttribute("aria-valuenow");
  else bar.setAttribute("aria-valuenow", String(percent));
  track.style.width = percent === null ? "" : `${percent}%`;
  return true;
}

function startUpdatePolling() {
  if (updatePoll || document.hidden) return;
  updatePoll = window.setInterval(() => { if (!updateCommandBusy) void refreshUpdates(); }, 1500);
}
function stopUpdatePolling() {
  if (updatePoll) window.clearInterval(updatePoll);
  updatePoll = null;
}
// Only static copy is available before the read. Keep the destination and
// its siblings in place, without flashing old decisions or disabled actions.
const pageIntro = Object.freeze({
  applications: "guard.applications.copy", "protected-data": "guard.resources.copy",
  network: "network.protection.copy", threats: "network.threats.copy",
  evidence: "system.checks.copy", devices: "devices.copy", activity: "network.activity.copy",
  history: "history.copy", recovery: "workspace.recovery.copy",
});
function pageLoading(page) {
  const title = page === "network" ? copy("network.protection") : pageName(page);
  const heading = page === "network-rules" && networkRules
    ? networkRules.heading() : pageHeader("", title, pageIntro[page] ? copy(pageIntro[page]) : "");
  return contextNavigation(page) + heading + loadingState(copy("ui.readingEvidence"));
}
function pageFailure(error, explanation) {
  const title = currentPage === "network" ? copy("network.protection") : pageName(currentPage);
  return pageHeader("", title, "") + errorState(t("ui.unavailable"),
    explanation || actionError(error, copy("error.view")));
}

function provenanceSummary(value) {
  if (!value || typeof value !== "object") return String(value || copy("file.context.unavailable"));
  const source = value.source?.state || "UNKNOWN";
  const scan = Array.isArray(value.scan) ? value.scan[0]?.state : value.scan?.state;
  const signature = value.signature?.state || "UNKNOWN";
  return copy("file.provenance.summary", {source, scan: scan || "UNKNOWN", signature});
}
function contextMarkup(data) {
  return `<div class="file-context-window">${pageHeader(copy("file.context.eyebrow"), data.file_name || copy("file.context.selected"), copy("file.context.copy"), actionButton(copy("file.context.back"), copy("file.context.backDetail"), "secondary", "data-file-context-back", "shield"))}<section class="context-grid"><div class="context-row"><span>${esc(copy("file.context.path"))}</span><strong>${esc(data.path || copy("file.context.unavailable"))}</strong></div><div class="context-row"><span>${esc(copy("file.context.source"))}</span><strong>${esc(provenanceSummary(data.provenance))}</strong></div></section></div>`;
}

function focusPageTarget(selector, request) {
  requestAnimationFrame(() => {
    if (request !== requestSequence) return;
    const target = app.querySelector(selector) || (selector === "#file-findings > details" && app.querySelector("#file-findings"));
    if (!target) return;
    for (let parent = target.closest("details"); parent; parent = parent.parentElement?.closest("details")) parent.open = true;
    if (target.tabIndex < 0) target.tabIndex = -1;
    target.scrollIntoView({block: target.offsetHeight > app.clientHeight ? "start" : "center", inline: "nearest"});
    target.focus({preventScroll: true});
  });
}
function armAssessment(route, data) {
  window.clearTimeout(assessmentTimer);
  assessmentTimer = null;
  if (route === "network" || route === "threats") {
    const delay = networkEvidenceDeadline(route, data) - Date.now();
    // Refresh a failed report while visible, even when it has no future
    // expiry. This only re-reads the local provider. Never fetch the feed here.
    if (route === "threats" && data?.state !== "DISABLED" &&
        (!(delay > 0) || (data?.last_error && delay > 60000))) {
      assessmentTimer = window.setTimeout(() => {
        assessmentTimer = null;
        if (!document.hidden && currentPage === route && pageCache.get(route)?.data === data)
          void loadPage(route, {force:true});
      }, 60000);
      return;
    }
    if (!(delay > 0)) return;
    assessmentTimer = window.setTimeout(() => {
      assessmentTimer = null;
      if (currentPage !== route || pageCache.get(route)?.data !== data) return;
      if (networkEvidenceDeadline(route, data) > Date.now()) return armAssessment(route, data);
      pageCache.delete(route);
      // Invalidate positive claims before the asynchronous refresh.
      const frame = app.querySelector(".content-frame");
      if (frame) {
        frame.innerHTML = renderContent(route, data);
        bindContent();
      }
      if (!document.hidden && !networkActionState.changingZone) void loadPage(route, {force:true});
    }, delay + 1);
    return;
  }
  if (!PAGE_CACHE_REUSE_ROUTES.has(route) || !assessmentCurrent(route, data)) return;
  const deadline = assessmentDeadline(route, data);
  assessmentTimer = window.setTimeout(() => {
    assessmentTimer = null;
    if (currentPage !== route || !app.querySelector(".overview-brief, .evidence-banner")) return;
    pageCache.delete(route);
    mountPage(renderContent(route, {}));
    bindContent();
    if (!document.hidden) void loadPage(route, {force:true});
  }, Math.max(0, deadline - Date.now()) + 1);
}
async function loadPage(page = currentPage, options = {}) {
  applicationSecurity.cancelDetail();
  if (stopGuardWatch) stopGuardWatch();
  stopGuardWatch = null;
  const destination = normalizePage(page);
  if (destination !== "protected-data") lockFeedback = "";
  if (destination !== "history" && behavioral.focus()) behavioral.focus("");
  if (reviewedFirmware) discardFirmwareReview();
  if (destination !== currentPage) deviationState.feedback = "";
  if (!["network", "threats"].includes(destination)) networkActionState.feedback = "";
  if (destination !== "privacy" && !privacyState.profilePending && !privacyState.localActionPending) { privacyState.feedback = ""; privacyState.exportPath = ""; }
  if (destination !== "activity") cancelNetworkHistoryLoad();
  if (destination !== "files") stopFileSecurityPolling();
  const preserveScroll = destination === currentPage;
  let scrollPosition = preserveScroll ? readPageScrollPosition() : null;
  currentPage = pages.includes(destination) ? destination : "overview";
  document.querySelector(".confirmation-dialog[open]")?.close("cancel");
  const request = ++requestSequence;
  if (updatePoll) { window.clearInterval(updatePoll); updatePoll = null; }
  if (options.force === true) pageCache.delete(currentPage);
  const cached = pageCache.get(currentPage);
  const cachedData = cached?.data;
  // Never flash a previous visit's mutable records while a new read is pending.
  const initialCachedData = PAGE_CACHE_REUSE_ROUTES.has(currentPage)
    && assessmentCurrent(currentPage, cachedData)
    && (currentPage !== "overview" || applicationSecurity.live(cachedData?.guard?.coverage))
    ? cachedData : null;
  const canReuseCachedPage = !options.focusTarget && options.force !== true && PAGE_CACHE_REUSE_ROUTES.has(currentPage) && Boolean(initialCachedData) && (Date.now() - cached.loadedAt) < PAGE_CACHE_TTL_MS;
  const refreshInPlace = preserveScroll && Boolean(app.querySelector(".app-shell .content-frame")) && !canReuseCachedPage;
  if (!refreshInPlace) clearGuardExpiry();
  if (canReuseCachedPage) armAssessment(currentPage, initialCachedData);
  if (canReuseCachedPage && preserveScroll && app.querySelector(".overview-brief, .evidence-banner")) {
    if (currentPage === "overview") {
      updateGuardOverview(initialCachedData.guard, request);
      refreshOverviewDetails(request);
      watchGuardWorkspace(currentPage, request);
    }
    return;
  }
  const refreshContext = refreshInPlace ? captureViewState() : null;
  let pendingPermissions = null;
  if (refreshInPlace) {
    setRefreshBusy(true);
  } else {
    const initialContent = initialCachedData
      ? renderContent(currentPage, initialCachedData)
      : currentPage === "files"
        ? filesMarkup({loading: true, state: "LOADING", detections: [], activity: []})
        : null;
    mountPage(initialContent || pageLoading(currentPage), {busy: !canReuseCachedPage});
    if (!window.__greywardStartupShellRendered) {
      window.__greywardStartupShellRendered = true;
      startupMarkOnce("first_shell_dom");
      requestAnimationFrame(() => startupMarkOnce("first_shell_frame"));
    }
    applyPageScroll(scrollPosition);
    bind(!initialContent);
  }
  if (canReuseCachedPage) {
    if (currentPage === "overview") {
      updateGuardOverview(initialCachedData.guard, request);
      refreshOverviewDetails(request);
      watchGuardWorkspace(currentPage, request);
    }
    return;
  }
  if (initialCachedData && !refreshInPlace) setRefreshBusy(true);
  // Flatpak's independent native provider runs while Guard performs its live
  // reads. Neither provider supplies the other's security or permission truth.
  const permissionsRequest = currentPage === "applications"
    ? invokeBounded("get_applications", undefined, 12000).catch(() => ({inventory_state: "UNAVAILABLE"})) : null;
  try {
    const data = await getPageData(currentPage, options.force === true);
    if (request !== requestSequence) return;
    pageCache.set(currentPage, {data, loadedAt: Date.now()});
    armAssessment(currentPage, data);
    if (refreshInPlace) {
      scrollPosition = readPageScrollPosition();
      const viewState = captureViewState();
      viewState.focus ||= refreshContext?.focus;
      // The independent Flatpak response replaces a loading placeholder later.
      if (currentPage === "applications") pendingPermissions = viewState;
      app.querySelector(".content-frame").innerHTML = renderContent(currentPage, data);
      restoreViewState(viewState);
      setRefreshBusy(false);
      if (options.manualRefresh) confirmRefresh();
    } else {
      mountPage(renderContent(currentPage, data));
      if (currentPage === "overview") {
        startupMarkOnce("first_authoritative_overview_dom");
        requestAnimationFrame(() => startupMarkOnce("first_authoritative_overview_frame"));
      }
    }
    if (options.focusTarget) focusPageTarget(options.focusTarget, request);
    else applyPageScroll(scrollPosition);
    if (refreshInPlace) bindContent();
    else bind();
    if (["applications", "protected-data", "overview"].includes(currentPage)) watchGuardWorkspace(currentPage, request);
    if (currentPage === "applications") {
      // Flatpak collection has its own latency and evidence. It must never
      // hold Guard's short-lived state or available actions behind a slow read.
      permissionsRequest.then(permissions => {
        if (request !== requestSequence || currentPage !== "applications") return;
        const current = pageCache.get("applications")?.data;
        // The slow provider owns only this read-only inventory. Do not tear
        // down a detail view or search while the user is already working.
        const panel = app.querySelector("[data-provider-inventory]");
        if (!panel || !current) return;
        panel.innerHTML = applicationsMarkup(permissions);
        bindPermissionsFilter();
        if (pendingPermissions) {
          restorePermissionFilter(panel, pendingPermissions);
          // A slow provider must never steal focus from a different control.
          if (document.activeElement === document.body && !document.querySelector("dialog[open]") && pendingPermissions.focus)
            panel.querySelector(pendingPermissions.focus)?.focus({preventScroll:true});
        }
        Object.assign(current, permissions, {guard:current.guard, providerPending:false});
      });
    }
    if (currentPage === "overview") {
      updateGuardOverview(data.guard, request);
      refreshOverviewDetails(request);
    }
    if (currentPage === "overview" && !fileContextDismissed) {
        invokeBounded("get_file_context", undefined, 5000).then((context) => {
        if (request !== requestSequence || !context) return;
        if (refreshInPlace) {
          app.querySelector(".content-frame").innerHTML = contextMarkup(context);
        } else {
          mountPage(contextMarkup(context));
        }
        applyPageScroll(scrollPosition);
        if (refreshInPlace) bindContent();
        else bind();
      }).catch(() => {});
    }
    if (currentPage === "updates" && updatePresentation(data).busy) startUpdatePolling();
    if (currentPage === "activity") {
      if (networkActivityState.mode === "history") {
        if (!networkActivityState.historyQuery) void loadNetworkHistory();
      } else {
        startNetworkActivityPolling();
        if (data?.has_more) void refreshNetworkActivity();
        else if (data?.session_id && data.state !== "UNAVAILABLE") networkActivityState.assessmentRefreshAt = Date.now();
      }
    }
  } catch (error) {
    if (request !== requestSequence) return;
    pageCache.delete(currentPage);
    window.clearTimeout(assessmentTimer);
    clearGuardExpiry();
    mountPage(contextNavigation(currentPage) + pageFailure(error));
    resetPageScroll();
    bind();
  }
}

// Only a requested view refresh receives feedback. The page itself reports
// provider availability, and a refresh never implies that checks passed.
const refreshFeedback = new WeakMap();
function confirmRefresh() {
  const button = app.querySelector("[data-refresh], [data-updates-refresh]");
  const glyph = button?.querySelector(".action-icon");
  const label = button?.querySelector(".action-label");
  if (!glyph || !label || button.disabled) return;
  refreshFeedback.get(button)?.();
  const original = label.textContent;
  const originalGlyph = glyph.innerHTML;
  label.setAttribute("aria-live", "polite");
  button.classList.add("is-refreshed");
  glyph.innerHTML = icon("check");
  label.textContent = copy("ui.refreshed");
  const reset = () => {
    window.clearTimeout(timer);
    refreshFeedback.delete(button);
    if (!button.isConnected) return;
    button.classList.remove("is-refreshed");
    label.removeAttribute("aria-live");
    label.textContent = original;
    glyph.innerHTML = originalGlyph;
  };
  const timer = window.setTimeout(reset, 1600);
  refreshFeedback.set(button, reset);
}

function setRefreshBusy(busy) {
  const shellElement = app.querySelector(".app-shell");
  if (!shellElement) return;
  shellElement.setAttribute("aria-busy", busy ? "true" : "false");
  const refreshButton = app.querySelector("[data-refresh], [data-updates-refresh], [data-retry]");
  if (busy) beginButton(refreshButton, copy("ui.refreshing"));
  else endButton(refreshButton);
}

function readPageScrollPosition() {
  const scrollingElement = app;
  return {
    left: scrollingElement.scrollLeft || 0,
    top: scrollingElement.scrollTop || 0,
  };
}

function applyPageScroll(position) {
  if (!position) {
    resetPageScroll();
    return;
  }
  window.requestAnimationFrame(() => {
    const scrollingElement = app;
    scrollingElement.scrollLeft = position.left;
    scrollingElement.scrollTop = position.top;
  });
}

function resetPageScroll() {
  window.requestAnimationFrame(() => {
    app.scrollTop = 0;
    app.scrollLeft = 0;
  });
}

function bind(pending = false) {
  try {
    const finder = app.querySelector(".find-page");
    if (finder) finder.onclick = showPageFinder;
    app.querySelectorAll(".nav-item").forEach(element => {
      if (element.dataset.navigationBound === "true") return;
      element.dataset.navigationBound = "true";
      element.addEventListener("click", () => {
        if (normalizePage(element.dataset.page) === currentPage && app.querySelector('.app-shell[aria-busy="true"]')) return;
        void loadPage(element.dataset.page);
      });
    });
    // The pending shell contains navigation only. Avoid binding every
    // workflow twice, especially on short visits between two slow reads.
    if (pending) bindPageLinks();
    else bindContent();
    if (!window.__greywardStartupInteractive) {
      window.__greywardStartupInteractive = true;
      startupMarkOnce("interactive_bind");
      requestAnimationFrame(() => startupMarkOnce("first_interactive_frame"));
    }
  } catch (error) {
    // A broken optional control must not strand the whole page on its loading
    // shell. Data loading and the remaining navigation stay usable.
    console.error("GREYWARD Security Center control binding failed", error);
  }
}
function bindPageLinks() {
  app.querySelectorAll("[data-page]:not(.nav-item)").forEach(element => element.addEventListener("click", () => loadPage(element.dataset.page)));
}

function bindContent() {
  app.querySelector("[data-inspect-file]")?.addEventListener("click", () => focusPageTarget("#safe-open-path", requestSequence));
  bindPermissionsFilter();
  app.querySelector("[data-vault]")?.addEventListener("click", () => focusPageTarget("#file-findings > details", requestSequence));
  app.querySelectorAll("[data-folder-action]").forEach(b => b.onclick = () => reviewFolder(b));
  app.querySelectorAll("[data-usb-review]").forEach(button=>button.onclick=()=>reviewUsb(button));
  if (["history", "activity"].includes(currentPage)) behavioral.bind(app);
  networkRules?.bind(app.querySelector("[data-network-rules]"));
  const administrationButton = app.querySelector('[data-administration-open]');
  if (administrationButton) {
    const route = currentPage, sequence = requestSequence;
    invokeBounded('get_administration_state', {}, 9000).then(value => {
      if (route !== currentPage || sequence !== requestSequence || !administrationButton.isConnected) return;
      administrationButton.disabled = value.available !== true || value.active === true;
      setStatus('#administration-status', value.active ? copy('administration.active') : value.available ? '' : copy('administration.unavailable'));
    }).catch(() => { if (administrationButton.isConnected) setStatus('#administration-status', copy('administration.unavailable')); });
    administrationButton.addEventListener('click', async () => {
      beginButton(administrationButton, copy('administration.opening'));
      try { await invokeBounded('open_administration', {}, 10000); }
      catch (_) { if (route === currentPage) setStatus('#administration-status', copy('administration.failed')); }
      finally { endButton(administrationButton); }
    });
  }
  app.querySelector("[data-history-clear]")?.addEventListener("click", () => {
    securityHistory.clearFilters();
    void loadPage("history", {force:true, focusTarget:"[data-history-category]"});
  });
  app.querySelector('[data-history-severity]')?.addEventListener('change',e=>{securityHistory.assess(e.target.value);loadPage('history',{force:true});});
  app.querySelector('[data-history-score-sort]')?.addEventListener('click',()=>{securityHistory.sortScore();loadPage('history',{force:true});});
  app.querySelector("[data-history-category]")?.addEventListener("change", event => { securityHistory.select(event.currentTarget.value); loadPage("history", {force: true}); });
  app.querySelector("[data-history-older]")?.addEventListener("click", event => { securityHistory.older(event.currentTarget.dataset.historyOlder); loadPage("history", {force: true, focusTarget: ".history-events"}); });
  app.querySelector("[data-history-latest]")?.addEventListener("click", () => { securityHistory.reset(); loadPage("history", {force: true, focusTarget: ".history-events"}); });

  app.querySelector("[data-guard-search-input]")?.addEventListener("input", filterGuardInventory);
  filterGuardInventory();
  app.querySelectorAll("[data-guard-detail]").forEach((button) => button.addEventListener("click", () => showGuardDetail(button)));
  app.querySelector("#guard-register-form")?.addEventListener("submit", event => { event.preventDefault(); runGuardReview("registration", event.currentTarget.querySelector("button")); });
  app.querySelector("#guard-resource-label")?.addEventListener("input", event => { guardResourceLabel = event.currentTarget.value; });
  app.querySelector("#guard-resource-category")?.addEventListener("change", event => { guardResourceCategory = event.currentTarget.value; });
  app.querySelector("[data-guard-run]")?.addEventListener("click", event => runGuardLaunch(event.currentTarget));
  app.querySelectorAll("[data-guard-revoke]").forEach(button => button.addEventListener("click", () => runGuardReview("revocation", button)));
  app.querySelector("[data-guard-more]")?.addEventListener("click", (event) => loadMoreGuard(event.currentTarget));
  app.querySelectorAll("[data-review-updates]").forEach((button) => button.addEventListener("click", reviewUpdates));
  bindPageLinks();
  app.querySelector("[data-file-context-back]")?.addEventListener("click", () => { fileContextDismissed = true; loadPage("overview"); });
  app.querySelector("[data-retry]")?.addEventListener("click", () => loadPage(currentPage, {force: true}));
  app.querySelector("[data-refresh]")?.addEventListener("click", () => currentPage === "activity" ? (networkActivityState.mode === "history" ? loadNetworkHistory() : (networkActivityState.assessmentRefreshAt = 0, refreshNetworkActivity())) : loadPage(currentPage, {force: true, manualRefresh: true}));
  app.querySelector("[data-network-probe]")?.addEventListener("click", (event) => probeNetwork(event.currentTarget));
  app.querySelector("[data-updates-refresh]")?.addEventListener("click", () => loadPage("updates", {force: true, manualRefresh: true}));
  app.querySelector("[data-update-resolve]")?.addEventListener("click", (event) => runUpdateAction("resolve_system_update", event.currentTarget, "CHECKING"));
  if (currentPage === "updates") bindPackagePages();
  bindFirmwarePanel();
  app.querySelector("[data-update-apply]")?.addEventListener("click", (event) => runUpdateAction("apply_system_update", event.currentTarget, "RESOLVING"));
  app.querySelector("[data-update-restart]")?.addEventListener("click", (event) => runUpdateAction("restart_apply_update", event.currentTarget, "RESTARTING"));
  app.querySelector("[data-update-recheck]")?.addEventListener("click", async event => {
    const button = event.currentTarget;
    const operationId = button.dataset.updateRecheck;
    if (await confirmAction(copy("updates.recheck.title"), copy("updates.recheck.body"), copy("updates.recheck.confirm"), true)
        && button.isConnected && currentPage === "updates") {
      await runUpdateAction("recheck_prepared_update", button, "AUTHENTICATING", {operationId});
    }
  });
  app.querySelector("[data-update-cancel]")?.addEventListener("click", (event) => runUpdateAction("cancel_update", event.currentTarget, "CANCELLED"));
  app.querySelectorAll("[data-zone]").forEach((button) => button.addEventListener("click", () => changeZone(button)));
  app.querySelectorAll("[data-network-remove]").forEach((button) => button.addEventListener("click", () => removeNetworkRule(button)));
  app.querySelectorAll("[data-acknowledge-check]").forEach(button => button.addEventListener("click", () => {
    deviationState.acknowledged.add(button.dataset.acknowledgeCheck);
    const note = document.createElement("span");
    note.className = "section-meta";
    note.tabIndex = -1;
    note.textContent = copy("evidence.deviation.acknowledged");
    button.replaceWith(note);
    note.focus({preventScroll: true});
  }));
  app.querySelectorAll("[data-deviation-id]").forEach((button) => button.addEventListener("click", () => runDeviation(button)));
  app.querySelectorAll("[data-profile]").forEach((button) => button.addEventListener("click", () => changeProfile(button.dataset.profile, button)));
  app.querySelector("[data-country-refresh]")?.addEventListener("click", event => changeCountryRefresh(event.currentTarget));
  app.querySelector("[data-sensor-start-notifications]")?.addEventListener("change", setSensorStartNotifications);
  app.querySelector("[data-secure-dns-retry]")?.addEventListener("click", retrySecureDns);
  app.querySelector("[data-secure-dns-provider]")?.addEventListener("change", (event) => changeSecureDnsMode(event.currentTarget.value, true));
  app.querySelector("[data-secure-dns-mode]")?.addEventListener("change", (event) => changeSecureDnsMode(event.currentTarget.value));
  app.querySelector("[data-tpm-guide-open]")?.addEventListener("click", () => loadPage("devices", {focusTarget: "#tpm-guide-title"}));
  app.querySelector("[data-tpm-guide-read]")?.addEventListener("click", (event) => markTpmGuideRead(event.currentTarget));
  app.querySelectorAll("[data-compare-point]").forEach(button => button.addEventListener("click", () => comparePoint(button)));
  app.querySelector("[data-recovery-create]")?.addEventListener("click", (event) => runRecoveryAction("create_recovery_point", event.currentTarget, copy("backup.action.createWorking"), "#recovery-point-status", copy("backup.action.createName"), 920000));
  app.querySelector("[data-recovery-cleanup]")?.addEventListener("click", (event) => runRecoveryAction("cleanup_recovery_points", event.currentTarget, copy("backup.action.cleanupWorking"), "#recovery-point-status", copy("backup.action.cleanupName"), 920000));
  app.querySelector("[data-backup-configure]")?.addEventListener("click", (event) => runRecoveryAction("configure_backup", event.currentTarget, copy("backup.action.chooseWorking"), "#backup-action-status", copy("backup.action.configurationName"), 1820000));
  app.querySelector("[data-backup-now]")?.addEventListener("click", (event) => runRecoveryAction("backup_now", event.currentTarget, copy("backup.action.backupWorking"), "#backup-action-status", copy("backup.action.backupName"), 7540000));
  app.querySelector("[data-backup-verify]")?.addEventListener("click", (event) => runRecoveryAction("verify_backup", event.currentTarget, copy("backup.action.verifying"), "#backup-action-status", copy("backup.action.verificationName"), 14760000));
  app.querySelector("[data-backup-restore]")?.addEventListener("click", showBackupFiles);
  app.querySelector("#recovery-restore-version")?.addEventListener("change", (event) => showBackupFiles(event, event.currentTarget.value));
  app.querySelector("#recovery-restore-search")?.addEventListener("submit", event => {
    event.preventDefault();
    const panel = event.currentTarget.closest("#recovery-restore-picker");
    void browseBackupFiles(event, {search: panel.querySelector("#recovery-restore-query").value, offset: 0});
  });
  app.querySelector("[data-restore-up]")?.addEventListener("click", event => {
    const panel = event.currentTarget.closest("#recovery-restore-picker");
    const folder = panel.restoreView?.folder || "";
    const home = panel.restoreView?.home || "";
    const parent = folder.slice(0, folder.lastIndexOf("/"));
    void browseBackupFiles(event, {folder: parent === home ? "" : parent, search: "", offset: 0});
  });
  app.querySelector("[data-restore-prev]")?.addEventListener("click", event => {
    const view = event.currentTarget.closest("#recovery-restore-picker").restoreView;
    if (Number.isSafeInteger(view?.previous)) void browseBackupFiles(event, {offset: view.previous});
  });
  app.querySelector("[data-restore-next]")?.addEventListener("click", event => {
    const view = event.currentTarget.closest("#recovery-restore-picker").restoreView;
    if (Number.isSafeInteger(view?.next)) void browseBackupFiles(event, {offset: view.next});
  });
  app.querySelector("[data-restore-clear-selection]")?.addEventListener("click", event => {
    event.currentTarget.closest("#recovery-restore-picker").restoreSelection?.clear();
    syncRestoreSelectionLimit();
  });
  app.querySelector("[data-recovery-restore-confirm]")?.addEventListener("click", restoreSelectedFiles);
  app.querySelector("[data-recovery-restore-cancel]")?.addEventListener("click", () => {
    if (recoveryActionInFlight) return;
    resetRestorePicker();
    setStatus("#backup-action-status", copy("feedback.cancelled"));
    app.querySelector("[data-backup-restore]")?.focus({preventScroll: true});
  });
  app.querySelector("[data-safe-open]")?.addEventListener("click", safeOpen);
  app.querySelector("[data-open-software]")?.addEventListener("click", (event) => launchSoftware(event.currentTarget));
  app.querySelector("#safe-open-path")?.addEventListener("input", () => {
    setStatus("#provenance-status", "");
    setStatus("#safe-open-status", "");
  });
  app.querySelector("[data-safe-open-pick]")?.addEventListener("click", pickSafeOpen);
  app.querySelector("[data-provenance]")?.addEventListener("click", showProvenance);
  app.querySelector("[data-sanitize]")?.addEventListener("click", createSanitizedCopy);
  app.querySelector("[data-file-scan-file]")?.addEventListener("click", event => pickAndStartFileSecurityScan("FILE", false, event.currentTarget));
  app.querySelector("[data-file-scan-folder]")?.addEventListener("click", event => pickAndStartFileSecurityScan("FOLDER", true, event.currentTarget));
  app.querySelector("[data-file-scan-system]")?.addEventListener("click", event => startFileSecurityScan("SYSTEM", null, event.currentTarget));
  bindFileSecurityOperation();
  app.querySelectorAll("[data-file-review]").forEach(button => button.addEventListener("click", () => reviewDetection(button)));
  app.querySelectorAll("[data-file-recheck]").forEach(button => button.addEventListener("click", () => startFileSecurityScan("FILE", button.dataset.fileRecheck, button)));
  app.querySelectorAll("[data-file-quarantine]").forEach((button) => button.addEventListener("click", () => quarantineFileSecurityDetection(button)));
  app.querySelectorAll("[data-file-restore]").forEach((button) => button.addEventListener("click", () => restoreFileSecurityDetection(button)));
  app.querySelectorAll("[data-file-delete]").forEach((button) => button.addEventListener("click", () => deleteFileSecurityDetection(button)));
  const activeFileOperation = app.querySelector("[data-file-operation]");
  if (currentPage === "files") {
    fileSecurityState.operationId = activeFileOperation?.dataset.fileOperation || null;
    if (activeFileOperation?.classList.contains("is-active")) startFileSecurityPolling();
    else stopFileSecurityPolling();
  }
  app.querySelectorAll("[data-action]").forEach((button) => button.addEventListener("click", () => runPrivacyAction(button.dataset.action === "export" ? "export_posture" : "clear_history", button)));
  bindNetworkActivityContent();
}
function bindFileSecurityOperation() {
  const bindOnce = (element, handler) => {
    if (!element || element.dataset.fileSecurityBound === "true") return;
    element.dataset.fileSecurityBound = "true";
    element.addEventListener("click", handler);
  };
  bindOnce(app.querySelector("[data-file-scan-cancel]"), (event) => cancelFileSecurityScan(event.currentTarget));
  bindOnce(app.querySelector("[data-file-scan-status-retry]"), () => refreshFileSecurityOperation());
}
let recoveryActionInFlight = false;
function watchBackupProgress(kind, selector, label) {
  let stopped = false;
  let timer;
  const visit = requestSequence;
  async function sample() {
    if (stopped || currentPage !== "recovery" || requestSequence !== visit || document.hidden) {
      if (!stopped && currentPage === "recovery" && requestSequence === visit) timer = window.setTimeout(sample, 5000);
      return;
    }
    const backup = await invokeBounded("get_backup", undefined, 5000).catch(() => null);
    if (stopped || currentPage !== "recovery" || requestSequence !== visit) return;
    const op = backup?.operation;
    if (op?.kind === kind && ["QUEUED", "PREPARING", "RUNNING"].includes(op.state)) {
      setStatus(selector, copy(op.state === "RUNNING" ? "backup.operation.active" : "backup.operation.preparing", {kind: label}));
    }
    timer = window.setTimeout(sample, 5000);
  }
  timer = window.setTimeout(sample, 5000);
  return () => { stopped = true; window.clearTimeout(timer); };
}
function comparisonMarkup(result) {
  const valid = result?.schema === "greyward.recovery.review/v1" && result.automatic_restore === false && result.requires_reconciliation === true;
  const receipt = valid && ["VERIFIED","PARTIAL","MISMATCH"].includes(result.encrypted_receipt) ? result.encrypted_receipt : "absent";
  const label = key => esc(copy("backup.compare." + key));
  const rows = ["network_rules","firewall","dns","application_access","folder_locks","flatpak","detections","usb_policy","usb","desktop","administration","packages"].map(key => {
    const value = valid && result.checks?.[key];
    const state = ["CHANGED","MATCH","SUPERSEDED"].includes(value) ? value : "UNKNOWN";
    return `<div><span>${label(key)}</span>${status(copy("backup.compare." + state), state === "MATCH" ? "neutral" : "review")}</div>`;
  });
  const checkpoint = valid && ["MATCH","CONFLICT"].includes(result.network_checkpoint)
    ? result.network_checkpoint : "UNKNOWN";
  const dns = valid && ["MATCH","CONFLICT"].includes(result.dns_checkpoint) ? result.dns_checkpoint : "UNKNOWN";
  return `<p>${label(receipt)}</p>${rows.join("")}<p role="status">${label("checkpoint." + checkpoint)}</p><p role="status">${label("resolver." + dns)}</p><p>${label("warning")}</p>`;
}

async function comparePoint(button) {
  if (recoveryActionInFlight) return;
  recoveryActionInFlight = true;
  const panel = button.nextElementSibling;
  panel.textContent = "";
  beginButton(button, copy("backup.compare.busy"));
  try {
    const result = await invokeBounded("review_recovery_point", {pointId: button.dataset.comparePoint}, 920000);
    panel.innerHTML = comparisonMarkup(result);
  } catch (error) {
    panel.textContent = actionError(error, copy("backup.compare.start"));
  } finally {
    recoveryActionInFlight = false;
    endButton(button);
  }
}

async function runRecoveryAction(command, button, label, selector, name, timeout = 120000) {
  if (recoveryActionInFlight) return;
  recoveryActionInFlight = true;
  beginButton(button, label); setStatus(selector, copy("backup.operation.working", {name}));
  let feedback = "";
  const kind = command === "backup_now" ? "BACKUP" : command === "verify_backup" ? "VERIFY" : null;
  const stopProgress = kind ? watchBackupProgress(kind, selector, name) : () => {};
  try {
    const result = await invokeBounded(command, undefined, timeout);
    feedback = result?.cancelled ? copy("feedback.cancelled")
      : result?.ok === false ? backupProblemCopy(result.problem)
      : result?.cleanup === "pending" ? copy("backup.recovery.cleanupPending")
      : copy("feedback.completed", {name});
  } catch (error) {
    feedback = error.problem ? backupProblemCopy(error.problem) : actionError(error, name);
  } finally {
    stopProgress();
    endButton(button);
    pageCache.delete("recovery");
    try {
      if (currentPage === "recovery") await loadPage("recovery", {force: true});
      if (currentPage === "recovery") setStatus(selector, feedback);
    } finally { recoveryActionInFlight = false; }
  }
}
function syncRestoreSelectionLimit(event) {
  const panel = app.querySelector("#recovery-restore-picker");
  if (!panel) return;
  const inputs = [...app.querySelectorAll("#recovery-file-list input")];
  const selected = panel.restoreSelection ??= new Set();
  const limit = Number(panel.dataset.selectionLimit || 100);
  const changed = event?.currentTarget;
  if (changed?.checked && selected.size < limit) selected.add(changed.value);
  else if (changed && !changed.checked) selected.delete(changed.value);
  inputs.forEach((input) => {
    input.checked = selected.has(input.value);
    input.disabled = !input.checked && selected.size >= limit;
  });
  const count = app.querySelector("#recovery-restore-count");
  if (count) count.textContent = copy("backup.restore.selected", {count: selected.size, limit});
  const clear = panel.querySelector("[data-restore-clear-selection]");
  if (clear) clear.disabled = selected.size === 0;
}
function resetRestorePicker() {
  const panel = app.querySelector("#recovery-restore-picker");
  const list = app.querySelector("#recovery-file-list");
  const summary = app.querySelector("#recovery-restore-summary");
  const count = app.querySelector("#recovery-restore-count");
  if (panel) {
    const feedback = panel.querySelector("#backup-action-status");
    if (feedback) panel.before(feedback);
    panel.hidden = true; delete panel.dataset.selectionLimit; delete panel.dataset.snapshot; delete panel.restoreSelection; delete panel.restoreView;
  }
  if (list) list.replaceChildren();
  if (summary) summary.textContent = "";
  if (count) count.textContent = "";
}
function browseBackupFiles(event, changes) {
  const panel = app.querySelector("#recovery-restore-picker");
  return showBackupFiles(event, panel.dataset.snapshot, {...panel.restoreView, ...changes});
}
async function showBackupFiles(event, snapshot = null, query = {}) {
  if (recoveryActionInFlight) return;
  const button = event.currentTarget;
  const panel = app.querySelector("#recovery-restore-picker");
  const version = panel.querySelector("#recovery-restore-version");
  const loadButton = app.querySelector("[data-backup-restore]");
  const selectionBefore = panel.dataset.snapshot;
  recoveryActionInFlight = true;
  version.disabled = true;
  beginButton(loadButton || button, copy("backup.restore.loading"));
  setStatus("#backup-action-status", copy("backup.restore.reading"));
  try {
    const {search = "", folder = "", offset = 0} = query;
    const result = await invokeBounded("list_backup_files", {snapshot, search, folder, offset}, 460000);
    if (!panel.isConnected) return;
    if (result?.cancelled) {
      setStatus("#backup-action-status", copy("feedback.cancelled"));
      return;
    }
    if (result?.ok !== true) {
      setStatus("#backup-action-status", backupProblemCopy(result?.problem));
      return;
    }
    const versions = Array.isArray(result.versions) ? result.versions : [];
    if (!versions.length || !result.snapshot) {
      resetRestorePicker();
      setStatus("#backup-action-status", copy("backup.restore.noVersions"));
      return;
    }
    const candidates = (result.candidates || []).filter((candidate) => candidate && typeof candidate.path === "string" && candidate.path.length);
    const list = panel.querySelector("#recovery-file-list");
    version.innerHTML = versions.map((item) => `<option value="${esc(item.id)}">${esc(recoveryTime(item.time))} · ${esc(item.id.slice(0, 8))}</option>`).join("");
    panel.querySelector("#recovery-restore-version-label").hidden = versions.length < 2;
    if (panel.dataset.snapshot !== result.snapshot) panel.restoreSelection = new Set();
    panel.dataset.snapshot = result.snapshot;
    panel.restoreView = {search, folder: result.folder || "", home: result.home,
      offset: result.offset || 0, next: result.next_offset, previous: result.previous_offset};
    panel.querySelector("#recovery-restore-query").value = search;
    panel.querySelector("#recovery-restore-folder").textContent = panel.restoreView.folder;
    panel.querySelector("[data-restore-up]").hidden = !panel.restoreView.folder;
    panel.querySelector("[data-restore-prev]").hidden = !Number.isSafeInteger(result.previous_offset);
    panel.querySelector("[data-restore-next]").hidden = !Number.isSafeInteger(result.next_offset);
    list.innerHTML = candidates.map((candidate) => {
      const kind = String(candidate.kind || "UNKNOWN").toUpperCase();
      const kindKey = kind === "DIRECTORY" ? "backup.restore.directory" : kind === "FILE" ? "backup.restore.file" : "backup.restore.unknown";
      return `<div class="recovery-file-item"><label class="recovery-file-option"><input type="checkbox" value="${esc(candidate.path)}"><span><strong>${esc(candidate.path)}</strong><small>${esc(copy(kindKey))}</small></span></label>
        ${kind === "DIRECTORY" ? `<button class="text-button" type="button" data-restore-folder="${esc(candidate.path)}" aria-label="${esc(copy("backup.restore.browseNamed", {path: candidate.path}))}">${esc(copy("backup.restore.browse"))}</button>` : ""}</div>`;
    }).join("");
    panel.dataset.selectionLimit = String(result.selection_limit || 100);
    const visible = Number(result.shown_count ?? candidates.length);
    const total = Number(result.available_count ?? candidates.length);
    panel.querySelector("#recovery-restore-summary").textContent = visible
      ? copy("backup.restore.resultsRange", {first: offset + 1, last: offset + visible, total}) : "";
    list.querySelectorAll("input").forEach((input) => input.addEventListener("change", syncRestoreSelectionLimit));
    list.querySelectorAll("[data-restore-folder]").forEach(button => button.addEventListener("click", event =>
      browseBackupFiles(event, {folder: button.dataset.restoreFolder, search: "", offset: 0})));
    // Keep progress and errors next to the decision even on compact displays.
    const feedback = app.querySelector("#backup-action-status");
    if (feedback && !panel.contains(feedback)) list.after(feedback);
    panel.hidden = false;
    syncRestoreSelectionLimit();
    setStatus("#backup-action-status", !visible ? copy("backup.restore.empty") : copy("backup.restore.choose"));
  } catch (error) {
    if (panel.isConnected) setStatus("#backup-action-status", actionError(error, copy("backup.restore.listAction")));
  } finally {
    version.value = panel.dataset.snapshot || selectionBefore || "";
    version.disabled = false;
    endButton(loadButton || button);
    recoveryActionInFlight = false;
  }
}
async function restoreSelectedFiles(event) {
  if (recoveryActionInFlight) return;
  const button = event.currentTarget;
  const panel = app.querySelector("#recovery-restore-picker");
  const snapshot = panel.dataset.snapshot;
  const paths = [...(panel.restoreSelection || [])];
  const limit = Number(panel.dataset.selectionLimit || 100);
  if (!snapshot || !paths.length) { setStatus("#backup-action-status", copy("backup.restore.required")); return; }
  if (paths.length > limit) { setStatus("#backup-action-status", copy("backup.restore.limit", {limit})); return; }
  recoveryActionInFlight = true;
  beginButton(button, copy("backup.restore.staging"));
  const controls = panel.querySelectorAll("input:enabled, select:enabled, button:enabled");
  controls.forEach(control => { control.disabled = true; });
  setStatus("#backup-action-status", copy("backup.restore.stagingCopy"));
  const stopProgress = watchBackupProgress("RESTORE", "#backup-action-status", copy("backup.restore.action"));
  try {
    const result = await invokeBounded("restore_backup_files", {snapshot, paths}, 7540000);
    if (!panel.isConnected) return;
    if (result?.cancelled) { setStatus("#backup-action-status", copy("feedback.cancelled")); return; }
    if (result?.ok !== true || !result.staging_path) {
      setStatus("#backup-action-status", backupProblemCopy(result?.problem));
      return;
    }
    resetRestorePicker();
    setStatus("#backup-action-status", copy("backup.restore.staged", {path: result.staging_path}));
  } catch (error) {
    if (panel.isConnected) setStatus("#backup-action-status", actionError(error, copy("backup.restore.action")));
  } finally {
    stopProgress();
    controls.forEach(control => { control.disabled = false; });
    endButton(button);
    recoveryActionInFlight = false;
    pageCache.delete("recovery");
  }
}
function setStatus(selector, message) { const text = String(message || ""); const element = app.querySelector(selector); if (element) element.textContent = text; const live = app.querySelector("[data-live-status]"); if (live && live !== element) live.textContent = element ? "" : text; }
function setDeviationFeedback(message) { deviationState.feedback = String(message || ""); setStatus(".deviation-action-status", deviationState.feedback); }
function setFileSecurityFeedback(message) {
  fileSecurityState.feedback = String(message || "");
  setStatus("#file-security-action-status", fileSecurityState.feedback);
}
function actionError(error, fallback) {
  const raw = String(error?.message || error || "").trim().replace(/\s+/g, " ");
  const message = raw.toLowerCase();
  const problem = raw.match(/^\[([A-Z_]+)\]/)?.[1];
  if (problem) return backupProblemCopy(problem);
  if (message.includes("does not support") || message.includes("no compatible") || message.includes("file handler")) return raw;
  if (message.includes("timed out")) return copy("feedback.timeout", {name: fallback});
  if (message.includes("controlling terminal")) return copy("feedback.authorizationSession", {name: fallback});
  if (message.includes("authentication agent") || message.includes("textual authentication")) return copy("feedback.authorizationAgent", {name: fallback});
  if (message.includes("wrong password") || message.includes("incorrect password") || message.includes("invalid password") || message.includes("no key found")) return copy("feedback.passphrase", {name: fallback});
  if (message.includes("outside the home") || message.includes("not an available directory") || message.includes("not writable") || message.includes("not mounted") || message.includes("mount could not be validated") || message.includes("findmnt is unavailable") || message.includes("mount identity") || message.includes("mount has changed")) return copy("backup.problem.destination");
  if (message.includes("configured restic repository")) return copy("feedback.repository", {name: fallback});
  if (message.includes("denied") || message.includes("refused")) return copy("feedback.access", {name: fallback});
  if (message.includes("unavailable")) return copy("feedback.service", {name: fallback});
  if (message.includes("destination")) return copy("feedback.destination", {name: fallback});
  if (message.includes("repository") || message.includes("restic")) return copy("feedback.repository", {name: fallback});
  return copy("feedback.retry", {name: fallback});
}
function beginButton(button, label) {
  if (!button || button.classList.contains("is-busy")) return;
  if (button.classList.contains("is-refreshed")) refreshFeedback.get(button)?.();
  button.dataset.wasDisabled = String(button.disabled);
  button.dataset.originalContent = button.innerHTML;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  button.classList.add("is-busy");
  const iconSlot = button.querySelector(".action-icon");
  if (iconSlot) iconSlot.innerHTML = '<span class="button-spinner" aria-hidden="true"></span>';
  const labelSlot = button.querySelector(".action-label");
  if (labelSlot) labelSlot.textContent = label;
  else button.textContent = label;
}

function endButton(button) {
  if (!button?.classList.contains("is-busy")) return;
  if (button.dataset.originalContent !== undefined) button.innerHTML = button.dataset.originalContent;
  delete button.dataset.originalContent;
  button.disabled = button.dataset.wasDisabled === "true";
  delete button.dataset.wasDisabled;
  button.removeAttribute("aria-busy");
  button.classList.remove("is-busy");
}

async function reviewUpdates() {
  await loadPage("updates", {force: true});
  if (currentPage !== "updates") return;
  const data = pageCache.get("updates")?.data;
  const presentation = data ? updatePresentation(data) : null;
  if (presentation?.transactionActive || presentation?.phase === "READY_TO_RESTART") return;
  const button = app.querySelector("[data-updates-refresh]");
  if (button) await runUpdateAction("resolve_system_update", button, "CHECKING");
}
// The user service grants a single-use review for five minutes. Start the
// local deadline before IPC so transport delay cannot extend that lease.
const FIRMWARE_REVIEW_MS = 300000;
function discardFirmwareReview() {
  window.clearTimeout(firmwareTimer);
  firmwareTimer = null;
  reviewedFirmware = null;
}
function bindFirmwarePanel() {
  app.querySelector("[data-firmware-review]")?.addEventListener("click", event => reviewFirmware(event.currentTarget));
  app.querySelectorAll("[data-firmware-install]").forEach(button => button.addEventListener("click", () => installFirmware(button)));
}
function expireFirmwareReview() {
  discardFirmwareReview();
  const panel = app.querySelector("[data-firmware-panel]");
  if (currentPage !== "updates" || !panel) return;
  const hadFocus = panel.contains(document.activeElement);
  panel.innerHTML = firmwareReviewMarkup() + `<p class="action-status" role="status">${esc(copy("firmware.expired"))}</p>`;
  bindFirmwarePanel();
  if (hadFocus) panel.querySelector("button")?.focus({preventScroll:true});
}
function firmwareReviewMarkup() {
  const button = actionButton(copy("updates.firmware.review"), copy("updates.firmware.reviewDetail"),
    "secondary", "data-firmware-review", "updates");
  if (reviewedFirmware === null) return button;
  if (!reviewedFirmware.offers.length) return button + statusRow({label:copy("updates.firmware.review"), value:copy("updates.firmware.none"), tone:"muted"});
  return '<section class="update-manifest" aria-label="' + esc(copy("updates.firmware.review")) + '">' +
    '<p class="firmware-window">' + esc(copy("firmware.until", {time:new Date(reviewedFirmware.deadline)
      .toLocaleTimeString(globalThis.GREYWARD_I18N?.locale || [])})) + '</p>' +
    reviewedFirmware.offers.map(offer => {
      const requirements = [offer.shutdown ? copy("updates.firmware.shutdown") : offer.restart ? copy("updates.firmware.restart") : "",
        offer.ac_power ? copy("updates.firmware.power") : ""].filter(Boolean).join(" · ");
      return '<article class="update-row"><div><h3>' + esc(offer.name) + '</h3><p>' +
        esc(copy("updates.item.versions", {current:offer.current_version, available:offer.target_version, restart:""})) +
        '</p><p>' + esc(requirements) + '</p></div>' +
        actionButton(copy("updates.firmware.install"), copy("updates.firmware.installDetail"), "primary",
          'data-firmware-install="' + esc(offer.id) + '"', "updates") + '</article>';
    }).join("") + '</section>';
}
function validFirmwareOffers(offers) {
  return Array.isArray(offers) && offers.length <= 32 && offers.every(offer =>
    typeof offer?.id === "string" && /^[0-9a-f]{64}$/.test(offer.id) &&
    [offer.name, offer.current_version, offer.target_version].every(v => typeof v === "string" && v.trim()) &&
    [offer.restart, offer.shutdown, offer.ac_power].every(v => typeof v === "boolean")) &&
    new Set(offers.map(offer => offer.id)).size === offers.length;
}
function beginUpdateCommand(button, label) {
  if (updateCommandBusy || currentPage !== "updates" || !button?.isConnected || button.disabled) return null;
  updateCommandBusy = true;
  // A read begun before this decision must not replace its disabled controls.
  updateRequestBusy = false;
  const controls = [...app.querySelectorAll(".content-frame .action-button:not(:disabled)")];
  beginButton(button, label);
  controls.forEach(item => { item.disabled = true; });
  return () => {
    updateCommandBusy = false;
    endButton(button);
    controls.forEach(item => { if (item.isConnected) item.disabled = false; });
  };
}
async function reviewFirmware(button) {
  const finish = beginUpdateCommand(button,copy("firmware.reading"));
  if (!finish) return;
  const visit = requestSequence;
  discardFirmwareReview();
  const deadline = Date.now() + FIRMWARE_REVIEW_MS;
  const until = performance.now() + FIRMWARE_REVIEW_MS;
  try {
    const result = await invokeBounded("review_firmware_updates", undefined, 12000);
    if (visit !== requestSequence || !button.isConnected) return;
    if (result?.ok !== true || !validFirmwareOffers(result.offers)) throw new Error(copy("firmware.invalid"));
    reviewedFirmware = {offers:result.offers, deadline, until};
    firmwareTimer = window.setTimeout(expireFirmwareReview, Math.max(0,deadline-Date.now()));
    await refreshUpdates();
  } catch (error) {
    if (visit === requestSequence) setStatus("[data-update-status]", actionError(error, copy("updates.firmware.review")));
  } finally { finish(); }
}
async function installFirmware(button) {
  const review = reviewedFirmware;
  const reviewId = button.dataset.firmwareInstall;
  if (!review?.offers.some(offer => offer.id === reviewId)) return;
  if (Date.now() >= review.deadline || performance.now() >= review.until) {
    expireFirmwareReview();
    return;
  }
  const finish = beginUpdateCommand(button,copy("firmware.requesting"));
  if (!finish) return;
  const visit = requestSequence;
  discardFirmwareReview();
  try {
    const result = await invokeBounded("apply_firmware_update", {reviewId}, 15000);
    if (visit !== requestSequence) return;
    if (!result || result.error || result.ok === false) throw new Error(result?.error || result?.detail || copy("updates.readbackLost"));
    startUpdatePolling();
    await refreshUpdates();
  } catch (error) {
    if (visit !== requestSequence) return;
    await refreshUpdates();
    if (visit === requestSequence) setStatus("[data-update-status]", actionError(error, copy("updates.firmware.install")));
  } finally { finish(); }
}
async function runUpdateAction(command, button, phase, args = undefined) {
  const pending = UPDATE_PHASE_PRESENTATION[phase] || UPDATE_PHASE_PRESENTATION.CHECKING;
  const finish = beginUpdateCommand(button,copy(pending.stateKey));
  if (!finish) return;
  const visit = requestSequence;
  setStatus("[data-update-status]", copy(pending.messageKey));
  discardFirmwareReview();
  try {
    const result = await invokeBounded(command, args, 15000);
    if (visit !== requestSequence || currentPage !== "updates") return;
    const failure = !result ? copy("updates.readbackLost") : result.error || (result.ok === false && (result.detail || copy("feedback.update")));
    pageCache.delete("updates");
    await loadPage("updates", {force:true});
    if (failure && currentPage === "updates" && requestSequence === visit + 1) setStatus("[data-update-status]", failure);
  } catch (error) {
    if (visit !== requestSequence || currentPage !== "updates") return;
    // A timeout can mean that the transaction started but its reply was lost.
    // Read back state before making another operation available.
    await loadPage("updates", {force:true});
    if (requestSequence === visit + 1) setStatus("[data-update-status]", actionError(error, copy("feedback.update")));
  } finally { finish(); }
}
async function probeNetwork(button) {
  const visit = requestSequence;
  beginButton(button, copy("network.feedback.testing"));
  setStatus("#network-action-status", copy("network.feedback.probing"));
  try {
    const result = await invokeBounded("get_network_protection", undefined, 9000);
    if (visit !== requestSequence || currentPage !== "network" || !button.isConnected) return;
    result.probe_feedback = copy("network.feedback.probeComplete");
    pageCache.set("network", {data:result, loadedAt:Date.now()});
    armAssessment("network", result);
    app.querySelector(".content-frame").innerHTML = renderContent("network", result);
    bindContent();
  } catch (error) {
    if (!button.isConnected) return;
    setStatus("#network-action-status", actionError(error, copy("network.feedback.probeAction")));
    endButton(button);
  }
}
async function changeZone(button) {
  if (networkActionState.changingZone || !button.isConnected || currentPage !== "network") return;
  const snapshot = button.closest("[data-zone-profile]")?.dataset;
  const target = button.dataset.zone;
  if (!snapshot?.zoneProfile || !snapshot.zoneInterface || !snapshot.expectedZone ||
      !(networkEvidenceDeadline("network", pageCache.get("network")?.data) > Date.now())) {
    await loadPage("network", {force: true});
    return;
  }
  networkActionState.changingZone = true;
  app.querySelectorAll("[data-zone]").forEach(item => { item.disabled = true; });
  beginButton(button, target === "trusted" ? copy("network.zone.trusting") : copy("network.zone.restoring"));
  setStatus("#network-action-status", copy("network.zone.changing"));
  let feedback;
  try {
    const result = await invokeBounded("set_network_trust_zone", {
      interface:snapshot.zoneInterface, profileUuid:snapshot.zoneProfile, expectedZone:snapshot.expectedZone, target
    }, 50000);
    if (result?.ok !== true) throw new Error(result?.message || copy("network.zone.action"));
    feedback = copy("network.zone.updated");
  } catch (error) {
    feedback = actionError(error, copy("network.zone.action"));
  } finally {
    networkActionState.changingZone = false;
  }
  if (currentPage === "network") {
    networkActionState.feedback = feedback;
    await loadPage("network", {force: true});
    networkActionState.feedback = "";
  }
}
async function setNetworkRule(button) {
  const destinations = [];
  if (!button.dataset.networkDnsBypass && button.dataset.networkIp) destinations.push({kind: "ip", value: button.dataset.networkIp});
  else if (!button.dataset.networkDnsBypass && button.dataset.networkHost) destinations.push({kind: "host", value: button.dataset.networkHost});
  const ports = button.dataset.networkPort ? [[Number(button.dataset.networkPort), Number(button.dataset.networkPort)]] : [];
  networkRules.begin({path: button.dataset.application, name: button.dataset.application.split("/").pop(),
    action: button.dataset.networkAction === "allow" ? "allow" : "deny", destinations, ports,
    ...(["tcp", "udp"].includes(String(button.dataset.networkProtocol).toLowerCase()) ? {protocols: [button.dataset.networkProtocol.toLowerCase()]} : {}),
    ...(button.dataset.networkDnsBypass ? {dns_exception: true} : {})});
  await loadPage("network-rules", {force: true});
}

async function removeNetworkRule(button) {
  const request = requestSequence + 1;
  await loadPage("network-rules", {force: true});
  if (currentPage !== "network-rules" || requestSequence !== request) return;
  await networkRules.reviewCommands([{operation: "delete", id: button.dataset.ruleId}]);
}
async function setThreatException(button) {
  const rule = {path: button.dataset.application, action: "allow", ip: button.dataset.threatIp, port: Number(button.dataset.threatPort)};
  const request = requestSequence + 1;
  await loadPage("network-rules", {force: true});
  if (currentPage !== "network-rules" || requestSequence !== request) return;
  await networkRules.reviewCommands([{operation: "threat_exception", rule}]);
}
async function setThreatProtectionEnabled(button) {
  if (!["true", "false"].includes(button.dataset.threatToggle)) return;
  const enabled = button.dataset.threatToggle === "true";
  const request = requestSequence + 1;
  await loadPage("network-rules", {force: true});
  if (currentPage !== "network-rules" || requestSequence !== request) return;
  await networkRules.reviewCommands([{operation: "threat_settings", enabled}]);
}
function privacyActionError(error, fallback) { const raw = String(error?.message || error || "").trim().replace(/\s+/g, " "); return raw ? `${fallback}: ${raw}` : fallback; }
async function setSensorStartNotifications(event) {
    const control = event.target;
    const desired = control.checked;
    setStatus("[data-notification-preferences-status]", "");
    control.setAttribute("aria-busy", "true");
    control.disabled = true;
    try {
      const value = await invokeBounded("set_sensor_start_notifications", {enabled: desired}, 5000);
      if (value?.sensor_start !== desired) throw new Error("Unconfirmed notification preference");
      const cached = pageCache.get("privacy");
      if (cached) cached.data.notification_preferences = value;
      setStatus("[data-notification-preferences-status]", copy("privacy.notifications.saved"));
    } catch (_) {
      control.checked = !desired;
      setStatus("[data-notification-preferences-status]", copy("privacy.notifications.unavailable"));
    } finally { control.disabled = false; control.removeAttribute("aria-busy"); }
}

function setPrivacyProfilePendingDom(profile) { const surface = app.querySelector("[data-privacy-profile-state]"); if (!surface) return; surface.dataset.profilePending = profile || ""; surface.setAttribute("aria-busy", profile ? "true" : "false"); }
async function changeProfile(profile, button) {
  const target = String(profile || "").trim().toUpperCase();
  if (privacyState.profilePending || !["STANDARD", "PRIVATE", "TRAVEL"].includes(target)) return;
  privacyState.profilePending = target;
  privacyState.feedbackScope = "profile";
  privacyState.feedback = copy("privacy.feedback.changing");
  setPrivacyProfilePendingDom(target);
  pageCache.delete("privacy");
  app.querySelectorAll("[data-profile]").forEach((control) => { control.disabled = true; control.setAttribute("aria-disabled", "true"); });
  beginButton(button, copy("privacy.feedback.applying"));
  setStatus("#profile-action-status", privacyState.feedback);
  try {
    const result = await invokeBounded("set_privacy_profile", {profile: target}, 15000);
    const confirmed = String(result?.profile || "").trim().toUpperCase();
    if (result?.ok !== true || confirmed !== target) throw new Error(result?.message || copy("privacy.feedback.changeAction"));
    privacyState.feedback = copy("privacy.feedback.updated");
    privacyState.profilePending = null;
    if (currentPage === "privacy") await loadPage("privacy", {force: true});
  } catch (error) {
    privacyState.profilePending = null;
    privacyState.feedback = privacyActionError(error, copy("privacy.feedback.changeAction"));
    pageCache.delete("privacy");
    if (currentPage === "privacy") await loadPage("privacy", {force: true});
  } finally {
    if (privacyState.profilePending === null) endButton(button);
  }
}
async function changeSecureDnsMode(mode, provider = false) {
  const controls = [...app.querySelectorAll("[data-secure-dns-mode], [data-secure-dns-provider], [data-secure-dns-retry]")].filter(item => !item.disabled);
  const visit = requestSequence;
  const visible = () => currentPage === "network" && visit === requestSequence;
  controls.forEach(item => { item.disabled = true; });
  setStatus("#network-action-status", copy("network.dns.saving"));
  try {
    const result = await invokeBounded(provider ? "set_secure_dns_provider" : "set_secure_dns_mode",
      provider ? {provider: mode} : {mode}, 130000);
    if (!result.ok) throw new Error(result.detail || "DNS mode was refused.");
    if (!visible()) return;
    if (result.result?.degradation_reason === "ReconciliationPending") {
      setStatus("#network-action-status", copy("network.dns.pending"));
      for (let attempt = 0; attempt < 8 && visible(); attempt++) {
        await new Promise(resolve => window.setTimeout(resolve, 1500));
        if (!visible()) return;
        const dns = await invokeBounded("get_secure_dns", undefined, 3000).catch(() => null);
        if (dns && dns.degradation_reason !== "ReconciliationPending") break;
      }
    }
    if (visible()) await loadPage("network", {force: true});
  } catch (error) {
    controls.forEach(item => {
      if (item.isConnected && item.tagName === "SELECT") item.selectedIndex = [...item.options].findIndex(option => option.defaultSelected);
    });
    if (visible()) setStatus("#network-action-status", actionError(error, copy("network.dns.changeAction")));
  } finally {
    controls.forEach(item => { if (item.isConnected) item.disabled = false; });
  }
}
async function retrySecureDns() { const button = app.querySelector("[data-secure-dns-retry]"); beginButton(button, copy("network.dns.retrying")); setStatus("#network-action-status", copy("network.dns.retrying")); try { const result = await invokeBounded("retry_secure_dns", undefined, 12000); if (!result.ok) throw new Error(result.detail || "Secure DNS retry failed."); await loadPage("network", {force: true}); } catch (error) { setStatus("#network-action-status", actionError(error, copy("network.dns.retryAction"))); endButton(button); } }
async function launchSoftware(button) {
  beginButton(button, copy("applications.feedback.opening"));
  try {
    const result = await invokeBounded("open_software", undefined, 8000);
    if (result?.ok === false) throw new Error(result.message || "Software could not be opened.");
    setStatus("#applications-action-status", copy("applications.feedback.opened"));
    endButton(button);
  } catch (error) {
    endButton(button);
    setStatus("#applications-action-status", actionError(error, copy("applications.openSoftware")));
  }
}
async function runPrivacyAction(command, button) {
  if (privacyState.localActionPending || privacyState.profilePending) return;
  if (command === "clear_history" && !await confirmAction(copy("privacy.clear"), copy("privacy.clear.confirm"), copy("privacy.clear"), true)) return;
  const exportAction = command === "export_posture";
  privacyState.localActionPending = true;
  privacyState.feedbackScope = "local";
  privacyState.feedback = copy(exportAction ? "privacy.local.exporting" : "privacy.local.clearing");
  pageCache.delete("privacy");
  app.querySelectorAll("[data-action]").forEach((control) => { control.disabled = true; control.setAttribute("aria-disabled", "true"); });
  beginButton(button, copy(exportAction ? "privacy.local.exportingShort" : "privacy.local.clearingShort"));
  setStatus("#action-status", privacyState.feedback);
  try {
    const result = await invokeBounded(command, undefined, 12000);
    if (result?.ok !== true) throw new Error(result?.message || "The local data action failed.");
    if (exportAction) {
      const path = String(result.path || "").trim();
      if (!path) throw new Error("The export completed without a returned destination.");
      privacyState.exportPath = path;
      privacyState.feedback = copy("privacy.local.exported", {path});
      setStatus("#action-status", privacyState.feedback);
    } else {
      privacyState.feedback = copy("privacy.local.updated");
      await loadPage("privacy", {force: true});
    }
  } catch (error) {
    privacyState.feedback = privacyActionError(error, copy(exportAction ? "privacy.local.exportAction" : "privacy.local.clearAction"));
    setStatus("#action-status", privacyState.feedback);
  } finally {
    privacyState.localActionPending = false;
    endButton(button);
    if (currentPage === "privacy" && exportAction) setStatus("#action-status", privacyState.feedback);
  }
}
async function runDeviation(button) { const accepted = button.dataset.deviationAccepted === "true"; const pageBeforeAction = currentPage; const workingCopy = copy(accepted ? "evidence.deviation.recording" : "evidence.deviation.removing"); beginButton(button, workingCopy); setDeviationFeedback(workingCopy); try { const updatedOverview = await invokeBounded("set_deviation", {checkId: button.dataset.deviationId, accepted}, 12000); pageCache.delete("system"); pageCache.delete("devices"); pageCache.delete("evidence"); if (updatedOverview?.posture && Array.isArray(updatedOverview.domains)) pageCache.set("overview", {data: updatedOverview, loadedAt: Date.now()}); else pageCache.delete("overview"); await loadPage(pageBeforeAction); setDeviationFeedback(copy(accepted ? "evidence.deviation.recorded" : "evidence.deviation.removed")); } catch (error) { endButton(button); setDeviationFeedback(actionError(error, copy("evidence.deviation.action"))); } }
async function pickSafeOpen() {
  const button = app.querySelector("[data-safe-open-pick]");
  const input = app.querySelector("#safe-open-path");
  beginButton(button, copy("file.safeOpen.choose"));
  try {
    const result = await invokeBounded("pick_safe_open_file", undefined, 300000);
    if (!input?.isConnected || !result) return;
    input.value = result;
    setStatus("#provenance-status", "");
    setStatus("#safe-open-status", copy("file.feedback.selected"));
  } catch (error) {
    if (button.isConnected) setStatus("#safe-open-status", actionError(error, copy("file.selection.action")));
  } finally { endButton(button); }
}
function beginFileContextAction(button, label) {
  if (fileContextActionPending) return false;
  fileContextActionPending = true;
  app.querySelectorAll("[data-safe-open], [data-provenance], [data-sanitize], [data-safe-open-pick], #safe-open-path").forEach((control) => { control.disabled = true; });
  beginButton(button, label);
  return true;
}
function endFileContextAction(button) {
  fileContextActionPending = false;
  app.querySelectorAll("[data-safe-open], [data-provenance], [data-sanitize], [data-safe-open-pick], #safe-open-path").forEach((control) => { control.disabled = false; });
  endButton(button);
}
async function safeOpen() { const input = app.querySelector("#safe-open-path"); const button = app.querySelector("[data-safe-open]"); const path = input?.value; if (!path) { setStatus("#safe-open-status", copy("file.feedback.chooseFirst")); return; } if (!beginFileContextAction(button, copy("file.feedback.opening"))) return; setStatus("#safe-open-status", copy("file.feedback.openingCopy")); try { const result = await invokeBounded("safe_open", {path}, 15000); if (!button.isConnected) return; if (result?.ok !== true) throw new Error(result?.detail || copy("file.safeOpen.action")); setStatus("#safe-open-status", copy("file.feedback.opened")); } catch (error) { if (button.isConnected) setStatus("#safe-open-status", actionError(error, copy("file.safeOpen.action"))); } finally { endFileContextAction(button); } }
async function showProvenance() { const path = app.querySelector("#safe-open-path")?.value; const button = app.querySelector("[data-provenance]"); if (!path) { setStatus("#provenance-status", copy("file.feedback.chooseFirst")); return; } if (!beginFileContextAction(button, copy("file.feedback.reading"))) return; setStatus("#provenance-status", copy("file.feedback.readingCopy")); try { const result = await invokeBounded("get_provenance", {path}, 15000); if (!button.isConnected) return; setStatus("#provenance-status", `${provenanceSummary(result)}. ${result.limitation || copy("file.feedback.evidenceLimit")}`); } catch (error) { if (button.isConnected) setStatus("#provenance-status", actionError(error, copy("file.information.action"))); } finally { endFileContextAction(button); } }
async function createSanitizedCopy() {
  const path = app.querySelector("#safe-open-path")?.value;
  const button = app.querySelector("[data-sanitize]");
  if (!path) { setStatus("#safe-open-status", copy("file.feedback.chooseFirst")); return; }
  if (!beginFileContextAction(button, copy("file.feedback.creating"))) return;
  setStatus("#provenance-status", copy("file.feedback.creatingCopy"));
  try {
    const result = await invokeBounded("sanitize_copy", {path}, 45000);
    if (!button.isConnected) return;
    const key = new Map([
      ["Plain-text copy","copy.plain"],
      ["PDF document metadata removed","copy.pdf"],
      ["Image metadata removed","copy.image"],
    ]).get(result?.method);
    if (!key || result.ok !== true || result.state !== "SANITIZED" || !result.output || result.original_unchanged !== true) {
      throw new Error(result?.detail || copy("copy.unconfirmed"));
    }
    setStatus("#provenance-status", copy(key, {path:result.output}));
  } catch (error) {
    if (button.isConnected) setStatus("#provenance-status", actionError(error, copy("file.sanitize.action")));
  } finally { endFileContextAction(button); }
}

function beginScanChoice(control) {
  const others = [...app.querySelectorAll(".file-scan-actions button:enabled, [data-file-recheck]:enabled")];
  beginButton(control, control.querySelector(".action-label")?.textContent || copy("loading.status"));
  others.forEach(item => { item.disabled = true; });
  return () => {
    endButton(control);
    others.forEach(item => { if (item.isConnected) item.disabled = false; });
  };
}

async function startFileSecurityScan(mode, path, control) {
  const visit = requestSequence;
  if (!control?.isConnected || control.disabled || fileSecurityState.starting || currentPage !== "files") return;
  if (mode === "SYSTEM" && !await confirmAction(copy("files.scanSystem"), copy("file.scan.confirm"), copy("files.scanSystem"))) return;
  if (visit !== requestSequence || fileSecurityState.starting || !control.isConnected || control.disabled) return;
  fileSecurityState.starting = true;
  beginScanChoice(control);
  setFileSecurityFeedback(copy("file.scan.starting"));
  try {
    const result = await invokeBounded("start_file_security_scan", {mode, paths: path ? [path] : []}, 15000);
    if (!result?.operation_id) throw new Error(result?.detail || copy("file.scan.action"));
    // The following read mounts the current operation and owns its poll.
    // Starting a poll here would immediately invalidate it on navigation.
    fileSecurityState.feedback = copy("file.feedback.scanStarted");
  } catch (error) {
    fileSecurityState.feedback = actionError(error, copy("file.scan.action"));
  } finally {
    fileSecurityState.starting = false;
    if (currentPage === "files" && !document.hidden) void loadPage("files", {force:true});
  }
}
async function pickAndStartFileSecurityScan(mode, directory, control) {
  if (control.disabled || fileSecurityState.starting) return;
  const visit = requestSequence;
  const finish = beginScanChoice(control);
  let path;
  try {
    path = await invokeBounded("pick_file_security_source", {directory}, 300000);
  } catch (error) {
    if (visit === requestSequence) setFileSecurityFeedback(actionError(error, copy("file.selection.action")));
  } finally { finish(); }
  if (visit === requestSequence && path && control.isConnected) await startFileSecurityScan(mode, path, control);
}
async function refreshFileSecurityOperation() {
  if (currentPage !== "files" || !fileSecurityState.operationId || fileSecurityState.requestBusy || document.hidden) return;
  fileSecurityState.requestBusy = true;
  const operationId = fileSecurityState.operationId, visit = requestSequence;
  const isCurrent = () => currentPage === "files" && requestSequence === visit && fileSecurityState.operationId === operationId && !document.hidden;
  try {
    const result = await invokeBounded("get_file_security_scan_status", {operationId}, 10000);
    if (!isCurrent()) return;
    const operation = app.querySelector("#file-security-operation");
    if (result?.operation_id !== operationId || !result.state) throw new Error("Unconfirmed scan status");
    if (operation) {
      // Keep focus, the progress animation and any pending cancel request
      // intact while only the scan counters or phase change.
      const current = operation.querySelector(".file-security-operation.is-active");
      const template = document.createElement("template");
      template.innerHTML = fileSecurityOperationMarkup(result);
      const next = template.content.firstElementChild;
      if (current?.dataset.fileOperation === operationId && next.classList.contains("is-active")) {
        for (const selector of [".operation-heading", ".progress-block", ".file-operation-counts"]) {
          const old = current.querySelector(selector), replacement = next.querySelector(selector);
          if (!old.isEqualNode(replacement)) old.replaceWith(replacement);
        }
      } else {
        operation.replaceChildren(next);
        bindFileSecurityOperation();
      }
      if ([copy("file.scan.statusUnavailableCopy"), copy("file.feedback.scanStarted")].includes(fileSecurityState.feedback)) {
        setFileSecurityFeedback("");
      }
    }
    const state = String(result?.state || "").toUpperCase();
    if (!["QUEUED", "SCANNING", "FINALIZING"].includes(state)) {
      stopFileSecurityPolling();
      if (fileSecurityState.feedback === copy("file.feedback.cancelRequested")) setFileSecurityFeedback("");
      window.setTimeout(() => { if (isCurrent()) loadPage("files", {force: true}); }, 250);
    } else {
      // Scan progress is asynchronous and can be slow. Back off while it is
      // active so the status D-Bus call does not compete with the scan itself.
      fileSecurityState.pollDelayMs = Math.min(fileSecurityState.pollDelayMs + 500, 3000);
      scheduleFileSecurityPolling();
    }
  } catch (error) {
    if (!isCurrent()) return;
    const operation = app.querySelector("#file-security-operation");
    stopFileSecurityPolling();
    setFileSecurityFeedback(copy("file.scan.statusUnavailableCopy"));
    if (operation) { operation.innerHTML = `${emptyState(copy("file.scan.statusUnavailable"), copy("file.scan.statusUnavailableCopy"), "warning")}${actionButton(copy("file.scan.retryStatus"), copy("file.scan.retryStatusDetail"), "secondary", "data-file-scan-status-retry", "refresh")}`; bindFileSecurityOperation(); }
  } finally {
    fileSecurityState.requestBusy = false;
    // A newer Files visit may have encountered this busy slot. Resume its
    // active operation without letting the old response update the new view.
    if (!isCurrent() && currentPage === "files" && app.querySelector("[data-file-operation].is-active")) scheduleFileSecurityPolling();
  }
}
function startFileSecurityPolling() {
  if (fileSecurityState.polling) return;
  fileSecurityState.pollDelayMs = 900;
  refreshFileSecurityOperation();
}
function scheduleFileSecurityPolling() {
  if (fileSecurityState.polling || !fileSecurityState.operationId || document.hidden) return;
  fileSecurityState.polling = window.setTimeout(() => {
    fileSecurityState.polling = null;
    refreshFileSecurityOperation();
  }, fileSecurityState.pollDelayMs);
}
function stopFileSecurityPolling() {
  if (fileSecurityState.polling) window.clearTimeout(fileSecurityState.polling);
  fileSecurityState.polling = null;
}
async function cancelFileSecurityScan(button) {
  const visit = requestSequence;
  const current = () => currentPage === "files" && visit === requestSequence &&
    button.isConnected && fileSecurityState.operationId === button.dataset.fileScanCancel;
  if (!current() || button.disabled) return;
  beginButton(button, copy("file.scan.cancelling"));
  try {
    const result = await invokeBounded("cancel_file_security_scan", {operationId: button.dataset.fileScanCancel}, 10000);
    if (!current()) return;
    if (result?.operation_id !== button.dataset.fileScanCancel ||
        !["QUEUED", "SCANNING", "FINALIZING", "CANCELLED"].includes(result?.state)) {
      throw new Error(result?.detail || copy("file.action.notCompleted"));
    }
    setFileSecurityFeedback(copy("file.feedback.cancelRequested"));
    await refreshFileSecurityOperation();
  } catch (error) {
    if (current()) setFileSecurityFeedback(actionError(error, copy("file.scan.cancellation")));
    endButton(button);
  }
}
async function reviewDetection(button) {
  const {fileReview: detectionId, decision, digest, signature, source} = button.dataset;
  const allow = decision === "ALLOW_24H";
  const label = copy(allow ? "file.review.allow" : "file.review.revoke");
  if (allow && !await confirmAction(copy("file.review.question"), copy("file.review.confirm"), copy("file.review.approve"), true, [
    [copy("file.review.path"), source], [copy("file.review.signature"), signature], ["SHA-256", digest]
  ])) return;
  if (!button.isConnected || currentPage !== "files") return;
  beginButton(button, label);
  try {
    const result = await invokeBounded("review_file_security_detection", {detectionId, digest, decision}, 30000);
    requireDetectionResult(result, detectionId, allow ? "ALLOWED" : "DETECTED");
    setFileSecurityFeedback(copy(allow ? "file.review.until" : "file.review.revoked", {time: localizedTime(result.allowed_until)}));
  } catch (error) {
    setFileSecurityFeedback(actionError(error, label));
  } finally {
    endButton(button);
    if (currentPage === "files") await loadPage("files", {force:true});
  }
}

function requireDetectionResult(result, detectionId, expected) {
  if (!detectionId || result?.detection_id !== detectionId || result.state !== expected) {
    throw new Error(result?.detail || result?.last_error || copy("file.action.notCompleted"));
  }
}

async function quarantineFileSecurityDetection(button) {
  beginButton(button, copy("file.quarantine.moving"));
  try {
    const result = await invokeBounded("quarantine_file_security_detection", {detectionId: button.dataset.fileQuarantine}, 30000);
    requireDetectionResult(result, button.dataset.fileQuarantine, "QUARANTINED");
    setFileSecurityFeedback(copy("file.feedback.quarantined"));
  } catch (error) {
    setFileSecurityFeedback(actionError(error, copy("file.quarantine.action")));
  } finally {
    endButton(button);
    if (currentPage === "files") await loadPage("files", {force: true});
  }
}
async function restoreFileSecurityDetection(button) {
  if (!await confirmAction(copy("file.action.restore"), copy("file.restore.confirm"), copy("file.action.restore"))) return;
  beginButton(button, copy("file.restore.working"));
  try {
    const result = await invokeBounded("restore_file_security_detection", {detectionId: button.dataset.fileRestore, destination: null}, 30000);
    requireDetectionResult(result, button.dataset.fileRestore, "RESTORED");
    setFileSecurityFeedback(copy("file.feedback.restored", {path: result?.staging_path || result?.restore_staging_path || copy("ui.unavailable")}));
  } catch (error) {
    setFileSecurityFeedback(actionError(error, copy("file.restore.action")));
  } finally {
    endButton(button);
    if (currentPage === "files") await loadPage("files", {force: true});
  }
}
async function deleteFileSecurityDetection(button) {
  if (!await confirmAction(copy("file.action.delete"), copy("file.delete.confirm"), copy("file.action.delete"), true)) return;
  beginButton(button, copy("file.delete.working"));
  try {
    const result = await invokeBounded("delete_file_security_detection", {detectionId: button.dataset.fileDelete}, 30000);
    requireDetectionResult(result, button.dataset.fileDelete, "DELETED");
    setFileSecurityFeedback(copy("file.feedback.deleted"));
  } catch (error) {
    setFileSecurityFeedback(actionError(error, copy("file.delete.action")));
  } finally {
    endButton(button);
    if (currentPage === "files") await loadPage("files", {force: true});
  }
}

let navigationRequestBusy = false;
let navigationPending = false;
let navigationInFlight = null;
function followSecurityNavigation(raw) {
  if (!raw) return Promise.resolve();
  if (navigationInFlight?.raw === raw) return navigationInFlight.promise;
  const work = (async () => {
    const [requestedPage, reference] = String(raw).split("|", 2);
    // Incident links use the complete retained case, even if a connection
    // has left the live Activity window or the user paused its display.
    const page = requestedPage === "activity" && reference ? "history" : normalizePage(requestedPage);
    if (!pages.includes(page)) return;
    if (page === "protected-data" && reference && !/^resource_[0-9a-f]{64}$/.test(reference)) return;
    focusedThreatEventId = page === "threats" ? String(reference || "") : "";
    if (["history","activity"].includes(page)) {
      if(reference && !/^incident-[a-f0-9]{24}$/.test(reference)) return;
      securityHistory.focusIncident(reference || "");
    }
    await loadPage(page, {force: ["threats", "protected-data", "history", "activity"].includes(page)});
    if (page === "protected-data" && reference && currentPage === page) {
      const button = [...app.querySelectorAll("[data-guard-detail]")]
        .find(control => control.dataset.guardDetail === reference);
      if (button) await showGuardDetail(button);
      else setStatus("#guard-action-status", copy("guard.block.resourceMissing"));
    }
  })();
  navigationInFlight = {raw, promise: work};
  return work.finally(() => { if (navigationInFlight?.promise === work) navigationInFlight = null; });
}
async function consumeNavigationRequest() {
  if (!window.__TAURI_INTERNALS__?.invoke) return;
  if (navigationRequestBusy) {
    // A replacement may have arrived after the native rename.
    navigationPending = true;
    return;
  }
  navigationRequestBusy = true;
  try {
    do {
      navigationPending = false;
      const raw = await invokeBounded("consume_navigation_request", undefined, 2500);
      // A slow page must not delay a newer destination.
      if (raw) void followSecurityNavigation(raw).catch(() => {});
    } while (navigationPending);
  } catch (_) {
    // Navigation is optional. Leave the current page usable.
    if (navigationPending) window.setTimeout(consumeNavigationRequest, 0);
  } finally {
    navigationRequestBusy = false;
  }
}
async function bindNavigation() {
  if (!window.__TAURI_INTERNALS__?.invoke) return;
  try {
    await window.__TAURI__.event.listen("security-navigation", consumeNavigationRequest);
  } catch (_) {
    // Only use a timer if the native event bridge cannot subscribe.
    window.setInterval(consumeNavigationRequest, 1500);
  }
  // Subscribe before claiming the first request. The event is a hint only.
  await consumeNavigationRequest();
}
function handleVisibilityChange() {
  if (document.hidden) {
    if (stopGuardWatch) stopGuardWatch();
    stopGuardWatch = null;
    if (updatePoll) { window.clearInterval(updatePoll); updatePoll = null; }
    stopFileSecurityPolling();
    return;
  }
  void consumeNavigationRequest();
  if (currentPage === "activity") {
    if (networkActivityState.mode === "live") {
      startNetworkActivityPolling();
      void refreshNetworkActivity();
    }
    else loadNetworkHistory();
  } else {
    loadPage(currentPage);
  }
}
function bindStateEvents() {
  if (eventsBound || !window.__TAURI__?.event?.listen) return;
  eventsBound = true;
  window.__TAURI__.event.listen("security-state-changed", () => { if (!document.hidden && currentPage !== "updates") { if (currentPage === "network" && networkActionState.changingZone) return; if (currentPage === "privacy" && (privacyState.profilePending || privacyState.localActionPending)) return; currentPage === "activity" ? refreshNetworkActivity() : loadPage(currentPage, {force: true}); } });
}
const securityHistory = window.GREYWARD_SECURITY_HISTORY.create({request: invokeBounded, copy, esc, icon, time: localizedTime,
  identityMark: networkIdentityMark, behavioral,
  context: async () => {
    const query = {limit: 100, revision: null, after: null};
    const [apps, resources] = await Promise.allSettled([
      invokeBounded("list_application_security_applications", {query}, 8000),
      invokeBounded("list_application_security_resources", {query}, 8000),
    ]);
    const liveApps = apps.status === "fulfilled" ? applicationSecurity.live(apps.value) : null;
    const liveResources = resources.status === "fulfilled" ? applicationSecurity.live(resources.value) : null;
    return {applications: Object.fromEntries((liveApps?.applications || []).map(item => [item.record.identity.installation_ref, item.record.identity.display_name])),
      resources: Object.fromEntries((liveResources?.resources || []).map(item => [item.resource_ref, item.label]))};
  }});
const applicationView = window.GREYWARD_APPLICATION_VIEW.create({esc, copy, icon, live: applicationSecurity.live, locksCurrent: applicationSecurity.locksCurrent, time: localizedTime, eventRow: securityHistory.row});
bindStateEvents();
// A segment is a pointer shortcut to its labelled, keyboard-accessible row.
// Resolve the current row on every event as live evidence can replace both.
function linkedDomain(target) {
  const part = target?.closest?.("[data-domain-segment], [data-domain-row]");
  if (!part) return null;
  const index = Number(part.dataset.domainSegment ?? part.dataset.domainRow);
  if (!Number.isInteger(index)) return null;
  return {row:app.querySelector(`[data-domain-row="${index}"]`),
    segment:app.querySelector(`[data-domain-segment="${index}"]`)};
}
function syncDomainFocus(event) {
  const pair = linkedDomain(event.target);
  if (!pair) return;
  const keyboard = event.type.startsWith("focus");
  const present = event.type === "focusin" || event.type === "pointerover";
  for (const part of [pair.row, pair.segment]) {
    part?.classList.toggle(keyboard ? "linked-focus" : "linked-hover", present);
  }
}
for (const name of ["pointerover","pointerout","focusin","focusout"]) app.addEventListener(name, syncDomainFocus);
// The summary is replaced on a live tick. Keep one listener on the stable shell.
app.addEventListener("click", event => {
  if (event.target.closest("[data-domain-segment]")) linkedDomain(event.target)?.row?.click();
  if (!event.target.closest("[data-activity-chart]") || currentPage !== "activity") return;
  const view = networkActivityState.frozen || networkActivityState;
  globalThis.GREYWARD_ACTIVITY_CHART.inspect(view.summary, view.receivedAt, copy, esc);
});
document.addEventListener("keydown", event => {
  if (event.defaultPrevented || event.isComposing || event.repeat || !event.ctrlKey || event.altKey || event.shiftKey || event.metaKey) return;
  if (event.key.toLowerCase() === "k") {
    event.preventDefault();
    showPageFinder();
  }
});
document.addEventListener("visibilitychange", handleVisibilityChange);
startupMarkOnce("frontend_bootstrap_complete");
// Opening a notification should not collect Overview (including DNF and
// firmware) before loading the actual destination. A stalled bridge must
// never leave a blank window or replace a route already chosen by the user.
function openInitialPage() {
  if (requestSequence !== 0) return;
  const startupParameters = new URLSearchParams(window.location.search);
  focusedThreatEventId = startupParameters.get("event") || "";
  void loadPage(startupParameters.get("page") || "overview");
}
const initialFallback = window.setTimeout(openInitialPage, 120);
void bindNavigation().finally(() => {
  window.clearTimeout(initialFallback);
  openInitialPage();
});

// Native dialog top-layer provides modal focus containment and Escape handling.
// Kept outside #app so background reads cannot discard a pending decision.
function confirmAction(title, description, confirmLabel, destructive = false, facts = []) {
  if (document.querySelector(".confirmation-dialog")) return Promise.resolve(false);
  const trigger = document.activeElement;
  const request = requestSequence;
  const dialog = document.createElement("dialog");
  dialog.className = "confirmation-dialog";
  dialog.setAttribute("aria-labelledby", "confirmation-title");
  dialog.setAttribute("aria-describedby", "confirmation-description");
  dialog.innerHTML = `<form method="dialog"><div class="dialog-symbol ${destructive ? "is-destructive" : ""}">${icon(facts.length ? "shield" : destructive ? "clean" : "file")}</div><h2 id="confirmation-title">${esc(title)}</h2><p id="confirmation-description">${esc(description)}</p>${facts.length ? `<dl class="guard-review-facts" tabindex="0">${facts.map(([label, value]) => `<div><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`).join("")}</dl>` : ""}<div class="dialog-actions"><button class="action-button secondary" value="cancel" autofocus>${esc(copy("ui.cancel"))}</button><button class="action-button ${destructive ? "destructive" : "primary"}" value="confirm">${esc(confirmLabel)}</button></div></form>`;
  document.body.append(dialog);
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => {
      const accepted = dialog.returnValue === "confirm" && request === requestSequence;
      dialog.remove();
      if (trigger?.isConnected) trigger.focus({preventScroll: true});
      resolve(accepted);
    }, {once: true});
    dialog.showModal();
  });
}
function viewControlKey(element) {
  if (!element) return null;
  if (element.id) return `#${CSS.escape(element.id)}`;
  const attribute = [...element.attributes].find((item) => item.name.startsWith("data-"));
  return attribute ? `${element.localName}[${attribute.name}="${CSS.escape(attribute.value)}"]` : null;
}
function disclosureKey(element) {
  const summary = element.querySelector(":scope > summary");
  const label = summary?.querySelector("span")?.textContent?.trim() || summary?.textContent?.trim() || "";
  const owner = element.closest("[data-view-key]")?.dataset.viewKey || element.closest("article")?.querySelector("strong")?.textContent?.trim() || "";
  return `${owner}::${label}`;
}
function captureViewState() {
  const frame = app.querySelector(".content-frame");
  const active = document.activeElement;
  return {
    permissionQuery: frame?.querySelector("[data-permission-search]")?.value,
    permissionReview: frame?.querySelector("[data-permission-review]")?.checked,
    inspectionPath: frame?.querySelector("#safe-open-path")?.value,
    open: new Set([...(frame?.querySelectorAll("details[open]") || [])].map(disclosureKey)),
    closedPages: new Set([...(frame?.querySelectorAll("details.package-group:not([open])") || [])].map(disclosureKey)),
    focus: frame?.contains(active) ? viewControlKey(active) : null,
    summary: frame?.contains(active) && active.localName === "summary" ? disclosureKey(active.parentElement) : null,
  };
}
function restoreViewState(state) {
  const frame = app.querySelector(".content-frame");
  if (!frame || !state) return;
  const canFocus = !document.querySelector("dialog[open]");
  if (state.open.size || state.closedPages.size || state.summary) {
    for (const details of frame.querySelectorAll("details")) {
      const key = disclosureKey(details);
      if (state.open.has(key)) details.open = true;
      else if (state.closedPages.has(key)) details.open = false;
      if (canFocus && state.summary === key) details.querySelector("summary")?.focus({preventScroll: true});
    }
  }
  const path = frame.querySelector("#safe-open-path");
  if (path && state.inspectionPath) {
    path.value = state.inspectionPath;
    const hint = frame.querySelector("#safe-open-status");
    if (hint && hint.textContent === copy("file.safeOpen.noneSelected")) hint.textContent = "";
  }
  restorePermissionFilter(frame, state);
  if (canFocus && state.focus) frame.querySelector(state.focus)?.focus({preventScroll: true});
}
function restorePermissionFilter(frame, state) {
  const query = frame.querySelector("[data-permission-search]");
  if (!query || state.permissionQuery === undefined) return;
  query.value = state.permissionQuery;
  frame.querySelector("[data-permission-review]").checked = state.permissionReview;
  query.dispatchEvent(new Event("input"));
}
