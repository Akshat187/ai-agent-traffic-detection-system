/**
 * SentinelTrace Dashboard Client Application
 * Powers real-time analytics, 2D mouse trajectory visualizer,
 * FP-Agent Experiment Lab, and Adversarial Attack Simulation.
 */

let timelineChart = null;
let distributionChart = null;
let keystrokeChart = null;

let allSessions = [];
let selectedSession = null;
let animationFrameId = null;

let selectedSite = "ALL";
let selectedSource = "ALL";
let selectedRange = "24h";
let overviewFetchToken = 0;
let overviewLoadedScope = null; // scope key of last painted stats; null = nothing loaded yet
let liveFeedPaused = false;
let sessionsFetchToken = 0;
function refreshAll(){ if(typeof fetchOverviewStats==="function") fetchOverviewStats(); if(typeof fetchSessions==="function") fetchSessions(); }
let feedbackFetchToken = 0;
let registeredSites = [];
let selectedInstallSite = null;
let oneTimeMintedSiteKeys = {};

let _syncingHistory = false;
let pendingExplorerSessionId = null;
let explorerLoadToken = 0;
let liveWebSocket = null;
let isLoggingOut = false;
const seenWsEventIds = new Set();
let lastWsEventTs = 0;
let lastWsCursor = 0;
let wsClientId = (() => {
  try {
    const existing = window.sessionStorage?.getItem("st_ws_client_id");
    if (existing) return existing;
    const created = `dash_${Math.random().toString(36).slice(2, 10)}`;
    window.sessionStorage?.setItem("st_ws_client_id", created);
    return created;
  } catch (_) {
    return `dash_${Math.random().toString(36).slice(2, 10)}`;
  }
})();
let wsReconnectAttempt = 0;
let wsReconnectTimer = null;
let lastWsMessageAt = 0;
let topologySessions = [];
let pendingIncidentSessions = null;
let incidentQueueFrozen = false;
let replayEventFilter = "all";
let lastBenchmarkData = null;

let currentUserPrincipal = null;
let teamUsersCache = [];
let teamInvitationsCache = [];
let teamRolesData = null;
let activeDrawerUserId = null;

function hasPerm(permId) {
  if (!currentUserPrincipal) return false;
  if (currentUserPrincipal.role === "super_admin") return true;
  const perms = new Set(currentUserPrincipal.permissions || []);
  if (permId === "users.invite") {
    return perms.has("users.invite") && Boolean(currentUserPrincipal.can_invite_users);
  }
  if (permId === "users.read") {
    return perms.has("users.read") || (currentUserPrincipal.role === "admin" && Boolean(currentUserPrincipal.can_invite_users));
  }
  return perms.has(permId);
}

function hasAnyPerm(...permIds) {
  return permIds.some((pid) => hasPerm(pid));
}

function mfaEnrollmentBlocksPlatform() {
  return Boolean(currentUserPrincipal?.mfa_setup_required && currentUserPrincipal?.mfa_enforced);
}

function canAccessTab(tabId) {
  if (mfaEnrollmentBlocksPlatform() && tabId !== "tab-security" && tabId !== "tab-profile") {
    return false;
  }
  switch (tabId) {
    case "tab-team":
      return hasAnyPerm("users.read", "users.invite", "users.manage", "roles.manage");
    case "tab-sites":
      return hasPerm("sites.read");
    case "tab-health":
      return hasPerm("system.health.read");
    case "tab-settings":
      return hasAnyPerm("model.configure", "model.retrain");
    case "tab-adversarial":
      return hasPerm("adversarial.run");
    case "tab-experiments":
      return hasAnyPerm("experiments.read", "experiments.run");
    case "tab-overview":
    case "tab-sessions":
    case "tab-explorer":
      return hasPerm("sessions.read");
    case "tab-profile":
    case "tab-security":
      return true;
    default:
      return true;
  }
}

function applyRbacUiVisibility() {
  if (!currentUserPrincipal) return;
  document.body.classList.add("rbac-ready");
  document.querySelectorAll("[data-perm]").forEach((el) => {
    const perm = el.getAttribute("data-perm");
    if (!perm) return;
    el.classList.toggle("hidden", !hasPerm(perm));
  });
  document.querySelectorAll("[data-any-perm]").forEach((el) => {
    const raw = el.getAttribute("data-any-perm") || "";
    const perms = raw.split(",").map((s) => s.trim()).filter(Boolean);
    el.classList.toggle("hidden", !hasAnyPerm(...perms));
  });

  const banner = document.getElementById("mfa-required-banner");
  if (banner) {
    const onSecurityTab = !document.getElementById("tab-security")?.classList.contains("hidden");
    banner.classList.toggle("hidden", !currentUserPrincipal.mfa_setup_required || onSecurityTab);
    const title = document.getElementById("mfa-banner-title");
    const message = document.getElementById("mfa-banner-message");
    if (currentUserPrincipal.mfa_enforced) {
      if (title) title.textContent = "MFA enrolment required — platform access is blocked";
      if (message) message.textContent = "This deployment enforces Super Admin MFA. Complete TOTP enrolment and save recovery codes before using platform endpoints.";
    } else {
      if (title) title.textContent = "MFA enrolment required for Super Admin in production";
      if (message) message.textContent = "This non-production deployment does not enforce enrolment yet. Configure a TOTP authenticator and save recovery codes before production use.";
    }
  }
  document.body.classList.toggle("mfa-enrollment-blocked", mfaEnrollmentBlocksPlatform());
  const viewerCta = document.getElementById("overview-viewer-install-cta");
  if (viewerCta) viewerCta.classList.toggle("hidden", !(hasPerm("sites.read") && !hasPerm("sites.create")));

  const nameEl = document.getElementById("sidebar-user-name");
  if (nameEl) {
    const displayName = currentUserPrincipal.full_name || currentUserPrincipal.username || currentUserPrincipal.email || "user";
    nameEl.textContent = displayName;
    nameEl.title = [displayName, currentUserPrincipal.email].filter(Boolean).join(" · ");
  }
  const roleEl = document.getElementById("sidebar-user-role");
  if (roleEl) {
    roleEl.textContent = String(currentUserPrincipal.role || "viewer").replace("_", " ");
  }
}

async function fetchCurrentPrincipal() {
  try {
    const res = await apiFetch("/api/v1/auth/me");
    if (!res.ok) return null;
    const data = await res.json();
    if (data && data.mfa_pending) {
      window.location.assign("/login?mfa=1");
      return null;
    }
    currentUserPrincipal = data;
    return data;
  } catch (err) {
    console.warn("Failed to load current user principal:", err);
    return null;
  }
}

function showInlineAlert(elId, message, isError = false) {
  const el = document.getElementById(elId);
  if (!el) return;
  if (!message) {
    el.textContent = "";
    el.classList.add("hidden");
    return;
  }
  el.textContent = message;
  el.className = isError
    ? "p-3 rounded-lg text-xs font-medium border bg-rose-500/15 border-rose-500/30 text-rose-200"
    : "p-3 rounded-lg text-xs font-medium border bg-emerald-500/15 border-emerald-500/30 text-emerald-200";
  el.classList.remove("hidden");
}

function redirectToLogin() {
  const nextTarget = encodeURIComponent((window.location.pathname || "/dashboard") + (window.location.search || ""));
  window.location.assign(`/login?next=${nextTarget}`);
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  if (res.status === 401) {
    redirectToLogin();
  }
  return res;
}

async function logoutAdmin() {
  isLoggingOut = true;
  if (liveWebSocket) {
    try {
      liveWebSocket.close();
    } catch (_) {}
  }
  try {
    await fetch("/api/v1/auth/logout", { method: "POST" });
  } catch (_) {}
  window.location.assign("/login");
}

document.addEventListener("DOMContentLoaded", async function () {
  bindAccountAndTeamListeners();
  initTabs();
  initCharts();

  await fetchCurrentPrincipal();
  applyRbacUiVisibility();

  const initialState = parseDashboardStateFromUrl();
  if (!canAccessTab(initialState.tab)) {
    initialState.tab = mfaEnrollmentBlocksPlatform() ? "tab-security" : (hasPerm("sessions.read") ? "tab-overview" : "tab-profile");
    initialState.session = null;
  }
  syncDashboardHistory(initialState, { replace: true });
  applyDashboardNavState(initialState, { refreshTabData: false });

  if (hasPerm("sites.read")) {
    fetchSites();
  } else {
    registeredSites = (currentUserPrincipal?.allowed_site_ids || []).map((sid) => ({ site_id: sid, name: sid }));
    populateSiteFilterDropdowns();
  }
  if (hasPerm("audit.read")) fetchAuditLogs();
  if (hasPerm("webhooks.manage")) fetchWebhookDeliveries();
  if (hasPerm("system.health.read")) fetchSystemHealth();
  if (hasPerm("sessions.read")) {
    fetchOverviewStats();
    fetchSessions();
    initWebSocket();
  }

  // Fallback poll every 15 seconds (WebSocket pushes live updates instantaneously)
  setInterval(() => {
    if (document.visibilityState === "visible" && !liveFeedPaused) {
      if (hasPerm("sessions.read")) {
        fetchOverviewStats();
        fetchSessions();
      }
      if (hasPerm("system.health.read") && !document.getElementById("tab-health")?.classList.contains("hidden")) {
        fetchSystemHealth();
      }
    }
  }, 15000);

  // When the user switches back to this tab, refresh immediately
  // so data isn't stale from while the tab was hidden
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && !liveFeedPaused) {
      if (hasPerm("sessions.read")) {
        fetchOverviewStats();
        fetchSessions();
      }
      if (hasPerm("system.health.read") && !document.getElementById("tab-health")?.classList.contains("hidden")) {
        fetchSystemHealth();
      }
    }
  });

  initKpiTilt();
  const iq=document.getElementById("incident-queue");
  if(iq){iq.addEventListener("mouseenter",()=>incidentQueueFrozen=true);iq.addEventListener("mouseleave",()=>incidentQueueFrozen=false);iq.addEventListener("focusin",()=>incidentQueueFrozen=true);iq.addEventListener("focusout",()=>incidentQueueFrozen=false);}
  setInterval(()=>{if(liveWebSocket&&liveWebSocket.readyState===WebSocket.OPEN&&lastWsMessageAt&&Date.now()-lastWsMessageAt>45000)setLiveState("DELAYED");},5000);
  // Setup Event Listeners
  const siteSelect = document.getElementById("global-site-select");
  if (siteSelect) {
    siteSelect.addEventListener("change", function(e) {
      setSiteFilter(e.target.value);
    });
  }

  const sourceSelect = document.getElementById("global-source-select");
  if (sourceSelect) {
    sourceSelect.addEventListener("change", function(e) {
      setSourceFilter(e.target.value);
    });
  }

  document.querySelectorAll("#overview-timerange-pills [data-range]").forEach((btn) => {
    btn.setAttribute("aria-pressed", btn.dataset.range === selectedRange ? "true" : "false");
    btn.addEventListener("click", () => {
      selectedRange = btn.dataset.range;
      document.querySelectorAll("#overview-timerange-pills [data-range]").forEach((b) => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      });
      invalidateFeedbackStats();
      fetchOverviewStats();
    });
  });
  document.querySelectorAll("#overview-traffic-filters [data-traffic-filter]").forEach((btn) => {
    btn.setAttribute("aria-pressed", btn.classList.contains("active") ? "true" : "false");
    btn.addEventListener("click", () => {
      document.querySelectorAll("#overview-traffic-filters [data-traffic-filter]").forEach((b) => {
        b.classList.toggle("active", b === btn);
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      });
      applyTrafficFilterToChart(btn.dataset.trafficFilter);
    });
  });

  const sessionSiteFilter = document.getElementById("session-filter-site");
  if (sessionSiteFilter) {
    sessionSiteFilter.addEventListener("change", function(e) {
      setSiteFilter(e.target.value);
    });
  }

  const sessionSourceFilter = document.getElementById("session-filter-source");
  if (sessionSourceFilter) {
    sessionSourceFilter.addEventListener("change", function(e) {
      setSourceFilter(e.target.value);
    });
  }

  const filterSelect = document.getElementById("session-filter-class");
  if (filterSelect) filterSelect.addEventListener("change", applySessionFilters);

  const sortSelect = document.getElementById("session-sort-select");
  if (sortSelect) sortSelect.addEventListener("change", applySessionFilters);

  const searchInput = document.getElementById("session-search-input");
  if (searchInput) searchInput.addEventListener("input", applySessionFilters);

  const refreshBtn = document.getElementById("refresh-sessions-btn");
  if (refreshBtn) refreshBtn.addEventListener("click", () => { fetchSessions(); fetchOverviewStats(); });

  const explorerSelect = document.getElementById("explorer-session-select");
  if (explorerSelect) {
    explorerSelect.addEventListener("change", (e) => {
      const sessionId = e.target.value;
      if (!sessionId) {
        resetExplorerView();
        syncDashboardHistory({ tab: "tab-explorer", session: null });
        return;
      }
      syncDashboardHistory({ tab: "tab-explorer", session: sessionId });
      selectExplorerSession(sessionId);
    });
  }

  const explorerBackBtn = document.getElementById("explorer-back-btn");
  if (explorerBackBtn) explorerBackBtn.addEventListener("click", navigateExplorerBack);

  const playBtn = document.getElementById("trajectory-play-btn");
  if (playBtn) playBtn.addEventListener("click", playTrajectoryAnimation);

  const resetBtn = document.getElementById("trajectory-reset-btn");
  if (resetBtn) resetBtn.addEventListener("click", drawStaticTrajectory);

  const registerSiteForm = document.getElementById("register-site-form");
  if (registerSiteForm) registerSiteForm.addEventListener("submit", handleRegisterSite);

  const installTaskSelect = document.getElementById("install-snippet-task");
  if (installTaskSelect) {
    installTaskSelect.addEventListener("change", () => {
      if (selectedInstallSite) showSiteInstallSnippet(selectedInstallSite, installTaskSelect.value);
    });
  }

  const copySnippetBtn = document.getElementById("copy-snippet-btn");
  if (copySnippetBtn) {
    copySnippetBtn.addEventListener("click", () => {
      const code = document.getElementById("install-snippet-code")?.textContent || "";
      copyTextToClipboard(code, copySnippetBtn, "Copy Tag");
    });
  }

  const rotateKeyBtn = document.getElementById("rotate-api-key-btn");
  if (rotateKeyBtn) {
    rotateKeyBtn.addEventListener("click", () => {
      if (selectedInstallSite?.site_id) {
        rotateSiteApiKey(selectedInstallSite.site_id);
      }
    });
  }

  const copyOneTimeBtn = document.getElementById("copy-onetime-key-btn");
  if (copyOneTimeBtn) {
    copyOneTimeBtn.addEventListener("click", () => {
      const siteId = selectedInstallSite?.site_id;
      const secret = siteId ? oneTimeMintedSiteKeys[siteId] : "";
      if (secret) copyTextToClipboard(secret, copyOneTimeBtn, "Copy Key");
    });
  }

  const dismissOneTimeBtn = document.getElementById("dismiss-onetime-key-btn");
  if (dismissOneTimeBtn) {
    dismissOneTimeBtn.addEventListener("click", () => {
      if (selectedInstallSite?.site_id) {
        delete oneTimeMintedSiteKeys[selectedInstallSite.site_id];
      }
      updateInstallApiKeyDisplay();
    });
  }

  // Preload latest experiment lab benchmarks if permitted
  if (hasAnyPerm("experiments.read", "experiments.run")) {
    loadLabData();
  }
  if (initialState.tab === "tab-team") loadTeamData();
  else if (initialState.tab === "tab-profile") loadProfileTab();
  else if (initialState.tab === "tab-security") loadSecurityTab();
});

function buildFilterQuery(extra = {}) {
  const params = new URLSearchParams(extra);
  if (selectedSite && selectedSite !== "ALL") params.set("site_id", selectedSite);
  if (selectedSource && selectedSource !== "ALL") params.set("source", selectedSource);
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

// Session Explorer must never show a session outside the site filter.
// Pure helpers (also exercised directly by regression tests).
function sessionMatchesSiteFilter(session, siteFilter) {
  if (!siteFilter || siteFilter === "ALL") return true;
  return !!session && session.site_id === siteFilter;
}

function explorerSessionsForSite(sessions, siteFilter) {
  return (sessions || []).filter(s => sessionMatchesSiteFilter(s, siteFilter));
}

function resolveExplorerSelection(sessions, currentId, siteFilter) {
  if (!currentId) return "";
  const visible = explorerSessionsForSite(sessions, siteFilter);
  return visible.some(s => s.session_id === currentId) ? currentId : "";
}

function clearExplorerIfOutsideSiteFilter() {
  const selected = selectedSession?.session || null;
  if (selected && !sessionMatchesSiteFilter(selected, selectedSite)) {
    resetExplorerView();
    return true;
  }
  if (pendingExplorerSessionId) {
    const pending = allSessions.find(s => s.session_id === pendingExplorerSessionId);
    // Unknown pending session: its site cannot be proven to match the new
    // filter, and an in-flight load could land after the filter change.
    // Clear it (reset also invalidates the load token) rather than risk
    // showing another site's session under this filter.
    if (!pending || !sessionMatchesSiteFilter(pending, selectedSite)) {
      resetExplorerView();
      return true;
    }
  }
  return false;
}

function setSiteFilter(value) {
  selectedSite = value || "ALL";
  const globalSel = document.getElementById("global-site-select");
  const sessionSel = document.getElementById("session-filter-site");
  if (globalSel && globalSel.value !== selectedSite) globalSel.value = selectedSite;
  if (sessionSel && sessionSel.value !== selectedSite) sessionSel.value = selectedSite;
  clearExplorerIfOutsideSiteFilter();
  invalidateFeedbackStats();
  fetchOverviewStats();
  fetchSessions();
  fetchWebhookDeliveries();
  reconnectWebSocketForSiteChange();
}

function setSourceFilter(value) {
  selectedSource = value || "ALL";
  const globalSel = document.getElementById("global-source-select");
  const sessionSel = document.getElementById("session-filter-source");
  if (globalSel && globalSel.value !== selectedSource) globalSel.value = selectedSource;
  if (sessionSel && sessionSel.value !== selectedSource) sessionSel.value = selectedSource;
  invalidateFeedbackStats();
  fetchOverviewStats();
  fetchSessions();
  fetchWebhookDeliveries();
}

function isDemoSession(s) {
  if (!s) return false;
  const src = (s.data_source || "").toLowerCase();
  return !!(s.is_synthetic || src.startsWith("synthetic")
    || String(s.label_trust || "").trim().toUpperCase() === "SYNTHETIC");
}
function renderSyntheticBadge(session) {
  return isDemoSession(session)
    ? '<span class="synthetic-badge" title="Synthetic/demo-labelled session — not real-user evidence">SYNTHETIC / DEMO</span>' : "";
}

// Load Registered Sites
function populateSiteFilterDropdowns() {
  const selects = [
    document.getElementById("global-site-select"),
    document.getElementById("session-filter-site"),
  ].filter(Boolean);

  selects.forEach(select => {
    const currentVal = select.value || selectedSite || "ALL";
    const allSitesLabel = currentUserPrincipal?.all_sites_access || currentUserPrincipal?.role === "super_admin" ? "All Sites" : "All my sites";
    select.innerHTML = `<option value="ALL">${allSitesLabel}</option>`;
    select.title = allSitesLabel;

    registeredSites.forEach(site => {
      const opt = document.createElement("option");
      opt.value = site.site_id;
      opt.textContent = site.name ? `${site.name} (${site.site_id})` : site.site_id;
      opt.title = opt.textContent;
      select.appendChild(opt);
    });

    if ([...select.options].some(o => o.value === currentVal)) {
      select.value = currentVal;
    }
  });
}

async function fetchSites() {
  try {
    const res = await apiFetch("/api/v1/sites");
    if (!res.ok) return;
    const data = await res.json();
    registeredSites = data.sites || [];
    populateSiteFilterDropdowns();

    const refreshedSite = document.getElementById("global-site-select")?.value || "ALL";
    if (refreshedSite !== selectedSite) {
      selectedSite = refreshedSite;
      invalidateFeedbackStats();
    }
    renderSitesTable(registeredSites);

    if (selectedInstallSite) {
      const refreshed = registeredSites.find(s => s.site_id === selectedInstallSite.site_id);
      if (refreshed) {
        showSiteInstallSnippet(refreshed, document.getElementById("install-snippet-task")?.value);
      }
    } else if (registeredSites.length > 0) {
      showSiteInstallSnippet(registeredSites[0], "general");
    }
  } catch (err) {
    console.warn("Failed to fetch sites:", err);
  }
}

function buildSiteSnippet(site, taskOverride) {
  const task = (taskOverride || "general").trim() || "general";
  if (site && site.embed_snippet) {
    if (/data-task="[^"]*"/.test(site.embed_snippet)) {
      return site.embed_snippet.replace(/data-task="[^"]*"/, `data-task="${task}"`);
    }
    return site.embed_snippet.replace(/async><\/script>$/, `data-task="${task}" data-require-consent="true" async></script>`);
  }
  const origin = window.location.origin.replace(/\/$/, "");
  return `<script src="${origin}/sentinel.js?v=1.4.3" data-site-id="${site.site_id}" data-task="${task}" data-require-consent="true" async></script>`;
}

function updateInstallApiKeyDisplay() {
  const keyValEl = document.getElementById("install-api-key-value");
  const wrapEl = document.getElementById("install-api-key-wrap");
  const bannerEl = document.getElementById("one-time-key-banner");
  const oneTimeValEl = document.getElementById("one-time-key-value");
  if (!keyValEl || !wrapEl) return;

  const siteId = selectedInstallSite?.site_id;
  const oneTimeSecret = (siteId && oneTimeMintedSiteKeys[siteId]) || "";
  const preview = selectedInstallSite?.api_key_preview || "st_live_••••••••••••";

  wrapEl.classList.remove("hidden");
  keyValEl.textContent = preview;

  if (bannerEl && oneTimeValEl) {
    if (oneTimeSecret) {
      oneTimeValEl.textContent = oneTimeSecret;
      bannerEl.classList.remove("hidden");
    } else {
      oneTimeValEl.textContent = "";
      bannerEl.classList.add("hidden");
    }
  }
}

async function rotateSiteApiKey(siteId) {
  if (!siteId) return;
  if (!confirm(`Rotate API key for site "${siteId}"? Any backend service using the previous key will immediately lose access.`)) {
    return;
  }
  const btn = document.getElementById("rotate-api-key-btn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Rotating...";
  }
  try {
    const res = await apiFetch(`/api/v1/sites/${encodeURIComponent(siteId)}/rotate-key`, {
      method: "POST",
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      alert(`Failed to rotate key: ${errData.detail || res.statusText}`);
      return;
    }
    const updated = await res.json();
    if (updated.api_key) {
      oneTimeMintedSiteKeys[siteId] = updated.api_key;
    }
    await Promise.all([fetchSites(), fetchAuditLogs()]);
    showSiteInstallSnippet(updated, document.getElementById("install-snippet-task")?.value || "general");
  } catch (err) {
    alert(`Failed to rotate key: ${err}`);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Rotate Key";
    }
  }
}

async function fetchWebhookDeliveries() {
  if (!hasPerm("webhooks.manage")) return;
  const tbody = document.getElementById("webhook-deliveries-tbody");
  if (!tbody) return;
  const statusFilter = document.getElementById("webhook-status-filter")?.value || "ALL";
  const params = new URLSearchParams({ limit: "30" });
  if (selectedSite && selectedSite !== "ALL") params.set("site_id", selectedSite);
  if (statusFilter && statusFilter !== "ALL") params.set("status", statusFilter);

  try {
    const res = await apiFetch(`/api/v1/webhooks/deliveries?${params.toString()}`);
    if (!res.ok) return;
    const data = await res.json();
    const counts = data.counts || {};
    const elDelivered = document.getElementById("wh-count-delivered");
    const elRetrying = document.getElementById("wh-count-retrying");
    const elFailed = document.getElementById("wh-count-failed");
    if (elDelivered) elDelivered.textContent = `Delivered: ${counts.delivered ?? 0}`;
    if (elRetrying) elRetrying.textContent = `Pending/Retry: ${(counts.pending ?? 0) + (counts.retrying ?? 0) + (counts.delivering ?? 0)}`;
    if (elFailed) elFailed.textContent = `Failed: ${counts.failed ?? 0}`;

    const rows = data.deliveries || [];
    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" class="py-6 text-center text-slate-500">No webhook deliveries recorded yet. Configure a webhook on a site, then use Test Webhook.</td></tr>';
      return;
    }

    tbody.innerHTML = rows.map(d => {
      const st = String(d.status || "pending");
      const badgeCls =
        st === "delivered" ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30" :
        st === "failed" ? "bg-rose-500/15 text-rose-300 border-rose-500/30" :
        st === "retrying" ? "bg-amber-500/15 text-amber-300 border-amber-500/30" :
        "bg-blue-500/15 text-blue-300 border-blue-500/30";
      const httpStr = d.last_http_status != null ? `HTTP ${d.last_http_status}` : "Pending";
      const attemptsStr = `${d.attempt_count ?? 0}/${d.max_attempts ?? 5}`;
      const attemptTrail = Array.isArray(d.attempts) && d.attempts.length > 0
        ? d.attempts.map(a => `#${a.attempt_number}:${a.http_status != null ? a.http_status : (a.error_code || "ERR")}(${Math.round(a.duration_ms || 0)}ms)`).join(" -> ")
        : "";
      const detailStr = d.last_error || (d.next_attempt_at && st === "retrying" ? `Next retry: ${d.next_attempt_at}` : (d.target_url || "—"));
      const tsStr = d.last_attempt_at || d.created_at || "—";
      const sessionLabel = d.session_id ? `${d.session_id.slice(0, 14)}…` : d.event_type;
      return `
        <tr class="hover:bg-white/[0.03] transition">
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-200 whitespace-nowrap" title="${escapeHTML(String(d.target_url || ""))}">${escapeHTML(String(d.event_id || ""))}</td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-300">
            <div>${escapeHTML(String(d.site_name || d.site_id || ""))}</div>
            <div class="text-[10px] text-slate-500">${escapeHTML(String(sessionLabel || ""))}</div>
          </td>
          <td class="py-2.5 px-3">
            <span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${badgeCls}">${escapeHTML(st.toUpperCase())}</span>
          </td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
            <div>${escapeHTML(httpStr)} <span class="text-slate-500">(${escapeHTML(attemptsStr)})</span></div>
            ${attemptTrail ? `<div class="text-[10px] text-slate-400 max-w-[200px] truncate" title="${escapeHTML(attemptTrail)}">${escapeHTML(attemptTrail)}</div>` : ""}
          </td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-400 max-w-[240px] truncate" title="${escapeHTML(String(detailStr))}">${escapeHTML(String(detailStr))}</td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHTML(String(tsStr))}</td>
          <td class="py-2.5 px-3 text-right whitespace-nowrap">
            <button type="button" data-action="retryWebhookDelivery" data-args="${escapeHTML(JSON.stringify([Number(d.id)]))}"
                    class="px-2.5 py-1 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 border border-white/10 text-[11px] font-semibold transition">
              Retry
            </button>
          </td>
        </tr>
      `;
    }).join("");
  } catch (err) {
    console.warn("Failed to fetch webhook deliveries:", err);
  }
}

async function retryWebhookDelivery(deliveryId) {
  try {
    const res = await apiFetch(`/api/v1/webhooks/deliveries/${encodeURIComponent(deliveryId)}/retry`, {
      method: "POST",
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      alert(`Retry failed: ${errData.detail || res.statusText}`);
      return;
    }
    await Promise.all([fetchWebhookDeliveries(), fetchAuditLogs()]);
  } catch (err) {
    alert(`Retry failed: ${err}`);
  }
}

async function testSiteWebhook(siteId) {
  try {
    const res = await apiFetch(`/api/v1/sites/${encodeURIComponent(siteId)}/webhook/test`, {
      method: "POST",
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      alert(`Test webhook failed: ${errData.detail || res.statusText}`);
      return;
    }
    await Promise.all([fetchWebhookDeliveries(), fetchAuditLogs()]);
  } catch (err) {
    alert(`Test webhook failed: ${err}`);
  }
}

async function fetchAuditLogs() {
  if (!hasPerm("audit.read")) return;
  const tbody = document.getElementById("audit-logs-tbody");
  if (!tbody) return;
  try {
    const res = await apiFetch("/api/v1/audit-logs?limit=25");
    if (!res.ok) return;
    const data = await res.json();
    const logs = data.logs || [];
    if (logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="py-6 text-center text-slate-500">No audit events recorded yet. Account, site, and security actions will appear here.</td></tr>';
      return;
    }
    tbody.innerHTML = logs.map(entry => {
      const targetStr = [entry.target_type, entry.target_id].filter(Boolean).join(":") || "—";
      const detailsStr = entry.details && Object.keys(entry.details).length > 0
        ? JSON.stringify(entry.details)
        : "—";
      return `
        <tr class="hover:bg-white/[0.03] transition">
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHTML(String(entry.created_at || ""))}</td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-200">${escapeHTML(String(entry.actor || ""))}</td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-blue-300">${escapeHTML(String(entry.action || ""))}</td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-300">${escapeHTML(targetStr)}</td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-400 max-w-[240px] truncate" title="${escapeHTML(detailsStr)}">${escapeHTML(detailsStr)}</td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-500">${escapeHTML(String(entry.client_ip || "—"))}</td>
        </tr>
      `;
    }).join("");
  } catch (err) {
    console.warn("Failed to fetch audit logs:", err);
  }
}

function showSiteInstallSnippet(site, taskOverride) {
  if (!site) return;
  selectedInstallSite = site;

  const emptyEl = document.getElementById("install-snippet-empty");
  const activeEl = document.getElementById("install-snippet-active");
  const badgeEl = document.getElementById("install-site-badge");
  const idEl = document.getElementById("install-site-id");
  const originsEl = document.getElementById("install-site-origins");
  const taskSelect = document.getElementById("install-snippet-task");
  const codeEl = document.getElementById("install-snippet-code");
  const localWarnEl = document.getElementById("install-localhost-warning");
  const originPreviewEl = document.getElementById("install-origin-preview");

  if (emptyEl) emptyEl.classList.add("hidden");
  if (activeEl) activeEl.classList.remove("hidden");
  if (badgeEl) {
    badgeEl.textContent = site.name || site.site_id;
    badgeEl.classList.remove("hidden");
  }
  if (idEl) idEl.textContent = site.site_id;
  if (originsEl) {
    originsEl.textContent = site.allowed_origins || "Not configured";
    originsEl.title = site.allowed_origins || "No explicit origins configured; telemetry fails closed";
  }

  const chosenTask = taskOverride || taskSelect?.value || "general";
  if (taskSelect && taskSelect.value !== chosenTask) {
    taskSelect.value = chosenTask;
  }

  const snippet = buildSiteSnippet(site, chosenTask);
  if (codeEl) codeEl.textContent = snippet;

  const srcMatch = snippet.match(/src="([^"]+)\/sentinel\.js"/);
  const resolvedOrigin = srcMatch ? srcMatch[1] : window.location.origin;
  const isLocalOrigin = /^https?:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?$/i.test(resolvedOrigin);
  if (localWarnEl) localWarnEl.classList.toggle("hidden", !isLocalOrigin);
  if (originPreviewEl) originPreviewEl.textContent = resolvedOrigin;

  renderOwnershipPanel(site);
  updateInstallApiKeyDisplay();
}

function renderOwnershipPanel(site) {
  const panel = document.getElementById("install-ownership-panel");
  if (!panel || !site) return;
  const status = String(site.ownership_status || "legacy_unverified");
  const origins = String(site.allowed_origins || "");
  const wildcard = origins.split(",").map(v => v.trim().toLowerCase()).some(v => v === "*" || v === "chrome-extension://*");
  const title = document.getElementById("install-ownership-title");
  const message = document.getElementById("install-ownership-message");
  const dns = document.getElementById("install-ownership-dns");
  const error = document.getElementById("install-ownership-error");
  if (error) { error.textContent = ""; error.classList.add("hidden"); }
  if (dns) dns.classList.add("hidden");
  const canVerifyOwnership = Boolean(site.ownership_dns_name) && !wildcard && Boolean(origins);
  ["ownership-token-btn", "ownership-verify-btn"].forEach(id => {
    document.getElementById(id)?.classList.toggle("hidden", !canVerifyOwnership);
  });
  if (status === "pending") {
    panel.classList.remove("hidden");
    if (title) title.textContent = "Website ownership verification required";
    if (message) message.textContent = "Telemetry is blocked until DNS ownership proof succeeds. Get the DNS record, add it at your DNS provider, then verify.";
  } else if (wildcard || !origins) {
    panel.classList.remove("hidden");
    if (title) title.textContent = "Explicit origins required";
    if (message) message.textContent = "This site has an empty or legacy wildcard origin policy, so telemetry fails closed. Configure explicit origins.";
  } else if (status === "legacy_unverified") {
    panel.classList.remove("hidden");
    if (title) title.textContent = "Legacy site — ownership not verified";
    if (message) message.textContent = "This site predates DNS ownership verification. A site manager should verify ownership or rotate access if the origin is not trusted.";
  } else {
    panel.classList.add("hidden");
  }
}

async function issueOwnershipToken() {
  const site = selectedInstallSite;
  if (!site) return;
  const error = document.getElementById("install-ownership-error");
  try {
    const res = await apiFetch(`/api/v1/sites/${encodeURIComponent(site.site_id)}/ownership-token`, { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || res.statusText);
    site.ownership_status = data.ownership_status;
    site.is_active = data.is_active;
    renderOwnershipPanel(site);
    const dns = document.getElementById("install-ownership-dns");
    const nameEl = document.getElementById("install-ownership-dns-name");
    const valueEl = document.getElementById("install-ownership-dns-value");
    if (nameEl) nameEl.textContent = data.ownership_dns_name || "";
    if (valueEl) valueEl.textContent = data.ownership_dns_value || "";
    if (dns) dns.classList.remove("hidden");
  } catch (err) {
    if (error) { error.textContent = String(err.message || err); error.classList.remove("hidden"); }
  }
}

async function verifyOwnership() {
  const site = selectedInstallSite;
  if (!site) return;
  const error = document.getElementById("install-ownership-error");
  const message = document.getElementById("install-ownership-message");
  try {
    const res = await apiFetch(`/api/v1/sites/${encodeURIComponent(site.site_id)}/verify-ownership`, { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || res.statusText);
    site.ownership_status = data.ownership_status;
    site.is_active = data.is_active;
    await fetchSites();
    const refreshed = registeredSites.find(s => s.site_id === site.site_id) || site;
    showSiteInstallSnippet(refreshed, document.getElementById("install-snippet-task")?.value || "general");
    if (message) message.textContent = "Ownership verified. Telemetry is now accepted from the verified origin.";
  } catch (err) {
    if (error) { error.textContent = String(err.message || err); error.classList.remove("hidden"); }
  }
}

function selectSiteForInstall(siteId) {
  const site = registeredSites.find(s => s.site_id === siteId);
  if (!site) return;
  showSiteInstallSnippet(site, document.getElementById("install-snippet-task")?.value || "general");
  document.getElementById("install-snippet-active")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function filterDashboardBySite(siteId) {
  setSiteFilter(siteId);
  activateTab("tab-overview");
  syncDashboardHistory({ tab: "tab-overview", session: null });
}

function renderSitesTable(sites) {
  const tbody = document.getElementById("sites-table-tbody");
  if (!tbody) return;
  if (!sites || sites.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="py-8 text-center text-slate-400">No sites registered yet.</td></tr>';
    return;
  }

  tbody.innerHTML = sites.map(site => {
    const mode = String(site.enforcement_mode || "monitor");
    const threshold = site.risk_threshold ?? 80;
    const modeBadgeClass =
      mode === "block" ? "bg-rose-50 text-rose-400 border-rose-200" :
      mode === "challenge" ? "bg-amber-50 text-amber-700 border-amber-200" :
      "bg-white/[0.06] text-slate-300 border-white/10";

    return `
      <tr>
        <td class="py-3 px-3.5 font-semibold text-white">${escapeHTML(String(site.name || site.site_id))}</td>
        <td class="py-3 px-3.5 font-mono text-[11px] text-indigo-700">${escapeHTML(String(site.site_id))}</td>
        <td class="py-3 px-3.5 font-mono text-[11px] text-slate-400 max-w-[220px] truncate" title="${escapeHTML(String(site.allowed_origins || "Not configured"))}">${escapeHTML(String(site.allowed_origins || "Not configured"))}</td>
        <td class="py-3 px-3.5">
          <span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${modeBadgeClass}">${escapeHTML(mode.toUpperCase())}</span>
          <span class="text-[11px] font-mono text-slate-500 ml-1">&ge;${escapeHTML(String(threshold))}</span>
          <div class="text-[10px] font-mono ${site.ownership_status === "verified" ? "text-emerald-300" : site.ownership_status === "pending" ? "text-amber-300" : "text-slate-500"}">${escapeHTML(String(site.ownership_status || "legacy_unverified").replaceAll("_", " "))}${site.is_active ? "" : " · inactive"}</div>
        </td>
        <td class="py-3 px-3.5 font-mono font-semibold text-slate-200">${escapeHTML(String(site.total_sessions ?? 0))}</td>
        <td class="py-3 px-3.5 text-right whitespace-nowrap space-x-1.5">
          ${site.webhook_url && hasPerm("webhooks.manage") ? `
          <button type="button" data-action="testSiteWebhook" data-args="${escapeHTML(JSON.stringify([String(site.site_id)]))}"
                  class="px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 text-[11px] font-semibold transition">
            Test Webhook
          </button>` : ""}
          <button type="button" data-action="selectSiteForInstall" data-args="${escapeHTML(JSON.stringify([String(site.site_id)]))}"
                  class="px-2.5 py-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-indigo-700 border border-indigo-200 text-[11px] font-semibold transition">
            Install Snippet
          </button>
          <button type="button" data-action="filterDashboardBySite" data-args="${escapeHTML(JSON.stringify([String(site.site_id)]))}"
                  class="px-2.5 py-1 rounded-lg bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 border border-white/10 text-[11px] font-semibold transition">
            Filter
          </button>
        </td>
      </tr>
    `;
  }).join("");
}

async function handleRegisterSite(event) {
  event.preventDefault();
  const nameInput = document.getElementById("reg-site-name");
  const originsInput = document.getElementById("reg-site-origins");
  const taskSelect = document.getElementById("reg-site-task");
  const modeSelect = document.getElementById("reg-site-mode");
  const thresholdInput = document.getElementById("reg-site-threshold");
  const webhookInput = document.getElementById("reg-site-webhook");
  const errEl = document.getElementById("reg-site-error");
  const submitBtn = document.getElementById("register-site-submit-btn");

  if (errEl) {
    errEl.textContent = "";
    errEl.classList.add("hidden");
  }

  const name = (nameInput?.value || "").trim();
  const allowedOrigins = (originsInput?.value || "").trim();
  const defaultTask = taskSelect?.value || "general";
  const enforcementMode = modeSelect?.value || "monitor";
  const riskThreshold = parseInt(thresholdInput?.value || "80", 10);
  const webhookUrl = (webhookInput?.value || "").trim() || null;

  if (name.length < 2) {
    if (errEl) {
      errEl.textContent = "Site Name must be at least 2 characters.";
      errEl.classList.remove("hidden");
    }
    return;
  }

  if (!allowedOrigins || allowedOrigins === "*") {
    if (errEl) {
      errEl.textContent = "Explicit Allowed Origins are required (e.g. https://example.com). Wildcard '*' is not permitted.";
      errEl.classList.remove("hidden");
    }
    return;
  }

  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.textContent = "Registering...";
  }

  try {
    const res = await apiFetch("/api/v1/sites", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        allowed_origins: allowedOrigins,
        enforcement_mode: enforcementMode,
        risk_threshold: Number.isNaN(riskThreshold) ? 80 : riskThreshold,
        webhook_url: webhookUrl,
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      const msg = typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail || "Registration failed");
      if (errEl) {
        errEl.textContent = msg;
        errEl.classList.remove("hidden");
      }
      return;
    }

    if (data.api_key && data.site_id) {
      oneTimeMintedSiteKeys[data.site_id] = data.api_key;
    }
    await Promise.all([fetchSites(), fetchAuditLogs()]);
    showSiteInstallSnippet(data, defaultTask);
    if (nameInput) nameInput.value = "";
    if (originsInput) originsInput.value = "";
    if (webhookInput) webhookInput.value = "";
  } catch (err) {
    if (errEl) {
      errEl.textContent = `Failed to register site: ${err}`;
      errEl.classList.remove("hidden");
    }
  } finally {
    if (submitBtn) {
      submitBtn.disabled = false;
      submitBtn.textContent = "Register Site & Generate Snippet";
    }
  }
}

async function copyTextToClipboard(text, btn, defaultLabel) {
  if (!text) { if (btn) { const o=btn.textContent; btn.textContent="Nothing to copy yet"; setTimeout(()=>btn.textContent=defaultLabel||o,2000);} return; }
  let copied = false;
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
    } catch (_) {}
  }
  if (!copied) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      copied = document.execCommand("copy");
    } catch (_) {}
    document.body.removeChild(ta);
  }
  if (btn) {
    btn.textContent = copied ? "✓ Copied!" : "Copy failed — select and copy manually";
    setTimeout(() => { btn.textContent = defaultLabel; }, 2500);
  }
}

function openSitesTab() {
  activateTab("tab-sites");
  syncDashboardHistory({ tab: "tab-sites", session: null });
  document.getElementById("reg-site-name")?.focus();
}

let overviewRecentSessions = [];
function applyTrafficFilterToChart(filter) {
  document.querySelectorAll("#overview-recent-tbody tr[data-label]").forEach((row) => {
    row.style.display = (!filter || filter === "ALL" || row.dataset.label === filter) ? "" : "none";
  });
  if (!timelineChart) return;
  const wanted = { HUMAN: 0, TRADITIONAL_AUTOMATION: 1, AGENTIC_AI: 2, UNCERTAIN: 3 }[filter];
  timelineChart.data.datasets.forEach((_, i) => {
    timelineChart.setDatasetVisibility(i, wanted === undefined || i === wanted);
  });
  timelineChart.update();
}

function setOverviewStale(message) {
  const el = document.getElementById("overview-stale-indicator");
  if (!el) return;
  el.textContent = message || "";
  el.classList.toggle("hidden", !message);
}

// Overview loading state: until stats for the *current* site/source/range
// scope have loaded, show an em dash + skeleton pulse — never a fabricated
// 0 (a real empty result still paints 0 after a successful fetch). Polls for
// the same scope keep the last values instead of flickering back to loading.
const OVERVIEW_VALUE_IDS = ["stat-total", "stat-agent", "stat-bot", "stat-uncertain",
  "stat-human", "donut-total-count", "dist-human-val", "dist-bot-val",
  "dist-agent-val", "dist-uncertain-val", "dist-other-val",
  "attn-highrisk", "attn-uncertain"];
function overviewScopeKey() { return `${selectedSite}|${selectedSource}|${selectedRange}`; }
function setOverviewLoading(loading, clearValues = false) {
  const section = document.getElementById("tab-overview");
  if (section) {
    section.classList.toggle("is-loading", loading);
    section.setAttribute("aria-busy", loading ? "true" : "false");
  }
  if (!clearValues) return;
  for (const id of OVERVIEW_VALUE_IDS) {
    const el = document.getElementById(id);
    if (el) el.textContent = "—";
  }
  const delta = document.getElementById("stat-total-delta");
  if (delta) { delta.textContent = "Loading sessions…"; delta.className = "text-[11px] text-slate-400 mt-1 font-medium"; }
  for (const id of ["prop-bar-human", "prop-bar-bot", "prop-bar-agent", "prop-bar-uncertain", "prop-bar-other"]) {
    const bar = document.getElementById(id);
    if (bar) bar.style.width = "0%";
  }
  const map = document.getElementById("topology-map");
  if (map) map.innerHTML = '<div class="topology-empty">Loading sessions…</div>';
  const queue = document.getElementById("incident-queue");
  if (queue) queue.innerHTML = '<div class="incident-empty">Loading sessions…</div>';
  const tbody = document.getElementById("overview-recent-tbody");
  if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="py-8 text-center text-slate-500">Loading incoming telemetry...</td></tr>';
  // Drop the previous scope's chart series so they are not read as current.
  if (distributionChart) { distributionChart.data.datasets[0].data = [0, 0, 0, 0, 0]; distributionChart.update("none"); }
  if (timelineChart) { timelineChart.data.labels = []; timelineChart.data.datasets.forEach(d => { d.data = []; }); timelineChart.update("none"); }
}
function setOverviewLoadFailed(scopeKey, message) {
  setOverviewLoading(false);
  if (overviewLoadedScope === scopeKey) {
    setOverviewStale(`${message} — showing last loaded values`);
  } else {
    // Nothing valid for this scope yet: keep the em dashes, do not claim
    // last-loaded values exist. The 15s poll retries automatically.
    setOverviewStale(`${message} — retrying automatically`);
    const delta = document.getElementById("stat-total-delta");
    if (delta) { delta.textContent = "Stats unavailable — retrying…"; delta.className = "text-[11px] text-amber-400 mt-1 font-medium"; }
  }
}

// Fetch Overview Stats
async function fetchOverviewStats() {
  const token = ++overviewFetchToken;
  const scopeKey = overviewScopeKey();
  if (scopeKey !== overviewLoadedScope) setOverviewLoading(true, true);
  try {
    const url = `/api/v1/stats/overview${buildFilterQuery({ range: selectedRange })}`;

    const res = await apiFetch(url);
    if (token !== overviewFetchToken) return; // superseded by a newer request
    if (!res.ok) { setOverviewLoadFailed(scopeKey, `Stats unavailable (HTTP ${res.status})`); return; }
    const data = await res.json();
    if (token !== overviewFetchToken) return;
    overviewLoadedScope = scopeKey;
    setOverviewLoading(false);
    setOverviewStale("");

    document.getElementById("stat-total").textContent = data.total_sessions || 0;
    const totalDeltaEl = document.getElementById("stat-total-delta");
    if (totalDeltaEl) totalDeltaEl.dataset.demoMode = data.demo_mode ? "true" : "false";
    if (totalDeltaEl) {
      if (data.demo_mode) {
        totalDeltaEl.textContent = "DEMO MODE active (synthetic included)";
        totalDeltaEl.className = "text-[11px] text-amber-400 mt-1 font-medium";
      } else if (data.synthetic_excluded && (data.synthetic_session_count || 0) > 0) {
        const rangeLabel = data.range === "all" ? "all time" : `last ${data.range}`;
        totalDeltaEl.textContent = `Live traffic only (${data.synthetic_session_count} synthetic excluded, ${rangeLabel})`;
        totalDeltaEl.className = "text-[11px] text-emerald-400 mt-1 font-medium";
      } else if (!data.synthetic_excluded && (data.synthetic_session_count || 0) > 0) {
        const rangeLabel = data.range === "all" ? "all time" : `last ${data.range}`;
        totalDeltaEl.textContent = `Synthetic included (${data.synthetic_session_count} synthetic, ${rangeLabel})`;
        totalDeltaEl.className = "text-[11px] text-amber-400 mt-1 font-medium";
      } else {
        totalDeltaEl.textContent = currentLiveState==="LIVE" ? "Live traffic stream active" : `Live stream ${currentLiveState.toLowerCase()} — counts may lag`;
        totalDeltaEl.className = "text-[11px] text-emerald-400 mt-1 font-medium";
      }
    }
    // Demo seeding is disabled in production by default: hide both seed
    // controls entirely instead of showing a dead/disabled button.
    const canSeed = Boolean(data.demo_seed_enabled || data.demo_mode);
    for (const seedBtn of [document.getElementById("seed-demo-btn"), document.getElementById("load-demo-data-btn")]) {
      if (!seedBtn) continue;
      seedBtn.disabled = !canSeed;
      seedBtn.style.display = canSeed ? "" : "none";
      seedBtn.setAttribute("aria-hidden", canSeed ? "false" : "true");
      seedBtn.title = canSeed
        ? "Seed synthetic evaluation sessions (DEMO)"
        : "Demo seeding disabled in production (set ENABLE_DEMO_SEED=true or DEMO_MODE=true)";
    }
    document.getElementById("stat-human").textContent = `${data.human_count} (${data.human_pct.toFixed(1)}%)`;
    document.getElementById("stat-bot").textContent = `${data.high_risk_count ?? 0} high-risk · ${(data.automation_count ?? data.bot_count)} automation`;
    document.getElementById("stat-agent").textContent = `${(data.agentic_count ?? data.ai_agent_count)} (${(data.agentic_pct ?? data.ai_agent_pct).toFixed(1)}%)`;
    const uncEl=document.getElementById("stat-uncertain"); if(uncEl) uncEl.textContent=`${data.uncertain_count ?? 0} (${(data.uncertain_pct||0).toFixed(1)}%)`;
    const ah=document.getElementById("attn-highrisk"); if(ah) ah.textContent=data.high_risk_count ?? 0;
    const au=document.getElementById("attn-uncertain"); if(au) au.textContent=data.uncertain_count ?? 0;
    const ae=document.getElementById("attn-engine"); if(ae) ae.textContent="Active";
    document.getElementById("stat-conf").textContent = data.total_sessions > 0 ? `${data.avg_confidence.toFixed(1)}%` : "--%";
    document.getElementById("stat-risk").textContent = `Avg Risk: ${data.avg_risk_score.toFixed(0)} / 100`;

    document.getElementById("dist-human-val").textContent = `${data.human_pct.toFixed(0)}%`;
    document.getElementById("dist-bot-val").textContent = `${(data.automation_pct ?? data.bot_pct).toFixed(0)}%`;
    document.getElementById("dist-agent-val").textContent = `${(data.agentic_pct ?? data.ai_agent_pct).toFixed(0)}%`;

    const donutTotal = document.getElementById("donut-total-count");
    if (donutTotal) donutTotal.textContent = data.total_sessions || 0;
    const hPct = Math.max(0, data.human_pct || 0);
    const bPct = Math.max(0, data.automation_pct ?? data.bot_pct ?? 0);
    const aPct = Math.max(0, data.agentic_pct ?? data.ai_agent_pct ?? 0);
    const ph = document.getElementById("prop-bar-human");
    const pb = document.getElementById("prop-bar-bot");
    const pa = document.getElementById("prop-bar-agent");
    const pu = document.getElementById("prop-bar-uncertain");
    const po = document.getElementById("prop-bar-other");
    if (ph) ph.style.width = `${hPct.toFixed(1)}%`;
    if (pb) pb.style.width = `${bPct.toFixed(1)}%`;
    if (pa) pa.style.width = `${aPct.toFixed(1)}%`;
    // Other is its own segment/share — never folded into Uncertain.
    if (pu) pu.style.width = `${Math.max(0, data.uncertain_pct || 0).toFixed(1)}%`;
    if (po) po.style.width = `${Math.max(0, data.other_pct || 0).toFixed(1)}%`;
    const distUnc = document.getElementById("dist-uncertain-val");
    if (distUnc) distUnc.textContent = `${(data.uncertain_pct || 0).toFixed(0)}%`;
    const distOther = document.getElementById("dist-other-val");
    if (distOther) distOther.textContent = `${(data.other_pct || 0).toFixed(0)}%`;

    if (distributionChart) {
      // All five categories, so slices sum to the centre total.
      distributionChart.data.datasets[0].data = [
        data.human_count,
        (data.automation_count ?? data.bot_count),
        (data.agentic_count ?? data.ai_agent_count),
        data.uncertain_count,
        data.other_count || 0
      ];
      distributionChart.update();
    }

    if (timelineChart && Array.isArray(data.detection_timeline) && data.detection_timeline.length > 0) {
      timelineChart.data.labels = data.detection_timeline.map(b => {
        const d = b.start ? new Date(b.start) : null;
        return d && !isNaN(d) ? d.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"}) : b.bucket;
      });
      timelineChart.data.datasets[0].data = data.detection_timeline.map(b => b.human || 0);
      timelineChart.data.datasets[1].data = data.detection_timeline.map(b => b.automation || 0);
      timelineChart.data.datasets[2].data = data.detection_timeline.map(b => b.agentic || 0);
      if (timelineChart.data.datasets[3]) timelineChart.data.datasets[3].data = data.detection_timeline.map(b => (b.uncertain || 0) + (b.other || 0));
      const winEl = document.getElementById("trend-window-val");
      if (winEl && data.window_start) winEl.textContent = `${data.range} · bucket ${Math.round((data.bucket_seconds || 0) / 60)}m · local time`;
      const peakEl = document.getElementById("trend-peak-val");
      if (peakEl) {
        const maxBucket = Math.max(...data.detection_timeline.map(b => (b.human || 0) + (b.automation || 0) + (b.agentic || 0) + (b.uncertain || 0) + (b.other || 0)), 0);
        peakEl.textContent = `${maxBucket}/bucket`;
      }
      timelineChart.update();
    }

    overviewRecentSessions = data.recent_activity || []; renderRecentOverviewTable(overviewRecentSessions); const activeFilter=document.querySelector("#overview-traffic-filters .active")?.dataset.trafficFilter; if(activeFilter) applyTrafficFilterToChart(activeFilter);
    fetchFeedbackStats();
  } catch (err) {
    console.warn("Failed to fetch stats:", err);
    if (token === overviewFetchToken) setOverviewLoadFailed(scopeKey, "Stats refresh failed");
  }
}

function feedbackScopeLabel(range, source) {
  const rangeLabel = range === "all" ? "all time" : range;
  const sourceLabel = !source || source === "ALL" ? "all sources" : source;
  const syntheticView = source === "DEMO"
    || String(source || "").toLowerCase().startsWith("synthetic");
  const demoMode = document.getElementById("stat-total-delta")?.dataset.demoMode === "true";
  const scope = syntheticView ? "synthetic included" : (demoMode ? "verified live-only; KPI totals include synthetic in DEMO MODE" : "live-only");
  return `${rangeLabel} · ${sourceLabel} · ${scope}`;
}

function invalidateFeedbackStats() {
  // Site/source/range changed: any in-flight feedback response is for the
  // old scope and must not paint; clear the KPI until the new scope loads.
  feedbackFetchToken++;
  const el = document.getElementById("stat-live-accuracy");
  if (el) el.textContent = `Verified Accuracy (${feedbackScopeLabel(selectedRange, selectedSource)}): --`;
}

async function fetchFeedbackStats() {
  const token = ++feedbackFetchToken;
  const capturedSite = selectedSite;
  const capturedSource = selectedSource;
  const capturedRange = selectedRange;
  const scopeLabel = feedbackScopeLabel(capturedRange, capturedSource);
  const isCurrent = () => token === feedbackFetchToken
    && capturedSite === selectedSite
    && capturedSource === selectedSource
    && capturedRange === selectedRange;
  const syntheticView = capturedSource === "DEMO"
    || String(capturedSource || "").toLowerCase().startsWith("synthetic");
  try {
    const params = new URLSearchParams();
    params.set("include_synthetic", syntheticView ? "true" : "false");
    params.set("range", capturedRange);
    params.set("source", capturedSource);
    if (capturedSite && capturedSite !== "ALL") params.set("site_id", capturedSite);
    const res = await apiFetch(`/api/v1/stats/feedback?${params.toString()}`);
    if (!isCurrent()) return; // superseded / scope changed while in flight
    const el = document.getElementById("stat-live-accuracy");
    if (!res.ok) {
      if (el) el.textContent = `Verified Accuracy (${scopeLabel}): unavailable (HTTP ${res.status})`;
      return;
    }
    const fb = await res.json();
    if (!isCurrent()) return;
    if (el) {
      const acc = fb.accuracy_pct !== null && fb.accuracy_pct !== undefined ? `${fb.accuracy_pct.toFixed(1)}%` : "--";
      const disputedSuffix = fb.disputed_count > 0 ? ` · ${fb.disputed_count} disputed` : "";
      const ciSuffix = Array.isArray(fb.accuracy_ci95) ? ` · 95% CI ${fb.accuracy_ci95[0]}–${fb.accuracy_ci95[1]}%` : "";
      const smallSuffix = fb.small_sample ? " · small sample" : "";
      el.textContent = `Verified Accuracy (${scopeLabel}): ${acc} (${fb.correct_count}/${fb.scorable_count ?? fb.total_verified})${ciSuffix}${smallSuffix}${disputedSuffix}`;
    }
  } catch (_) {
    if (!isCurrent()) return;
    const el = document.getElementById("stat-live-accuracy");
    if (el) el.textContent = `Verified Accuracy (${scopeLabel}): unavailable`;
  }
}

function formatTabPageCell(s) {
  const title = s.page_title || s.page_path || '—';
  const path = s.page_path && s.page_title ? s.page_path : '';
  const tabShort = s.tab_id ? s.tab_id.substring(0, 8) : '';
  const seqBadge = s.transmission_seq > 1
    ? `<span class="ml-1 px-1.5 py-0.5 rounded text-[9px] bg-amber-50 text-amber-700 border border-amber-200 font-bold">#${s.transmission_seq}</span>`
    : '';
  return `
    <div class="font-medium text-slate-200 truncate max-w-[140px]" title="${escapeHTML(title)}">${escapeHTML(title)}</div>
    ${path ? `<div class="text-[10px] text-slate-500 font-mono truncate max-w-[140px]">${escapeHTML(path)}</div>` : ''}
    ${tabShort ? `<div class="text-[10px] text-indigo-500 font-mono">tab:${escapeHTML(tabShort)}${seqBadge}</div>` : ''}
  `;
}

function shortActorLabel(label) {
  if (label === "HUMAN") return "Human";
  if (label === "TRADITIONAL_AUTOMATION") return "Bot";
  if (label === "AGENTIC_AI") return "AI Agent";
  return "Uncertain";
}

function displaySessionId(id) {
  const value = String(id || "");
  return value.length > 26 ? `${value.slice(0, 12)}…${value.slice(-12)}` : value;
}

function renderTrustBadge(trust, provenance) {
  const status = String(trust || "UNVERIFIED").toUpperCase();
  const titleAttr = escapeHTML(provenance ? `${status} (${provenance})` : status);
  const style =
    status === "VERIFIED" ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30" :
    status === "REVIEWED" ? "bg-blue-500/15 text-blue-300 border-blue-500/30" :
    status === "DISPUTED" ? "bg-rose-500/15 text-rose-300 border-rose-500/30" :
    status === "SYNTHETIC" ? "bg-violet-500/15 text-violet-300 border-violet-500/30" :
    "bg-slate-700/40 text-slate-400 border-slate-600/50";
  return `<span class="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold border ${style}" title="${titleAttr}">${escapeHTML(status)}</span>`;
}

function renderVerifyCell(s) {
  const sid = escapeHTML(s.session_id);
  const pred = escapeHTML(s.predicted_label || "UNCERTAIN");
  const trust = String(s.label_trust || "UNVERIFIED").toUpperCase();
  const trustPill = renderTrustBadge(trust, s.label_provenance);
  const canFeedback = hasPerm("sessions.feedback");

  if (trust === "DISPUTED") {
    return `
      <div class="inline-flex items-center gap-1.5 whitespace-nowrap">
        ${trustPill}
        ${canFeedback ? `<button data-action="openCorrectionPicker" data-pass-element="1" data-args="${escapeHTML(JSON.stringify([sid, pred, true]))}" class="text-[10px] text-slate-400 hover:text-blue-400 underline">Resolve</button>` : ""}
      </div>
    `;
  }

  if (s.feedback_is_correct === true) {
    return `
      <div class="inline-flex items-center gap-1.5 whitespace-nowrap">
        <span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/15 text-emerald-300 border border-emerald-500/40">✓ Correct</span>
        ${trustPill}
        ${canFeedback ? `<button data-action="openCorrectionPicker" data-pass-element="1" data-args="${escapeHTML(JSON.stringify([sid, pred, true]))}" class="text-[10px] text-slate-400 hover:text-indigo-600 underline">Edit</button>` : ""}
      </div>
    `;
  }

  if (s.feedback_is_correct === false && s.feedback_label) {
    return `
      <div class="inline-flex items-center gap-1.5 whitespace-nowrap">
        <span class="px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/15 text-rose-300 border border-rose-500/40">✗ Actually: ${shortActorLabel(s.feedback_label)}</span>
        ${trustPill}
        ${canFeedback ? `<button data-action="openCorrectionPicker" data-pass-element="1" data-args="${escapeHTML(JSON.stringify([sid, pred, true]))}" class="text-[10px] text-slate-400 hover:text-indigo-600 underline">Edit</button>` : ""}
      </div>
    `;
  }

  if (isDemoSession(s)) {
    return `<div class="inline-flex items-center gap-1 whitespace-nowrap">${trustPill}<span class="text-[10px] text-slate-400" title="Generator label is fixed; analyst feedback cannot overwrite synthetic ground truth">label fixed</span></div>`;
  }
  if (!canFeedback) return `<div class="inline-flex items-center gap-1 whitespace-nowrap">${trustPill}</div>`;
  if (pred === "UNCERTAIN") {
    return `<div class="inline-flex items-center gap-1 whitespace-nowrap"><span class="text-[10px] text-slate-400" title="Confirming UNCERTAIN does not count as verified accuracy">Needs class:</span><button data-action="openCorrectionPicker" data-pass-element="1" data-args="${escapeHTML(JSON.stringify([sid, pred, true]))}" class="px-2 py-1 rounded-lg bg-slate-700/50 hover:bg-slate-700 text-slate-200 border border-slate-500/50 text-[11px] font-bold transition">Classify</button>${trustPill}</div>`;
  }

  return `
    <div class="inline-flex items-center gap-1 whitespace-nowrap">
      <button data-action="submitVerification" data-args="${escapeHTML(JSON.stringify([sid, pred, true]))}"
              title="Mark prediction as correct"
              class="px-2 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/40 text-[11px] font-bold transition">
        ✓ Correct
      </button>
      <button data-action="openCorrectionPicker" data-pass-element="1" data-args="${escapeHTML(JSON.stringify([sid, pred, false]))}"
              title="Mark prediction as wrong and pick correct class"
              class="px-2 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/40 text-[11px] font-bold transition">
        ✗ Wrong
      </button>
      ${trustPill}
    </div>
  `;
}

function openCorrectionPicker(btn, sessionId, predictedLabel, includeAll) {
  const cell = btn.closest("td");
  if (!cell) return;
  if (!cell.dataset.verifyOriginalHtml) cell.dataset.verifyOriginalHtml = cell.innerHTML;

  const options = [
    { value: "HUMAN", label: "Human", cls: "bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/40" },
    { value: "TRADITIONAL_AUTOMATION", label: "Bot", cls: "bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border-rose-500/40" },
    { value: "AGENTIC_AI", label: "AI Agent", cls: "bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border-amber-500/40" },
  ].filter(o => includeAll || o.value !== predictedLabel);

  cell.innerHTML = `
    <div class="flex flex-wrap items-center gap-1">
      ${options.map(o => `
        <button data-action="submitVerification" data-args="${escapeHTML(JSON.stringify([sessionId, o.value, o.value === predictedLabel]))}"
                class="px-2 py-0.5 rounded-md border text-[10px] font-bold transition ${o.cls}">
          ${o.label}
        </button>
      `).join("")}
      <button data-action="cancelCorrectionPicker" data-pass-element="1" data-args="${escapeHTML(JSON.stringify([]))}" class="px-1.5 py-0.5 text-[10px] text-slate-400 hover:text-slate-300" title="Cancel">✕</button>
    </div>
  `;
}

function cancelCorrectionPicker(btn) {
  const cell = btn.closest("td");
  if (cell?.dataset.verifyOriginalHtml) { cell.innerHTML = cell.dataset.verifyOriginalHtml; delete cell.dataset.verifyOriginalHtml; }
}
async function submitVerification(sessionId, trueLabel, isCorrect) {
  const cell = document.activeElement?.closest?.("td");
  const buttons = cell ? [...cell.querySelectorAll("button")] : [];
  buttons.forEach(b => { b.disabled = true; });
  try {
    const res = await apiFetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/feedback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        analyst_label: trueLabel,
        is_correct: isCorrect,
        notes: isCorrect ? "Confirmed via dashboard" : "Corrected via dashboard",
      }),
    });
    if (!res.ok) {
      console.error("Feedback failed:", await res.text());
      if (cell) { const err=document.createElement("span"); err.className="text-[10px] text-rose-300 font-bold"; err.textContent=`Failed (HTTP ${res.status})`; cell.appendChild(err); }
      buttons.forEach(b => { b.disabled = false; });
      return;
    }
    await Promise.all([fetchOverviewStats(), fetchSessions()]);
  } catch (err) {
    console.error("Failed to submit verification:", err);
    if (cell) { const errEl=document.createElement("span"); errEl.className="text-[10px] text-rose-300 font-bold"; errEl.textContent="Failed — retry"; cell.appendChild(errEl); }
    buttons.forEach(b => { b.disabled = false; });
  }
}


function severityForRisk(risk){const r=Number(risk)||0;return r>=85?{name:"critical",glyph:"▲"}:r>=70?{name:"high",glyph:"◆"}:r>=35?{name:"medium",glyph:"●"}:{name:"low",glyph:"■"};}
function topologyView(view){
  const map=document.getElementById("topology-map"),list=document.getElementById("topology-list");
  const mb=document.getElementById("topology-map-btn"),lb=document.getElementById("topology-list-btn");
  if(!map||!list)return; const showList=view==="list";
  map.classList.toggle("hidden",showList);list.classList.toggle("hidden",!showList);
  mb?.classList.toggle("active",!showList);lb?.classList.toggle("active",showList);
  mb?.setAttribute("aria-pressed",String(!showList));lb?.setAttribute("aria-pressed",String(showList));
}
function incidentCandidates(sessions){return [...sessions].filter(x=>x&&(Number(x.risk_score)>=35||x.predicted_label==="UNCERTAIN"||x.predicted_label==="AGENTIC_AI")).sort((a,b)=>(Number(b.risk_score)||0)-(Number(a.risk_score)||0)).slice(0,8);}
function renderIncidentQueue(sessions){
  const q=document.getElementById("incident-queue");if(!q)return;
  const rows=incidentCandidates(sessions);
  q.innerHTML=rows.length?rows.map(x=>{const sev=severityForRisk(x.risk_score);return `<button type="button" class="incident-row" data-action="inspectSession" data-args="${escapeHTML(JSON.stringify([x.session_id]))}"><span class="sev sev-${sev.name}" aria-label="${sev.name} severity">${sev.glyph}</span><span><strong title="${escapeHTML(String(x.session_id))}">${escapeHTML(displaySessionId(x.session_id))}</strong>${renderSyntheticBadge(x)}<br><small title="${escapeHTML(String(x.site_id||"default"))}">${escapeHTML(String(x.predicted_label||"UNKNOWN"))} · ${escapeHTML(String(x.site_id||"default"))}</small></span><span class="incident-meta">risk ${Math.round(Number(x.risk_score)||0)}<br>${Math.round(Number(x.confidence)||0)}%</span></button>`;}).join(""):'<div class="incident-empty">No incidents in current sessions.</div>';
}
function applyPendingIncidents(){
  if(!pendingIncidentSessions)return; renderIncidentQueue(pendingIncidentSessions); pendingIncidentSessions=null;
  document.getElementById("incident-new-pill")?.classList.add("hidden");
}
function renderTopologyAndQueue(sessions,bufferQueue=false){
  topologySessions=Array.isArray(sessions)?sessions.slice(0,24):[];
  const map=document.getElementById("topology-map"),list=document.getElementById("topology-list");
  if(map&&list){
    if(!topologySessions.length){map.innerHTML='<div class="topology-empty">Waiting for sessions — no fabricated nodes.</div>';list.innerHTML='<div class="incident-empty">No sessions yet.</div>';}
    else{
      map.innerHTML=topologySessions.map((x,i)=>{const sev=severityForRisk(x.risk_score);const col=i%6,row=Math.floor(i/6);const left=10+col*16+(row%2)*4,top=18+row*21;return `<button type="button" class="topology-node" style="left:${left}%;top:${top}%" title="${escapeHTML(String(x.session_id))} risk ${Math.round(Number(x.risk_score)||0)}" aria-label="${sev.name} ${escapeHTML(String(x.predicted_label||"session"))} ${escapeHTML(String(x.session_id))}" data-action="inspectSession" data-args="${escapeHTML(JSON.stringify([x.session_id]))}"><span class="iso-tile"></span><span class="node-glyph sev sev-${sev.name}">${sev.glyph}</span><span class="node-label">${escapeHTML(String(x.predicted_label||"SESSION").replace("TRADITIONAL_AUTOMATION","BOT").replace("AGENTIC_AI","AGENT")+" "+Math.round(Number(x.risk_score)||0))}${isDemoSession(x)?" · SYNTH":""}</span></button>`;}).join("");
      list.innerHTML=topologySessions.map(x=>{const sev=severityForRisk(x.risk_score);return `<button type="button" class="topology-row" data-action="inspectSession" data-args="${escapeHTML(JSON.stringify([x.session_id]))}"><span class="sev sev-${sev.name}">${sev.glyph}</span><span title="${escapeHTML(String(x.session_id))}">${escapeHTML(displaySessionId(x.session_id))}${renderSyntheticBadge(x)}<br><small title="${escapeHTML(String(x.site_id||"default"))}">${escapeHTML(String(x.predicted_label||"UNKNOWN"))} · ${escapeHTML(String(x.site_id||"default"))}</small></span><span class="incident-meta">risk ${Math.round(Number(x.risk_score)||0)}</span></button>`;}).join("");
    }
  }
  if(bufferQueue&&incidentQueueFrozen){
    pendingIncidentSessions=sessions;const pill=document.getElementById("incident-new-pill");
    if(pill){pill.textContent=`↑ ${incidentCandidates(sessions).length} updated`;pill.classList.remove("hidden");}
  }else renderIncidentQueue(sessions);
}
let currentLiveState="LIVE";
function setLiveState(state){
  currentLiveState=state;
  const el=document.getElementById("attn-ws");if(el)el.textContent=state;
}
function initKpiTilt(){
  if(window.matchMedia("(prefers-reduced-motion: reduce)").matches||window.matchMedia("(pointer: coarse)").matches)return;
  document.querySelectorAll(".tilt-card").forEach(card=>{
    card.addEventListener("pointermove",e=>{const r=card.getBoundingClientRect();const x=(e.clientX-r.left)/r.width-.5,y=(e.clientY-r.top)/r.height-.5;if(Math.abs(x)<.03&&Math.abs(y)<.03)return;card.style.transform=`rotateX(${(-y*3).toFixed(2)}deg) rotateY(${(x*3).toFixed(2)}deg)`;});
    card.addEventListener("pointerleave",()=>{card.style.transform="";});
  });
}

function renderRecentOverviewTable(sessions) {
  const tbody = document.getElementById("overview-recent-tbody");
  const emptyBanner = document.getElementById("overview-empty-state");
  if (!tbody) return;

  if (sessions.length === 0) {
    if (emptyBanner) emptyBanner.classList.remove("hidden");
    tbody.innerHTML = `<tr><td colspan="7" class="py-8 text-center text-slate-400">Waiting for behavioral telemetry...</td></tr>`;
    renderTopologyAndQueue([]);
    return;
  }
  if (emptyBanner) emptyBanner.classList.add("hidden");
  renderTopologyAndQueue(sessions);

  tbody.innerHTML = sessions.slice(0, 7).map(s => {
    const badgeClass = getBadgeClass(s.predicted_label);
    const riskColor = s.risk_score >= 70 ? 'text-red-400 font-bold' : s.risk_score >= 35 ? 'text-amber-400 font-bold' : 'text-emerald-400 font-semibold';
    const siteDisplay = s.site_id ? s.site_id.replace(/^site_/, '').substring(0, 18) : "default";
    const siteTitle = s.site_id || "default";
    const labelShort = s.predicted_label === 'TRADITIONAL_AUTOMATION' ? 'Automation' : s.predicted_label === 'AGENTIC_AI' ? 'AI Agent' : s.predicted_label === 'HUMAN' ? 'Human' : s.predicted_label;

    return `
      <tr data-label="${escapeHTML(s.predicted_label || "UNCERTAIN")}" class="hover:bg-white/[0.04] transition border-b border-slate-800/70 cursor-pointer" data-action="inspectSession" data-args="${escapeHTML(JSON.stringify([s.session_id]))}">
        <td class="py-3 px-4 font-mono font-semibold text-blue-400" title="${escapeHTML(s.session_id)}">${escapeHTML(displaySessionId(s.session_id))}${renderSyntheticBadge(s)}</td>
        <td class="py-3 px-4"><span class="px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${badgeClass}">${escapeHTML(labelShort)}</span></td>
        <td class="py-3 px-4 font-mono ${riskColor}">${s.risk_score.toFixed(0)}</td>
        <td class="py-3 px-4 font-mono text-slate-300">${s.confidence.toFixed(0)}%</td>
        <td class="py-3 px-4 text-slate-300 font-medium" title="${escapeHTML(siteTitle)}">${escapeHTML(siteDisplay)}${siteTitle.length > 18 ? "…" : ""}</td>
        <td class="py-3 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">${s.created_at ? formatActivityTimestamp(s.created_at) : '—'}</td>
        <td class="py-3 px-4 text-right">
          <button type="button" data-action="inspectSession" data-stop="1" data-args="${escapeHTML(JSON.stringify([s.session_id]))}" class="text-xs text-blue-400 hover:text-blue-300 font-semibold transition">View investigation →</button>
        </td>
      </tr>
    `;
  }).join("");
}

// Fetch All Sessions (respects selectedSite / selectedSource global filters)
async function fetchSessions() {
  const token = ++sessionsFetchToken;
  try {
    const search = document.getElementById("session-search-input")?.value.trim() || "";
    const sortBy = document.getElementById("session-sort-select")?.value || "recent";
    const extra = { limit: "100", sort: sortBy };
    const classFilter = document.getElementById("session-filter-class")?.value || "ALL";
    if (classFilter !== "ALL") extra.label = classFilter;
    if (search) extra.q = search;
    const url = `/api/v1/sessions${buildFilterQuery(extra)}`;
    const res = await apiFetch(url);
    if (token !== sessionsFetchToken) return;
    if (!res.ok) { const tb=document.getElementById("sessions-table-tbody"); if(tb && !allSessions.length) tb.innerHTML=`<tr><td colspan="8" class="py-8 text-center text-amber-400">Sessions unavailable (HTTP ${res.status}) — retrying automatically.</td></tr>`; return; }
    const payload = await res.json();
    if (token !== sessionsFetchToken) return;
    allSessions = payload;
    applySessionFilters();
    updateExplorerDropdown(allSessions);
    syncSourceOptionsFromSessions(allSessions);
  } catch (err) {
    console.warn("Failed to fetch sessions:", err);
  }
}

function syncSourceOptionsFromSessions(sessions) {
  const known = new Set(["ALL", "LIVE", "DEMO", "realtime_sdk", "chrome_extension", "synthetic_demo"]);
  const extras = [...new Set(sessions.map(s => s.data_source).filter(Boolean))]
    .filter(src => !known.has(src))
    .sort();

  ["global-source-select", "session-filter-source"].forEach(id => {
    const select = document.getElementById(id);
    if (!select) return;
    const current = select.value || selectedSource || "ALL";

    // Keep the static options; append any newly observed sources
    extras.forEach(src => {
      if (![...select.options].some(o => o.value === src)) {
        const opt = document.createElement("option");
        opt.value = src;
        opt.textContent = src;
        select.appendChild(opt);
      }
    });

    if ([...select.options].some(o => o.value === current)) {
      select.value = current;
    }
  });
}

function applySessionFilters() {
  const filterClass = document.getElementById("session-filter-class")?.value || "ALL";
  const sortBy = document.getElementById("session-sort-select")?.value || "recent";
  const search = document.getElementById("session-search-input")?.value.toLowerCase().trim() || "";

  let filtered = allSessions.filter(s => {
    if (filterClass !== "ALL" && s.predicted_label !== filterClass) return false;
    if (selectedSite !== "ALL" && s.site_id !== selectedSite) return false;
    if (selectedSource === "LIVE" && isDemoSession(s)) return false;
    if (selectedSource === "DEMO" && !isDemoSession(s)) return false;
    if (selectedSource !== "ALL" && selectedSource !== "LIVE" && selectedSource !== "DEMO"
        && (s.data_source || "") !== selectedSource) return false;

    if (search && !s.session_id.toLowerCase().includes(search) && !(s.task || "").toLowerCase().includes(search)
        && !(s.page_path || '').toLowerCase().includes(search) && !(s.page_title || '').toLowerCase().includes(search)
        && !(s.tab_id || '').toLowerCase().includes(search) && !(s.visitor_id || '').toLowerCase().includes(search)
        && !(s.site_id || '').toLowerCase().includes(search)
        && !(s.data_source || '').toLowerCase().includes(search)) return false;
    return true;
  });

  if (sortBy === "risk_desc") {
    filtered = [...filtered].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
  }

  const tbody = document.getElementById("sessions-table-tbody");
  if (!tbody) return;

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="py-8 text-center text-slate-400">No matching sessions found.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(s => {
    assertVerdictConsistency(s);
    const badgeClass = getBadgeClass(s.predicted_label);
    const riskColor = s.risk_score >= 70 ? 'text-red-400 font-bold' : s.risk_score >= 35 ? 'text-amber-400 font-bold' : 'text-emerald-400 font-semibold';
    const siteDisplay = s.site_id ? s.site_id.replace(/^site_/, '').substring(0, 18) : "default";
    const siteTitle = s.site_id || "default";
    const labelShort = s.predicted_label === 'TRADITIONAL_AUTOMATION' ? 'Automation' : s.predicted_label === 'AGENTIC_AI' ? 'AI Agent' : s.predicted_label === 'HUMAN' ? 'Human' : s.predicted_label;

    return `
      <tr data-label="${escapeHTML(s.predicted_label || "UNCERTAIN")}" class="hover:bg-white/[0.04] transition border-b border-slate-800/70 cursor-pointer" data-action="inspectSession" data-args="${escapeHTML(JSON.stringify([s.session_id]))}">
        <td class="py-3 px-4 font-mono font-semibold text-blue-400" title="${escapeHTML(s.session_id)}">${escapeHTML(displaySessionId(s.session_id))}${renderSyntheticBadge(s)}</td>
        <td class="py-3 px-4"><span class="px-2.5 py-0.5 rounded-full text-[11px] font-semibold ${badgeClass}">${escapeHTML(labelShort)}</span></td>
        <td class="py-3 px-4 font-mono ${riskColor}">${s.risk_score.toFixed(0)}</td>
        <td class="py-3 px-4 font-mono text-slate-300">${s.confidence.toFixed(0)}%</td>
        <td class="py-3 px-4 text-slate-300 font-medium" title="${escapeHTML(siteTitle)}">${escapeHTML(siteDisplay)}${siteTitle.length > 18 ? "…" : ""}</td>
        <td class="py-3 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">${s.created_at ? formatActivityTimestamp(s.created_at) : '—'}</td>
        <td class="py-3 px-4" data-stop="1">${renderVerifyCell(s)}</td>
        <td class="py-3 px-4 text-right">
          <button type="button" data-action="inspectSession" data-stop="1" data-args="${escapeHTML(JSON.stringify([s.session_id]))}" class="text-xs text-blue-400 hover:text-blue-300 font-semibold transition">View investigation →</button>
        </td>
      </tr>
    `;
  }).join("");
}

// Tab & Browser History Navigation
const DEFAULT_TAB_ID = "tab-overview";
const VALID_TAB_IDS = new Set([
  "tab-overview",
  "tab-sessions",
  "tab-explorer",
  "tab-experiments",
  "tab-adversarial",
  "tab-health",
  "tab-settings",
  "tab-sites",
  "tab-team",
  "tab-profile",
  "tab-security",
]);

function normalizeTabId(rawTab) {
  if (!rawTab) return DEFAULT_TAB_ID;
  const trimmed = String(rawTab).trim();
  const candidate = trimmed.startsWith("tab-") ? trimmed : `tab-${trimmed}`;
  return VALID_TAB_IDS.has(candidate) ? candidate : DEFAULT_TAB_ID;
}

function tabIdToSlug(tabId) {
  return normalizeTabId(tabId).replace(/^tab-/, "");
}

function normalizeNavState(state) {
  const tab = normalizeTabId(state?.tab);
  const session = tab === "tab-explorer" && state?.session ? String(state.session) : null;
  return { tab, session };
}

function getDashboardNavState() {
  const activeTab = document.querySelector(".nav-tab.active");
  const tab = normalizeTabId(activeTab?.dataset?.target);
  const select = document.getElementById("explorer-session-select");
  const rawSession = select?.value || pendingExplorerSessionId || null;
  return normalizeNavState({ tab, session: tab === "tab-explorer" ? rawSession : null });
}

function buildDashboardUrl(state) {
  const nextState = normalizeNavState(state);
  const params = new URLSearchParams();
  if (nextState.tab !== DEFAULT_TAB_ID) {
    params.set("tab", tabIdToSlug(nextState.tab));
  }
  if (nextState.tab === "tab-explorer" && nextState.session) {
    params.set("session", nextState.session);
  }
  const qs = params.toString();
  const basePath =
    window.location.pathname && window.location.pathname !== "/"
      ? window.location.pathname
      : "/dashboard";
  return qs ? `${basePath}?${qs}` : basePath;
}

function parseDashboardStateFromUrl() {
  const params = new URLSearchParams(window.location.search);
  const tab = normalizeTabId(params.get("tab"));
  const rawSession = params.get("session");
  return normalizeNavState({
    tab,
    session: tab === "tab-explorer" && rawSession ? rawSession : null,
  });
}

function syncDashboardHistory(state, { replace = false } = {}) {
  if (_syncingHistory || !window.history) return;
  const nextState = normalizeNavState(state);
  const nextUrl = buildDashboardUrl(nextState);
  const currentUrl = `${window.location.pathname}${window.location.search}`;
  const currState = window.history.state;
  const sameState =
    currState &&
    currState.tab === nextState.tab &&
    (currState.session || null) === nextState.session;

  if (!replace && currentUrl === nextUrl && sameState) {
    return;
  }

  if (replace) {
    window.history.replaceState(nextState, "", nextUrl);
  } else {
    window.history.pushState(nextState, "", nextUrl);
  }
}

function resetExplorerView() {
  explorerLoadToken += 1;
  selectedSession = null;
  pendingExplorerSessionId = null;
  if (animationFrameId) {
    cancelAnimationFrame(animationFrameId);
    animationFrameId = null;
  }

  const select = document.getElementById("explorer-session-select");
  if (select) select.value = "";

  const idEl = document.getElementById("explorer-session-id");
  if (idEl) { idEl.textContent = "No session selected"; idEl.title = ""; }
  const siteEl = document.getElementById("explorer-session-site");
  if (siteEl) { siteEl.textContent = ""; siteEl.title = ""; siteEl.classList.add("hidden"); }
  const journeyEl = document.getElementById("explorer-session-journey");
  if (journeyEl) { journeyEl.textContent = ""; journeyEl.title = ""; journeyEl.classList.add("hidden"); }
  document.getElementById("explorer-synthetic-badge")?.classList.add("hidden");
  const fbError = document.getElementById("explorer-fb-error");
  if (fbError) { fbError.textContent = ""; fbError.classList.add("hidden"); }
  ["trajectory-play-btn", "trajectory-reset-btn"].forEach(id => {
    const btn = document.getElementById(id);
    if (btn) { btn.disabled = true; btn.setAttribute("aria-disabled", "true"); }
  });

  const badge = document.getElementById("explorer-verdict-badge");
  if (badge) {
    badge.textContent = "—";
    badge.className = "px-2.5 py-0.5 rounded-full text-[10px] font-bold badge-uncertain";
  }

  const timeWrap = document.getElementById("explorer-session-time");
  const timeVal = document.getElementById("explorer-session-time-value");
  if (timeWrap) timeWrap.classList.add("hidden");
  if (timeVal) timeVal.textContent = "—";

  const promptEl = document.getElementById("explorer-fb-prompt");
  const pickerEl = document.getElementById("explorer-fb-picker");
  const statusEl = document.getElementById("explorer-fb-status");
  if (promptEl) {
    promptEl.classList.remove("hidden");
    promptEl.querySelectorAll("button").forEach(b => { b.disabled = true; b.setAttribute("aria-disabled", "true"); });
  }
  if (pickerEl) pickerEl.classList.add("hidden");
  if (statusEl) {
    statusEl.textContent = "";
    statusEl.classList.add("hidden");
  }

  const ctxBlock = document.getElementById("explorer-client-context");
  if (ctxBlock) ctxBlock.classList.add("hidden");
  [
    "ctx-tab-id",
    "ctx-page-title",
    "ctx-page-path",
    "ctx-transmission-seq",
    "ctx-visibility",
    "ctx-referrer",
    "ctx-sdk-version",
    "ctx-visitor-id",
  ].forEach(id => {
    const el = document.getElementById(id);
    if (el) { el.textContent = "—"; el.title = ""; }
  });
  const visitorEl = document.getElementById("ctx-visitor-id");
  if (visitorEl) visitorEl.onclick = null;

  const pointCountEl = document.getElementById("canvas-point-count");
  const pathLenEl = document.getElementById("canvas-path-len");
  const straightEl = document.getElementById("canvas-straightness");
  if (pointCountEl) pointCountEl.textContent = "0";
  if (pathLenEl) pathLenEl.textContent = "0px";
  if (straightEl) straightEl.textContent = "—";

  const canvas = document.getElementById("trajectory-canvas");
  if (canvas) {
    const ctx = canvas.getContext("2d");
    if (ctx) {
      ctx.fillStyle = "#090d16";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = "#64748b"; ctx.font = "12px sans-serif"; ctx.textAlign = "center";
      ctx.fillText("Select a session to view its trajectory", canvas.width / 2, canvas.height / 2);
    }
  }

  if (keystrokeChart) {
    keystrokeChart.data.labels = [];
    keystrokeChart.data.datasets[0].data = [];
    keystrokeChart.update();
  }

  ["l1-badge", "l2-badge", "l3-badge", "l4-badge", "l5-badge"].forEach(id => {
    const el = document.getElementById(id);
    if (el) {
      el.textContent = "—";
      el.className = "font-bold text-slate-500 px-2.5 py-1 rounded-lg bg-white/[0.06] border border-white/10";
    }
  });

  const explEl = document.getElementById("explorer-explanation-text");
  if (explEl) {
    explEl.textContent = "Select a session to see detailed model rationale and kinematic indicators.";
  }
  const sigList = document.getElementById("explorer-signals-list");
  if (sigList) sigList.innerHTML = "";

  ["f-mean-vel", "f-straightness", "f-micro-corr", "f-key-cv"].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.textContent = "-";
  });
}

function selectExplorerSession(sessionId) {
  pendingExplorerSessionId = sessionId;
  const select = document.getElementById("explorer-session-select");
  if (select) {
    ensureExplorerOption(select, sessionId);
    select.value = sessionId;
  }
  return loadSessionDetails(sessionId);
}

function applyDashboardNavState(state, { refreshTabData = true } = {}) {
  const nextState = normalizeNavState(state);
  activateTab(nextState.tab, { refresh: refreshTabData });

  if (nextState.tab === "tab-explorer") {
    if (nextState.session) {
      return selectExplorerSession(nextState.session);
    }
    resetExplorerView();
  }
  return Promise.resolve();
}

function navigateExplorerBack() {
  if (window.history && window.history.length > 1) {
    window.history.back();
    return;
  }
  activateTab("tab-sessions");
  syncDashboardHistory({ tab: "tab-sessions", session: null });
}

function activateTab(tabId, { refresh = true, navEl = null, focus = null } = {}) {
  let resolvedId = normalizeTabId(tabId);
  if (!canAccessTab(resolvedId)) {
    resolvedId = mfaEnrollmentBlocksPlatform() ? "tab-security" : (hasPerm("sessions.read") ? "tab-overview" : "tab-profile");
  }
  const tabs = [...document.querySelectorAll(".nav-tab")];
  const activeNav = (navEl && navEl.dataset.target === resolvedId)
    ? navEl
    : tabs.find(t => t.dataset.target === resolvedId && !t.dataset.focus)
      || tabs.find(t => t.dataset.target === resolvedId);
  tabs.forEach(t => {
    const isActive = t === activeNav;
    t.classList.toggle("active", isActive);
    if (isActive) t.setAttribute("aria-current", "page");
    else t.removeAttribute("aria-current");
  });
  const mfaBanner = document.getElementById("mfa-required-banner");
  if (mfaBanner && resolvedId === "tab-security") mfaBanner.classList.add("hidden");
  else if (mfaBanner && currentUserPrincipal?.mfa_setup_required) mfaBanner.classList.remove("hidden");

  document.querySelectorAll(".tab-content").forEach(content => {
    if (content.id === resolvedId) {
      content.classList.remove("hidden");
      content.classList.add("animate-fade-in");
      if (refresh) {
        // Refresh data when entering a tab that depends on live API state
        if (resolvedId === "tab-overview" && hasPerm("sessions.read")) {
          fetchOverviewStats();
          fetchSessions();
        } else if (resolvedId === "tab-sessions" && hasPerm("sessions.read")) {
          fetchSessions();
          fetchOverviewStats();
        } else if (resolvedId === "tab-experiments" && hasAnyPerm("experiments.read", "experiments.run")) {
          loadLabData();
        } else if (resolvedId === "tab-sites" && hasPerm("sites.read")) {
          fetchSites();
          if (hasPerm("webhooks.manage")) fetchWebhookDeliveries();
          if (hasPerm("audit.read")) fetchAuditLogs();
        } else if (resolvedId === "tab-health" && hasPerm("system.health.read")) {
          fetchSystemHealth();
        } else if (resolvedId === "tab-settings" && hasPerm("model.configure")) {
          loadDetectionSettings();
        } else if (resolvedId === "tab-team") {
          loadTeamData();
        } else if (resolvedId === "tab-profile") {
          loadProfileTab();
        } else if (resolvedId === "tab-security") {
          loadSecurityTab();
        }
      }
    } else {
      content.classList.add("hidden");
    }
  });

  if (resolvedId === "tab-explorer") {
    if (selectedSession) requestAnimationFrame(() => drawStaticTrajectory());
    else if (!pendingExplorerSessionId) resetExplorerView();
  }
  const focusTargets = { layers: "l1-badge", replay: "trajectory-canvas", model: "experiments-cards-container" };
  const focusEl = focus ? document.getElementById(focusTargets[focus]) : null;
  if (focusEl) setTimeout(() => focusEl.scrollIntoView({ behavior: "smooth", block: "center" }), 50);
}

function initTabs() {
  const tabs = document.querySelectorAll(".nav-tab");
  tabs.forEach(tab => {
    tab.addEventListener("click", function () {
      activateTab(this.dataset.target, { navEl: this, focus: this.dataset.focus || null });
      syncDashboardHistory(getDashboardNavState());
    });
  });
}

window.addEventListener("popstate", function (event) {
  const state =
    event.state && event.state.tab
      ? normalizeNavState(event.state)
      : parseDashboardStateFromUrl();
  _syncingHistory = true;
  try {
    applyDashboardNavState(state);
  } finally {
    _syncingHistory = false;
  }
});

// Chart Initializations
function initCharts() {
  if (typeof Chart === "undefined") return; // vendor failed: stats still paint
  const isLight = document.documentElement.classList.contains("light");
  const gridColor = isLight ? "rgba(15, 23, 42, 0.07)" : "rgba(148, 163, 184, 0.08)";
  const tickColor = isLight ? "#475569" : "#94A3B8";
  const legendColor = isLight ? "#334155" : "#CBD5E1";

  // 1. Timeline Chart (Stacked Gradient Area Viz)
  const ctxTimeline = document.getElementById("chart-timeline");
  if (ctxTimeline) {
    const c2d = ctxTimeline.getContext("2d");
    const makeGrad = (topColor, botColor) => {
      const g = c2d.createLinearGradient(0, 0, 0, 240);
      g.addColorStop(0, topColor);
      g.addColorStop(1, botColor);
      return g;
    };
    timelineChart = new Chart(ctxTimeline, {
      type: "line",
      data: {
        labels: [],
        datasets: [
          { label: "Human", data: [], borderColor: "#10B981", backgroundColor: makeGrad("rgba(16, 185, 129, 0.34)", "rgba(16, 185, 129, 0.02)"), tension: 0.38, fill: true, borderWidth: 2, pointRadius: 2, pointHoverRadius: 5 },
          { label: "Scripted Automation", data: [], borderColor: "#EF4444", backgroundColor: makeGrad("rgba(239, 68, 68, 0.30)", "rgba(239, 68, 68, 0.02)"), tension: 0.38, fill: true, borderWidth: 2, pointRadius: 2, pointHoverRadius: 5 },
          { label: "AI Agents", data: [], borderColor: "#F59E0B", backgroundColor: makeGrad("rgba(245, 158, 11, 0.30)", "rgba(245, 158, 11, 0.02)"), tension: 0.38, fill: true, borderWidth: 2, pointRadius: 2, pointHoverRadius: 5 },
          { label: "Uncertain/Other", data: [], borderColor: "#64748B", backgroundColor: makeGrad("rgba(100, 116, 139, 0.30)", "rgba(100, 116, 139, 0.02)"), tension: 0.38, fill: true, borderWidth: 2, pointRadius: 2, pointHoverRadius: 5 }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        devicePixelRatio: Math.min(window.devicePixelRatio || 1, 2),
        interaction: { mode: "index", intersect: false },
        plugins: { 
          legend: { 
            labels: { 
              color: legendColor, 
              font: { family: "'Inter', sans-serif", size: 12, weight: 500 },
              usePointStyle: true,
              pointStyle: 'circle'
            } 
          } 
        },
        scales: {
          x: { grid: { color: gridColor }, ticks: { color: tickColor, font: { family: "'JetBrains Mono', monospace", size: 11 } } },
          y: { stacked: true, beginAtZero: true, grid: { color: gridColor }, ticks: { color: tickColor, font: { family: "'JetBrains Mono', monospace", size: 11 }, stepSize: 1 } }
        }
      }
    });
  }

  // 2. Distribution Doughnut Chart
  const ctxDist = document.getElementById("chart-distribution");
  if (ctxDist) {
    distributionChart = new Chart(ctxDist, {
      type: "doughnut",
      data: {
        labels: ["Human", "Automation", "Agentic AI", "Uncertain", "Other"],
        datasets: [{
          data: [0, 0, 0, 0, 0],
          backgroundColor: ["#10B981", "#EF4444", "#F59E0B", "#64748B", "#A78BFA"],
          borderWidth: 3,
          borderColor: isLight ? "#ffffff" : "#1A2536"
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        devicePixelRatio: Math.min(window.devicePixelRatio || 1, 2),
        plugins: { legend: { display: false } },
        cutout: "74%"
      }
    });
  }

  // 3. Keystroke Chart
  const ctxKey = document.getElementById("chart-keystrokes");
  if (ctxKey) {
    keystrokeChart = new Chart(ctxKey, {
      type: "bar",
      data: {
        labels: [],
        datasets: [{
          label: "Latency (ms)",
          data: [],
          backgroundColor: "#3B82F6",
          borderRadius: 6
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        devicePixelRatio: Math.min(window.devicePixelRatio || 1, 2),
        plugins: { legend: { display: false } },
        scales: {
          x: { grid: { display: false }, ticks: { color: tickColor, font: { family: "'JetBrains Mono', monospace", size: 10 } } },
          y: { grid: { color: gridColor }, ticks: { color: tickColor, font: { family: "'JetBrains Mono', monospace", size: 10 } } }
        }
      }
    });
  }
}

// assertVerdictConsistency — checks that the badge label (predicted_label) matches
// the explanation text for a given session summary. Logs a warning if they diverge.
// This is a client-side guard that complements the server-side integrity check added
// to the ingest endpoint.
function renderClientContext(session) {
  const block = document.getElementById("explorer-client-context");
  const ctx = session.client_context || {};
  const hasContext = session.tab_id || session.page_path || session.page_title || ctx.tab_id;
  if (!block) return;
  if (!hasContext) {
    block.classList.add("hidden");
    return;
  }
  block.classList.remove("hidden");
  const setCtx = (id, value) => { const el=document.getElementById(id); if(el){ el.textContent=value || '—'; el.title=value || ''; } };
  setCtx("ctx-tab-id", session.tab_id || ctx.tab_id);
  setCtx("ctx-page-title", session.page_title || ctx.page_title);
  setCtx("ctx-page-path", session.page_path || ctx.page_url || ctx.page_path);
  setCtx("ctx-transmission-seq", session.transmission_seq || ctx.transmission_seq);
  setCtx("ctx-visibility", ctx.visibility_state);
  setCtx("ctx-referrer", ctx.referrer_path);
  setCtx("ctx-sdk-version", ctx.sdk_version);
  const visitorEl = document.getElementById("ctx-visitor-id");
  if (visitorEl) {
    visitorEl.textContent = session.visitor_id || '—';
    visitorEl.title = session.visitor_id || '';
    visitorEl.onclick = session.visitor_id ? () => filterByVisitor(session.visitor_id) : null;
  }
}

function filterByVisitor(visitorId) {
  const searchInput = document.getElementById("session-search-input");
  activateTab("tab-sessions");
  if (searchInput) {
    searchInput.value = visitorId;
    applySessionFilters();
  }
  syncDashboardHistory({ tab: "tab-sessions", session: null });
}

function assertVerdictConsistency(session) {
  const label = (session.predicted_label || '').toUpperCase();
  const explanation = (session.explanation_snippet || '').toLowerCase();
  const labelPhrases = {
    'HUMAN': 'human',
    'TRADITIONAL_AUTOMATION': 'traditional automation',
    'AGENTIC_AI': 'agentic',
    'UNCERTAIN': 'uncertain',
  };
  const expected = labelPhrases[label];
  if (expected && explanation && !explanation.includes(expected)) {
    console.error(
      '[VERDICT MISMATCH] session=%s badge=%s explanation_snippet=%s',
      session.session_id, label, explanation.substring(0, 120)
    );
    return false;
  }
  return true;
}

function formatActivityTimestamp(createdAt, { short = false } = {}) {
  if (!createdAt) return "";
  // Server formats as "YYYY-MM-DD HH:MM:SS" UTC (naive). Convert to IST (Asia/Kolkata).
  const raw = String(createdAt).trim();
  const iso = raw.includes("T") ? raw : raw.replace(" ", "T");
  const date = new Date(/(?:Z|[+-]\d{2}:?\d{2})$/.test(iso) ? iso : `${iso}Z`);
  if (Number.isNaN(date.getTime())) return `${raw} UTC`;

  const parts = new Intl.DateTimeFormat("en-GB", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).formatToParts(date);
  const get = (type) => parts.find((p) => p.type === type)?.value || "";
  const formatted = `${get("year")}-${get("month")}-${get("day")} ${get("hour")}:${get("minute")}:${get("second")}`;
  if (short) return formatted.replace(/^\d{4}-/, ""); // MM-DD HH:MM:SS
  return `${formatted} IST`;
}

function ensureExplorerOption(select, sessionId) {
  if (!select || !sessionId) return;
  const exists = Array.from(select.options).some(o => o.value === sessionId);
  if (!exists) {
    const opt = document.createElement("option");
    opt.value = sessionId;
    opt.textContent = sessionId;
    select.appendChild(opt);
  }
}

function explorerSiteLabel(siteId) {
  if (!siteId) return "";
  const site = registeredSites.find(s => s.site_id === siteId);
  return site?.name ? `${site.name} (${siteId})` : siteId;
}

function updateExplorerDropdown(sessions) {
  const select = document.getElementById("explorer-session-select");
  if (!select) return;
  const visibleSessions = explorerSessionsForSite(sessions, selectedSite);
  const curr = select.value || pendingExplorerSessionId || selectedSession?.session?.session_id || "";
  const resolved = resolveExplorerSelection(visibleSessions, curr, selectedSite);
  if (curr && !resolved) {
    // A known selected session outside the filter must not stay in the
    // detail pane or be re-added to the dropdown. A pending deep-link
    // session that is simply not in the fetched list yet is preserved
    // until its detail loads (loadSessionDetails re-checks its site).
    const knownOutside = selectedSession?.session?.session_id === curr
      && !sessionMatchesSiteFilter(selectedSession.session, selectedSite);
    if (knownOutside) {
      resetExplorerView();
    } else if (pendingExplorerSessionId !== curr) {
      select.value = "";
    }
  }
  const placeholder = visibleSessions.length
    ? "Choose session to explore..."
    : (selectedSite && selectedSite !== "ALL"
      ? "No sessions for selected site"
      : "Choose session to explore...");
  select.innerHTML = `<option value="">${escapeHTML(placeholder)}</option>` +
    visibleSessions.map(s => {
      const shortId = displaySessionId(s.session_id);
      const when = s.created_at ? formatActivityTimestamp(s.created_at, { short: true }) : "";
      const meta = [explorerSiteLabel(s.site_id), isDemoSession(s) ? "SYNTHETIC/DEMO" : null, s.predicted_label, s.task, when].filter(Boolean).join(" · ");
      return `<option value="${escapeHTML(s.session_id)}">${escapeHTML(shortId)}${meta ? ` — ${escapeHTML(meta)}` : ""}</option>`;
    }).join("");
  if (resolved) {
    select.value = resolved;
  } else if (curr && pendingExplorerSessionId === curr && !selectedSession) {
    ensureExplorerOption(select, curr);
    select.value = curr;
  } else {
    select.value = "";
  }
}

// Session Explorer Logic
async function inspectSession(sessionId) {
  if (!sessionId) return;
  activateTab("tab-explorer");
  syncDashboardHistory({ tab: "tab-explorer", session: sessionId });
  await selectExplorerSession(sessionId);
}

function showExplorerLoadError(sessionId, message) {
  resetExplorerView();
  const select = document.getElementById("explorer-session-select");
  if (select) { ensureExplorerOption(select, sessionId); select.value = sessionId; }
  const idEl = document.getElementById("explorer-session-id");
  if (idEl) { idEl.textContent = sessionId; idEl.title = sessionId; }
  const expl = document.getElementById("explorer-explanation-text");
  if (expl) expl.textContent = message;
}

async function loadSessionDetails(sessionId) {
  if (!sessionId) return;
  const requestToken = ++explorerLoadToken;
  try {
    const res = await apiFetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}`);
    if (!res.ok) {
      if (requestToken === explorerLoadToken) showExplorerLoadError(sessionId, `Could not load this session (HTTP ${res.status}). It may be outside your site access or no longer exist.`);
      return;
    }
    const detail = await res.json();
    if (requestToken !== explorerLoadToken) return;
    if (!sessionMatchesSiteFilter(detail.session, selectedSite)) {
      // Filter changed (or deep link is for another site): never render
      // this session's detail under the current site filter.
      resetExplorerView();
      updateExplorerDropdown(allSessions);
      return;
    }
    selectedSession = detail;
    pendingExplorerSessionId = null;

    const select = document.getElementById("explorer-session-select");
    if (select && detail.session?.session_id) {
      ensureExplorerOption(select, detail.session.session_id);
      select.value = detail.session.session_id;
    }

    const explorerIdEl = document.getElementById("explorer-session-id");
    explorerIdEl.textContent = detail.session.session_id;
    explorerIdEl.title = detail.session.session_id;
    const explorerSiteEl = document.getElementById("explorer-session-site");
    if (explorerSiteEl) {
      const siteLabel = explorerSiteLabel(detail.session.site_id);
      explorerSiteEl.textContent = siteLabel;
      explorerSiteEl.title = siteLabel;
      explorerSiteEl.classList.toggle("hidden", !siteLabel);
    }
    document.getElementById("explorer-synthetic-badge")?.classList.toggle("hidden", !isDemoSession(detail.session));
    const explorerJourneyEl = document.getElementById("explorer-session-journey");
    if (explorerJourneyEl) {
      const jc = detail.session.journey_visit_count;
      const journeyLabel = jc != null
        ? `journey_visit_count=${jc}` +
          (detail.session.journey_id ? ` · journey_id=${detail.session.journey_id}` : "") +
          (detail.session.previous_visit_id ? ` · previous_visit_id=${detail.session.previous_visit_id}` : "")
        : "";
      explorerJourneyEl.textContent = journeyLabel;
      explorerJourneyEl.title = journeyLabel;
      explorerJourneyEl.classList.toggle("hidden", !journeyLabel);
    }
    renderClientContext(detail.session);
    const badge = document.getElementById("explorer-verdict-badge");
    if (badge) {
      badge.textContent = detail.session.predicted_label;
      badge.className = `px-2.5 py-0.5 rounded-full text-[10px] font-bold ${getBadgeClass(detail.session.predicted_label)}`;
    }
    const syntheticSession = isDemoSession(detail.session);
    document.querySelectorAll("#explorer-fb-prompt button").forEach((b, idx) => {
      const disable = syntheticSession || (idx === 0 && detail.session.predicted_label === "UNCERTAIN");
      b.disabled = disable;
      if (disable) b.setAttribute("aria-disabled", "true"); else b.removeAttribute("aria-disabled");
      b.title = syntheticSession ? "Synthetic generator label is fixed" : (disable ? "Confirming UNCERTAIN does not count as verified accuracy; choose a class with Wrong/Classify" : "");
    });
    const mouseCount = detail.telemetry?.mouse_events?.length || 0;
    ["trajectory-play-btn", "trajectory-reset-btn"].forEach(id => {
      const btn = document.getElementById(id);
      if (btn) { btn.disabled = mouseCount < 2; btn.setAttribute("aria-disabled", String(mouseCount < 2)); }
    });
    loadExplorerFeedbackState(detail.session.session_id, detail.session.predicted_label);

    const timeWrap = document.getElementById("explorer-session-time");
    const timeVal = document.getElementById("explorer-session-time-value");
    const activityTs = formatActivityTimestamp(detail.session.created_at);
    if (timeWrap && timeVal) {
      if (activityTs) {
        timeVal.textContent = activityTs;
        timeWrap.classList.remove("hidden");
      } else {
        timeVal.textContent = "—";
        timeWrap.classList.add("hidden");
      }
    }

    // 5 Layer summary (guard legacy/no-verdict sessions: unknown is —, not fake normal)
    const v = detail.verdict || {};
    const hasVerdict = v.l1_rule_score != null || v.l2_ml_pred != null || v.l3_anomaly_score != null;
    const setBadge = (id, text, cls) => { const el=document.getElementById(id); if(el){ el.textContent=text; el.className=cls; } };
    const neutralCls = "font-bold text-slate-300 px-2.5 py-1 rounded-lg bg-white/[0.06] border border-white/10";
    if (!hasVerdict) {
      ["l1-badge","l2-badge","l3-badge","l4-badge","l5-badge"].forEach(id => setBadge(id, "—", neutralCls));
    } else {
      setBadge("l1-badge", v.l1_rule_score == null ? "—" : `Score: ${v.l1_rule_score}`,
        v.l1_rule_score > 50 ? "font-bold text-rose-400 px-2.5 py-1 rounded-lg bg-rose-500/15 border border-rose-400/30" : "font-bold text-emerald-300 px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-400/30");
      const mlConfText = v.l2_ml_confidence != null ? ` (${Number(v.l2_ml_confidence).toFixed(0)}%)` : "";
      setBadge("l2-badge", v.l2_ml_pred ? `Pred: ${v.l2_ml_pred}${mlConfText}` : "—",
        v.l2_ml_pred === "HUMAN" ? "font-bold text-emerald-300 px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-400/30" : "font-bold text-indigo-300 px-2.5 py-1 rounded-lg bg-indigo-500/15 border border-indigo-400/30");
      setBadge("l3-badge", v.l3_anomaly_score == null ? "—" : (v.l3_is_anomaly ? "OUTLIER" : `Normal (${v.l3_anomaly_score > 0 ? '+' : ''}${v.l3_anomaly_score})`),
        v.l3_is_anomaly ? "font-bold text-rose-400 px-2.5 py-1 rounded-lg bg-rose-500/15 border border-rose-400/30" : neutralCls);
      setBadge("l4-badge", v.l4_is_replay == null ? "—" : (v.l4_is_replay ? `REPLAY (${(Number(v.l4_replay_similarity || 0) * 100).toFixed(0)}%)` : "No Replay"),
        v.l4_is_replay ? "font-bold text-rose-400 px-2.5 py-1 rounded-lg bg-rose-500/15 border border-rose-400/30" : "font-bold text-emerald-300 px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-400/30");
      const l5Status = v.l5_status || (v.l5_context_valid == null ? null : (v.l5_context_valid ? "valid" : "violated"));
      setBadge("l5-badge", !l5Status ? "—" : (l5Status === "not_applicable" ? "N/A" : (v.l5_context_valid ? "Valid ✓" : "Violation ⚠️")),
        !l5Status || l5Status === "not_applicable" ? neutralCls : (v.l5_context_valid ? "font-bold text-emerald-300 px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-400/30" : "font-bold text-rose-400 px-2.5 py-1 rounded-lg bg-rose-500/15 border border-rose-400/30"));
    }

    // Explainability & Layer Conflict Analysis
    document.getElementById("explorer-explanation-text").textContent = v.human_explanation || "Analysis pending; no verdict has been recorded for this session.";
    const sigList = document.getElementById("explorer-signals-list");
    if (sigList) {
      const conflictNote = (v.conflict_analysis && v.conflict_analysis.has_conflict)
        ? `<div class="text-amber-300 font-semibold border border-amber-400/30 bg-amber-500/10 rounded px-2 py-1 mb-1">⚠ Layer conflict: ${escapeHTML(v.conflict_analysis.formatted || "")}</div>`
        : "";
      const pos = (v.contributing_signals || []).map(s => `<div class="text-rose-400 font-semibold">+ ${escapeHTML(s)}</div>`).join("");
      const neg = (v.counter_signals || []).map(s => `<div class="text-emerald-300 font-semibold">- ${escapeHTML(s)}</div>`).join("");
      const ex = v.explanation || {};
      const flagRows = (ex.flags || []).map(f => `<div class="text-slate-300"><span class="font-semibold">${escapeHTML(f.title || f.code || "")}</span>${f.applied_points != null ? ` (${Number(f.applied_points) > 0 ? "+" : ""}${Number(f.applied_points).toFixed(0)} pts)` : ""}<div class="text-slate-500">${escapeHTML(f.description || "")}</div></div>`).join("");
      const mitigationRows = Array.isArray(ex.mitigations)
        ? ex.mitigations.map(f => `<div class="text-emerald-300"><span class="font-semibold">${escapeHTML(f.title || f.code || "")}</span>${f.applied_points != null ? ` (${Number(f.applied_points).toFixed(0)} pts)` : ""}</div>`).join("")
        : '<div class="text-amber-300">Mitigations were not recorded for this legacy verdict (unknown, not none).</div>';
      const riskRows = ((ex.risk_decomposition || {}).components || []).map(c => `<div class="text-slate-400">risk ${Number(c.points) > 0 ? "+" : ""}${Number(c.points).toFixed(1)} — ${escapeHTML(c.label || c.code || "")}</div>`).join("")
        + ((ex.risk_decomposition || {}).adjustments || []).map(c => `<div class="text-amber-300">risk ${Number(c.points) > 0 ? "+" : ""}${Number(c.points).toFixed(1)} — ${escapeHTML(c.label || c.code || "")}</div>`).join("");
      const mlRows = (((ex.ml_explanation || {}).top_features) || []).slice(0, 5).map(f => `<div class="text-slate-400">ML feature ${escapeHTML(f.feature || "")}: value ${Number(f.value).toFixed(3)}, occlusion delta ${Number(f.probability_delta).toFixed(3)}</div>`).join("");
      const caveatRows = (ex.caveats || []).map(c => `<div class="text-slate-500">${escapeHTML(c)}</div>`).join("");
      const completeness = ex.completeness ? `<div class="text-slate-500">Explanation completeness: ${escapeHTML(ex.completeness)}${ex.uncertainty_reason ? ` · uncertainty: ${escapeHTML(ex.uncertainty_reason)}` : ""}</div>` : "";
      sigList.innerHTML = conflictNote + pos + neg + flagRows + mitigationRows + riskRows + mlRows + completeness + caveatRows || '<div class="text-slate-500">No strong anomalies flagged.</div>';
    }

    // Kinematic Feature Grid
    const f = detail.features || {};
    document.getElementById("f-mean-vel").textContent = f.mean_velocity == null ? "—" : `${f.mean_velocity} px/s`;
    document.getElementById("f-straightness").textContent = f.straightness_ratio ?? "—";
    document.getElementById("f-micro-corr").textContent = f.micro_corrections ?? "—";
    document.getElementById("f-key-cv").textContent = f.key_latency_cv ?? "—";

    // Update Keystroke Chart
    const kbEvents = detail.telemetry?.keyboard_events || [];
    if (keystrokeChart) {
      const latencies = kbEvents.slice(0, 15).map(k => k.interval || 100);
      keystrokeChart.data.labels = latencies.map((_, i) => `K${i + 1}`);
      keystrokeChart.data.datasets[0].data = latencies;
      keystrokeChart.update();
    }

    drawStaticTrajectory();
  } catch (err) {
    if (requestToken === explorerLoadToken) showExplorerLoadError(sessionId, "Could not load this session. Check your connection and try again.");
    console.warn("Failed to load details:", err);
  }
}

// 2D Mouse Trajectory Replay (Canvas)
function drawStaticTrajectory() {
  if (animationFrameId) cancelAnimationFrame(animationFrameId);
  const canvas = document.getElementById("trajectory-canvas");
  if (!canvas || !selectedSession) return;
  const ctx = canvas.getContext("2d");
  
  canvas.width = canvas.parentElement.clientWidth;
  canvas.height = canvas.parentElement.clientHeight;

  ctx.fillStyle = "#090d16";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  const mouseEvents = selectedSession.telemetry?.mouse_events || [];
  const clicks = selectedSession.telemetry?.click_events || [];
  const keyboardEvents = selectedSession.telemetry?.keyboard_events || [];
  const scrollEvents = selectedSession.telemetry?.scroll_events || [];
  const showMouse = replayEventFilter === "all" || replayEventFilter === "mouse";

  document.getElementById("canvas-point-count").textContent = mouseEvents.length;
  document.getElementById("canvas-path-len").textContent = `${selectedSession.features?.path_length || 0}px`;
  document.getElementById("canvas-straightness").textContent = selectedSession.features?.straightness_ratio ?? "—";

  if (mouseEvents.length < 2) {
    ctx.fillStyle = "#64748b";
    ctx.font = "12px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText("No mouse trajectory data recorded for this session", canvas.width / 2, canvas.height / 2);
    return;
  }

  // Draw grid
  drawCanvasGrid(ctx, canvas.width, canvas.height);

  // Normalize coordinates to canvas space
  const minX = Math.min(...mouseEvents.map(e => e.x));
  const maxX = Math.max(...mouseEvents.map(e => e.x));
  const minY = Math.min(...mouseEvents.map(e => e.y));
  const maxY = Math.max(...mouseEvents.map(e => e.y));
  const rangeX = Math.max(10, maxX - minX);
  const rangeY = Math.max(10, maxY - minY);

  function mapX(x) { return 40 + ((x - minX) / rangeX) * (canvas.width - 80); }
  function mapY(y) { return 40 + ((y - minY) / rangeY) * (canvas.height - 80); }

  // Draw Path Segments with velocity gradient
  ctx.lineWidth = 2.5;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";

  for (let i = 1; showMouse && i < mouseEvents.length; i++) {
    const p1 = mouseEvents[i - 1];
    const p2 = mouseEvents[i];
    const dt = Math.max(1, p2.t - p1.t);
    const dist = Math.hypot(p2.x - p1.x, p2.y - p1.y);
    const vel = (dist / dt) * 1000;

    ctx.beginPath();
    ctx.moveTo(mapX(p1.x), mapY(p1.y));
    ctx.lineTo(mapX(p2.x), mapY(p2.y));

    // Color by velocity
    if (vel < 200) ctx.strokeStyle = "#38bdf8"; // sky blue / low speed
    else if (vel < 700) ctx.strokeStyle = "#10b981"; // emerald / cruising
    else ctx.strokeStyle = "#f43f5e"; // rose / fast spike

    ctx.stroke();
  }

  if (!showMouse) {
    ctx.fillStyle = "#94a3b8"; ctx.font = "13px sans-serif"; ctx.textAlign = "center";
    const label = replayEventFilter === "typing"
      ? `${keyboardEvents.length} keyboard timing events (see cadence chart below; raw keys are not collected)`
      : `${scrollEvents.length} scroll events${scrollEvents.length ? ` · max scroll_y ${Math.max(...scrollEvents.map(e => Number(e.scroll_y) || 0))}px` : ""}`;
    ctx.fillText(label, canvas.width / 2, canvas.height / 2);
  }
  // Draw Clicks
  (showMouse ? clicks : []).forEach(clk => {
    const cx = mapX(clk.x);
    const cy = mapY(clk.y);
    ctx.beginPath();
    ctx.arc(cx, cy, 6, 0, 2 * Math.PI);
    ctx.fillStyle = "#f59e0b";
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = "#ffffff";
    ctx.stroke();
  });
}

function playTrajectoryAnimation() {
  if (!selectedSession) return;
  if (replayEventFilter === "typing" || replayEventFilter === "scroll") { drawStaticTrajectory(); return; }
  const mouseEvents = selectedSession.telemetry?.mouse_events || [];
  if (mouseEvents.length < 2) return;

  const canvas = document.getElementById("trajectory-canvas");
  const ctx = canvas.getContext("2d");
  
  canvas.width = canvas.parentElement.clientWidth;
  canvas.height = canvas.parentElement.clientHeight;

  const minX = Math.min(...mouseEvents.map(e => e.x));
  const maxX = Math.max(...mouseEvents.map(e => e.x));
  const minY = Math.min(...mouseEvents.map(e => e.y));
  const maxY = Math.max(...mouseEvents.map(e => e.y));
  const rangeX = Math.max(10, maxX - minX);
  const rangeY = Math.max(10, maxY - minY);

  function mapX(x) { return 40 + ((x - minX) / rangeX) * (canvas.width - 80); }
  function mapY(y) { return 40 + ((y - minY) / rangeY) * (canvas.height - 80); }

  let currIdx = 0;
  const total = mouseEvents.length;

  function step() {
    ctx.fillStyle = "#090d16";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    drawCanvasGrid(ctx, canvas.width, canvas.height);

    ctx.lineWidth = 2.5;
    ctx.lineCap = "round";

    for (let i = 1; i <= currIdx; i++) {
      const p1 = mouseEvents[i - 1];
      const p2 = mouseEvents[i];
      ctx.beginPath();
      ctx.moveTo(mapX(p1.x), mapY(p1.y));
      ctx.lineTo(mapX(p2.x), mapY(p2.y));
      ctx.strokeStyle = "#38bdf8";
      ctx.stroke();
    }

    // Current cursor circle
    const curr = mouseEvents[currIdx];
    ctx.beginPath();
    ctx.arc(mapX(curr.x), mapY(curr.y), 5, 0, 2 * Math.PI);
    ctx.fillStyle = "#38bdf8";
    ctx.fill();

    currIdx += 2;
    if (currIdx < total) {
      animationFrameId = requestAnimationFrame(step);
    } else {
      drawStaticTrajectory();
    }
  }

  step();
}

function drawCanvasGrid(ctx, w, h) {
  ctx.strokeStyle = "#1e293b";
  ctx.lineWidth = 1;
  for (let x = 0; x < w; x += 40) {
    ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
  }
  for (let y = 0; y < h; y += 40) {
    ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
  }
}

// Seed Demo Data with Active Spinner & Progress State
async function handleSeedDemo() {
  const btn = document.getElementById("seed-demo-btn");
  const origHtml = btn ? btn.innerHTML : "";
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `
      <svg class="animate-spin h-3.5 w-3.5 text-white inline-block" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
        <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
        <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
      </svg>
      <span class="hidden sm:inline">Seeding…</span>
    `;
    btn.classList.add("opacity-80", "cursor-not-allowed");
  }
  try {
    const res = await apiFetch("/api/v1/seed/demo", { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = typeof data?.detail === "string" ? data.detail : (data?.detail?.message || `Demo seeding blocked (HTTP ${res.status})`);
      alert(detail);
      const delta = document.getElementById("stat-total-delta");
      if (delta) delta.textContent = detail;
      return;
    }
    await fetchOverviewStats();
    await fetchSessions();
    await loadLabData();
    fetchAuditLogs();

    // Quick notification banner/toast
    const notice = document.createElement("div");
    notice.className = "fixed bottom-5 right-5 bg-[#0d0e14]/95 backdrop-blur-xl border border-emerald-400/35 text-emerald-200 px-5 py-3.5 rounded-2xl shadow-xl z-50 flex items-center gap-3 animate-fade-in font-medium";
    const createdCount = data.created ?? data.count ?? 90;
    notice.innerHTML = `<span class="text-emerald-600 font-bold text-lg">✓</span><span>Generated <strong>${createdCount}</strong> synthetic DEMO sessions across all archetypes and tasks!</span>`;
    document.body.appendChild(notice);
    setTimeout(() => notice.remove(), 4000);
  } catch (err) {
    alert("Failed to seed demo data: " + err);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.classList.remove("opacity-80", "cursor-not-allowed");
      btn.innerHTML = origHtml || '<span aria-hidden="true">⚡</span><span class="hidden sm:inline">Sample Data</span>';
    }
  }
}

// Render Experiment Lab Data (Cards, Confusion Matrix, Feature Importance)
function renderExperimentData(data) { const note=document.getElementById("benchmark-viewer-note"); if(note) note.classList.toggle("hidden", hasPerm("experiments.run"));
  if (!data) return;
  lastBenchmarkData = data;
  const datasetEl = document.getElementById("bench-dataset-size");
  const lastRunEl = document.getElementById("bench-last-run");
  const methodologyEl = document.getElementById("bench-methodology");
  const matrixTitle = document.getElementById("confusion-matrix-title");
  const featureTitle = document.getElementById("feature-importance-title");
  const expDDescription = document.getElementById("exp-d-description");
  const clearMetrics = () => {
    ["exp-a-acc","exp-a-f1","exp-b-acc","exp-b-f1","exp-c-acc","exp-c-f1","exp-d-acc","exp-d-f1",
     "cm-hh","cm-hb","cm-ha","cm-bh","cm-bb","cm-ba","cm-ah","cm-ab","cm-aa"].forEach(id => {
      const el = document.getElementById(id); if (el) el.textContent = "—";
    });
  };
  document.querySelectorAll('[data-action="exportBenchmarkReport"]').forEach(b=>{const has=Boolean(data.experiments&&data.experiments.length);b.disabled=!has;b.title=has?"Export this benchmark run":"Run Full Benchmark first — nothing to export yet";b.classList.toggle("opacity-50",!has);});
  if (!data.experiments || data.experiments.length === 0) {
    if (datasetEl) datasetEl.textContent = "No benchmark run loaded";
    if (lastRunEl) lastRunEl.textContent = "Not run yet";
    if (matrixTitle) matrixTitle.textContent = "Confusion Matrix (3-Class) — no run loaded";
    if (featureTitle) featureTitle.textContent = "Top 8 Feature Importances — no run loaded";
    if (expDDescription) expDDescription.textContent = "Highest macro-F1 feature-set experiment; not the full 5-layer engine.";
    clearMetrics();
    const fc = document.getElementById("feature-importance-bars");
    if (fc) fc.innerHTML = '<p class="text-slate-400">Run Full Benchmark to compute feature importance.</p>';
    return;
  }
  const prov = data.dataset_provenance || {};
  const provText = prov.synthetic_sessions == null
    ? "synthetic/non-synthetic counts unknown for this legacy run — treat as synthetic/demo"
    : `${prov.synthetic_sessions} synthetic/demo + ${prov.non_synthetic_sessions} non-synthetic labelled`;
  if (datasetEl) datasetEl.textContent = `${data.total_sessions || 0} labelled sessions (${provText})`;
  if (lastRunEl) lastRunEl.textContent = data.test_size ? `Outer held-out test n=${data.test_size}` : "Loaded (test n unknown)";
  if (methodologyEl && data.split_detail) methodologyEl.textContent = data.split_detail;

  const expA = data.experiments.find(e => e.feature_set === "browser_only");
  const expB = data.experiments.find(e => e.feature_set === "mouse_only");
  const expC = data.experiments.find(e => e.feature_set === "combined");
  const expD = data.experiments.find(e => e.id === data.best_experiment) || [...data.experiments].sort((a,b)=>(b.f1_macro||0)-(a.f1_macro||0))[0];
  const setCard = (prefix, exp) => {
    const accEl = document.getElementById(`${prefix}-acc`);
    const f1El = document.getElementById(`${prefix}-f1`);
    if (accEl) accEl.textContent = exp ? `${(exp.accuracy * 100).toFixed(1)}%` : "—";
    if (f1El) f1El.textContent = exp ? (exp.f1_macro || 0).toFixed(2) : "—";
  };
  setCard("exp-a", expA); setCard("exp-b", expB); setCard("exp-c", expC); setCard("exp-d", expD);
  if (expDDescription) {
    expDDescription.textContent = expD
      ? `${expD.name || expD.feature_set} — highest macro-F1 ML ablation, not the full 5-layer engine.`
      : "Highest macro-F1 feature-set experiment; not the full 5-layer engine.";
  }

  if (matrixTitle) {
    const cmName = data.confusion_matrix_experiment_name || expD?.name || expD?.feature_set || "best-F1 experiment";
    matrixTitle.textContent = `Confusion Matrix (3-Class) — ${cmName}${data.test_size ? `, outer test n=${data.test_size}` : ""}`;
  }
  if (data.confusion_matrix && data.confusion_matrix.length >= 3) {
    const cm = data.confusion_matrix;
    const setCell = (id, val) => { const el=document.getElementById(id); if(el) el.textContent = val ?? "—"; };
    setCell("cm-hh", cm[0]?.[0]); setCell("cm-hb", cm[0]?.[1]); setCell("cm-ha", cm[0]?.[2]);
    setCell("cm-bh", cm[1]?.[0]); setCell("cm-bb", cm[1]?.[1]); setCell("cm-ba", cm[1]?.[2]);
    setCell("cm-ah", cm[2]?.[0]); setCell("cm-ab", cm[2]?.[1]); setCell("cm-aa", cm[2]?.[2]);
  } else {
    ["cm-hh","cm-hb","cm-ha","cm-bh","cm-bb","cm-ba","cm-ah","cm-ab","cm-aa"].forEach(id => {
      const el=document.getElementById(id); if(el) el.textContent="—";
    });
  }

  const featContainer = document.getElementById("feature-importance-bars");
  if (featureTitle) {
    const featName = data.feature_importance_experiment_name || data.feature_importance_feature_set || "combined experiment";
    featureTitle.textContent = `Top 8 Feature Importances — ${featName} (tree impurity; native fallback uses entropy gain)`;
  }
  if (featContainer && data.feature_importance && data.feature_importance.length > 0) {
    const maxImp = Math.max(...data.feature_importance.map(f => f.importance || 0), 0.01);
    const shown = data.feature_importance.slice(0, 8);
    featContainer.innerHTML = shown.map(f => {
      const pct = (f.importance * 100).toFixed(1);
      const barWidth = Math.max(4, Math.min(100, ((f.importance || 0) / maxImp) * 100));
      return `<div class="space-y-1.5"><div class="flex justify-between text-xs"><span class="font-mono text-slate-300 font-semibold">${escapeHTML(f.feature)}</span><span class="text-indigo-300 font-mono font-bold">${pct}%</span></div><div class="w-full h-2.5 bg-white/10 rounded-full overflow-hidden"><div class="h-full bg-gradient-to-r from-indigo-500 to-purple-600 rounded-full transition-all duration-500" style="width: ${barWidth}%"></div></div></div>`;
    }).join("") + (data.feature_importance.length > shown.length
      ? `<p class="text-slate-500">Showing top ${shown.length} of ${data.feature_importance.length} features; percentages are shares of total importance.</p>` : "");
  } else if (featContainer) {
    featContainer.innerHTML = '<p class="text-slate-400">No feature importance in this run. Run Full Benchmark to compute it.</p>';
  }
}

async function loadLabData() {
  try {
    const res = await apiFetch("/api/v1/experiments/latest");
    if (!res.ok) {
      renderExperimentData({ experiments: [] });
      const datasetEl = document.getElementById("bench-dataset-size");
      if (datasetEl) datasetEl.textContent = `Benchmark unavailable (HTTP ${res.status})`;
      return;
    }
    renderExperimentData(await res.json());
  } catch (err) {
    console.warn("Could not auto-load experiment lab data:", err);
    renderExperimentData({ experiments: [] });
    const datasetEl = document.getElementById("bench-dataset-size");
    if (datasetEl) datasetEl.textContent = "Benchmark unavailable — check connection";
  }
}

// Experiment Lab Benchmark Runner
async function runBenchmark() {
  const btn = document.getElementById("run-benchmark-btn");
  if (btn?.disabled) return;
  const statusEl=document.getElementById("bench-dataset-size"); if(statusEl) statusEl.textContent="Running benchmark…";
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `
      <svg class="animate-spin -ml-1 mr-2 h-4 w-4 text-white inline-block" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
        <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
        <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
      </svg>
      <span>Evaluating 6-Way Comparative Benchmark...</span>
    `;
  }
  try {
    const res = await apiFetch("/api/v1/experiments/run", { method: "POST" });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      const detail = typeof errData.detail === "string" ? errData.detail : (errData.detail?.message || `HTTP ${res.status}`);
      const datasetEl = document.getElementById("bench-dataset-size");
      if (datasetEl) datasetEl.textContent = `Benchmark failed: ${detail}`;
      alert(`Benchmark error: ${detail}`);
      return;
    }
    const data = await res.json();
    renderExperimentData(data);
    const prov = data.dataset_provenance || {};
    alert(`Benchmark completed on ${data.total_sessions} labelled sessions (${prov.synthetic_sessions ?? "?"} synthetic/demo + ${prov.non_synthetic_sessions ?? "?"} non-synthetic), visitor-grouped outer split. This is not real-human accuracy.`);
  } catch (err) {
    const datasetEl = document.getElementById("bench-dataset-size");
    if (datasetEl) datasetEl.textContent = `Benchmark failed: ${err.message || err}`;
    alert("Benchmark failed: " + err);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "⚡ Run Full Benchmark";
    }
  }
}


// Adversarial Attack Simulation
const ATTACK_CATCH_VERDICT = {
  simple_bot: "TRADITIONAL_AUTOMATION",
  synthetic_jitter: "TRADITIONAL_AUTOMATION",
  jitter_evasion: "TRADITIONAL_AUTOMATION",
  cross_context: "TRADITIONAL_AUTOMATION",
  evasive_bot: "TRADITIONAL_AUTOMATION",
  trajectory_replay: "TRADITIONAL_AUTOMATION",
  simulated_agent: "AGENTIC_AI",
};
function adversarialOutcome(attackType, data) {
  if (!data || data.error || !data.final_verdict) return { label: "ERROR", detected: false, uncertain: false };
  const expected = ATTACK_CATCH_VERDICT[attackType] || "TRADITIONAL_AUTOMATION";
  if (data.final_verdict === expected) return { label: `DETECTED: ${data.final_verdict}`, detected: true, uncertain: false };
  if (data.final_verdict === "UNCERTAIN") return { label: "UNCERTAIN — not caught as expected class", detected: false, uncertain: true };
  return { label: `EVADED DETECTION: ${data.final_verdict}`, detected: false, uncertain: false };
}
function adversarialLayers(data) {
  if (!data) return [];
  return [
    String(data.l1_result || "").includes("TRIGGER") ? "L1" : null,
    /CAUGHT|BOT|TRADITIONAL_AUTOMATION|AGENT/.test(String(data.l2_result || "")) ? "L2" : null,
    String(data.l3_result || "").includes("OUTLIER") ? "L3" : null,
    String(data.l4_result || "").includes("TRIGGER") ? "L4" : null,
    String(data.l5_result || "").includes("VIOLATION") ? "L5" : null,
  ].filter(Boolean);
}
let adversarialRunning = false;
async function runAdversarialSimulation(attackType) {
  const resultsBox = document.getElementById("adversarial-results-box");
  if (!resultsBox || adversarialRunning) return;
  adversarialRunning = true;
  const buttons = [...document.querySelectorAll('[data-action="runAdversarialSimulation"], #run-all-attacks-btn')];
  buttons.forEach(b => { b.disabled = true; });
  resultsBox.classList.remove("hidden");
  resultsBox.scrollIntoView({ behavior: "smooth" });
  document.getElementById("adv-attack-name").textContent = "Running simulation…";
  const badge = document.getElementById("adv-final-badge");
  badge.textContent = "Running…"; badge.className = "px-3 py-1 rounded-full text-xs font-bold badge-uncertain";
  ["adv-l1","adv-l2","adv-l3","adv-l4","adv-l5"].forEach(id => {
    const el=document.getElementById(id); if(el){ el.textContent="…"; el.className="font-bold text-slate-400 mt-1"; }
  });
  document.getElementById("adv-explanation").textContent = "Running generated scenario through the detection engine…";
  try {
    const res = await apiFetch("/api/v1/adversarial/simulate", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ attack_type: attackType })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.error || !data.final_verdict) {
      throw new Error(data.detail || data.error || `HTTP ${res.status}`);
    }
    document.getElementById("adv-attack-name").textContent = data.attack_name || attackType;
    const outcome = adversarialOutcome(attackType, data);
    badge.textContent = outcome.detected ? `✓ ${outcome.label}` : `⚠ ${outcome.label}`;
    badge.className = `px-3 py-1 rounded-full text-xs font-bold ${outcome.detected ? getBadgeClass(data.final_verdict) : "badge-uncertain"}`;
    const setLayer = (id, value, triggered) => {
      const el=document.getElementById(id); if(!el) return;
      el.textContent = value || "—";
      el.className = triggered ? "font-bold text-rose-400 mt-1" : "font-bold text-slate-400 mt-1";
    };
    const layers = adversarialLayers(data);
    setLayer("adv-l1", data.l1_result, layers.includes("L1"));
    setLayer("adv-l2", data.l2_result, layers.includes("L2"));
    setLayer("adv-l3", data.l3_result, layers.includes("L3"));
    setLayer("adv-l4", data.l4_result, layers.includes("L4"));
    setLayer("adv-l5", data.l5_result, layers.includes("L5"));
    document.getElementById("adv-explanation").textContent = data.explanation || "No explanation returned.";
  } catch (err) {
    document.getElementById("adv-attack-name").textContent = "Simulation failed";
    badge.textContent = "ERROR"; badge.className = "px-3 py-1 rounded-full text-xs font-bold badge-bot";
    ["adv-l1","adv-l2","adv-l3","adv-l4","adv-l5"].forEach(id => {
      const el=document.getElementById(id); if(el){ el.textContent="—"; el.className="font-bold text-slate-400 mt-1"; }
    });
    document.getElementById("adv-explanation").textContent = `Simulation failed: ${err.message || err}`;
  } finally {
    adversarialRunning = false;
    buttons.forEach(b => { b.disabled = false; });
  }
}

function getBadgeClass(label) {
  if (label === "HUMAN") return "badge-human";
  if (label === "TRADITIONAL_AUTOMATION" || label === "BOT") return "badge-bot";
  if (label === "AGENTIC_AI" || label === "AI_AGENT") return "badge-agent";
  return "badge-uncertain";
}

function escapeHTML(str) {
  return str.replace(/[&<>'"]/g, tag => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;'
  }[tag] || tag));
}

function updateWsStatusUI(statusMsg) {
  lastWsMessageAt=Date.now();
  setLiveState(statusMsg?.status==="healthy"?"LIVE":statusMsg?.status==="degraded"?"DELAYED":"DISCONNECTED");
  const wsEl = document.getElementById("sidebar-ws-status");
  const engDot = document.getElementById("sidebar-engine-dot");
  const engLabel = document.getElementById("sidebar-engine-label");
  const engWrap = document.getElementById("sidebar-engine-status");
  if (!statusMsg) return;

  const cond = statusMsg.status || "healthy";
  const backend = statusMsg.realtime_backend || statusMsg.backend || "database";
  const backendLabel = backend === "redis" ? "Redis Pub/Sub" : "DB Fallback";

  if (wsEl) {
    if (cond === "healthy") {
      wsEl.textContent = `Live (${backendLabel})`;
      wsEl.className = "text-emerald-400 font-semibold";
    } else if (cond === "degraded") {
      wsEl.textContent = `Stream degraded via ${backendLabel} (see Health)`;
      wsEl.className = "text-amber-400 font-semibold";
    } else {
      wsEl.textContent = "Reconnecting…";
      wsEl.className = "text-rose-400 font-semibold";
    }
  }
  if (engDot && engLabel && engWrap) {
    if (cond === "unavailable") {
      engDot.className = "w-2 h-2 rounded-full bg-rose-400";
      engWrap.className = "flex items-center gap-1.5 text-rose-400 font-medium";
      engLabel.textContent = "Stream Offline";
    } else if (cond === "degraded") {
      engDot.className = "w-2 h-2 rounded-full bg-amber-400 animate-pulse";
      engWrap.className = "flex items-center gap-1.5 text-amber-400 font-medium";
      engLabel.textContent = "Degraded (see Health)";
    } else {
      engDot.className = "w-2 h-2 rounded-full bg-emerald-400 animate-pulse";
      engWrap.className = "flex items-center gap-1.5 text-emerald-400 font-medium";
      engLabel.textContent = "Engine Active";
    }
  }
}

function reconnectWebSocketForSiteChange() {
  if (wsReconnectTimer) {
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
  }
  if (liveWebSocket) {
    try {
      const prev = liveWebSocket;
      liveWebSocket = null;
      prev.onopen = null;
      prev.onmessage = null;
      prev.onclose = null;
      prev.onerror = null;
      prev.close();
    } catch (_) {}
  }
  wsReconnectAttempt = 0;
  lastWsCursor = 0;
  lastWsEventTs = 0;
  initWebSocket();
}

function _applyHealthBadge(el, level, prefix = "") {
  if (!el) return;
  const norm = String(level || "unknown").toLowerCase();
  const styles = {
    healthy: { label: "Healthy", cls: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30" },
    warning: { label: "Warning", cls: "bg-amber-500/15 text-amber-400 border-amber-500/30" },
    critical: { label: "Critical", cls: "bg-rose-500/15 text-rose-400 border-rose-500/30" },
    unknown: { label: "Unknown", cls: "bg-slate-700/40 text-slate-300 border-slate-600/40" },
  };
  const cfg = styles[norm] || styles.unknown;
  el.textContent = prefix ? `${prefix}${cfg.label}` : cfg.label;
  el.className = `px-2 py-0.5 rounded-full text-[10px] font-mono font-semibold border ${cfg.cls}`;
}

async function acknowledgeOperationalAlert(alertId) {
  if (!alertId || !hasPerm("system.health.write")) return;
  try {
    const res = await apiFetch(`/api/v1/observability/alerts/${encodeURIComponent(alertId)}/acknowledge`, { method: "POST" });
    if (res.ok) await fetchSystemHealth();
    else {
      const notice = document.getElementById("health-stale-notice");
      if (notice) { notice.textContent = `Could not acknowledge alert (HTTP ${res.status}).`; notice.classList.remove("hidden"); }
    }
  } catch (_) {
    const notice = document.getElementById("health-stale-notice");
    if (notice) { notice.textContent = "Could not acknowledge alert — check connection."; notice.classList.remove("hidden"); }
  }
}

async function fetchSystemHealth() {
  const staleNotice = document.getElementById("health-stale-notice");
  try {
    const res = await apiFetch("/api/v1/observability/summary");
    if (!res.ok) {
      if (staleNotice) { staleNotice.textContent = `Health unavailable (HTTP ${res.status}) — showing last loaded values, which may be stale.`; staleNotice.classList.remove("hidden"); }
      const badge = document.getElementById("health-overall-badge");
      if (badge && badge.textContent === "Checking…") badge.textContent = "Unknown";
      return;
    }
    const d = await res.json();
    if (staleNotice) staleNotice.classList.add("hidden");
    const scopeNotice = document.getElementById("health-scope-notice");
    if (scopeNotice) {
      scopeNotice.textContent = d.scope_notice || "";
      scopeNotice.classList.toggle("hidden", !d.scope_notice);
    }
    const globalAvailable = d.global_metrics_available !== false;
    const comps = d.components || {};
    const indicators = d.health_indicators || {};
    const dbInfo = comps.database || {};
    const rInfo = comps.redis || {};
    const rtInfo = comps.realtime || {};
    const whInfo = comps.webhooks || {};
    const mlInfo = comps.ml_engine || {};
    const httpInfo = d.http || {};
    const detInfo = d.detection || {};
    const repInfo = d.replay_cache || {};

    const overallBadge = document.getElementById("health-overall-badge");
    const cond = d.condition || "unknown";
    if (overallBadge) {
      if (cond === "healthy") {
        overallBadge.textContent = "Healthy";
        overallBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30";
      } else if (cond === "degraded") {
        overallBadge.textContent = "Warning (Degraded)";
        overallBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-amber-500/15 text-amber-400 border border-amber-500/30";
      } else if (cond === "unavailable") {
        overallBadge.textContent = "Critical";
        overallBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-rose-500/15 text-rose-400 border border-rose-500/30";
      } else {
        overallBadge.textContent = "Unknown";
        overallBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-slate-700/40 text-slate-300 border border-slate-600/40";
      }
    }

    _applyHealthBadge(document.getElementById("health-badge-api"), indicators.api || "unknown");
    _applyHealthBadge(document.getElementById("health-badge-database"), indicators.database || "unknown");
    _applyHealthBadge(document.getElementById("health-badge-redis"), indicators.redis || "unknown");
    _applyHealthBadge(document.getElementById("health-badge-workers"), indicators.workers || "unknown");
    _applyHealthBadge(document.getElementById("health-badge-spool"), indicators.spool || "unknown", "Spool: ");

    const wCount = globalAvailable ? Number(d.workers_active ?? 0) : null;
    const wStale = globalAvailable ? Number(d.workers_stale ?? 0) : null;
    const wFailures = globalAvailable ? Number(d.worker_processing_failures_total ?? 0) : null;
    const workersTitle = document.getElementById("health-workers-title");
    if (workersTitle) workersTitle.textContent = wCount == null ? "Workers unavailable (scoped view)" : `${wCount} Active Worker${wCount === 1 ? "" : "s"}`;
    const apiStatus = document.getElementById("health-api-status");
    const apiLevel = String(indicators.api || "unknown").toLowerCase();
    if (apiStatus) {
      const apiDot = apiLevel === "critical" ? "bg-rose-400" : (apiLevel === "warning" ? "bg-amber-400" : (apiLevel === "healthy" ? "bg-emerald-400" : "bg-slate-400"));
      const apiTxtCls = apiLevel === "critical" ? "text-rose-400" : (apiLevel === "warning" ? "text-amber-400" : (apiLevel === "healthy" ? "text-emerald-400" : "text-slate-400"));
      const apiLabel = apiLevel === "critical" ? "Critical" : (apiLevel === "warning" ? "Warning" : (apiLevel === "healthy" ? "Healthy (FastAPI)" : "Unknown"));
      apiStatus.innerHTML = `<span class="w-2 h-2 rounded-full ${apiDot}"></span>${apiLabel}`;
      apiStatus.className = `text-[11px] font-mono flex items-center gap-1.5 ${apiTxtCls}`;
    }

    const dbTitle = document.getElementById("health-db-status");
    const dbMeta = document.getElementById("health-db-meta");
    if (dbTitle) dbTitle.textContent = dbInfo.backend || "Unknown";
    if (dbMeta) {
      const dbOk = dbInfo.status === "healthy";
      dbMeta.innerHTML = `<span class="w-2 h-2 rounded-full ${dbOk ? "bg-emerald-400" : "bg-rose-400"}"></span>${dbOk ? `Healthy${dbInfo.latency_ms == null ? "" : ` · ${dbInfo.latency_ms}ms`}${dbInfo.schema_version ? ` · ${escapeHTML(String(dbInfo.schema_version))}` : ""}` : "Critical · Unavailable"}`;
      dbMeta.className = `text-[11px] font-mono flex items-center gap-1.5 ${dbOk ? "text-emerald-400" : "text-rose-400"}`;
    }

    const rTitle = document.getElementById("health-redis-status");
    const rMeta = document.getElementById("health-redis-meta");
    if (rTitle) {
      if (!rInfo.configured) {
        rTitle.textContent = "DB Shared Mode";
      } else {
        rTitle.textContent = rInfo.status === "healthy" ? "Redis Pub/Sub" : "Fallback Active";
      }
    }
    if (rMeta) {
      if (!rInfo.configured) {
        rMeta.innerHTML = `<span class="w-2 h-2 rounded-full bg-slate-400"></span>Unknown / Not Configured`;
        rMeta.className = "text-[11px] font-mono text-slate-400 flex items-center gap-1.5";
      } else if (rInfo.status === "healthy") {
        rMeta.innerHTML = `<span class="w-2 h-2 rounded-full bg-emerald-400"></span>Healthy${rInfo.latency_ms == null ? "" : ` · ${rInfo.latency_ms}ms`} · ${escapeHTML(String(rtInfo.pubsub_status || "connected"))}`;
        rMeta.className = "text-[11px] font-mono text-emerald-400 flex items-center gap-1.5";
      } else {
        rMeta.innerHTML = `<span class="w-2 h-2 rounded-full bg-amber-400"></span>Warning · DB Fallback`;
        rMeta.className = "text-[11px] font-mono text-amber-400 flex items-center gap-1.5";
      }
    }

    const mlTitle = document.getElementById("health-ml-status");
    const mlMeta = document.getElementById("health-ml-meta");
    if (mlTitle) mlTitle.textContent = mlInfo.model_name ? `${mlInfo.model_name} ${mlInfo.model_version || ""}`.trim() : "Model unavailable (scoped view)";
    if (mlMeta) {
      const mlOk = mlInfo.status === "healthy" && Boolean(mlInfo.model_trained);
      mlMeta.innerHTML = `<span class="w-2 h-2 rounded-full ${mlOk ? "bg-emerald-400" : "bg-amber-400"}"></span>${mlOk ? "Healthy · Loaded (synthetic calibration only)" : escapeHTML(String(mlInfo.ml_init_error || mlInfo.init_status || "Fallback"))}`;
      mlMeta.className = `text-[11px] font-mono flex items-center gap-1.5 ${mlOk ? "text-emerald-400" : "text-amber-400"}`;
    }

    const widEl = document.getElementById("health-worker-id-label");
    if (widEl) widEl.textContent = `Worker: ${d.worker_id || "—"}`;

    const latEl = document.getElementById("health-metric-latency");
    if (latEl) latEl.textContent = globalAvailable ? `${httpInfo.p50_latency_ms ?? "—"}ms / ${httpInfo.p95_latency_ms ?? "—"}ms / ${httpInfo.avg_latency_ms ?? "—"}ms` : "Unavailable (scoped view)";

    const errEl = document.getElementById("health-metric-error-rate");
    if (errEl) {
      const rate = Number(httpInfo.recent_5xx_rate_pct ?? httpInfo.error_rate_pct ?? 0);
      errEl.textContent = globalAvailable ? `${httpInfo.requests_total ?? "—"} req · ${httpInfo.errors_total ?? "—"} errors total · ${httpInfo.recent_5xx_errors ?? "—"} recent 5xx (${rate.toFixed(2)}%)` : "Unavailable (scoped view)";
      errEl.className = `font-semibold ${rate >= 15 ? "text-rose-400" : (rate >= 5 ? "text-amber-400" : "text-emerald-400")}`;
    }

    const detEl = document.getElementById("health-metric-detection");
    if (detEl) detEl.textContent = globalAvailable ? `${detInfo.avg_latency_ms ?? "—"}ms avg · ${detInfo.total_classified ?? "—"} verdicts since worker start (seeded sessions excluded)` : "Unavailable (scoped view)";

    const repEl = document.getElementById("health-metric-replay");
    if (repEl) repEl.textContent = globalAvailable ? `${repInfo.count ?? "—"}/${repInfo.capacity ?? "—"} (${repInfo.backend || "unknown"})` : "Unavailable (scoped view)";

    const wsMetEl = document.getElementById("health-metric-ws");
    if (wsMetEl) wsMetEl.textContent = globalAvailable ? `${rtInfo.cluster_connections ?? "—"} active · ${rtInfo.events_published ?? "—"} pub · ${rtInfo.events_deduped ?? "—"} dedup` : "Unavailable (scoped view)";

    const wsQueueEl = document.getElementById("health-metric-ws-queue");
    if (wsQueueEl) {
      const qDepth = Number(rtInfo.queue_depth ?? 0);
      const recEvents = Number(rtInfo.recovery_events_total ?? rtInfo.catchup_sent ?? 0);
      const failCnt = Number(rtInfo.delivery_failures_total ?? 0);
      wsQueueEl.textContent = globalAvailable ? `${qDepth} pending · ${recEvents} recovered · ${failCnt} fail` : "Unavailable (scoped view)";
      wsQueueEl.className = `font-semibold ${failCnt > 0 || qDepth > 100 ? "text-amber-400" : "text-slate-200"}`;
    }

    const wsLagEl = document.getElementById("health-metric-ws-lag");
    if (wsLagEl) {
      const lagSec = Number(rtInfo.delivery_lag_seconds ?? 0);
      const pAcks = Number(rtInfo.pending_acks ?? 0);
      const ackDelay = Number(rtInfo.ack_processing_delay_seconds ?? 0);
      wsLagEl.textContent = globalAvailable ? `${lagSec.toFixed(2)}s lag · ${pAcks} pending ACKs · ${ackDelay.toFixed(2)}s ack` : "Unavailable (scoped view)";
      wsLagEl.className = `font-semibold ${lagSec >= 15 ? "text-rose-400" : (lagSec >= 5 ? "text-amber-400" : "text-slate-200")}`;
    }

    const spoolEl = document.getElementById("health-metric-spool");
    if (spoolEl) {
      const sDepth = Number(rtInfo.spooled_queue_depth ?? 0);
      const sCap = Number(rtInfo.spool_capacity ?? 2048);
      const sPct = Number(rtInfo.spool_utilization_pct ?? 0);
      const sDrop = Number(rtInfo.spool_dropped ?? 0);
      const sWriteOk = rtInfo.spool_write_healthy !== false;
      const sPersist = Boolean(rtInfo.spool_persistent_configured);
      const sPersistReq = Boolean(rtInfo.spool_persistent_required);
      const sModeLabel = !sWriteOk ? "write-error" : (sPersist ? "persistent" : "ephemeral");
      spoolEl.textContent = globalAvailable ? `${sPct.toFixed(1)}% (${sDepth}/${sCap}) · ${sModeLabel} · dropped: ${sDrop}` : `Write health: ${sWriteOk ? "ok" : "error"} · detailed spool metrics unavailable (scoped view)`;
      spoolEl.className = `font-semibold ${!sWriteOk || sDrop > 0 || sPct >= 90 ? "text-rose-400" : ((sPct >= 70 || (sPersistReq && !sPersist)) ? "text-amber-400" : "text-slate-200")}`;
    }

    const wDetEl = document.getElementById("health-metric-workers-detail");
    if (wDetEl) {
      const wRestarts = Number(d.worker_restarts_total ?? 0);
      wDetEl.textContent = globalAvailable ? `${wCount} active · ${wStale} stale · ${wFailures} failures · ${wRestarts} restarts` : "Unavailable (scoped view)";
      wDetEl.className = `font-semibold ${wStale > 0 ? "text-rose-400" : (wFailures > 0 ? "text-amber-400" : "text-emerald-400")}`;
    }

    const whMetEl = document.getElementById("health-metric-webhooks");
    if (whMetEl) {
      const q = whInfo.queue || {};
      whMetEl.textContent = `${q.pending ?? 0} / ${q.retrying ?? 0} / ${q.delivered ?? 0} / ${q.failed ?? 0} (retries: ${whInfo.retries_total ?? 0})`;
    }

    const alertSummary = d.alerts_summary || {};
    const activeAlertsCount = Number(alertSummary.active_total ?? 0);
    const alertsBadge = document.getElementById("health-alerts-badge");
    if (alertsBadge) {
      const critCount = Number((alertSummary.active_by_severity || {}).critical ?? 0);
      alertsBadge.textContent = `${activeAlertsCount} Active`;
      if (critCount > 0) {
        alertsBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-rose-500/15 text-rose-400 border border-rose-500/30";
      } else if (activeAlertsCount > 0) {
        alertsBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-amber-500/15 text-amber-400 border border-amber-500/30";
      } else {
        alertsBadge.className = "px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30";
      }
    }

    const alertsListEl = document.getElementById("health-alerts-list");
    if (alertsListEl) {
      const items = Array.isArray(d.recent_alerts) ? d.recent_alerts : [];
      if (items.length === 0) {
        alertsListEl.innerHTML = activeAlertsCount > 0
          ? `<div class="text-amber-300 font-mono py-2">${activeAlertsCount} active alert(s) are counted, but none are visible in this scoped list.</div>`
          : `<div class="text-slate-400 font-mono py-2">No operational alerts recorded in this view.</div>`;
      } else {
        alertsListEl.innerHTML = items.slice(0, 15).map((al) => {
          const sev = String(al.severity || "warning").toLowerCase();
          const st = String(al.status || "active").toLowerCase();
          const sevCls = sev === "critical"
            ? "bg-rose-500/15 text-rose-400 border-rose-500/30"
            : (sev === "warning" ? "bg-amber-500/15 text-amber-400 border-amber-500/30" : "bg-sky-500/15 text-sky-400 border-sky-500/30");
          const ackBtn = st === "active" && hasPerm("system.health.write")
            ? `<button type="button" data-action="acknowledgeOperationalAlert" data-args="${escapeHTML(JSON.stringify([String(al.id || "")]))}" class="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-600/60 text-[10px] font-mono text-slate-200">Acknowledge</button>`
            : `<span class="text-[10px] font-mono text-slate-500">${escapeHTML(st)}</span>`;
          return `
            <div class="flex items-start justify-between gap-3 p-3 rounded-lg bg-[#111a2b] border border-slate-700/50">
              <div class="space-y-1 min-w-0">
                <div class="flex items-center flex-wrap gap-2">
                  <span class="px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${sevCls}">${escapeHTML(sev.toUpperCase())}</span>
                  <span class="text-[11px] font-mono text-slate-300">${escapeHTML(String(al.component || "system"))} · ${escapeHTML(String(al.event_type || "alert"))}</span>
                  <span class="text-[10px] font-mono text-slate-500">x${Number(al.occurrence_count ?? 1)}</span>
                  <span class="text-[10px] font-mono text-slate-500">${escapeHTML(String(al.last_seen_at || ""))}</span>
                </div>
                <div class="text-xs text-slate-200 break-words">${escapeHTML(String(al.message || ""))}</div>
              </div>
              <div class="shrink-0">${ackBtn}</div>
            </div>
          `;
        }).join("");
      }
    }
  } catch (_) {
    if (staleNotice) { staleNotice.textContent = "Health unavailable — showing last loaded values, which may be stale."; staleNotice.classList.remove("hidden"); }
  }
}

function initWebSocket() {
  if (isLoggingOut) return;
  if (wsReconnectTimer) {
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
  }
  try {
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    const siteParam = encodeURIComponent(selectedSite || "ALL");
    const clientParam = `&client_id=${encodeURIComponent(wsClientId)}`;
    let sinceParam = "";
    if (wsReconnectAttempt > 0) {
      if (lastWsCursor > 0) {
        sinceParam = `&since_id=${encodeURIComponent(String(lastWsCursor))}`;
      } else if (lastWsEventTs > 0) {
        const safeSinceTs = Math.max(0, lastWsEventTs - 1.0);
        sinceParam = `&since_ts=${encodeURIComponent(String(safeSinceTs))}`;
      }
    }
    const ws = new WebSocket(`${proto}${location.host}/ws/sessions?site_id=${siteParam}${clientParam}${sinceParam}`);
    liveWebSocket = ws;

    ws.onopen = function () {
      lastWsMessageAt=Date.now(); setLiveState("LIVE");
      setTimeout(() => { if (liveWebSocket === ws && ws.readyState === WebSocket.OPEN) wsReconnectAttempt = 0; }, 5000);
    };

    ws.onmessage = function (event) {
      try {
        lastWsMessageAt=Date.now(); const msg = JSON.parse(event.data);
        if (!msg) return;
        if (msg.type === "ws_status") {
          updateWsStatusUI(msg);
          return;
        }
        if (msg.type === "pong") {
          return;
        }
        if (msg.type === "ack_ok") {
          if (typeof msg.cursor === "number" && msg.cursor > lastWsCursor) {
            lastWsCursor = msg.cursor;
          }
          return;
        }
        if (!msg.session_id) return;
        if (selectedSite && selectedSite !== "ALL" && msg.site_id && msg.site_id !== selectedSite) return;
        if (liveFeedPaused) return;

        const isDurableEvent = msg.durable !== false && typeof msg.cursor === "number";
        if (msg.event_id) {
          if (isDurableEvent && ws.readyState === WebSocket.OPEN) {
            try {
              ws.send(JSON.stringify({
                type: "ack",
                event_id: msg.event_id,
                cursor: Number(msg.cursor || lastWsCursor || 0),
              }));
            } catch (_) {}
          }
          if (seenWsEventIds.has(msg.event_id)) return; // ACKed above; dedupe render only
          seenWsEventIds.add(msg.event_id);
          if (seenWsEventIds.size > 500) {
            const firstKey = seenWsEventIds.values().next().value;
            seenWsEventIds.delete(firstKey);
          }
        }
        if (typeof msg.timestamp === "number" && msg.timestamp > lastWsEventTs) {
          lastWsEventTs = msg.timestamp;
        }

        // Prepend or update live session in allSessions without full-page refresh
        const idx = allSessions.findIndex((s) => s.session_id === msg.session_id);
        const prev = idx >= 0 ? allSessions[idx] : {};
        const entry = Object.assign({}, prev, {
          session_id: msg.session_id,
          site_id: msg.site_id || prev.site_id || selectedSite,
          task: prev.task || "",
          predicted_label: msg.predicted_label,
          risk_score: msg.risk_score,
          confidence: msg.confidence,
          duration_ms: prev.duration_ms || 0,
          data_source: msg.data_source || prev.data_source || "",
          is_synthetic: msg.is_synthetic ?? prev.is_synthetic ?? false,
          label_trust: msg.label_trust || prev.label_trust || "UNVERIFIED",
          label_provenance: msg.label_provenance || prev.label_provenance || null,
          ground_truth_label: msg.ground_truth_label ?? prev.ground_truth_label ?? null,
          created_at: prev.created_at || msg.created_at || null,
          action: msg.action || prev.action || "ALLOW",
        });
        if (idx >= 0) {
          allSessions[idx] = Object.assign({}, allSessions[idx], entry);
        } else {
          allSessions.unshift(entry);
          if (allSessions.length > 200) allSessions.pop();
        }
        renderTopologyAndQueue(allSessions,true);
        if (typeof applySessionFilters === "function") {
          applySessionFilters();
        }
      } catch (_) {}
    };

    ws.onclose = function (ev) {
      if (liveWebSocket !== ws) return;
      liveWebSocket = null;
      if (ev && (ev.code === 4401 || ev.code === 4403)) {
        updateWsStatusUI({ status: "unavailable", realtime_backend: "unauthorized" });
        return;
      }
      if (!isLoggingOut) {
        updateWsStatusUI({ status: "unavailable", realtime_backend: "reconnecting" });
        const delay = Math.min(15000, 1000 * Math.pow(2, wsReconnectAttempt));
        wsReconnectAttempt += 1;
        wsReconnectTimer = setTimeout(initWebSocket, delay);
      }
    };
  } catch (_) {}
}

async function loadExplorerFeedbackState(sessionId, predictedLabel) {
  const promptEl = document.getElementById("explorer-fb-prompt");
  const pickerEl = document.getElementById("explorer-fb-picker");
  const statusEl = document.getElementById("explorer-fb-status");
  const editBtn = document.getElementById("explorer-fb-edit");
  const errorEl = document.getElementById("explorer-fb-error");
  if (!promptEl || !pickerEl || !statusEl) return;
  if (errorEl) errorEl.classList.add("hidden");
  if (editBtn) editBtn.classList.add("hidden");
  const synthetic = isDemoSession(selectedSession?.session);
  promptEl.classList.toggle("hidden", synthetic || !hasPerm("sessions.feedback"));
  pickerEl.classList.add("hidden");
  statusEl.classList.add("hidden");
  if (synthetic) {
    statusEl.textContent = "Synthetic generator label fixed";
    statusEl.className = "text-[10px] font-bold text-violet-300 px-2";
    statusEl.classList.remove("hidden");
    return;
  }
  try {
    const res = await apiFetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/feedback`);
    if (!res.ok) return;
    const data = await res.json();
    if (selectedSession?.session?.session_id !== sessionId) return;
    const trustTag = data.label_trust ? ` [${data.label_trust}]` : "";
    if (data.feedback && data.label_trust === "DISPUTED") {
      promptEl.classList.add("hidden"); pickerEl.classList.add("hidden");
      statusEl.textContent = `⚠ Label DISPUTED (${data.label_provenance || "conflict"})`;
      statusEl.className = "text-[10px] font-bold text-rose-400 px-2";
      statusEl.classList.remove("hidden");
      if (editBtn && hasPerm("sessions.feedback")) { editBtn.textContent = "Resolve"; editBtn.classList.remove("hidden"); }
    } else if (data.verified && data.feedback) {
      promptEl.classList.add("hidden"); pickerEl.classList.add("hidden");
      statusEl.textContent = data.feedback.is_correct
        ? `✓ Confirmed as ${data.feedback.analyst_label}${trustTag}`
        : `✓ Corrected to ${data.feedback.analyst_label}${trustTag}`;
      statusEl.className = data.feedback.is_correct ? "text-[10px] font-bold text-emerald-300 px-2" : "text-[10px] font-bold text-blue-300 px-2";
      statusEl.classList.remove("hidden");
      if (editBtn && hasPerm("sessions.feedback")) { editBtn.textContent = "Edit"; editBtn.classList.remove("hidden"); }
    }
  } catch (_) {}
}

function openExplorerCorrectionPicker(includeAll = false) {
  if (isDemoSession(selectedSession?.session)) return;
  const promptEl = document.getElementById("explorer-fb-prompt");
  const pickerEl = document.getElementById("explorer-fb-picker");
  const statusEl = document.getElementById("explorer-fb-status");
  const editBtn = document.getElementById("explorer-fb-edit");
  const pred = selectedSession?.session?.predicted_label || "";
  if (promptEl) promptEl.classList.add("hidden");
  if (statusEl) statusEl.classList.add("hidden");
  if (editBtn) editBtn.classList.add("hidden");
  if (pickerEl) {
    pickerEl.classList.remove("hidden");
    pickerEl.querySelectorAll("[data-fb-cls]").forEach(btn => {
      btn.style.display = (!includeAll && btn.getAttribute("data-fb-cls") === pred) ? "none" : "inline-block";
      btn.disabled = false;
    });
  }
}

function confirmExplorerVerdict() {
  if (!selectedSession?.session || isDemoSession(selectedSession.session)) return;
  if (selectedSession.session.predicted_label === "UNCERTAIN") return;
  submitExplorerFeedback(selectedSession.session.predicted_label, true);
}

async function submitExplorerFeedback(analystLabel, isCorrect) {
  const sessionId = selectedSession?.session?.session_id;
  if (!sessionId || isDemoSession(selectedSession.session)) return;
  const buttons = [...document.querySelectorAll("#explorer-feedback-bar button")];
  const errorEl = document.getElementById("explorer-fb-error");
  buttons.forEach(b => { b.disabled = true; });
  if (errorEl) errorEl.classList.add("hidden");
  try {
    const res = await apiFetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/feedback`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ analyst_label: analystLabel, is_correct: analystLabel === selectedSession.session.predicted_label, notes: "Dashboard Session Explorer verification" }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    await loadExplorerFeedbackState(sessionId, analystLabel);
    fetchFeedbackStats(); fetchSessions(); fetchOverviewStats();
  } catch (err) {
    if (errorEl) { errorEl.textContent = `Feedback failed (${err.message || err}) — retry`; errorEl.classList.remove("hidden"); }
    buttons.forEach(b => { b.disabled = false; });
  }
}

function setDetectionSettingValues(cfg) {
  const pairs = [
    ["setting-straightness-range", "setting-straightness-num", cfg.straightness_threshold],
    ["setting-dtw-range", "setting-dtw-num", cfg.replay_similarity_threshold],
    ["setting-keycv-range", "setting-keycv-num", cfg.key_cv_threshold],
  ];
  pairs.forEach(([rangeId, numId, value]) => {
    if (value == null) return;
    const range = document.getElementById(rangeId); const num = document.getElementById(numId);
    if (range) range.value = value; if (num) num.value = value;
  });
}
async function loadDetectionSettings() {
  const status = document.getElementById("settings-status");
  try {
    const res = await apiFetch("/api/v1/model/config");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    setDetectionSettingValues(await res.json());
    document.getElementById("settings-unsaved-badge")?.classList.add("hidden");
    if (status) { status.textContent = "Loaded live threshold configuration."; status.classList.remove("hidden"); }
  } catch (err) {
    if (status) { status.textContent = `Could not load live thresholds (${err.message || err}); shown values may be defaults.`; status.classList.remove("hidden"); }
  }
}
async function saveDetectionThresholds() {
  const btn = document.getElementById("btn-save-thresholds");
  const status = document.getElementById("settings-status");
  const payload = {
    straightness_threshold: Number(document.getElementById("setting-straightness-num")?.value),
    replay_similarity_threshold: Number(document.getElementById("setting-dtw-num")?.value),
    key_cv_threshold: Number(document.getElementById("setting-keycv-num")?.value),
  };
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch("/api/v1/model/config", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    setDetectionSettingValues(data);
    document.getElementById("settings-unsaved-badge")?.classList.add("hidden");
    if (status) { status.textContent = "Thresholds saved and live. Classifiers were not retrained."; status.classList.remove("hidden"); }
    if (hasPerm("audit.read")) fetchAuditLogs();
  } catch (err) {
    if (status) { status.textContent = `Could not save thresholds: ${err.message || err}`; status.classList.remove("hidden"); }
  } finally { if (btn) btn.disabled = false; }
}

async function triggerModelRetrain() {
  const btn = document.getElementById("btn-retrain-model");
  const statusEl = document.getElementById("retrain-status");
  if (btn) btn.disabled = true;
  if (statusEl) {
    statusEl.textContent = "Retraining & validating against regression gate...";
    statusEl.classList.remove("hidden");
  }
  try {
    const res = await apiFetch("/api/v1/model/retrain", { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    if (hasPerm("audit.read")) fetchAuditLogs();
    if (statusEl) {
      const f1Info = typeof data.candidate_f1 === "number" ? ` (Candidate F1: ${data.candidate_f1.toFixed(4)})` : "";
      statusEl.textContent = data.promoted
        ? `✓ Model promoted & hot-reloaded${f1Info}`
        : `⚠ Kept existing model — failed regression gate${f1Info}`;
    }
  } catch (err) {
    if (statusEl) statusEl.textContent = `Retrain failed: ${err}`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ─── Multi-User RBAC, Team Management, Profile & Account Security ────────────

function roleBadgeClass(role) {
  switch (role) {
    case "super_admin":
      return "bg-purple-500/15 text-purple-300 border-purple-500/30";
    case "admin":
      return "bg-indigo-500/15 text-indigo-300 border-indigo-500/30";
    case "analyst":
      return "bg-blue-500/15 text-blue-300 border-blue-500/30";
    default:
      return "bg-slate-700/40 text-slate-300 border-slate-600/50";
  }
}

function userStatusPill(status) {
  const clean = String(status || "active").toLowerCase();
  const cls =
    clean === "active"
      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
      : clean === "suspended"
      ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
      : clean === "deactivated"
      ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
      : "bg-slate-700/40 text-slate-300 border-slate-600/50";
  return `<span class="px-2.5 py-0.5 rounded-full text-[10px] font-bold border ${cls}">${escapeHTML(clean.charAt(0).toUpperCase() + clean.slice(1))}</span>`;
}

function initialsForUser(u) {
  const src = String(u?.full_name || u?.email || u?.username || "U").trim();
  const parts = src.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return src.substring(0, 2).toUpperCase();
}

function formatShortTimestamp(iso) {
  if (!iso) return "Never";
  return String(iso).replace("T", " ").substring(0, 19);
}

function renderSiteChecklist(containerId, selectedSiteIds = [], disabled = false) {
  const container = document.getElementById(containerId);
  if (!container) return;
  const selectedSet = new Set(selectedSiteIds || []);
  const sitePool = registeredSites.length > 0
    ? registeredSites
    : (currentUserPrincipal?.allowed_site_ids || []).map((sid) => ({ site_id: sid, name: sid }));

  if (!sitePool.length) {
    container.innerHTML = '<div class="col-span-2 text-[11px] text-slate-500">No websites registered yet.</div>';
    return;
  }

  container.innerHTML = sitePool
    .map((s) => {
      const checked = selectedSet.has(s.site_id) ? "checked" : "";
      const disAttr = disabled ? "disabled" : "";
      return `
        <label class="flex items-center gap-2 px-2.5 py-1.5 rounded bg-[#111a2b] border border-slate-800 text-[11px] text-slate-200 cursor-pointer">
          <input type="checkbox" value="${escapeHTML(String(s.site_id))}" ${checked} ${disAttr} class="site-scope-checkbox rounded border-slate-600">
          <span class="truncate">${escapeHTML(String(s.name || s.site_id))}</span>
        </label>
      `;
    })
    .join("");
}

function collectCheckedSites(containerId) {
  const container = document.getElementById(containerId);
  if (!container) return [];
  return Array.from(container.querySelectorAll(".site-scope-checkbox:checked")).map((cb) => cb.value);
}

async function loadTeamData() {
  if (!hasAnyPerm("users.read", "users.invite", "users.manage", "roles.manage")) return;
  try {
    const requests = [apiFetch("/api/v1/users"), apiFetch("/api/v1/users/invitations")];
    if (hasAnyPerm("users.read", "users.invite", "users.manage", "roles.manage")) {
      requests.push(apiFetch("/api/v1/roles"));
    }
    const [usersRes, invRes, rolesRes] = await Promise.all(requests);
    if (usersRes && usersRes.ok) {
      teamUsersCache = await usersRes.json();
      renderTeamUsersTable();
    }
    if (invRes && invRes.ok) {
      teamInvitationsCache = await invRes.json();
      renderTeamInvitationsTable();
    }
    if (rolesRes && rolesRes.ok) {
      teamRolesData = await rolesRes.json();
    }
  } catch (err) {
    console.warn("Failed to load team data:", err);
  }
}

function renderTeamUsersTable() {
  const tbody = document.getElementById("team-users-tbody");
  const countPill = document.getElementById("team-member-count-pill");
  if (!tbody) return;

  const search = (document.getElementById("team-search-input")?.value || "").trim().toLowerCase();
  const roleFilter = document.getElementById("team-role-filter")?.value || "ALL";
  const statusFilter = document.getElementById("team-status-filter")?.value || "ALL";

  const filtered = (teamUsersCache || []).filter((u) => {
    if (roleFilter !== "ALL" && u.role !== roleFilter) return false;
    if (statusFilter !== "ALL" && u.status !== statusFilter) return false;
    if (search) {
      const hay = `${u.full_name || ""} ${u.email || ""} ${u.username || ""}`.toLowerCase();
      if (!hay.includes(search)) return false;
    }
    return true;
  });

  if (countPill) {
    countPill.textContent = `${filtered.length} member${filtered.length === 1 ? "" : "s"}`;
  }

  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="py-8 text-center text-slate-500">No team members match your filters.</td></tr>';
    return;
  }

  const canManage = hasPerm("users.manage");
  const isSuper = currentUserPrincipal?.role === "super_admin";

  tbody.innerHTML = filtered
    .map((u) => {
      const scopeLabel = u.all_sites_access
        ? '<span class="px-2 py-0.5 rounded bg-blue-500/15 text-blue-300 border border-blue-500/30 font-mono text-[10px]">All Sites</span>'
        : `<span class="font-mono text-[11px] text-slate-300">${(u.site_ids || []).length} site${(u.site_ids || []).length === 1 ? "" : "s"}</span>`;
      const canModifyTarget =
        canManage &&
        u.id !== currentUserPrincipal?.user_id &&
        !u.is_system_owner &&
        (isSuper || Number(u.hierarchy_rank) < Number(currentUserPrincipal?.hierarchy_rank || 0));
      const canInspect = isSuper || u.id === currentUserPrincipal?.user_id;

      const ownerTag = u.is_system_owner
        ? '<span class="ml-1.5 px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 text-[9px] font-mono">OWNER</span>'
        : "";
      const mfaTag = u.mfa_enabled
        ? '<span class="ml-1 px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[9px] font-mono">MFA</span>'
        : "";
      const inviteCapTag =
        u.role === "admin" && u.can_invite_users
          ? '<span class="ml-1 px-1.5 py-0.5 rounded bg-indigo-500/10 text-indigo-300 border border-indigo-500/20 text-[9px] font-mono">+INVITE</span>'
          : "";

      return `
        <tr class="hover:bg-white/[0.03] transition">
          <td class="py-3 px-3.5">
            <div class="flex items-center gap-2.5">
              <div class="w-7 h-7 rounded-full bg-indigo-500/25 border border-indigo-500/40 flex items-center justify-center text-[10px] font-bold text-indigo-200 shrink-0">
                ${escapeHTML(initialsForUser(u))}
              </div>
              <div class="min-w-0">
                <div class="font-semibold text-white truncate">${escapeHTML(u.full_name || u.username || u.email)}${ownerTag}${mfaTag}</div>
              </div>
            </div>
          </td>
          <td class="py-3 px-3.5 font-mono text-[11px] text-slate-300">${escapeHTML(u.email)}</td>
          <td class="py-3 px-3.5 whitespace-nowrap">
            <span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${roleBadgeClass(u.role)}">${escapeHTML(u.role_display_name || u.role)}</span>${inviteCapTag}
          </td>
          <td class="py-3 px-3.5">${scopeLabel}</td>
          <td class="py-3 px-3.5">${userStatusPill(u.status)}</td>
          <td class="py-3 px-3.5 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHTML(formatShortTimestamp(u.last_login_at))}</td>
          <td class="py-3 px-3.5 text-right whitespace-nowrap space-x-1">
            ${canInspect ? `<button type="button" data-action="openUserDrawer" data-args="${escapeHTML(JSON.stringify([u.id]))}" class="px-2 py-1 rounded bg-[#111a2b] hover:bg-slate-800 border border-slate-700/60 text-[11px] text-slate-200 transition">Timeline</button>` : ""}
            ${canModifyTarget ? `<button type="button" data-action="openEditMemberModal" data-args="${escapeHTML(JSON.stringify([u.id]))}" class="px-2 py-1 rounded bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/30 text-[11px] text-indigo-300 font-semibold transition">Edit</button>` : ""}
            ${canModifyTarget && u.status === "active" ? `<button type="button" data-action="toggleUserStatus" data-args="${escapeHTML(JSON.stringify([u.id, 'deactivated']))}" class="px-2 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-[11px] text-rose-300 font-semibold transition">Deactivate</button>` : ""}
            ${canModifyTarget && u.status !== "active" ? `<button type="button" data-action="toggleUserStatus" data-args="${escapeHTML(JSON.stringify([u.id, 'active']))}" class="px-2 py-1 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-[11px] text-emerald-300 font-semibold transition">Activate</button>` : ""}
          </td>
        </tr>
      `;
    })
    .join("");
}

function renderTeamInvitationsTable() {
  const tbody = document.getElementById("team-invitations-tbody");
  if (!tbody) return;
  const rows = teamInvitationsCache || [];
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="py-6 text-center text-slate-500">No invitations sent yet. Use Invite Member when you are ready to add a teammate.</td></tr>';
    return;
  }

  const canRevoke = hasAnyPerm("users.manage", "users.invite");
  tbody.innerHTML = rows
    .map((inv) => {
      const scope = inv.all_sites_access
        ? "All Sites"
        : `${(inv.site_ids || []).length} site${(inv.site_ids || []).length === 1 ? "" : "s"}`;
      const st = String(inv.status || "pending").toLowerCase();
      const stCls =
        st === "pending"
          ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
          : st === "accepted"
          ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
          : "bg-slate-700/40 text-slate-300 border-slate-600/50";
      return `
        <tr class="hover:bg-white/[0.03] transition">
          <td class="py-2.5 px-3 font-mono text-[11px] text-white">${escapeHTML(inv.email)}</td>
          <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${roleBadgeClass(inv.role)}">${escapeHTML(inv.role)}</span></td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-300">${escapeHTML(scope)}</td>
          <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded-full text-[10px] font-bold border ${stCls}">${escapeHTML(st.toUpperCase())}</span></td>
          <td class="py-2.5 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHTML(formatShortTimestamp(inv.expires_at))}</td>
          <td class="py-2.5 px-3 text-right">
            ${st === "pending" && canRevoke ? `<button type="button" data-action="revokeInvitationById" data-args="${escapeHTML(JSON.stringify([inv.id]))}" class="px-2.5 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-[11px] text-rose-300 font-semibold transition">Revoke</button>` : '<span class="text-slate-500">—</span>'}
          </td>
        </tr>
      `;
    })
    .join("");
}

function openInviteModal() {
  const modal = document.getElementById("invite-member-modal");
  if (!modal) return;
  showInlineAlert("invite-form-error", "");
  document.getElementById("invite-created-url-box")?.classList.add("hidden");
  document.getElementById("invite-member-form")?.reset();

  const isSuper = currentUserPrincipal?.role === "super_admin";
  const allSitesWrap = document.getElementById("invite-all-sites-wrap");
  const allSitesCb = document.getElementById("invite-all-sites-checkbox");
  if (allSitesWrap && allSitesCb) {
    const allowAllSitesToggle = isSuper || Boolean(currentUserPrincipal?.all_sites_access);
    allSitesWrap.classList.toggle("hidden", !allowAllSitesToggle);
    allSitesCb.checked = false;
  }

  const roleSelect = document.getElementById("invite-role-select");
  if (roleSelect) {
    Array.from(roleSelect.options).forEach((opt) => {
      const rankMap = { super_admin: 100, admin: 75, analyst: 50, viewer: 25 };
      const targetRank = rankMap[opt.value] || 0;
      const actorRank = Number(currentUserPrincipal?.hierarchy_rank || 0);
      opt.disabled = !isSuper && targetRank >= actorRank;
    });
    roleSelect.value = "viewer";
  }

  const syncInviteExtras = () => {
    const roleVal = roleSelect?.value || "viewer";
    const canInviteWrap = document.getElementById("invite-can-invite-wrap");
    if (canInviteWrap) {
      canInviteWrap.classList.toggle("hidden", !(isSuper && roleVal === "admin"));
    }
    const allChecked = Boolean(allSitesCb?.checked);
    renderSiteChecklist("invite-sites-checklist", [], allChecked);
  };

  if (roleSelect) roleSelect.onchange = syncInviteExtras;
  if (allSitesCb) allSitesCb.onchange = syncInviteExtras;
  syncInviteExtras();

  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function closeInviteModal() {
  const modal = document.getElementById("invite-member-modal");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

async function handleInviteSubmit(event) {
  event.preventDefault();
  showInlineAlert("invite-form-error", "");
  const btn = document.getElementById("invite-submit-btn");
  const email = (document.getElementById("invite-email")?.value || "").trim();
  const fullName = (document.getElementById("invite-full-name")?.value || "").trim();
  const role = document.getElementById("invite-role-select")?.value || "viewer";
  const allSites = Boolean(document.getElementById("invite-all-sites-checkbox")?.checked);
  const canInvite = Boolean(document.getElementById("invite-can-invite-checkbox")?.checked);
  const siteIds = allSites ? [] : collectCheckedSites("invite-sites-checklist");

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Sending...";
  }
  try {
    const res = await apiFetch("/api/v1/users/invite", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        full_name: fullName,
        role,
        site_ids: siteIds,
        all_sites_access: allSites,
        can_invite_users: canInvite,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("invite-form-error", data.detail || "Failed to send invitation.", true);
      return;
    }

    const urlBox = document.getElementById("invite-created-url-box");
    const urlText = document.getElementById("invite-created-url-text");
    const noteEl = document.getElementById("invite-delivery-note");
    if (urlBox) urlBox.classList.remove("hidden");
    if (data.invite_url && urlText) {
      urlText.textContent = data.invite_url;
      urlText.classList.remove("hidden");
      if (noteEl) noteEl.textContent = "SMTP email is not configured on this server. Share this one-time activation link securely:";
    } else {
      if (urlText) urlText.classList.add("hidden");
      if (noteEl) noteEl.textContent = `Invitation email dispatched to ${email}.`;
    }
    await loadTeamData();
  } catch (err) {
    showInlineAlert("invite-form-error", `Network error: ${err}`, true);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Send Invitation";
    }
  }
}

async function revokeInvitationById(invitationId) {
  try {
    const res = await apiFetch(`/api/v1/users/invitations/${encodeURIComponent(invitationId)}/revoke`, { method: "POST" });
    if (res.ok) {
      await loadTeamData();
    }
  } catch (err) {
    console.warn("Failed to revoke invitation:", err);
  }
}

function openEditMemberModal(userId) {
  const user = (teamUsersCache || []).find((u) => u.id === userId);
  const modal = document.getElementById("edit-member-modal");
  if (!user || !modal) return;
  showInlineAlert("edit-user-error", "");

  document.getElementById("edit-user-id").value = user.id;
  document.getElementById("edit-member-subtitle").textContent = `${user.email} (${user.id})`;
  document.getElementById("edit-user-fullname").value = user.full_name || "";
  document.getElementById("edit-user-role").value = user.role || "viewer";
  document.getElementById("edit-user-status").value = user.status || "active";

  const isSuper = currentUserPrincipal?.role === "super_admin";
  const allSitesCb = document.getElementById("edit-all-sites-checkbox");
  const canInviteWrap = document.getElementById("edit-can-invite-wrap");
  const canInviteCb = document.getElementById("edit-can-invite-checkbox");
  const roleSel = document.getElementById("edit-user-role");

  if (allSitesCb) allSitesCb.checked = Boolean(user.all_sites_access);
  if (canInviteCb) canInviteCb.checked = Boolean(user.can_invite_users);

  const syncEditExtras = () => {
    const roleVal = roleSel?.value || "viewer";
    if (canInviteWrap) canInviteWrap.classList.toggle("hidden", !(isSuper && roleVal === "admin"));
    renderSiteChecklist("edit-sites-checklist", user.site_ids || [], Boolean(allSitesCb?.checked));
  };

  if (roleSel) {
    Array.from(roleSel.options).forEach((opt) => {
      const rankMap = { super_admin: 100, admin: 75, analyst: 50, viewer: 25 };
      const targetRank = rankMap[opt.value] || 0;
      const actorRank = Number(currentUserPrincipal?.hierarchy_rank || 0);
      opt.disabled = !isSuper && targetRank >= actorRank;
    });
    roleSel.onchange = syncEditExtras;
  }
  if (allSitesCb) allSitesCb.onchange = syncEditExtras;
  syncEditExtras();

  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function closeEditMemberModal() {
  const modal = document.getElementById("edit-member-modal");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

async function handleEditMemberSubmit(event) {
  event.preventDefault();
  showInlineAlert("edit-user-error", "");
  const userId = document.getElementById("edit-user-id")?.value;
  if (!userId) return;
  const fullName = (document.getElementById("edit-user-fullname")?.value || "").trim();
  const role = document.getElementById("edit-user-role")?.value;
  const status = document.getElementById("edit-user-status")?.value;
  const allSites = Boolean(document.getElementById("edit-all-sites-checkbox")?.checked);
  const canInvite = Boolean(document.getElementById("edit-can-invite-checkbox")?.checked);
  const siteIds = allSites ? [] : collectCheckedSites("edit-sites-checklist");

  const btn = document.getElementById("edit-user-save-btn");
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch(`/api/v1/users/${encodeURIComponent(userId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        full_name: fullName || undefined,
        role,
        status,
        site_ids: siteIds,
        all_sites_access: allSites,
        can_invite_users: canInvite,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("edit-user-error", data.detail || "Failed to update user.", true);
      return;
    }
    closeEditMemberModal();
    await loadTeamData();
  } catch (err) {
    showInlineAlert("edit-user-error", `Network error: ${err}`, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function toggleUserStatus(userId, nextStatus) {
  const endpoint =
    nextStatus === "deactivated"
      ? `/api/v1/users/${encodeURIComponent(userId)}/deactivate`
      : `/api/v1/users/${encodeURIComponent(userId)}`;
  const method = nextStatus === "deactivated" ? "POST" : "PATCH";
  const opts =
    nextStatus === "deactivated"
      ? { method }
      : { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status: nextStatus }) };
  try {
    const res = await apiFetch(endpoint, opts);
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      alert(data.detail || "Unable to change user status.");
      return;
    }
    await loadTeamData();
    if (activeDrawerUserId === userId) {
      await loadUserDrawerActivity(userId);
    }
  } catch (err) {
    alert(`Action failed: ${err}`);
  }
}

async function openRolesDrawer() {
  const drawer = document.getElementById("roles-permissions-drawer");
  if (!drawer) return;
  showInlineAlert("drawer-role-error", "");

  try {
    const res = await apiFetch("/api/v1/roles");
    if (!res.ok) return;
    teamRolesData = await res.json();
    const sel = document.getElementById("drawer-role-select");
    if (sel) {
      sel.innerHTML = (teamRolesData.roles || [])
        .map((r) => `<option value="${escapeHTML(r.id)}">${escapeHTML(r.display_name)}</option>`)
        .join("");
      const defaultRole = (teamRolesData.roles || []).find((r) => r.name === "analyst") || (teamRolesData.roles || [])[0];
      if (defaultRole) sel.value = defaultRole.id;
      sel.onchange = () => renderRolesDrawerMatrix(sel.value);
      renderRolesDrawerMatrix(sel.value);
    }
    drawer.classList.remove("hidden");
    drawer.classList.add("flex");
  } catch (err) {
    console.warn("Failed to open roles drawer:", err);
  }
}

function closeRolesDrawer() {
  const drawer = document.getElementById("roles-permissions-drawer");
  if (!drawer) return;
  drawer.classList.add("hidden");
  drawer.classList.remove("flex");
}

function renderRolesDrawerMatrix(roleId) {
  const listEl = document.getElementById("drawer-permissions-list");
  const noteEl = document.getElementById("drawer-role-readonly-note");
  const saveBtn = document.getElementById("drawer-role-save-btn");
  if (!listEl || !teamRolesData) return;

  const role = (teamRolesData.roles || []).find((r) => r.id === roleId || r.name === roleId);
  if (!role) return;

  const canEditRoles = hasPerm("roles.manage") && role.name !== "super_admin";
  if (saveBtn) saveBtn.classList.toggle("hidden", !canEditRoles);
  if (noteEl) {
    if (role.name === "super_admin") {
      noteEl.textContent = "Super Admin permissions are immutable to guarantee platform lock-in protection.";
      noteEl.classList.remove("hidden");
    } else if (!hasPerm("roles.manage")) {
      noteEl.textContent = "Read-only preview. Super Admin permission (roles.manage) is required to modify role matrices.";
      noteEl.classList.remove("hidden");
    } else {
      noteEl.classList.add("hidden");
    }
  }

  const byCategory = {};
  (teamRolesData.permissions || []).forEach((p) => {
    const cat = String(p.category || "platform");
    if (!byCategory[cat]) byCategory[cat] = [];
    byCategory[cat].push(p);
  });

  const grants = role.permissions || {};
  listEl.innerHTML = Object.entries(byCategory)
    .map(([category, perms]) => {
      const items = perms
        .map((p) => {
          const checked = grants[p.id] ? "checked" : "";
          const disAttr = canEditRoles ? "" : "disabled";
          return `
            <label class="flex items-center justify-between gap-3 py-1.5 border-b border-slate-800/70 last:border-0 cursor-pointer">
              <div class="min-w-0">
                <div class="text-xs font-medium text-slate-200">${escapeHTML(p.display_name)}</div>
                <div class="text-[10px] font-mono text-slate-500">${escapeHTML(p.id)}</div>
              </div>
              <input type="checkbox" data-perm-id="${escapeHTML(p.id)}" ${checked} ${disAttr} class="role-perm-toggle h-4 w-4 accent-indigo-500 rounded">
            </label>
          `;
        })
        .join("");

      return `
        <div class="space-y-1.5">
          <div class="text-[11px] font-semibold text-indigo-400 uppercase tracking-wider">${escapeHTML(category)} Permissions</div>
          <div class="rounded-xl bg-[#0B1220] border border-slate-800 px-3.5 py-2">${items}</div>
        </div>
      `;
    })
    .join("");
}

async function saveRolePermissions() {
  showInlineAlert("drawer-role-error", "");
  const roleId = document.getElementById("drawer-role-select")?.value;
  if (!roleId) return;

  const permissions = {};
  document.querySelectorAll("#drawer-permissions-list .role-perm-toggle").forEach((cb) => {
    const pid = cb.getAttribute("data-perm-id");
    if (pid) permissions[pid] = Boolean(cb.checked);
  });

  const btn = document.getElementById("drawer-role-save-btn");
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch(`/api/v1/roles/${encodeURIComponent(roleId)}/permissions`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ permissions }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("drawer-role-error", data.detail || "Unable to update role permissions.", true);
      return;
    }
    await fetchCurrentPrincipal();
    applyRbacUiVisibility();
    closeRolesDrawer();
    await loadTeamData();
  } catch (err) {
    showInlineAlert("drawer-role-error", `Network error: ${err}`, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function openUserDrawer(userId) {
  const drawer = document.getElementById("user-detail-drawer");
  if (!drawer) return;
  activeDrawerUserId = userId;
  const filterEl = document.getElementById("drawer-user-event-filter");
  if (filterEl) {
    filterEl.value = "ALL";
    filterEl.onchange = () => loadUserDrawerActivity(userId, filterEl.value);
  }
  drawer.classList.remove("hidden");
  drawer.classList.add("flex");
  await loadUserDrawerActivity(userId, "ALL");
}

function closeUserDrawer() {
  const drawer = document.getElementById("user-detail-drawer");
  if (!drawer) return;
  activeDrawerUserId = null;
  drawer.classList.add("hidden");
  drawer.classList.remove("flex");
}

async function loadUserDrawerActivity(userId, eventType = "ALL") {
  const timelineEl = document.getElementById("drawer-user-timeline");
  const sessSummaryEl = document.getElementById("drawer-user-sessions-summary");
  if (timelineEl) timelineEl.innerHTML = '<div class="text-xs text-slate-500">Loading security activity...</div>';

  const params = new URLSearchParams();
  if (eventType && eventType !== "ALL") params.set("event_type", eventType);

  try {
    const res = await apiFetch(`/api/v1/users/${encodeURIComponent(userId)}/activity?${params.toString()}`);
    if (!res.ok) {
      if (timelineEl) timelineEl.innerHTML = '<div class="text-xs text-rose-300">Unable to load user timeline.</div>';
      return;
    }
    const data = await res.json();
    const u = data.user;
    if (u) {
      document.getElementById("drawer-user-avatar").textContent = initialsForUser(u);
      document.getElementById("drawer-user-name").textContent = u.full_name || u.username || u.email;
      document.getElementById("drawer-user-email").textContent = u.email;
      const rolePill = document.getElementById("drawer-user-role-pill");
      if (rolePill) {
        rolePill.textContent = u.role_display_name || u.role;
        rolePill.className = `px-2 py-0.5 rounded-full text-[10px] font-bold border ${roleBadgeClass(u.role)}`;
      }
      const statusWrap = document.getElementById("drawer-user-status-pill");
      if (statusWrap) statusWrap.outerHTML = `<span id="drawer-user-status-pill">${userStatusPill(u.status)}</span>`;

      const revokeBtn = document.getElementById("drawer-revoke-user-sessions-btn");
      if (revokeBtn) {
        revokeBtn.classList.toggle("hidden", !hasPerm("users.manage"));
        revokeBtn.onclick = () => revokeTargetUserSessions(u.id);
      }
      const toggleBtn = document.getElementById("drawer-toggle-status-btn");
      if (toggleBtn) {
        const canModify =
          hasPerm("users.manage") &&
          u.id !== currentUserPrincipal?.user_id &&
          !u.is_system_owner &&
          (currentUserPrincipal?.role === "super_admin" || Number(u.hierarchy_rank) < Number(currentUserPrincipal?.hierarchy_rank || 0));
        toggleBtn.classList.toggle("hidden", !canModify);
        if (u.status === "active") {
          toggleBtn.textContent = "Deactivate User";
          toggleBtn.className = "px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold transition";
          toggleBtn.onclick = () => toggleUserStatus(u.id, "deactivated");
        } else {
          toggleBtn.textContent = "Reactivate User";
          toggleBtn.className = "px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition";
          toggleBtn.onclick = () => toggleUserStatus(u.id, "active");
        }
      }
    }

    const activeSessions = data.active_sessions || [];
    if (sessSummaryEl) {
      sessSummaryEl.textContent = `Active device sessions: ${activeSessions.length}`;
    }

    const events = data.events || [];
    if (timelineEl) {
      if (!events.length) {
        timelineEl.innerHTML = '<div class="text-xs text-slate-500 py-4 text-center">No security events recorded yet.</div>';
      } else {
        timelineEl.innerHTML = events
          .map((ev) => {
            const stIcon = ev.status === "failed" ? "⚠" : "✓";
            const stCls = ev.status === "failed" ? "text-amber-300 bg-amber-500/15 border-amber-500/30" : "text-emerald-300 bg-emerald-500/15 border-emerald-500/30";
            return `
              <div class="flex items-start gap-3 p-3 rounded-xl bg-[#0B1220] border border-slate-800">
                <span class="w-6 h-6 rounded-full border flex items-center justify-center text-[11px] font-bold shrink-0 ${stCls}">${stIcon}</span>
                <div class="min-w-0 space-y-0.5 text-[11px]">
                  <div class="font-semibold text-white font-mono">${escapeHTML(ev.action)}</div>
                  <div class="text-slate-400 font-mono">${escapeHTML(formatShortTimestamp(ev.created_at))}</div>
                  <div class="text-slate-500 truncate">Actor: ${escapeHTML(ev.actor || "system")} ${ev.client_ip ? `· ${escapeHTML(ev.client_ip)}` : ""}</div>
                </div>
              </div>
            `;
          })
          .join("");
      }
    }
  } catch (err) {
    if (timelineEl) timelineEl.innerHTML = `<div class="text-xs text-rose-300">Error: ${escapeHTML(String(err))}</div>`;
  }
}

async function revokeTargetUserSessions(userId) {
  try {
    const res = await apiFetch(`/api/v1/users/${encodeURIComponent(userId)}/revoke-sessions`, { method: "POST" });
    if (res.ok) {
      await loadUserDrawerActivity(userId);
    }
  } catch (err) {
    console.warn("Failed to revoke target user sessions:", err);
  }
}

async function loadProfileTab() {
  const me = (await fetchCurrentPrincipal()) || currentUserPrincipal;
  if (!me) return;
  applyRbacUiVisibility();

  document.getElementById("profile-avatar-initials").textContent = initialsForUser(me);
  document.getElementById("profile-display-name").textContent = me.full_name || me.username || me.email || "—";
  document.getElementById("profile-display-email").textContent = me.email || "—";
  document.getElementById("profile-user-id").textContent = me.user_id || "(API Key Service)";
  document.getElementById("profile-role-badge").textContent = String(me.role || "viewer").replace("_", " ").toUpperCase();
  document.getElementById("profile-mfa-badge").textContent = me.mfa_enabled ? "Enabled (TOTP)" : me.mfa_required ? "Required (Setup Pending)" : "Disabled";
  const emailVerifiedEl = document.getElementById("profile-email-verified");
  if (emailVerifiedEl) emailVerifiedEl.textContent = me.email_verified ? "Verified" : "Not verified / legacy account";

  const fullNameInput = document.getElementById("profile-full-name");
  const usernameInput = document.getElementById("profile-username");
  if (fullNameInput) fullNameInput.value = me.full_name || "";
  if (usernameInput) { usernameInput.value = me.username || ""; usernameInput.dataset.loadedValue = me.username || ""; }

  const sitesEl = document.getElementById("profile-sites-list");
  if (sitesEl) {
    if (me.all_sites_access) {
      sitesEl.innerHTML = '<span class="px-2 py-0.5 rounded bg-blue-500/15 border border-blue-500/30 text-blue-300">All Registered Websites</span>';
    } else if ((me.allowed_site_ids || []).length > 0) {
      sitesEl.innerHTML = me.allowed_site_ids
        .map((sid) => `<span class="px-2 py-0.5 rounded bg-[#111a2b] border border-slate-700 text-slate-300">${escapeHTML(sid)}</span>`)
        .join("");
    } else {
      sitesEl.innerHTML = '<span class="text-slate-500">No websites assigned yet.</span>';
    }
  }
}

async function handleProfileUpdate(event) {
  event.preventDefault();
  showInlineAlert("profile-form-alert", "");
  const full_name = (document.getElementById("profile-full-name")?.value || "").trim();
  const username = (document.getElementById("profile-username")?.value || "").trim();
  const body = {};
  if (full_name) body.full_name = full_name;
  const loadedUsername = document.getElementById("profile-username")?.dataset.loadedValue || ""; if (username && username !== loadedUsername) body.username = username;

  try {
    const res = await apiFetch("/api/v1/auth/profile", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("profile-form-alert", data.detail || "Unable to update profile.", true);
      return;
    }
    showInlineAlert("profile-form-alert", "Profile saved successfully.", false);
    await loadProfileTab();
  } catch (err) {
    showInlineAlert("profile-form-alert", `Network error: ${err}`, true);
  }
}

async function loadSecurityTab() {
  const me = (await fetchCurrentPrincipal()) || currentUserPrincipal;
  if (me) {
    applyRbacUiVisibility();
    const badge = document.getElementById("mfa-status-badge");
    const disabledView = document.getElementById("mfa-disabled-view");
    const enabledView = document.getElementById("mfa-enabled-view");
    const disableForm = document.getElementById("mfa-disable-form");
    if (badge) {
      if (me.mfa_enabled) {
        badge.textContent = "MFA Enabled";
        badge.className = "px-2.5 py-1 rounded-full text-[11px] font-bold border bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
      } else if (me.mfa_required) {
        badge.textContent = "Mandatory Setup Pending";
        badge.className = "px-2.5 py-1 rounded-full text-[11px] font-bold border bg-amber-500/15 text-amber-300 border-amber-500/30";
      } else {
        badge.textContent = "MFA Disabled";
        badge.className = "px-2.5 py-1 rounded-full text-[11px] font-bold border bg-slate-700/40 text-slate-300 border-slate-600/50";
      }
    }
    if (disabledView) disabledView.classList.toggle("hidden", Boolean(me.mfa_enabled));
    if (enabledView) enabledView.classList.toggle("hidden", !me.mfa_enabled);
    if (disableForm) disableForm.classList.toggle("hidden", Boolean(me.mfa_required || me.role === "super_admin"));
  }
  await loadMySessions();
}

async function handlePasswordChange(event) {
  event.preventDefault();
  showInlineAlert("password-form-alert", "");
  const current_password = document.getElementById("pw-current")?.value || "";
  const new_password = document.getElementById("pw-new")?.value || "";
  const confirm = document.getElementById("pw-confirm")?.value || "";
  const revoke_other_sessions = Boolean(document.getElementById("pw-revoke-others")?.checked);

  if (!current_password) {
    showInlineAlert("password-form-alert", "Enter your current password first, then click Update Password.", true);
    document.getElementById("pw-current")?.focus();
    return;
  }
  if (new_password.length < 10 || !/[A-Za-z]/.test(new_password) || !/[0-9\W_]/.test(new_password)) {
    showInlineAlert("password-form-alert", "New password needs at least 10 characters combining letters with a number or symbol.", true);
    document.getElementById("pw-new")?.focus();
    return;
  }
  if (new_password !== confirm) {
    showInlineAlert("password-form-alert", "New passwords do not match.", true);
    document.getElementById("pw-confirm")?.focus();
    return;
  }
  try {
    const res = await apiFetch("/api/v1/auth/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current_password, new_password, revoke_other_sessions }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("password-form-alert", data.detail || "Unable to change password.", true);
      return;
    }
    document.getElementById("change-password-form")?.reset();
    showInlineAlert("password-form-alert", "Password updated with Argon2id hashing.", false);
    await loadMySessions();
  } catch (err) {
    showInlineAlert("password-form-alert", `Network error: ${err}`, true);
  }
}

async function startMfaSetup() {
  showInlineAlert("mfa-alert", "");
  try {
    const res = await apiFetch("/api/v1/auth/mfa/setup", { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("mfa-alert", data.detail || "Unable to initialize MFA setup.", true);
      return;
    }
    document.getElementById("mfa-secret-text").textContent = data.secret || "";
    document.getElementById("mfa-otpauth-uri").textContent = data.otpauth_uri || "";
    document.getElementById("mfa-setup-panel")?.classList.remove("hidden");
    showInlineAlert("mfa-alert", "Secret generated. Add it to your authenticator app, then enter its current 6-digit code and click Enable MFA. Do not share the secret.", false);
  } catch (err) {
    showInlineAlert("mfa-alert", `Network error: ${err}`, true);
  }
}

async function handleMfaConfirm(event) {
  event.preventDefault();
  showInlineAlert("mfa-alert", "");
  const code = (document.getElementById("mfa-confirm-code")?.value || "").trim();
  if (!code) {
    showInlineAlert("mfa-alert", "Enter the current 6-digit code from your authenticator app first (the grey 123456 is only an example).", true);
    document.getElementById("mfa-confirm-code")?.focus();
    return;
  }

  try {
    const res = await apiFetch("/api/v1/auth/mfa/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("mfa-alert", data.detail || "Verification failed.", true);
      return;
    }
    document.getElementById("mfa-setup-panel")?.classList.add("hidden");
    const codesBox = document.getElementById("mfa-recovery-codes-box");
    const codesGrid = document.getElementById("mfa-recovery-codes-grid");
    if (codesBox && codesGrid && Array.isArray(data.recovery_codes)) {
      codesGrid.textContent = data.recovery_codes.join("\n");
      codesBox.classList.remove("hidden");
    }
    showInlineAlert("mfa-alert", "Two-factor authentication is now enabled. Store your recovery codes safely.", false);
    await loadSecurityTab();
  } catch (err) {
    showInlineAlert("mfa-alert", `Network error: ${err}`, true);
  }
}

async function handleMfaRegenerate(event) {
  event.preventDefault();
  showInlineAlert("mfa-alert", "");
  const current_password = document.getElementById("mfa-regen-password")?.value || "";
  const code = (document.getElementById("mfa-regen-code")?.value || "").trim();
  try {
    const res = await apiFetch("/api/v1/auth/mfa/recovery-codes/regenerate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current_password, code: code || undefined }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("mfa-alert", data.detail || "Failed to regenerate recovery codes.", true);
      return;
    }
    const codesBox = document.getElementById("mfa-recovery-codes-box");
    const codesGrid = document.getElementById("mfa-recovery-codes-grid");
    if (codesBox && codesGrid && Array.isArray(data.recovery_codes)) {
      codesGrid.textContent = data.recovery_codes.join("\n");
      codesBox.classList.remove("hidden");
    }
    document.getElementById("mfa-regen-form")?.reset();
    showInlineAlert("mfa-alert", "New recovery codes generated. Earlier recovery codes have been invalidated.", false);
  } catch (err) {
    showInlineAlert("mfa-alert", `Network error: ${err}`, true);
  }
}

async function handleMfaDisable(event) {
  event.preventDefault();
  showInlineAlert("mfa-alert", "");
  const current_password = document.getElementById("mfa-disable-password")?.value || "";
  const code = (document.getElementById("mfa-disable-code")?.value || "").trim();
  try {
    const res = await apiFetch("/api/v1/auth/mfa/disable", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current_password, code: code || undefined }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("mfa-alert", data.detail || "Unable to disable MFA.", true);
      return;
    }
    document.getElementById("mfa-disable-form")?.reset();
    document.getElementById("mfa-recovery-codes-box")?.classList.add("hidden");
    showInlineAlert("mfa-alert", "Two-factor authentication has been disabled.", false);
    await loadSecurityTab();
  } catch (err) {
    showInlineAlert("mfa-alert", `Network error: ${err}`, true);
  }
}

async function loadMySessions() {
  const tbody = document.getElementById("my-sessions-tbody");
  if (!tbody) return;
  try {
    const res = await apiFetch("/api/v1/auth/sessions");
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      const detail = data.detail || `HTTP ${res.status}`;
      tbody.innerHTML = `<tr><td colspan="6" class="py-6 text-center text-rose-300">Could not load sessions: ${escapeHTML(String(detail))}</td></tr>`;
      showInlineAlert("sessions-alert", `Could not load sessions: ${detail}`, true);
      return;
    }
    showInlineAlert("sessions-alert", "");
    const rows = await res.json();
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="py-6 text-center text-slate-400">No active browser sessions for this account.</td></tr>';
      return;
    }
    tbody.innerHTML = rows
      .map((s) => {
        const curBadge = s.is_current
          ? '<span class="ml-1.5 px-2 py-0.5 rounded-full text-[10px] font-bold bg-blue-500/15 text-blue-300 border border-blue-500/30">Current Device</span>'
          : "";
        const mfaPill = s.mfa_verified
          ? '<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px] font-mono">MFA Verified</span>'
          : '<span class="px-2 py-0.5 rounded bg-slate-700/40 text-slate-300 border border-slate-600/50 text-[10px] font-mono">Password</span>';
        return `
          <tr class="hover:bg-white/[0.03] transition">
            <td class="py-2.5 px-3 font-medium text-white">${escapeHTML(s.device_label || "Browser")}${curBadge}</td>
            <td class="py-2.5 px-3 font-mono text-[11px] text-slate-300">${escapeHTML(s.ip_address || "—")}</td>
            <td class="py-2.5 px-3">${mfaPill}</td>
            <td class="py-2.5 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHTML(formatShortTimestamp(s.last_seen_at))}</td>
            <td class="py-2.5 px-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHTML(formatShortTimestamp(s.expires_at))}</td>
            <td class="py-2.5 px-3 text-right">
              <button type="button" data-action="revokeMySessionById" data-args="${escapeHTML(JSON.stringify([s.session_id]))}" class="px-2.5 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-[11px] text-rose-300 font-semibold transition">
                ${s.is_current ? "Sign Out" : "Revoke"}
              </button>
            </td>
          </tr>
        `;
      })
      .join("");
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="6" class="py-6 text-center text-rose-300">Error loading sessions: ${escapeHTML(String(err))}</td></tr>`;
  }
}

async function revokeMySessionById(sessionId) {
  try {
    const res = await apiFetch(`/api/v1/auth/sessions/${encodeURIComponent(sessionId)}`, { method: "DELETE" });
    if (res.ok) {
      const data = await res.json().catch(() => ({}));
      if (data.revoked_current) {
        window.location.assign("/login");
        return;
      }
      await loadMySessions();
      showInlineAlert("sessions-alert", "Session revoked.", false);
    } else {
      const data = await res.json().catch(() => ({}));
      showInlineAlert("sessions-alert", data.detail || "Could not revoke that session.", true);
    }
  } catch (err) {
    showInlineAlert("sessions-alert", `Network error: ${err}`, true);
  }
}

async function revokeOtherSessions() {
  const btn = document.getElementById("revoke-other-sessions-btn");
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch("/api/v1/auth/sessions/revoke-others", { method: "POST" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showInlineAlert("sessions-alert", data.detail || "Could not sign out other devices.", true);
      return;
    }
    await loadMySessions();
    showInlineAlert("sessions-alert", `Signed out ${data.revoked_count ?? 0} other device session(s). This device stays signed in.`, false);
  } catch (err) {
    showInlineAlert("sessions-alert", `Network error: ${err}`, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}

let accountListenersBound = false;
function bindAccountAndTeamListeners() {
  if (accountListenersBound) return;
  accountListenersBound = true;
  document.getElementById("team-search-input")?.addEventListener("input", renderTeamUsersTable);
  document.getElementById("team-role-filter")?.addEventListener("change", renderTeamUsersTable);
  document.getElementById("team-status-filter")?.addEventListener("change", renderTeamUsersTable);

  document.getElementById("invite-member-form")?.addEventListener("submit", handleInviteSubmit);
  document.getElementById("edit-member-form")?.addEventListener("submit", handleEditMemberSubmit);
  document.getElementById("profile-update-form")?.addEventListener("submit", handleProfileUpdate);
  document.getElementById("change-password-form")?.addEventListener("submit", handlePasswordChange);
  document.getElementById("mfa-confirm-form")?.addEventListener("submit", handleMfaConfirm);
  document.getElementById("mfa-regen-form")?.addEventListener("submit", handleMfaRegenerate);
  document.getElementById("mfa-disable-form")?.addEventListener("submit", handleMfaDisable);
  document.getElementById("seed-demo-btn")?.addEventListener("click", handleSeedDemo);
  document.getElementById("run-benchmark-btn")?.addEventListener("click", runBenchmark);
}

// Global Window Exports for Inline HTML Handlers
window.submitVerification = submitVerification;
window.openCorrectionPicker = openCorrectionPicker;
window.cancelCorrectionPicker = cancelCorrectionPicker;
window.saveDetectionThresholds = saveDetectionThresholds;
window.loadDetectionSettings = loadDetectionSettings;
window.confirmExplorerVerdict = confirmExplorerVerdict;
window.openExplorerCorrectionPicker = openExplorerCorrectionPicker;
window.submitExplorerFeedback = submitExplorerFeedback;
window.triggerModelRetrain = triggerModelRetrain;
window.submitLabelOverride = (lbl) => submitExplorerFeedback(lbl, false);
window.runAdversarialSimulation = runAdversarialSimulation;
window.inspectSession = inspectSession;
window.activateTab = activateTab;
window.navigateExplorerBack = navigateExplorerBack;
window.handleSeedDemo = handleSeedDemo;
window.runBenchmark = runBenchmark;
window.openSitesTab = openSitesTab;
window.selectSiteForInstall = selectSiteForInstall;
window.filterDashboardBySite = filterDashboardBySite;
window.fetchSites = fetchSites;
window.fetchAuditLogs = fetchAuditLogs;
window.fetchWebhookDeliveries = fetchWebhookDeliveries;
window.retryWebhookDelivery = retryWebhookDelivery;
window.testSiteWebhook = testSiteWebhook;
window.rotateSiteApiKey = rotateSiteApiKey;
window.issueOwnershipToken = issueOwnershipToken;
window.verifyOwnership = verifyOwnership;
window.logoutAdmin = logoutAdmin;
window.loadTeamData = loadTeamData;
window.openInviteModal = openInviteModal;
window.closeInviteModal = closeInviteModal;
window.openEditMemberModal = openEditMemberModal;
window.closeEditMemberModal = closeEditMemberModal;
window.toggleUserStatus = toggleUserStatus;
window.revokeInvitationById = revokeInvitationById;
window.openRolesDrawer = openRolesDrawer;
window.closeRolesDrawer = closeRolesDrawer;
window.saveRolePermissions = saveRolePermissions;
window.openUserDrawer = openUserDrawer;
window.closeUserDrawer = closeUserDrawer;
window.revokeTargetUserSessions = revokeTargetUserSessions;
window.loadProfileTab = loadProfileTab;
window.loadSecurityTab = loadSecurityTab;
window.startMfaSetup = startMfaSetup;
window.loadMySessions = loadMySessions;
window.revokeMySessionById = revokeMySessionById;
window.revokeOtherSessions = revokeOtherSessions;




// Enterprise UI: live pause/resume + nav aria-current + attention WS mirror
document.addEventListener("DOMContentLoaded", () => {
  const btn = document.getElementById("live-pause-btn");
  const status = document.getElementById("live-feed-status");
  if (btn) btn.addEventListener("click", () => {
    liveFeedPaused = !liveFeedPaused;
    btn.textContent = liveFeedPaused ? "Resume live" : "Pause live";
    btn.setAttribute("aria-pressed", String(liveFeedPaused));
    if (status) { status.textContent = liveFeedPaused ? "❚❚ Paused" : "● Live"; status.className = `text-[11px] font-mono ${liveFeedPaused ? "text-amber-400" : "text-emerald-400"}`; }
    if (!liveFeedPaused && typeof fetchSessions === "function") { fetchSessions(); fetchOverviewStats(); }
  });
  const syncNav = () => document.querySelectorAll(".nav-tab").forEach(b => {
    if (b.classList.contains("active")) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  document.querySelectorAll(".nav-tab").forEach(b => b.addEventListener("click", () => { setTimeout(syncNav, 0); if (window.innerWidth < 1024 && typeof toggleMobileSidebar === "function") toggleMobileSidebar(false); }));
  syncNav();
});

// Delegated dashboard actions (CSP: no inline event handlers on /dashboard).
(function () {
  const specials = {
    clickTarget: (selector) => document.querySelector(selector)?.click(),
    securityTab: () => {
      if (typeof activateTab === "function") activateTab("tab-security");
      if (typeof syncDashboardHistory === "function") {
        syncDashboardHistory({ tab: "tab-security", session: null });
      }
    },
    copyFromElement: (el, id, prop, label) => {
      const node = document.getElementById(id);
      if (typeof copyTextToClipboard === "function") {
        copyTextToClipboard(node?.[prop] || "", el, label);
      }
    },
  };
  function run(el, action) {
    let args = [];
    try { args = JSON.parse(el.getAttribute("data-args") || "[]"); } catch (_) { args = []; }
    if (!Array.isArray(args)) args = [args];
    if (el.getAttribute("data-pass-element") === "1") args = [el, ...args];
    const fn = specials[action] || window[action];
    if (typeof fn === "function") fn(...args);
  }
  document.addEventListener("click", (event) => {
    const stopEl = event.target.closest?.("[data-stop]");
    const el = event.target.closest?.("[data-action]");
    if (stopEl) event.stopPropagation();
    // A data-stop cell inside an actionable row suppresses the row action;
    // the actionable element itself (data-stop + data-action) still runs.
    if (el && !(stopEl && stopEl !== el && el.contains(stopEl))) {
      run(el, el.getAttribute("data-action"));
    }
  });
  document.addEventListener("change", (event) => {
    const el = event.target.closest?.("[data-change-action]");
    if (el) run(el, el.getAttribute("data-change-action"));
  });
})();
