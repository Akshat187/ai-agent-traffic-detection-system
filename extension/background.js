/**
 * SentinelTrace Background Service Worker (Manifest V3)
 * Handles cross-origin telemetry transmission (bypassing page-level CORS and HTTPS mixed-content blocks)
 * and persists tab verdicts/errors in chrome.storage.session across MV3 service-worker sleep.
 */

const DEFAULT_HOST = 'https://sentineltrace-api-production.up.railway.app';
const FETCH_TIMEOUT_MS = 9500;

const tabVerdicts = new Map();
const tabErrors = new Map();

function isLoopbackUrl(url) {
  return typeof url === 'string' && (url.includes('localhost:8000') || url.includes('127.0.0.1:8000'));
}

function getLoopbackFallbackUrl(url) {
  return url.includes('127.0.0.1:8000')
    ? url.replace('127.0.0.1:8000', 'localhost:8000')
    : url.replace('localhost:8000', '127.0.0.1:8000');
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    return await fetch(url, {
      ...options,
      signal: controller ? controller.signal : undefined,
    });
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function getConfiguredHost() {
  try {
    const storage = await chrome.storage.local.get(['websenseHost']);
    if (storage && storage.websenseHost && typeof storage.websenseHost === 'string') {
      return storage.websenseHost.trim().replace(/\/+$/, '') || DEFAULT_HOST;
    }
  } catch (_) {}
  return DEFAULT_HOST;
}

async function getConfiguredApiKeys() {
  try {
    const storage = await chrome.storage.local.get(['websenseApiKey', 'websenseAdminKey']);
    return {
      siteApiKey: (storage && typeof storage.websenseApiKey === 'string') ? storage.websenseApiKey.trim() : '',
      adminApiKey: (storage && typeof storage.websenseAdminKey === 'string') ? storage.websenseAdminKey.trim() : '',
    };
  } catch (_) {}
  return { siteApiKey: '', adminApiKey: '' };
}

async function persistTabVerdict(tabId, verdict) {
  if (!tabId || !verdict) return;
  tabVerdicts.set(tabId, verdict);
  tabErrors.delete(tabId);
  try {
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.set({ [`verdict_${tabId}`]: verdict });
      await chrome.storage.session.remove([`error_${tabId}`]);
    }
  } catch (_) {}
}

async function persistTabError(tabId, errorMsg) {
  if (!tabId || !errorMsg) return;
  tabErrors.set(tabId, errorMsg);
  try {
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.set({ [`error_${tabId}`]: errorMsg });
    }
  } catch (_) {}
}

async function getPersistedTabState(tabId) {
  if (!tabId) return { verdict: null, error: null };
  let verdict = tabVerdicts.has(tabId) ? tabVerdicts.get(tabId) : null;
  let error = tabErrors.has(tabId) ? tabErrors.get(tabId) : null;
  try {
    if (chrome.storage && chrome.storage.session) {
      const vKey = `verdict_${tabId}`;
      const eKey = `error_${tabId}`;
      const res = await chrome.storage.session.get([vKey, eKey]);
      if (!verdict && res && res[vKey]) {
        verdict = res[vKey];
        tabVerdicts.set(tabId, verdict);
      }
      if (!error && res && res[eKey]) {
        error = res[eKey];
        tabErrors.set(tabId, error);
      }
    }
  } catch (_) {}
  return { verdict, error };
}

async function clearPersistedTabVerdict(tabId) {
  if (!tabId) return;
  tabVerdicts.delete(tabId);
  tabErrors.delete(tabId);
  try {
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.remove([`verdict_${tabId}`, `error_${tabId}`]);
    }
  } catch (_) {}
}

async function updateBadge(tabId, verdict) {
  if (!tabId || !verdict || !verdict.predicted_label) return;

  await persistTabVerdict(tabId, verdict);

  let badgeText = 'HUM';
  let badgeColor = '#10b981'; // green

  switch (verdict.predicted_label) {
    case 'AGENTIC_AI':
      badgeText = 'AI';
      badgeColor = '#8b5cf6'; // purple
      break;
    case 'TRADITIONAL_AUTOMATION':
      badgeText = 'BOT';
      badgeColor = '#ef4444'; // red
      break;
    case 'UNCERTAIN':
      badgeText = 'UNC';
      badgeColor = '#f59e0b'; // amber
      break;
    case 'HUMAN':
    default:
      badgeText = 'HUM';
      badgeColor = '#10b981'; // green
      break;
  }

  try {
    chrome.action.setBadgeText({ tabId, text: badgeText });
    chrome.action.setBadgeBackgroundColor({ tabId, color: badgeColor });
  } catch (_) {}
}

// Reset badge on full tab navigation
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    clearPersistedTabVerdict(tabId);
    try {
      chrome.action.setBadgeText({ tabId, text: '' });
    } catch (_) {}
  }
});

// Clean up badge and session storage when tab is closed
chrome.tabs.onRemoved.addListener((tabId) => {
  clearPersistedTabVerdict(tabId);
});

// Reliable MV3 SPA route-change notification (isolated-world pushState patching cannot intercept host JS)
if (chrome.webNavigation && chrome.webNavigation.onHistoryStateUpdated) {
  chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
    if (details.frameId === 0 && details.tabId) {
      try {
        chrome.tabs.sendMessage(details.tabId, { type: 'SPA_NAVIGATED', url: details.url }, () => {
          void chrome.runtime.lastError;
        });
      } catch (_) {}
    }
  });
}

// Unified message router
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender.tab ? sender.tab.id : null;

  if (message.type === 'GET_CACHED_VERDICT') {
    const targetTabId = message.tabId || tabId;
    getPersistedTabState(targetTabId).then(({ verdict, error }) => {
      sendResponse({ verdict: verdict || null, error: error || null });
    });
    return true;
  }

  if (message.type === 'CLEAR_TAB_VERDICT') {
    const targetTabId = message.tabId || tabId;
    clearPersistedTabVerdict(targetTabId).then(() => {
      try {
        if (targetTabId) chrome.action.setBadgeText({ tabId: targetTabId, text: '' });
      } catch (_) {}
      sendResponse({ cleared: true });
    });
    return true;
  }

  if (message.type === 'VERDICT_UPDATE') {
    (async () => {
      if (tabId && message.verdict) {
        await updateBadge(tabId, message.verdict);
      }
      sendResponse({ received: true });
    })();
    return true;
  }

  if (message.type === 'INGEST_TELEMETRY') {
    // Self-contained async execution that GUARANTEES sendResponse is always called
    (async () => {
      try {
        const baseHost = await getConfiguredHost();
        let endpoint = message.endpoint;
        if (!endpoint || isLoopbackUrl(endpoint)) {
          endpoint = `${baseHost}/api/v1/sessions`;
        }

        const payloadStr = JSON.stringify(message.payload);
        let resp = null;
        let fetchErr = null;

        const { siteApiKey } = await getConfiguredApiKeys();
        const reqHeaders = {
          'Content-Type': 'application/json',
          'X-Sentinel-Site-ID': 'site_chrome_extension'
        };
        if (siteApiKey) {
          reqHeaders['Authorization'] = `Bearer ${siteApiKey}`;
        }

        try {
          resp = await fetchWithTimeout(endpoint, {
            method: 'POST',
            headers: reqHeaders,
            body: payloadStr
          });
        } catch (e1) {
          fetchErr = e1;
          if (isLoopbackUrl(endpoint)) {
            try {
              resp = await fetchWithTimeout(getLoopbackFallbackUrl(endpoint), {
                method: 'POST',
                headers: reqHeaders,
                body: payloadStr
              });
              fetchErr = null;
            } catch (e2) {
              fetchErr = e2;
            }
          }
        }

        if (resp && resp.ok) {
          const data = await resp.json();
          if (tabId && data) {
            await updateBadge(tabId, data);
          }
          sendResponse({ success: true, verdict: data });
        } else if (resp) {
          const errText = await resp.text();
          const msg = resp.status === 403
            ? 'Extension not allowed by server yet. Set EXTENSION_ALLOWED_ORIGINS in Railway to this extension ID, then redeploy.'
            : `API ${resp.status}: ${errText.slice(0, 140) || resp.statusText || 'Request failed'}`;
          console.warn('[SentinelTrace SW] Server returned error ' + resp.status + ':', errText);
          if (tabId) await persistTabError(tabId, msg);
          sendResponse({ success: false, status: resp.status, error: msg });
        } else {
          const msg = (fetchErr && fetchErr.name === 'AbortError')
            ? 'Backend request timed out'
            : ((fetchErr && fetchErr.message) || 'Network connection failed');
          console.warn('[SentinelTrace SW] Fetch failed to reach server:', fetchErr);
          if (tabId) await persistTabError(tabId, msg);
          sendResponse({ success: false, error: msg });
        }
      } catch (fatalErr) {
        const msg = fatalErr.message || 'Internal extension error';
        console.error('[SentinelTrace SW] Fatal exception in ingest handler:', fatalErr);
        if (tabId) await persistTabError(tabId, msg);
        sendResponse({ success: false, error: msg });
      }
    })();

    return true;
  }

  if (message.type === 'SUBMIT_FEEDBACK' || message.type === 'CHECK_FEEDBACK') {
    (async () => {
      try {
        const baseHost = await getConfiguredHost();
        const { adminApiKey } = await getConfiguredApiKeys();
        const path = `/api/v1/sessions/${encodeURIComponent(message.sessionId)}/feedback`;
        const primaryUrl = `${baseHost}${path}`;
        const headers = {
          'Content-Type': 'application/json',
          'X-Sentinel-Site-ID': 'site_chrome_extension'
        };
        if (adminApiKey) {
          headers['X-Admin-Key'] = adminApiKey;
        }
        const isPost = message.type === 'SUBMIT_FEEDBACK';
        const opts = isPost
          ? { method: 'POST', headers, body: JSON.stringify(message.payload || {}) }
          : { method: 'GET', headers };

        let resp = null;
        try {
          resp = await fetchWithTimeout(primaryUrl, opts);
        } catch (err) {
          if (isLoopbackUrl(primaryUrl)) {
            resp = await fetchWithTimeout(getLoopbackFallbackUrl(primaryUrl), opts);
          } else {
            throw err;
          }
        }

        if (resp && resp.ok) {
          const data = await resp.json();
          sendResponse({ success: true, data });
        } else {
          const errText = resp ? await resp.text().catch(() => '') : '';
          sendResponse({
            success: false,
            status: resp ? resp.status : 0,
            error: resp ? `API ${resp.status}${errText ? ': ' + errText.slice(0, 120) : ''}` : 'Feedback request failed'
          });
        }
      } catch (err) {
        const msg = (err && err.name === 'AbortError')
          ? 'Feedback request timed out'
          : ((err && err.message) || 'Feedback error');
        sendResponse({ success: false, error: msg });
      }
    })();
    return true;
  }

  return false;
});
