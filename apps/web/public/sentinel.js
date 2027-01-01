/**
 * Sentinel Behavioral Intelligence SDK — v1.4.6
 * Unified, zero-dependency embeddable telemetry collector for AI agent and bot detection.
 *
 * Architecture:
 *   - Page-visit identity model: 1 session_id = 1 page visit.
 *   - Isolated per-visit state lifecycle: route transitions cannot mutate or corrupt events.
 *   - Reliable delta transmission: in-flight chunk kept immutable until server acknowledgement.
 *   - Chain identity: a visit is previous_visit_id only after backend
 *     acknowledgement (HTTP ok). In-flight, sendBeacon-queued, failed
 *     and timed-out chunks never advance the chain.
 *   - Automatic retry: re-sends exact same payload with same seq on network drop or 429/5xx.
 *   - Malformed chunk handling: drops 4xx client errors (e.g. 422) with warning to prevent infinite loops.
 *   - Timeout resilience: 10s fetch timeout ensures sender lock never gets stuck.
 *   - Single collector ownership lock via documentElement.dataset.wsOwner.
 *   - Keystroke hold tracking per e.code, e.repeat filtering, paste detection.
 *   - URL privacy: transmits pathname only by default; query tokens and hash fragments omitted.
 *
 * Privacy Guarantees:
 *   - NEVER records keystroke characters, key codes, or form inputs.
 *   - NEVER captures or interacts with type="password" or data-private fields.
 *   - Consent is required by default and is scoped per site. Identifiers
 *     are created only after consent and removed on decline.
 *   - Behavioural telemetry can be personal data; site operators must
 *     disclose it accurately and obtain any legally required consent.
 */

(function (window, document) {
  'use strict';

  const SDK_VERSION = '1.4.6';

  // Guard 1: Only run in top-level context (never in iframes)
  if (window.top !== window.self) return;

  // Guard 2a: Single SDK load. Ownership (Guard 2) is only claimed after
  // consent, so without this a page that embeds the snippet twice created
  // two SDK instances before consent: two consent banners, two page-visit
  // session_ids, and duplicate session records for one visit.
  if (window.__SENTINEL_SDK_LOADED__) return;
  window.__SENTINEL_SDK_LOADED__ = true;

  // Guard 2: Single collector lock.
  // Prevent multiple SDK instances on the same page while allowing SDK to override extension.
  if (window.__WEBSENSE_COLLECTOR_ACTIVE__ || document.documentElement.dataset.wsOwner === 'sdk') {
    return;
  }

  function claimSdkOwnership() {
    if (window.__WEBSENSE_COLLECTOR_ACTIVE__) return;
    document.documentElement.dataset.wsOwner = 'sdk';
    window.__WEBSENSE_COLLECTOR_ACTIVE__ = true;
    try {
      window.dispatchEvent(new CustomEvent('ws:collector_activated', { detail: { owner: 'sdk', timestamp: Date.now() } }));
      window.dispatchEvent(new CustomEvent('ws:claimed', { detail: { owner: 'sdk' } }));
      window.postMessage({ type: 'WEBSENSE_SDK_ACTIVATED' }, '*');
    } catch (_) {}
  }

  // 1. Discover configuration from script tag
  const currentScript = document.currentScript || (function () {
    const scripts = document.getElementsByTagName('script');
    for (let i = scripts.length - 1; i >= 0; i--) {
      const src = scripts[i].src || '';
      if (src.includes('sentinel.js') || src.includes('collector.js')) {
        return scripts[i];
      }
    }
    return null;
  })();

  const scriptSrc = currentScript ? currentScript.src : '';
  let defaultEndpoint = '/api/v1/sessions';
  if (scriptSrc && scriptSrc.startsWith('http')) {
    try {
      const url = new URL(scriptSrc);
      defaultEndpoint = url.origin + '/api/v1/sessions';
    } catch (_) {}
  }

  const siteId = (currentScript && currentScript.getAttribute('data-site-id')) ||
    (document.body && document.body.dataset.siteId) ||
    'site_meridian_prod';

  const apiEndpoint = (currentScript && currentScript.getAttribute('data-endpoint')) || defaultEndpoint;
  let currentTask = (currentScript && currentScript.getAttribute('data-task')) ||
    (document.body && document.body.dataset.task) ||
    'general';

  const requireConsent = !(currentScript && currentScript.getAttribute('data-require-consent') === 'false');
  // The SDK renders its own consent banner by default: an embed snippet
  // alone must be enough for a visitor to grant/decline, otherwise
  // consent-gated collection can never start on a customer site that has
  // no banner of its own. Sites with their own notice (which calls
  // Sentinel.grantConsent()/declineConsent()) opt out with
  // data-consent-banner="false".
  const showConsentBanner = !(currentScript && currentScript.getAttribute('data-consent-banner') === 'false');

  // 2. Constants & Storage Keys
  // Consent is per site: granting on one customer site must not silently
  // grant collection on another site in the same browser.
  const CONSENT_KEYS = ['ws_sentinel_consent_' + siteId];
  const VISITOR_KEY = 'ws_visitor_id';
  const JOURNEY_KEY = 'ws_journey_id';
  const JOURNEY_TIME_KEY = 'ws_journey_last_active';
  const TAB_KEY = 'ws_tab_id';
  const PREV_VISIT_KEY = 'ws_prev_visit_id';
  const PREV_VISIT_JOURNEY_KEY = 'ws_prev_visit_journey_id';
  const PENDING_PREV_VISIT_KEY = 'ws_pending_prev_visit_id';
  const PENDING_PREV_JOURNEY_KEY = 'ws_pending_prev_journey_id';

  const MOUSE_THROTTLE_MS = 25;
  const SCROLL_THROTTLE_MS = 50;
  const MAX_MOUSE_DELTA = 500;
  const MAX_KEYBOARD_DELTA = 200;
  const MAX_SCROLL_DELTA = 150;
  const MAX_CLICK_DELTA = 50;
  const INACTIVITY_GAP_MS = 60000; // 60s inactivity = idle
  const JOURNEY_MAX_IDLE_MS = 30 * 60 * 1000; // 30 min tab idle ends journey
  const FLUSH_TIMEOUT_MS = parseInt((currentScript && currentScript.getAttribute('data-flush-timeout-ms')) || '10000', 10) || 10000;
  const PREDECESSOR_AWAIT_MS = parseInt((currentScript && currentScript.getAttribute('data-predecessor-await-ms')) || '3000', 10) || 3000;
  const PRESENCE_FLUSH_MS = parseInt((currentScript && currentScript.getAttribute('data-presence-flush-ms')) || '2000', 10) || 2000;

  function generateId(prefix) {
    return prefix + '_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 9);
  }

  // 3. Persistent Visitor ID & Tab Journey ID (created only after consent)
  let visitorId = null;
  let tabId = null;

  function ensureIdentity() {
    if (!consentGranted) return false;
    if (!visitorId) {
      try {
        visitorId = localStorage.getItem(VISITOR_KEY);
        if (!visitorId) {
          visitorId = generateId('vis');
          localStorage.setItem(VISITOR_KEY, visitorId);
        }
      } catch (_) {
        visitorId = generateId('vis');
      }
    }
    if (!tabId) {
      try {
        tabId = sessionStorage.getItem(TAB_KEY);
        if (!tabId) {
          tabId = 'tab_' + (window.crypto && crypto.randomUUID ? crypto.randomUUID().replace(/-/g, '').slice(0, 16) : generateId('tab').slice(4));
          sessionStorage.setItem(TAB_KEY, tabId);
        }
      } catch (_) {
        tabId = generateId('tab');
      }
    }
    return true;
  }

  function getJourneyId() {
    if (!ensureIdentity()) return null;
    const now = Date.now();
    try {
      const lastActive = parseInt(sessionStorage.getItem(JOURNEY_TIME_KEY) || '0', 10);
      let jid = sessionStorage.getItem(JOURNEY_KEY);
      if (!jid || (now - lastActive > JOURNEY_MAX_IDLE_MS)) {
        jid = generateId('jny');
        sessionStorage.setItem(JOURNEY_KEY, jid);
        // A previous-visit link belongs to the journey that persisted
        // it; never carry it across a journey boundary.
        sessionStorage.removeItem(PREV_VISIT_KEY);
        sessionStorage.removeItem(PREV_VISIT_JOURNEY_KEY);
        sessionStorage.removeItem(PENDING_PREV_VISIT_KEY);
        sessionStorage.removeItem(PENDING_PREV_JOURNEY_KEY);
      }
      sessionStorage.setItem(JOURNEY_TIME_KEY, String(now));
      return jid;
    } catch (_) {
      return generateId('jny');
    }
  }

  // 4. Consent State
  function checkConsent() {
    if (!requireConsent) return true;
    for (let i = 0; i < CONSENT_KEYS.length; i++) {
      try {
        const val = localStorage.getItem(CONSENT_KEYS[i]);
        if (val === 'granted') return true;
        if (val === 'declined') return false;
      } catch (_) {}
    }
    return false;
  }

  function consentChoice() {
    if (!requireConsent) return 'granted';
    for (let i = 0; i < CONSENT_KEYS.length; i++) {
      try {
        const val = localStorage.getItem(CONSENT_KEYS[i]);
        if (val === 'granted' || val === 'declined') return val;
      } catch (_) {}
    }
    return null;
  }

  let consentGranted = checkConsent();
  if (consentGranted) {
    ensureIdentity();
    claimSdkOwnership();
  }

  // 5. Page Visit State Factory (Encapsulated State Object)
  // Visit definition: a full-page load, or an SPA pathname transition,
  // creates one page visit. In-page state, query-string and hash
  // changes, and re-selecting the same pathname, do not. A visit is
  // recorded (persisted server-side) once a chunk is acknowledged.
  // A zero-interaction visit still sends its final chunk so the
  // journey has no silent gap; until ack it is pending, not chainable.
  // Every visit carries one genuine page_view navigation event in its
  // first chunk: a presence-only final visit (Gate 2 run008 /dashboard)
  // otherwise persisted with 0 stored events and could not be exported
  // as evidence. page_view is navigation evidence, not interaction;
  // the server excludes it from classification features.
  function createPageVisit(prevVisitId, task) {
    const sid = generateId('st');
    // Do NOT write PREV_VISIT_KEY here: identity is only chainable
    // after first successful persistence (see markVisitPersisted).
    return {
      sessionId: sid,
      previousVisitId: prevVisitId,
      // Bound at creation, not read at flush time: an SPA transition
      // must not re-attribute the old visit to the new route/journey.
      journeyId: consentGranted ? getJourneyId() : null,
      pagePath: location.pathname,
      pageUrl: (location.origin + location.pathname).slice(0, 512),
      // persisted == backend-acknowledged (HTTP ok) at least once.
      // In-flight / beacon-queued / failed sends do NOT set this.
      persisted: false,
      finalSettled: false,
      retryAttempts: 0,
      sendPromise: null,
      predecessorVisit: null,
      predecessorPromise: null,
      pendingPreviousVisitId: null,
      chainIncomplete: false,
      beaconQueued: false,
      task: task || currentTask,
      transmissionSeq: 1,
      startTime: performance.now(),
      absoluteStartTime: Date.now(),
      firstEventTime: null,
      lastEventTime: null,
      accumulatedIdleMs: 0,

      // Delta buffers for freshly captured events
      pendingMouse: [],
      pendingKeyboard: [],
      pendingScroll: [],
      pendingClicks: [],
      pendingActions: [{
        action: 'page_view',
        t: 0,
        details: { page_path: location.pathname },
      }],

      // Active keystrokes map (e.code -> { elapsed, pressTime })
      activeKeyCodes: new Map(),

      // Event signal flags
      totalEventsCount: 0,
      hasSignificantSignal: false,

      // In-flight transmission tracking (P2 & P3 fix)
      inFlight: null,
      isSending: false,
      latestVerdict: null,
      isFinalized: false,
    };
  }

  const initialPreviousVisitId = (function () {
    if (!consentGranted) return null;
    try {
      const prev = sessionStorage.getItem(PREV_VISIT_KEY);
      const prevJourney = sessionStorage.getItem(PREV_VISIT_JOURNEY_KEY);
      // Legacy/stale links without a matching journey are not chained:
      // they may name a suppressed or previous-journey visit.
      if (!prev || !prevJourney || prevJourney !== getJourneyId()) return null;
      return prev;
    } catch (_) {
      return null;
    }
  })();

  function markVisitPersisted(visit) {
    if (!visit || visit.persisted) return;
    visit.persisted = true;
    if (!consentGranted) return;
    try {
      if (sessionStorage.getItem(PENDING_PREV_VISIT_KEY) === visit.sessionId) {
        sessionStorage.removeItem(PENDING_PREV_VISIT_KEY);
        sessionStorage.removeItem(PENDING_PREV_JOURNEY_KEY);
      }
      // Never move the stored chain backwards: a late retry ack for
      // an old visit must not overwrite a successor already acked.
      const stored = sessionStorage.getItem(PREV_VISIT_KEY);
      if (stored && stored !== visit.sessionId &&
          stored !== (visit.previousVisitId || null) &&
          currentVisit && currentVisit.sessionId !== visit.sessionId) {
        return;
      }
      sessionStorage.setItem(PREV_VISIT_KEY, visit.sessionId);
      if (visit.journeyId) {
        sessionStorage.setItem(PREV_VISIT_JOURNEY_KEY, visit.journeyId);
      }
    } catch (_) {}
  }

  // The visit a successor may chain to right now: only a
  // backend-acknowledged visit. In-flight, beacon-queued, failed,
  // timed-out and suppressed zero-interaction visits are skipped;
  // the successor chains to that visit's own predecessor instead.
  // If the predecessor's final flush later gets acknowledged before
  // the successor assembles its first payload, the successor's
  // previous_visit_id is upgraded (see flushTelemetry).
  function chainablePreviousId(visit) {
    if (!visit) return null;
    if (visit.persisted) return visit.sessionId;
    return visit.previousVisitId || null;
  }

  function willAttemptSend(visit) {
    // Every consented visit attempts a final send, including
    // zero-interaction visits (empty final chunk = honest presence).
    return Boolean(visit && consentGranted);
  }

  function rememberPendingPredecessor(visit) {
    if (!visit || visit.persisted || !consentGranted) return;
    try {
      sessionStorage.setItem(PENDING_PREV_VISIT_KEY, visit.sessionId);
      if (visit.journeyId) sessionStorage.setItem(PENDING_PREV_JOURNEY_KEY, visit.journeyId);
    } catch (_) {}
  }

  let currentVisit = createPageVisit(initialPreviousVisitId, currentTask);
  if (consentGranted) {
    try {
      const pending = sessionStorage.getItem(PENDING_PREV_VISIT_KEY);
      const pendingJourney = sessionStorage.getItem(PENDING_PREV_JOURNEY_KEY);
      if (pending && pendingJourney && pendingJourney === currentVisit.journeyId &&
          pending !== initialPreviousVisitId) {
        // Previous page ended with beacon-queued/unacked final chunk.
        // Queued is not persisted: keep last acked predecessor, but
        // report the pending visit honestly instead of silently skipping.
        currentVisit.pendingPreviousVisitId = pending;
        currentVisit.chainIncomplete = true;
      }
    } catch (_) {}
  }
  let listenersAttached = false;
  let lastMouseMoveTime = 0;
  let lastScrollTime = 0;
  let lastKeyDownTime = 0;
  let lastTrustedKeyDownAt = 0;
  let lastTrustedPasteAt = 0;
  const knownInputLengths = new WeakMap();
  const lastProgrammaticInputAt = new WeakMap();

  function isSensitiveField(target) {
    if (!target) return false;
    if (target.type === 'password') return true;
    if (target.dataset && target.dataset.private === 'true') return true;
    if (typeof target.getAttribute === 'function' && target.getAttribute('data-private') === 'true') return true;
    return false;
  }

  function getTargetTextLength(target) {
    if (!target) return 0;
    if (typeof target.value === 'string') return target.value.length;
    if (target.isContentEditable && typeof target.textContent === 'string') return target.textContent.length;
    return 0;
  }

  function recordActivity(visit) {
    if (!visit) return;
    const now = performance.now();
    if (visit.firstEventTime === null) {
      visit.firstEventTime = now;
    } else if (visit.lastEventTime !== null) {
      const gap = now - visit.lastEventTime;
      if (gap > INACTIVITY_GAP_MS) {
        visit.accumulatedIdleMs += gap;
      }
    }
    visit.lastEventTime = now;
    if (consentGranted) {
      try {
        sessionStorage.setItem(JOURNEY_TIME_KEY, String(Date.now()));
      } catch (_) {}
    }
  }

  function getActiveDurationMs(visit) {
    if (!visit || visit.firstEventTime === null || visit.lastEventTime === null) return 0;
    return Math.max(0, Math.round((visit.lastEventTime - visit.firstEventTime) - visit.accumulatedIdleMs));
  }

  // 6. Browser Signals & Client Context
  let lastPointerType = (('ontouchstart' in window) || (navigator.maxTouchPoints > 0)) ? 'touch' : 'mouse';

  function getBrowserSignals() {
    return {
      webdriver: Boolean(navigator.webdriver),
      pointer_type: lastPointerType,
      screen_width: window.screen ? window.screen.width : 1920,
      screen_height: window.screen ? window.screen.height : 1080,
      viewport_width: window.innerWidth || 1280,
      viewport_height: window.innerHeight || 720,
      device_pixel_ratio: window.devicePixelRatio || 1.0,
      touch_support: ('ontouchstart' in window) || (navigator.maxTouchPoints > 0),
      hardware_concurrency: navigator.hardwareConcurrency || 4,
      platform: navigator.platform || 'unknown',
      language: navigator.language || 'en-US',
      user_agent: navigator.userAgent || '',
      timezone_offset: new Date().getTimezoneOffset(),
    };
  }

  function getClientContext(visit) {
    ensureIdentity();
    let referrerPath = '';
    try {
      if (document.referrer) {
        referrerPath = new URL(document.referrer).pathname;
      }
    } catch (_) {}

    return {
      tab_id: tabId || '',
      page_path: visit ? visit.pagePath : location.pathname,
      page_title: (currentScript && currentScript.getAttribute('data-collect-page-title') === 'true') ? (document.title || '').slice(0, 256) : '',
      // URL privacy (P11): transmit clean origin + pathname without sensitive query parameters or hashes
      page_url: visit ? visit.pageUrl : (location.origin + location.pathname).slice(0, 512),
      page_host: location.origin,
      referrer_path: referrerPath,
      visibility_state: document.visibilityState,
      transmission_seq: visit ? visit.transmissionSeq : 1,
      sdk_version: 'sentinel-' + SDK_VERSION,
      collector: 'sdk',
      chain_status: visit && visit.chainIncomplete ? 'incomplete_predecessor_unacked' : 'complete',
      pending_previous_visit_id: visit && visit.chainIncomplete ? (visit.pendingPreviousVisitId || '') : '',
    };
  }

  // 7. Event Listeners
  function attachListeners() {
    if (listenersAttached || !consentGranted) return;
    listenersAttached = true;

    // Pointer type tracking (mouse | touch | pen) for mobile/a11y false-positive protection
    window.addEventListener('pointerdown', function (e) {
      if (e && e.pointerType) lastPointerType = e.pointerType;
    }, { passive: true });
    window.addEventListener('touchstart', function () {
      lastPointerType = 'touch';
    }, { passive: true });

    // Mouse dynamics
    window.addEventListener('mousemove', function (e) {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      const now = performance.now();
      if (now - lastMouseMoveTime < MOUSE_THROTTLE_MS) return;
      lastMouseMoveTime = now;
      recordActivity(currentVisit);

      if (currentVisit.pendingMouse.length < MAX_MOUSE_DELTA) {
        currentVisit.pendingMouse.push({
          x: Math.round(e.clientX),
          y: Math.round(e.clientY),
          t: Math.round(now - currentVisit.startTime),
          type: 'move',
        });
        currentVisit.totalEventsCount++;
        if (currentVisit.pendingMouse.length >= 5) currentVisit.hasSignificantSignal = true;
      }
    }, { passive: true });

    // Click dynamics
    window.addEventListener('click', function (e) {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      const now = performance.now();
      recordActivity(currentVisit);

      const target = e.target;
      let category = 'general';

      if (target && target.closest) {
        if (target.closest("button, .btn, [role='button'], input[type='submit']")) category = 'button';
        else if (target.closest("input, textarea, select")) category = 'input';
        else if (target.closest("a, nav")) category = 'navigation';
        else if (target.closest(".add-cart-btn, #checkout-btn, .flight-card")) category = 'task_action';
      }

      if (currentVisit.pendingClicks.length < MAX_CLICK_DELTA) {
        currentVisit.pendingClicks.push({
          x: Math.round(e.clientX),
          y: Math.round(e.clientY),
          t: Math.round(now - currentVisit.startTime),
          target_category: category,
          is_trusted: Boolean(e.isTrusted),
        });
        currentVisit.totalEventsCount++;
        currentVisit.hasSignificantSignal = true;
      }
    }, { passive: true, capture: true });

    document.addEventListener('focusin', function (e) {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      if (e.target && !isSensitiveField(e.target)) {
        knownInputLengths.set(e.target, getTargetTextLength(e.target));
      }
    }, { passive: true, capture: true });

    // Programmatic DOM input detection (timing, inputType, isTrusted, length_delta ONLY — never text)
    function recordInputMetadata(e) {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      const target = e.target;
      if (isSensitiveField(target)) return;

      const now = performance.now();
      const isTrusted = Boolean(e.isTrusted);
      const inputType = typeof e.inputType === 'string' ? e.inputType.slice(0, 48) : '';

      let lengthDelta = 0;
      if (e.type === 'beforeinput') {
        knownInputLengths.set(target, getTargetTextLength(target));
        lengthDelta = typeof e.data === 'string' ? e.data.length : 0;
      } else {
        const prevLen = knownInputLengths.has(target) ? knownInputLengths.get(target) : 0;
        const currLen = getTargetTextLength(target);
        lengthDelta = currLen - prevLen;
        knownInputLengths.set(target, currLen);
      }

      const recentHumanKey = isTrusted && (now - lastTrustedKeyDownAt <= 150);
      const recentHumanPaste = isTrusted && (now - lastTrustedPasteAt <= 250);
      const isMultiCharInsert = Math.abs(lengthDelta) > 1 && !recentHumanKey && !recentHumanPaste;
      const isProgrammatic = !isTrusted || isMultiCharInsert;
      if (!isProgrammatic) return;

      const prevLogTime = lastProgrammaticInputAt.get(target);
      if (e.type === 'input' && typeof prevLogTime === 'number' && (now - prevLogTime) < 25) return;
      lastProgrammaticInputAt.set(target, now);

      recordActivity(currentVisit);
      if (currentVisit.pendingKeyboard.length < MAX_KEYBOARD_DELTA) {
        currentVisit.pendingKeyboard.push({
          t: Math.round(now - currentVisit.startTime),
          interval: 0,
          hold: 0,
          is_paste: Boolean(inputType && inputType.toLowerCase().includes('paste')),
          is_trusted: isTrusted,
          is_programmatic: true,
          input_type: inputType || (isTrusted ? 'programmatic_insert' : 'synthetic_value_set'),
          length_delta: lengthDelta,
        });
        currentVisit.totalEventsCount++;
        currentVisit.hasSignificantSignal = true;
      }
    }

    document.addEventListener('beforeinput', recordInputMetadata, { passive: true, capture: true });
    document.addEventListener('input', recordInputMetadata, { passive: true, capture: true });

    // Keyboard dynamics (Timing ONLY — NO key names or characters stored)
    window.addEventListener('keydown', function (e) {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      if (isSensitiveField(e.target)) return;
      if (e.repeat) return; // Discard auto-repeat events

      const now = performance.now();
      const isTrusted = Boolean(e.isTrusted);
      if (isTrusted) lastTrustedKeyDownAt = now;
      recordActivity(currentVisit);
      const elapsed = Math.round(now - currentVisit.startTime);
      const interval = lastKeyDownTime > 0 ? Math.round(now - lastKeyDownTime) : 0;
      lastKeyDownTime = now;

      const code = e.code || ('k_' + Math.random().toString(36).slice(2, 6));
      currentVisit.activeKeyCodes.set(code, { elapsed: elapsed, pressTime: now });

      if (currentVisit.pendingKeyboard.length < MAX_KEYBOARD_DELTA) {
        currentVisit.pendingKeyboard.push({
          t: elapsed,
          interval: interval,
          hold: 0,
          is_paste: false,
          is_trusted: isTrusted,
          is_programmatic: !isTrusted,
          _code: code,
        });
        currentVisit.totalEventsCount++;
        currentVisit.hasSignificantSignal = true;
      }
    }, { passive: true, capture: true });

    window.addEventListener('keyup', function (e) {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      if (isSensitiveField(e.target)) return;

      const now = performance.now();
      const code = e.code;
      if (code && currentVisit.activeKeyCodes.has(code)) {
        const item = currentVisit.activeKeyCodes.get(code);
        currentVisit.activeKeyCodes.delete(code);
        const holdDuration = Math.max(0, Math.round(now - item.pressTime));

        for (let i = currentVisit.pendingKeyboard.length - 1; i >= 0; i--) {
          if (currentVisit.pendingKeyboard[i]._code === code) {
            currentVisit.pendingKeyboard[i].hold = holdDuration;
            break;
          }
        }
      }
    }, { passive: true, capture: true });

    // Paste event flag (content stripped)
    window.addEventListener('paste', function (e) {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      if (isSensitiveField(e.target)) return;
      const now = performance.now();
      const isTrusted = Boolean(e.isTrusted);
      if (isTrusted) lastTrustedPasteAt = now;
      recordActivity(currentVisit);
      currentVisit.pendingKeyboard.push({
        t: Math.round(now - currentVisit.startTime),
        interval: 0,
        hold: 0,
        is_paste: true,
        is_trusted: isTrusted,
        is_programmatic: !isTrusted,
      });
      currentVisit.totalEventsCount++;
    }, { passive: true, capture: true });

    // Scroll dynamics
    window.addEventListener('scroll', function () {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      const now = performance.now();
      if (now - lastScrollTime < SCROLL_THROTTLE_MS) return;
      lastScrollTime = now;
      recordActivity(currentVisit);

      if (currentVisit.pendingScroll.length < MAX_SCROLL_DELTA) {
        const scrollY = window.scrollY || window.pageYOffset || 0;
        const lastY = currentVisit.pendingScroll.length > 0
          ? currentVisit.pendingScroll[currentVisit.pendingScroll.length - 1].scroll_y
          : scrollY;

        currentVisit.pendingScroll.push({
          t: Math.round(now - currentVisit.startTime),
          scroll_y: Math.round(scrollY),
          delta_y: Math.round(scrollY - lastY),
        });
        currentVisit.totalEventsCount++;
        if (currentVisit.pendingScroll.length >= 2) currentVisit.hasSignificantSignal = true;
      }
    }, { passive: true });
  }

  // 8. Payload Assembly & Reliable Transmission (P2 & P3 Solution)
  function assemblePayload(visit, seq, isFinal, events) {
    const now = performance.now();
    const durationMs = Math.max(0, Math.round(now - visit.startTime));

    // Strip private internal metadata (_code) from keyboard events while preserving trust/injection flags
    const cleanKeyboard = events.keyboard.map(function (k) {
      const item = {
        t: k.t,
        interval: k.interval,
        hold: k.hold,
        is_paste: k.is_paste,
        is_trusted: k.is_trusted !== undefined ? Boolean(k.is_trusted) : true,
        is_programmatic: Boolean(k.is_programmatic),
      };
      if (k.input_type) item.input_type = k.input_type;
      if (typeof k.length_delta === 'number') item.length_delta = k.length_delta;
      return item;
    });

    return {
      session_id: visit.sessionId,
      page_visit_id: visit.sessionId,
      journey_id: visit.journeyId || getJourneyId(),
      previous_visit_id: visit.previousVisitId,
      pending_previous_visit_id: visit.chainIncomplete ? visit.pendingPreviousVisitId : null,
      chain_status: visit.chainIncomplete ? 'incomplete_predecessor_unacked' : 'complete',
      site_id: siteId,
      visitor_id: visitorId || '',
      task: visit.task,
      seq: seq,
      final: Boolean(isFinal),
      start_time: visit.absoluteStartTime,
      end_time: visit.absoluteStartTime + durationMs,
      duration_ms: durationMs,
      active_duration_ms: getActiveDurationMs(visit),
      data_source: 'realtime_sdk',
      client_context: getClientContext(visit),
      browser_signals: getBrowserSignals(),
      mouse_events: events.mouse,
      keyboard_events: cleanKeyboard,
      scroll_events: events.scroll,
      click_events: events.clicks,
      task_actions: events.actions,
    };
  }

  function hasInteractionToSend(visit) {
    if (!visit) return false;
    return (
      visit.pendingMouse.length > 0 ||
      visit.pendingKeyboard.length > 0 ||
      visit.pendingScroll.length > 0 ||
      visit.pendingClicks.length > 0 ||
      visit.pendingActions.length > 0
    );
  }

  // A visit that is still current (journey's last visit so far) must
  // persist promptly, not only on transition/pagehide: a zero-
  // interaction final visit otherwise never sends while the tab
  // stays open (Gate 2 r1s2 replacement: 4/5 visits, final missing).
  function schedulePresenceFlush(visit) {
    if (!visit || visit.persisted || visit.isFinalized) return;
    setTimeout(function () {
      if (visit === currentVisit && !visit.persisted && !visit.isFinalized) {
        flushTelemetry(visit, false);
      }
    }, PRESENCE_FLUSH_MS);
  }

  function scheduleFinalRetry(visit) {
    if (!visit || !visit.isFinalized || visit.finalSettled) return;
    if (visit.retryAttempts >= 3) return;
    visit.retryAttempts++;
    setTimeout(function () { flushTelemetry(visit, true); }, 1000);
  }

  async function flushTelemetry(visit, isFinal, options) {
    if (!consentGranted || !visit) return null;
    options = options || {};
    // Unload path: cannot await an in-flight fetch. Beacon the exact
    // same unacknowledged payload (idempotent seq); queued is NOT
    // persisted, so no chain/seq advance.
    if (options.beacon && visit.isSending && visit.inFlight && navigator.sendBeacon) {
      try {
        if (navigator.sendBeacon(apiEndpoint, new Blob([visit.inFlight.bodyStr], { type: 'application/json' }))) {
          visit.beaconQueued = true; // queued != persisted/settled
          rememberPendingPredecessor(visit);
        }
      } catch (_) {}
      return null;
    }
    // Await an in-flight send instead of dropping this flush (final
    // flush during a periodic send must still send the final marker).
    if (visit.isSending && visit.sendPromise) {
      try { await visit.sendPromise; } catch (_) {}
      if (isFinal && !visit.finalSettled &&
          (visit.inFlight || hasInteractionToSend(visit) || visit.transmissionSeq > 1)) {
        return flushTelemetry(visit, true, options);
      }
      if (!isFinal && (visit.inFlight || hasInteractionToSend(visit))) {
        return flushTelemetry(visit, false, options);
      }
      return visit.latestVerdict;
    }
    // Before assembling the first payload, give the predecessor's
    // final flush a bounded chance to be acknowledged; only then may
    // this visit chain to it. On failure/timeout keep the earlier
    // acknowledged predecessor — never chain to an unacked visit.
    if (!visit.inFlight && visit.transmissionSeq === 1 && visit.predecessorPromise) {
      const pred = visit.predecessorVisit;
      const promise = visit.predecessorPromise;
      visit.predecessorPromise = null;
      visit.predecessorVisit = null;
      const deadline = Date.now() + PREDECESSOR_AWAIT_MS;
      try {
        await Promise.race([
          promise,
          new Promise(function (resolve) { setTimeout(resolve, PREDECESSOR_AWAIT_MS); }),
        ]);
        // A transient final-flush failure schedules an idempotent
        // retry; wait (bounded) for that retry's acknowledgement too.
        while (pred && !pred.persisted && pred.inFlight && !pred.finalSettled &&
               Date.now() < deadline) {
          await new Promise(function (resolve) { setTimeout(resolve, 50); });
        }
      } catch (_) {}
      if (pred && pred.persisted) {
        visit.previousVisitId = pred.sessionId;
        visit.pendingPreviousVisitId = null;
        visit.chainIncomplete = false;
      } else if (pred) {
        // Bounded wait expired / predecessor failed: do not silently
        // skip it. Keep last acked predecessor and mark incomplete.
        visit.pendingPreviousVisitId = pred.sessionId;
        visit.chainIncomplete = true;
        rememberPendingPredecessor(pred);
      }
    }
    const promise = doFlushTelemetry(visit, isFinal, options);
    visit.sendPromise = promise;
    try {
      return await promise;
    } finally {
      if (visit.sendPromise === promise) visit.sendPromise = null;
    }
  }

  async function doFlushTelemetry(visit, isFinal, options) {
    // Zero-interaction final visits DO send their chunk (carrying the
    // page_view navigation event): presence in the journey is real
    // evidence; suppressing it made successors silently skip a visit.
    // Consent still gates all sends. A non-final chunk with no
    // interaction is allowed once as presence for an unpersisted
    // visit; after ack, empty non-final sends stop.
    if (!hasInteractionToSend(visit) && !isFinal && !visit.inFlight && visit.persisted) return null;
    if (visit.isSending) return null;

    // Assemble new in-flight payload only if not currently waiting to retry an unacknowledged chunk.
    // Retry re-sends the exact same bodyStr with the same seq (idempotent).
    if (!visit.inFlight) {
      if (!hasInteractionToSend(visit) && !isFinal && visit.persisted) return null;

      const seq = visit.transmissionSeq;
      const deltaMouse = visit.pendingMouse.splice(0, visit.pendingMouse.length);
      const deltaKeyboard = visit.pendingKeyboard.splice(0, visit.pendingKeyboard.length);
      const deltaScroll = visit.pendingScroll.splice(0, visit.pendingScroll.length);
      const deltaClicks = visit.pendingClicks.splice(0, visit.pendingClicks.length);
      const deltaActions = visit.pendingActions.splice(0, visit.pendingActions.length);

      const payload = assemblePayload(visit, seq, isFinal, {
        mouse: deltaMouse,
        keyboard: deltaKeyboard,
        scroll: deltaScroll,
        clicks: deltaClicks,
        actions: deltaActions,
      });

      visit.inFlight = {
        seq: seq,
        payload: payload,
        bodyStr: JSON.stringify(payload),
        isFinal: Boolean(isFinal),
      };
    } else if (isFinal && !visit.inFlight.isFinal) {
      // A retry payload is immutable (same seq/body); the final marker
      // is sent as the next seq after this chunk is acknowledged.
    }

    const inFlight = visit.inFlight;

    // Beacon only on unload (options.beacon): queued != persisted.
    // Do not mark persisted, do not advance seq, keep inFlight so a
    // surviving page can retry the identical payload.
    if (options.beacon && navigator.sendBeacon) {
      try {
        const blob = new Blob([inFlight.bodyStr], { type: 'application/json' });
        if (navigator.sendBeacon(apiEndpoint, blob)) {
          visit.beaconQueued = true; // queued != persisted/settled
          rememberPendingPredecessor(visit);
          return null;
        }
      } catch (_) {}
    }

    visit.isSending = true;

    // Timeout guard: abort ensures isSending never gets permanently
    // stuck. Timeout is not an acknowledgement: no chain/seq advance.
    const controller = (typeof AbortController !== 'undefined') ? new AbortController() : null;
    const timeoutId = setTimeout(function () {
      if (controller) controller.abort();
    }, FLUSH_TIMEOUT_MS);

    try {
      const resp = await fetch(apiEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Sentinel-Site-ID': siteId,
        },
        body: inFlight.bodyStr,
        signal: controller ? controller.signal : undefined,
        keepalive: true,
      });

      clearTimeout(timeoutId);
      visit.isSending = false;

      if (resp.ok) {
        // Backend acknowledgement: only now is the visit persisted
        // and chainable, and only now does seq advance.
        markVisitPersisted(visit);
        if (inFlight.isFinal) visit.finalSettled = true;
        visit.transmissionSeq++;
        visit.inFlight = null;
        visit.retryAttempts = 0;

        let data = null;
        try { data = await resp.json(); } catch (_) {}
        if (!data) return null;
        visit.latestVerdict = data;

        // Broadcast verdict and live event counts to window observers (such as the Chrome Extension)
        window.postMessage({
          type: 'WEBSENSE_VERDICT_UPDATE',
          verdict: data,
          sessionId: visit.sessionId,
          pageVisitId: visit.sessionId,
          seq: inFlight.seq,
          events: {
            mouseTotal: visit.totalEventsCount || 0,
            keysTotal: 0,
            clicksTotal: 0,
            activeDurationMs: getActiveDurationMs(visit),
          },
        }, '*');

        // Active Mitigation Policy enforcement hook (ALLOW | CHALLENGE | BLOCK)
        if (data.action && data.action !== 'ALLOW') {
          window.dispatchEvent(new CustomEvent('sentinel:action', { detail: data }));
          if (data.action === 'BLOCK' && !document.getElementById('sentinel-block-banner')) {
            const banner = document.createElement('div');
            banner.id = 'sentinel-block-banner';
            banner.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:rgba(15,23,42,0.92);color:#fff;display:flex;align-items:center;justify-content:center;font-family:sans-serif;text-align:center;padding:24px;';
            var _label = String(data.predicted_label || 'UNCERTAIN').replace(/[<>&"']/g, '');
            var _risk = Number(data.risk_score) || 0;
            banner.innerHTML = '<div><h2 style="font-size:20px;font-weight:700;margin-bottom:8px;">Automated Activity Blocked</h2><p style="font-size:14px;color:#cbd5e1;">SentinelTrace policy engine flagged this session (' + _label + ', risk ' + _risk + '/100).</p></div>';
            if (document.body) document.body.appendChild(banner);
          }
        }

        return data;
      } else if (resp.status >= 400 && resp.status < 500 && resp.status !== 429) {
        // Permanent 4xx client rejection (e.g. 422 schema validation)
        // Log and drop this chunk so the client does not get stuck retrying forever.
        // Dropped is NOT persisted: no chain advance for this visit
        // unless a later chunk is acknowledged.
        console.warn('[SentinelTrace] Chunk seq ' + inFlight.seq + ' rejected by server (' + resp.status + '); dropping chunk.');
        if (inFlight.isFinal) visit.finalSettled = true;
        visit.transmissionSeq++;
        visit.inFlight = null;
        return null;
      } else {
        // 429 (Rate limited) or 5xx (Server error) - keep visit.inFlight
        // intact to retry the same payload with same seq. No advance.
        console.warn('[SentinelTrace] Transient failure (' + resp.status + ') for chunk seq ' + inFlight.seq + '; will retry.');
        scheduleFinalRetry(visit);
        return null;
      }
    } catch (err) {
      clearTimeout(timeoutId);
      visit.isSending = false;

      // Network offline, fetch aborted or timed out: not an ack.
      // Keep visit.inFlight intact for an idempotent retry.
      if (options.beacon && navigator.sendBeacon) {
        try {
          const blob = new Blob([inFlight.bodyStr], { type: 'application/json' });
          if (navigator.sendBeacon(apiEndpoint, blob)) {
            visit.beaconQueued = true;
            rememberPendingPredecessor(visit);
          }
        } catch (_) {}
      } else {
        scheduleFinalRetry(visit);
      }
      return null;
    }
  }

  // 9. Lifecycle Management (SPA, bfcache, Page Unload)
  function handlePageVisitTransition(newPath) {
    const oldVisit = currentVisit;

    // 1. Final-flush previous visit with fetch (page is alive on SPA
    // transition, so acknowledgement is possible — no beacon). The
    // promise is handed to the successor, whose first flush awaits
    // it (bounded) before deciding previous_visit_id.
    let finalPromise = null;
    if (oldVisit) {
      oldVisit.isFinalized = true;
      if (willAttemptSend(oldVisit)) {
        finalPromise = flushTelemetry(oldVisit, true);
      }
    }

    // 2. Instantiate completely isolated NEW visit state (P3 fix).
    // Chain only to a backend-acknowledged visit right now; an
    // unacked/suppressed old visit is skipped unless its final flush
    // is acknowledged before the successor's first payload.
    const prevId = chainablePreviousId(oldVisit);
    currentVisit = createPageVisit(prevId, currentTask);
    if (oldVisit && finalPromise && !oldVisit.persisted) {
      currentVisit.predecessorVisit = oldVisit;
      currentVisit.predecessorPromise = finalPromise;
      currentVisit.pendingPreviousVisitId = oldVisit.sessionId;
      currentVisit.chainIncomplete = true; // until ack proves complete
    }
    schedulePresenceFlush(currentVisit);
  }

  // SPA Route Change Interception (pushState / replaceState / popstate)
  let lastPathname = location.pathname;

  function checkPathChange() {
    if (location.pathname !== lastPathname) {
      lastPathname = location.pathname;
      handlePageVisitTransition(location.pathname);
    }
  }

  const origPushState = history.pushState;
  if (origPushState) {
    history.pushState = function () {
      origPushState.apply(history, arguments);
      checkPathChange();
    };
  }

  const origReplaceState = history.replaceState;
  if (origReplaceState) {
    history.replaceState = function () {
      origReplaceState.apply(history, arguments);
      checkPathChange();
    };
  }

  window.addEventListener('popstate', checkPathChange);

  // Back-Forward Cache (bfcache) restore
  window.addEventListener('pageshow', function (e) {
    if (e.persisted) {
      handlePageVisitTransition(location.pathname);
    }
  });

  // Visibility and Pagehide Lifecycle
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'hidden' && currentVisit) {
      flushTelemetry(currentVisit, false);
    }
  });

  window.addEventListener('pagehide', function () {
    if (currentVisit && !currentVisit.isFinalized) {
      // Unload: beacon is the only option; queued != persisted, so
      // this visit does not advance the stored chain.
      flushTelemetry(currentVisit, true, { beacon: true });
    }
  });

  // Periodic delta flush every 5 seconds if interaction has occurred or retry is pending
  setInterval(function () {
    if (document.visibilityState === 'visible' && currentVisit) {
      if (hasInteractionToSend(currentVisit) || currentVisit.inFlight || !currentVisit.persisted) {
        flushTelemetry(currentVisit, false);
      }
    }
  }, 5000);


  // 9b. Built-in consent banner (default on; see showConsentBanner).
  let consentBannerEl = null;
  function removeConsentBanner() {
    if (consentBannerEl && consentBannerEl.parentNode) consentBannerEl.parentNode.removeChild(consentBannerEl);
    consentBannerEl = null;
  }
  function renderConsentBanner() {
    if (!requireConsent || !showConsentBanner || consentChoice() !== null) return;
    if (consentBannerEl) return;
    if (!document.body) {
      // Script loaded before <body> exists (e.g. async in <head>): retry
      // once the DOM is ready instead of silently never showing.
      document.addEventListener('DOMContentLoaded', renderConsentBanner);
      return;
    }
    const banner = document.createElement('div');
    banner.id = 'sentinel-consent-banner';
    banner.setAttribute('role', 'dialog');
    banner.setAttribute('aria-live', 'polite');
    banner.setAttribute('aria-label', 'Behavioural telemetry consent');
    banner.style.cssText = 'position:fixed;left:16px;right:16px;bottom:16px;z-index:2147483647;max-width:560px;margin:0 auto;background:#171321;color:#f5f2ff;border:1px solid #4c3a7a;border-radius:14px;padding:16px 18px;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;box-shadow:0 12px 40px rgba(0,0,0,.45)';
    const text = document.createElement('p');
    text.style.cssText = 'margin:0 0 12px';
    text.textContent = 'This site uses SentinelTrace to tell real visitors from bots and AI agents. With your permission it records how you move, scroll, click and type (timing only — never what you type, and never passwords) and sends it to SentinelTrace for analysis.';
    const actions = document.createElement('div');
    actions.style.cssText = 'display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap';
    const decline = document.createElement('button');
    decline.type = 'button';
    decline.id = 'sentinel-consent-decline';
    decline.textContent = 'Decline';
    decline.style.cssText = 'cursor:pointer;border:1px solid #8b7bb8;background:transparent;color:#f5f2ff;border-radius:999px;padding:8px 18px;font:inherit';
    const accept = document.createElement('button');
    accept.type = 'button';
    accept.id = 'sentinel-consent-accept';
    accept.textContent = 'Accept & Continue';
    accept.style.cssText = 'cursor:pointer;border:0;background:#7c3aed;color:#fff;border-radius:999px;padding:8px 18px;font:inherit;font-weight:600';
    decline.addEventListener('click', function () { Sentinel.declineConsent(); });
    accept.addEventListener('click', function () { Sentinel.grantConsent(); });
    actions.appendChild(decline);
    actions.appendChild(accept);
    banner.appendChild(text);
    banner.appendChild(actions);
    document.body.appendChild(banner);
    consentBannerEl = banner;
  }

  // 10. Public API
  const Sentinel = {
    version: SDK_VERSION,
    siteId: siteId,
    getSessionId: function () { return currentVisit ? currentVisit.sessionId : null; },
    getPageVisitId: function () { return currentVisit ? currentVisit.sessionId : null; },
    getVisitorId: function () { return visitorId; },
    getJourneyId: function () { return getJourneyId(); },
    getTabId: function () { return tabId; },
    getClientContext: function () { return getClientContext(currentVisit); },
    getLatestVerdict: function () { return currentVisit ? currentVisit.latestVerdict : null; },

    logAction: function (action, details) {
      if (!consentGranted || !currentVisit || currentVisit.isFinalized) return;
      recordActivity(currentVisit);
      currentVisit.pendingActions.push({
        action: action,
        t: Math.round(performance.now() - currentVisit.startTime),
        details: details || {},
      });
      currentVisit.totalEventsCount++;
    },

    grantConsent: function () {
      consentGranted = true;
      removeConsentBanner();
      ensureIdentity();
      if (currentVisit && !currentVisit.journeyId) {
        currentVisit.journeyId = getJourneyId();
        currentVisit.pagePath = location.pathname;
        currentVisit.pageUrl = (location.origin + location.pathname).slice(0, 512);
      }
      if (currentVisit && !currentVisit.persisted &&
          !currentVisit.pendingActions.some(function (a) { return a.action === 'page_view'; })) {
        currentVisit.pendingActions.unshift({
          action: 'page_view',
          t: 0,
          details: { page_path: currentVisit.pagePath || location.pathname },
        });
      }
      claimSdkOwnership();
      for (let i = 0; i < CONSENT_KEYS.length; i++) {
        try { localStorage.setItem(CONSENT_KEYS[i], 'granted'); } catch (_) {}
      }
      attachListeners();
      schedulePresenceFlush(currentVisit);
    },

    declineConsent: function () {
      consentGranted = false;
      removeConsentBanner();
      for (let i = 0; i < CONSENT_KEYS.length; i++) {
        try { localStorage.setItem(CONSENT_KEYS[i], 'declined'); } catch (_) {}
      }
      try { localStorage.removeItem(VISITOR_KEY); } catch (_) {}
      try {
        sessionStorage.removeItem(TAB_KEY);
        sessionStorage.removeItem(JOURNEY_KEY);
        sessionStorage.removeItem(JOURNEY_TIME_KEY);
        sessionStorage.removeItem(PREV_VISIT_KEY);
        sessionStorage.removeItem(PREV_VISIT_JOURNEY_KEY);
        sessionStorage.removeItem(PENDING_PREV_VISIT_KEY);
        sessionStorage.removeItem(PENDING_PREV_JOURNEY_KEY);
      } catch (_) {}
      visitorId = null;
      tabId = null;
      if (currentVisit) {
        currentVisit.pendingMouse = [];
        currentVisit.pendingKeyboard = [];
        currentVisit.pendingScroll = [];
        currentVisit.pendingClicks = [];
        currentVisit.pendingActions = [];
        currentVisit.activeKeyCodes.clear();
        currentVisit.inFlight = null;
        currentVisit.totalEventsCount = 0;
        currentVisit.hasSignificantSignal = false;
      }
    },

    // Forget a stored grant/decline and show the banner again. Lets a
    // site owner (or a visitor who changed their mind) re-choose;
    // without this a stored 'declined' hides the banner forever.
    resetConsent: function () {
      consentGranted = false;
      for (let i = 0; i < CONSENT_KEYS.length; i++) {
        try { localStorage.removeItem(CONSENT_KEYS[i]); } catch (_) {}
      }
      renderConsentBanner();
    },

    setTask: function (task) {
      currentTask = task || 'general';
      if (currentVisit) {
        currentVisit.task = currentTask;
      }
    },

    flush: function (overrideTask, isFinal) {
      if (overrideTask) Sentinel.setTask(overrideTask);
      return flushTelemetry(currentVisit, Boolean(isFinal));
    },

    init: function () {
      if (consentGranted) {
        attachListeners();
        schedulePresenceFlush(currentVisit);
      } else {
        renderConsentBanner();
      }
    },
  };

  window.Sentinel = Sentinel;
  window.WebSense = Sentinel; // Backward compatibility alias

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', Sentinel.init);
  } else {
    Sentinel.init();
  }

})(window, document);
