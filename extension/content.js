/**
 * SentinelTrace Content Script (Chrome Extension Manifest V3)
 * Collects interaction telemetry on web pages and transmits via service worker to avoid
 * HTTPS mixed-content and CORS blocks.
 *
 * Implements cooperative single-collector ownership:
 * - If Sentinel SDK has claimed ownership (consentGranted === true), the extension yields
 *   collection and acts as a passthrough bridge for the SDK's verdict updates.
 * - Otherwise (including consent-gated pages before user accepts), the extension captures telemetry.
 */

(function () {
  'use strict';

  // Guard 1: Only run in top-level browsing context (never in iframes/subframes)
  if (window.top !== window.self) return;

  // Guard 2: Prevent multiple injections into the same window context
  if (window.__WEBSENSE_SENTINEL_INJECTED__) return;
  window.__WEBSENSE_SENTINEL_INJECTED__ = true;

  const DEFAULT_HOST = 'https://sentineltrace-api-production.up.railway.app';
  const EXTENSION_SITE_ID = 'site_chrome_extension';
  let configuredHost = DEFAULT_HOST;

  function getSessionEndpoint() {
    return `${configuredHost}/api/v1/sessions`;
  }

  try {
    if (chrome.storage && chrome.storage.local) {
      chrome.storage.local.get(['websenseHost'], (data) => {
        if (chrome.runtime && chrome.runtime.lastError) return;
        if (data && data.websenseHost && typeof data.websenseHost === 'string') {
          const clean = data.websenseHost.trim().replace(/\/+$/, '');
          if (clean) configuredHost = clean;
        }
      });
    }
    if (chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName === 'local' && changes.websenseHost) {
          const next = changes.websenseHost.newValue;
          configuredHost = (typeof next === 'string' && next.trim())
            ? next.trim().replace(/\/+$/, '')
            : DEFAULT_HOST;
        }
      });
    }
  } catch (_) {}

  // --- Constants & Storage Keys ---
  const VISITOR_KEY = 'ws_visitor_id';
  const JOURNEY_KEY = 'ws_journey_id';
  const JOURNEY_TIME_KEY = 'ws_journey_last_active';
  const PREV_VISIT_KEY = 'ws_prev_visit_id';
  const TAB_KEY = 'ws_tab_id';
  const JOURNEY_MAX_IDLE_MS = 30 * 60 * 1000;
  const INACTIVITY_GAP_MS = 60000;

  function generateId(prefix) {
    return prefix + '_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 8);
  }

  // Persistent visitor ID across visits
  const visitorId = (function () {
    try {
      let v = localStorage.getItem(VISITOR_KEY);
      if (!v) {
        v = generateId('vis');
        localStorage.setItem(VISITOR_KEY, v);
      }
      return v;
    } catch (_) {
      return generateId('vis');
    }
  })();

  const tabId = (function () {
    try {
      let t = sessionStorage.getItem(TAB_KEY);
      if (!t) {
        t = 'tab_' + (window.crypto && crypto.randomUUID ? crypto.randomUUID().replace(/-/g, '').slice(0, 16) : generateId('tab').slice(4));
        sessionStorage.setItem(TAB_KEY, t);
      }
      return t;
    } catch (_) {
      return generateId('tab');
    }
  })();

  function getJourneyId() {
    const now = Date.now();
    try {
      const lastActive = parseInt(sessionStorage.getItem(JOURNEY_TIME_KEY) || '0', 10);
      let jid = sessionStorage.getItem(JOURNEY_KEY);
      if (!jid || now - lastActive > JOURNEY_MAX_IDLE_MS) {
        jid = generateId('jny');
        sessionStorage.setItem(JOURNEY_KEY, jid);
      }
      sessionStorage.setItem(JOURNEY_TIME_KEY, String(now));
      return jid;
    } catch (_) {
      return generateId('jny');
    }
  }

  // --- Page Visit State Factory ---
  function createExtensionVisit(prevVisitId) {
    const sid = generateId('ext_st');
    try {
      sessionStorage.setItem(PREV_VISIT_KEY, sid);
    } catch (_) {}

    return {
      sessionId: sid,
      previousVisitId: prevVisitId,
      transmissionSeq: 1,
      startTime: performance.now(),
      startUnixTime: Date.now(),
      firstEventTime: null,
      lastEventTime: null,
      segmentStartTime: null,
      accumulatedActiveMs: 0,
      frozenActiveDurationMs: 0,
      hiddenAt: null,
      totalEventsTransmitted: 0,
      totalMouse: 0,
      totalKeys: 0,
      totalScroll: 0,
      totalClicks: 0,

      // Delta buffers
      mouseEvents: [],
      keyboardEvents: [],
      scrollEvents: [],
      clickEvents: [],
      taskActions: [],
      activeKeys: new Map(), // code -> pressTime

      // In-flight transmission tracking
      inFlight: null,
      isFlushing: false,
      isFinalized: false,
      hasTriggeredFirstFlush: false,
      lastError: null,
    };
  }

  const initialPreviousVisitId = (function () {
    try {
      return sessionStorage.getItem(PREV_VISIT_KEY) || null;
    } catch (_) {
      return null;
    }
  })();

  let currentVisit = createExtensionVisit(initialPreviousVisitId);
  let latestVerdict = null;
  let sdkSessionId = null;
  let sdkEvents = null;
  let sdkActiveDurationMs = 0;
  let isYieldingToSdk = false;

  function isTabActive() {
    return document.visibilityState === 'visible';
  }

  let isCollecting = isTabActive();
  let lastMouseMoveTime = 0;
  let lastScrollTime = 0;
  let lastKeyDownTime = 0;
  let lastTrustedKeyDownAt = 0;
  let lastTrustedPasteAt = 0;
  let lastKeyDownPerf = 0;
  let lastPastePerf = 0;
  let debounceFlushTimer = null;

  const knownInputLengths = new WeakMap();
  const lastProgrammaticInputAt = new WeakMap();

  // --- Check for Native SDK Presence ---
  function checkSdkPresence() {
    const root = document.documentElement;
    return (
      Boolean(root && root.dataset && root.dataset.wsOwner === 'sdk') ||
      window.__WEBSENSE_COLLECTOR_ACTIVE__ === true
    );
  }

  function yieldToSdk(reason) {
    if (isYieldingToSdk) return;
    isYieldingToSdk = true;
    isCollecting = false;
    if (currentVisit) {
      currentVisit.inFlight = null;
      currentVisit.isFinalized = true;
    }
    console.info('[SentinelTrace Extension] Yielded telemetry collection to native website SDK (' + reason + ').');
  }

  // Listen for native SDK verdict broadcasts via postMessage
  window.addEventListener('message', (event) => {
    if (event.data && event.data.type === 'WEBSENSE_VERDICT_UPDATE') {
      latestVerdict = event.data.verdict;
      sdkSessionId = event.data.sessionId;
      if (event.data.events) {
        sdkEvents = event.data.events;
        if (typeof event.data.events.activeDurationMs === 'number') {
          sdkActiveDurationMs = event.data.events.activeDurationMs;
        }
      }

      try {
        chrome.runtime.sendMessage({
          type: 'VERDICT_UPDATE',
          verdict: latestVerdict
        }, () => { void chrome.runtime.lastError; });
      } catch (_) {}
    } else if (event.data && event.data.type === 'WEBSENSE_SDK_ACTIVATED') {
      yieldToSdk('postMessage WEBSENSE_SDK_ACTIVATED');
    }
  });

  window.addEventListener('ws:collector_activated', () => {
    yieldToSdk('ws:collector_activated event');
  });

  window.addEventListener('ws:claimed', (e) => {
    if (e.detail && e.detail.owner === 'sdk') {
      yieldToSdk('ws:claimed event');
    }
  });

  // Watch ONLY for actual SDK ownership claim (data-ws-owner="sdk"), NOT script tag insertion
  // so consent-gated demo pages don't deadlock before the visitor accepts consent.
  try {
    const rootObserver = new MutationObserver(() => {
      if (isYieldingToSdk) {
        rootObserver.disconnect();
        return;
      }
      if (checkSdkPresence()) {
        yieldToSdk('data-ws-owner attribute claim');
        rootObserver.disconnect();
      }
    });
    if (document.documentElement) {
      rootObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-ws-owner'] });
    } else {
      const waitRoot = new MutationObserver(() => {
        if (document.documentElement) {
          waitRoot.disconnect();
          if (checkSdkPresence()) {
            yieldToSdk('initial DOM inspection');
          } else {
            document.documentElement.dataset.wsOwner = 'extension';
            rootObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-ws-owner'] });
          }
        }
      });
      waitRoot.observe(document, { childList: true });
    }
  } catch (_) {}

  if (checkSdkPresence()) {
    yieldToSdk('initial DOM inspection');
  } else if (document.documentElement) {
    document.documentElement.dataset.wsOwner = 'extension';
  }

  function recordActivity(visit) {
    if (isYieldingToSdk || !visit) return;
    const now = performance.now();
    if (visit.firstEventTime === null) {
      visit.firstEventTime = now;
    }
    if (visit.segmentStartTime === null) {
      visit.segmentStartTime = now;
    } else if (visit.lastEventTime !== null) {
      const gap = now - visit.lastEventTime;
      if (gap > INACTIVITY_GAP_MS) {
        visit.accumulatedActiveMs += Math.max(0, visit.lastEventTime - visit.segmentStartTime);
        visit.segmentStartTime = now;
      }
    }
    visit.lastEventTime = now;
    try {
      sessionStorage.setItem(JOURNEY_TIME_KEY, String(Date.now()));
    } catch (_) {}
  }

  function getActiveDurationMs(visit) {
    if (!visit) return 0;
    let total = visit.accumulatedActiveMs || 0;
    if (visit.segmentStartTime !== null && visit.lastEventTime !== null) {
      total += Math.max(0, visit.lastEventTime - visit.segmentStartTime);
    } else if (total === 0 && visit.frozenActiveDurationMs > 0) {
      total = visit.frozenActiveDurationMs;
    }
    return Math.max(0, Math.round(total));
  }

  function hasMinimumInteraction(visit) {
    if (!visit) return false;
    if (visit.clickEvents.length >= 2) return true;
    if (visit.keyboardEvents.length >= 3) return true;
    if (visit.scrollEvents.length >= 2) return true;
    if (visit.mouseEvents.length >= 8) return true;
    return (visit.mouseEvents.length + visit.keyboardEvents.length + visit.scrollEvents.length + visit.clickEvents.length) >= 8;
  }

  function hasPendingEvents(visit) {
    if (!visit) return false;
    return (
      visit.mouseEvents.length > 0 ||
      visit.keyboardEvents.length > 0 ||
      visit.scrollEvents.length > 0 ||
      visit.clickEvents.length > 0 ||
      visit.taskActions.length > 0
    );
  }

  // Fast debounced flush when enough interaction occurs
  function scheduleFastFlush(delayMs = 600) {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    if (!hasMinimumInteraction(currentVisit)) return;

    if (!currentVisit.hasTriggeredFirstFlush) {
      clearTimeout(debounceFlushTimer);
      debounceFlushTimer = setTimeout(() => {
        if (currentVisit && !currentVisit.isFinalized) {
          currentVisit.hasTriggeredFirstFlush = true;
          flushTelemetry(currentVisit, false);
        }
      }, delayMs);
    }
  }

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

  function recordInputMetadataEvent(e) {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    const target = e.target;
    if (isSensitiveField(target)) return;

    const now = performance.now();
    const isTrusted = Boolean(e.isTrusted);
    const inputType = typeof e.inputType === 'string' ? e.inputType.slice(0, 48) : '';

    let lengthDelta = 0;
    if (e.type === 'beforeinput') {
      const currLen = getTargetTextLength(target);
      knownInputLengths.set(target, currLen);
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

    // Only emit an event for untrusted or programmatic text injection (human typing is tracked by keydown/keyup)
    if (!isProgrammatic) return;

    // Deduplicate beforeinput + input pair fired within 25ms on the same element
    const prevLogTime = lastProgrammaticInputAt.get(target);
    if (e.type === 'input' && typeof prevLogTime === 'number' && (now - prevLogTime) < 25) {
      return;
    }
    lastProgrammaticInputAt.set(target, now);

    const recentRealKey = e.isTrusted && (((now - lastKeyDownPerf) < 120) || ((now - lastPastePerf) < 120));
    if (recentRealKey) return;
    recordActivity(currentVisit);
    if (currentVisit.keyboardEvents.length < 200) {
      currentVisit.totalKeys = (currentVisit.totalKeys || 0) + 1;
      currentVisit.keyboardEvents.push({
        t: Math.round(now - currentVisit.startTime),
        interval: 0,
        hold: 0,
        is_paste: Boolean(inputType && inputType.toLowerCase().includes('paste')),
        is_trusted: isTrusted,
        is_programmatic: true,
        input_type: inputType || (isTrusted ? 'programmatic_insert' : 'synthetic_value_set'),
        length_delta: lengthDelta
      });
    }
    scheduleFastFlush(400);
  }

  // --- Event Listeners ---
  let lastPointerType = (('ontouchstart' in window) || (navigator.maxTouchPoints > 0)) ? 'touch' : 'mouse';
  window.addEventListener('pointerdown', (e) => {
    if (e && e.pointerType) lastPointerType = e.pointerType;
  }, { passive: true, capture: true });
  window.addEventListener('touchstart', () => {
    lastPointerType = 'touch';
  }, { passive: true, capture: true });

  // Capture baseline input length on focus without reading text
  document.addEventListener('focusin', (e) => {
    const target = e.target;
    if (target && !isSensitiveField(target)) {
      knownInputLengths.set(target, getTargetTextLength(target));
    }
  }, { passive: true, capture: true });

  // Capture programmatic DOM fills & AI text injection (timing, inputType, isTrusted, length_delta ONLY — never text)
  document.addEventListener('beforeinput', recordInputMetadataEvent, { passive: true, capture: true });
  document.addEventListener('input', recordInputMetadataEvent, { passive: true, capture: true });

  window.addEventListener('mousemove', function (e) {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    const now = performance.now();
    if (now - lastMouseMoveTime < 25) return;
    lastMouseMoveTime = now;
    recordActivity(currentVisit);

    if (currentVisit.mouseEvents.length < 500) {
      currentVisit.totalMouse = (currentVisit.totalMouse || 0) + 1;
      currentVisit.mouseEvents.push({
        x: Math.round(e.clientX),
        y: Math.round(e.clientY),
        t: Math.round(now - currentVisit.startTime),
        type: 'move'
      });
    }

    if (currentVisit.totalMouse >= 6 && !currentVisit.hasTriggeredFirstFlush) {
      scheduleFastFlush(500);
    }
  }, { passive: true });

  window.addEventListener('click', function (e) {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    recordActivity(currentVisit);
    const target = e.target;
    const tag = (target && target.tagName ? target.tagName : '').toLowerCase();
    let category = 'other';
    const interactive = target && target.closest ? target.closest('button, a, input, select, textarea, [role="button"]') : null;
    if (['button', 'input', 'a'].includes(tag) || interactive) {
      category = tag === 'a' || (interactive && interactive.tagName.toLowerCase() === 'a') ? 'link' : 'button';
    }
    if (currentVisit.clickEvents.length < 50) {
      currentVisit.totalClicks = (currentVisit.totalClicks || 0) + 1;
      currentVisit.clickEvents.push({
        x: Math.round(e.clientX),
        y: Math.round(e.clientY),
        t: Math.round(performance.now() - currentVisit.startTime),
        target_category: category,
        is_trusted: Boolean(e.isTrusted)
      });
    }

    if (interactive && currentVisit.taskActions.length < 50) {
      const el = interactive;
      const elTag = el.tagName.toLowerCase();
      let act = 'element_click';
      if (elTag === 'a') act = 'link_navigate';
      else if (elTag === 'button' || el.getAttribute('role') === 'button') act = 'button_trigger';
      else if (elTag === 'input' && (el.type === 'submit' || el.type === 'button')) act = 'form_action';
      else if (elTag === 'input' || elTag === 'select' || elTag === 'textarea') act = 'input_focus';

      const label = (el.getAttribute('aria-label') || el.name || el.id || el.textContent || '').trim().slice(0, 40);
      currentVisit.taskActions.push({
        action: act,
        t: Math.round(performance.now() - currentVisit.startTime),
        details: { tag: elTag, label: label, trusted: Boolean(e.isTrusted) }
      });
    }

    scheduleFastFlush(400);
  }, { passive: true, capture: true });

  window.addEventListener('submit', function (e) {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    recordActivity(currentVisit);
    if (currentVisit.taskActions.length < 50) {
      currentVisit.taskActions.push({
        action: 'form_submitted',
        t: Math.round(performance.now() - currentVisit.startTime),
        details: { target: ((e.target && (e.target.id || e.target.name)) || 'form').slice(0, 40), trusted: Boolean(e.isTrusted) }
      });
    }
    scheduleFastFlush(300);
  }, { passive: true, capture: true });

  window.addEventListener('keydown', function (e) {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    if (isSensitiveField(e.target)) return;
    if (e.repeat) return;

    recordActivity(currentVisit);
    const now = performance.now();
    const isTrusted = Boolean(e.isTrusted);
    if (isTrusted) lastTrustedKeyDownAt = now;

    const interval = lastKeyDownTime > 0 ? Math.round(now - lastKeyDownTime) : 0;
    lastKeyDownTime = now;
    lastKeyDownPerf = now;

    const code = e.code || ('k_' + Math.random().toString(36).slice(2, 6));
    currentVisit.activeKeys.set(code, now);

    if (currentVisit.keyboardEvents.length < 200) {
      currentVisit.totalKeys = (currentVisit.totalKeys || 0) + 1;
      currentVisit.keyboardEvents.push({
        t: Math.round(now - currentVisit.startTime),
        interval: interval,
        hold: 0,
        is_paste: false,
        is_trusted: isTrusted,
        is_programmatic: !isTrusted,
        _code: code
      });
    }
    if (currentVisit.totalKeys >= 3) {
      scheduleFastFlush(500);
    }
  }, { passive: true, capture: true });

  window.addEventListener('keyup', function (e) {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    if (isSensitiveField(e.target)) return;

    const code = e.code;
    if (code && currentVisit.activeKeys.has(code)) {
      const downTime = currentVisit.activeKeys.get(code);
      const hold = Math.max(1, Math.round(performance.now() - downTime));
      currentVisit.activeKeys.delete(code);

      for (let i = currentVisit.keyboardEvents.length - 1; i >= 0; i--) {
        if (currentVisit.keyboardEvents[i]._code === code) {
          currentVisit.keyboardEvents[i].hold = hold;
          break;
        }
      }
    }
  }, { passive: true, capture: true });

  window.addEventListener('paste', function (e) {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    if (isSensitiveField(e.target)) return;
    const now = performance.now();
    const isTrusted = Boolean(e.isTrusted);
    if (isTrusted) lastTrustedPasteAt = now;
    lastPastePerf = now;
    recordActivity(currentVisit);
    if (currentVisit.keyboardEvents.length < 200) {
      currentVisit.totalKeys = (currentVisit.totalKeys || 0) + 1;
      currentVisit.keyboardEvents.push({
        t: Math.round(now - currentVisit.startTime),
        interval: 0,
        hold: 0,
        is_paste: true,
        is_trusted: isTrusted,
        is_programmatic: !isTrusted
      });
    }
    scheduleFastFlush(300);
  }, { passive: true, capture: true });

  window.addEventListener('scroll', function () {
    if (isYieldingToSdk || !currentVisit || currentVisit.isFinalized) return;
    const now = performance.now();
    if (now - lastScrollTime < 50) return;
    recordActivity(currentVisit);
    const lastScrollY = currentVisit.scrollEvents.length > 0
      ? currentVisit.scrollEvents[currentVisit.scrollEvents.length - 1].scroll_y
      : 0;
    const currentY = Math.round(window.scrollY);
    lastScrollTime = now;
    if (currentVisit.scrollEvents.length < 150) {
      currentVisit.totalScroll = (currentVisit.totalScroll || 0) + 1;
      currentVisit.scrollEvents.push({
        t: Math.round(now - currentVisit.startTime),
        scroll_y: currentY,
        delta_y: currentY - lastScrollY
      });
    }
  }, { passive: true });

  function updateActiveState() {
    isCollecting = isTabActive();
    if (isCollecting) {
      if (currentVisit && currentVisit.hiddenAt !== null && currentVisit.hiddenAt !== undefined) {
        currentVisit.hiddenAt = null;
      }
    } else {
      if (currentVisit) {
        if (currentVisit.segmentStartTime !== null && currentVisit.lastEventTime !== null) {
          currentVisit.accumulatedActiveMs += Math.max(0, currentVisit.lastEventTime - currentVisit.segmentStartTime);
        }
        const activeDurationMs = Math.max(0, Math.round(currentVisit.accumulatedActiveMs || 0));
        currentVisit.frozenActiveDurationMs = activeDurationMs;
        currentVisit.segmentStartTime = null;
        currentVisit.lastEventTime = null;
        currentVisit.hiddenAt = performance.now();
      }
      if (currentVisit && !isYieldingToSdk) {
        flushTelemetry(currentVisit, false);
      }
    }
  }

  document.addEventListener('visibilitychange', updateActiveState);

  // --- Build Delta Chunk Payload ---
  function assembleExtensionPayload(visit, seq, isFinal, events) {
    let referrerPath = '';
    try {
      if (document.referrer) referrerPath = new URL(document.referrer).pathname;
    } catch (_) {}

    const cleanKeyboard = events.keyboard.map((k) => {
      const item = {
        t: k.t,
        interval: k.interval,
        hold: k.hold,
        is_paste: k.is_paste,
        is_trusted: k.is_trusted !== undefined ? Boolean(k.is_trusted) : true,
        is_programmatic: Boolean(k.is_programmatic)
      };
      if (k.input_type) item.input_type = k.input_type;
      if (typeof k.length_delta === 'number') item.length_delta = k.length_delta;
      return item;
    });

    const durationMs = Math.round(performance.now() - visit.startTime);

    return {
      session_id: visit.sessionId,
      page_visit_id: visit.sessionId,
      journey_id: getJourneyId(),
      previous_visit_id: visit.previousVisitId,
      site_id: EXTENSION_SITE_ID,
      visitor_id: visitorId,
      task: 'general',
      seq: seq,
      final: Boolean(isFinal),
      client_context: {
        tab_id: tabId,
        page_path: location.pathname,
        page_title: document.title || '',
        page_url: (location.origin + location.pathname).slice(0, 512),
        referrer_path: referrerPath,
        visibility_state: document.visibilityState,
        transmission_seq: seq,
        sdk_version: 'extension-2.2',
        collector: 'ext'
      },
      start_time: visit.startUnixTime,
      end_time: Date.now(),
      duration_ms: durationMs,
      active_duration_ms: getActiveDurationMs(visit),
      data_source: 'chrome_extension',
      browser_signals: {
        webdriver: Boolean(navigator.webdriver),
        pointer_type: lastPointerType,
        touch_support: ('ontouchstart' in window) || (navigator.maxTouchPoints > 0),
        device_pixel_ratio: window.devicePixelRatio || 1.0,
        hardware_concurrency: navigator.hardwareConcurrency || 4,
        screen_width: window.screen ? window.screen.width : 1920,
        screen_height: window.screen ? window.screen.height : 1080,
        viewport_width: window.innerWidth || 1280,
        viewport_height: window.innerHeight || 720,
        user_agent: navigator.userAgent || ''
      },
      mouse_events: events.mouse,
      keyboard_events: cleanKeyboard,
      scroll_events: events.scroll,
      click_events: events.clicks,
      task_actions: events.actions
    };
  }

  // --- Reliable Flushing Logic ---
  function flushTelemetry(visit, isFinal, onDone = null) {
    if (isYieldingToSdk || checkSdkPresence() || !visit || visit.isFlushing) {
      if (!isYieldingToSdk && checkSdkPresence()) {
        yieldToSdk('flush presence check');
      }
      if (onDone) onDone(latestVerdict, visit ? visit.lastError : null);
      return;
    }

    if (isFinal) {
      if (visit.totalEventsTransmitted === 0 && (!hasPendingEvents(visit) || !hasMinimumInteraction(visit))) {
        if (onDone) onDone(latestVerdict, visit.lastError);
        return;
      }
    } else {
      if (visit.totalEventsTransmitted === 0 && !hasMinimumInteraction(visit)) {
        if (onDone) onDone(latestVerdict, visit.lastError);
        return;
      }
      if (visit.totalEventsTransmitted > 0 && !hasPendingEvents(visit) && !visit.inFlight) {
        if (onDone) onDone(latestVerdict, visit.lastError);
        return;
      }
    }

    if (!visit.inFlight) {
      if (!hasPendingEvents(visit) && !isFinal) {
        if (onDone) onDone(latestVerdict, visit.lastError);
        return;
      }

      const seq = visit.transmissionSeq;
      const deltaMouse = visit.mouseEvents.splice(0, visit.mouseEvents.length);
      const deltaKeyboard = visit.keyboardEvents.splice(0, visit.keyboardEvents.length);
      const deltaScroll = visit.scrollEvents.splice(0, visit.scrollEvents.length);
      const deltaClicks = visit.clickEvents.splice(0, visit.clickEvents.length);
      const deltaActions = visit.taskActions.splice(0, visit.taskActions.length);

      const payload = assembleExtensionPayload(visit, seq, isFinal, {
        mouse: deltaMouse,
        keyboard: deltaKeyboard,
        scroll: deltaScroll,
        clicks: deltaClicks,
        actions: deltaActions
      });

      visit.inFlight = {
        seq: seq,
        payload: payload,
        isFinal: Boolean(isFinal),
        eventCount: deltaMouse.length + deltaKeyboard.length + deltaScroll.length + deltaClicks.length
      };
    }

    const inFlight = visit.inFlight;
    visit.isFlushing = true;
    let settled = false;
    const flushWatchdog = setTimeout(() => {
      if (settled) return;
      settled = true;
      visit.isFlushing = false;
      visit.lastError = 'Request timed out (10s)';
      if (onDone) onDone(latestVerdict, visit.lastError);
    }, 10000);

    try {
      chrome.runtime.sendMessage(
        {
          type: 'INGEST_TELEMETRY',
          endpoint: getSessionEndpoint(),
          payload: inFlight.payload
        },
        (res) => {
          if (settled) return;
          settled = true;
          clearTimeout(flushWatchdog);
          visit.isFlushing = false;

          if (chrome.runtime.lastError) {
            const errMsg = chrome.runtime.lastError.message || '';
            visit.lastError = errMsg || 'Extension connection reset (reload tab)';
            if (errMsg.includes('Extension context invalidated') || errMsg.includes('message port closed')) {
              console.warn('[SentinelTrace Extension] Extension connection reset. Please reload this tab (F5) to re-attach.');
            } else {
              console.warn('[SentinelTrace Extension] Telemetry runtime error:', errMsg);
            }
            if (onDone) onDone(latestVerdict, visit.lastError);
            return;
          }

          if (res && res.success) {
            visit.lastError = null;
            visit.totalEventsTransmitted += inFlight.eventCount;
            visit.transmissionSeq++;
            visit.inFlight = null;

            if (res.verdict) {
              latestVerdict = res.verdict;
            }
            if (onDone) onDone(latestVerdict, null);
          } else if (res && res.status >= 400 && res.status < 500 && res.status !== 429) {
            visit.lastError = res.error || `Server rejected (${res.status})`;
            console.warn('[SentinelTrace Extension] Chunk seq ' + inFlight.seq + ' rejected (' + res.status + '); dropping.');
            visit.transmissionSeq++;
            visit.inFlight = null;
            if (onDone) onDone(latestVerdict, visit.lastError);
          } else {
            visit.lastError = (res && res.error) ? `Backend unreachable: ${res.error}` : 'Backend unreachable';
            console.warn('[SentinelTrace Extension] Telemetry send failed; will retry chunk seq ' + inFlight.seq, res ? res.error : '');
            if (onDone) onDone(latestVerdict, visit.lastError);
          }
        }
      );
    } catch (e) {
      if (settled) return;
      settled = true;
      clearTimeout(flushWatchdog);
      visit.isFlushing = false;
      visit.lastError = (e && e.message) || 'Extension send error';
      if (onDone) onDone(latestVerdict, visit.lastError);
    }
  }

  // --- SPA Navigation & Route Changes ---
  function getRouteKey() {
    return location.pathname + (location.hash && location.hash.startsWith('#/') ? location.hash : '');
  }

  function handlePageVisitTransition() {
    const oldVisit = currentVisit;
    if (oldVisit) {
      oldVisit.isFinalized = true;
      flushTelemetry(oldVisit, true);
    }
    latestVerdict = null;
    try {
      chrome.runtime.sendMessage({ type: 'CLEAR_TAB_VERDICT' }, () => { void chrome.runtime.lastError; });
    } catch (_) {}
    const prevId = oldVisit ? oldVisit.sessionId : null;
    currentVisit = createExtensionVisit(prevId);
  }

  let lastRouteKey = getRouteKey();
  function checkPathChange() {
    const nextRouteKey = getRouteKey();
    if (nextRouteKey !== lastRouteKey) {
      lastRouteKey = nextRouteKey;
      handlePageVisitTransition();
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
  window.addEventListener('hashchange', checkPathChange);
  window.addEventListener('pageshow', function (e) {
    if (e.persisted) {
      handlePageVisitTransition();
    }
  });

  // Periodic flush every 5s
  setInterval(() => {
    if (currentVisit && !isYieldingToSdk) {
      flushTelemetry(currentVisit, false);
    }
  }, 5000);

  // Unload flush: prefer sendBeacon only when endpoint is same-origin; otherwise flush via SW
  window.addEventListener('pagehide', () => {
    if (currentVisit && !currentVisit.isFinalized && !isYieldingToSdk) {
      const endpoint = getSessionEndpoint();
      let isSameOrigin = false;
      try {
        isSameOrigin = new URL(endpoint, location.href).origin === location.origin;
      } catch (_) {}

      if (
        isSameOrigin &&
        navigator.sendBeacon &&
        hasPendingEvents(currentVisit)
      ) {
        try {
          const payload = assembleExtensionPayload(currentVisit, currentVisit.transmissionSeq, true, {
            mouse: currentVisit.mouseEvents.splice(0, currentVisit.mouseEvents.length),
            keyboard: currentVisit.keyboardEvents.splice(0, currentVisit.keyboardEvents.length),
            scroll: currentVisit.scrollEvents.splice(0, currentVisit.scrollEvents.length),
            clicks: currentVisit.clickEvents.splice(0, currentVisit.clickEvents.length),
            actions: currentVisit.taskActions.splice(0, currentVisit.taskActions.length),
          });
          const blob = new Blob([JSON.stringify(payload)], { type: 'application/json' });
          if (navigator.sendBeacon(endpoint, blob)) {
            currentVisit.isFinalized = true;
            return;
          }
        } catch (_) {}
      }
      flushTelemetry(currentVisit, true);
    }
  });

  // --- Message Responder for Extension Popup ---
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === 'GET_PAGE_STATUS') {
      const visit = currentVisit;
      sendResponse({
        url: (location.origin + location.pathname).slice(0, 512),
        hostname: window.location.hostname,
        sessionId: isYieldingToSdk ? sdkSessionId : (visit ? visit.sessionId : null),
        siteId: isYieldingToSdk ? 'site_meridian_prod' : EXTENSION_SITE_ID,
        source: isYieldingToSdk ? 'sdk_passthrough' : 'chrome_extension',
        events: isYieldingToSdk && sdkEvents ? sdkEvents : {
          mouse: visit ? visit.mouseEvents.length : 0,
          mouseTotal: visit ? (visit.totalMouse || 0) : 0,
          keys: visit ? visit.keyboardEvents.length : 0,
          keysTotal: visit ? (visit.totalKeys || 0) : 0,
          scroll: visit ? visit.scrollEvents.length : 0,
          scrollTotal: visit ? (visit.totalScroll || 0) : 0,
          clicks: visit ? visit.clickEvents.length : 0,
          clicksTotal: visit ? (visit.totalClicks || 0) : 0,
          totalTransmitted: visit ? visit.totalEventsTransmitted : 0
        },
        activeDurationMs: isYieldingToSdk ? sdkActiveDurationMs : (visit ? getActiveDurationMs(visit) : 0),
        isCollecting: !isYieldingToSdk,
        verdict: latestVerdict,
        lastError: visit ? (visit.lastError || null) : null
      });
      return false;
    }

    if (msg.type === 'SPA_NAVIGATED') {
      checkPathChange();
      return false;
    }

    if (msg.type === 'TRIGGER_FLUSH') {
      if (currentVisit && !isYieldingToSdk) {
        flushTelemetry(currentVisit, false, (v, err) => {
          sendResponse({ success: !err, verdict: v, error: err || null });
        });
        return true;
      }
      sendResponse({ success: false, verdict: latestVerdict, error: null });
      return false;
    }

    return false;
  });

  console.info('[SentinelTrace Extension] Sentinel content script initialized successfully.');
})();
