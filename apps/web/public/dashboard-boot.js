/* Dashboard boot helpers (theme, command palette, SOC UI). External file
   so /dashboard can serve script-src 'self' without 'unsafe-inline'. */
try { if (window.lucide) window.lucide.createIcons(); } catch (_) { /* icons are decorative; never block boot */ }

// Light / Dark Mode Toggle with Chart.js sync
function applyTheme(mode) {
  const html = document.documentElement;
  if (mode === 'light') {
    html.classList.remove('dark');
    html.classList.add('light');
  } else {
    html.classList.remove('light');
    html.classList.add('dark');
  }
  localStorage.setItem('sentinel_theme', mode);

  // Update Chart.js colors dynamically if charts are initialized
  const isLight = mode === 'light';
  const gridColor = isLight ? 'rgba(15, 23, 42, 0.07)' : 'rgba(148, 163, 184, 0.08)';
  const tickColor = isLight ? '#475569' : '#94A3B8';
  const legendColor = isLight ? '#334155' : '#CBD5E1';
  if (typeof timelineChart !== 'undefined' && timelineChart) {
    timelineChart.options.plugins.legend.labels.color = legendColor;
    timelineChart.options.scales.x.grid.color = gridColor;
    timelineChart.options.scales.x.ticks.color = tickColor;
    timelineChart.options.scales.y.grid.color = gridColor;
    timelineChart.options.scales.y.ticks.color = tickColor;
    timelineChart.update('none');
  }
  if (typeof distributionChart !== 'undefined' && distributionChart) {
    distributionChart.data.datasets[0].borderColor = isLight ? '#ffffff' : '#1A2536';
    distributionChart.update('none');
  }
  if (typeof keystrokeChart !== 'undefined' && keystrokeChart) {
    keystrokeChart.options.scales.x.ticks.color = tickColor;
    keystrokeChart.options.scales.y.grid.color = gridColor;
    keystrokeChart.options.scales.y.ticks.color = tickColor;
    keystrokeChart.update('none');
  }
}

function toggleThemeMode() {
  const isLight = document.documentElement.classList.contains('light');
  applyTheme(isLight ? 'dark' : 'light');
}

// Apply saved theme on load
(function () {
  const saved = localStorage.getItem('sentinel_theme') || 'dark';
  applyTheme(saved);
})();

// Card Spotlight Glow + Live Cursor Sensor Pill
(function () {
  const velEl = document.getElementById('hud-velocity');
  const cards = document.querySelectorAll('.soc-card, .saas-card');
  let lastPt = null;
  let pending = null;
  let frameQueued = false;
  document.addEventListener('mousemove', function (e) {
    pending = { x: e.clientX, y: e.clientY };
    if (frameQueued) return;
    frameQueued = true;
    requestAnimationFrame(function () {
      frameQueued = false;
      const pt = pending;
      if (!pt) return;
      for (let i = 0; i < cards.length; i++) {
        const card = cards[i];
        const rect = card.getBoundingClientRect();
        if (!rect.width) continue; // hidden tab panel
        if (pt.x >= rect.left - 60 && pt.x <= rect.right + 60 &&
            pt.y >= rect.top - 60 && pt.y <= rect.bottom + 60) {
          card.style.setProperty('--mouse-x', (pt.x - rect.left) + 'px');
          card.style.setProperty('--mouse-y', (pt.y - rect.top) + 'px');
        }
      }
      if (velEl) {
        const now = performance.now();
        if (lastPt) {
          const dt = Math.max(1, now - lastPt.t) / 1000;
          const dist = Math.hypot(pt.x - lastPt.x, pt.y - lastPt.y);
          velEl.textContent = Math.min(4500, Math.round(dist / dt)) + ' px/s';
        }
        lastPt = { x: pt.x, y: pt.y, t: now };
      }
    });
  }, { passive: true });
})();

// Subtle Neural Constellation Canvas + Particle Toggle Switch (22ons3q)
(function initConstellation() {
  const canvas = document.getElementById('soc-constellation-canvas');
  const swBtn = document.getElementById('particle-fx-toggle');
  const swCanvas = document.getElementById('particle-switch-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let w = 0, h = 0;
  const nodes = [];
  const bursts = [];
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  let meshActive = !reducedMotion;
  if (reducedMotion && swBtn) swBtn.setAttribute('aria-pressed', 'false');
  let mouse = { x: -9999, y: -9999 };
  function resize() { w = canvas.width = window.innerWidth; h = canvas.height = window.innerHeight; }
  resize();
  window.addEventListener('resize', resize, { passive: true });
  window.addEventListener('mousemove', e => { mouse.x = e.clientX; mouse.y = e.clientY; }, { passive: true });
  const nodeCount = Math.min(42, Math.max(18, Math.round((w * h) / 45000)));
  for (let i = 0; i < nodeCount; i++) {
    nodes.push({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random() - 0.5) * 0.35, vy: (Math.random() - 0.5) * 0.35, r: 1.1 + Math.random() * 1.2 });
  }

  // Embedded Particle Field inside the Toggle Switch
  const swCtx = swCanvas ? swCanvas.getContext('2d') : null;
  const swDots = Array.from({ length: 24 }, () => ({
    x: Math.random() * 88, y: Math.random() * 30,
    vx: 0.25 + Math.random() * 0.55, vy: (Math.random() - 0.5) * 0.3,
    r: 0.7 + Math.random() * 1.0
  }));
  if (swCanvas) { swCanvas.width = 88; swCanvas.height = 30; }

  if (swBtn) {
    swBtn.addEventListener('click', function () {
      meshActive = swBtn.getAttribute('aria-pressed') !== 'true';
      swBtn.setAttribute('aria-pressed', meshActive ? 'true' : 'false');
      const rect = swBtn.getBoundingClientRect();
      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      for (let k = 0; k < 28; k++) {
        const ang = (Math.PI * 2 * k) / 28 + Math.random() * 0.2;
        const spd = 1.6 + Math.random() * 4.2;
        bursts.push({ x: cx, y: cy, vx: Math.cos(ang) * spd, vy: Math.sin(ang) * spd, life: 1.0, c: meshActive ? '#38bdf8' : '#64748b' });
      }
    });
  }

  let rafId = null;
  let lastFrameAt = 0;
  function draw(now) {
    rafId = null;
    if (now - lastFrameAt < 33) { rafId = requestAnimationFrame(draw); return; } // ~30fps is plenty for a backdrop
    lastFrameAt = now;
    if (!document.hidden) {
      ctx.clearRect(0, 0, w, h);
      const isLight = document.documentElement.classList.contains('light');
      const limit = meshActive ? nodes.length : 10;
      for (let i = 0; i < limit; i++) {
        const n = nodes[i];
        n.x += n.vx; n.y += n.vy;
        if (n.x < 0 || n.x > w) n.vx *= -1;
        if (n.y < 0 || n.y > h) n.vy *= -1;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = isLight ? 'rgba(37, 99, 235, 0.22)' : 'rgba(59, 130, 246, 0.38)';
        ctx.fill();
        for (let j = i + 1; j < limit; j++) {
          const m = nodes[j];
          const d = Math.hypot(n.x - m.x, n.y - m.y);
          if (d < 140) {
            ctx.beginPath(); ctx.moveTo(n.x, n.y); ctx.lineTo(m.x, m.y);
            ctx.strokeStyle = isLight ? `rgba(37, 99, 235, ${(1 - d / 140) * 0.08})` : `rgba(59, 130, 246, ${(1 - d / 140) * 0.13})`;
            ctx.lineWidth = 1; ctx.stroke();
          }
        }
        const md = Math.hypot(n.x - mouse.x, n.y - mouse.y);
        if (md < 170) {
          ctx.beginPath(); ctx.moveTo(n.x, n.y); ctx.lineTo(mouse.x, mouse.y);
          ctx.strokeStyle = isLight ? `rgba(37, 99, 235, ${(1 - md / 170) * 0.16})` : `rgba(56, 189, 248, ${(1 - md / 170) * 0.26})`;
          ctx.lineWidth = 1; ctx.stroke();
        }
      }
      for (let b = bursts.length - 1; b >= 0; b--) {
        const sp = bursts[b];
        sp.x += sp.vx; sp.y += sp.vy; sp.life -= 0.032;
        if (sp.life <= 0) { bursts.splice(b, 1); continue; }
        ctx.globalAlpha = sp.life;
        ctx.beginPath(); ctx.arc(sp.x, sp.y, 2, 0, Math.PI * 2);
        ctx.fillStyle = sp.c; ctx.fill();
        ctx.globalAlpha = 1;
      }
      if (swCtx) {
        swCtx.clearRect(0, 0, 88, 30);
        for (let d = 0; d < swDots.length; d++) {
          const p = swDots[d];
          p.x += meshActive ? p.vx : p.vx * 0.2;
          p.y += p.vy;
          if (p.x > 88) p.x = 0;
          if (p.y < 0 || p.y > 30) p.vy *= -1;
          swCtx.beginPath(); swCtx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
          swCtx.fillStyle = meshActive ? 'rgba(56, 189, 248, 0.7)' : 'rgba(148, 163, 184, 0.3)';
          swCtx.fill();
        }
      }
    }
    if (!reducedMotion) rafId = requestAnimationFrame(draw);
  }
  function startConstellation() {
    if (rafId === null && !document.hidden) rafId = requestAnimationFrame(draw);
  }
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) {
      if (rafId !== null) { cancelAnimationFrame(rafId); rafId = null; }
    } else {
      startConstellation();
    }
  });
  // Let the dashboard paint and load its data first; the backdrop is decorative.
  if (window.requestIdleCallback) requestIdleCallback(startConstellation, { timeout: 1500 });
  else setTimeout(startConstellation, 0);
})();

// Command Palette (Ctrl+K / ⌘K)
(function initCommandPalette() {
  const modal = document.getElementById('cmd-palette-modal');
  const input = document.getElementById('cmd-palette-input');
  const list = document.getElementById('cmd-palette-list');
  if (!modal || !input || !list) return;
  const commands = [
    { label: 'Overview Dashboard', hint: 'Overview', tab: 'tab-overview', action: () => document.querySelector('[data-target="tab-overview"]')?.click() },
    { label: 'Live Monitor', hint: 'Overview', tab: 'tab-sessions', action: () => document.querySelector('[data-target="tab-sessions"]')?.click() },
    { label: 'Session Explorer & 2D Replay', hint: 'Detection', tab: 'tab-explorer', action: () => document.querySelector('[data-target="tab-explorer"]')?.click() },
    { label: 'Attack Simulator', hint: 'Detection', tab: 'tab-adversarial', action: () => document.querySelector('[data-target="tab-adversarial"]')?.click() },
    { label: 'Benchmark Lab', keywords: 'run benchmark experiments', hint: 'Intelligence', tab: 'tab-experiments', action: () => document.querySelector('[data-target="tab-experiments"]')?.click() },
    { label: 'Sites & SDK', hint: 'Admin', tab: 'tab-sites', action: () => document.querySelector('[data-target="tab-sites"]')?.click() },
    { label: 'Team Management & Roles', hint: 'Admin', tab: 'tab-team', action: () => document.querySelector('[data-target="tab-team"]')?.click() },
    { label: 'System Health', hint: 'Admin', tab: 'tab-health', action: () => document.querySelector('[data-target="tab-health"]')?.click() },
    { label: 'Detection Settings', hint: 'Admin', tab: 'tab-settings', action: () => document.querySelector('[data-target="tab-settings"]')?.click() },
    { label: 'User Profile', hint: 'Account', tab: 'tab-profile', action: () => document.querySelector('[data-target="tab-profile"]')?.click() },
    { label: 'Account Security (Password, MFA, Sessions)', hint: 'Account', tab: 'tab-security', action: () => document.querySelector('[data-target="tab-security"]')?.click() },
    { label: 'Toggle Light / Dark Mode', hint: 'Theme', action: () => toggleThemeMode() },
    { label: 'Load Sample Demo Data', hint: 'Action', permBtn: 'seed-demo-btn', action: () => document.getElementById('seed-demo-btn')?.click() }
  ];
  function visibleCommands() {
    return commands.filter(c => {
      if (c.tab) {
        const navBtn = document.querySelector(`[data-target="${c.tab}"]`);
        if (navBtn && navBtn.classList.contains('hidden')) return false;
      }
      if (c.permBtn) {
        const btn = document.getElementById(c.permBtn);
        if (btn && (btn.classList.contains('hidden') || btn.disabled || btn.style.display === 'none')) return false;
      }
      return true;
    });
  }
  let selectedIdx = 0; let filtered = visibleCommands();
  function render() {
    list.innerHTML = filtered.map((c, i) => `
      <button type="button" data-cmd-idx="${i}" class="cmd-item w-full flex items-center justify-between px-3 py-2 rounded-lg border border-transparent text-left text-slate-200 hover:bg-white/5 transition ${i === selectedIdx ? 'selected' : ''}">
        <span class="font-medium">${c.label}</span>
        <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-400">${c.hint}</span>
      </button>
    `).join('') || '<div class="py-6 text-center text-slate-400">No matching commands</div>';
    list.querySelectorAll('.cmd-item').forEach(b => b.addEventListener('click', () => {
      const idx = Number(b.dataset.cmdIdx);
      if (filtered[idx]) { closeCommandPalette(); filtered[idx].action(); }
    }));
  }
  window.openCommandPalette = function () { modal.classList.remove('hidden'); modal.classList.add('flex'); input.value = ''; filtered = visibleCommands(); selectedIdx = 0; render(); setTimeout(() => input.focus(), 20); };
  window.closeCommandPalette = function () { modal.classList.add('hidden'); modal.classList.remove('flex'); };
  input.addEventListener('input', () => { const q = input.value.trim().toLowerCase(); filtered = visibleCommands().filter(c => c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q) || (c.keywords||'').includes(q)); selectedIdx = 0; render(); });
  input.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown') { e.preventDefault(); selectedIdx = Math.min(filtered.length - 1, selectedIdx + 1); render(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); selectedIdx = Math.max(0, selectedIdx - 1); render(); }
    else if (e.key === 'Enter' && filtered[selectedIdx]) { e.preventDefault(); const a = filtered[selectedIdx].action; closeCommandPalette(); a(); }
  });
  modal.addEventListener('click', e => { if (e.target === modal) closeCommandPalette(); });
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); modal.classList.contains('hidden') ? openCommandPalette() : closeCommandPalette(); }
    else if (e.key === 'Escape' && !modal.classList.contains('hidden')) closeCommandPalette();
  });
})();

function toggleMobileSidebar(open) {
  const sb = document.getElementById('soc-sidebar');
  const bd = document.getElementById('sidebar-backdrop');
  if (!sb || !bd) return;
  if (open) {
    sb.classList.remove('-translate-x-full');
    bd.classList.remove('hidden');
  } else {
    sb.classList.add('-translate-x-full');
    bd.classList.add('hidden');
  }
}

// Wire topbar session search to Live Monitor search
const topSearch = document.getElementById('topbar-session-search');
if (topSearch) {
  topSearch.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') {
      const monitorInput = document.getElementById('session-search-input');
      if (monitorInput) {
        monitorInput.value = topSearch.value;
        monitorInput.dispatchEvent(new Event('input'));
      }
      const btn = document.querySelector('[data-target="tab-sessions"]');
      if (btn) btn.click();
    }
  });
}

// Overview time-range & quick-filter pills
document.querySelectorAll('#overview-timerange-pills .filter-pill').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#overview-timerange-pills .filter-pill').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    if (typeof refreshAll === 'function') refreshAll();
  });
});

document.querySelectorAll('#overview-traffic-filters .filter-pill').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#overview-traffic-filters .filter-pill').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const cls = btn.dataset.trafficFilter;
    const sel = document.getElementById('session-filter-class');
    if (sel && (cls === 'ALL' || cls === 'HUMAN' || cls === 'TRADITIONAL_AUTOMATION' || cls === 'AGENTIC_AI')) {
      sel.value = cls;
    }
  });
});

// Forensic replay event layer toggles
document.querySelectorAll('#replay-event-toggles .filter-pill').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#replay-event-toggles .filter-pill').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    if (typeof replayEventFilter !== 'undefined') replayEventFilter = btn.dataset.ev || 'all';
    const label = document.getElementById('replay-timeline-label');
    if (label) label.textContent = {
      all: '00:00 ── Mouse ── Click ── Typing',
      mouse: 'Mouse path + clicks only',
      typing: 'Keyboard timing only (raw keys not collected)',
      scroll: 'Scroll events only',
    }[btn.dataset.ev] || 'All Events';
    if (typeof drawStaticTrajectory === 'function') drawStaticTrajectory();
  });
});

// Settings slider + numeric input two-way sync
function bindSettingPair(rangeId, numId, defaultVal) {
  const r = document.getElementById(rangeId);
  const n = document.getElementById(numId);
  const badge = document.getElementById('settings-unsaved-badge');
  if (!r || !n) return;
  r.addEventListener('input', () => { n.value = r.value; if (badge) badge.classList.remove('hidden'); });
  n.addEventListener('input', () => { r.value = n.value; if (badge) badge.classList.remove('hidden'); });
}
bindSettingPair('setting-straightness-range', 'setting-straightness-num', 0.95);
bindSettingPair('setting-dtw-range', 'setting-dtw-num', 0.94);
bindSettingPair('setting-keycv-range', 'setting-keycv-num', 0.05);

function resetDetectionSettings() {
  const pairs = [
    ['setting-straightness-range', 'setting-straightness-num', '0.95'],
    ['setting-dtw-range', 'setting-dtw-num', '0.94'],
    ['setting-keycv-range', 'setting-keycv-num', '0.05']
  ];
  pairs.forEach(([rId, nId, val]) => {
    const r = document.getElementById(rId);
    const n = document.getElementById(nId);
    if (r) r.value = val;
    if (n) n.value = val;
  });
  const badge = document.getElementById('settings-unsaved-badge');
  if (badge) badge.classList.remove('hidden');
  const status = document.getElementById('settings-status');
  if (status) { status.textContent = 'Defaults shown but not saved. Click Save Thresholds to apply.'; status.classList.remove('hidden'); }
}

function confirmAndRetrain() {
  const unsaved = !document.getElementById('settings-unsaved-badge')?.classList.contains('hidden');
  const warning = unsaved ? ' Unsaved threshold edits will NOT be saved by retraining.' : '';
  if (!confirm(`Retrain classifiers on the current labelled dataset?${warning}`)) return;
  if (typeof triggerModelRetrain === 'function') triggerModelRetrain();
}

function exportBenchmarkReport(fmt) {
  const data = (typeof lastBenchmarkData !== 'undefined' && lastBenchmarkData) ? lastBenchmarkData : null;
  const experiments = data?.experiments || [];
  if (!experiments.length) { const el=document.getElementById('bench-dataset-size'); if(el) el.textContent='Nothing to export yet — run Full Benchmark first.'; alert('Nothing to export yet — run Full Benchmark first.'); return; }
  const bySet = Object.fromEntries(experiments.map(e => [e.feature_set, e]));
  const best = experiments.find(e => e.id === data?.best_experiment) || null;
  const rows = [
    ['Experiment', 'Feature_Set', 'Accuracy', 'Macro_F1'],
    ['Exp_A_Browser_Only', 'browser_only', bySet.browser_only?.accuracy ?? '', bySet.browser_only?.f1_macro ?? ''],
    ['Exp_B_Mouse_Only', 'mouse_only', bySet.mouse_only?.accuracy ?? '', bySet.mouse_only?.f1_macro ?? ''],
    ['Exp_C_Combined_Features', 'combined', bySet.combined?.accuracy ?? '', bySet.combined?.f1_macro ?? ''],
    ['Best_ML_Ablation_Highest_Macro_F1', best?.feature_set || '', best?.accuracy ?? '', best?.f1_macro ?? ''],
  ];
  const metadata = {
    exported_at: new Date().toISOString(),
    warning: 'Synthetic/demo-labelled benchmark unless dataset_provenance proves otherwise; not validated real-human or live-agent accuracy.',
    dataset_provenance: data?.dataset_provenance || null,
    total_sessions: data?.total_sessions ?? null,
    train_size: data?.train_size ?? null,
    test_size: data?.test_size ?? null,
    split_strategy: data?.split_strategy || null,
    split_detail: data?.split_detail || null,
    best_experiment: data?.best_experiment || null,
    best_experiment_name: data?.best_experiment_name || best?.name || null,
    confusion_matrix_experiment: data?.confusion_matrix_experiment || null,
    confusion_matrix: data?.confusion_matrix || [],
    feature_importance_experiment: data?.feature_importance_experiment || null,
    feature_importance_method: data?.feature_importance_method || null,
    feature_importance: data?.feature_importance || [],
  };
  const csvEscape = v => `"${String(v ?? '').replaceAll('"', '""')}"`;
  const content = fmt === 'json'
    ? JSON.stringify({ ...metadata, experiments: rows.slice(1).map(r => ({ name: r[0], feature_set: r[1], accuracy: r[2], macro_f1: r[3] })) }, null, 2)
    : [
        ['# SentinelTrace benchmark export'],
        ['# Warning', metadata.warning],
        ['# Dataset provenance', JSON.stringify(metadata.dataset_provenance)],
        ['# Total/train/test', metadata.total_sessions, metadata.train_size, metadata.test_size],
        ['# Split', metadata.split_detail || metadata.split_strategy || ''],
        ['# Confusion matrix experiment', metadata.confusion_matrix_experiment || ''],
        ['# Confusion matrix', JSON.stringify(metadata.confusion_matrix)],
        [],
        ...rows,
      ].map(r => r.map(csvEscape).join(',')).join('\n');
  const blob = new Blob([content], { type: fmt === 'json' ? 'application/json' : 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `sentineltrace-benchmark.${fmt}`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function runAllAdversarialScenarios() {
  const types = ['simple_bot', 'synthetic_jitter', 'trajectory_replay', 'evasive_bot', 'simulated_agent'];
  const wrap = document.getElementById('adv-summary-matrix');
  const tbody = document.getElementById('adv-summary-tbody');
  const runBtn = document.getElementById('run-all-attacks-btn');
  if (!wrap || !tbody || runBtn?.disabled) return;
  const buttons = [...document.querySelectorAll('[data-action="runAdversarialSimulation"], #run-all-attacks-btn')];
  buttons.forEach(b => { b.disabled = true; });
  wrap.classList.remove('hidden');
  tbody.innerHTML = '<tr><td colspan="4" class="py-4 text-center text-slate-400">Running all 5 adversarial scenarios...</td></tr>';
  const rows = [];
  try {
    for (const t of types) {
      try {
        const res = await apiFetch('/api/v1/adversarial/simulate', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ attack_type: t })
        });
        const d = await res.json().catch(() => ({}));
        if (!res.ok || d.error || !d.final_verdict) throw new Error(d.detail || d.error || `HTTP ${res.status}`);
        const layers = adversarialLayers(d).join(', ') || 'None';
        const outcome = adversarialOutcome(t, d);
        const badgeClass = outcome.detected ? 'badge-human' : (outcome.uncertain ? 'badge-uncertain' : 'badge-bot');
        rows.push(`<tr><td class="py-2.5 px-4 font-mono text-white">${escapeHTML(d.attack_name || t)}</td><td class="py-2.5 px-4 font-semibold">${escapeHTML(d.final_verdict)}</td><td class="py-2.5 px-4 font-mono text-slate-300">${escapeHTML(layers)}</td><td class="py-2.5 px-4"><span class="px-2 py-0.5 rounded text-[10px] font-bold ${badgeClass}">${escapeHTML(outcome.label)}</span></td></tr>`);
      } catch (e) {
        rows.push(`<tr><td class="py-2.5 px-4 font-mono">${escapeHTML(t)}</td><td colspan="3" class="py-2.5 px-4 text-red-400">ERROR — ${escapeHTML(e.message || String(e))}</td></tr>`);
      }
      tbody.innerHTML = rows.join('');
    }
  } finally {
    buttons.forEach(b => { b.disabled = false; });
  }
}
