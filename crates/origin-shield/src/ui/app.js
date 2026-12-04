const params = new URLSearchParams(window.location.search);
// F-20 credential split: the URL carries a one-time bootstrap key (`?k=`),
// exchanged once for the session token via POST /api/session. The session
// token lives in JS memory only. `?token=` remains for direct/legacy use.
let TOKEN = params.get('token') || '';
async function bootstrapToken() {
  const k = params.get('k');
  if (!TOKEN && k) {
    try {
      const r = await fetch('/api/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: k })
      });
      const d = await r.json();
      if (d && d.token) TOKEN = d.token;
    } catch { /* fall through: locked-out until relaunch */ }
  }
  if (window.history && window.history.replaceState) {
    window.history.replaceState({}, document.title, window.location.pathname);
  }
  // R-3: a used/expired launch link is a first-class screen, not a blank shell
  // failing every call with a raw 401.
  const wanted = k || params.get('token');
  if (wanted && !TOKEN) {
    APP.deadLink = true;
    for (const id of ['view-wizard', 'view-unlock', 'view-app']) {
      document.getElementById(id).classList.add('hidden');
    }
    document.getElementById('view-dead').classList.remove('hidden');
  }
}

const APP = {
  inWizard: false,
  tab: 'home',
  status: null,
  doctor: null,
  identity: null,
  contacts: [],
  approvals: [],
  secrets: [],
  memory: [],
  allMemory: [],
  pass: [],
  passFolders: [],
  passCounts: {},
  passFilter: 'all',
  events: [],
  telemetry: null,
  streamPulses: [],
  streamBuffer: [],
  streamPaused: false,
  streamFilter: 'all',
  lastSeenPulseSeq: 0,
  expandedPulseSeq: null,
  harnesses: [],
  tunnel: null,
  lastShards: null,
  downloadedShards: {},
  pendingDeletes: {},
  notaryList: [],
  lastNotary: null,
  engines: null,
  lastOcra: null,
  files: { seal: null, open: null, sign: null, verData: null, verSig: null, inspect: null },
  sig: {},
  cmdkIdx: 0,
  lastFocusEl: null,
  presence: null,
  checklistDismissed: new Set(),
  modalDirty: false,
  modalDirtyBound: false,
  revealTimer: null,
  sse: null
};

async function withBusyButton(btnOrId, busyLabel, fn, cancellable) {
  const btn = typeof btnOrId === 'string' ? document.getElementById(btnOrId) : btnOrId;
  if (!btn) return await fn(null);
  const prevText = btn.textContent;
  const started = Date.now();
  btn.disabled = true;
  btn.textContent = busyLabel;
  let cancelLink = null;
  if (cancellable) {
    cancelLink = document.createElement('button');
    cancelLink.type = 'button';
    cancelLink.className = 'sm ghost';
    cancelLink.textContent = 'Cancel';
    btn.after(cancelLink);
  }
  const timer = setInterval(() => {
    const secs = Math.floor((Date.now() - started) / 1000);
    if (secs >= 1) btn.textContent = `${busyLabel} (${secs}s)`;
  }, 1000);
  try {
    return await fn(cancelLink);
  } finally {
    clearInterval(timer);
    if (cancelLink) cancelLink.remove();
    btn.disabled = false;
    btn.textContent = prevText;
  }
}

const ICON_COPY = '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="5" y="5" width="9" height="9" rx="2"/><path d="M11 3H4a2 2 0 0 0-2 2v7"/></svg>';
const ICON_CHECK = '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 8.5 6.5 12 13 4.5"/></svg>';

function copyBtnHtml(label, onclickAttr) {
  return `<button class="sm copy-btn btn-icon-left" onclick="${onclickAttr}"><span class="ic-swap"><span class="ic-a">${ICON_COPY}</span><span class="ic-b">${ICON_CHECK}</span></span><span>${esc(label)}</span></button>`;
}

function flashCopyIcon(btn) {
  const swap = btn && btn.querySelector && btn.querySelector('.ic-swap');
  if (!swap) return;
  swap.classList.add('swapped');
  setTimeout(() => swap.classList.remove('swapped'), 1600);
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function jsArg(v) {
  return esc(JSON.stringify(v));
}

async function api(method, path, body, signal) {
  const opts = { method, headers: { 'X-Origin-Shield-Token': TOKEN } };
  if (APP.presence) opts.headers['X-Origin-Shield-Presence'] = APP.presence;
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  if (signal) opts.signal = signal;
  const r = await fetch(path, opts);
  const data = await r.json().catch(() => ({ error: 'Invalid JSON response' }));
  if (!r.ok) throw new Error(humanError(r.status, data, path));
  return data;
}

// T-1: translate protocol/backend strings into the user's task language. Raw
// header names, Rust wrappers, and CLI advice stay in the operations stream.
function humanError(status, data, path) {
  const raw = (data && data.error) || ('HTTP ' + status);
  if (data && data.presence_required) {
    return 'Confirm your presence: lock and unlock Origin Shield, then retry this action.';
  }
  if (status === 429) {
    const secs = data && data.retry_after_secs ? ` in ${data.retry_after_secs}s` : '';
    return `Too many unlock attempts — wait${secs} before trying again.`;
  }
  if (path === '/api/unlock' || path === '/api/setup') return raw;
  if (status === 401) {
    return 'This launch session is no longer authorized. Run `origin shield` again for a fresh link.';
  }
  if (raw.includes('human authority disabled') || raw.includes('unlock vault first')) {
    return 'Unlock the vault to continue.';
  }
  if (raw.includes('native-host key is scoped')) {
    return 'The browser connector can only list and fill credentials. Use the Shield console for this action.';
  }
  if (raw.includes('worker pool busy')) return 'Origin Shield is busy — retry in a few seconds.';
  if (raw.includes('forbidden host header') || raw.includes('forbidden cross-origin')) {
    return 'Blocked a cross-origin or re-bound request. Open Shield from its local launch link.';
  }
  return raw;
}

function toast(msg, isErr) {
  const wrap = document.getElementById('toast-wrap');
  const el = document.createElement('div');
  el.className = 'toast ' + (isErr ? 'bad' : 'ok');
  el.setAttribute('role', isErr ? 'alert' : 'status');
  const span = document.createElement('span');
  span.className = 'toast-msg';
  span.textContent = msg;
  el.appendChild(span);
  wrap.appendChild(el);
  setTimeout(() => {
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 170);
  }, 3900);
}

function toastWithAction(msg, actionLabel, onAction, timeoutMs = 5000) {
  const wrap = document.getElementById('toast-wrap');
  const el = document.createElement('div');
  el.className = 'toast ok';
  const span = document.createElement('span');
  span.className = 'toast-msg';
  span.textContent = msg;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'sm toast-undo';
  btn.textContent = actionLabel;
  let dismissed = false;
  const closeToast = () => {
    if (dismissed) return;
    dismissed = true;
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 170);
  };
  btn.addEventListener('click', () => {
    closeToast();
    if (typeof onAction === 'function') onAction();
  });
  el.appendChild(span);
  el.appendChild(btn);
  wrap.appendChild(el);
  setTimeout(closeToast, timeoutMs);
}

function scheduleUndoableDelete(key, msg, commitFn, restoreFn) {
  const prev = APP.pendingDeletes[key];
  if (prev) clearTimeout(prev.timer);
  const timer = setTimeout(async () => {
    delete APP.pendingDeletes[key];
    try { await commitFn(); }
    catch (e) { toast(e.message, true); if (typeof restoreFn === 'function') restoreFn(); }
  }, 5000);
  APP.pendingDeletes[key] = { timer, restoreFn };
  if (typeof restoreFn === 'function') restoreFn();
  toastWithAction(msg + ' (undo available 5s)', 'Undo', () => {
    const entry = APP.pendingDeletes[key];
    if (entry) {
      clearTimeout(entry.timer);
      delete APP.pendingDeletes[key];
    }
    toast('Restored — delete cancelled', false);
    if (typeof restoreFn === 'function') restoreFn();
  }, 5000);
}

function showInlineErr(id, msg) {
  const el = document.getElementById(id);
  if (!el) return;
  if (!msg) { el.classList.add('hidden'); el.textContent = ''; el.removeAttribute('role'); }
  else { el.textContent = msg; el.classList.remove('hidden'); el.setAttribute('role', 'alert'); }
}

function togglePwVis(inputId, btn) {
  const inp = document.getElementById(inputId);
  if (!inp) return;
  const show = inp.type === 'password';
  inp.type = show ? 'text' : 'password';
  if (btn) btn.textContent = show ? 'Hide' : 'Show';
}

function formatAge(secs) {
  if (secs == null) return 'Never recorded';
  if (secs < 60) return secs + 's ago';
  if (secs < 3600) return Math.floor(secs / 60) + 'm ago';
  if (secs < 86400) return Math.floor(secs / 3600) + 'h ago';
  return Math.floor(secs / 86400) + 'd ago';
}

function bufToB64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function b64ToBlob(b64, mime = 'application/octet-stream') {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Blob([bytes], { type: mime });
}

function downloadB64(filename, b64, mime) {
  const blob = b64ToBlob(b64, mime);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function bindDropzone(dropId, inputId, key) {
  const dz = document.getElementById(dropId);
  const inp = document.getElementById(inputId);
  if (!dz || !inp) return;
  const read = file => {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      APP.files[key] = { name: file.name, b64: bufToB64(reader.result), size: file.size };
      dz.firstChild.textContent = `Loaded: ${file.name} (${file.size} bytes) — drop/click to replace `;
    };
    reader.readAsArrayBuffer(file);
  };
  dz.addEventListener('click', () => inp.click());
  inp.addEventListener('change', () => read(inp.files[0]));
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('dragover'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
  dz.addEventListener('drop', e => {
    e.preventDefault();
    dz.classList.remove('dragover');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) read(e.dataTransfer.files[0]);
  });
}

// ── View Router ──────────────────────────────────────────────────────────
function syncTopView(st) {
  if (APP.deadLink) return;
  const wiz = document.getElementById('view-wizard');
  const unl = document.getElementById('view-unlock');
  const app = document.getElementById('view-app');

  if (!st.vault_initialized || APP.inWizard) {
    APP.inWizard = true;
    wiz.classList.remove('hidden');
    unl.classList.add('hidden');
    app.classList.add('hidden');
  } else if (!st.human_controls_enabled) {
    wiz.classList.add('hidden');
    unl.classList.remove('hidden');
    app.classList.add('hidden');
    document.getElementById('unlock-home-meta').textContent = `${st.home_dir} · ${(st.vault_kind || '').toUpperCase()}`;
    const pw = document.getElementById('unlock-pw');
    if (pw && document.activeElement !== pw) setTimeout(() => pw.focus(), 30);
  } else {
    wiz.classList.add('hidden');
    unl.classList.add('hidden');
    app.classList.remove('hidden');
    connectEventStream();
    if (st.presence_required && !APP.presence) {
      toast('Confirmed presence required for signing & approvals — lock and unlock to confirm', true);
    }
  }
  if (!st.human_controls_enabled || APP.inWizard) closeEventStream();
}

function connectEventStream() {
  if (APP.sse || typeof EventSource === 'undefined' || !TOKEN) return;
  try {
    const es = new EventSource('/api/events/stream?token=' + encodeURIComponent(TOKEN) + (APP.presence ? '&presence=' + encodeURIComponent(APP.presence) : ''));
    es.addEventListener('tick', () => refreshAll(false));
    es.addEventListener('telemetry', ev => {
      try {
        const snap = JSON.parse(ev.data);
        onTelemetryFrame(snap);
      } catch {}
    });
    es.onerror = () => {
      updateSseBadge(false, 0);
      closeEventStream();
    };
    APP.sse = es;
    updateSseBadge(true, APP.telemetry ? APP.telemetry.active_sse : 1);
  } catch {}
}

function updateSseBadge(live, count) {
  const b = document.getElementById('sse-live-badge');
  if (!b) return;
  if (live) {
    b.className = 'pill tnum';
    b.innerHTML = `<span class="live-dot pulsing"></span><span>Live · ${esc(count || 1)} stream</span>`;
  } else {
    b.className = 'pill warn';
    b.textContent = 'Polling';
  }
}

function closeEventStream() {
  if (APP.sse) {
    try { APP.sse.close(); } catch {}
    APP.sse = null;
  }
}
window.addEventListener('beforeunload', closeEventStream);

function switchTab(tab) {
  if (tab === 'notary' || tab === 'ceremony') return switchStudio(tab);
  APP.tab = tab;
  document.querySelectorAll('.nav-btn').forEach(b => {
    const active = b.dataset.tab === tab;
    b.classList.toggle('active', active);
    if (active) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.tab-panel').forEach(p => {
    const match = p.id === 'tab-' + tab;
    p.classList.toggle('hidden', !match);
    p.classList.remove('view-enter');
    if (match) {
      void p.offsetWidth;
      p.classList.add('view-enter');
    }
  });
  const pane = document.getElementById('main-pane');
  if (pane) pane.scrollTop = 0;

  if (tab === 'home' || tab === 'health') loadDoctor();
  if (tab === 'engines') loadEnginesStatus(false);
  if (tab === 'contacts' || tab === 'studio') loadIdentityAndContacts();
  if (tab === 'memory') loadAllMemory();
  if (tab === 'network') loadTunnelIdentity();
  if (tab === 'harnesses') loadHarnesses();
  if (tab === 'studio') { loadNotaryList(); toggleOcraKeySource(); }
  if (tab === 'release') loadReleaseStatus();
}

function updateWizTierWarning() {
  const tier = document.getElementById('wiz-tier')?.value || 'standard';
  const warn = document.getElementById('wiz-tier-warn');
  if (warn) warn.classList.toggle('hidden', tier !== 'nano');
}

// ── Setup Wizard ─────────────────────────────────────────────────────────
document.getElementById('wiz-decoy-toggle').addEventListener('change', e => {
  document.getElementById('wiz-decoy-wrap').classList.toggle('hidden', !e.target.checked);
});
document.getElementById('wiz-pw').addEventListener('input', e => {
  const v = e.target.value || '';
  const fill = document.getElementById('wiz-pw-fill');
  const hint = document.getElementById('wiz-pw-hint');
  let score = 0;
  if (v.length >= 8) score += 25;
  if (v.length >= 14) score += 25;
  if (/[A-Z]/.test(v) && /[a-z]/.test(v)) score += 20;
  if (/[0-9]/.test(v)) score += 15;
  if (/[^A-Za-z0-9]/.test(v) || v.split(/\s+/).length >= 4) score += 15;
  fill.style.transform = `scaleX(${(score / 100).toFixed(3)})`;
  fill.style.background = score >= 80 ? 'var(--ok)' : score >= 50 ? 'var(--warn)' : 'var(--bad)';
  hint.textContent = v.length < 8 ? 'Minimum 8 characters required' : score >= 80 ? 'Strong passphrase' : 'Good — longer phrases add extra margin';
});

function wizardGoStep(n) {
  [0,1,2,3].forEach(i => {
    document.getElementById('wiz-step-' + i).classList.toggle('hidden', i !== n);
    const pill = document.getElementById('wiz-pill-' + i);
    pill.classList.toggle('active', i === n);
    pill.classList.toggle('done', i < n);
  });
  if (n === 3) renderWizardHarnesses();
}

async function wizardCreateVault() {
  showInlineErr('wiz-err-1', '');
  const pw = document.getElementById('wiz-pw').value;
  const pw2 = document.getElementById('wiz-pw2').value;
  const tier = document.getElementById('wiz-tier').value;
  const useDecoy = document.getElementById('wiz-decoy-toggle').checked;
  const decoyPw = useDecoy ? document.getElementById('wiz-decoy-pw').value : '';
  if (pw.length < 8) return showInlineErr('wiz-err-1', 'Passphrase must be at least 8 characters.');
  if (pw !== pw2) return showInlineErr('wiz-err-1', 'Passphrases do not match.');
  if (useDecoy && decoyPw.length < 8) return showInlineErr('wiz-err-1', 'Decoy passphrase must be at least 8 characters.');
  if (useDecoy && decoyPw === pw) return showInlineErr('wiz-err-1', 'Decoy passphrase must differ from master passphrase.');

  return withBusyButton('wiz-create-btn', 'Generating keys (Argon2id + PQ)…', async () => {
    try {
      const rSetup = await api('POST', '/api/setup', { passphrase: pw, decoy_passphrase: useDecoy ? decoyPw : null, tier, start_daemon: true });
      APP.presence = rSetup.presence_id || APP.presence;
      startPresenceHeartbeat();
      document.getElementById('wiz-pw').value = '';
      document.getElementById('wiz-pw2').value = '';
      document.getElementById('wiz-decoy-pw').value = '';
      toast('Vault created and unlocked', false);
      wizardGoStep(2);
    } catch (e) {
      showInlineErr('wiz-err-1', e.message);
    }
  });
}

function wizardPreset(name, url) {
  document.getElementById('wiz-sec-name').value = name;
  document.getElementById('wiz-sec-url').value = url;
  document.getElementById('wiz-sec-val').focus();
}

async function wizardSaveSecret() {
  showInlineErr('wiz-err-2', '');
  const name = document.getElementById('wiz-sec-name').value.trim();
  const upstream = document.getElementById('wiz-sec-url').value.trim();
  const value = document.getElementById('wiz-sec-val').value;
  if (!name || !upstream || !value) return showInlineErr('wiz-err-2', 'Fill all three fields or click Skip.');
  try {
    await api('POST', '/api/secrets/upsert', { name, upstream, value, env_var: name });
    document.getElementById('wiz-sec-val').value = '';
    toast('Saved guarded API key ' + name, false);
    wizardGoStep(3);
  } catch (e) { showInlineErr('wiz-err-2', e.message); }
}

async function renderWizardHarnesses() {
  const list = await api('GET', '/api/harnesses');
  APP.harnesses = list.harnesses || [];
  document.getElementById('wiz-harness-list').innerHTML = APP.harnesses.map(h => `
    <div class="item">
      <div class="item-col">
        <div class="item-title">${esc(h.label)} ${h.installed ? '<span class="tag ok">Installed</span>' : '<span class="item-meta">(not installed)</span>'}</div>
        <div class="item-meta mono">${esc(h.config_path)}</div>
      </div>
      <div class="item-actions">
        <button class="sm" onclick="wireHarness('${esc(h.id)}', true)">${h.wired ? 'Update Config' : 'Connect'}</button>
      </div>
    </div>
  `).join('');
}

async function enterCockpit() {
  APP.inWizard = false;
  await refreshAll(true);
}

// ── Unlock ───────────────────────────────────────────────────────────────
async function submitUnlock() {
  showInlineErr('unlock-err', '');
  const pw = document.getElementById('unlock-pw').value;
  const ttl = Number(document.getElementById('unlock-ttl').value || 28800);
  const sshConfirm = document.getElementById('unlock-ssh-confirm').checked;
  if (!pw) return showInlineErr('unlock-err', 'Enter your master passphrase.');
  return withBusyButton('unlock-btn', 'Unlocking (Argon2id)…', async () => {
    try {
      const r = await api('POST', '/api/unlock', { passphrase: pw, ttl_secs: ttl, enable_ssh: true, ssh_confirm_required: sshConfirm, start_daemon: true });
      APP.presence = r.presence_id || APP.presence;
      startPresenceHeartbeat();
      document.getElementById('unlock-pw').value = '';
      toast('Vault unlocked', false);
      await refreshAll(true);
    } catch (e) {
      showInlineErr('unlock-err', e.message);
    }
  });
}

// ── Human Presence Heartbeat (F-01/L1) ───────────────────────────────────
let presenceTimer = null;
function startPresenceHeartbeat() {
  if (!APP.presence || presenceTimer) return;
  presenceTimer = setInterval(async () => {
    if (!APP.presence) { clearInterval(presenceTimer); presenceTimer = null; return; }
    try {
      const r = await fetch('/api/presence/heartbeat', {
        method: 'POST',
        headers: { 'X-Origin-Shield-Token': TOKEN, 'Content-Type': 'application/json' },
        body: JSON.stringify({ presence_id: APP.presence })
      });
      const d = await r.json().catch(() => ({}));
      if (d && d.live === false) { APP.presence = null; clearInterval(presenceTimer); presenceTimer = null; }
    } catch { /* transient loopback errors are non-fatal */ }
  }, 10000);
}

// ── Main Refresh Loop (DOM-diffed) ───────────────────────────────────────
async function refreshAll(force) {
  if (APP.inWizard && !force) return;
  try {
    const st = await api('GET', '/api/status');
    APP.status = st;
    syncTopView(st);
    if (!st.vault_initialized || !st.human_controls_enabled || APP.inWizard) return;

    renderStatusChrome(st, force);
    const fetches = [
      api('GET', '/api/approvals'),
      api('GET', '/api/secrets'),
      api('GET', '/api/memory/quarantine'),
      api('GET', '/api/pass/list'),
      api('GET', '/api/events')
    ];
    if (force || !APP.telemetry) fetches.push(api('GET', '/api/telemetry'));
    const [ap, sec, mem, passRes, ev, telRes] = await Promise.all(fetches);

    APP.approvals = ap.pending || [];
    APP.secrets = sec.secrets || [];
    APP.memory = mem.pending || [];
    APP.pass = passRes.entries || [];
    APP.passFolders = passRes.folders || [];
    APP.passCounts = passRes.counts || {};
    APP.events = ev.events || [];
    if (telRes) onTelemetryFrame(telRes);

    if (!APP.doctor || force) loadDoctor();
    renderOverview(st, force);
    renderApprovals(force);
    renderSecrets(force);
    renderMemoryQuarantine(force);
    renderPassRail(force);
    renderPassList(force);
    renderEvents(force);
    updateBadges();
  } catch (e) {
    if (force) toast('Refresh failed: ' + e.message, true);
  }
}

function updateBadges() {
  const nApp = APP.approvals.length;
  const badge = document.getElementById('nav-app-badge');
  badge.textContent = String(nApp);
  badge.classList.toggle('hidden', nApp === 0);
  document.title = (nApp > 0 ? `(${nApp}) ` : '') + 'Origin Shield — Sovereign Security Suite';

  const nMem = APP.memory.length;
  const memBadge = document.getElementById('nav-mem-badge');
  memBadge.textContent = String(nMem);
  memBadge.classList.toggle('hidden', nMem === 0);
}

// B-1/B-2/B-3: ONE derived verdict per status frame, consumed by the pill,
// posture ring, banners, and stat cards. Mechanism details are subtitles;
// the headline is always the thing the user must act on next.
function deriveVerdict(st) {
  if (!st) return { id: 'unknown', headline: 'Status unavailable', severity: 'warn', detail: '' };
  const layers = st.layers || {};
  if (st.identity_mismatch) {
    return {
      id: 'split_brain', headline: 'Split-brain identity', severity: 'bad',
      detail: `Daemon ${st.daemon_fingerprint || '?'} ≠ Shield ${st.shield_fingerprint || '?'} — lock and unlock to restart the daemon.`
    };
  }
  if (st.presence_required && st.human_controls_enabled && layers.presence === 'absent') {
    return {
      id: 'presence', headline: 'Presence needed', severity: 'warn',
      detail: 'Signing, approvals, and vault mutations are paused until you lock and unlock to confirm a live human surface.'
    };
  }
  if ((APP.approvals || []).length > 0) {
    return {
      id: 'approvals', headline: `${APP.approvals.length} approval(s) waiting`, severity: 'warn',
      detail: 'Review caller process and scope before allowing a signature or credential injection.'
    };
  }
  const backup = (st.checklist || []).find(c => c.id === 'backup');
  if (st.vault_initialized && backup && !backup.done) {
    return {
      id: 'backup', headline: 'Backup needed', severity: 'warn',
      detail: backup.why || 'Create a round-trip verified encrypted backup.'
    };
  }
  if (!st.vault_initialized) {
    return { id: 'setup', headline: 'Vault not initialized', severity: 'warn', detail: 'Create or recover a sovereign vault.' };
  }
  if (!st.human_controls_enabled) {
    return {
      id: 'locked', headline: 'Shield locked', severity: 'warn',
      detail: `Daemon: ${layers.daemon || (st.unlocked ? 'attached' : 'offline')} · unlock to use human-only vaults.`
    };
  }
  const mins = Math.ceil((st.shield_session_remaining_secs || 0) / 60);
  return {
    id: 'protected', headline: 'Protected', severity: 'ok',
    detail: `Shield unlocked · ${mins}m left · daemon ${layers.daemon || 'attached'} · presence ${layers.presence || 'not required'}`
  };
}

function renderStatusChrome(st, force) {
  const v = deriveVerdict(st);
  const sig = JSON.stringify([v.id, v.headline, v.detail, st.shield_session_remaining_secs, st.home_dir]);
  if (!force && APP.sig.chrome === sig) return;
  APP.sig.chrome = sig;
  const pill = document.getElementById('top-pill');
  const mins = Math.ceil((st.shield_session_remaining_secs || 0) / 60);
  pill.textContent = v.id === 'protected' ? `Protected · ${mins}m` : v.headline;
  pill.className = 'pill tnum' + (v.severity === 'ok' ? '' : ' warn');
  pill.title = v.detail;
  document.getElementById('top-home').textContent = st.home_dir || '';
}

function renderOverview(st, force) {
  const dismissed = Array.from(APP.checklistDismissed || []).sort();
  const sig = JSON.stringify([
    st.identity_mismatch, st.presence_active, st.human_controls_enabled, st.layers,
    st.checklist, dismissed, APP.approvals.length, APP.secrets.length, APP.memory.length,
    APP.pass.length, st.contacts_count, APP.doctor && APP.doctor.score
  ]);
  if (!force && APP.sig.overview === sig) return;
  APP.sig.overview = sig;

  const v = deriveVerdict(st);
  const banners = [];
  if (v.id === 'split_brain') {
    banners.push(`<div class="banner"><div><strong>${esc(v.headline)}:</strong> ${esc(v.detail)}</div><button class="sm warn" onclick="openConfirmLock()">Lock Session</button></div>`);
  } else if (v.id === 'presence') {
    banners.push(`<div class="banner"><div><strong>${esc(v.headline)}:</strong> ${esc(v.detail)}</div><button class="sm primary" onclick="openConfirmLock()">Lock & Re-unlock</button></div>`);
  } else if (v.id === 'approvals') {
    banners.push(`<div class="banner"><div><strong>${esc(v.headline)}:</strong> ${esc(v.detail)}</div><button class="sm primary" onclick="switchTab('approvals')">Review Now</button></div>`);
  } else if (v.id === 'backup') {
    banners.push(`<div class="banner"><div><strong>${esc(v.headline)}:</strong> ${esc(v.detail)}</div><button class="sm warn" onclick="quickBackupNow()">Backup Now</button></div>`);
  }
  document.getElementById('home-banners').innerHTML = banners.join('');

  // The score measures safeguards, not presence flags. No fabricated fallback:
  // doctor's separate diagnostics score remains on the Doctor panel only.
  const all = st.checklist || [];
  const visible = all.filter(c => !(c.dismissible && APP.checklistDismissed.has(c.id)));
  const done = visible.filter(c => c.done).length;
  const score = visible.length ? Math.round((done / visible.length) * 100) : 100;
  const circ = 2 * Math.PI * 36;
  const offset = circ * (1 - score / 100);
  const ringColor = v.severity === 'bad' ? 'var(--bad)' : v.severity === 'warn' ? 'var(--warn)' : 'var(--ok)';
  const agentCount = (APP.telemetry && APP.telemetry.agents && APP.telemetry.agents.length) || 0;
  const layers = st.layers || {};
  document.getElementById('home-posture-panel').innerHTML = `
    <div class="bezel-inner">
      <div class="eyebrow">Security posture</div>
      <div class="posture-hero">
        <div class="posture-ring-wrap">
          <svg viewBox="0 0 88 88"><circle cx="44" cy="44" r="36" fill="none" stroke="rgba(237,237,237,0.08)" stroke-width="8"/><circle class="posture-ring-fg" cx="44" cy="44" r="36" fill="none" stroke="${ringColor}" stroke-width="8" stroke-linecap="round" stroke-dasharray="${circ}" stroke-dashoffset="${offset}"/></svg>
          <div class="posture-score-num tnum">${score}%</div>
        </div>
        <div style="flex:1;min-width:220px;">
          <div class="panel-title">${esc(v.headline)}</div>
          <div class="item-meta">${esc(v.detail)} · ${done}/${visible.length} safeguards complete</div>
          <div class="checklist-grid">
            ${visible.map(c => `<div class="chk-pill" onclick="switchTab('${esc(c.view)}')"><span>${esc(c.label)}</span><span class="tag ${c.done ? 'ok' : ''}">${c.done ? '✓ Done' : 'Set Up'}</span>${!c.done && c.dismissible ? `<button class="sm ghost" title="Not needed for my setup" onclick="event.stopPropagation();dismissChecklist(${jsArg(c.id)})">Dismiss</button>` : ''}</div>`).join('')}
          </div>
        </div>
      </div>
    </div>`;

  const sshTxt = st.ping && st.ping.ssh_agent_active ? (st.ping.ssh_confirm_required ? 'Confirm' : 'Auto') : 'Off';
  const decoyBadge = st.vault_kind === 'oidb' ? '<span class="tag ok">Decoy Armed</span>' : '';
  document.getElementById('ov-stats').innerHTML = `
    <div class="stat-card"><div class="stat-label"><span>Vault</span>${decoyBadge}</div><div class="stat-value">${layers.shield === 'unlocked' ? 'Unlocked' : 'Locked'}</div><div class="stat-sub">${esc((st.vault_kind || 'vault').toUpperCase())} · daemon ${esc(layers.daemon || 'offline')}</div></div>
    <div class="stat-card"><div class="stat-label"><span>AI firewall</span></div><div class="stat-value tnum">${APP.secrets.length}</div><div class="stat-sub">Guarded API keys</div></div>
    <div class="stat-card"><div class="stat-label"><span>Personal vault</span></div><div class="stat-value tnum">${APP.pass.length} / ${st.contacts_count || 0}</div><div class="stat-sub">Logins / trusted contacts</div></div>
    <div class="stat-card"><div class="stat-label"><span>SSH &amp; memory</span></div><div class="stat-value tnum">${esc(sshTxt)} · ${APP.memory.length}</div><div class="stat-sub">SSH guard · facts waiting</div></div>
  `;

  renderOverviewPulses();

  const coreSub = document.getElementById('topo-core-sub');
  if (coreSub) {
    coreSub.textContent = layers.shield === 'unlocked' ? 'Unlocked' : 'Locked';
  }
}

function dismissChecklist(id) {
  APP.checklistDismissed.add(id);
  if (APP.status) renderOverview(APP.status, true);
}

function renderTelemetryCards(snap) {
  if (!snap) return;
  const buckets = snap.buckets || [];
  const opsRecent = buckets.reduce((a, b) => a + (b.ops || 0), 0);
  const t = snap.totals || {};

  const opsCard = document.getElementById('telemetry-spark-ops');
  if (opsCard) {
    opsCard.innerHTML = `
      <div>
        <div class="spark-head"><span class="stat-label">Live operations</span><span class="item-meta mono tnum" style="margin:0;">${esc(opsRecent)} in last 60s</span></div>
        <div class="spark-kpi">${esc(t.ops ?? 0)}</div>
      </div>
      ${renderOpsChart(buckets)}
      <div class="item-meta mono tnum">Vault ${esc(t.vault ?? 0)} · Memory ${esc(t.memory ?? 0)} · SSH ${esc(t.ssh ?? 0)}</div>`;
  }

  const blkCard = document.getElementById('telemetry-spark-blocks');
  if (blkCard) {
    const blockedCount = t.blocked ?? 0;
    blkCard.innerHTML = `
      <div>
        <div class="spark-head"><span class="stat-label">Redactions &amp; blocks</span><span class="tag ${blockedCount > 0 ? 'bad' : ''} tnum">${esc(blockedCount)} blocked</span></div>
        <div class="spark-kpi">${esc(t.redactions ?? 0)}</div>
      </div>
      <div class="item-meta">Stream secret redactions and fail-closed policy blocks</div>`;
  }

  const capCard = document.getElementById('telemetry-capacity-card');
  if (capCard) {
    const ttlRem = snap.ttl_remaining_secs || 0;
    const ttlTot = Math.max(1, snap.ttl_total_secs || 28800);
    const ttlPct = snap.unlocked ? Math.max(2, Math.min(100, Math.round((ttlRem / ttlTot) * 100))) : 0;
    const wPct = Math.round(((snap.active_workers || 0) / Math.max(1, snap.max_workers || 24)) * 100);
    const sPct = Math.round(((snap.active_sse || 0) / Math.max(1, snap.max_sse || 8)) * 100);
    const workerScale = (Math.max(4, Math.max(wPct, sPct)) / 100).toFixed(3);
    capCard.innerHTML = `
      <div>
        <div class="spark-head"><span class="stat-label">Runtime capacity</span><span class="tag ${snap.unlocked ? 'ok' : 'warn'}">${snap.unlocked ? 'Armed' : 'Locked'}</span></div>
        <div class="cap-item">
          <div class="cap-row"><span>Daemon RAM TTL</span><span>${snap.unlocked ? Math.ceil(ttlRem / 60) + 'm left' : 'Locked'}</span></div>
          <div class="cap-bar"><div class="cap-fill ${ttlPct < 15 ? 'warn' : ''}" style="transform:scaleX(${(ttlPct / 100).toFixed(3)})"></div></div>
        </div>
        ${snap.shield_session_remaining_secs != null ? `<div class="cap-item">
          <div class="cap-row"><span>Shield session</span><span>${snap.human_controls_enabled ? Math.ceil(snap.shield_session_remaining_secs / 60) + 'm left' : 'Locked'}</span></div>
          <div class="cap-bar"><div class="cap-fill ${snap.shield_session_remaining_secs < 900 ? 'warn' : ''}" style="transform:scaleX(${Math.max(0.04, Math.min(1, (snap.shield_session_remaining_secs || 0) / (snap.ttl_total_secs || 28800))).toFixed(3)})"></div></div>
        </div>` : ''}
        <div class="cap-item">
          <div class="cap-row"><span>Workers · SSE streams</span><span>${snap.active_workers || 0}/${snap.max_workers || 24} · ${snap.active_sse || 0}/${snap.max_sse || 8}</span></div>
          <div class="cap-bar"><div class="cap-fill" style="transform:scaleX(${workerScale})"></div></div>
        </div>
      </div>`;
  }
}

// The crafted chart moment (unslop visuals pass): a quiet ops/min line with a
// soft area fill, one accent, muted baseline. Data is the real per-second
// buckets from the telemetry hub — never placeholder noise.
function renderOpsChart(buckets) {
  const vals = (buckets || []).map(b => Math.max(0, b.ops || 0));
  if (vals.length < 2) {
    return '<div class="ops-chart-empty item-meta">Activity chart appears as events flow</div>';
  }
  const W = 260, H = 56, padX = 4, padTop = 6, padBottom = 10;
  const max = Math.max(1, ...vals);
  const stepX = (W - padX * 2) / (vals.length - 1);
  const y = v => padTop + (1 - v / max) * (H - padTop - padBottom);
  const pts = vals.map((v, i) => [padX + i * stepX, y(v)]);
  // Smooth with simple mid-point quadratic segments (no bouncy easing).
  let line = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) {
    const [x0, y0] = pts[i - 1];
    const [x1, y1] = pts[i];
    const mx = ((x0 + x1) / 2).toFixed(1);
    line += ` Q ${x0.toFixed(1)} ${y0.toFixed(1)} ${mx} ${((y0 + y1) / 2).toFixed(1)}`;
  }
  const last = pts[pts.length - 1];
  line += ` L ${last[0].toFixed(1)} ${last[1].toFixed(1)}`;
  const area = `${line} L ${last[0].toFixed(1)} ${H - 2} L ${pts[0][0].toFixed(1)} ${H - 2} Z`;
  const lastV = vals[vals.length - 1];
  return `<svg class="ops-chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Operations per second over the last minute, peak ${max}, latest ${lastV}">
    <line x1="${padX}" y1="${H - 2}" x2="${W - padX}" y2="${H - 2}" class="ops-chart-base"/>
    <path d="${area}" class="ops-chart-area"/>
    <path d="${line}" class="ops-chart-line"/>
    <circle cx="${last[0].toFixed(1)}" cy="${last[1].toFixed(1)}" r="3" class="ops-chart-dot"/>
    <text x="${W - padX}" y="${padTop + 2}" text-anchor="end" class="ops-chart-max">peak ${max}/s</text>
  </svg>`;
}

function pulseTopologyNode(nodeId, severity) {
  const el = document.getElementById(nodeId);
  if (!el) return;
  const cls = severity === 'bad' ? 'pulse-bad' : severity === 'warn' ? 'pulse-warn' : 'pulse-ok';
  el.classList.remove('pulse-ok', 'pulse-warn', 'pulse-bad');
  void el.offsetWidth;
  el.classList.add(cls);
  setTimeout(() => el.classList.remove(cls), 750);
}

function spawnPathDot(pathId, color, onArriveNode, severity) {
  const path = document.getElementById(pathId);
  const layer = document.getElementById('topo-packets');
  if (!path || !layer || typeof path.getTotalLength !== 'function') return;
  const total = path.getTotalLength();
  if (!total) return;

  const edgeCls = severity === 'bad' ? 'active-bad' : severity === 'warn' ? 'active-warn' : 'active-ok';
  path.classList.add(edgeCls);
  setTimeout(() => path.classList.remove(edgeCls), 700);

  const dot = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
  dot.setAttribute('r', '4');
  dot.setAttribute('fill', color);
  layer.appendChild(dot);

  const start = performance.now();
  const dur = 520;
  function step(now) {
    const t = Math.min(1, (now - start) / dur);
    const pt = path.getPointAtLength(t * total);
    dot.setAttribute('cx', pt.x.toFixed(1));
    dot.setAttribute('cy', pt.y.toFixed(1));
    if (t < 1) {
      requestAnimationFrame(step);
    } else {
      dot.remove();
      if (onArriveNode) pulseTopologyNode(onArriveNode, severity);
    }
  }
  requestAnimationFrame(step);
}

function animateTopologyPacket(lane, severity) {
  const color = severity === 'bad' ? '#e5484d' : severity === 'warn' ? '#e5a93b' : '#4cc38a';
  if (lane === 'firewall' || lane === 'agent') {
    pulseTopologyNode('node-agents', severity);
    spawnPathDot('lane-firewall-in', color, 'node-core', severity);
    if (severity !== 'bad') setTimeout(() => spawnPathDot('lane-firewall-out', color, 'node-apis', severity), 240);
  } else if (lane === 'ssh') {
    pulseTopologyNode('node-ssh', severity);
    spawnPathDot('lane-ssh-in', color, 'node-core', severity);
    if (severity !== 'bad') setTimeout(() => spawnPathDot('lane-vault-out', color, 'node-vaults', severity), 240);
  } else if (lane === 'memory') {
    pulseTopologyNode('node-agents', severity);
    spawnPathDot('lane-firewall-in', color, 'node-core', severity);
    setTimeout(() => spawnPathDot('lane-memory-out', color, 'node-memory', severity), 240);
  } else if (lane === 'notary') {
    pulseTopologyNode('node-human', severity);
    spawnPathDot('lane-vault-in', color, 'node-core', severity);
    setTimeout(() => spawnPathDot('lane-notary-out', color, 'node-vaults', severity), 240);
  } else {
    pulseTopologyNode('node-human', severity);
    spawnPathDot('lane-vault-in', color, 'node-core', severity);
    setTimeout(() => spawnPathDot('lane-vault-out', color, 'node-vaults', severity), 240);
  }
}

function renderAgentTelemetry(snap) {
  const agents = (snap && snap.agents) || [];
  const activeCount = (snap && snap.active_agents) || 0;
  const pill = document.getElementById('live-agents-count-pill');
  if (pill) {
    pill.textContent = `${activeCount} active · ${agents.length} seen`;
    pill.className = 'tag tnum ' + (activeCount > 0 ? 'ok' : '');
  }
  const navBadge = document.getElementById('nav-agents-badge');
  if (navBadge) {
    navBadge.textContent = String(activeCount);
    navBadge.classList.toggle('hidden', activeCount === 0);
  }
  const sub = document.getElementById('topo-agents-sub');
  if (sub) {
    const totalCalls = agents.reduce((acc, a) => acc + (a.total_calls || 0), 0);
    sub.textContent = agents.length ? `${agents.length} agent(s) · ${totalCalls} calls` : 'MCP · OACP-1';
  }
  const box = document.getElementById('live-agents-box');
  if (!box) return;
  if (!agents.length) {
    box.innerHTML = `<div class="empty-state-card">No AI tools are connected yet. Link Claude Code, Cursor, Pi, or OpenCode under <strong>Connect AI tools</strong> to see their activity here.</div>`;
    return;
  }
  const nowSecs = (snap && snap.now) || Math.floor(Date.now() / 1000);
  box.innerHTML = agents.map(a => {
    const ageSecs = Math.max(0, nowSecs - (a.last_seen || nowSecs));
    const live = ageSecs <= 120;
    const tot = Math.max(1, a.total_calls || 0);
    const badTotal = (a.blocked_calls || 0) + (a.error_calls || 0);
    const okPct = Math.round(((a.ok_calls || 0) / tot) * 100);
    const badPct = Math.min(100 - okPct, Math.round((badTotal / tot) * 100));
    const verTxt = a.agent_version ? ` v${esc(a.agent_version)}` : '';
    const pidTxt = a.pid ? `pid=${esc(a.pid)}` : 'stdio';
    const toolTags = Object.entries(a.tools_used || {})
      .sort((x, y) => y[1] - x[1])
      .slice(0, 6)
      .map(([tName, cnt]) => `<span class="tag">${esc(tName)} ×${esc(cnt)}</span>`)
      .join('');
    return `
      <div class="agent-row">
        <div class="agent-head">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <strong style="font-size:14px;font-weight:500;">${esc(a.agent_label)}${verTxt}</strong>
            <span class="tag mono">${pidTxt}</span>
            <span class="tag ${a.last_outcome === 'ok' || a.last_outcome === 'connected' ? 'ok' : a.last_outcome === 'blocked' || a.last_outcome === 'denied' ? 'bad' : 'warn'}">${esc(a.last_tool)} · ${esc(a.last_outcome)}</span>
            ${live ? '<span class="tag ok">Active</span>' : ''}
          </div>
          <div class="agent-metrics">
            <span>${esc(a.total_calls || 0)} calls</span>
            <span>${esc(a.ok_calls || 0)} ok</span>
            <span>${esc(badTotal)} blk/err</span>
            <span>${esc(a.redactions_total || 0)} scrubbed</span>
            <span>${esc(a.avg_latency_ms || 0)}ms avg</span>
            <span>${esc(formatAge(ageSecs))}</span>
          </div>
        </div>
        <div class="agent-ratio-bar" title="${okPct}% allowed / ${badPct}% blocked or error">
          <div class="agent-ratio-ok" style="width:${okPct}%"></div>
          <div class="agent-ratio-bad" style="width:${badPct}%"></div>
        </div>
        <div class="item-meta" style="margin-top:0;">${esc(a.last_summary || '')}</div>
        ${toolTags ? `<div class="agent-tools">${toolTags}</div>` : ''}
      </div>`;
  }).join('');
}

function onTelemetryFrame(snap) {
  APP.telemetry = snap;
  updateSseBadge(Boolean(APP.sse), snap.active_sse || 1);
  renderTelemetryCards(snap);
  renderAgentTelemetry(snap);

  const incoming = [];
  if (APP.lastSeenPulseSeq === 0 && Array.isArray(snap.pulses) && snap.pulses.length) {
    const initial = snap.pulses.slice().sort((a, b) => a.seq - b.seq);
    for (const p of initial) incoming.push(p);
  } else if (Array.isArray(snap.new_pulses) && snap.new_pulses.length) {
    for (const p of snap.new_pulses) {
      if (p.seq > APP.lastSeenPulseSeq) incoming.push(p);
    }
  }

  for (const p of incoming) {
    APP.lastSeenPulseSeq = Math.max(APP.lastSeenPulseSeq, p.seq);
    animateTopologyPacket(p.lane, p.severity);
    if (APP.streamPaused) {
      APP.streamBuffer.push(p);
    } else {
      APP.streamPulses.unshift(p);
      if (APP.streamPulses.length > 80) APP.streamPulses.length = 80;
    }
  }

  if (snap.last_pulse_seq && snap.last_pulse_seq > APP.lastSeenPulseSeq) {
    APP.lastSeenPulseSeq = snap.last_pulse_seq;
  }

  updateStreamBufferBadge();
  renderOverviewPulses();
  if (!APP.streamPaused) {
    renderEvents(true);
  }
}

function renderOverviewPulses() {
  const box = document.getElementById('ov-events-box');
  if (!box) return;
  const pulses = APP.streamPulses.length ? APP.streamPulses.slice(0, 6) : APP.events.slice(-6).reverse().map(e => ({
    seq: e.seq, ts: e.timestamp, lane: 'daemon', severity: 'ok', kind: e.kind, summary: e.summary
  }));
  box.innerHTML = pulses.length
    ? pulses.map(p => {
        const tagCls = p.severity === 'bad' ? 'bad' : p.severity === 'warn' ? 'warn' : 'ok';
        return `<div class="item"><div class="item-col"><div class="item-title"><span class="tag ${tagCls}">${esc(p.lane || 'sys')}</span> ${esc(p.kind)} <span class="item-meta tnum" style="margin:0;">#${esc(p.seq)}</span></div><div class="item-meta">${esc(p.summary)}</div></div></div>`;
      }).join('')
    : '<div class="item-meta">No activity yet — click Send test event above.</div>';
}

function updateStreamBufferBadge() {
  const badge = document.getElementById('stream-buffered-pill');
  if (!badge) return;
  if (APP.streamPaused && APP.streamBuffer.length > 0) {
    badge.textContent = `${APP.streamBuffer.length} buffered`;
    badge.classList.remove('hidden');
  } else {
    badge.classList.add('hidden');
  }
}

function setStreamFilter(lane) {
  APP.streamFilter = lane || 'all';
  document.querySelectorAll('#stream-filters .stream-pill').forEach(b => b.classList.toggle('active', b.dataset.lane === APP.streamFilter));
  renderEvents(true);
}

function toggleStreamPause() {
  APP.streamPaused = !APP.streamPaused;
  const btn = document.getElementById('stream-pause-btn');
  if (btn) btn.textContent = APP.streamPaused ? 'Resume Stream' : 'Pause Stream';
  if (!APP.streamPaused && APP.streamBuffer.length) {
    const flushed = APP.streamBuffer.splice(0, APP.streamBuffer.length);
    for (const p of flushed) {
      APP.streamPulses.unshift(p);
    }
    if (APP.streamPulses.length > 80) APP.streamPulses.length = 80;
    renderEvents(true);
  }
  updateStreamBufferBadge();
}

function clearStreamView() {
  APP.streamPulses = [];
  APP.streamBuffer = [];
  APP.expandedPulseSeq = null;
  updateStreamBufferBadge();
  renderOverviewPulses();
  renderEvents(true);
}

function togglePulseDetail(seq) {
  APP.expandedPulseSeq = APP.expandedPulseSeq === seq ? null : seq;
  renderEvents(true);
}

async function sendTelemetryProbe() {
  return withBusyButton('topo-probe-btn', 'Probing…', async () => {
    try {
      const res = await api('POST', '/api/telemetry/probe', {});
      if (res && res.snapshot) onTelemetryFrame(res.snapshot);
      toast('Test event sent', false);
    } catch (e) { toast(e.message, true); }
  });
}

// ── Doctor & Health ──────────────────────────────────────────────────────
async function loadDoctor() {
  try {
    const doc = await api('GET', '/api/doctor');
    APP.doctor = doc;
    APP.sig.overview = '';
    if (APP.status) renderOverview(APP.status, true);
    const box = document.getElementById('doctor-box');
    if (!box) return;
    box.innerHTML = `
      <div class="panel">
        <div class="panel-head"><span class="panel-title">Diagnostics (${doc.checks.length} checks)</span><span class="tag tnum ${doc.score >= 80 ? 'ok' : 'warn'}">Score ${doc.score}/100</span></div>
        ${(doc.checks || []).map(c => `
          <div class="item">
            <div class="item-col"><div class="item-title"><span class="tag ${c.status === 'ok' ? 'ok' : c.status === 'warn' ? 'warn' : 'blue'}">${esc(c.status.toUpperCase())}</span> ${esc(c.label)}</div><div class="item-meta">${esc(c.detail)}</div></div>
            <div class="item-actions"><button class="sm" onclick="switchTab('${esc(c.action_view || 'home')}')">Open</button></div>
          </div>
        `).join('')}
      </div>`;
  } catch (e) { toast('Doctor failed: ' + e.message, true); }
}

function renderEvents(force) {
  const box = document.getElementById('events-box');
  if (!box) return;
  const f = APP.streamFilter || 'all';
  const sourceList = APP.streamPulses.length
    ? APP.streamPulses
    : APP.events.slice().reverse().map(e => ({ seq: e.seq, ts: e.timestamp, lane: 'daemon', severity: 'ok', kind: e.kind, summary: e.summary, source: 'daemon' }));
  const filtered = sourceList.filter(p => {
    if (f === 'all') return true;
    if (f === 'blocked') return p.severity === 'bad' || p.severity === 'warn';
    return p.lane === f;
  }).slice(0, 60);
  const sig = JSON.stringify([f, APP.expandedPulseSeq, filtered]);
  if (!force && APP.sig.events === sig) return;
  APP.sig.events = sig;

  box.innerHTML = filtered.length
    ? filtered.map(p => {
        const tagCls = p.severity === 'bad' ? 'bad' : p.severity === 'warn' ? 'warn' : 'ok';
        const expanded = APP.expandedPulseSeq === p.seq;
        const tsStr = p.ts ? new Date(p.ts * 1000).toLocaleTimeString() : '—';
        return `
          <div class="stream-row entering" onclick="togglePulseDetail(${Number(p.seq)})">
            <div class="stream-row-top">
              <div><span class="tag ${tagCls}">${esc(p.lane || 'sys')}</span> <strong>${esc(p.kind)}</strong></div>
              <span class="item-meta tnum" style="margin:0;">#${esc(p.seq)} · ${esc(tsStr)}</span>
            </div>
            <div class="item-meta" style="margin-top:4px;">${esc(p.summary)}</div>
            ${expanded ? `<div class="stream-detail">source=${esc(p.source || 'shield')} | severity=${esc(p.severity || 'ok')} | lane=${esc(p.lane || 'sys')} | seq=${esc(p.seq)}</div>` : ''}
          </div>`;
      }).join('')
    : '<div class="item-meta" style="padding:10px;">No matching telemetry events yet. Click Test Live Flow on Home or trigger an operation.</div>';
}

// ── Approvals ────────────────────────────────────────────────────────────
function renderApprovals(force) {
  const sig = JSON.stringify(APP.approvals);
  if (!force && APP.sig.approvals === sig) return;
  APP.sig.approvals = sig;
  const box = document.getElementById('approvals-box');
  if (!APP.approvals.length) {
    box.innerHTML = '<div class="panel"><div class="empty-state-card">All clear — no AI agents or SSH processes are waiting for approval. When an agent hits an ungranted scope or SSH key prompt, it pauses right here with full process context.</div></div>';
    return;
  }
  box.innerHTML = APP.approvals.map(a => {
    const exe = (a.peer && a.peer.exe) || 'unknown';
    const base = exe.split('/').pop() || exe;
    const pid = (a.peer && a.peer.pid) || '?';
    const cmdline = (a.peer && a.peer.cmdline) || '';
    const kindLabel = a.kind === 'ssh.sign' ? 'SSH signature' : a.kind === 'http.proxy' ? 'API key access' : a.kind;
    return `
      <div class="panel">
        <div class="item">
          <div class="item-col">
            <div class="item-title"><span class="tag warn">${esc(a.kind)}</span> ${esc(base)} (PID ${esc(pid)}) requests ${esc(kindLabel)}: ${esc(a.summary)}</div>
            <div class="item-meta">Process: <strong class="mono">${esc(base)}</strong> (PID ${esc(pid)}) · <span class="mono">${esc(exe)}</span></div>
            ${cmdline ? `<div class="item-meta mono">Cmd: ${esc(cmdline)}</div>` : ''}
            <div class="item-meta">Detail: ${esc(a.detail)}</div>
          </div>
          <div class="item-actions">
            <button class="primary sm" onclick="resolveApproval('${esc(a.id)}','allow_once')">Allow Once</button>
            <button class="sm" onclick="resolveApproval('${esc(a.id)}','allow_15m')">Allow 15m</button>
            <button class="danger sm" onclick="resolveApproval('${esc(a.id)}','deny')">Deny</button>
          </div>
        </div>
      </div>`;
  }).join('');
}

async function resolveApproval(id, decision) {
  try { await api('POST', '/api/approvals/resolve', { id, decision }); toast('Approval resolved: ' + decision, false); await refreshAll(true); }
  catch (e) { toast(e.message, true); }
}

// ── AI Firewall (+ .env Importer) ────────────────────────────────────────
function renderSecrets(force) {
  const visible = APP.secrets.filter(s => !APP.pendingDeletes['secret:' + s.name]);
  const sig = JSON.stringify(visible);
  if (!force && APP.sig.secrets === sig) return;
  APP.sig.secrets = sig;
  const box = document.getElementById('secrets-box');
  if (!visible.length) {
    box.innerHTML = '<div class="panel"><div class="item-meta">No API keys guarded yet. Click <strong>+ Add API Key</strong> or <strong>Import .env</strong>.</div></div>';
    return;
  }
  box.innerHTML = `<div class="panel">${visible.map(s => `
    <div class="item">
      <div class="item-col">
        <div class="item-title">${esc(s.name)}${s.default_env_var && s.default_env_var !== s.name ? ` <span class="tag mono">${esc(s.default_env_var)}</span>` : ''}</div>
        <div class="item-meta">Allowed API address: <span class="mono">${esc((s.allowed_origins || []).join(', '))}</span></div>
      </div>
      <div class="item-actions"><button class="danger sm" onclick="confirmDeleteSecret(${jsArg(s.name)})">Delete</button></div>
    </div>`).join('')}</div>`;
}

function openDotenvModal() {
  openModal('Import .env API Keys Safely', `
    <p class="subtitle" style="margin-bottom:10px;">Paste <code>.env</code> contents. Origin auto-detects provider upstreams (Anthropic, OpenAI, Stripe, GitHub) without echoing values.</p>
    <div id="m-env-err" class="err-inline hidden"></div>
    <div class="field"><label>.env Contents</label><textarea id="m-env-txt" rows="6" class="mono" placeholder="ANTHROPIC_API_KEY=sk-ant-..."></textarea></div>
    <div class="field"><label>Fallback Upstream Origin (if unknown provider)</label><input id="m-env-def" placeholder="https://api.example.com"></div>
    <div id="m-env-preview" class="item-meta"></div>
  `, `<button onclick="closeModal()">Cancel</button><button onclick="previewDotenv()">Preview</button><button class="primary" onclick="commitDotenv()">Import to Vault</button>`);
}

async function previewDotenv() {
  showInlineErr('m-env-err', '');
  try {
    const r = await api('POST', '/api/secrets/import-dotenv', {
      dotenv_text: document.getElementById('m-env-txt').value,
      default_upstream: document.getElementById('m-env-def').value.trim() || null,
      dry_run: true
    });
    document.getElementById('m-env-preview').innerHTML = (r.candidates || []).map(c => `<span class="tag">${esc(c.env_var)} → ${esc(c.suggested_origin || 'unknown')}</span>`).join(' ');
  } catch (e) { showInlineErr('m-env-err', e.message); }
}

async function commitDotenv() {
  showInlineErr('m-env-err', '');
  try {
    const r = await api('POST', '/api/secrets/import-dotenv', {
      dotenv_text: document.getElementById('m-env-txt').value,
      default_upstream: document.getElementById('m-env-def').value.trim() || null,
      dry_run: false
    });
    closeModal(true);
    toast(`Imported ${r.imported} secret(s) (${r.skipped} skipped)`, false);
    await refreshAll(true);
  } catch (e) { showInlineErr('m-env-err', e.message); }
}

// ── AI Memory Graph ──────────────────────────────────────────────────────
function renderMemoryQuarantine(force) {
  const sig = JSON.stringify(APP.memory);
  if (!force && APP.sig.memory === sig) return;
  APP.sig.memory = sig;
  const box = document.getElementById('memory-box');
  if (!APP.memory.length) {
    box.innerHTML = '<div class="item-meta">Quarantine queue is clean.</div>';
    return;
  }
  box.innerHTML = APP.memory.map(n => `
    <div class="item">
      <div class="item-col"><div class="item-title">${esc(n.title)} <span class="tag warn">${esc(n.author)}</span></div><div class="item-meta">${esc(n.body)}</div></div>
      <div class="item-actions">
        <button class="primary sm" onclick="approveNode(${jsArg(n.id)})">Approve</button>
        <button class="danger sm" onclick="openRevokeModal(${jsArg(n.id)})">Revoke</button>
        <button class="warn sm" onclick="confirmRollbackAgent(${jsArg((n.author || '').replace(/^agent:/,''))})">Rollback</button>
      </div>
    </div>`).join('');
}

let memorySearchTimer = null;
function queueMemorySearch() {
  clearTimeout(memorySearchTimer);
  memorySearchTimer = setTimeout(loadAllMemory, 200);
}

async function loadAllMemory() {
  try {
    const q = (document.getElementById('mem-search')?.value || '').trim();
    const res = await api('GET', '/api/memory/list?include_quarantined=true' + (q ? '&q=' + encodeURIComponent(q) : ''));
    APP.allMemory = res.hits || [];
    const box = document.getElementById('memory-all-box');
    if (!APP.allMemory.length) {
      box.innerHTML = '<div class="item-meta">No memories stored yet. Click <strong>+ Add Human Fact</strong> to ground agents.</div>';
      return;
    }
    box.innerHTML = APP.allMemory.map(h => `
      <div class="item">
        <div class="item-col">
          <div class="item-title">${esc(h.node.title)} <span class="tag ${h.effective_trust === 'human_trusted' ? 'ok' : h.effective_trust === 'agent_approved' ? 'blue' : 'warn'}">${esc(h.effective_trust)}</span>${h.node.human_only ? ' <span class="tag blue">Human-Only</span>' : ''}</div>
          <div class="item-meta">${esc(h.node.body)}</div>
          <div class="item-meta mono">${esc(h.node.author)} · topics: [${esc((h.node.topics || []).join(', '))}]</div>
        </div>
      </div>`).join('');
  } catch (e) { toast(e.message, true); }
}

function openAddMemoryModal() {
  openModal('Add Human-Trusted Fact', `
    <div id="m-mem-err" class="err-inline hidden"></div>
    <div class="field"><label>Title</label><input id="m-mem-title" placeholder="Production deploy policy"></div>
    <div class="field"><label>Fact Body</label><textarea id="m-mem-body" rows="3" placeholder="Never run destructive migrations without manual review."></textarea></div>
    <div class="row-2">
      <div class="field"><label>Topics (comma-separated)</label><input id="m-mem-topics" placeholder="security, deploy"></div>
      <div class="field"><label>Evidence</label><select id="m-mem-ev"><option value="documented">documented</option><option value="assertion">assertion</option><option value="observation">observation</option></select></div>
    </div>
    <label style="display:flex;align-items:flex-start;gap:8px;margin-top:10px;font-size:12px;cursor:pointer;"><input type="checkbox" id="m-mem-human-only" style="width:auto;margin-top:2px;"><span><strong>Human-Only (Never expose to AI agents)</strong> — stored encrypted &amp; signed for human viewing only; blocked from all MCP/agent queries.</span></label>
  `, `<button onclick="closeModal()">Cancel</button><button class="primary" onclick="submitAddMemory()">Save &amp; Sign Fact</button>`);
}

async function submitAddMemory() {
  showInlineErr('m-mem-err', '');
  const title = document.getElementById('m-mem-title').value.trim();
  const body = document.getElementById('m-mem-body').value.trim();
  const topics = Array.from(new Set(
    document.getElementById('m-mem-topics').value.split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
  ));
  for (const t of topics) {
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(t)) {
      return showInlineErr('m-mem-err', `Topic "${t}" is invalid — use lowercase letters, digits, '-' or '_' (max 32 chars).`);
    }
  }
  const evidence = document.getElementById('m-mem-ev').value;
  const human_only = !!document.getElementById('m-mem-human-only')?.checked;
  try {
    await api('POST', '/api/memory/add', { title, body, topics, evidence, human_only });
    closeModal(true);
    toast(human_only ? 'Saved Human-Only signed memory (hidden from agents)' : 'Saved signed human_trusted memory', false);
    await loadAllMemory();
    await refreshAll(true);
  } catch (e) { showInlineErr('m-mem-err', e.message); }
}

// ── Passwords, Vault Folders, Bitwarden Sync & Import ────────────────────
function passKindLabel(kind) {
  if (kind === 'secure_note') return 'Note';
  if (kind === 'card') return 'Card';
  if (kind === 'identity') return 'Identity';
  if (kind === 'ssh_key') return 'SSH Key';
  return 'Login';
}

function setPassFilter(filter) {
  APP.passFilter = filter || 'all';
  renderPassRail(true);
  renderPassList(true);
}

function renderPassRail(force) {
  const rail = document.getElementById('pass-rail');
  if (!rail) return;
  const sig = JSON.stringify([APP.passFilter, APP.passCounts, APP.passFolders]);
  if (!force && APP.sig.passRail === sig) return;
  APP.sig.passRail = sig;
  const c = APP.passCounts || {};
  const hygieneCount = APP.pass.filter(e => !APP.pendingDeletes['pass:' + (e.id || e.name)] && (e.password_weak || e.password_reused_count > 0)).length;
  const items = [
    ['all', 'All Items', c.all ?? APP.pass.length],
    ['favorites', 'Favorites', c.favorites ?? 0],
    ['login', 'Logins', c.login ?? 0],
    ['totp', '2FA / TOTP', c.totp ?? 0],
    ['secure_note', 'Secure Notes', c.secure_note ?? 0],
    ['card', 'Cards', c.card ?? 0],
    ['identity', 'Identities', c.identity ?? 0],
    ['hygiene', 'Weak / Reused', hygieneCount]
  ];
  let html = '<div class="vrail-head">Vault Views</div>';
  html += items.map(([k, label, cnt]) =>
    `<button class="vrail-btn ${APP.passFilter === k ? 'active' : ''}" onclick="setPassFilter(${jsArg(k)})"><span>${esc(label)}</span><span class="vrail-cnt">${esc(cnt)}</span></button>`
  ).join('');
  html += '<div class="vrail-sep"></div><div class="vrail-head">Folders</div>';
  if (!APP.passFolders.length) {
    html += '<div class="item-meta" style="padding:4px 8px;">No folders yet</div>';
  } else {
    html += APP.passFolders.map(f => {
      const fKey = 'folder:' + f;
      const cnt = APP.pass.filter(e => !APP.pendingDeletes['pass:' + (e.id || e.name)] && e.folder === f).length;
      return `<button class="vrail-btn ${APP.passFilter === fKey ? 'active' : ''}" onclick="setPassFilter(${jsArg(fKey)})"><span>${esc(f)}</span><span class="vrail-cnt">${esc(cnt)}</span></button>`;
    }).join('');
  }
  rail.innerHTML = html;
}

function renderPassList(force) {
  const q = (document.getElementById('pass-search')?.value || '').trim().toLowerCase();
  const filter = APP.passFilter || 'all';
  const filtered = APP.pass.filter(e => {
    const key = e.id || e.name;
    if (APP.pendingDeletes['pass:' + key] || APP.pendingDeletes['pass:' + e.name]) return false;
    if (filter === 'favorites' && !e.favorite) return false;
    if (filter === 'totp' && !e.has_totp) return false;
    if (['login', 'secure_note', 'card', 'identity', 'ssh_key'].includes(filter) && (e.kind || 'login') !== filter) return false;
    if (filter === 'hygiene' && !e.password_weak && !(e.password_reused_count > 0)) return false;
    if (filter.startsWith('folder:') && e.folder !== filter.slice(7)) return false;
    if (!q) return true;
    const hay = [e.name, e.username, e.url, e.folder, ...(e.tags || []), ...(e.uris || [])].filter(Boolean).join(' ').toLowerCase();
    return hay.includes(q);
  });
  const sig = JSON.stringify([q, filter, filtered]);
  if (!force && APP.sig.pass === sig) return;
  APP.sig.pass = sig;

  const lbl = document.getElementById('pass-count-label');
  if (lbl) lbl.textContent = `${filtered.length} of ${APP.pass.length} item(s)`;

  const strip = document.getElementById('pass-hygiene-strip');
  if (strip) {
    const weak = APP.passCounts.weak || 0;
    const reused = APP.passCounts.reused || 0;
    strip.innerHTML = (weak > 0 || reused > 0)
      ? `<div class="banner" style="margin-bottom:12px;"><div><strong>Vault Hygiene:</strong> ${weak} short password(s) (&lt;12 chars) · ${reused} reused login(s)</div><button class="sm" onclick="setPassFilter('hygiene')">Review Weak / Reused</button></div>`
      : '';
  }

  const box = document.getElementById('pass-box');
  if (!filtered.length) {
    box.innerHTML = `<div class="panel"><div class="item-meta">${APP.pass.length ? 'No matching vault items in this view.' : 'Your vault is empty. Click + Add Item or Import / Sync Bitwarden.'}</div></div>`;
    return;
  }
  box.innerHTML = `<div class="panel">${filtered.map(e => {
    const id = e.id || e.name;
    const kind = e.kind || 'login';
    const pct = e.totp_code ? Math.max(0, Math.min(100, Math.round(((e.totp_remaining_secs || 0) / 30) * 100))) : 0;
    const sub = kind === 'card'
      ? `${esc(e.card_brand || 'Card')}${e.card_last4 ? ' ···· ' + esc(e.card_last4) : ''}`
      : kind === 'identity'
      ? esc(e.identity_email || 'Identity profile')
      : kind === 'secure_note'
      ? 'Encrypted Secure Note'
      : `User: ${esc(e.username || '—')}`;
    const copyPrimary = kind === 'card'
      ? copyBtnHtml('Card #', `copyPassField(${jsArg(id)},'card_number',this)`)
      : kind === 'secure_note'
      ? (e.has_notes ? copyBtnHtml('Note', `copyPassField(${jsArg(id)},'notes',this)`) : '')
      : (e.has_password ? copyBtnHtml('Password', `copyPassField(${jsArg(id)},'password',this)`) : '');
    return `
      <div class="item">
        <div class="item-col">
          <div class="item-title">
            <button type="button" class="star-btn ${e.favorite ? 'fav' : ''}" title="Toggle favorite" onclick="togglePassFavorite(${jsArg(id)})">${starIconSvg(e.favorite)}</button>
            <span class="tag">${esc(passKindLabel(kind))}</span>
            ${esc(e.name)}
            ${e.folder ? `<span class="tag blue">${esc(e.folder)}</span>` : ''}
            ${e.password_weak ? '<span class="tag warn">Weak</span>' : ''}
            ${e.password_reused_count > 0 ? '<span class="tag bad">Reused</span>' : ''}
            ${e.url ? `<span class="item-meta mono" style="margin:0;">${esc(e.url)}</span>` : ''}
          </div>
          <div class="item-meta">${sub}</div>
        </div>
        <div class="item-actions">
          ${e.totp_code ? `<div class="totp-chip tnum"><span>${esc(e.totp_code)}</span><div class="totp-ring"><div class="totp-ring-fill" style="transform:scaleX(${(pct / 100).toFixed(3)})"></div></div><span style="font-size:12px;">${e.totp_remaining_secs}s</span></div>${copyBtnHtml('2FA', `copyPassField(${jsArg(id)},'totp',this)`)}` : ''}
          ${copyPrimary}
          <button class="sm" onclick="openPassDetailModal(${jsArg(id)}, false)">Details</button>
          <button class="danger sm" onclick="confirmDeletePass(${jsArg(id)}, ${jsArg(e.name)})">Delete</button>
        </div>
      </div>`;
  }).join('')}</div>`;
}

function starIconSvg(filled) {
  return `<svg width="16" height="16" viewBox="0 0 16 16" fill="${filled ? 'currentColor' : 'none'}" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" aria-hidden="true"><polygon points="8 1.6 10 5.6 14.4 6.2 11.2 9.3 12 13.7 8 11.6 4 13.7 4.8 9.3 1.6 6.2 6 5.6"/></svg>`;
}

async function togglePassFavorite(id) {
  const item = APP.pass.find(e => (e.id || e.name) === id);
  if (!item) return;
  try {
    await api('POST', '/api/pass/upsert', { id, name: item.name, favorite: !item.favorite });
    await refreshAll(true);
  } catch (e) { toast(e.message, true); }
}

function openCsvImportModal() {
  openVaultImportModal('csv');
}

function openVaultImportModal(initialMode = 'bw') {
  openModal('Import or Sync Vault (Bitwarden / 1Password)', `
    <div id="m-imp-err" class="err-inline hidden"></div>
    <div class="mode-tabs">
      <button type="button" id="imp-tab-bw" onclick="setImportMode('bw')">Bitwarden CLI (bw)</button>
      <button type="button" id="imp-tab-json" onclick="setImportMode('json')">Bitwarden JSON</button>
      <button type="button" id="imp-tab-csv" onclick="setImportMode('csv')">CSV (BW / 1P)</button>
    </div>
    <div id="imp-pane-bw" class="hidden">
      <p class="subtitle" style="margin-bottom:10px;">Imports folders, logins, 2FA, cards, and notes directly from the <code>bw</code> CLI. Nothing is written unencrypted.</p>
      <div id="m-bw-status" class="item-meta" style="margin-bottom:10px;">Probing Bitwarden CLI…</div>
      <div class="field"><label>BW_SESSION Token (from <code>bw unlock --raw</code>)</label><input id="m-bw-session" type="password" autocomplete="off" placeholder="Paste BW_SESSION token…"></div>
      <div id="m-bw-preview" class="item-meta"></div>
    </div>
    <div id="imp-pane-json" class="hidden">
      <p class="subtitle" style="margin-bottom:10px;">Import an unencrypted Bitwarden Vault JSON export (<code>.json</code>) preserving all folders, item types, custom fields, and multi-URIs.</p>
      <div class="field"><label>Pick Bitwarden JSON file or paste contents</label><input type="file" accept=".json,application/json" style="margin-bottom:8px;" onchange="if(this.files[0])this.files[0].text().then(t=>document.getElementById('m-bwjson-txt').value=t)"><textarea id="m-bwjson-txt" rows="6" class="mono" placeholder='{"folders":[...],"items":[...]}'></textarea></div>
      <div id="m-bwjson-preview" class="item-meta"></div>
    </div>
    <div id="imp-pane-csv" class="hidden">
      <div class="field"><label>CSV Source Format</label><select id="m-csv-fmt"><option value="bitwarden">Bitwarden CSV</option><option value="1password">1Password CSV</option></select></div>
      <div class="field"><label>Paste CSV or pick a file</label><input type="file" accept=".csv,text/csv" style="margin-bottom:8px;" onchange="if(this.files[0])this.files[0].text().then(t=>document.getElementById('m-csv-txt').value=t)"><textarea id="m-csv-txt" rows="5" class="mono" placeholder="name,login_username,login_password,login_uri,login_totp,notes"></textarea></div>
    </div>
  `, '<div id="m-imp-foot" style="display:flex;gap:8px;justify-content:flex-end;width:100%;"></div>');
  setImportMode(initialMode);
  loadBwStatusBanner();
}

function setImportMode(mode) {
  ['bw', 'json', 'csv'].forEach(m => {
    document.getElementById('imp-tab-' + m)?.classList.toggle('active', m === mode);
    document.getElementById('imp-pane-' + m)?.classList.toggle('hidden', m !== mode);
  });
  const foot = document.getElementById('m-imp-foot');
  if (!foot) return;
  if (mode === 'bw') {
    foot.innerHTML = '<button onclick="closeModal()">Cancel</button><button onclick="submitBwSync(true)">Preview</button><button class="primary" onclick="submitBwSync(false)">Sync in RAM</button>';
  } else if (mode === 'json') {
    foot.innerHTML = '<button onclick="closeModal()">Cancel</button><button onclick="submitBwJson(true)">Preview</button><button class="primary" onclick="submitBwJson(false)">Import JSON</button>';
  } else {
    foot.innerHTML = '<button onclick="closeModal()">Cancel</button><button class="primary" onclick="submitCsvImport()">Import CSV</button>';
  }
}

async function loadBwStatusBanner() {
  const box = document.getElementById('m-bw-status');
  if (!box) return;
  try {
    const st = await api('GET', '/api/pass/bw/status');
    box.innerHTML = st.bw_installed
      ? `<span class="tag ok">bw installed</span> <span class="mono">${esc(st.bw_path || '')}</span> · Status: <strong>${esc(st.status)}</strong>${st.user_email ? ' (' + esc(st.user_email) + ')' : ''}`
      : '<span class="tag warn">bw CLI not found</span> Install Bitwarden CLI or use the Bitwarden JSON tab.';
  } catch (e) { box.textContent = e.message; }
}

async function submitBwSync(dryRun) {
  showInlineErr('m-imp-err', '');
  try {
    const bw_session = document.getElementById('m-bw-session').value;
    const r = await api('POST', '/api/pass/bw/sync', { bw_session, dry_run: dryRun });
    if (dryRun) {
      document.getElementById('m-bw-preview').innerHTML = `<span class="tag ok">Ready:</span> ${esc(r.logins)} logins, ${esc(r.secure_notes)} notes, ${esc(r.cards)} cards, ${esc(r.identities)} identities across ${esc((r.folders || []).length)} folder(s)`;
      return;
    }
    closeModal(true);
    toast(`Synced ${r.imported} items from Bitwarden CLI (${r.added} new, ${r.updated} updated)`, false);
    await refreshAll(true);
  } catch (e) { showInlineErr('m-imp-err', e.message); }
}

async function submitBwJson(dryRun) {
  showInlineErr('m-imp-err', '');
  try {
    const json_text = document.getElementById('m-bwjson-txt').value;
    const r = await api('POST', '/api/pass/import-json', { json_text, dry_run: dryRun });
    if (dryRun) {
      document.getElementById('m-bwjson-preview').innerHTML = `<span class="tag ok">Parsed:</span> ${esc(r.logins)} logins, ${esc(r.secure_notes)} notes, ${esc(r.cards)} cards, ${esc(r.identities)} identities (${esc((r.folders || []).length)} folders)`;
      return;
    }
    closeModal(true);
    toast(`Imported ${r.imported} Bitwarden items across ${(r.folders || []).length} folder(s)`, false);
    await refreshAll(true);
  } catch (e) { showInlineErr('m-imp-err', e.message); }
}

async function submitCsvImport() {
  showInlineErr('m-imp-err', '');
  try {
    const r = await api('POST', '/api/pass/import-csv', {
      format: document.getElementById('m-csv-fmt').value,
      csv_text: document.getElementById('m-csv-txt').value
    });
    closeModal(true);
    toast(`Imported ${r.imported} password entries`, false);
    await refreshAll(true);
  } catch (e) { showInlineErr('m-imp-err', e.message); }
}

function openExtSetupModal() {
  const extPath = '/home/ikaaros/Coding/Gold/origin-envelope/extensions/origin-pass-ext';
  const cmd = 'origin pass install-native-host --browser chrome --extension-id <YOUR_EXTENSION_ID>';
  openModal('Origin Pass Browser Autofill Extension', `
    <p class="subtitle" style="margin-bottom:10px;">Autofill in Chrome or Firefox through the native connector, so websites never see Shield directly.</p>
    <div class="item"><div class="item-col"><div class="item-title">1. Load the browser extension</div><div class="item-meta mono">${esc(extPath)}</div></div><div class="item-actions">${copyBtnHtml('Copy Path', `copyLiteral(${jsArg(extPath)}, 'extension path', this)`)}</div></div>
    <div class="item"><div class="item-col"><div class="item-title">2. Register the connector</div><div class="item-meta mono">${esc(cmd)}</div><div class="item-meta">Supports <code>chrome</code>, <code>chromium</code>, <code>brave</code>, and <code>firefox</code>. Shortcut inside browser: <code>Ctrl+Shift+L</code>.</div></div><div class="item-actions">${copyBtnHtml('Copy Cmd', `copyLiteral(${jsArg(cmd)}, 'install command', this)`)}</div></div>
  `, '<button class="primary" onclick="closeModal()">Done</button>');
}

// ── Contacts & Identity ──────────────────────────────────────────────────
async function loadIdentityAndContacts() {
  try {
    const [ident, cont] = await Promise.all([api('GET', '/api/identity'), api('GET', '/api/contacts')]);
    APP.identity = ident;
    APP.contacts = cont.contacts || [];
    const dl = document.getElementById('contacts-datalist');
    if (dl) dl.innerHTML = `<option value="self">` + APP.contacts.map(c => `<option value="${esc(c.name)}">`).join('');

    const idBox = document.getElementById('identity-card-box');
    if (idBox) {
      idBox.innerHTML = `
        <div class="panel">
          <div class="panel-head"><span class="panel-title">Your public identity</span>
            <div class="head-actions">${ident.public_bundle_json ? copyBtnHtml('Copy Public Bundle', 'copySelfBundle(this)') : ''}</div>
          </div>
          <div class="item"><div class="item-col"><div class="item-title">Account</div><div class="item-meta mono">${esc(ident.account_grouped || 'Unlock to view')}</div><div class="item-meta mono">Hash: ${esc(ident.account_service_hash || '—')}</div></div></div>
          <div class="item"><div class="item-col"><div class="item-title">Fingerprint</div><div class="item-meta mono">${esc(ident.fingerprint || '—')}</div></div></div>
        </div>`;
    }
    renderContactsBox();
  } catch (e) { toast(e.message, true); }
}

function renderContactsBox() {
  const visibleContacts = APP.contacts.filter(c => !APP.pendingDeletes['contact:' + c.name]);
  const cBox = document.getElementById('contacts-box');
  if (cBox) {
    cBox.innerHTML = visibleContacts.length
      ? visibleContacts.map(c => `
        <div class="item">
          <div class="item-col"><div class="item-title">${esc(c.name)} ${c.notes ? `<span class="tag">${esc(c.notes)}</span>` : ''}</div><div class="item-meta mono">fp: ${esc(c.fingerprint_hex)}</div></div>
          <div class="item-actions"><button class="danger sm" onclick="deleteContact(${jsArg(c.name)})">Delete</button></div>
        </div>`).join('')
      : '<div class="item-meta">No contacts pinned yet. Add a peer’s <code>public.json</code> bundle to encrypt files or verify signatures by petname.</div>';
  }
}

async function copySelfBundle(btn) {
  if (APP.identity && APP.identity.public_bundle_json) await copyLiteral(APP.identity.public_bundle_json, 'public.json bundle', btn);
}

function openAddContactModal() {
  openModal('Add Trusted Contact (contacts.ogc)', `
    <div id="m-con-err" class="err-inline hidden"></div>
    <div class="field"><label>Petname</label><input id="m-con-name" placeholder="alice"></div>
    <div class="field"><label>Notes (optional)</label><input id="m-con-notes" placeholder="Security team"></div>
    <div class="field"><label>Peer Public Bundle JSON (` + 'public.json' + `)</label><textarea id="m-con-json" rows="5" class="mono" placeholder='{"format":"origin-pubkey-v1",...}'></textarea></div>
  `, `<button onclick="closeModal()">Cancel</button><button class="primary" onclick="submitAddContact()">Pin Contact</button>`);
}

async function submitAddContact() {
  showInlineErr('m-con-err', '');
  try {
    const r = await api('POST', '/api/contacts/upsert', {
      name: document.getElementById('m-con-name').value.trim(),
      notes: document.getElementById('m-con-notes').value.trim() || null,
      public_bundle_json: document.getElementById('m-con-json').value
    });
    closeModal(true);
    toast('Pinned contact ' + r.saved, false);
    await loadIdentityAndContacts();
    await refreshAll(true);
  } catch (e) { showInlineErr('m-con-err', e.message); }
}

function deleteContact(name) {
  scheduleUndoableDelete(
    'contact:' + name,
    'Removed contact ' + name,
    async () => {
      await api('POST', '/api/contacts/delete', { name });
      await loadIdentityAndContacts();
    },
    () => renderContactsBox()
  );
}

// ── Recovery Shards, Backups & Restore ───────────────────────────────────
function renderShardsBox() {
  const res = APP.lastShards;
  const box = document.getElementById('shards-box');
  if (!res || !box) return;
  const dlCount = Object.keys(APP.downloadedShards).length;
  const allDone = dlCount >= res.shards.length;
  box.innerHTML = `
    <div class="item">
      <div class="item-col">
        <div class="item-title">Created ${res.total} recovery shares (need ${res.threshold} of ${res.total}) <span id="shards-dl-badge" class="tag ${allDone ? 'ok' : 'warn'}">Downloaded ${dlCount} / ${res.shards.length}</span></div>
        <div class="item-meta mono">Commitment: ${esc(res.commitment_hex)}</div>
      </div>
      <div class="item-actions">
        <button class="sm" onclick="downloadAllShards()">Download all shares</button>
        <button id="shards-ack-btn" class="sm primary" ${allDone ? '' : 'disabled title="Download every shard first"'} onclick="ackShardsDownloaded()">Confirm shares are stored</button>
      </div>
    </div>
    ${res.shards.map((s, idx) => {
      const done = Boolean(APP.downloadedShards[s.filename]);
      return `<div class="item"><div class="item-col"><div class="item-title mono">${esc(s.filename)} ${done ? '<span class="tag ok">Downloaded</span>' : ''}</div><div class="item-meta">Store each share in a different place.</div></div><div class="item-actions"><button class="sm" onclick="downloadShardFile(${idx})">${done ? 'Download Again' : 'Download .oshd'}</button></div></div>`;
    }).join('')}
  `;
}

async function exportShards() {
  return withBusyButton('shards-export-btn', 'Generating…', async () => {
  const threshold = Number(document.getElementById('shard-k').value || 2);
  const total = Number(document.getElementById('shard-n').value || 3);
  try {
    const res = await api('POST', '/api/shards/export', { threshold, total });
    APP.lastShards = res;
    APP.downloadedShards = {};
    renderShardsBox();
    toast(`Created ${res.total} recovery shares — download and store each one separately`, false);
    await refreshAll(true);
    } catch (e) { toast(e.message, true); }
  });
}

async function downloadShardFile(idx) {
  const s = APP.lastShards && APP.lastShards.shards && APP.lastShards.shards[idx];
  if (!s) return;
  downloadB64(s.filename, s.bytes_b64);
  APP.downloadedShards[s.filename] = true;
  renderShardsBox();
  if (Object.keys(APP.downloadedShards).length >= APP.lastShards.shards.length) {
    await ackShardsDownloaded();
  }
}

async function downloadAllShards() {
  if (!APP.lastShards || !APP.lastShards.shards) return;
  for (let i = 0; i < APP.lastShards.shards.length; i++) {
    const s = APP.lastShards.shards[i];
    downloadB64(s.filename, s.bytes_b64);
    APP.downloadedShards[s.filename] = true;
  }
  renderShardsBox();
  await ackShardsDownloaded();
}

async function ackShardsDownloaded() {
  try {
    await api('POST', '/api/shards/ack', {});
    toast('Recovery shares recorded', false);
    await refreshAll(true);
  } catch (e) { toast(e.message, true); }
}

function openRecoverModal() {
  openModal('Recover from shares or a backup', `
    <div id="m-rec-err" class="err-inline hidden"></div>
    <p class="subtitle">Select at least the required number of share files to rebuild your identity.</p>
    <div class="field"><label>Select .oshd Shard Files</label><input id="m-rec-files" type="file" multiple></div>
    <div class="row-2">
      <div class="field"><label>New Vault Passphrase (min 8)</label><input id="m-rec-pw" type="password"></div>
      <div class="field"><label>Strength</label><select id="m-rec-tier"><option value="standard">Standard</option><option value="nano">Fast</option><option value="high">Sovereign</option></select></div>
    </div>
    <label style="display:flex;align-items:center;gap:8px;"><input id="m-rec-force" type="checkbox" style="width:auto;" onchange="document.getElementById('m-rec-overwrite').classList.toggle('hidden',!this.checked)"> Replace the existing vault</label>
    <div id="m-rec-overwrite" class="hidden">
      <div class="banner" style="margin-top:10px;"><div><strong>Destructive replacement:</strong> the current identity is replaced. The outgoing vault is kept as <code>*.pre-recover-&lt;timestamp&gt;</code>.</div></div>
      <div class="field"><label>Current vault passphrase (proof of custody)</label><input id="m-rec-existing-pw" type="password" autocomplete="current-password"></div>
      <div class="field"><label>Type REPLACE to confirm</label><input id="m-rec-confirm" autocomplete="off" placeholder="REPLACE"></div>
    </div>
  `, `<button onclick="closeModal()">Cancel</button><button onclick="closeModal(true);openRestoreModal()">Restore .oenv Backup Instead</button><button class="primary" id="m-rec-submit" onclick="submitShardRecover()">Recover Identity</button>`);
}

async function submitShardRecover() {
  showInlineErr('m-rec-err', '');
  const files = Array.from(document.getElementById('m-rec-files').files || []);
  if (files.length < 2) return showInlineErr('m-rec-err', 'Select at least 2 shard files.');
  const force = document.getElementById('m-rec-force').checked;
  if (force && document.getElementById('m-rec-confirm').value !== 'REPLACE') {
    return showInlineErr('m-rec-err', 'Type REPLACE to confirm vault replacement.');
  }
  return withBusyButton('m-rec-submit', 'Recovering…', async () => {
    try {
      const shards_b64 = await Promise.all(files.map(f => f.arrayBuffer().then(bufToB64)));
      const r = await api('POST', '/api/shards/recover', {
        shards_b64,
        passphrase: document.getElementById('m-rec-pw').value,
        tier: document.getElementById('m-rec-tier').value,
        force,
        existing_passphrase: force ? document.getElementById('m-rec-existing-pw').value : null
      });
      APP.inWizard = false;
      APP.presence = r.presence_id || APP.presence;
      startPresenceHeartbeat();
      closeModal(true);
      toast('Recovered identity fp=' + r.fingerprint.slice(0, 12) + '…', false);
      await refreshAll(true);
    } catch (e) { showInlineErr('m-rec-err', e.message); }
  });
}

function openRestoreModal() {
  openModal('Restore Encrypted Backup (.oenv)', `
    <div id="m-res-err" class="err-inline hidden"></div>
    <div class="field"><label>Backup Archive (.oenv)</label><input id="m-res-file" type="file"></div>
    <label style="display:flex;align-items:center;gap:8px;"><input id="m-res-force" type="checkbox" style="width:auto;" onchange="document.getElementById('m-res-overwrite').classList.toggle('hidden',!this.checked)"> Overwrite existing vault files</label>
    <div id="m-res-overwrite" class="hidden">
      <div class="banner" style="margin-top:10px;"><div><strong>Destructive replacement:</strong> current vault files are replaced by this archive. Keep a backup of the current state first.</div></div>
      <div class="field"><label>Type REPLACE to confirm</label><input id="m-res-confirm" autocomplete="off" placeholder="REPLACE"></div>
    </div>
  `, `<button onclick="closeModal()">Cancel</button><button class="primary" id="m-res-submit" onclick="submitRestore()">Verify &amp; Restore</button>`);
}

async function submitRestore() {
  showInlineErr('m-res-err', '');
  const f = document.getElementById('m-res-file').files[0];
  if (!f) return showInlineErr('m-res-err', 'Choose a .oenv backup file.');
  const force = document.getElementById('m-res-force').checked;
  if (force && document.getElementById('m-res-confirm').value !== 'REPLACE') {
    return showInlineErr('m-res-err', 'Type REPLACE to confirm vault replacement.');
  }
  return withBusyButton('m-res-submit', 'Restoring…', async () => {
    try {
      const backup_b64 = bufToB64(await f.arrayBuffer());
      const r = await api('POST', '/api/restore', { backup_b64, force });
      closeModal(true);
      toast(`Restored ${r.restored_count} verified vault file(s)`, false);
      await refreshAll(true);
    } catch (e) { showInlineErr('m-res-err', e.message); }
  });
}

async function quickBackupNow() {
  await createBackup();
}

async function createBackup() {
  const out = document.getElementById('backup-path-input')?.value.trim() || null;
  const controller = new AbortController();
  return withBusyButton('backup-create-btn', 'Backing up…', async (cancelLink) => {
    if (cancelLink) {
      cancelLink.onclick = () => {
        controller.abort();
        cancelLink.textContent = 'Cancelling…';
        cancelLink.disabled = true;
      };
    }
    try {
      const res = await api('POST', '/api/backup', { out_path: out }, controller.signal);
      const el = document.getElementById('backup-result');
      if (el) el.textContent = `Backed up ${res.file_count} encrypted vault file(s) -> ${res.path}${res.verified ? ' (round-trip verified)' : ''}`;
      toast('Encrypted backup created', false);
      await refreshAll(true);
    } catch (e) {
      if (e && e.name === 'AbortError') toast('Backup cancelled (server may still finish in background)', false);
      else toast(e.message, true);
    }
  }, true);
}

// ── Tunnel & Harnesses ───────────────────────────────────────────────────
async function loadTunnelIdentity() {
  try {
    const t = await api('GET', '/api/tunnel/identity');
    APP.tunnel = t;
    document.getElementById('tunnel-box').innerHTML = `
      <div class="item"><div class="item-col"><div class="item-title">Key ID <span class="tag">${esc(t.suite_hex)}</span></div><div class="item-meta mono">${esc(t.key_id_hex)}</div></div></div>
      <div class="item"><div class="item-col"><div class="item-title">Peer address</div><div class="item-meta mono">${esc(t.peer_line.slice(0, 96))}…</div></div><div class="item-actions">${copyBtnHtml('Copy Peer Line', `copyLiteral(${jsArg(t.peer_line)}, 'peer address', this)`)}</div></div>
    `;
  } catch (e) { toast(e.message, true); }
}

async function testSshAgent() {
  const out = document.getElementById('ssh-test-out');
  if (out) out.textContent = 'Probing ssh-agent socket…';
  try {
    const res = await api('POST', '/api/ssh/test', {});
    if (out) {
      out.innerHTML = res.ok
        ? `<span class="tag ok">OK</span> Live ssh-agent handshake succeeded · ${esc(res.key_count)} key(s) loaded · <span class="mono">${esc(res.socket_path)}</span>`
        : `<span class="tag bad">Error</span> ${esc(res.error || 'SSH agent probe failed')} · <span class="mono">${esc(res.socket_path)}</span>`;
    }
    toast(res.ok ? `SSH agent active (${res.key_count} key)` : (res.error || 'SSH probe failed'), !res.ok);
  } catch (e) {
    if (out) out.textContent = e.message;
    toast(e.message, true);
  }
}

async function loadHarnesses() {
  try {
    const res = await api('GET', '/api/harnesses');
    APP.harnesses = res.harnesses || [];
    document.getElementById('harnesses-box').innerHTML = APP.harnesses.map(h => `
      <div class="item">
        <div class="item-col">
          <div class="item-title">${esc(h.label)} ${h.installed ? '<span class="tag ok">Installed</span>' : '<span class="item-meta">(not installed)</span>'} ${h.wired ? '<span class="tag blue">Wired — restart agent to load</span>' : ''}</div>
          <div class="item-meta mono">${esc(h.config_path)}</div>
          <div id="harness-test-${esc(h.id)}" class="item-meta"></div>
        </div>
        <div class="item-actions">
          <button class="sm" onclick="testHarness(${jsArg(h.id)})">Test</button>
          <button class="sm" onclick="wireHarness(${jsArg(h.id)}, false)">${h.wired ? 'Update Config' : 'Connect'}</button>
          ${copyBtnHtml('Copy JSON', `copyLiteral(${jsArg(h.snippet_json)}, ${jsArg(h.label + ' snippet')}, this)`)}
        </div>
      </div>`).join('');
  } catch (e) { toast(e.message, true); }
}

async function testHarness(harness) {
  try {
    const res = await api('POST', '/api/harnesses/test', { harness });
    const el = document.getElementById('harness-test-' + harness);
    if (el) {
      el.innerHTML = `<span class="tag ${res.ok ? 'ok' : 'warn'}">${res.ok ? 'Verified' : 'Needs Action'}</span> ${esc(res.detail)}`;
    }
    toast(res.ok ? (harness + ' MCP wiring verified') : res.detail, !res.ok);
  } catch (e) { toast(e.message, true); }
}

async function wireHarness(harness, inWizard) {
  try {
    const res = await api('POST', '/api/harnesses/wire', { harness });
    toast('Connected ' + harness + '. Restart the agent to load origin mcp, then click Test.', false);
    if (inWizard) await renderWizardHarnesses();
    else await loadHarnesses();
  } catch (e) { toast(e.message, true); }
}

// ── Crypto Studio ────────────────────────────────────────────────────────
function setStudioTab(mode) {
  for (const m of ['seal', 'sign', 'notary', 'ceremony']) {
    document.getElementById('st-mode-' + m)?.classList.toggle('active', mode === m);
    document.getElementById('studio-' + m + '-pane')?.classList.toggle('hidden', mode !== m);
  }
  if (mode === 'notary') loadNotaryList();
  if (mode === 'ceremony') toggleOcraKeySource();
}

// N-1: notary/ceremony are studio sub-views, not top-level tabs. Every legacy
// caller (doctor action buttons, quick launchers) routes through here.
function switchStudio(mode) {
  setStudioTab(mode);
  switchTab('studio');
}

async function runStudioSeal() {
  return withBusyButton('studio-seal-btn', 'Sealing…', async () => {
  const txt = document.getElementById('seal-text').value;
  const f = APP.files.seal;
  const data_b64 = f ? f.b64 : bufToB64(new TextEncoder().encode(txt));
  if (!f && !txt) return toast('Drop a file or enter plaintext to seal', true);
  const recipients = document.getElementById('seal-recip').value.split(',').map(s => s.trim()).filter(Boolean);
  try {
    const res = await api('POST', '/api/crypto/seal', {
      data_b64,
      filename: f ? f.name : 'message.txt',
      recipients,
      context: document.getElementById('seal-ctx').value,
      sign: document.getElementById('seal-sign').checked,
      armor: document.getElementById('seal-armor').checked
    });
    document.getElementById('seal-out').innerHTML = `<span class="tag ok">Sealed ${res.suite} (${res.bytes_len}B)</span> <button class="sm" onclick="downloadB64(${jsArg(res.filename)},${jsArg(res.sealed_b64)})">Download ${esc(res.filename)}</button>`;
    toast('File encrypted', false);
    } catch (e) { toast(e.message, true); }
  });
}

async function runStudioOpen() {
  const f = APP.files.open;
  if (!f) return toast('Drop a .oenv file to open', true);
  try {
    const res = await api('POST', '/api/crypto/open', {
      sealed_b64: f.b64,
      sender: document.getElementById('open-sender').value.trim() || null,
      policy: document.getElementById('open-policy').value
    });
    const outName = f.name.replace(/\.oenv$/i, '') || 'opened.bin';
    document.getElementById('open-out').innerHTML = `
      <div class="item"><div class="item-col"><div class="item-title"><span class="tag ok">${esc(res.verdict)}</span> ${res.sender_verified ? '<span class="tag blue">Sender Verified</span>' : ''}</div><div class="item-meta">${res.bytes_len} bytes (${esc(res.kem_suite)})</div>${res.plaintext_utf8 != null ? `<pre class="codebox">${esc(res.plaintext_utf8.slice(0, 1200))}</pre>` : ''}</div><div class="item-actions"><button class="sm primary" onclick="downloadB64(${jsArg(outName)},${jsArg(res.plaintext_b64)})">Save Opened File</button></div></div>`;
    toast('Decrypted and verified', false);
  } catch (e) { toast(e.message, true); }
}

async function runStudioSign() {
  return withBusyButton('studio-sign-btn', 'Signing…', async () => {
  const f = APP.files.sign;
  const txt = document.getElementById('sign-text').value;
  if (!f && !txt) return toast('Drop a file or enter text to sign', true);
  const data_b64 = f ? f.b64 : bufToB64(new TextEncoder().encode(txt));
  try {
    const res = await api('POST', '/api/crypto/sign', {
      data_b64,
      filename: f ? f.name : 'message.txt',
      context: document.getElementById('sign-ctx').value,
      compact: document.getElementById('sign-compact').checked,
      armor: true
    });
    document.getElementById('sign-out').innerHTML = `
      <div class="item"><div class="item-col"><div class="item-title"><span class="tag ok">${esc(res.suites.join(' + '))}</span></div><div class="item-actions" style="margin-top:6px;"><button class="sm" onclick="downloadB64(${jsArg(res.filename)},${jsArg(res.proof_b64)})">Download .osig</button> ${res.proof_text ? copyBtnHtml('Copy Proof', `copyLiteral(${jsArg(res.proof_text)}, '.osig proof', this)`) : ''}</div>${res.proof_text ? `<pre class="codebox">${esc(res.proof_text.slice(0, 500))}…</pre>` : ''}</div></div>`;
    toast('Signature created', false);
    } catch (e) { toast(e.message, true); }
  });
}

async function runStudioVerify() {
  const df = APP.files.verData;
  const txt = document.getElementById('ver-text').value;
  const sf = APP.files.verSig;
  const sigTxt = document.getElementById('ver-sig-text').value.trim();
  if (!df && !txt) return toast('Provide payload file or text', true);
  if (!sf && !sigTxt) return toast('Provide .osig file or armored text', true);
  try {
    const res = await api('POST', '/api/crypto/verify', {
      data_b64: df ? df.b64 : bufToB64(new TextEncoder().encode(txt)),
      proof_b64: sf ? sf.b64 : sigTxt,
      signer: document.getElementById('ver-signer').value.trim() || 'self',
      context: document.getElementById('ver-ctx').value
    });
    document.getElementById('verify-out').innerHTML = res.verified
      ? `<div class="banner ok"><div><strong>VALID SIGNATURE:</strong> ${esc(res.legs.join(' + '))} · BLAKE3: ${esc(res.blake3.slice(0,16))}…</div></div>`
      : `<div class="err-inline">Verification Failed: ${esc(res.error)}</div>`;
  } catch (e) { toast(e.message, true); }
}

// ── Scanner, Entropy, Notary, & Inspector ────────────────────────────────
function renderBinaryScanResult(res) {
  const k = res.knife || {};
  const m = k.mitigations || {};
  const findings = m.findings || [];
  const hashes = k.hashes || {};
  const consts = k.crypto_constants || [];
  const s = res.shroud || null;
  const expTag = m.exposure === 'Hardened' ? 'ok' : m.exposure === 'Exposed' ? 'bad' : 'warn';

  let shroudBlock = '';
  if (s) {
    const score = s.rea_resistance_score ?? 0;
    shroudBlock = `
      <div class="panel" style="margin-top:12px;">
        <div class="panel-head"><span class="panel-title">Shroud hardening score</span><span class="tag ${score >= 70 ? 'ok' : 'warn'} tnum">${esc(score)}/100</span></div>
        <div class="rea-bar"><div class="rea-fill" style="transform:scaleX(${(Math.max(4, Math.min(100, score)) / 100).toFixed(3)})"></div></div>
        <div class="item-meta mono">${esc(s.bytes)} bytes · ${esc(s.string_count ?? 0)} strings · ${esc(s.finding_count ?? 0)} exposure categories</div>
      </div>`;
  }

  return `
    <div class="item">
      <div class="item-col">
        <div class="item-title"><span class="tag ok">knife Binary Audit</span> <span class="mono">${esc(k.target || res.target)}</span> <span class="tag ${expTag}">${esc(m.exposure || 'Audited')} · score ${esc(m.score ?? 0)}</span></div>
        <div class="item-meta mono">SHA-256: ${esc(hashes.sha256 || 'n/a')} · MD5: ${esc(hashes.md5 || 'n/a')} · ${esc(k.bytes ?? 0)} bytes (${esc(k.knife_version || 'knife')})</div>
      </div>
    </div>
    <div class="mitigation-grid">
      ${findings.map(f => `
        <div class="mitigation-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <strong style="font-size:12.5px;">${esc(f.name)}</strong>
            <span class="tag ${f.state === 'On' ? 'ok' : 'warn'}">${esc(f.state)}</span>
          </div>
          <div class="item-meta mono" style="margin-top:4px;">${esc(f.detail)}</div>
        </div>`).join('')}
    </div>
    ${shroudBlock}
    <div class="panel" style="margin-top:12px;">
      <div class="panel-head"><span class="panel-title">Crypto constants found</span><span class="tag tnum">${esc(k.total_constants ?? consts.length)} detected (showing ${consts.length})</span></div>
      ${consts.length ? consts.slice(0, 25).map(c => `
        <div class="item"><div class="item-col"><div class="item-title"><span class="tag blue">${esc(c.category)}</span> ${esc(c.name)}</div><div class="item-meta mono">${esc(c.section || '')} @ 0x${Number(c.offset || 0).toString(16)} — ${esc(c.note || '')}</div></div></div>`).join('')
        : '<p class="empty">No embedded crypto constants detected.</p>'}
    </div>`;
}

async function quickAuditOriginBinary() {
  return withBusyButton('scan-self-origin-btn', 'Auditing…', async () => {
    try {
      if (!APP.engines) APP.engines = await api('GET', '/api/engines/status');
      const target = APP.engines?.default_audit_binary || '/home/ikaaros/.cargo/bin/origin';
      document.getElementById('scan-mode').value = 'binary';
      document.getElementById('scan-target').value = target;
      await runScan('json');
    } catch (e) { toast(e.message, true); }
  });
}

async function runScan(format) {
  const mode = document.getElementById('scan-mode').value;
  const target = document.getElementById('scan-target').value.trim();
  if (!target) return toast('Enter a directory path, binary path, or TLS host:port', true);
  const scanBtn = format === 'cbom' ? 'scan-cbom-btn' : 'scan-run-btn';
  // R-1: scans run as SERVER-SIDE background jobs — the UI polls /api/jobs and
  // cancels cooperatively via /api/jobs/cancel, so the operation survives a
  // dropped fetch and cancellation is real (result discarded), not just local.
  return withBusyButton(scanBtn, 'Scanning…', async (cancelLink) => {
    let jobId = null;
    let cancelled = false;
    if (cancelLink) {
      cancelLink.onclick = async () => {
        cancelled = true;
        cancelLink.textContent = 'Cancelling…';
        cancelLink.disabled = true;
        if (jobId) {
          try { await api('POST', '/api/jobs/cancel', { id: jobId }); } catch {}
        }
      };
    }
    try {
      const start = await api('POST', '/api/scan', { mode, target, format, background: true });
      jobId = start.job_id;
      let res = null;
      while (!cancelled) {
        await new Promise(r => setTimeout(r, 1000));
        const j = await api('GET', '/api/jobs?id=' + encodeURIComponent(jobId));
        if (j.status === 'done') { res = j.result; break; }
        if (j.status === 'failed') throw new Error(j.error || 'scan failed');
        if (j.status === 'cancelled') break;
      }
      if (cancelled || !res) { toast('Scan cancelled', false); return; }
      const box = document.getElementById('scan-out');
      if (res.mode === 'binary') {
        box.innerHTML = renderBinaryScanResult(res);
      } else if (res.rendered_report) {
        box.innerHTML = `<pre class="codebox">${esc(res.rendered_report)}</pre>`;
      } else {
        const cf = res.crypto_findings || [];
        const hf = res.hygiene_findings || [];
        box.innerHTML = `
          <div class="item"><div class="item-col"><div class="item-title">Scanned ${res.files_scanned || 1} target(s): <span class="tag">${cf.length} crypto findings</span> <span class="tag ${hf.length ? 'warn' : 'ok'}">${hf.length} AI hygiene leaks</span></div></div></div>
          ${hf.map(f => `<div class="item"><div class="item-col"><div class="item-title"><span class="tag warn">${esc(f.rule_id)}</span> ${esc(f.summary)}</div><div class="item-meta mono">${esc(f.file)}${f.line ? ':' + f.line : ''} — ${esc(f.remediation)}</div></div></div>`).join('')}
          ${cf.map(f => `<div class="item"><div class="item-col"><div class="item-title"><span class="tag">${esc(f.severity)}</span> ${esc(f.algorithm)} (${esc(f.asset_kind)})</div><div class="item-meta mono">${esc(f.path)} — ${esc(f.detail)}</div></div></div>`).join('')}`;
      }
      toast('Scan completed', false);
    } catch (e) {
      if (cancelled) toast('Scan cancelled', false);
      else toast(e.message, true);
    }
  }, true);
}

async function runEntropy() {
  const text = document.getElementById('entropy-in').value;
  if (!text) return toast('Enter text or token sample to analyze', true);
  try {
    const r = await api('POST', '/api/entropy', { text });
    document.getElementById('entropy-out').innerHTML = `
      <div class="item"><div class="item-col"><div class="item-title"><span class="tag ${r.pass ? 'ok' : 'bad'}">${r.pass ? 'PASS' : 'FAIL'}</span> ${r.bytes}B (${r.bits} bits)</div>
      <div class="item-meta tnum mono">Shannon: ${r.shannon.toFixed(4)} b/B · Min-Entropy: ${r.min_entropy.toFixed(4)} · Chi2 p: ${r.chi_squared_p.toFixed(4)} · BitBalance: ${r.bit_balance.toFixed(4)}</div>
      ${(r.warnings || []).length ? `<div class="item-meta warn">${esc(r.warnings.join('; '))}</div>` : ''}</div></div>`;
  } catch (e) { toast(e.message, true); }
}

async function runNotarySeal() {
  const target_path = document.getElementById('notary-path').value.trim();
  const context = document.getElementById('notary-ctx').value.trim();
  if (!target_path) return toast('Enter a folder or file path to notarize', true);
  const controller = new AbortController();
  return withBusyButton('notary-seal-btn', 'Notarizing…', async (cancelLink) => {
    if (cancelLink) {
      cancelLink.onclick = () => {
        controller.abort();
        cancelLink.textContent = 'Cancelling…';
        cancelLink.disabled = true;
      };
    }
    try {
      const res = await api('POST', '/api/notary/seal', { target_path, context }, controller.signal);
      APP.lastNotary = res;
      document.getElementById('notary-out').innerHTML = `
        <div class="item"><div class="item-col"><div class="item-title"><span class="tag ok">Notarized ${res.file_count} file(s)</span></div>
        <div class="item-meta mono">SHA3-256: ${esc(res.merkle_root_sha3)}</div>
        <div class="item-meta mono">BLAKE3:   ${esc(res.merkle_root_blake3)}</div></div></div>`;
      toast('Timestamp created and signed', false);
      await loadNotaryList();
    } catch (e) {
      if (e && e.name === 'AbortError') toast('Notary cancelled (server may still finish in background)', false);
      else toast(e.message, true);
    }
  }, true);
}

async function runNotaryVerify() {
  const target_path = document.getElementById('notary-path').value.trim();
  if (!target_path || !APP.lastNotary) return toast('Seal or select a checkpoint first, then verify against disk', true);
  try {
    const res = await api('POST', '/api/notary/verify', {
      target_path,
      checkpoint_json: APP.lastNotary.checkpoint_json,
      proof_armored: APP.lastNotary.proof_armored,
      pubkey_json: APP.lastNotary.pubkey_json
    });
    document.getElementById('notary-out').innerHTML = res.verified
      ? `<div class="banner ok"><div><strong>VERIFIED ON DISK:</strong> ${res.files} file(s) · ${esc(res.legs.join(' + '))}</div></div>`
      : `<div class="err-inline">Mismatch: ${esc(res.error)}</div>`;
  } catch (e) { toast(e.message, true); }
}

async function loadNotaryList() {
  const box = document.getElementById('notary-saved-box');
  if (!box) return;
  try {
    const res = await api('GET', '/api/notary/list');
    APP.notaryList = res.checkpoints || [];
    if (!APP.notaryList.length) {
      box.innerHTML = '<div class="item-meta">No saved checkpoints in $ORIGIN_HOME/notary/ yet.</div>';
      return;
    }
    box.innerHTML = `<div class="panel-head" style="margin-bottom:6px;"><span class="panel-title">Saved Checkpoints (${APP.notaryList.length})</span></div>` +
      APP.notaryList.map((c, idx) => `
        <div class="item">
          <div class="item-col">
            <div class="item-title mono">${esc(c.context || 'checkpoint')} <span class="tag">${esc(c.file_count)} files</span></div>
            <div class="item-meta mono">${esc(c.target_path)} · ${esc(c.sealed_at_utc || '')}</div>
          </div>
          <div class="item-actions">
            <button class="sm" onclick="verifySavedNotary(${idx})">Load &amp; Verify</button>
            <button class="sm" onclick="downloadSavedNotary(${idx})">Export .json</button>
          </div>
        </div>`).join('');
  } catch (e) {
    box.innerHTML = `<div class="item-meta">${esc(e.message)}</div>`;
  }
}

async function verifySavedNotary(idx) {
  const c = APP.notaryList[idx];
  if (!c) return;
  APP.lastNotary = c;
  if (c.target_path) document.getElementById('notary-path').value = c.target_path;
  if (c.context) document.getElementById('notary-ctx').value = c.context;
  await runNotaryVerify();
}

function downloadSavedNotary(idx) {
  const c = APP.notaryList[idx];
  if (!c) return;
  const json = JSON.stringify(c, null, 2);
  const b64 = btoa(unescape(encodeURIComponent(json)));
  downloadB64(c.saved_file || 'checkpoint.json', b64, 'application/json');
}

async function loadNotaryCheckpointFile(input) {
  const f = input.files && input.files[0];
  if (!f) return;
  try {
    const parsed = JSON.parse(await f.text());
    if (!parsed.checkpoint_json || !parsed.proof_armored || !parsed.pubkey_json) {
      return toast('Invalid checkpoint bundle JSON', true);
    }
    APP.lastNotary = parsed;
    if (parsed.target_path && !document.getElementById('notary-path').value.trim()) {
      document.getElementById('notary-path').value = parsed.target_path;
    }
    toast('Loaded checkpoint bundle — click Verify Against Disk', false);
  } catch (e) { toast('Cannot parse checkpoint JSON: ' + e.message, true); }
  finally { input.value = ''; }
}

async function runInspectFile(file, outElId, policyId) {
  if (!file) return;
  const data_b64 = bufToB64(await file.arrayBuffer());
  const policy = document.getElementById(policyId)?.value || null;
  try {
    const res = await api('POST', '/api/crypto/inspect', { data_b64, policy });
    document.getElementById(outElId).innerHTML = `<pre class="codebox">${esc(JSON.stringify(res, null, 2))}</pre>`;
  } catch (e) {
    document.getElementById(outElId).innerHTML = `<div class="err-inline">${esc(e.message)}</div>`;
  }
}

function openLockedInspectModal() {
  openModal('Zero-Key Artifact Inspector', `
    <p class="subtitle">Inspect headers &amp; suites of any Origin artifact offline without unlocking your vault.</p>
    <div class="field"><input type="file" onchange="if(this.files[0])runInspectFile(this.files[0],'m-insp-out','m-insp-pol')"></div>
    <div class="field"><label>Policy Profile</label><select id="m-insp-pol"><option value="">No check</option><option value="post-lattice">post-lattice</option><option value="archival">archival</option><option value="hybrid">hybrid</option></select></div>
    <div id="m-insp-out"></div>
  `, `<button onclick="closeModal()">Close</button>`);
}

// ── Shared CRUD Modals, Command Palette & Clipboard ──────────────────────
function openModal(title, bodyHtml, footHtml) {
  APP.lastFocusEl = document.activeElement;
  APP.modalDirty = false;
  const bd = document.getElementById('modal-backdrop');
  bd.classList.remove('closing');
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-body').innerHTML = bodyHtml;
  document.getElementById('modal-foot').innerHTML = footHtml;
  bd.classList.remove('hidden');
  // WCAG 3.3.2: modal templates declare labels without `for`; associate
  // every .field label to the control id inside the same field, so all
  // current and future modals are programmatically labelled.
  bd.querySelectorAll('.modal-body label').forEach(lab => {
    if (lab.htmlFor || lab.querySelector('input, select, textarea')) return;
    const field = lab.closest('.field');
    if (!field) return;
    const ctl = field.querySelector('input[id], select[id], textarea[id]');
    if (ctl) lab.htmlFor = ctl.id;
  });
  if (!APP.modalDirtyBound) {
    APP.modalDirtyBound = true;
    for (const evt of ['input', 'change']) {
      document.getElementById('modal-body').addEventListener(evt, e => {
        if (e.target.matches('input, textarea, select')) APP.modalDirty = true;
      });
    }
  }
  setTimeout(() => {
    const first = bd.querySelector('input:not([type="hidden"]), textarea, select, button');
    if (first && typeof first.focus === 'function') first.focus();
  }, 20);
}

// WCAG 2.1: keep Tab cycling inside an open modal so keyboard focus cannot
// escape to the inert background.
document.getElementById('modal-backdrop').addEventListener('keydown', e => {
  if (e.key !== 'Tab') return;
  const bd = document.getElementById('modal-backdrop');
  const focusables = Array.from(bd.querySelectorAll('button:not([disabled]), input:not([type="hidden"]), select, textarea, [tabindex]:not([tabindex="-1"])'))
    .filter(el => el.offsetParent !== null);
  if (!focusables.length) return;
  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (!bd.contains(active)) { e.preventDefault(); first.focus(); return; }
  if (e.shiftKey && active === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && active === last) { e.preventDefault(); first.focus(); }
});

// B-7: Escape/backdrop-click must not silently discard a half-filled form.
// Successful commits call closeModal(true) after the server has acknowledged.
function closeModal(force = false) {
  const bd = document.getElementById('modal-backdrop');
  if (bd.classList.contains('hidden')) return;
  if (!force && APP.modalDirty && !window.confirm('Discard unsaved changes?')) return;
  APP.modalDirty = false;
  if (APP.revealTimer) { clearTimeout(APP.revealTimer); APP.revealTimer = null; }
  bd.classList.add('closing');
  const prev = APP.lastFocusEl;
  APP.lastFocusEl = null;
  setTimeout(() => {
    bd.classList.add('hidden');
    bd.classList.remove('closing');
    if (prev && typeof prev.focus === 'function' && document.contains(prev)) prev.focus();
  }, 155);
}

function openConfirmLock() {
  openModal('Lock vault?',
    '<p class="subtitle" style="margin:0;">This removes decrypted keys from memory, stops local proxies, and locks SSH signing until you unlock again.</p>',
    '<button onclick="closeModal()">Cancel</button><button class="danger" onclick="executeLock()">Lock Vault RAM</button>');
}
async function executeLock() {
  try { await api('POST', '/api/lock', {}); closeModal(true); APP.sig = {}; toast('Vault locked', false); await refreshAll(true); }
  catch (e) { toast(e.message, true); }
}

function openAddSecretModal() {
  openModal('Add Guarded API Key', `
    <div class="presets">
      <button class="sm" type="button" onclick="fillSecretPreset('ANTHROPIC_API_KEY','https://api.anthropic.com')">Anthropic</button>
      <button class="sm" type="button" onclick="fillSecretPreset('OPENAI_API_KEY','https://api.openai.com')">OpenAI</button>
      <button class="sm" type="button" onclick="fillSecretPreset('GITHUB_TOKEN','https://api.github.com')">GitHub</button>
      <button class="sm" type="button" onclick="fillSecretPreset('STRIPE_API_KEY','https://api.stripe.com')">Stripe</button>
    </div>
    <div id="m-sec-err" class="err-inline hidden"></div>
    <div class="field"><label>Key name</label><input id="m-sec-name" placeholder="OPENAI_API_KEY"></div>
    <div class="field"><label>Allowed API address</label><input id="m-sec-url" value="https://"></div>
    <div class="field"><label>Key value</label><input id="m-sec-val" type="password" placeholder="sk-..."></div>
    <div class="field"><label>Environment variable (optional)</label><input id="m-sec-env" placeholder="Defaults to key name"></div>`,
    '<button onclick="closeModal()">Cancel</button><button class="primary" onclick="submitAddSecret()">Save API Key</button>');
  setTimeout(() => document.getElementById('m-sec-name')?.focus(), 20);
}
function fillSecretPreset(name, url) {
  document.getElementById('m-sec-name').value = name;
  document.getElementById('m-sec-url').value = url;
  document.getElementById('m-sec-env').value = name;
  document.getElementById('m-sec-val').focus();
}
async function submitAddSecret() {
  showInlineErr('m-sec-err', '');
  try {
    const name = document.getElementById('m-sec-name').value.trim();
    await api('POST', '/api/secrets/upsert', {
      name,
      upstream: document.getElementById('m-sec-url').value.trim(),
      value: document.getElementById('m-sec-val').value,
      env_var: document.getElementById('m-sec-env').value.trim() || null
    });
    closeModal(true); toast('Saved API key ' + name, false); await refreshAll(true);
  } catch (e) { showInlineErr('m-sec-err', e.message); }
}
function confirmDeleteSecret(name) {
  openModal('Delete Guarded API Key?', `<p class="subtitle">Remove slot <strong class="mono">${esc(name)}</strong> from encrypted secrets.ogv?</p>`,
    `<button onclick="closeModal()">Cancel</button><button class="danger" onclick="executeDeleteSecret(${jsArg(name)})">Delete</button>`);
}
function executeDeleteSecret(name) {
  closeModal(true);
  scheduleUndoableDelete(
    'secret:' + name,
    'Removed key ' + name,
    async () => {
      await api('POST', '/api/secrets/delete', { name });
      await refreshAll(true);
    },
    () => renderSecrets(true)
  );
}

function openAddPassModal(existing = null) {
  const kind = (existing && existing.kind) || 'login';
  const folderOpts = (APP.passFolders || []).map(f => `<option value="${esc(f)}">`).join('');
  openModal(existing ? `Edit Vault Item: ${existing.name}` : 'Add Vault Item', `
    <div id="m-pass-err" class="err-inline hidden"></div>
    <input id="m-p-id" type="hidden" value="${esc(existing?.id || '')}">
    <div class="row-2">
      <div class="field"><label>Item Type</label><select id="m-p-kind" onchange="togglePassKindFields()"><option value="login" ${kind==='login'?'selected':''}>Login</option><option value="secure_note" ${kind==='secure_note'?'selected':''}>Secure Note</option><option value="card" ${kind==='card'?'selected':''}>Payment Card</option><option value="identity" ${kind==='identity'?'selected':''}>Identity</option></select></div>
      <div class="field"><label>Folder (optional)</label><input id="m-p-folder" list="vault-folders-dl" value="${esc(existing?.folder || '')}" placeholder="Work"><datalist id="vault-folders-dl">${folderOpts}</datalist></div>
    </div>
    <div class="row-2">
      <div class="field"><label>Name</label><input id="m-p-name" value="${esc(existing?.name || '')}" placeholder="github"></div>
      <div class="field" style="display:flex;align-items:flex-end;"><label style="display:flex;align-items:center;gap:8px;cursor:pointer;margin-bottom:9px;"><input id="m-p-fav" type="checkbox" ${existing?.favorite?'checked':''} style="width:auto;"><span>Mark as Favorite</span></label></div>
    </div>
    <div id="m-p-sec-login">
      <div class="field"><label>Username / Email</label><input id="m-p-user" value="${esc(existing?.username || '')}" placeholder="alice@example.com"></div>
      ${existing ? `<div class="field"><label>Password action</label><select id="m-p-pw-mode" onchange="togglePassSecretModes()"><option value="keep">Keep current password</option><option value="replace">Replace password</option><option value="clear">Remove password</option></select></div>` : ''}
      <div class="field" id="m-p-pw-wrap"><label>${existing ? 'New password' : 'Password'}</label><div style="display:flex;gap:8px;"><input id="m-p-pw" type="password" placeholder="Enter or generate…"><button type="button" onclick="genModalPass()">Generate</button></div></div>
      <div class="field"><label>URLs (one per line)</label><textarea id="m-p-uris" rows="2" class="mono" placeholder="https://github.com">${esc((existing?.uris || (existing?.url ? [existing.url] : [])).join('\n'))}</textarea></div>
      ${existing?.has_totp ? `<div class="field"><label>2FA action</label><select id="m-p-totp-mode" onchange="togglePassSecretModes()"><option value="keep">Keep current 2FA secret</option><option value="replace">Replace 2FA secret</option><option value="clear">Remove 2FA</option></select></div>` : ''}
      <div class="field" id="m-p-totp-wrap"><label>${existing?.has_totp ? 'New TOTP Base32 secret' : 'TOTP Base32 Secret'}</label><input id="m-p-totp" type="password" placeholder="JBSWY3DPEHPK3PXP"></div>
    </div>
    <div id="m-p-sec-card" class="hidden">
      <div class="row-2">
        <div class="field"><label>Cardholder Name</label><input id="m-p-ch" value="${esc(existing?.card?.cardholder_name || '')}" placeholder="Alice Smith"></div>
        <div class="field"><label>Brand</label><input id="m-p-brand" value="${esc(existing?.card?.brand || '')}" placeholder="Visa"></div>
      </div>
      <div class="row-3">
        <div class="field"><label>Card Number</label><input id="m-p-cnum" type="password" placeholder="4111..."></div>
        <div class="field"><label>Expiry</label><div style="display:flex;gap:6px;align-items:center;"><input id="m-p-cexp-m" style="width:64px;text-align:center;" maxlength="2" value="${esc(existing?.card?.exp_month || '')}" placeholder="MM"><span style="color:var(--muted);">/</span><input id="m-p-cexp-y" style="width:80px;" maxlength="4" value="${esc(existing?.card?.exp_year || '')}" placeholder="YYYY"></div></div>
        <div class="field"><label>CVV / Code</label><input id="m-p-ccvv" type="password" placeholder="888"></div>
      </div>
    </div>
    <div id="m-p-sec-ident" class="hidden">
      <div class="row-2">
        <div class="field"><label>First Name</label><input id="m-p-fn" value="${esc(existing?.identity?.first_name || '')}"></div>
        <div class="field"><label>Last Name</label><input id="m-p-ln" value="${esc(existing?.identity?.last_name || '')}"></div>
      </div>
      <div class="row-2">
        <div class="field"><label>Email</label><input id="m-p-em" value="${esc(existing?.identity?.email || '')}"></div>
        <div class="field"><label>Company</label><input id="m-p-co" value="${esc(existing?.identity?.company || '')}"></div>
      </div>
    </div>
    <div class="field"><label>Notes</label><textarea id="m-p-notes" rows="3" placeholder="Private notes encrypted inside pass.ogp…">${esc(existing?.notes || '')}</textarea></div>`,
    '<button onclick="closeModal()">Cancel</button><button class="primary" onclick="submitAddPass()">Save Item</button>');
  togglePassKindFields();
  togglePassSecretModes();
  setTimeout(() => document.getElementById('m-p-name')?.focus(), 20);
}
function togglePassSecretModes() {
  const pwMode = document.getElementById('m-p-pw-mode')?.value || 'replace';
  const totpMode = document.getElementById('m-p-totp-mode')?.value || 'replace';
  document.getElementById('m-p-pw-wrap')?.classList.toggle('hidden', pwMode !== 'replace');
  document.getElementById('m-p-totp-wrap')?.classList.toggle('hidden', totpMode !== 'replace');
}
function togglePassKindFields() {
  const kind = document.getElementById('m-p-kind')?.value || 'login';
  document.getElementById('m-p-sec-login')?.classList.toggle('hidden', kind !== 'login');
  document.getElementById('m-p-sec-card')?.classList.toggle('hidden', kind !== 'card');
  document.getElementById('m-p-sec-ident')?.classList.toggle('hidden', kind !== 'identity');
}
async function genModalPass() {
  try { const r = await api('POST', '/api/pass/generate', { length: 24, symbols: true }); document.getElementById('m-p-pw').value = r.password; toast('Generated 24-char password', false); }
  catch (e) { showInlineErr('m-pass-err', e.message); }
}
async function submitAddPass() {
  showInlineErr('m-pass-err', '');
  try {
    const id = document.getElementById('m-p-id').value.trim() || null;
    const kind = document.getElementById('m-p-kind').value;
    const name = document.getElementById('m-p-name').value.trim();
    const folder = document.getElementById('m-p-folder').value.trim() || '';
    const favorite = document.getElementById('m-p-fav').checked;
    const notes = document.getElementById('m-p-notes').value.trim();
    const body = { id, kind, name, folder, favorite, notes };
    if (kind === 'login') {
      const uris = (document.getElementById('m-p-uris').value || '').split('\n').map(s => s.trim()).filter(Boolean);
      for (const u of uris) {
        if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) {
          throw new Error(`URL "${u}" needs a scheme (e.g. https://${u}).`);
        }
        try { new URL(u); } catch { throw new Error(`"${u}" is not a valid URL.`); }
      }
      body.username = document.getElementById('m-p-user').value.trim();
      // I-1: explicit Keep / Replace / Remove. The backend contract is
      // omitted = keep, empty string = clear; no silent blank-field behavior.
      const pwMode = document.getElementById('m-p-pw-mode')?.value || 'replace';
      const pw = document.getElementById('m-p-pw').value;
      if (pwMode === 'clear') body.password = '';
      if (pwMode === 'replace') {
        if (id && !pw) throw new Error('Enter a new password, or choose Keep current password.');
        if (pw) body.password = pw;
      }
      body.uris = uris;
      const totpMode = document.getElementById('m-p-totp-mode')?.value || 'replace';
      const totp = document.getElementById('m-p-totp').value.trim();
      if (totpMode === 'clear') body.totp_secret_b32 = '';
      if (totpMode === 'replace' && totp) body.totp_secret_b32 = totp;
    } else if (kind === 'card') {
      const expM = document.getElementById('m-p-cexp-m').value.trim();
      const expY = document.getElementById('m-p-cexp-y').value.trim();
      if (expM && !/^(0?[1-9]|1[0-2])$/.test(expM)) throw new Error('Expiry month must be 1–12.');
      if (expY && !/^\d{4}$/.test(expY)) throw new Error('Expiry year must be 4 digits.');
      body.card = {
        cardholder_name: document.getElementById('m-p-ch').value.trim(),
        brand: document.getElementById('m-p-brand').value.trim(),
        number: document.getElementById('m-p-cnum').value.trim(),
        exp_month: expM.replace(/^0(\d)$/, '$1'),
        exp_year: expY,
        code: document.getElementById('m-p-ccvv').value.trim()
      };
    } else if (kind === 'identity') {
      body.identity = {
        first_name: document.getElementById('m-p-fn').value.trim(),
        last_name: document.getElementById('m-p-ln').value.trim(),
        email: document.getElementById('m-p-em').value.trim(),
        company: document.getElementById('m-p-co').value.trim()
      };
    }
    await api('POST', '/api/pass/upsert', body);
    closeModal(true); toast('Saved vault item ' + name, false); await refreshAll(true);
  } catch (e) { showInlineErr('m-pass-err', e.message); }
}
async function openPassDetailModal(id, includeSecrets = false) {
  try {
    const d = await api('POST', '/api/pass/reveal', { id, include_secrets: includeSecrets });
    if (APP.revealTimer) { clearTimeout(APP.revealTimer); APP.revealTimer = null; }
    let rows = includeSecrets
      ? `<div class="banner" style="margin-bottom:12px;"><div><strong>SECRETS REVEALED</strong> — this view auto-masks after 30 seconds.</div></div>`
      : '';
    rows += `<div class="item"><div class="item-col"><div class="item-title"><span class="tag">${esc(passKindLabel(d.kind))}</span> ${esc(d.name)} ${d.folder ? `<span class="tag blue">${esc(d.folder)}</span>` : ''}</div></div></div>`;
    if (d.username) rows += `<div class="item"><div class="item-col"><div class="item-title">Username</div><div class="item-meta mono">${esc(d.username)}</div></div><div class="item-actions">${copyBtnHtml('Copy', `copyPassField(${jsArg(d.id)},'username',this)`)}</div></div>`;
    if (d.has_password) rows += `<div class="item"><div class="item-col"><div class="item-title">Password</div><div class="item-meta mono">${includeSecrets && d.password ? esc(d.password) : '••••••••••••••••'}</div></div><div class="item-actions">${copyBtnHtml('Copy', `copyPassField(${jsArg(d.id)},'password',this)`)}</div></div>`;
    if (d.uris && d.uris.length) rows += `<div class="item"><div class="item-col"><div class="item-title">URIs</div><div class="item-meta mono">${d.uris.map(u => esc(u)).join('<br>')}</div></div></div>`;
    if (d.card) rows += `<div class="item"><div class="item-col"><div class="item-title">Card (${esc(d.card.brand || 'Card')})</div><div class="item-meta mono">${includeSecrets && d.card.number ? esc(d.card.number) : '•••• •••• •••• ' + esc(d.card.last4)} · Exp ${esc(d.card.exp_month)}/${esc(d.card.exp_year)}${includeSecrets && d.card.code ? ' · CVV ' + esc(d.card.code) : ''}</div></div><div class="item-actions">${copyBtnHtml('Number', `copyPassField(${jsArg(d.id)},'card_number',this)`)}</div></div>`;
    if (d.identity) rows += `<div class="item"><div class="item-col"><div class="item-title">Identity</div><div class="item-meta">${esc([d.identity.first_name, d.identity.last_name].filter(Boolean).join(' '))}${d.identity.email ? ' · ' + esc(d.identity.email) : ''}${d.identity.company ? ' · ' + esc(d.identity.company) : ''}</div></div></div>`;
    if (d.notes) rows += `<div class="item"><div class="item-col"><div class="item-title">Notes</div><pre class="codebox">${esc(d.notes)}</pre></div></div>`;
    if (d.custom_fields && d.custom_fields.length) {
      rows += d.custom_fields.map(f => `<div class="item"><div class="item-col"><div class="item-title">${esc(f.name)}</div><div class="item-meta mono">${esc(f.value)}</div></div><div class="item-actions">${copyBtnHtml('Copy', `copyPassField(${jsArg(d.id)},${jsArg('field:' + f.index)},this)`)}</div></div>`).join('');
    }
    const toggleBtn = `<button onclick="openPassDetailModal(${jsArg(d.id)}, ${!includeSecrets})">${includeSecrets ? 'Mask Secrets' : 'Reveal Secrets'}</button>`;
    const editBtn = `<button onclick="editPassFromDetail(${jsArg(d)})">Edit</button>`;
    openModal('Vault Item Details', rows, `<button onclick="closeModal()">Close</button>${toggleBtn}${editBtn}`);
    if (includeSecrets) {
      const revealedId = d.id;
      APP.revealTimer = setTimeout(() => {
        if (!document.getElementById('modal-backdrop').classList.contains('hidden')
            && document.getElementById('modal-title').textContent === 'Vault Item Details') {
          openPassDetailModal(revealedId, false);
        }
      }, 30000);
    }
  } catch (e) { toast(e.message, true); }
}
function editPassFromDetail(d) {
  openAddPassModal(d);
}
function confirmDeletePass(id, name) {
  const label = name || id;
  openModal('Delete Vault Item?', `<p class="subtitle">Permanently delete <strong class="mono">${esc(label)}</strong> from pass.ogp?</p>`,
    `<button onclick="closeModal()">Cancel</button><button class="danger" onclick="executeDeletePass(${jsArg(id)}, ${jsArg(label)})">Delete</button>`);
}
function executeDeletePass(id, label) {
  closeModal(true);
  scheduleUndoableDelete(
    'pass:' + id,
    'Deleted item ' + (label || id),
    async () => {
      await api('POST', '/api/pass/delete', { id });
      await refreshAll(true);
    },
    () => { renderPassRail(true); renderPassList(true); }
  );
}

async function copyPassField(idOrName, field, btn) {
  try {
    const res = await api('POST', '/api/pass/copy', { id: idOrName, field });
    if (res.copied_via === 'browser' && res.value !== undefined) {
      await navigator.clipboard.writeText(res.value);
      flashCopyIcon(btn);
      toast(`Copied ${field}`, false);
    } else {
      flashCopyIcon(btn);
      toast(`${field.toUpperCase()}: ${res.message}`, false);
    }
  } catch (e) { toast(e.message, true); }
}

async function copyLiteral(val, label, btn) {
  try { await navigator.clipboard.writeText(val); flashCopyIcon(btn); toast('Copied ' + label, false); }
  catch { toast('Clipboard unavailable', true); }
}

async function approveNode(id) {
  try { await api('POST', '/api/memory/approve', { node_id: id }); toast('Promoted AI memory', false); await loadAllMemory(); await refreshAll(true); }
  catch (e) { toast(e.message, true); }
}
function openRevokeModal(nodeId) {
  openModal('Revoke AI Memory Node', '<div class="field"><label>Reason</label><input id="m-rev-reason" value="rejected in Origin Shield"></div>',
    `<button onclick="closeModal()">Cancel</button><button class="danger" onclick="submitRevoke(${jsArg(nodeId)})">Revoke</button>`);
}
async function submitRevoke(nodeId) {
  try { await api('POST', '/api/memory/revoke', { node_id: nodeId, reason: document.getElementById('m-rev-reason').value.trim() || 'revoked' }); closeModal(true); toast('Revoked memory node', false); await loadAllMemory(); await refreshAll(true); }
  catch (e) { toast(e.message, true); }
}
function confirmRollbackAgent(agentLabel) {
  openModal('Roll Back Agent Memory?', `<p class="subtitle">Revoke all memories authored by <strong class="mono">${esc(agentLabel)}</strong>?</p><div class="field"><label>Reason</label><input id="m-rb-reason" value="agent rolled back in Origin Shield"></div>`,
    `<button onclick="closeModal()">Cancel</button><button class="danger" onclick="submitRollback(${jsArg(agentLabel)})">Rollback Agent</button>`);
}
async function submitRollback(agentLabel) {
  try { const r = await api('POST', '/api/memory/rollback', { agent_label: agentLabel, reason: document.getElementById('m-rb-reason').value.trim() || 'rolled back' }); closeModal(true); toast(`Rolled back ${r.revoked_count} node(s)`, false); await loadAllMemory(); await refreshAll(true); }
  catch (e) { toast(e.message, true); }
}
async function verifyMem() {
  try {
    const rep = await api('POST', '/api/memory/verify', {});
    document.getElementById('verify-box').innerHTML = `<div class="panel"><div class="panel-head"><span class="panel-title">Signature verification</span><span class="pill">${rep.signature_verified ? 'Verified' : 'Failed'}</span></div><pre class="codebox">${esc(JSON.stringify(rep, null, 2))}</pre></div>`;
  } catch (e) { toast(e.message, true); }
}

// ── Suite Engines (Arca · Vallum · Shroud · knife) ───────────────────────
function renderArcaBox(arca, bridge) {
  const el = document.getElementById('arca-engine-box');
  if (!el) return;
  const stTag = arca.installed ? (arca.initialized ? 'ok' : 'warn') : 'bad';
  const stLabel = arca.installed ? (arca.initialized ? arca.state : 'uninitialized') : 'missing';
  el.innerHTML = `
    <div class="item">
      <div class="item-col">
        <div class="item-title"><span class="tag ${stTag}">${esc(stLabel)}</span> <span class="mono">${esc(arca.home)}</span></div>
        <div class="item-meta mono">${esc(arca.version || 'arca not found')} · Decoy mode: ${arca.coercion ? 'on' : 'off'}</div>
        ${bridge && bridge.ready ? `<div class="item-meta"><span class="tag blue">Identity Bridge</span> <span class="mono">${esc(bridge.domain)}</span> fp=${esc(bridge.fingerprint_hex)}</div>` : ''}
      </div>
    </div>
    ${(arca.lines || []).length ? `<pre class="codebox">${esc(arca.lines.join('\n'))}</pre>` : ''}
    ${arca.error ? `<div class="item-meta warn">${esc(arca.error)}</div>` : ''}`;
}

function renderVallumBox(val) {
  const el = document.getElementById('vallum-doctor-box');
  if (!el) return;
  if (!val.installed) {
    el.innerHTML = `<div class="item"><div class="item-col"><div class="item-title"><span class="tag bad">Not Installed</span></div><div class="item-meta">${esc(val.error || 'vallum binary not found')}</div></div></div>`;
    return;
  }
  const summary = `<div class="item"><div class="item-col"><div class="item-title">${esc(val.version || 'vallum')} <span class="tag ok">${esc(val.pass_count)} pass</span> <span class="tag warn">${esc(val.warn_count)} warn</span> <span class="tag ${val.fail_count ? 'bad' : 'ok'}">${esc(val.fail_count)} fail</span></div></div></div>`;
  const checks = (val.checks || []).map(c => {
    const cls = c.status === 'pass' ? 'ok' : c.status === 'warn' ? 'warn' : 'bad';
    return `<div class="item"><div class="item-col"><div class="item-title"><span class="tag ${cls}">${esc(c.status.toUpperCase())}</span> ${esc(c.check)}</div><div class="item-meta">${esc(c.detail)}</div></div></div>`;
  }).join('');
  el.innerHTML = summary + checks;
}

async function loadEnginesStatus(showToast) {
  const doLoad = async () => {
    try {
      const ov = await api('GET', '/api/engines/status');
      APP.engines = ov;
      const grid = document.getElementById('engines-matrix-grid');
      if (grid) {
        grid.innerHTML = (ov.engines || []).map(e => {
          const cls = e.installed ? (e.status === 'ready' ? 'ok' : 'warn') : 'bad';
          const badge = e.installed ? 'Installed' : 'Missing';
          const actionBtn = e.id === 'knife'
            ? `<button class="sm" onclick="switchTab('scanner')">Open Binary Scanner</button>`
            : e.id === 'vallum'
            ? `<button class="sm" onclick="switchTab('network')">PQ Peer Keys</button>`
            : '';
          return `
            <div class="panel engine-card">
              <div>
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
                  <strong style="font-size:15px;">${esc(e.label)}</strong>
                  <span class="tag ${cls}">${esc(badge)}</span>
                </div>
                <div class="item-meta" style="margin-top:4px;"><span class="tag blue">${esc(e.domain)}</span> ${esc(e.role)}</div>
              </div>
              <div>
                <div class="item-meta mono">${esc(e.version || 'not installed')}${e.binary_path ? ' · ' + esc(e.binary_path) : ''}</div>
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:6px;">
                  <span class="item-meta" style="margin:0;">${esc(e.detail)}</span>
                  ${actionBtn}
                </div>
              </div>
            </div>`;
        }).join('');
      }
      const binIn = document.getElementById('shroud-bin-in');
      if (binIn && !binIn.value.trim() && ov.default_audit_binary) {
        binIn.value = ov.default_audit_binary;
      }
      renderArcaBox(ov.arca || {}, ov.arca_bridge || null);
      renderVallumBox(ov.vallum || {});
      if (showToast) toast(`Probed ${ov.installed_count}/${ov.total_count} flagship engines`, false);
    } catch (e) { toast(e.message, true); }
  };
  return showToast ? withBusyButton('engines-rescan-btn', 'Rescanning…', doLoad) : doLoad();
}

async function probeArcaStatus() {
  return withBusyButton('arca-probe-btn', 'Probing…', async () => {
    try {
      const arca_home = document.getElementById('arca-home-in')?.value.trim() || null;
      const rep = await api('POST', '/api/engines/arca/status', { arca_home });
      renderArcaBox(rep, APP.engines?.arca_bridge || null);
      toast('Probed Arca authority status', false);
    } catch (e) { toast(e.message, true); }
  });
}

async function runVallumDoctor() {
  return withBusyButton('vallum-doctor-btn', 'Running…', async () => {
    try {
      const config_path = document.getElementById('vallum-cfg-in')?.value.trim() || null;
      const rep = await api('POST', '/api/engines/vallum/doctor', { config_path });
      renderVallumBox(rep);
      toast('Vallum doctor completed', false);
    } catch (e) { toast(e.message, true); }
  });
}

async function runShroudAudit() {
  const target_path = document.getElementById('shroud-bin-in')?.value.trim();
  if (!target_path) return toast('Enter a compiled binary path to audit', true);
  return withBusyButton('shroud-audit-btn', 'Auditing…', async () => {
    try {
      const rep = await api('POST', '/api/engines/shroud/audit', { target_path });
      const score = rep.rea_resistance_score ?? 0;
      const out = document.getElementById('shroud-audit-out');
      if (out) {
        out.innerHTML = `
          <div class="item">
            <div class="item-col">
              <div class="item-title"><span class="tag ${score >= 70 ? 'ok' : 'warn'} tnum">REA Resistance: ${esc(score)}/100</span> <span class="tag">${esc(rep.finding_count)} categories</span></div>
              <div class="rea-bar"><div class="rea-fill" style="transform:scaleX(${(Math.max(4, Math.min(100, score)) / 100).toFixed(3)})"></div></div>
              <div class="item-meta mono">${esc(rep.target)} · ${esc(rep.bytes)} bytes · ${esc(rep.string_count ?? 0)} strings (${esc(rep.shroud_version || 'shroud')})</div>
            </div>
          </div>
          ${(rep.categories || []).map(c => `
            <div class="item"><div class="item-col"><div class="item-title"><span class="tag warn">x${esc(c.count)}</span> ${esc(c.name)}</div><div class="item-meta">${esc(c.advice)}</div>${(c.samples || []).length ? `<pre class="codebox" style="margin-top:6px;">${esc(c.samples.join('\n'))}</pre>` : ''}</div></div>`).join('')}`;
      }
      toast(`Shroud audit completed (REA ${score}/100)`, false);
    } catch (e) { toast(e.message, true); }
  });
}

async function selfAuditShroudOrigin() {
  return withBusyButton('shroud-self-audit-btn', 'Auditing…', async () => {
    if (!APP.engines) await loadEnginesStatus(false);
    const binIn = document.getElementById('shroud-bin-in');
    if (binIn && APP.engines?.default_audit_binary) binIn.value = APP.engines.default_audit_binary;
    await runShroudAudit();
  });
}

async function runShroudVerify() {
  const manifest_path = document.getElementById('shroud-manifest-in')?.value.trim();
  const suspect_path = document.getElementById('shroud-suspect-in')?.value.trim();
  const public_mode = !!document.getElementById('shroud-pub-mode')?.checked;
  if (!manifest_path || !suspect_path) return toast('Enter manifest path and suspect tree path', true);
  try {
    const r = await api('POST', '/api/engines/shroud/verify', { manifest_path, suspect_path, public_mode });
    document.getElementById('shroud-verify-out').innerHTML = `
      <div class="banner ${r.verified ? 'ok' : 'warn'}"><div><strong>${r.verified ? 'PROVENANCE VERIFIED' : 'VERIFICATION FAILED'} (${esc(r.mode)} exit ${esc(r.exit_code)})</strong><br><span class="mono">${esc(r.stdout || r.stderr || '')}</span></div></div>`;
  } catch (e) { toast(e.message, true); }
}

// ── Air-Gapped OCRA & 3-Family Key Ceremonies ────────────────────────────
function toggleOcraKeySource() {
  const s1 = document.getElementById('ocra-key-source')?.value || 'vault';
  const w1 = document.getElementById('ocra-custom-key-wrap');
  if (w1) w1.classList.toggle('hidden', s1 !== 'custom');

  const s2 = document.getElementById('ocra-ver-key-source')?.value || 'vault';
  const w2 = document.getElementById('ocra-ver-custom-wrap');
  if (w2) w2.classList.toggle('hidden', s2 !== 'custom');
}

async function mintOcraChallenge() {
  try {
    const suite = document.getElementById('ocra-suite').value;
    const action = document.getElementById('ocra-action').value.trim();
    const counter = Number(document.getElementById('ocra-counter').value || 0);
    const session = document.getElementById('ocra-session').value;
    const res = await api('POST', '/api/ocra/challenge', { suite, action, counter, session });
    document.getElementById('ocra-challenge').value = res.challenge;
    APP.lastOcra = Object.assign({}, APP.lastOcra || {}, { minted_timestamp: res.timestamp ?? null });
    toast('New challenge created', false);
  } catch (e) { toast(e.message, true); }
}

async function runOcraApprove() {
  return withBusyButton('ocra-approve-btn', 'Signing…', async () => {
    const suite = document.getElementById('ocra-suite').value;
    let challenge = document.getElementById('ocra-challenge').value.trim();
    if (!challenge) {
      await mintOcraChallenge();
      challenge = document.getElementById('ocra-challenge').value.trim();
    }
    const action = document.getElementById('ocra-action').value.trim();
    const key_source = document.getElementById('ocra-key-source').value;
    const custom_key = document.getElementById('ocra-custom-key')?.value || null;
    const custom_key_encoding = document.getElementById('ocra-custom-enc')?.value || 'utf8';
    const counter = Number(document.getElementById('ocra-counter').value || 0);
    const session = document.getElementById('ocra-session').value;
    const sign_proof = !!document.getElementById('ocra-sign-proof').checked;
    const timestamp = suite.includes('-T') ? (APP.lastOcra?.minted_timestamp ?? Math.floor(Date.now() / 60000)) : null;
    try {
      const res = await api('POST', '/api/ocra/approve', {
        suite, challenge, action, counter, session, timestamp, key_source, custom_key, custom_key_encoding, sign_proof
      });
      APP.lastOcra = res;
      document.getElementById('ocra-approve-out').innerHTML = `
        <div class="item">
          <div class="item-col">
            <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
              <span class="ocra-code-display tnum">${esc(res.ocra_code)}</span>
              ${copyBtnHtml('Copy Code', `copyLiteral(${jsArg(res.ocra_code)}, 'OCRA code', this)`)}
              ${res.proof_armored ? '<span class="tag ok">3-Family .osig Sealed</span>' : '<span class="tag">OCRA Only</span>'}
            </div>
            <div class="item-meta mono" style="margin-top:8px;">Key: ${esc(res.key_source)} (${esc(res.key_fingerprint_hex)}) · Challenge: ${esc(res.challenge)} · Counter: ${esc(res.counter)}</div>
            ${res.proof_armored ? `<pre class="codebox" style="margin-top:8px;max-height:140px;">${esc(res.proof_armored)}</pre>` : ''}
          </div>
        </div>`;
      toast('Approval code computed', false);
    } catch (e) { toast(e.message, true); }
  });
}

function loadLastOcraIntoVerifier() {
  const d = APP.lastOcra;
  if (!d || !d.ocra_code) return toast('Approve an OCRA challenge first', true);
  document.getElementById('ocra-ver-suite').value = d.suite || '';
  document.getElementById('ocra-ver-challenge').value = d.challenge || '';
  document.getElementById('ocra-ver-code').value = d.ocra_code || '';
  document.getElementById('ocra-ver-counter').value = d.counter ?? 0;
  document.getElementById('ocra-ver-key-source').value = d.key_source || 'vault';
  document.getElementById('ocra-ver-session').value = d.session || '';
  document.getElementById('ocra-ver-transcript').value = d.ceremony_transcript || '';
  document.getElementById('ocra-ver-proof').value = d.proof_armored || '';
  toggleOcraKeySource();
  toast('Loaded last ceremony into verifier', false);
}

async function runOcraVerify() {
  const suite = document.getElementById('ocra-ver-suite').value.trim();
  const challenge = document.getElementById('ocra-ver-challenge').value.trim();
  const response_code = document.getElementById('ocra-ver-code').value.trim();
  const counter = Number(document.getElementById('ocra-ver-counter').value || 0);
  const key_source = document.getElementById('ocra-ver-key-source').value;
  const custom_key = document.getElementById('ocra-ver-custom-key')?.value || null;
  const custom_key_encoding = document.getElementById('ocra-ver-custom-enc')?.value || 'utf8';
  const session = document.getElementById('ocra-ver-session').value;
  const ceremony_transcript = document.getElementById('ocra-ver-transcript').value.trim();
  const proof_armored = document.getElementById('ocra-ver-proof').value.trim();
  const pubkey_json = APP.lastOcra?.pubkey_json || null;
  const timestamp = APP.lastOcra?.timestamp ?? null;
  if (!challenge || !response_code) return toast('Enter challenge and OCRA code to verify', true);
  return withBusyButton('ocra-verify-btn', 'Verifying…', async () => {
    try {
      const r = await api('POST', '/api/ocra/verify', {
        suite, challenge, response_code, counter, key_source, custom_key, custom_key_encoding, session, timestamp, ceremony_transcript, proof_armored, pubkey_json
      });
      const legs = (r.signature_legs || []).length ? ` · Signatures: ${(r.signature_legs || []).join(' + ')}` : '';
      document.getElementById('ocra-verify-out').innerHTML = `
        <div class="banner ${r.overall_pass ? 'ok' : 'warn'}">
          <div>
            <strong>${r.overall_pass ? 'APPROVAL VERIFIED' : 'VERIFICATION FAILED'}</strong> — ${esc(r.summary)}<br>
            <span class="mono">OCRA=${r.ocra_valid ? 'OK' : 'MISMATCH'}${legs} · key fp=${esc(r.key_fingerprint_hex)}</span>
          </div>
        </div>`;
    } catch (e) { toast(e.message, true); }
  });
}

// ── Command Palette (Ctrl+K / Cmd+K) ─────────────────────────────────────
const CMD_ITEMS = [
  { name: 'Go to Command Center (Home)', hint: 'Overview & Posture', run: () => switchTab('home') },
  { name: 'Go to Live Approvals', hint: 'SSH & Firewall Queue', run: () => switchTab('approvals') },
  { name: 'Go to Health & Activity', hint: 'Diagnostics & OACP-1 Feed', run: () => switchTab('health') },
  { name: 'Go to Suite Engines', hint: 'Companion engines', run: () => switchTab('engines') },
  { name: 'Go to Passwords & 2FA', hint: 'Logins + 2FA', run: () => switchTab('passwords') },
  { name: 'Go to Contacts & Identity card', hint: 'Trusted people + identity', run: () => switchTab('contacts') },
  { name: 'Go to Recovery Shards & Backups', hint: 'Recovery shares + backups', run: () => switchTab('recovery') },
  { name: 'Go to AI Key Firewall', hint: 'API keys + .env import', run: () => switchTab('firewall') },
  { name: 'Go to AI Memory', hint: 'Review queue', run: () => switchTab('memory') },
  { name: 'Go to SSH & Network', hint: 'SSH agent + peer identity', run: () => switchTab('network') },
  { name: 'Go to Connect AI Tools', hint: 'Claude / Pi / Cursor / OpenCode', run: () => switchTab('harnesses') },
  { name: 'Go to Crypto Studio (Encrypt & Sign)', hint: 'Encrypt + sign files', run: () => switchTab('studio') },
  { name: 'Go to Security Scanner', hint: 'Projects / servers / leaked keys', run: () => switchTab('scanner') },
  { name: 'Go to Timestamp & Inspect', hint: 'Signed timestamps', run: () => switchStudio('notary') },
  { name: 'Go to OCRA Approvals', hint: 'Air-gapped approval codes', run: () => switchStudio('ceremony') },
  { name: 'Action: Add API Key', hint: 'Open secret modal', run: () => openAddSecretModal() },
  { name: 'Action: Import .env File', hint: 'Bulk AI Firewall import', run: () => openDotenvModal() },
  { name: 'Action: Add Password / 2FA', hint: 'Open password modal', run: () => openAddPassModal() },
  { name: 'Action: Create Encrypted Backup', hint: 'Suite 0x0004 .oenv', run: () => quickBackupNow() },
  { name: 'Action: Lock Vault RAM', hint: 'Zeroize all keys', run: () => openConfirmLock() }
];

function openCmdk() {
  if (!APP.status || !APP.status.human_controls_enabled) return;
  if (!document.getElementById('modal-backdrop').classList.contains('hidden')) return;
  APP.cmdkIdx = 0;
  document.getElementById('cmdk-input').value = '';
  document.getElementById('cmdk-backdrop').classList.remove('hidden');
  renderCmdkList();
  setTimeout(() => document.getElementById('cmdk-input').focus(), 20);
}
function closeCmdk() { document.getElementById('cmdk-backdrop').classList.add('hidden'); }
function filteredCmds() {
  const q = (document.getElementById('cmdk-input')?.value || '').trim().toLowerCase();
  return q ? CMD_ITEMS.filter(c => (c.name + ' ' + c.hint).toLowerCase().includes(q)) : CMD_ITEMS;
}
function renderCmdkList() {
  const list = filteredCmds();
  if (APP.cmdkIdx >= list.length) APP.cmdkIdx = 0;
  document.getElementById('cmdk-list').innerHTML = list.map((c, i) => `
    <button class="cmdk-item ${i === APP.cmdkIdx ? 'selected' : ''}" onclick="execCmdk(${i})"><span>${esc(c.name)}</span><span class="item-meta" style="margin:0;">${esc(c.hint)}</span></button>`).join('');
}
function execCmdk(idx) {
  const list = filteredCmds();
  closeCmdk();
  if (list[idx]) list[idx].run();
}

document.addEventListener('keydown', e => {
  const typing = e.target && e.target.closest && e.target.closest('input, textarea, select, [contenteditable="true"]');
  const modalOpen = !document.getElementById('modal-backdrop').classList.contains('hidden');
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    // B-7: global shortcuts never fire mid-edit or over a dirty modal.
    if (typing || modalOpen) return;
    e.preventDefault();
    openCmdk();
    return;
  }
  if (!document.getElementById('cmdk-backdrop').classList.contains('hidden')) {
    const list = filteredCmds();
    if (e.key === 'Escape') { closeCmdk(); return; }
    if (e.key === 'ArrowDown') { e.preventDefault(); APP.cmdkIdx = (APP.cmdkIdx + 1) % Math.max(1, list.length); renderCmdkList(); return; }
    if (e.key === 'ArrowUp') { e.preventDefault(); APP.cmdkIdx = (APP.cmdkIdx + list.length - 1) % Math.max(1, list.length); renderCmdkList(); return; }
    if (e.key === 'Enter') { e.preventDefault(); execCmdk(APP.cmdkIdx); return; }
  }
  if (e.key === 'Escape') closeModal();
});

bindDropzone('seal-drop', 'seal-file-in', 'seal');
bindDropzone('open-drop', 'open-file-in', 'open');
bindDropzone('sign-drop', 'sign-file-in', 'sign');
bindDropzone('ver-data-drop', 'ver-data-in', 'verData');
bindDropzone('ver-sig-drop', 'ver-sig-in', 'verSig');
const inspDz = document.getElementById('inspect-drop');
const inspIn = document.getElementById('inspect-file-in');
if (inspDz && inspIn) {
  inspDz.addEventListener('click', () => inspIn.click());
  inspIn.addEventListener('change', () => { if (inspIn.files[0]) runInspectFile(inspIn.files[0], 'inspect-out', 'inspect-policy'); });
  inspDz.addEventListener('dragover', e => { e.preventDefault(); inspDz.classList.add('dragover'); });
  inspDz.addEventListener('dragleave', () => inspDz.classList.remove('dragover'));
  inspDz.addEventListener('drop', e => { e.preventDefault(); inspDz.classList.remove('dragover'); if (e.dataTransfer?.files[0]) runInspectFile(e.dataTransfer.files[0], 'inspect-out', 'inspect-policy'); });
}

bootstrapToken().then(() => {
  if (APP.deadLink) return;
  refreshAll(true);
  // SSE ticks drive refreshes while the stream is live; polling is the
  // fallback for when SSE is down (R-2 — one timer, not three).
  setInterval(() => { if (!APP.sse) refreshAll(false); }, 5000);
});

// ── Release Root ──────────────────────────────────────────────────────────
// The release root is standalone: never derived from the vault, custodied as
// its own encrypted blob at $ORIGIN_HOME/release/. The ceremony phrase is
// held in REL_PHRASE only for the lifetime of the ceremony modal and nulled
// on close — the API is the only other place it ever exists.
let REL_PHRASE = null;
let REL_CONFIRM_POS = [];

async function loadReleaseStatus() {
  const body = document.getElementById('release-status-body');
  const cer = document.getElementById('release-ceremony-body');
  if (!body) return;
  try {
    const st = await api('GET', '/api/release/status');
    if (st.initialized) {
      body.innerHTML =
        '<div class="kv"><span>Status</span><b style="color:var(--ok,#3fb96b)">Initialized</b></div>' +
        '<div class="kv"><span>Root fingerprint</span><code class="mono" style="word-break:break-all">' + esc(st.fingerprint || '?') + '</code></div>' +
        '<div class="kv"><span>Key blob</span><code class="mono">' + esc(st.blob_path) + '</code></div>' +
        '<div class="kv"><span>Public bundle</span><code class="mono">' + esc(st.pubkey_path) + '</code></div>' +
        '<div class="sub" style="margin-top:6px">The fingerprint above is the continuity anchor consumers pin. Publish the public bundle alongside releases.</div>';
      cer.innerHTML =
        '<div class="sub">A release root already exists. Generation is a one-time ceremony &mdash; refusing to overwrite is deliberate.</div>' +
        '<div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap">' +
        '<button onclick="releaseExportPhrase()">Re-print recovery phrase</button>' +
        '<button onclick="releaseRecoverInfo()">About recovery</button></div>';
    } else {
      body.innerHTML = '<div class="kv"><span>Status</span><b>Not initialized</b></div>' +
        '<div class="sub" style="margin-top:6px">No release root exists yet in this $ORIGIN_HOME.</div>';
      cer.innerHTML =
        '<div class="field"><label for="rel-keygen-pass">Passphrase for the key blob</label><input id="rel-keygen-pass" type="password" autocomplete="off"></div>' +
        '<div class="field"><label for="rel-keygen-pass2">Repeat passphrase</label><input id="rel-keygen-pass2" type="password" autocomplete="off"></div>' +
        '<div class="sub" style="margin-bottom:8px">The passphrase encrypts the operational blob only. The recovery phrase &mdash; shown next, once &mdash; is the root of last resort and can re-encrypt a fresh blob without it.</div>' +
        '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
        '<button class="primary" onclick="releaseKeygen()">Generate release root</button>' +
        '<button onclick="releaseRecoverOpen()">Recover from phrase instead</button></div>';
    }
  } catch (e) {
    body.innerHTML = '<div class="sub">Cannot load release status: ' + esc(e.message || String(e)) + '</div>';
  }
}

function relPhraseGridHtml(phrase) {
  let cells = '';
  for (let i = 0; i < phrase.length; i++) {
    cells += '<div class="rel-ph-cell"><span class="rel-ph-n">' + (i + 1) + '</span><span class="rel-ph-c">' + esc(phrase[i]) + '</span></div>';
  }
  return '<div class="rel-ph-grid">' + cells + '</div>';
}

function relWipePhrase() {
  REL_PHRASE = null;
  REL_CONFIRM_POS = [];
  const pp = document.getElementById('print-phrase');
  if (pp) pp.remove();
}

async function releaseKeygen() {
  const p1 = document.getElementById('rel-keygen-pass').value;
  const p2 = document.getElementById('rel-keygen-pass2').value;
  if (p1.length < 8) return toast('Passphrase must be at least 8 characters', true);
  if (p1 !== p2) return toast('Passphrases do not match', true);
  try {
    const r = await api('POST', '/api/release/keygen', { passphrase: p1 });
    document.getElementById('rel-keygen-pass').value = '';
    document.getElementById('rel-keygen-pass2').value = '';
    relShowCeremony(r.phrase, r.fingerprint);
  } catch (e) {
    toast('Keygen failed: ' + (e.message || e), true);
  }
}

function relShowCeremony(phrase, fingerprint) {
  REL_PHRASE = phrase.slice();
  const grid = relPhraseGridHtml(REL_PHRASE);
  openModal('Release-root recovery phrase — shown once',
    '<div class="sub" style="margin-bottom:8px"><b>This is the only copy that will ever be displayed as a set.</b> ' +
    'Print this screen or transcribe the 24 symbols in order. The paper is the root of last resort: it rebuilds the key even if the passphrase and every blob copy are lost.</div>' +
    grid +
    '<div class="sub" style="margin-top:8px">Fingerprint of the new root (verify it later against anything claiming to be this key):<br><code class="mono" style="word-break:break-all">' + esc(fingerprint) + '</code></div>',
    '<button onclick="relPrintPhrase()">Print</button>' +
    '<button class="primary" onclick="relBeginConfirm()">I have it on paper</button>');
}

function relPrintPhrase() {
  if (!REL_PHRASE) return;
  let pp = document.getElementById('print-phrase');
  if (!pp) {
    pp = document.createElement('div');
    pp.id = 'print-phrase';
    document.body.appendChild(pp);
  }
  let rows = '<h2>Origin release-root recovery phrase</h2><table>';
  for (let i = 0; i < REL_PHRASE.length; i += 4) {
    rows += '<tr>';
    for (let j = i; j < Math.min(i + 4, REL_PHRASE.length); j++) {
      rows += '<td><span class="n">' + (j + 1) + '</span> <span class="c">' + esc(REL_PHRASE[j]) + '</span></td>';
    }
    rows += '</tr>';
  }
  rows += '</table><p>Store this paper where only you control it. It is the seed of the release-signing root.</p>';
  pp.innerHTML = rows;
  window.print();
}

function relBeginConfirm() {
  if (!REL_PHRASE) return closeModal(true);
  const positions = [];
  while (positions.length < 3) {
    const x = Math.floor(Math.random() * REL_PHRASE.length);
    if (!positions.includes(x)) positions.push(x);
  }
  positions.sort((a, b) => a - b);
  REL_CONFIRM_POS = positions;
  let inputs = '';
  positions.forEach((pos, k) => {
    inputs += '<div class="field"><label for="rel-cf-' + k + '">Symbol at position ' + (pos + 1) + '</label><input id="rel-cf-' + k + '" autocomplete="off" maxlength="4"></div>';
  });
  openModal('Confirm transcription',
    '<div class="sub" style="margin-bottom:8px">Enter the symbols from your paper copy. Errors are caught now, not at disaster time.</div>' + inputs,
    '<button onclick="relShowCeremonyAgain()">Back to phrase</button>' +
    '<button class="primary" onclick="relCheckConfirm()">Confirm</button>');
}

function relShowCeremonyAgain() {
  if (!REL_PHRASE) return closeModal(true);
  const fp = '(unchanged — same key)';
  relShowCeremony(REL_PHRASE, fp);
}

function relCheckConfirm() {
  if (!REL_PHRASE) return closeModal(true);
  for (let k = 0; k < REL_CONFIRM_POS.length; k++) {
    const v = (document.getElementById('rel-cf-' + k).value || '').trim();
    if (v !== REL_PHRASE[REL_CONFIRM_POS[k]]) {
      toast('Position ' + (REL_CONFIRM_POS[k] + 1) + ' does not match — check your copy and try again', true);
      return;
    }
  }
  relWipePhrase();
  closeModal(true);
  toast('Release root initialized and transcription confirmed');
  loadReleaseStatus();
}

async function releaseExportPhrase() {
  openModal('Re-print recovery phrase',
    '<div class="field"><label for="rel-exp-pass">Release-root passphrase</label><input id="rel-exp-pass" type="password" autocomplete="off"></div>',
    '<button onclick="closeModal()">Cancel</button><button class="primary" onclick="releaseExportPhraseGo()">Show phrase</button>');
}

async function releaseExportPhraseGo() {
  const pw = document.getElementById('rel-exp-pass').value;
  try {
    const r = await api('POST', '/api/release/export-phrase', { passphrase: pw });
    REL_PHRASE = r.phrase.slice();
    openModal('Recovery phrase',
      '<div class="sub" style="margin-bottom:8px">Print or verify against your paper copy, then close. This view is not stored.</div>' +
      relPhraseGridHtml(REL_PHRASE),
      '<button onclick="relPrintPhrase()">Print</button><button class="primary" onclick="relWipePhrase();closeModal(true)">Done</button>');
  } catch (e) {
    toast('Export failed: ' + (e.message || e), true);
  }
}

function releaseRecoverInfo() {
  openModal('About recovery',
    '<div class="sub">Recovery rebuilds the release root from the 24-symbol phrase and re-encrypts it under a fresh passphrase. ' +
    'Because a root already exists here, recovery is refused — it never overwrites. To rotate or rebuild deliberately, remove the blob by hand first.</div>',
    '<button class="primary" onclick="closeModal(true)">Close</button>');
}

function releaseRecoverOpen() {
  openModal('Recover release root from phrase',
    '<div class="field"><label for="rel-rec-phrase">Recovery phrase (24 symbols, any spacing)</label><textarea id="rel-rec-phrase" rows="3" autocomplete="off"></textarea></div>' +
    '<div class="field"><label for="rel-rec-pass">New passphrase for the blob</label><input id="rel-rec-pass" type="password" autocomplete="off"></div>',
    '<button onclick="closeModal()">Cancel</button><button class="primary" onclick="releaseRecoverGo()">Recover</button>');
}

async function releaseRecoverGo() {
  const phrase = document.getElementById('rel-rec-phrase').value;
  const pw = document.getElementById('rel-rec-pass').value;
  try {
    const r = await api('POST', '/api/release/recover', { phrase, passphrase: pw });
    closeModal(true);
    openModal('Recovery complete',
      '<div class="sub">Recovered root fingerprint:</div><code class="mono" style="word-break:break-all">' + esc(r.fingerprint) + '</code>' +
      '<div class="sub" style="margin-top:8px">' + esc(r.verify_hint || '') + '</div>',
      '<button class="primary" onclick="closeModal(true)">Done</button>');
    loadReleaseStatus();
  } catch (e) {
    toast('Recovery failed: ' + (e.message || e), true);
  }
}

async function releaseSign() {
  const manifest = document.getElementById('rel-sign-manifest').value.trim();
  const pw = document.getElementById('rel-sign-pass').value;
  const out = document.getElementById('rel-sign-out');
  if (!manifest) return toast('Manifest path required', true);
  out.textContent = 'Signing…';
  try {
    const r = await api('POST', '/api/release/sign', { passphrase: pw, manifest_path: manifest });
    document.getElementById('rel-sign-pass').value = '';
    out.innerHTML = 'Proof written: <code class="mono">' + esc(r.proof_path) + '</code>';
    toast('Manifest signed');
  } catch (e) {
    out.textContent = '';
    toast('Sign failed: ' + (e.message || e), true);
  }
}

async function releaseVerify() {
  const manifest = document.getElementById('rel-verify-manifest').value.trim();
  const files = document.getElementById('rel-verify-files').value.trim();
  const out = document.getElementById('rel-verify-out');
  if (!manifest) return toast('Manifest path required', true);
  out.textContent = 'Verifying…';
  try {
    const body = { manifest_path: manifest };
    if (files) body.files_dir = files;
    const r = await api('POST', '/api/release/verify', body);
    let html = '<div class="kv"><span>Verdict</span><b style="color:' + (r.ok ? 'var(--ok,#3fb96b)' : 'var(--err,#d05a5a)') + '">' + (r.ok ? 'VERIFIED' : 'DRIFT / MISSING ARTIFACTS') + '</b></div>' +
      '<div class="kv"><span>Project</span><b>' + esc(r.project) + ' ' + esc(r.version) + ' (' + esc(r.tag) + ')</b></div>' +
      '<div class="kv"><span>Legs</span><span class="sub">' + esc((r.legs || []).join(' + ')) + '</span></div>' +
      '<div class="kv"><span>Root fingerprint</span><code class="mono" style="word-break:break-all">' + esc(r.root_key_fingerprint) + '</code></div>';
    if (r.artifacts && r.artifacts.length) {
      html += '<div class="sub" style="margin-top:6px">' + r.artifacts.map(a => esc(a.name) + ': ' + esc(a.status)).join(' · ') + '</div>';
    }
    out.innerHTML = html;
  } catch (e) {
    out.innerHTML = '<b style="color:var(--err,#d05a5a)">DOES NOT VERIFY</b><div class="sub">' + esc(e.message || String(e)) + '</div>';
  }
}
