let activeTabId = null;
let activeOrigin = '';
let showAllMode = false;
let currentItems = [];

function askHost(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: 'origin_native', payload }, (resp) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, locked: true, error: chrome.runtime.lastError.message });
        return;
      }
      resolve(resp || { ok: false, error: 'No response' });
    });
  });
}

function setBanner(msg) {
  const el = document.getElementById('banner');
  if (!msg) {
    el.classList.add('hidden');
    el.textContent = '';
  } else {
    el.textContent = msg;
    el.classList.remove('hidden');
  }
}

function setFooter(msg) {
  document.getElementById('foot-msg').textContent = msg;
}

function injectCredentialsIntoPage(username, password) {
  const pwInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(
    (el) => !el.disabled && !el.readOnly
  );
  const allInputs = Array.from(document.querySelectorAll('input')).filter(
    (el) => !el.disabled && !el.readOnly && el.type !== 'hidden'
  );
  const setNativeVal = (el, val) => {
    const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
    if (proto && proto.set) proto.set.call(el, val);
    else el.value = val;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  let filledUser = false;
  if (username) {
    const userCandidates = allInputs.filter((el) => {
      const t = (el.type || 'text').toLowerCase();
      if (!['text', 'email', 'tel'].includes(t)) return false;
      const hint = `${el.name || ''} ${el.id || ''} ${el.autocomplete || ''}`.toLowerCase();
      return /user|email|login|account|identifier/.test(hint);
    });
    const fallbackUser = userCandidates[0] || (pwInputs[0]
      ? allInputs.slice(0, allInputs.indexOf(pwInputs[0])).reverse().find((el) => ['text', 'email'].includes((el.type || 'text').toLowerCase()))
      : null);
    if (fallbackUser) {
      setNativeVal(fallbackUser, username);
      filledUser = true;
    }
  }
  let filledPw = 0;
  for (const pwEl of pwInputs) {
    setNativeVal(pwEl, password);
    filledPw++;
  }
  return { filledUser, filledPw };
}

function renderList() {
  const q = (document.getElementById('search-in').value || '').trim().toLowerCase();
  const box = document.getElementById('items-box');
  box.textContent = '';
  const filtered = currentItems.filter((item) => {
    if ((item.kind || 'login') !== 'login') return false;
    if (!q) return true;
    return [item.name, item.username, item.url, item.folder]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
      .includes(q);
  });
  if (!filtered.length) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = showAllMode ? 'No matching logins found.' : 'No logins matched this site. Click "All" to search everything.';
    box.appendChild(empty);
    return;
  }

  for (const item of filtered) {
    const card = document.createElement('div');
    card.className = 'item';

    const top = document.createElement('div');
    top.className = 'item-top';
    const nameEl = document.createElement('div');
    nameEl.className = 'item-name';
    nameEl.textContent = item.name;
    top.appendChild(nameEl);
    if (item.totp_code) {
      const totpEl = document.createElement('span');
      totpEl.className = 'totp';
      totpEl.textContent = `${item.totp_code} (${item.totp_remaining_secs || 0}s)`;
      top.appendChild(totpEl);
    }

    const userEl = document.createElement('div');
    userEl.className = 'item-user';
    userEl.textContent = item.username || item.url || '—';

    const actions = document.createElement('div');
    actions.className = 'actions';

    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.className = 'primary';
    fillBtn.textContent = 'Autofill';
    fillBtn.addEventListener('click', () => handleAutofill(item));
    actions.appendChild(fillBtn);

    const copyPwBtn = document.createElement('button');
    copyPwBtn.type = 'button';
    copyPwBtn.textContent = 'Copy Pw';
    copyPwBtn.addEventListener('click', () => handleCopyCredential(item, 'password'));
    actions.appendChild(copyPwBtn);

    if (item.has_totp) {
      const copyTotpBtn = document.createElement('button');
      copyTotpBtn.type = 'button';
      copyTotpBtn.textContent = 'Copy 2FA';
      copyTotpBtn.addEventListener('click', () => handleCopyTotp(item));
      actions.appendChild(copyTotpBtn);
    }

    card.appendChild(top);
    card.appendChild(userEl);
    card.appendChild(actions);
    box.appendChild(card);
  }
}

async function handleAutofill(item) {
  if (!activeTabId) return;
  const resp = await askHost({
    action: 'fill_credential',
    id: item.id,
    origin: showAllMode ? null : activeOrigin
  });
  if (!resp.ok) {
    setBanner(resp.error || 'Unable to unlock or fill credential');
    return;
  }
  try {
    const [res] = await chrome.scripting.executeScript({
      target: { tabId: activeTabId },
      func: injectCredentialsIntoPage,
      args: [resp.username || '', resp.password || '']
    });
    const r = (res && res.result) || {};
    if (resp.totp_code) {
      await navigator.clipboard.writeText(resp.totp_code).catch(() => {});
      setFooter(`Filled ${item.name} & copied 2FA (${resp.totp_code})`);
    } else if (r.filledPw || r.filledUser) {
      setFooter(`Autofilled ${item.name}`);
    } else {
      setFooter('No login inputs found on active tab');
    }
  } catch (err) {
    setBanner('Page injection blocked on this tab: ' + String(err));
  }
}

async function handleCopyCredential(item) {
  const resp = await askHost({
    action: 'fill_credential',
    id: item.id,
    origin: showAllMode ? null : activeOrigin
  });
  if (!resp.ok) {
    setBanner(resp.error || 'Failed to read password');
    return;
  }
  await navigator.clipboard.writeText(resp.password || '');
  setFooter(`Copied password for ${item.name}`);
}

async function handleCopyTotp(item) {
  const resp = await askHost({ action: 'copy_totp', id: item.id });
  if (!resp.ok) {
    setBanner(resp.error || 'Failed to copy TOTP');
    return;
  }
  if (resp.value) {
    await navigator.clipboard.writeText(resp.value);
  }
  setFooter(`Copied 2FA code for ${item.name}`);
}

async function loadData() {
  const dot = document.getElementById('status-dot');
  const ping = await askHost({ action: 'ping' });
  if (!ping.ok || !ping.unlocked || !ping.human_controls_enabled) {
    dot.className = 'dot bad';
    setBanner(ping.error || 'Origin Shield is locked. Run `origin shield` and unlock your vault.');
    currentItems = [];
    renderList();
    return;
  }
  dot.className = 'dot ok';
  setBanner('');
  const data = showAllMode
    ? await askHost({ action: 'list_items' })
    : await askHost({ action: 'match_origin', origin: activeOrigin });
  if (!data.ok) {
    setBanner(data.error || 'Failed to query vault');
    return;
  }
  currentItems = showAllMode ? (data.entries || []) : (data.matches || []);
  renderList();
}

document.addEventListener('DOMContentLoaded', async () => {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const tab = tabs && tabs[0];
  if (tab) {
    activeTabId = tab.id;
    try {
      const u = new URL(tab.url || '');
      activeOrigin = u.origin;
      document.getElementById('tab-host').textContent = u.hostname || 'local';
    } catch {
      activeOrigin = '';
    }
  }
  document.getElementById('search-in').addEventListener('input', renderList);
  document.getElementById('show-all-btn').addEventListener('click', () => {
    showAllMode = !showAllMode;
    document.getElementById('show-all-btn').textContent = showAllMode ? 'Matched' : 'All';
    loadData();
  });
  await loadData();
});
