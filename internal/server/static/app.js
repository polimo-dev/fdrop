// fdrop page. Vanilla DOM, one fetch API, no dependencies.
//
// Three screens live in one document: first-run setup, sign in, and the
// application. /api/session decides which one is shown.
'use strict';

const $ = (id) => document.getElementById(id);

const el = {
  gate: $('gate'),
  gateTitle: $('gateTitle'),
  gateHint: $('gateHint'),
  gateForm: $('gateForm'),
  gateSubmit: $('gateSubmit'),
  gateAlert: $('gateAlert'),
  username: $('username'),
  password: $('password'),
  confirmField: $('confirmField'),
  confirmPassword: $('confirmPassword'),

  app: $('app'),
  dropzone: $('dropzone'),
  dropLabel: $('dropzoneLabel'),
  dropHint: $('dropzoneHint'),
  fileInput: $('fileInput'),
  downloads: $('downloads'),
  expiry: $('expiry'),
  uploadBtn: $('uploadBtn'),
  progress: $('progress'),
  progressFill: $('progressFill'),
  progressText: $('progressText'),
  alert: $('alert'),
  result: $('result'),
  resultOrigin: $('resultOrigin'),
  resultId: $('resultId'),
  resultMeta: $('resultMeta'),
  copyBtn: $('copyBtn'),
  resultClose: $('resultClose'),
  refreshBtn: $('refreshBtn'),
  linkList: $('linkList'),
  linksEmpty: $('linksEmpty'),
  usage: $('usage'),
  template: $('linkTemplate'),

  account: $('account'),
  accountUser: $('accountUser'),
  togglePassword: $('togglePassword'),
  logoutBtn: $('logoutBtn'),
  passwordForm: $('passwordForm'),
  currentPassword: $('currentPassword'),
  newPassword: $('newPassword'),
  newPasswordConfirm: $('newPasswordConfirm'),
  passwordSubmit: $('passwordSubmit'),
  accountAlert: $('accountAlert'),
  accountNotice: $('accountNotice'),
};

const DROP_LABEL = 'Choose a file or drop it here';
const DROP_HINT = 'one file at a time';

let selectedFile = null;
let limits = null;
let lastURL = '';
let uploading = false;
let mode = 'login';     // 'setup' | 'login'

// ---------- helpers ----------

function formatBytes(n) {
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (v >= 10 ? v.toFixed(0) : v.toFixed(1)) + ' ' + units[i];
}

function plural(n, word) {
  return n + ' ' + word + (n === 1 ? '' : 's');
}

// Remaining time, rounded down: "expiring soon" is the honest answer under a
// minute, since the link may well be gone before the reader finishes typing it.
function formatRemaining(unixSeconds) {
  const secs = unixSeconds - Math.floor(Date.now() / 1000);
  if (secs <= 0) return 'expired';
  if (secs < 60) return 'expiring soon';
  const mins = Math.floor(secs / 60);
  if (mins < 60) return plural(mins, 'min') + ' left';
  const hours = Math.floor(mins / 60);
  if (hours < 24) return plural(hours, 'hour') + ' left';
  return plural(Math.floor(hours / 24), 'day') + ' left';
}

function show(node, message) {
  node.textContent = message;
  node.hidden = false;
}

function hide(node) {
  node.hidden = true;
  node.textContent = '';
}

const showAlert = (m) => show(el.alert, m);
const clearAlert = () => hide(el.alert);

// The CSRF cookie is readable on purpose: echoing it back in a header is the
// half a cross-origin attacker cannot reproduce.
function csrfToken() {
  const match = document.cookie.match(/(?:^|;\s*)fdrop_csrf=([^;]*)/);
  return match ? decodeURIComponent(match[1]) : '';
}

async function api(path, options) {
  const opts = Object.assign({ headers: {} }, options || {});
  opts.headers = Object.assign({ Accept: 'application/json' }, opts.headers);
  if (opts.method && opts.method !== 'GET') {
    opts.headers['X-CSRF-Token'] = csrfToken();
  }
  const res = await fetch(path, opts);
  let data = null;
  if (res.status !== 204) {
    try { data = await res.json(); } catch (err) { data = null; }
  }
  return { res, data };
}

function errorFrom(res, data, fallback) {
  if (data && data.error) return data.error;
  return fallback + ' (HTTP ' + res.status + ')';
}

// ---------- screens ----------

function showGate(which) {
  mode = which;
  const setup = which === 'setup';

  el.gateTitle.textContent = setup ? 'Create your account' : 'Sign in';
  el.gateHint.textContent = setup
    ? 'This instance has no administrator yet. Pick the credentials you will use from now on.'
    : '';
  el.gateHint.hidden = !setup;
  el.gateSubmit.textContent = setup ? 'Create account' : 'Sign in';
  el.confirmField.hidden = !setup;
  el.confirmPassword.required = setup;
  el.password.setAttribute('autocomplete', setup ? 'new-password' : 'current-password');

  hide(el.gateAlert);
  el.gate.hidden = false;
  el.app.hidden = true;
  el.username.focus();
}

function showApp(session) {
  el.gate.hidden = true;
  el.app.hidden = false;

  const authed = session.state === 'ok';
  el.account.hidden = !authed;
  if (authed) {
    el.accountUser.textContent = 'signed in as ' + session.username;
  }
  refresh();
}

async function boot() {
  const { res, data } = await api('/api/session');
  if (!res.ok || !data) {
    showGate('login');
    show(el.gateAlert, 'Could not reach the server.');
    return;
  }
  if (data.state === 'setup') { showGate('setup'); return; }
  if (data.state === 'login') { showGate('login'); return; }
  showApp(data);
}

// ---------- gate form ----------

el.gateForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  hide(el.gateAlert);

  const username = el.username.value.trim();
  const password = el.password.value;

  if (mode === 'setup' && password !== el.confirmPassword.value) {
    show(el.gateAlert, 'The two passwords do not match.');
    return;
  }

  el.gateSubmit.disabled = true;
  const original = el.gateSubmit.textContent;
  el.gateSubmit.textContent = mode === 'setup' ? 'Creating…' : 'Signing in…';

  try {
    const { res, data } = await api(mode === 'setup' ? '/api/setup' : '/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: username, password: password }),
    });
    if (!res.ok) {
      show(el.gateAlert, errorFrom(res, data, 'Could not sign in.'));
      return;
    }
    el.password.value = '';
    el.confirmPassword.value = '';
    showApp(data);
  } catch (err) {
    show(el.gateAlert, 'Could not reach the server.');
  } finally {
    el.gateSubmit.disabled = false;
    el.gateSubmit.textContent = original;
  }
});

// ---------- account ----------

el.togglePassword.addEventListener('click', () => {
  const open = !el.passwordForm.hidden;
  el.passwordForm.hidden = open;
  el.togglePassword.textContent = open ? 'Change password' : 'Cancel';
  hide(el.accountAlert);
  hide(el.accountNotice);
  if (!open) el.currentPassword.focus();
});

el.passwordForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  hide(el.accountAlert);
  hide(el.accountNotice);

  if (el.newPassword.value !== el.newPasswordConfirm.value) {
    show(el.accountAlert, 'The two new passwords do not match.');
    return;
  }

  el.passwordSubmit.disabled = true;
  try {
    const { res, data } = await api('/api/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        current_password: el.currentPassword.value,
        new_password: el.newPassword.value,
      }),
    });
    if (!res.ok) {
      show(el.accountAlert, errorFrom(res, data, 'Could not change the password.'));
      return;
    }
    el.passwordForm.reset();
    el.passwordForm.hidden = true;
    el.togglePassword.textContent = 'Change password';
    show(el.accountNotice, 'Password changed. Other browsers have been signed out.');
  } catch (err) {
    show(el.accountAlert, 'Could not reach the server.');
  } finally {
    el.passwordSubmit.disabled = false;
  }
});

el.logoutBtn.addEventListener('click', async () => {
  try {
    await api('/api/logout', { method: 'POST' });
  } catch (err) {
    /* signing out locally regardless */
  }
  el.linkList.replaceChildren();
  el.result.hidden = true;
  el.passwordForm.hidden = true;
  el.togglePassword.textContent = 'Change password';
  boot();
});

// ---------- file selection ----------

function selectFile(file) {
  clearAlert();
  if (!file) return;
  if (limits && file.size > limits.max_file_bytes) {
    resetSelection();
    showAlert('That file is too large. The limit is ' + formatBytes(limits.max_file_bytes) + '.');
    return;
  }
  selectedFile = file;
  el.dropzone.classList.add('has-file');
  el.dropLabel.textContent = file.name;
  el.dropHint.textContent = formatBytes(file.size);
  el.uploadBtn.disabled = false;
}

function resetSelection() {
  selectedFile = null;
  el.fileInput.value = '';
  el.dropzone.classList.remove('has-file');
  el.dropLabel.textContent = DROP_LABEL;
  el.dropHint.textContent = DROP_HINT;
  el.uploadBtn.disabled = true;
}

el.fileInput.addEventListener('change', () => selectFile(el.fileInput.files[0]));

['dragenter', 'dragover'].forEach((type) => {
  el.dropzone.addEventListener(type, (e) => {
    e.preventDefault();
    el.dropzone.classList.add('is-dragging');
  });
});
['dragleave', 'drop'].forEach((type) => {
  el.dropzone.addEventListener(type, (e) => {
    e.preventDefault();
    el.dropzone.classList.remove('is-dragging');
  });
});
el.dropzone.addEventListener('drop', (e) => {
  const files = e.dataTransfer && e.dataTransfer.files;
  if (files && files.length) {
    el.fileInput.files = files;
    selectFile(files[0]);
  }
});

// ---------- upload ----------

function setUploading(active) {
  uploading = active;
  el.uploadBtn.disabled = active || !selectedFile;
  el.uploadBtn.textContent = active ? 'Uploading…' : 'Upload';
  el.progress.hidden = !active;
  if (!active) {
    el.progressFill.style.width = '0%';
    el.progressText.textContent = '0%';
  }
}

// XHR rather than fetch: it is the only way to get upload progress, and a large
// file over a phone connection needs one.
function upload() {
  if (uploading || !selectedFile) return;
  clearAlert();
  setUploading(true);

  const body = new FormData();
  body.append('downloads', el.downloads.value);
  body.append('expiry', el.expiry.value);
  body.append('file', selectedFile, selectedFile.name);

  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/api/upload');
  xhr.responseType = 'json';
  xhr.setRequestHeader('X-CSRF-Token', csrfToken());

  xhr.upload.addEventListener('progress', (e) => {
    if (!e.lengthComputable) return;
    const pct = Math.round((e.loaded / e.total) * 100);
    el.progressFill.style.width = pct + '%';
    el.progressText.textContent = pct + '%';
  });

  xhr.addEventListener('load', () => {
    setUploading(false);
    const data = xhr.response;
    if (xhr.status === 201 && data) {
      showResult(data);
      resetSelection();
      refresh();
      return;
    }
    if (xhr.status === 401) {
      // The session expired mid-session; fall back to the sign-in screen.
      boot();
      return;
    }
    showAlert((data && data.error) || ('Upload failed (HTTP ' + xhr.status + ').'));
  });

  xhr.addEventListener('error', () => {
    setUploading(false);
    showAlert('Could not reach the server.');
  });

  xhr.addEventListener('abort', () => {
    setUploading(false);
    showAlert('Upload cancelled.');
  });

  xhr.send(body);
}

el.uploadBtn.addEventListener('click', upload);

// ---------- result ----------

function showResult(file) {
  lastURL = file.url;
  // Split the link so the part that gets typed by hand is the loud part.
  const cut = file.url.lastIndexOf('/') + 1;
  el.resultOrigin.textContent = file.url.slice(0, cut);
  el.resultId.textContent = file.url.slice(cut);
  el.resultMeta.textContent = [
    file.filename,
    formatBytes(file.size),
    plural(file.max_downloads, 'download'),
    formatRemaining(file.expires_at),
  ].join(' · ');
  el.result.hidden = false;
  el.copyBtn.textContent = 'Copy address';
  el.result.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function copyText(text, button, label) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      // Plain-HTTP fallback: the async clipboard API is secure-context only.
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    button.textContent = 'Copied';
  } catch (err) {
    button.textContent = 'Copy failed';
  }
  setTimeout(() => { button.textContent = label; }, 1500);
}

el.copyBtn.addEventListener('click', () => copyText(lastURL, el.copyBtn, 'Copy address'));

el.resultClose.addEventListener('click', () => {
  el.result.hidden = true;
});

// ---------- link list ----------

function renderLinks(data) {
  el.linkList.replaceChildren();
  const files = data.files || [];

  files.forEach((file) => {
    const node = el.template.content.firstElementChild.cloneNode(true);
    const pick = (role) => node.querySelector('[data-role="' + role + '"]');

    const link = pick('id');
    link.textContent = file.id;
    link.href = file.url;

    // textContent throughout: filenames are user input and never become markup.
    pick('name').textContent = file.filename;
    pick('size').textContent = formatBytes(file.size);
    pick('downloads').textContent =
      (file.max_downloads - file.downloads) + ' of ' + file.max_downloads + ' left';
    pick('expires').textContent = formatRemaining(file.expires_at);

    const copyBtn = pick('copy');
    copyBtn.addEventListener('click', () => copyText(file.url, copyBtn, 'Copy'));

    const delBtn = pick('delete');
    delBtn.addEventListener('click', () => remove(file, delBtn));

    el.linkList.appendChild(node);
  });

  el.linksEmpty.hidden = files.length > 0;
  el.usage.textContent = formatBytes(data.used_bytes) + ' / ' + formatBytes(data.total_bytes);
}

async function remove(file, button) {
  if (!window.confirm('Delete the link for ' + file.filename + '?')) return;
  button.disabled = true;
  try {
    const { res } = await api('/api/files/' + encodeURIComponent(file.id), { method: 'DELETE' });
    if (res.status === 401) { boot(); return; }
    if (!res.ok && res.status !== 404) throw new Error('HTTP ' + res.status);
    if (lastURL === file.url) el.result.hidden = true;
  } catch (err) {
    showAlert('Could not delete that link.');
    button.disabled = false;
    return;
  }
  refresh();
}

async function refresh() {
  try {
    const { res, data } = await api('/api/files');
    if (res.status === 401) { boot(); return; }
    if (!res.ok || !data) throw new Error('HTTP ' + res.status);
    limits = data.limits;
    applyLimits();
    renderLinks(data);
  } catch (err) {
    showAlert('Could not load the list.');
  }
}

// Nothing polls. The list only changes when this page uploads or deletes
// something — both of which refresh already — so the one thing that drifts is
// the countdown, and that is what this button is for.
el.refreshBtn.addEventListener('click', async () => {
  el.refreshBtn.disabled = true;
  el.refreshBtn.classList.add('is-busy');
  try {
    await refresh();
  } finally {
    el.refreshBtn.disabled = false;
    el.refreshBtn.classList.remove('is-busy');
  }
});

// Defaults come from the server so the page always agrees with the config the
// container was actually started with.
function applyLimits() {
  if (!limits) return;
  if (!el.downloads.dataset.initialized) {
    const d = String(limits.default_downloads);
    if (Array.from(el.downloads.options).some((o) => o.value === d)) el.downloads.value = d;
    el.downloads.dataset.initialized = '1';
  }
  if (!el.expiry.dataset.initialized) {
    const e = limits.default_expiry;
    if (Array.from(el.expiry.options).some((o) => o.value === e)) el.expiry.value = e;
    el.expiry.dataset.initialized = '1';
  }
}

boot();
