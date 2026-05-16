/**
 * app.js — Frontend Application Logic
 * Communicates with the Node.js/Express backend API.
 * All user input is sanitized before rendering (XSS protection).
 */

/* ═══════════════════════════════════════════
   CONSTANTS
═══════════════════════════════════════════ */
const API_BASE = 'http://localhost:5000/api';

/* ═══════════════════════════════════════════
   SECURITY UTILITIES
═══════════════════════════════════════════ */

/**
 * Escape HTML entities to prevent XSS when rendering user data.
 * Always use this before inserting any user-supplied string into the DOM.
 */
function escapeHtml(str) {
  if (typeof str !== 'string') return '';
  const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#x27;', '/': '&#x2F;' };
  return str.replace(/[&<>"'/]/g, ch => map[ch]);
}

/**
 * Validate email format on the client side (double-checked on server).
 */
function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

/**
 * Validate username: 3–32 chars, letters/numbers/underscores only.
 */
function isValidUsername(username) {
  return /^[a-zA-Z0-9_]{3,32}$/.test(username);
}

/* ═══════════════════════════════════════════
   API LAYER
   Centralised fetch wrapper — all HTTP calls go through here.
═══════════════════════════════════════════ */
const api = {
  /**
   * POST /api/auth/register
   * @param {{ username: string, email: string, password: string }} data
   */
  async register(data) {
    return api._request('POST', '/auth/register', data);
  },

  /**
   * POST /api/auth/login
   * @param {{ identifier: string, password: string }} data
   */
  async login(data) {
    return api._request('POST', '/auth/login', data);
  },

  /**
   * POST /api/auth/logout
   */
  async logout() {
    return api._request('POST', '/auth/logout');
  },

  /**
   * GET /api/auth/me  — verify session & get current user
   */
  async me() {
    return api._request('GET', '/auth/me');
  },

  /**
   * GET /api/activity — fetch recent activity log
   */
  async getActivity() {
    return api._request('GET', '/activity');
  },

  /* ── Internal fetch wrapper ── */
  async _request(method, path, body = null) {
    const options = {
      method,
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',   // send session cookie
    };
    if (body) options.body = JSON.stringify(body);

    const res = await fetch(`${API_BASE}${path}`, options);
    const json = await res.json();
    return { ok: res.ok, status: res.status, data: json };
  },
};

/* ═══════════════════════════════════════════
   SESSION STATE
   Lightweight in-memory state — no localStorage for sensitive data.
═══════════════════════════════════════════ */
const state = {
  user: null,        // { username, email }
  loginTime: null,   // Date.now() at login
  timerInterval: null,

  setUser(user) {
    this.user = user;
    this.loginTime = Date.now();
  },
  clearUser() {
    this.user = null;
    this.loginTime = null;
    if (this.timerInterval) { clearInterval(this.timerInterval); this.timerInterval = null; }
  },
};

/* ═══════════════════════════════════════════
   UI HELPERS
═══════════════════════════════════════════ */

/** Show or hide a message box */
function showMsg(id, text, type = 'error') {
  const el = document.getElementById(id);
  if (!el) return;
  el.className = `msg ${type} show`;
  el.textContent = text;     // textContent — XSS-safe, never innerHTML
  if (type === 'success') setTimeout(() => hideMsg(id), 3500);
}

function hideMsg(id) {
  const el = document.getElementById(id);
  if (el) el.className = 'msg';
}

/** Set a button into loading / normal state */
function setLoading(btnId, loading, label = '') {
  const btn = document.getElementById(btnId);
  if (!btn) return;
  btn.disabled = loading;
  btn.classList.toggle('loading', loading);
  if (!loading && label) btn.textContent = label;
}

/* ═══════════════════════════════════════════
   PASSWORD STRENGTH METER
═══════════════════════════════════════════ */
function checkStrength(password) {
  const fill  = document.getElementById('strength-fill');
  const label = document.getElementById('strength-label');
  const bar   = document.querySelector('.strength-bar');
  if (!fill || !label) return;

  if (!password) {
    fill.style.width = '0%';
    label.textContent = '—';
    label.style.color = '';
    bar?.setAttribute('aria-valuenow', '0');
    return;
  }

  let score = 0;
  if (password.length >= 8)          score++;
  if (password.length >= 12)         score++;
  if (/[A-Z]/.test(password))        score++;
  if (/[0-9]/.test(password))        score++;
  if (/[^A-Za-z0-9]/.test(password)) score++;

  const levels = [
    { pct: 20,  color: '#ff4d6d', text: 'Very weak' },
    { pct: 40,  color: '#ff8c42', text: 'Weak' },
    { pct: 60,  color: '#ffd166', text: 'Fair' },
    { pct: 80,  color: '#6bc3ff', text: 'Strong' },
    { pct: 100, color: '#43e97b', text: 'Very strong' },
  ];

  const lvl = levels[Math.min(score - 1, 4)] ?? levels[0];
  fill.style.width      = lvl.pct + '%';
  fill.style.background = lvl.color;
  label.textContent     = lvl.text;
  label.style.color     = lvl.color;
  bar?.setAttribute('aria-valuenow', String(lvl.pct));
}

/* ═══════════════════════════════════════════
   REGISTER
═══════════════════════════════════════════ */
async function register() {
  hideMsg('reg-error');
  hideMsg('reg-success');

  const username = document.getElementById('reg-username').value.trim();
  const email    = document.getElementById('reg-email').value.trim();
  const password = document.getElementById('reg-password').value;

  // Client-side validation (server validates too — defence in depth)
  if (!username || !email || !password) {
    return showMsg('reg-error', '⚠ All fields are required.');
  }
  if (!isValidUsername(username)) {
    return showMsg('reg-error', '⚠ Username: 3–32 chars, letters/numbers/underscore only.');
  }
  if (!isValidEmail(email)) {
    return showMsg('reg-error', '⚠ Please enter a valid email address.');
  }
  if (password.length < 8) {
    return showMsg('reg-error', '⚠ Password must be at least 8 characters.');
  }

  setLoading('btn-register', true);

  try {
    const { ok, data } = await api.register({ username, email, password });

    if (!ok) {
      showMsg('reg-error', `⚠ ${data.message || 'Registration failed.'}`);
      return;
    }

    // Clear form
    document.getElementById('reg-username').value = '';
    document.getElementById('reg-email').value    = '';
    document.getElementById('reg-password').value = '';
    checkStrength('');

    showMsg('reg-success', '✓ Account created! Redirecting to login…', 'success');
    setTimeout(() => showPage('login'), 2000);

  } catch (err) {
    showMsg('reg-error', '⚠ Could not reach the server. Is it running?');
    console.error('Register error:', err);
  } finally {
    setLoading('btn-register', false, 'Create Account');
  }
}

/* ═══════════════════════════════════════════
   LOGIN
═══════════════════════════════════════════ */
async function loginUser() {
  hideMsg('login-error');

  const identifier = document.getElementById('login-identifier').value.trim();
  const password   = document.getElementById('login-password').value;

  if (!identifier || !password) {
    return showMsg('login-error', '⚠ Please fill in all fields.');
  }

  setLoading('btn-login', true);

  try {
    const { ok, data } = await api.login({ identifier, password });

    if (!ok) {
      showMsg('login-error', `⚠ ${data.message || 'Invalid credentials.'}`);
      return;
    }

    // Store user in memory state
    state.setUser(data.user);

    // Clear inputs
    document.getElementById('login-identifier').value = '';
    document.getElementById('login-password').value   = '';

    showPage('home');

  } catch (err) {
    showMsg('login-error', '⚠ Could not reach the server. Is it running?');
    console.error('Login error:', err);
  } finally {
    setLoading('btn-login', false, 'Sign In');
  }
}

/* ═══════════════════════════════════════════
   LOGOUT
═══════════════════════════════════════════ */
async function logout() {
  try {
    await api.logout();
  } catch (e) {
    console.warn('Logout request failed (session may already be gone)');
  }
  state.clearUser();
  showPage('login');
}

/* ═══════════════════════════════════════════
   HOME — RENDER
═══════════════════════════════════════════ */
async function renderHome() {
  const user = state.user;
  if (!user) return;

  // Render username — escapeHtml prevents XSS
  document.getElementById('home-username').textContent = escapeHtml(user.username);
  document.getElementById('home-email').textContent    = escapeHtml(user.email);

  // Session timer
  if (state.timerInterval) clearInterval(state.timerInterval);
  state.timerInterval = setInterval(() => {
    const secs  = Math.floor((Date.now() - state.loginTime) / 1000);
    const mins  = Math.floor(secs / 60);
    const s     = secs % 60;
    const el    = document.getElementById('session-time');
    if (el) el.textContent = mins > 0 ? `${mins}m ${s}s` : `${s}s`;
  }, 1000);

  // Activity log
  await renderActivity();
}

async function renderActivity() {
  const list = document.getElementById('activity-list');
  if (!list) return;

  try {
    const { ok, data } = await api.getActivity();
    const activities   = ok ? data.activities : [];

    list.innerHTML = '';

    if (!activities.length) {
      const li = document.createElement('li');
      li.className = 'activity-item';
      li.innerHTML = '<span class="activity-text">No activity yet.</span>';
      list.appendChild(li);
      return;
    }

    const colors = ['green', 'purple', 'pink'];

    activities.forEach((act, i) => {
      const li   = document.createElement('li');
      li.className = 'activity-item';

      const dot  = document.createElement('div');
      dot.className = `activity-dot ${colors[i % colors.length]}`;

      const text = document.createElement('span');
      text.className   = 'activity-text';
      text.textContent = escapeHtml(act.message);   // XSS-safe

      const time = document.createElement('span');
      time.className   = 'activity-time';
      time.textContent = new Date(act.createdAt).toLocaleTimeString();

      li.appendChild(dot);
      li.appendChild(text);
      li.appendChild(time);
      list.appendChild(li);
    });

  } catch (err) {
    console.error('Activity fetch error:', err);
  }
}

/* ═══════════════════════════════════════════
   PAGE ROUTER
═══════════════════════════════════════════ */
function showPage(name) {
  const isLoggedIn = !!state.user;

  // Guards
  if (name === 'home' && !isLoggedIn) name = 'login';
  if ((name === 'login' || name === 'register') && isLoggedIn) name = 'home';

  // Hide all pages
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-link').forEach(l => l.classList.remove('active'));

  // Show target
  const pageEl = document.getElementById(`page-${name}`);
  if (pageEl) pageEl.classList.add('active');

  // Update nav visibility
  const navLogin    = document.getElementById('nav-login');
  const navRegister = document.getElementById('nav-register');
  const navHome     = document.getElementById('nav-home');
  const navLogout   = document.getElementById('nav-logout');

  if (isLoggedIn) {
    navLogin.hidden    = true;
    navRegister.hidden = true;
    navHome.hidden     = false;
    navLogout.hidden   = false;
    if (name === 'home') navHome.classList.add('active');
    renderHome();
  } else {
    navLogin.hidden    = false;
    navRegister.hidden = false;
    navHome.hidden     = true;
    navLogout.hidden   = true;
    if (name === 'login')    navLogin.classList.add('active');
    if (name === 'register') navRegister.classList.add('active');
  }
}

/* ═══════════════════════════════════════════
   EVENT WIRING
═══════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', async () => {

  /* ── Nav buttons ── */
  document.getElementById('nav-login')?.addEventListener('click', () => showPage('login'));
  document.getElementById('nav-register')?.addEventListener('click', () => showPage('register'));
  document.getElementById('nav-home')?.addEventListener('click', () => showPage('home'));
  document.getElementById('nav-logout')?.addEventListener('click', logout);

  /* ── Switch-page links inside cards ── */
  document.querySelectorAll('[data-page]').forEach(btn => {
    btn.addEventListener('click', () => showPage(btn.dataset.page));
  });

  /* ── Form submit buttons ── */
  document.getElementById('btn-register')?.addEventListener('click', register);
  document.getElementById('btn-login')?.addEventListener('click', loginUser);

  /* ── Password strength meter ── */
  document.getElementById('reg-password')?.addEventListener('input', e => {
    checkStrength(e.target.value);
  });

  /* ── Enter key support ── */
  document.addEventListener('keydown', e => {
    if (e.key !== 'Enter') return;
    if (document.getElementById('page-register').classList.contains('active')) register();
    if (document.getElementById('page-login').classList.contains('active'))   loginUser();
  });

  /* ── Check existing session on load ── */
  try {
    const { ok, data } = await api.me();
    if (ok && data.user) {
      state.setUser(data.user);
      showPage('home');
      return;
    }
  } catch (_) { /* server not reachable or no session */ }

  showPage('login');
});
