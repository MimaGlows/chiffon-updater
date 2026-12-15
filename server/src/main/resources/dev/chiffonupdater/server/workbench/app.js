import { apiRequest, clearCsrfToken, setUnauthorizedHandler, showToast } from './api.js';
import { openSetupWizard } from './wizard.js';
import { renderContentPage } from './page-content.js';
import { renderOptionalPage } from './page-optional.js';
import { renderConfigsPage } from './page-configs.js';
import { renderBrandingPage } from './page-branding.js';
import { renderLauncherPage } from './page-launcher.js';
import { renderPublishPage } from './page-publish.js';

const PAGE_TITLES = {
  content: '整合包内容',
  optional: '可选下载内容',
  configs: '配置与特殊文件',
  branding: '外观、条款与动态背景',
  launcher: '服务器首页与状态（L0 / L2）',
  publish: '发布与引导包'
};

let activePageCleanup = null;

function runActivePageCleanup() {
  if (typeof activePageCleanup === 'function') {
    try {
      activePageCleanup();
    } catch (_) {}
    activePageCleanup = null;
  }
}

const ctx = {
  activePage: 'content',
  setup: null,
  adminStatus: null,
  packMeta: null,
  listeners: new Set(),
  setPageCleanup(fn) {
    activePageCleanup = typeof fn === 'function' ? fn : null;
  },
  on(fn) {
    this.listeners.add(fn);
  },
  emit(eventName, detail) {
    for (const fn of this.listeners) {
      try {
        fn(eventName, detail);
      } catch (_) {}
    }
  },
  async refreshSetupAndHeader() {
    const [setup, status] = await Promise.all([
      apiRequest('/api/workbench/setup', { method: 'GET' }),
      apiRequest('/api/admin/status', { method: 'GET' })
    ]);
    this.setup = setup;
    this.adminStatus = status;
    this.onSetupChanged();
    return { setup, status };
  },
  onSetupChanged() {
    updateTopbarAndSidebar();
    this.emit('setupChanged', this.setup);
  },
  openWizard() {
    openSetupWizard(this);
  },
  navigateTo(pageId) {
    switchPage(pageId);
  }
};

function updateTopbarAndSidebar() {
  const s = ctx.setup || {};
  const modeBadge = document.getElementById('mode-badge');
  if (modeBadge) {
    if (s.mode === 'production') {
      modeBadge.textContent = '专业生产模式';
      modeBadge.className = 'badge badge-amber';
    } else {
      modeBadge.textContent = '单机穿透模式';
      modeBadge.className = 'badge badge-blue';
    }
  }

  const keyBadge = document.getElementById('key-state-badge');
  if (keyBadge) {
    if (s.mode === 'standalone') {
      keyBadge.classList.remove('hidden');
      if (s.key_a_unlocked) {
        keyBadge.textContent = '发版保护：已解锁';
        keyBadge.className = 'badge badge-green';
      } else if (s.key_a_store_exists) {
        keyBadge.textContent = '发版保护：待解锁';
        keyBadge.className = 'badge badge-amber';
      } else {
        keyBadge.textContent = '发版保护：未设置';
        keyBadge.className = 'badge badge-neutral';
      }
    } else {
      keyBadge.classList.remove('hidden');
      keyBadge.textContent = 'Key A 离线签名保护';
      keyBadge.className = 'badge badge-green';
    }
  }

  const metaEl = document.getElementById('sidebar-pack-meta');
  if (metaEl) {
    const packName = ctx.packMeta && ctx.packMeta.name ? ctx.packMeta.name : 'Chiffon Updater';
    const ver = (ctx.packMeta && ctx.packMeta.version) || s.current_published_version || 'v0.3.0';
    metaEl.textContent = packName + ' · ' + ver;
  }
}

function showLoginOverlay(show, errorMessage = '') {
  const overlay = document.getElementById('login-overlay');
  const shell = document.getElementById('app-shell');
  const errEl = document.getElementById('login-error');
  overlay.classList.toggle('hidden', !show);
  shell.classList.toggle('hidden', show);
  if (errorMessage) {
    errEl.textContent = errorMessage;
    errEl.classList.remove('hidden');
  } else {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }
  if (show) {
    const input = document.getElementById('login-token');
    if (input) input.focus();
  }
}

async function loadActivePage() {
  runActivePageCleanup();
  const page = ctx.activePage;
  const container = document.getElementById('page-' + page);
  if (!container) return;
  try {
    if (page === 'content') {
      await renderContentPage(container, ctx);
    } else if (page === 'optional') {
      await renderOptionalPage(container, ctx);
    } else if (page === 'configs') {
      await renderConfigsPage(container, ctx);
    } else if (page === 'branding') {
      await renderBrandingPage(container, ctx);
    } else if (page === 'launcher') {
      await renderLauncherPage(container, ctx);
    } else if (page === 'publish') {
      await renderPublishPage(container, ctx);
    }
  } catch (e) {
    if (e.status !== 401) {
      showToast(e.message || '加载页面失败', 'err');
    }
  }
}

function switchPage(pageId) {
  if (!PAGE_TITLES[pageId]) return;
  ctx.activePage = pageId;
  document.getElementById('topbar-page-title').textContent = PAGE_TITLES[pageId];
  document.querySelectorAll('#sidebar-nav .nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.page === pageId);
  });
  Object.keys(PAGE_TITLES).forEach((pid) => {
    const sec = document.getElementById('page-' + pid);
    if (sec) sec.classList.toggle('hidden', pid !== pageId);
  });
  loadActivePage();
}

async function enterWorkbench(autoPromptWizard) {
  showLoginOverlay(false);
  const { setup } = await ctx.refreshSetupAndHeader();
  try {
    const br = await apiRequest('/api/workbench/branding', { method: 'GET' });
    ctx.packMeta = br.pack || null;
    updateTopbarAndSidebar();
  } catch (_) {}

  await loadActivePage();

  if (autoPromptWizard && setup && setup.mode === 'standalone'
      && (!setup.key_a_store_exists || !setup.public_base_url)) {
    openSetupWizard(ctx);
  }
}

function bindGlobalEvents() {
  setUnauthorizedHandler(() => {
    clearCsrfToken();
    showLoginOverlay(true, '登录会话已过期或未登录，请粘贴管理口令重新登录。');
  });

  document.querySelectorAll('#sidebar-nav .nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchPage(btn.dataset.page));
  });

  document.getElementById('btn-open-wizard').addEventListener('click', () => {
    openSetupWizard(ctx);
  });

  document.getElementById('btn-logout').addEventListener('click', async () => {
    runActivePageCleanup();
    try {
      await apiRequest('/api/admin/logout', { method: 'POST', json: {}, suppressAuthEvent: true });
    } catch (_) {}
    clearCsrfToken();
    showLoginOverlay(true);
    showToast('已安全退出登录', 'ok');
  });

  document.getElementById('login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const input = document.getElementById('login-token');
    const errEl = document.getElementById('login-error');
    const btn = document.getElementById('btn-login-submit');
    const token = input.value.trim();
    errEl.classList.add('hidden');
    if (!token) {
      errEl.textContent = '请粘贴服务端启动窗口中显示的管理口令。';
      errEl.classList.remove('hidden');
      return;
    }
    try {
      btn.disabled = true;
      await apiRequest('/api/admin/login', {
        method: 'POST',
        json: { token },
        suppressAuthEvent: true
      });
      input.value = '';
      showToast('登录成功', 'ok');
      await enterWorkbench(true);
    } catch (e) {
      errEl.textContent = e.message || '口令不正确，请核对后重试。';
      errEl.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  // Keep branding header & cross-page views in sync
  ctx.on((eventName) => {
    if (eventName === 'brandingChanged') {
      updateTopbarAndSidebar();
    }
  });
}

async function bootstrap() {
  bindGlobalEvents();
  try {
    const sess = await apiRequest('/api/admin/session', { method: 'GET', suppressAuthEvent: true });
    if (sess && sess.authenticated === true) {
      await enterWorkbench(true);
    } else {
      showLoginOverlay(true);
    }
  } catch (_) {
    showLoginOverlay(true);
  }
}

bootstrap();
