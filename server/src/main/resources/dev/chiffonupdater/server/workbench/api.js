// Shared API client, CSRF management, safe DOM constructors, and modal/toast helpers.
// Strictly uses textContent and safe DOM node construction without inline style attributes.

let csrfToken = '';
let onUnauthorizedCallback = null;

export function setUnauthorizedHandler(fn) {
  onUnauthorizedCallback = fn;
}

export function setCsrfToken(token) {
  if (typeof token === 'string' && token.length > 0) {
    csrfToken = token;
  }
}

export function clearCsrfToken() {
  csrfToken = '';
}

export async function apiRequest(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = Object.assign({ 'X-Chiffon-Admin': '1' }, options.headers || {});
  if (csrfToken) {
    headers['X-Chiffon-Csrf'] = csrfToken;
  }
  let body = options.body;
  if (options.json !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.json);
  }

  const resp = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body
  });

  let data = {};
  const ct = resp.headers.get('Content-Type') || '';
  if (ct.includes('application/json')) {
    try {
      data = await resp.json();
    } catch (_) {
      data = {};
    }
  }

  if (data && typeof data.csrf_token === 'string' && data.csrf_token) {
    csrfToken = data.csrf_token;
  }

  if (!resp.ok) {
    if (resp.status === 401 && !options.suppressAuthEvent && typeof onUnauthorizedCallback === 'function') {
      onUnauthorizedCallback();
    }
    const err = new Error(data.message || ('请求失败 (HTTP ' + resp.status + ')'));
    err.status = resp.status;
    err.code = data.error || 'http_error';
    err.payload = data;
    throw err;
  }
  return data;
}

export async function uploadBinary(path, file, extraHeaders = {}) {
  const headers = Object.assign(
    {
      'X-Chiffon-Admin': '1',
      'Content-Type': 'application/octet-stream',
      'X-Chiffon-Filename': encodeURIComponent(file.name)
    },
    csrfToken ? { 'X-Chiffon-Csrf': csrfToken } : {},
    extraHeaders
  );

  const resp = await fetch(path, {
    method: 'POST',
    headers,
    credentials: 'same-origin',
    body: file
  });

  let data = {};
  try {
    data = await resp.json();
  } catch (_) {
    data = {};
  }

  if (!resp.ok) {
    if (resp.status === 401 && typeof onUnauthorizedCallback === 'function') {
      onUnauthorizedCallback();
    }
    const err = new Error(data.message || ('上传失败 (HTTP ' + resp.status + ')'));
    err.status = resp.status;
    err.code = data.error || 'upload_error';
    throw err;
  }
  return data;
}

export function clearEl(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null || val === false) {
        continue;
      }
      if (key === 'className') {
        node.className = String(val);
      } else if (key === 'text') {
        node.textContent = String(val);
      } else if (key === 'dataset' && typeof val === 'object') {
        for (const [dk, dv] of Object.entries(val)) {
          node.dataset[dk] = String(dv);
        }
      } else if (key.startsWith('on') && typeof val === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (key === 'checked' || key === 'disabled' || key === 'selected' || key === 'readOnly' || key === 'required') {
        node[key] = Boolean(val);
      } else if (key === 'value') {
        node.value = String(val);
      } else if (key !== 'style') {
        // Ignore inline style attribute under strict CSP
        node.setAttribute(key, String(val));
      }
    }
  }
  for (const child of children) {
    appendChildSafe(node, child);
  }
  return node;
}

function appendChildSafe(parent, child) {
  if (child === undefined || child === null || child === false) {
    return;
  }
  if (Array.isArray(child)) {
    for (const item of child) {
      appendChildSafe(parent, item);
    }
    return;
  }
  if (child instanceof Node) {
    parent.appendChild(child);
  } else {
    parent.appendChild(document.createTextNode(String(child)));
  }
}

export function formatBytes(bytes) {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) {
    return '未知大小';
  }
  if (bytes >= 1024 * 1024 * 1024) {
    return (bytes / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
  }
  if (bytes >= 1024 * 1024) {
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
  }
  if (bytes >= 1024) {
    return (bytes / 1024).toFixed(1) + ' KB';
  }
  return bytes + ' B';
}

export function isValidHexColor(str) {
  return typeof str === 'string' && /^#[0-9a-fA-F]{6}$/.test(str.trim());
}

export function suggestJavaMajorForMcVersion(mcVersion) {
  if (typeof mcVersion !== 'string' || !mcVersion.trim()) return 21;
  const core = mcVersion.trim().split('-')[0];
  const parts = core.split('.');
  const first = Number.parseInt(parts[0], 10);
  if (!Number.isFinite(first)) return 21;
  if (first >= 26) return 25;
  if (first === 1 && parts.length >= 2) {
    const minor = Number.parseInt(parts[1], 10);
    const patch = parts.length >= 3 ? Number.parseInt(parts[2], 10) : 0;
    if (!Number.isFinite(minor)) return 21;
    if (minor <= 16) return 8;
    if (minor < 20 || (minor === 20 && (Number.isFinite(patch) ? patch : 0) <= 4)) return 17;
    return 21;
  }
  return 21;
}

export function loaderDisplayName(loaderType) {
  const key = String(loaderType || 'neoforge').trim().toLowerCase();
  if (key === 'neoforge') return 'NeoForge';
  if (key === 'forge') return 'Forge';
  if (key === 'fabric') return 'Fabric';
  if (key === 'vanilla') return 'Vanilla（原版）';
  return '未知';
}

export function loaderVersionPlaceholder(loaderType) {
  const key = String(loaderType || 'neoforge').trim().toLowerCase();
  if (key === 'vanilla') return '原版无需填写加载器版本';
  if (key === 'fabric') return '例如 0.16.10';
  if (key === 'forge') return '例如 47.3.0';
  if (key === 'neoforge') return '例如 21.1.264';
  return '填写加载器版本号';
}

const loaderVersionsClientCache = new Map();

/**
 * Creates a Minecraft-version-linked loader version selector with automatic backend lookup,
 * client-side caching, and graceful manual-input fallback when offline or custom.
 */
export function createLoaderVersionControl({ getMcVersion, getLoaderType, getLoaderVersion, onChange }) {
  const root = el('div', { className: 'stack-sm' });
  const selectEl = el('select', { className: 'hidden' });
  const inputEl = el('input', { type: 'text' });
  const hintEl = el('div', { className: 'field-hint hidden' });
  root.appendChild(selectEl);
  root.appendChild(inputEl);
  root.appendChild(hintEl);

  let customMode = false;
  let reqSeq = 0;
  let debounceTimer = null;
  let lastData = null;

  function applyVanillaState() {
    selectEl.classList.add('hidden');
    inputEl.classList.remove('hidden');
    inputEl.disabled = true;
    inputEl.value = '';
    inputEl.placeholder = loaderVersionPlaceholder('vanilla');
    hintEl.classList.add('hidden');
    hintEl.textContent = '';
  }

  function renderSelectOptions(data) {
    clearEl(selectEl);
    const versions = Array.isArray(data && data.versions) ? data.versions : [];
    const curVal = String(getLoaderVersion() || '').trim();
    const rec = data && data.recommended ? String(data.recommended) : '';
    const lat = data && data.latest ? String(data.latest) : '';

    for (const v of versions) {
      let label = v;
      if (rec && v === rec) {
        label += '（推荐）';
      } else if (lat && v === lat && lat !== rec) {
        label += '（最新）';
      }
      selectEl.appendChild(el('option', { value: v, text: label, selected: !customMode && curVal === v }));
    }
    selectEl.appendChild(el('option', {
      value: '__custom__',
      text: '手动输入其他版本…',
      selected: customMode || (curVal !== '' && !versions.includes(curVal))
    }));
  }

  function syncUiFromData(data, autoPickRecommended) {
    const loader = String(getLoaderType() || 'neoforge').trim().toLowerCase();
    if (loader === 'vanilla') {
      applyVanillaState();
      return;
    }
    lastData = data;
    const versions = Array.isArray(data && data.versions) ? data.versions : [];
    let curVal = String(getLoaderVersion() || '').trim();

    if (versions.length > 0) {
      if (autoPickRecommended && (!curVal || !versions.includes(curVal))) {
        const picked = (data && data.recommended) || versions[0];
        curVal = picked;
        customMode = false;
        onChange(picked);
      } else if (curVal && !versions.includes(curVal)) {
        customMode = true;
      }

      renderSelectOptions(data);
      selectEl.disabled = false;
      selectEl.classList.remove('hidden');

      inputEl.disabled = false;
      inputEl.placeholder = loaderVersionPlaceholder(loader);
      inputEl.value = curVal;
      inputEl.classList.toggle('hidden', !customMode);

      hintEl.textContent = '已自动匹配 ' + versions.length + ' 个适配 MC ' + (data.mc_version || '') + ' 的 ' + loaderDisplayName(loader) + ' 版本';
      hintEl.classList.remove('hidden');
    } else {
      selectEl.classList.add('hidden');
      inputEl.disabled = false;
      inputEl.placeholder = loaderVersionPlaceholder(loader);
      inputEl.value = curVal;
      inputEl.classList.remove('hidden');
      if (data && data.message) {
        hintEl.textContent = data.message;
        hintEl.classList.remove('hidden');
      } else {
        hintEl.classList.add('hidden');
      }
    }
  }

  selectEl.addEventListener('change', () => {
    const val = selectEl.value;
    if (val === '__custom__') {
      customMode = true;
      inputEl.classList.remove('hidden');
      inputEl.focus();
    } else {
      customMode = false;
      inputEl.classList.add('hidden');
      inputEl.value = val;
      onChange(val);
    }
  });

  inputEl.addEventListener('input', (e) => {
    onChange(e.target.value.trim());
  });

  async function refresh(options = {}) {
    const autoPickRecommended = Boolean(options.autoPickRecommended);
    const loader = String(getLoaderType() || 'neoforge').trim().toLowerCase();
    const mc = String(getMcVersion() || '').trim();
    if (loader === 'vanilla') {
      applyVanillaState();
      return;
    }
    if (!mc) {
      selectEl.classList.add('hidden');
      inputEl.classList.remove('hidden');
      inputEl.disabled = false;
      inputEl.value = String(getLoaderVersion() || '').trim();
      inputEl.placeholder = loaderVersionPlaceholder(loader);
      hintEl.textContent = '填写 Minecraft 版本后将自动读取支持的加载器版本';
      hintEl.classList.remove('hidden');
      return;
    }

    const cacheKey = loader + '|' + mc.toLowerCase();
    if (loaderVersionsClientCache.has(cacheKey)) {
      syncUiFromData(loaderVersionsClientCache.get(cacheKey), autoPickRecommended);
      return;
    }

    const mySeq = ++reqSeq;
    inputEl.disabled = false;
    inputEl.placeholder = loaderVersionPlaceholder(loader);
    inputEl.value = String(getLoaderVersion() || '').trim();
    if (!lastData || !(lastData.versions && lastData.versions.length > 0)) {
      selectEl.classList.add('hidden');
      inputEl.classList.remove('hidden');
    }
    hintEl.textContent = '正在读取适配 MC ' + mc + ' 的 ' + loaderDisplayName(loader) + ' 版本…';
    hintEl.classList.remove('hidden');

    try {
      const data = await apiRequest(
        '/api/workbench/loader-versions?loader=' + encodeURIComponent(loader) + '&mc_version=' + encodeURIComponent(mc),
        { method: 'GET' }
      );
      if (mySeq !== reqSeq) return;
      if (data && !data.offline_fallback) {
        loaderVersionsClientCache.set(cacheKey, data);
      }
      syncUiFromData(data, autoPickRecommended);
    } catch (_) {
      if (mySeq !== reqSeq) return;
      syncUiFromData({
        loader,
        mc_version: mc,
        versions: [],
        offline_fallback: true,
        message: '暂未能读取官方版本列表，请手动输入加载器版本。'
      }, false);
    }
  }

  function scheduleRefresh(options = {}) {
    if (debounceTimer !== null) {
      window.clearTimeout(debounceTimer);
    }
    debounceTimer = window.setTimeout(() => {
      debounceTimer = null;
      refresh(options);
    }, 450);
  }

  refresh({ autoPickRecommended: false });
  return { root, refresh, scheduleRefresh };
}

export function isLegacyLowModrinthMcVersion(mcVersion) {
  if (typeof mcVersion !== 'string' || !mcVersion.trim()) return false;
  const parts = mcVersion.trim().split('-')[0].split('.');
  if (parts.length >= 2 && Number.parseInt(parts[0], 10) === 1) {
    const minor = Number.parseInt(parts[1], 10);
    return Number.isFinite(minor) && minor <= 16;
  }
  return false;
}

export function showToast(message, type = 'ok') {
  const root = document.getElementById('toast-root');
  if (!root) return;
  const cls = type === 'err' ? 'toast toast-err' : (type === 'warn' ? 'toast toast-warn' : 'toast toast-ok');
  const item = el('div', { className: cls, text: message });
  root.appendChild(item);
  window.setTimeout(() => {
    if (item.parentNode === root) {
      root.removeChild(item);
    }
  }, 4200);
}

export async function copyText(text, successMsg = '已复制到剪贴板') {
  if (!text) {
    showToast('当前没有可复制的内容', 'warn');
    return false;
  }
  try {
    await navigator.clipboard.writeText(text);
    showToast(successMsg, 'ok');
    return true;
  } catch (_) {
    showToast('浏览器限制剪贴板访问，请手动选中复制', 'warn');
    return false;
  }
}

export function openModal({ title, bodyNodes = [], footerNodes = [], sizeClass = '', onClose = null }) {
  const root = document.getElementById('modal-root');
  clearEl(root);
  const close = () => {
    root.classList.add('hidden');
    clearEl(root);
    if (typeof onClose === 'function') onClose();
  };

  const closeBtn = el('button', { type: 'button', className: 'btn btn-ghost btn-sm', text: '关闭', onClick: close });
  const head = el('div', { className: 'modal-head' }, el('h3', { text: title }), closeBtn);
  const body = el('div', { className: 'modal-body' }, bodyNodes);
  const panel = el('div', { className: ('modal-panel ' + sizeClass).trim() }, head, body);
  if (footerNodes && footerNodes.length > 0) {
    panel.appendChild(el('div', { className: 'modal-foot' }, footerNodes));
  }
  root.appendChild(panel);
  root.classList.remove('hidden');

  const onBackdrop = (ev) => {
    if (ev.target === root) {
      root.removeEventListener('click', onBackdrop);
      close();
    }
  };
  root.addEventListener('click', onBackdrop);
  return { close, body, panel };
}

export function closeModal() {
  const root = document.getElementById('modal-root');
  if (!root) return;
  root.classList.add('hidden');
  clearEl(root);
}

export function openConfirmModal({ title, message, confirmText = '确认', danger = false }) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (val) => {
      if (settled) return;
      settled = true;
      closeModal();
      resolve(val);
    };
    const cancelBtn = el('button', { type: 'button', className: 'btn', text: '取消', onClick: () => done(false) });
    const okBtn = el('button', {
      type: 'button',
      className: danger ? 'btn btn-danger' : 'btn btn-primary',
      text: confirmText,
      onClick: () => done(true)
    });
    openModal({
      title,
      sizeClass: 'modal-sm',
      bodyNodes: [el('div', { className: danger ? 'callout warn-callout' : 'callout info-callout', text: message })],
      footerNodes: [cancelBtn, okBtn],
      onClose: () => {
        if (!settled) {
          settled = true;
          resolve(false);
        }
      }
    });
  });
}

export function openDrawer({ title, subtitle = '', bodyNodes = [], footerNodes = [], onClose = null }) {
  const root = document.getElementById('drawer-root');
  clearEl(root);
  const close = () => {
    root.classList.add('hidden');
    clearEl(root);
    if (typeof onClose === 'function') onClose();
  };

  const titleWrap = el('div', null,
    el('h3', { text: title }),
    subtitle ? el('div', { className: 'muted-sm', text: subtitle }) : null
  );
  const closeBtn = el('button', { type: 'button', className: 'btn btn-ghost btn-sm', text: '关闭', onClick: close });
  const head = el('div', { className: 'modal-head' }, titleWrap, closeBtn);
  const body = el('div', { className: 'modal-body' }, bodyNodes);
  const panel = el('div', { className: 'drawer-panel' }, head, body);
  if (footerNodes && footerNodes.length > 0) {
    panel.appendChild(el('div', { className: 'modal-foot' }, footerNodes));
  }
  root.appendChild(panel);
  root.classList.remove('hidden');

  const onBackdrop = (ev) => {
    if (ev.target === root) {
      root.removeEventListener('click', onBackdrop);
      close();
    }
  };
  root.addEventListener('click', onBackdrop);
  return { close, body, panel };
}

export function setStylesheetRuleVar(selectorText, varName, value) {
  if (!selectorText || !varName || typeof document === 'undefined' || !document.styleSheets) {
    return false;
  }
  for (let i = 0; i < document.styleSheets.length; i++) {
    let rules;
    try {
      rules = document.styleSheets[i].cssRules;
    } catch (_) {
      continue;
    }
    if (!rules) continue;
    for (let j = 0; j < rules.length; j++) {
      const rule = rules[j];
      if (rule && rule.selectorText === selectorText && rule.style) {
        rule.style.setProperty(varName, value);
        return true;
      }
    }
  }
  return false;
}

export function downloadTextFile(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// ==================== UI Role Profile Preferences (View-Only) ====================

const UI_PROFILE_STORAGE_KEY = 'chiffon_webui_profile_v1';

export const ROLE_DEFINITIONS = [
  {
    id: 'casual',
    label: '普通服主',
    desc: '装载少量模组与配置，没有独立服务器和域名，只想轻松和朋友联机。',
    defaultMode: 'standalone',
    defaultModules: { deepConfig: false, branding: false, advancedOps: false }
  },
  {
    id: 'author',
    label: '整合包作者（内测分发）',
    desc: '装载大量模组并深度修改配置，需要面向群友持续内测，暂时没有独立服务器和域名。',
    defaultMode: 'standalone',
    defaultModules: { deepConfig: true, branding: false, advancedOps: false }
  },
  {
    id: 'pro',
    label: '专业服主',
    desc: '装载大量模组与深度配置，拥有自己的服务器、域名或 CDN，并希望定制品牌外观。',
    defaultMode: 'production',
    defaultModules: { deepConfig: true, branding: true, advancedOps: true }
  },
  {
    id: 'custom',
    label: '自定义体验',
    desc: '自己选择托管方式，并按需决定界面中默认展开哪些功能。',
    defaultMode: 'standalone',
    defaultModules: { deepConfig: false, branding: false, advancedOps: false }
  }
];

export function getRoleDefinition(roleId) {
  return ROLE_DEFINITIONS.find((r) => r.id === roleId) || ROLE_DEFINITIONS[0];
}

export function getRoleLabel(roleId) {
  return getRoleDefinition(roleId).label;
}

export function getDefaultModulesForRole(roleId) {
  const def = getRoleDefinition(roleId);
  return Object.assign({}, def.defaultModules);
}

export function fallbackUiProfileForMode(backendMode) {
  const isProd = backendMode === 'production';
  const roleId = isProd ? 'pro' : 'casual';
  return {
    role: roleId,
    mode: isProd ? 'production' : 'standalone',
    modules: getDefaultModulesForRole(roleId)
  };
}

export function loadUiProfile(backendMode) {
  const fallback = fallbackUiProfileForMode(backendMode);
  try {
    const raw = window.localStorage.getItem(UI_PROFILE_STORAGE_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return fallback;
    const validRole = ROLE_DEFINITIONS.some((r) => r.id === parsed.role) ? parsed.role : fallback.role;
    const def = getRoleDefinition(validRole);
    const mode = parsed.mode === 'production' || parsed.mode === 'standalone'
      ? parsed.mode
      : (validRole === 'custom' ? fallback.mode : def.defaultMode);
    const m = parsed.modules && typeof parsed.modules === 'object' ? parsed.modules : def.defaultModules;
    return {
      role: validRole,
      mode,
      modules: {
        deepConfig: Boolean(m.deepConfig),
        branding: Boolean(m.branding),
        advancedOps: Boolean(m.advancedOps)
      }
    };
  } catch (_) {
    return fallback;
  }
}

export function saveUiProfile(profile) {
  const validRole = ROLE_DEFINITIONS.some((r) => r.id === (profile && profile.role)) ? profile.role : 'casual';
  const def = getRoleDefinition(validRole);
  const mode = (profile && (profile.mode === 'production' || profile.mode === 'standalone'))
    ? profile.mode
    : def.defaultMode;
  const rawMod = (profile && profile.modules && typeof profile.modules === 'object')
    ? profile.modules
    : def.defaultModules;
  const normalized = {
    role: validRole,
    mode,
    modules: {
      deepConfig: Boolean(rawMod.deepConfig),
      branding: Boolean(rawMod.branding),
      advancedOps: Boolean(rawMod.advancedOps)
    }
  };
  try {
    window.localStorage.setItem(UI_PROFILE_STORAGE_KEY, JSON.stringify(normalized));
  } catch (_) {
    // Ignore storage quota/privacy restrictions
  }
  return normalized;
}
