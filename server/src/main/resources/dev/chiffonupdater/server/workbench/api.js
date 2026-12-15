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
