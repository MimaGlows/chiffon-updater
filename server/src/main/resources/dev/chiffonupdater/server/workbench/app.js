import {
  apiRequest,
  clearCsrfToken,
  clearEl,
  copyText,
  el,
  getDefaultModulesForRole,
  getRoleDefinition,
  getRoleLabel,
  loaderDisplayName,
  loadUiProfile,
  ROLE_DEFINITIONS,
  saveUiProfile,
  setUnauthorizedHandler,
  showToast
} from './api.js';
import { openSetupWizard } from './wizard.js';
import { renderContentPage } from './page-content.js';
import { renderOptionalPage } from './page-optional.js';
import { renderConfigsOnlyView, renderPackagingAndIgnoresView } from './page-configs.js';
import { renderBrandingPage } from './page-branding.js';
import { renderLauncherPage } from './page-launcher.js';
import { renderPublishPage } from './page-publish.js';

const PAGE_TITLES = {
  overview: '概览',
  content: '内容',
  modpack: '整合包',
  publish: '发布',
  settings: '设置'
};

const CONTENT_TABS = [
  { id: 'mods', label: '模组' },
  { id: 'optional', label: '可选包' },
  { id: 'configs', label: '配置文件' }
];

const MODPACK_TABS = [
  { id: 'branding', label: '基本信息与外观' },
  { id: 'packaging', label: '同步与打包' }
];

let activePageCleanup = null;
let suppressingHashChange = false;

function runActivePageCleanup() {
  if (typeof activePageCleanup === 'function') {
    try {
      activePageCleanup();
    } catch (_) {}
    activePageCleanup = null;
  }
}

function resolveRouteTarget(rawPage, rawTab) {
  const key = String(rawPage || '').trim().toLowerCase();
  const tab = String(rawTab || '').trim().toLowerCase();

  // Direct new routes
  if (key === 'overview') return { page: 'overview', tab: '' };
  if (key === 'publish') return { page: 'publish', tab: tab === 'bootstrap' ? 'bootstrap' : '' };
  if (key === 'content') {
    const valid = CONTENT_TABS.some((t) => t.id === tab) ? tab : 'mods';
    return { page: 'content', tab: valid };
  }
  if (key === 'modpack') {
    const valid = MODPACK_TABS.some((t) => t.id === tab) ? tab : 'branding';
    return { page: 'modpack', tab: valid };
  }
  if (key === 'settings') {
    if (MODPACK_TABS.some((t) => t.id === tab)) {
      return { page: 'modpack', tab };
    }
    return { page: 'settings', tab: '' };
  }

  // Backward-compatible legacy route redirects
  if (key === 'optional') return { page: 'content', tab: 'optional' };
  if (key === 'configs') return { page: 'content', tab: 'configs' };
  if (key === 'branding') return { page: 'modpack', tab: 'branding' };
  if (key === 'launcher') return { page: 'modpack', tab: 'branding' };

  return { page: 'overview', tab: '' };
}

function parseHashRoute() {
  const raw = (window.location.hash || '').replace(/^#\/?/, '').trim();
  if (!raw) return { page: 'overview', tab: '' };
  const parts = raw.split('/').filter(Boolean);
  return resolveRouteTarget(parts[0], parts[1] || '');
}

function writeHashRoute(page, tab) {
  const nextHash = tab ? ('#' + page + '/' + tab) : ('#' + page);
  if (window.location.hash === nextHash) return;
  suppressingHashChange = true;
  try {
    window.location.hash = nextHash;
  } finally {
    window.setTimeout(() => { suppressingHashChange = false; }, 0);
  }
}

const ctx = {
  activePage: 'overview',
  contentTab: 'mods',
  modpackTab: 'branding',
  publishOptions: {},
  experimentalLauncherEnabled: false,
  uiProfile: null,
  setup: null,
  adminStatus: null,
  packMeta: null,
  changeSummary: {
    loaded: false,
    requiredModsCount: 0,
    totalModsCount: 0,
    optionalCount: 0,
    unpublishedOptionalCount: 0,
    totalContentCount: 0
  },
  sessionDirty: false,
  sessionDirtyCategories: new Set(),
  pendingOfflineBundle: null,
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
  markSessionDirty(category = 'general') {
    this.sessionDirty = true;
    this.sessionDirtyCategories.add(category);
    this.pendingOfflineBundle = null;
    updateUnpublishedBar();
  },
  clearSessionDirtyAfterLivePublish() {
    this.sessionDirty = false;
    this.sessionDirtyCategories.clear();
    this.pendingOfflineBundle = null;
    updateUnpublishedBar();
  },
  setPendingOfflineBundle(info) {
    this.pendingOfflineBundle = info || null;
    this.sessionDirty = false;
    this.sessionDirtyCategories.clear();
    updateUnpublishedBar();
  },
  updateChangeSummaryFromData(modsList, optItemsList) {
    const mods = Array.isArray(modsList) ? modsList : [];
    const optItems = Array.isArray(optItemsList) ? optItemsList : [];
    const requiredModsCount = mods.filter((m) => !m.optional && !m.optional_group_id).length;
    const unpublishedOptionalCount = optItems.filter((it) => it.published_state !== 'published').length;
    this.changeSummary = {
      loaded: true,
      requiredModsCount,
      totalModsCount: mods.length,
      optionalCount: optItems.length,
      unpublishedOptionalCount,
      totalContentCount: requiredModsCount + optItems.length
    };
    updateUnpublishedBar();
  },
  async refreshChangeSummary() {
    try {
      const [modsRes, optRes] = await Promise.all([
        apiRequest('/api/workbench/mods', { method: 'GET' }),
        apiRequest('/api/workbench/optional-content', { method: 'GET' })
      ]);
      this.updateChangeSummaryFromData(modsRes.mods || [], optRes.items || []);
    } catch (_) {
      // Non-fatal
    }
    return this.changeSummary;
  },
  async refreshSetupAndHeader() {
    const [setup, status] = await Promise.all([
      apiRequest('/api/workbench/setup', { method: 'GET' }),
      apiRequest('/api/admin/status', { method: 'GET' })
    ]);
    this.setup = setup;
    this.adminStatus = status;
    updateTopbarAndSidebar();
    updateUnpublishedBar();
    return { setup, status };
  },
  onSetupChanged() {
    updateTopbarAndSidebar();
    updateUnpublishedBar();
    this.emit('setupChanged', this.setup);
  },
  openWizard() {
    openSetupWizard(this);
  },
  getUiProfile() {
    if (!this.uiProfile) {
      this.uiProfile = loadUiProfile(this.setup && this.setup.mode);
    }
    return this.uiProfile;
  },
  setUiProfile(nextProfile) {
    this.uiProfile = saveUiProfile(nextProfile);
    this.emit('uiProfileChanged', this.uiProfile);
    return this.uiProfile;
  },
  navigateTo(pageId, options = {}) {
    const target = resolveRouteTarget(pageId, options.tab || '');
    if (target.page === 'content' && target.tab) {
      this.contentTab = target.tab;
    } else if (target.page === 'modpack' && target.tab) {
      this.modpackTab = target.tab;
    } else if (target.page === 'publish') {
      this.publishOptions = {
        scrollToBootstrap: Boolean(options.scrollToBootstrap || target.tab === 'bootstrap')
      };
    }
    switchPage(target.page);
  }
};

function getUnpublishedBannerState() {
  const s = ctx.setup || {};
  const isPublished = Boolean(s.current_published_version);
  const summary = ctx.changeSummary || {};
  const totalContent = summary.totalContentCount || 0;
  const unpubOpt = summary.unpublishedOptionalCount || 0;
  const hasNonOptionalSessionDirty = Array.from(ctx.sessionDirtyCategories).some((c) => c !== 'optional');

  if (ctx.pendingOfflineBundle) {
    return {
      visible: true,
      kind: 'pending_offline',
      text: '已生成待签名发布包，待本机离线签名并上传生效',
      ctaText: '查看指引 →'
    };
  }

  if (!isPublished) {
    if (totalContent > 0) {
      return {
        visible: true,
        kind: 'first_release_ready',
        text: '已准备好内容，下一步：发布第一个版本',
        ctaText: '去发布 →'
      };
    }
    if (ctx.sessionDirty) {
      return {
        visible: true,
        kind: 'dirty_unknown',
        text: '有改动尚未发布',
        ctaText: '去发布 →'
      };
    }
    return { visible: false };
  }

  if (unpubOpt > 0 && !hasNonOptionalSessionDirty) {
    return {
      visible: true,
      kind: 'dirty_counted',
      count: unpubOpt,
      text: '有 ' + unpubOpt + ' 项改动尚未发布',
      ctaText: '去发布 →'
    };
  }

  if (unpubOpt > 0 || ctx.sessionDirty) {
    return {
      visible: true,
      kind: 'dirty_unknown',
      text: '有改动尚未发布',
      ctaText: '去发布 →'
    };
  }

  return { visible: false };
}

function updateUnpublishedBar() {
  const bar = document.getElementById('unpublished-bar');
  const mount = document.getElementById('page-mount');
  if (!bar || !mount) return;

  const state = getUnpublishedBannerState();
  const shouldShow = state.visible && ctx.activePage !== 'publish';

  bar.classList.toggle('hidden', !shouldShow);
  mount.classList.toggle('has-unpublished-bar', shouldShow);
  clearEl(bar);

  if (!shouldShow) return;

  const badgeClass = state.kind === 'pending_offline' ? 'badge badge-blue' : 'badge badge-amber';
  const badgeText = state.kind === 'pending_offline'
    ? '待离线签名'
    : (state.kind === 'first_release_ready' ? '准备就绪' : '未发布');

  bar.appendChild(el('div', { className: 'row' },
    el('span', { className: badgeClass, text: badgeText }),
    el('strong', { text: state.text })
  ));
  bar.appendChild(el('button', {
    type: 'button',
    className: 'btn btn-primary btn-sm',
    text: state.ctaText || '去发布 →',
    onClick: () => ctx.navigateTo('publish')
  }));
}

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

  const metaEl = document.getElementById('sidebar-pack-meta');
  if (metaEl) {
    const packName = ctx.packMeta && ctx.packMeta.name ? ctx.packMeta.name : 'Chiffon Updater';
    const ver = s.current_published_version
      ? ('线上 ' + s.current_published_version)
      : ((ctx.packMeta && ctx.packMeta.version) ? ('草稿 ' + ctx.packMeta.version) : '尚未发布');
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

// ==================== Overview Page (Default Home) ====================

async function renderOverviewPage(container) {
  const [{ setup }, summary] = await Promise.all([
    ctx.refreshSetupAndHeader(),
    ctx.refreshChangeSummary()
  ]);

  const pack = ctx.packMeta || {};
  const isPublished = Boolean(setup && setup.current_published_version);
  const isProduction = setup && setup.mode === 'production';
  const mcVer = pack.minecraft_version || pack.mc_version || '1.21.1';
  const loaderType = (pack.loader && pack.loader.type) || 'neoforge';
  const envSummary = 'MC ' + mcVer + ' · ' + loaderDisplayName(loaderType);

  clearEl(container);

  if (!isPublished) {
    // State A: 4-step guided onboarding checklist (highlights ONLY the first incomplete step)
    const step1Done = Boolean(setup && setup.public_base_url);
    const step2Done = (summary.totalContentCount || 0) > 0;
    const step3Done = false;

    const steps = [
      {
        num: 1,
        title: '设置运行模式与访问地址',
        desc: step1Done
          ? ('已设置对外地址：' + setup.public_base_url)
          : '先选择单机穿透或专业生产模式，并填写玩家连接用的更新地址。',
        done: step1Done,
        locked: false,
        btnLabel: step1Done ? '修改设置' : '去设置',
        onAction: () => {
          if (step1Done) ctx.navigateTo('settings');
          else ctx.openWizard();
        }
      },
      {
        num: 2,
        title: '添加模组与文件',
        desc: step2Done
          ? ('已添加 ' + summary.requiredModsCount + ' 个必装模组、' + summary.optionalCount + ' 个可选包。')
          : '从本机游戏目录导入，或上传本地 JAR / 从 Modrinth 搜索添加模组。',
        done: step2Done,
        locked: false,
        btnLabel: step2Done ? '继续管理' : '去添加',
        onAction: () => ctx.navigateTo('content', { tab: 'mods' })
      },
      {
        num: 3,
        title: '发布第一个版本',
        desc: ctx.pendingOfflineBundle
          ? '已生成待签名发布包，请按指引在本机完成离线签名并上传生效。'
          : (isProduction
              ? '检查版本号与更新说明，生成待签名发布包供本机离线签名上传。'
              : '填写版本号与更新说明，把工作区内容打包发布上线。'),
        done: step3Done,
        locked: false,
        btnLabel: ctx.pendingOfflineBundle ? '查看指引' : '去发布',
        onAction: () => ctx.navigateTo('publish')
      },
      {
        num: 4,
        title: '导出引导包发给玩家',
        desc: '完成首次发布后解锁。导出轻量引导包发给玩家，拖进启动器即可自动下载整个整合包。',
        done: false,
        locked: true,
        btnLabel: '去导出',
        onAction: () => ctx.navigateTo('publish', { scrollToBootstrap: true })
      }
    ];

    const firstIncompleteIdx = steps.findIndex((st) => !st.done && !st.locked);

    const listEl = el('div', { className: 'stack-sm' });
    steps.forEach((st, idx) => {
      const isCurrent = idx === firstIncompleteIdx;
      const rowCls = 'overview-step-row'
        + (st.done ? ' is-done' : (isCurrent ? ' is-current' : (st.locked ? ' is-locked' : '')));

      const statusBadge = st.done
        ? el('span', { className: 'badge badge-green', text: '已完成' })
        : (st.locked
            ? el('span', { className: 'badge badge-neutral', text: '完成首次发布后解锁' })
            : (isCurrent ? el('span', { className: 'badge badge-blue', text: '当前推荐' }) : null));

      const btnCls = isCurrent ? 'btn btn-primary btn-sm' : 'btn btn-sm';
      const actionBtn = el('button', {
        type: 'button',
        className: btnCls,
        disabled: st.locked,
        text: st.btnLabel,
        onClick: st.onAction
      });

      listEl.appendChild(el('div', { className: rowCls },
        el('div', { className: 'overview-step-left' },
          el('div', { className: 'pipeline-dot', text: st.done ? '✓' : String(st.num) }),
          el('div', { className: 'row-main' },
            el('div', { className: 'row-title' },
              el('span', { text: st.title }),
              statusBadge
            ),
            el('div', { className: 'row-meta', text: st.desc })
          )
        ),
        actionBtn
      ));
    });

    container.appendChild(el('div', { className: 'card stack-md' },
      el('div', { className: 'card-header' },
        el('div', null,
          el('h3', { className: 'card-title', text: '快速上手：完成首次发布' }),
          el('p', {
            className: 'card-desc',
            text: '按下面 4 步操作，即可把你的整合包发布给玩家自动同步。当前环境：' + envSummary + '。'
          })
        ),
        el('span', { className: 'badge badge-neutral', text: '尚未发布首版' })
      ),
      listEl
    ));
    return;
  }

  // State B: Daily Dashboard (already published at least once)
  const bannerState = getUnpublishedBannerState();
  let changeText = '线上已是最新版本';
  let changeBadgeCls = 'badge badge-green';
  let changeAction = null;

  if (bannerState.visible) {
    if (bannerState.kind === 'pending_offline') {
      changeText = '已生成待签名发布包，待离线签名与上传';
      changeBadgeCls = 'badge badge-blue';
      changeAction = el('button', {
        type: 'button',
        className: 'btn btn-primary btn-sm',
        text: '查看指引',
        onClick: () => ctx.navigateTo('publish')
      });
    } else {
      changeText = bannerState.kind === 'dirty_counted'
        ? ('有 ' + bannerState.count + ' 项改动待发布')
        : '有改动待发布';
      changeBadgeCls = 'badge badge-amber';
      changeAction = el('button', {
        type: 'button',
        className: 'btn btn-primary btn-sm',
        text: '去发布',
        onClick: () => ctx.navigateTo('publish')
      });
    }
  }

  const summaryCard = el('div', { className: 'card stack-md' },
    el('div', { className: 'row-between' },
      el('div', null,
        el('h3', { className: 'card-title', text: (pack.name || '我的整合包') }),
        el('p', {
          className: 'card-desc',
          text: setup.current_published_version + ' · ' + envSummary
        })
      ),
      el('div', { className: 'row' },
        el('span', { className: changeBadgeCls, text: changeText }),
        changeAction
      )
    ),
    el('div', { className: 'kv-grid' },
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '当前线上版本' }),
        el('div', { className: 'kv-value', text: setup.current_published_version })
      ),
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '运行环境' }),
        el('div', { className: 'kv-value', text: envSummary })
      ),
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '工作区内容' }),
        el('div', { className: 'kv-value', text: summary.requiredModsCount + ' 个必装模组 · ' + summary.optionalCount + ' 个可选包' })
      )
    ),
    el('div', { className: 'row' },
      el('button', { type: 'button', className: 'btn btn-soft', text: '管理内容', onClick: () => ctx.navigateTo('content', { tab: 'mods' }) }),
      el('button', { type: 'button', className: 'btn btn-primary', text: '发布新版本', onClick: () => ctx.navigateTo('publish') }),
      el('button', { type: 'button', className: 'btn btn-soft', text: '下载玩家引导包', onClick: () => ctx.navigateTo('publish', { scrollToBootstrap: true }) }),
      el('button', { type: 'button', className: 'btn', text: '运行设置', onClick: () => ctx.navigateTo('settings') })
    )
  );
  container.appendChild(summaryCard);

  if (setup.public_base_url || setup.key_a_fingerprint_16) {
    const infoRows = el('div', { className: 'split-2' });
    if (setup.public_base_url) {
      infoRows.appendChild(el('div', { className: 'subcard row-between' },
        el('div', { className: 'row-main' },
          el('div', { className: 'kv-label', text: '对外访问地址' }),
          el('div', { className: 'kv-value mono', text: setup.public_base_url })
        ),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '复制',
          onClick: () => copyText(setup.public_base_url, '已复制对外访问地址')
        })
      ));
    }
    if (setup.key_a_fingerprint_16) {
      infoRows.appendChild(el('div', { className: 'subcard row-between' },
        el('div', { className: 'row-main' },
          el('div', { className: 'kv-label', text: '公钥短指纹' }),
          el('div', { className: 'kv-value mono', text: setup.key_a_fingerprint_16 })
        ),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '复制',
          onClick: () => copyText(setup.key_a_fingerprint_16, '已复制公钥短指纹')
        })
      ));
    }
    container.appendChild(el('div', { className: 'card' }, infoRows));
  }
}

// ==================== Content Page (3 Tabs) ====================

async function renderContentContainer(container) {
  clearEl(container);

  const tabsBar = el('div', { className: 'tabs-bar page-tabs' },
    CONTENT_TABS.map((t) => el('button', {
      type: 'button',
      className: 'tab-pill' + (ctx.contentTab === t.id ? ' active' : ''),
      text: t.label,
      onClick: () => {
        if (ctx.contentTab === t.id) return;
        ctx.contentTab = t.id;
        writeHashRoute('content', ctx.contentTab);
        renderContentContainer(container);
      }
    }))
  );
  const tabMount = el('div', { className: 'page-section' });
  container.appendChild(tabsBar);
  container.appendChild(tabMount);

  if (ctx.contentTab === 'mods') {
    await renderContentPage(tabMount, ctx);
  } else if (ctx.contentTab === 'optional') {
    await renderOptionalPage(tabMount, ctx);
  } else {
    await renderConfigsOnlyView(tabMount, ctx);
  }
}

// ==================== Settings Page (4 Tabs) ====================

async function renderSettingsModeTab(container) {
  const { setup } = await ctx.refreshSetupAndHeader();
  const isProd = setup.mode === 'production';
  const profile = ctx.getUiProfile();

  clearEl(container);

  // Role & default module visibility preferences card
  const roleMismatch = profile.mode !== (isProd ? 'production' : 'standalone');
  const roleSelect = el('select', {
    onChange: (e) => {
      const nextRole = e.target.value;
      const def = getRoleDefinition(nextRole);
      const nextMode = nextRole === 'custom' ? profile.mode : def.defaultMode;
      const nextModules = nextRole === 'custom'
        ? Object.assign({}, profile.modules)
        : getDefaultModulesForRole(nextRole);
      ctx.setUiProfile({
        role: nextRole,
        mode: nextMode,
        modules: nextModules
      });
      showToast('已切换角色偏好：' + getRoleLabel(nextRole), 'ok');
      renderSettingsModeTab(container);
    }
  },
    ROLE_DEFINITIONS.map((def) => el('option', {
      value: def.id,
      text: def.label,
      selected: profile.role === def.id
    }))
  );

  const toggleModulePref = (key, checked) => {
    const nextModules = Object.assign({}, profile.modules, { [key]: checked });
    ctx.setUiProfile({
      role: profile.role,
      mode: profile.mode,
      modules: nextModules
    });
    showToast('已更新默认展开设置', 'ok');
  };

  const roleCard = el('div', { className: 'card stack-md' },
    el('div', { className: 'row-between' },
      el('div', null,
        el('h3', { className: 'card-title', text: '当前角色：' + getRoleLabel(profile.role) }),
        el('p', {
          className: 'card-desc',
          text: '角色与默认展开开关仅影响工作台界面预设，不会限制功能或修改服务端数据，随时可以调整。'
        })
      ),
      el('span', {
        className: isProd ? 'badge badge-amber' : 'badge badge-blue',
        text: isProd ? '专业生产模式' : '单机穿透模式'
      })
    ),
    el('div', { className: 'split-2' },
      el('div', { className: 'field' },
        el('label', { text: '切换使用角色' }),
        roleSelect
      ),
      el('div', { className: 'field' },
        el('label', { text: '默认展开的功能' }),
        el('div', { className: 'option-inline-group' },
          el('label', { className: 'check-row' },
            el('input', {
              type: 'checkbox',
              checked: Boolean(profile.modules && profile.modules.deepConfig),
              onChange: (e) => toggleModulePref('deepConfig', e.target.checked)
            }),
            el('span', { text: '深度配置与打包' })
          ),
          el('label', { className: 'check-row' },
            el('input', {
              type: 'checkbox',
              checked: Boolean(profile.modules && profile.modules.branding),
              onChange: (e) => toggleModulePref('branding', e.target.checked)
            }),
            el('span', { text: '外观与品牌定制' })
          ),
          el('label', { className: 'check-row' },
            el('input', {
              type: 'checkbox',
              checked: Boolean(profile.modules && profile.modules.advancedOps),
              onChange: (e) => toggleModulePref('advancedOps', e.target.checked)
            }),
            el('span', { text: '高级运维与部署模板' })
          )
        )
      )
    ),
    roleMismatch
      ? el('div', {
          className: 'callout warn-callout',
          text: '提示：所选角色默认对应「'
            + (profile.mode === 'production' ? '自有服务器 / 域名' : '本机电脑 / 内网穿透')
            + '」，与当前服务端运行模式不同。此处不会覆盖服务端配置；如需切换运行模式并核对地址，请点击下方「重新运行配置向导」。'
        })
      : null
  );
  container.appendChild(roleCard);

  const keyStatusText = isProd
    ? '私钥只留在你的电脑上，服务器不保存密码'
    : (setup.key_a_unlocked
        ? '本机发版保护已解锁'
        : (setup.key_a_store_exists ? '本机发版保护已锁定（发版时输入密码解锁）' : '尚未设置发版保护密码'));

  const lockBtn = (!isProd && setup.key_a_unlocked)
    ? el('button', {
        type: 'button',
        className: 'btn btn-sm',
        text: '锁定发版保护',
        onClick: async () => {
          try {
            const res = await apiRequest('/api/workbench/setup', { method: 'POST', json: { action: 'lock' } });
            ctx.setup = res;
            ctx.onSetupChanged();
            showToast('已锁定本机发版保护', 'ok');
            await renderSettingsModeTab(container);
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      })
    : null;

  const mirrorText = setup.modrinth_mirror_host
    ? (setup.modrinth_mirror_host + (setup.modrinth_rewrite_downloads ? '（同时改写下载链接）' : '（仅加速搜索与识别）'))
    : '未配置（直连 Modrinth 官方）';

  container.appendChild(el('div', { className: 'card stack-md' },
    el('div', { className: 'kv-grid' },
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '当前运行模式' }),
        el('div', { className: 'kv-value', text: isProd ? '专业生产模式（离线签名）' : '单机穿透模式' })
      ),
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '对外访问地址' }),
        el('div', { className: 'kv-value mono', text: setup.public_base_url || '尚未配置' })
      ),
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: 'Modrinth 镜像设置' }),
        el('div', { className: 'kv-value', text: mirrorText })
      ),
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '离线容错策略' }),
        el('div', { className: 'kv-value', text: setup.allow_offline_fallback !== false ? '更新源离线时允许玩家使用本地版本进服' : '必须连上更新源才允许进服' })
      )
    ),
    el('div', { className: 'subcard row-between' },
      el('div', { className: 'row-main' },
        el('div', { className: 'row-title' },
          el('span', { text: '签名保护状态' }),
          setup.key_a_fingerprint_16
            ? el('span', { className: 'badge badge-neutral mono', text: '指纹 ' + setup.key_a_fingerprint_16 })
            : null
        ),
        el('div', { className: 'row-meta', text: keyStatusText })
      ),
      el('div', { className: 'row' },
        setup.key_a_fingerprint_16
          ? el('button', {
              type: 'button',
              className: 'btn btn-sm btn-soft',
              text: '复制指纹',
              onClick: () => copyText(setup.key_a_fingerprint_16, '已复制公钥短指纹')
            })
          : null,
        lockBtn
      )
    ),
    el('div', { className: 'row' },
      el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '重新运行配置向导',
        onClick: () => ctx.openWizard()
      }),
      setup.public_base_url
        ? el('button', {
            type: 'button',
            className: 'btn btn-soft',
            text: '复制对外地址',
            onClick: () => copyText(setup.public_base_url, '已复制对外访问地址')
          })
        : null,
      el('a', {
        className: 'btn btn-ghost',
        href: '/admin.html',
        text: '打开旧版精简运维页'
      })
    )
  ));
}

async function renderSettingsExperimentalTab(container) {
  clearEl(container);

  const toggleChk = el('input', {
    type: 'checkbox',
    checked: Boolean(ctx.experimentalLauncherEnabled),
    onChange: async (e) => {
      ctx.experimentalLauncherEnabled = e.target.checked;
      await renderLauncherMount();
    }
  });

  const launcherMount = el('div', { className: 'page-section' });

  container.appendChild(el('div', { className: 'card stack-sm' },
    el('label', { className: 'check-row' },
      toggleChk,
      el('strong', { text: '启用启动器首页与状态代理' })
    ),
    el('p', {
      className: 'card-desc',
      text: '面向未来独立启动器的服务器展示页与在线人数查询代理（实验性功能，默认隐藏，不影响常规更新同步）。'
    })
  ));
  container.appendChild(launcherMount);

  async function renderLauncherMount() {
    clearEl(launcherMount);
    if (!ctx.experimentalLauncherEnabled) {
      return;
    }
    await renderLauncherPage(launcherMount, ctx);
  }

  await renderLauncherMount();
}

async function renderModpackContainer(container) {
  clearEl(container);

  const tabsBar = el('div', { className: 'tabs-bar page-tabs' },
    MODPACK_TABS.map((t) => el('button', {
      type: 'button',
      className: 'tab-pill' + (ctx.modpackTab === t.id ? ' active' : ''),
      text: t.label,
      onClick: () => {
        if (ctx.modpackTab === t.id) return;
        ctx.modpackTab = t.id;
        writeHashRoute('modpack', ctx.modpackTab);
        renderModpackContainer(container);
      }
    }))
  );
  const tabMount = el('div', { className: 'page-section' });
  container.appendChild(tabsBar);
  container.appendChild(tabMount);

  if (ctx.modpackTab === 'branding') {
    await renderBrandingPage(tabMount, ctx);
  } else {
    await renderPackagingAndIgnoresView(tabMount, ctx);
  }
}

async function renderSettingsContainer(container) {
  await renderSettingsModeTab(container);
}

// ==================== Page Lifecycle & Routing ====================

async function loadActivePage() {
  runActivePageCleanup();
  const page = ctx.activePage;
  const container = document.getElementById('page-' + page);
  if (!container) return;
  updateUnpublishedBar();
  try {
    if (page === 'overview') {
      await renderOverviewPage(container);
    } else if (page === 'content') {
      await renderContentContainer(container);
    } else if (page === 'modpack') {
      await renderModpackContainer(container);
    } else if (page === 'publish') {
      await renderPublishPage(container, ctx);
      if (ctx.publishOptions && ctx.publishOptions.scrollToBootstrap) {
        ctx.publishOptions.scrollToBootstrap = false;
        const elTarget = document.getElementById('publish-bootstrap-section');
        if (elTarget) elTarget.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    } else if (page === 'settings') {
      await renderSettingsContainer(container);
    }
  } catch (e) {
    if (e.status !== 401) {
      showToast(e.message || '加载页面失败', 'err');
    }
  }
  updateUnpublishedBar();
}

function switchPage(pageId) {
  if (!PAGE_TITLES[pageId]) return;
  ctx.activePage = pageId;
  const tabForHash = pageId === 'content'
    ? ctx.contentTab
    : (pageId === 'modpack' ? ctx.modpackTab : '');
  writeHashRoute(pageId, tabForHash);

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
  ctx.uiProfile = loadUiProfile(setup && setup.mode);
  try {
    const br = await apiRequest('/api/workbench/branding', { method: 'GET' });
    ctx.packMeta = br.pack || null;
    updateTopbarAndSidebar();
  } catch (_) {}

  await ctx.refreshChangeSummary();

  // Apply initial hash route (defaults to overview)
  const initialRoute = parseHashRoute();
  if (initialRoute.page === 'content' && initialRoute.tab) ctx.contentTab = initialRoute.tab;
  if (initialRoute.page === 'modpack' && initialRoute.tab) ctx.modpackTab = initialRoute.tab;
  if (initialRoute.page === 'publish' && initialRoute.tab === 'bootstrap') {
    ctx.publishOptions = { scrollToBootstrap: true };
  }
  switchPage(initialRoute.page);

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

  window.addEventListener('hashchange', () => {
    if (suppressingHashChange) return;
    const shell = document.getElementById('app-shell');
    if (!shell || shell.classList.contains('hidden')) return;
    const route = parseHashRoute();
    if (route.page === 'content' && route.tab) ctx.contentTab = route.tab;
    if (route.page === 'modpack' && route.tab) ctx.modpackTab = route.tab;
    if (route.page === 'publish') {
      ctx.publishOptions = { scrollToBootstrap: route.tab === 'bootstrap' };
    }
    switchPage(route.page);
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

  ctx.on((eventName) => {
    if (eventName === 'brandingChanged') {
      updateTopbarAndSidebar();
      updateUnpublishedBar();
    } else if (eventName === 'setupChanged') {
      if (ctx.activePage === 'overview') {
        const overviewEl = document.getElementById('page-overview');
        if (overviewEl) renderOverviewPage(overviewEl);
      } else if (ctx.activePage === 'settings') {
        const settingsEl = document.getElementById('page-settings');
        if (settingsEl) renderSettingsContainer(settingsEl);
      }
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
