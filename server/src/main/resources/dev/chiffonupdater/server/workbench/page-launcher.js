import {
  apiRequest,
  clearEl,
  el,
  isValidHexColor,
  loaderDisplayName,
  loaderVersionPlaceholder,
  setStylesheetRuleVar,
  showToast,
  suggestJavaMajorForMcVersion
} from './api.js';

function brandingAssetPreviewUrl(relPath) {
  if (!relPath) return null;
  return '/api/workbench/branding/asset?path=' + encodeURIComponent(relPath);
}

function resolvePublicAssetUrl(setup, relPath) {
  if (!relPath) return '';
  const base = (setup && setup.public_base_url) ? setup.public_base_url.replace(/\/+$/, '') : '';
  const cleanRel = String(relPath).replace(/^\/+/, '');
  if (!base) return cleanRel;
  // Branding assets are published under pack root config/chiffon-updater/<name>
  const fileName = cleanRel.split('/').pop();
  return base + '/pack/config/chiffon-updater/' + encodeURIComponent(fileName);
}

function slugifyId(raw, fallback) {
  const cleaned = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return cleaned || fallback;
}

export async function renderLauncherPage(container, ctx) {
  const [launcherRes, brandingRes] = await Promise.all([
    apiRequest('/api/workbench/launcher', { method: 'GET' }),
    apiRequest('/api/workbench/branding', { method: 'GET' })
  ]);

  const setup = ctx.setup || {};
  const isProduction = setup.mode === 'production';
  const pack = brandingRes.pack || {};
  const branding = brandingRes.branding || {};
  const l = launcherRes.launcher || {};
  const st = launcherRes.status || {};

  const uploadedBrandingAssets = [];
  if (branding.logo_asset_rel_path) {
    uploadedBrandingAssets.push({ label: '品牌横版 Logo (' + branding.logo_asset_rel_path + ')', rel: branding.logo_asset_rel_path });
  }
  if (branding.icon_asset_rel_path) {
    uploadedBrandingAssets.push({ label: '品牌方形图标 (' + branding.icon_asset_rel_path + ')', rel: branding.icon_asset_rel_path });
  }
  for (const slide of (branding.slideshow && branding.slideshow.images ? branding.slideshow.images : [])) {
    uploadedBrandingAssets.push({ label: '幻灯片素材 (' + slide + ')', rel: slide });
  }

  const state = {
    enabled: !!l.enabled,
    serverId: l.server_id || '',
    displayName: l.display_name || pack.name || '',
    tagline: l.tagline || '',
    description: l.description || '',
    iconUrl: l.icon_url || '',
    bannerUrl: l.banner_url || '',
    accentColor: isValidHexColor(l.accent_color) ? l.accent_color : (isValidHexColor(branding.theme_accent) ? branding.theme_accent : '#2563eb'),
    gameHost: (l.game_endpoint && l.game_endpoint.host) || '',
    gamePort: (l.game_endpoint && l.game_endpoint.port) ? String(l.game_endpoint.port) : '25565',
    exposeStatusUrl: l.expose_status_url !== false,
    links: Array.isArray(l.links) ? l.links.map((x) => Object.assign({}, x)) : [],
    banners: Array.isArray(l.banners) ? l.banners.map((x) => Object.assign({}, x)) : [],
    profiles: Array.isArray(l.profiles)
      ? l.profiles.map((p) => ({
          id: p.id || '',
          name: p.name || '',
          channel: p.channel || 'stable',
          release_url: p.release_url || '',
          verify_url: p.verify_url || '',
          game_host: (p.game_endpoint && p.game_endpoint.host) || '',
          game_port: (p.game_endpoint && p.game_endpoint.port) ? String(p.game_endpoint.port) : '25565',
          minecraft_version: p.minecraft_version || '',
          loader_type: (p.loader && p.loader.type) || 'neoforge',
          loader_version: (p.loader && p.loader.version) || '',
          java_major: p.java_major ? String(p.java_major) : '',
          default_profile: !!p.default_profile
        }))
      : [],
    statusEnabled: st.enabled !== false,
    cacheTtlSeconds: Number(st.cache_ttl_seconds) || 20,
    targets: Array.isArray(st.targets)
      ? st.targets.map((t) => ({
          id: t.id || '',
          name: t.name || '',
          host: t.host || '',
          port: t.port ? String(t.port) : '25565',
          enabled: t.enabled !== false,
          primary: !!t.primary
        }))
      : [],
    probeResults: {},
    activePreviewProfileIdx: 0
  };

  clearEl(container);

  const leftCol = el('div', { className: 'stack-md' });
  const rightCol = el('div', { className: 'sticky-col stack-md' });
  const previewMount = el('div');
  const split = el('div', { className: 'split-branding' }, leftCol, rightCol);
  container.appendChild(split);

  const linksMount = el('div', { className: 'stack-sm' });
  const bannersMount = el('div', { className: 'stack-sm' });
  const profilesMount = el('div', { className: 'stack-sm' });
  const targetsMount = el('div', { className: 'stack-sm' });

  // ==================== Right Column: Live Launcher Home Card Preview ====================
  function renderPreview() {
    clearEl(previewMount);

    if (!state.enabled) {
      previewMount.appendChild(el('div', { className: 'card stack-md' },
        el('div', null,
          el('h3', { className: 'card-title', text: '启动器首页预览' }),
          el('p', { className: 'card-desc', text: '开启左侧「启用启动器首页」后，可在这里实时预览展示效果。' })
        ),
        el('div', { className: 'empty-state' },
          el('strong', { text: '启动器首页当前未启用' }),
          el('span', { text: '勾选左侧开关后，下方设置项与实时预览卡片将同步激活。' })
        )
      ));
      return;
    }

    const safeAccent = isValidHexColor(state.accentColor) ? state.accentColor : '#2563eb';
    const card = el('div', { className: 'launcher-preview-card' });
    setStylesheetRuleVar('.launcher-preview-card', '--launcher-accent', safeAccent);

    const hero = el('div', { className: 'launcher-preview-hero' });
    const bannerSrc = findLocalPreviewUrl(state.bannerUrl);
    if (bannerSrc) {
      hero.appendChild(el('img', { className: 'launcher-preview-banner-img', src: bannerSrc, alt: 'Banner 预览' }));
    }

    const brandTitle = state.displayName || pack.name || '我的服务器';
    const taglineText = state.tagline || '欢迎来到服务器 · 启动器首页预览';
    const joinAddr = state.gameHost
      ? (state.gameHost + (state.gamePort && state.gamePort !== '25565' ? (':' + state.gamePort) : ''))
      : '未填写对外进服地址';

    // Aggregate latest probe result for live preview pill
    let previewStatusText = state.statusEnabled ? '在线状态查询已开启' : '在线状态查询已关闭';
    let previewStatusOnline = false;
    const primaryTarget = state.targets.find((t) => t.primary && t.enabled) || state.targets.find((t) => t.enabled);
    if (primaryTarget && state.probeResults[primaryTarget.id]) {
      const pr = state.probeResults[primaryTarget.id];
      if (pr.reachable) {
        previewStatusOnline = true;
        previewStatusText = '在线 ' + pr.online_players + ' / ' + pr.max_players + ' · ' + pr.latency_ms + ' ms';
      } else {
        previewStatusText = '探测离线 (' + (pr.error_code || 'UNREACHABLE') + ')';
      }
    }

    const iconSrc = findLocalPreviewUrl(state.iconUrl) || (branding.icon_asset_rel_path ? brandingAssetPreviewUrl(branding.icon_asset_rel_path) : null);
    const iconBadge = iconSrc
      ? el('img', { className: 'launcher-preview-icon-img', src: iconSrc, alt: 'Icon' })
      : el('div', { className: 'launcher-preview-icon-fallback', text: brandTitle.slice(0, 1).toUpperCase() });

    hero.appendChild(el('div', { className: 'launcher-preview-hero-inner' },
      el('div', { className: 'launcher-preview-top-row' },
        el('div', { className: 'launcher-preview-brand' },
          iconBadge,
          el('div', null,
            el('div', { className: 'launcher-preview-title', text: brandTitle }),
            el('div', { className: 'launcher-preview-tagline', text: taglineText })
          )
        ),
        el('span', {
          className: previewStatusOnline ? 'launcher-status-pill is-online' : 'launcher-status-pill',
          text: previewStatusText
        })
      ),
      el('div', { className: 'launcher-preview-meta-row' },
        el('span', { className: 'launcher-meta-chip mono', text: '进服地址：' + joinAddr }),
        state.serverId ? el('span', { className: 'launcher-meta-chip mono', text: 'ID: ' + state.serverId }) : null,
        el('span', {
          className: state.enabled ? 'launcher-meta-chip is-accent' : 'launcher-meta-chip',
          text: state.enabled ? 'L0 已启用' : 'L0 未启用'
        })
      )
    ));
    card.appendChild(hero);

    const body = el('div', { className: 'launcher-preview-body stack-sm' });
    if (state.description) {
      body.appendChild(el('div', { className: 'launcher-preview-desc', text: state.description }));
    }

    // Profiles switcher preview
    const effectiveProfiles = state.profiles.length > 0
      ? state.profiles
      : [{
          id: 'default',
          name: pack.name || '默认主频道',
          channel: pack.channel || 'stable',
          minecraft_version: pack.minecraft_version || pack.mc_version || '1.21.1',
          loader_type: (pack.loader && pack.loader.type) || 'neoforge',
          loader_version: (pack.loader && pack.loader.version) || pack.neoforge_version || '',
          default_profile: true
        }];
    if (state.activePreviewProfileIdx >= effectiveProfiles.length) {
      state.activePreviewProfileIdx = 0;
    }

    const profBar = el('div', { className: 'launcher-profile-pills' },
      effectiveProfiles.map((p, idx) => el('button', {
        type: 'button',
        className: 'launcher-profile-pill' + (idx === state.activePreviewProfileIdx ? ' active' : ''),
        text: (p.name || p.id || ('频道 ' + (idx + 1))) + (p.default_profile ? ' ★' : ''),
        onClick: () => {
          state.activePreviewProfileIdx = idx;
          renderPreview();
        }
      }))
    );
    const activeProf = effectiveProfiles[state.activePreviewProfileIdx];
    const profSummary = 'MC ' + (activeProf.minecraft_version || '任意')
      + ' · ' + loaderDisplayName(activeProf.loader_type)
      + (activeProf.loader_type !== 'vanilla' && activeProf.loader_version ? (' ' + activeProf.loader_version) : '')
      + ' · 频道 ' + (activeProf.channel || 'stable');

    body.appendChild(el('div', { className: 'stack-sm' },
      el('div', { className: 'launcher-preview-section-label', text: '可用服务器频道' }),
      profBar,
      el('div', { className: 'launcher-preview-prof-meta mono', text: profSummary })
    ));

    // Banners preview
    if (state.banners.length > 0) {
      const bRow = el('div', { className: 'launcher-banner-strip' },
        state.banners.slice(0, 3).map((b) => el('div', { className: 'launcher-banner-mini' },
          el('strong', { text: b.title || b.id || '活动横幅' }),
          b.subtitle ? el('span', { text: b.subtitle }) : null
        ))
      );
      body.appendChild(bRow);
    }

    // Links preview
    if (state.links.length > 0) {
      body.appendChild(el('div', { className: 'launcher-links-row' },
        state.links.map((lk) => el('span', { className: 'launcher-link-chip', text: lk.label || lk.id || '链接' }))
      ));
    }

    body.appendChild(el('div', { className: 'launcher-preview-cta-row' },
      el('span', { className: 'muted-sm', text: '在线状态仅用于展示，不参与更新校验' }),
      el('button', { type: 'button', className: 'launcher-preview-play-btn', text: '校验并启动游戏', disabled: true })
    ));
    card.appendChild(body);

    previewMount.appendChild(el('div', { className: 'card stack-md' },
      el('div', null,
        el('h3', { className: 'card-title', text: '启动器首页预览' }),
        el('p', { className: 'card-desc', text: '实时预览服务器信息卡片在启动器中的展示效果。' })
      ),
      card
    ));
  }

  function findLocalPreviewUrl(urlStr) {
    if (!urlStr) return null;
    const matched = uploadedBrandingAssets.find((a) => {
      const resolved = resolvePublicAssetUrl(setup, a.rel);
      return urlStr === a.rel || (resolved && urlStr === resolved);
    });
    return matched ? brandingAssetPreviewUrl(matched.rel) : null;
  }

  rightCol.appendChild(previewMount);

  // ==================== Left Column Card 1: L0 Static Server Home Editor ====================
  const accentPicker = el('input', {
    type: 'color',
    value: state.accentColor,
    onInput: (e) => {
      state.accentColor = e.target.value;
      accentHexInput.value = e.target.value;
      accentHexInput.classList.remove('input-invalid');
      renderPreview();
    }
  });
  const accentHexInput = el('input', {
    type: 'text',
    value: state.accentColor,
    placeholder: '#2563eb',
    onInput: (e) => {
      const v = e.target.value.trim();
      state.accentColor = v;
      if (isValidHexColor(v)) {
        accentHexInput.classList.remove('input-invalid');
        accentPicker.value = v;
        renderPreview();
      } else {
        accentHexInput.classList.add('input-invalid');
      }
    }
  });

  const iconUrlInput = el('input', {
    type: 'url',
    value: state.iconUrl,
    placeholder: '图标 URL（主源允许签名 HTTP，外部链接强制 HTTPS）',
    onInput: (e) => { state.iconUrl = e.target.value.trim(); renderPreview(); }
  });
  const bannerUrlInput = el('input', {
    type: 'url',
    value: state.bannerUrl,
    placeholder: '首页头图 URL（可从下方品牌素材快捷填充）',
    onInput: (e) => { state.bannerUrl = e.target.value.trim(); renderPreview(); }
  });

  function makeAssetPicker(targetInput, assignFn) {
    if (uploadedBrandingAssets.length === 0) return null;
    const sel = el('select', {
      onChange: (e) => {
        if (!e.target.value) return;
        const pubUrl = resolvePublicAssetUrl(setup, e.target.value);
        targetInput.value = pubUrl;
        assignFn(pubUrl);
        renderPreview();
        e.target.value = '';
      }
    },
      el('option', { value: '', text: '-- 快速填入已上传的品牌素材 --' }),
      uploadedBrandingAssets.map((a) => el('option', { value: a.rel, text: a.label }))
    );
    return sel;
  }

  const l0StatusBadge = el('span', {
    className: state.enabled ? 'badge badge-green' : 'badge badge-neutral',
    text: state.enabled ? '已启用' : '未启用'
  });

  const l0FieldsWrap = el('div', { className: 'stack-md' },
    el('label', { className: 'check-row' },
      el('input', {
        type: 'checkbox',
        checked: state.exposeStatusUrl,
        onChange: (e) => { state.exposeStatusUrl = e.target.checked; }
      }),
      el('span', { text: '在首页配置中同时声明在线状态查询接口' })
    ),
    el('div', { className: 'split-2' },
      el('div', { className: 'field' },
        el('label', { text: '服务器唯一标识' }),
        el('input', {
          type: 'text',
          value: state.serverId,
          placeholder: '留空自动从整合包名生成，如 my-survival-smp',
          onInput: (e) => { state.serverId = e.target.value.trim(); renderPreview(); }
        })
      ),
      el('div', { className: 'field' },
        el('label', { text: '服务器展示名称' }),
        el('input', {
          type: 'text',
          value: state.displayName,
          placeholder: '例如：雪纺小镇 · 科技魔法生存服',
          onInput: (e) => { state.displayName = e.target.value; renderPreview(); }
        })
      ),
      el('div', { className: 'field' },
        el('label', { text: '一句话标语' }),
        el('input', {
          type: 'text',
          value: state.tagline,
          placeholder: '例如：原味长期公益周目',
          onInput: (e) => { state.tagline = e.target.value; renderPreview(); }
        })
      ),
      el('div', { className: 'field' },
        el('label', { text: '主题强调色' }),
        el('div', { className: 'color-row' }, accentPicker, accentHexInput)
      ),
      el('div', { className: 'field' },
        el('label', { text: '对外进服主机地址' }),
        el('input', {
          type: 'text',
          value: state.gameHost,
          placeholder: '例如 play.example.com',
          onInput: (e) => { state.gameHost = e.target.value.trim(); renderPreview(); }
        })
      ),
      el('div', { className: 'field' },
        el('label', { text: '对外进服端口' }),
        el('input', {
          type: 'number',
          min: '1',
          max: '65535',
          value: state.gamePort,
          onInput: (e) => { state.gamePort = e.target.value.trim(); renderPreview(); }
        })
      )
    ),
    el('div', { className: 'field' },
      el('label', { text: '服务器简介' }),
      el('textarea', {
        value: state.description,
        placeholder: '向新玩家介绍你的服务器特色、开荒时间或社群氛围…',
        onInput: (e) => { state.description = e.target.value; renderPreview(); }
      })
    ),
    el('div', { className: 'split-2' },
      el('div', { className: 'field' },
        el('label', { text: '图标地址' }),
        iconUrlInput,
        makeAssetPicker(iconUrlInput, (v) => { state.iconUrl = v; })
      ),
      el('div', { className: 'field' },
        el('label', { text: '首页横幅头图地址' }),
        bannerUrlInput,
        makeAssetPicker(bannerUrlInput, (v) => { state.bannerUrl = v; })
      )
    )
  );

  let linksCardEl = null;
  let profilesCardEl = null;

  function applySectionDisabled(sectionNode, disabled) {
    if (!sectionNode) return;
    sectionNode.classList.toggle('is-disabled-section', disabled);
    sectionNode.querySelectorAll('input, select, textarea, button').forEach((ctrl) => {
      ctrl.disabled = disabled;
    });
  }

  function syncL0EnabledState() {
    l0StatusBadge.className = state.enabled ? 'badge badge-green' : 'badge badge-neutral';
    l0StatusBadge.textContent = state.enabled ? '已启用' : '未启用';
    applySectionDisabled(l0FieldsWrap, !state.enabled);
    if (state.enabled) {
      if (linksCardEl) linksCardEl.classList.remove('is-disabled-section');
      if (profilesCardEl) profilesCardEl.classList.remove('is-disabled-section');
      applySectionDisabled(linksCardEl, false);
      applySectionDisabled(profilesCardEl, false);
      renderProfiles();
    } else {
      applySectionDisabled(linksCardEl, true);
      applySectionDisabled(profilesCardEl, true);
    }
    renderPreview();
  }

  leftCol.appendChild(el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '启动器首页信息' }),
        el('p', {
          className: 'card-desc',
          text: '启用后发版将同时生成启动器首页展示信息；未启用时不会输出相关文件。'
        })
      ),
      l0StatusBadge
    ),
    el('details', { className: 'subcard details-card' },
      el('summary', { text: '了解更多：签名与发布方式' }),
      el('div', {
        className: 'details-body muted-sm',
        text: isProduction
          ? '专业生产模式下，首页文档会随待签名发布包一起导出，由本机工具使用 --launcher 离线签名。'
          : '单机穿透模式下，发布新版本时会自动使用本机发版保护完成签名。'
      })
    ),
    el('label', { className: 'check-row' },
      el('input', {
        type: 'checkbox',
        checked: state.enabled,
        onChange: (e) => {
          state.enabled = e.target.checked;
          syncL0EnabledState();
        }
      }),
      el('strong', { text: '启用启动器首页' })
    ),
    l0FieldsWrap
  ));

  // ==================== Left Column Card 2: Links & Banners ====================
  function renderLinks() {
    clearEl(linksMount);
    if (state.links.length === 0) {
      linksMount.appendChild(el('div', { className: 'empty-state', text: '暂未添加社群外链（官网 / Wiki / QQ 群页 / Discord）。外部链接强制要求 https://。' }));
      return;
    }
    state.links.forEach((lk, idx) => {
      linksMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'row-between' },
          el('strong', { text: '链接 #' + (idx + 1) }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-danger-soft',
            text: '删除',
            onClick: () => {
              state.links.splice(idx, 1);
              renderLinks();
              renderPreview();
            }
          })
        ),
        el('div', { className: 'grid-3' },
          el('div', { className: 'field' },
            el('label', { text: '标识' }),
            el('input', { type: 'text', value: lk.id || '', placeholder: 'wiki', onInput: (e) => { lk.id = e.target.value.trim(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '显示名称' }),
            el('input', { type: 'text', value: lk.label || '', placeholder: '服务器 Wiki', onInput: (e) => { lk.label = e.target.value; renderPreview(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '跳转地址（需 https://）' }),
            el('input', { type: 'url', value: lk.url || '', placeholder: 'https://wiki.example.com', onInput: (e) => { lk.url = e.target.value.trim(); } })
          )
        )
      ));
    });
  }

  function renderBanners() {
    clearEl(bannersMount);
    if (state.banners.length === 0) {
      bannersMount.appendChild(el('div', { className: 'empty-state', text: '暂未添加首页活动轮播 Banner（可选）。' }));
      return;
    }
    state.banners.forEach((b, idx) => {
      bannersMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'row-between' },
          el('strong', { text: '活动轮播 #' + (idx + 1) }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-danger-soft',
            text: '删除',
            onClick: () => {
              state.banners.splice(idx, 1);
              renderBanners();
              renderPreview();
            }
          })
        ),
        el('div', { className: 'split-2' },
          el('div', { className: 'field' },
            el('label', { text: '标识' }),
            el('input', { type: 'text', value: b.id || '', placeholder: 'season-3', onInput: (e) => { b.id = e.target.value.trim(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '标题' }),
            el('input', { type: 'text', value: b.title || '', placeholder: '第三周目启航活动', onInput: (e) => { b.title = e.target.value; renderPreview(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '副标题' }),
            el('input', { type: 'text', value: b.subtitle || '', placeholder: '双倍建筑赛现已开启', onInput: (e) => { b.subtitle = e.target.value; renderPreview(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '图片地址' }),
            el('input', { type: 'url', value: b.image_url || '', placeholder: 'https://dl.example.com/banner.webp', onInput: (e) => { b.image_url = e.target.value.trim(); } })
          )
        ),
        el('div', { className: 'field' },
          el('label', { text: '点击跳转链接（可选，需 https://）' }),
          el('input', { type: 'url', value: b.link_url || '', placeholder: 'https://example.com/events', onInput: (e) => { b.link_url = e.target.value.trim(); } })
        )
      ));
    });
  }

  linksCardEl = el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '社群外链与首页活动轮播' }),
        el('p', { className: 'card-desc', text: '添加官网、Wiki 或活动横幅，所有外部跳转链接需使用 https://。' })
      ),
      el('div', { className: 'row' },
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '+ 添加外链',
          onClick: () => {
            state.links.push({ id: 'link-' + (state.links.length + 1), label: '', url: '' });
            renderLinks();
            renderPreview();
          }
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '+ 添加活动横幅',
          onClick: () => {
            state.banners.push({ id: 'banner-' + (state.banners.length + 1), title: '', subtitle: '', image_url: '', link_url: '' });
            renderBanners();
            renderPreview();
          }
        })
      )
    ),
    el('strong', { text: '社群外链' }),
    linksMount,
    el('strong', { text: '首页活动轮播' }),
    bannersMount
  );
  leftCol.appendChild(linksCardEl);

  // ==================== Left Column Card 3: Multi-Profile Manager ====================
  function syncDefaultProfileFromWorkspace() {
    const pubBase = (setup.public_base_url || '').replace(/\/+$/, '');
    const releaseUrl = pubBase ? (pubBase + '/pack/release.json') : '';
    const verifyUrl = pubBase ? (pubBase + '/pack/handshake') : '';
    const mcVer = pack.minecraft_version || pack.mc_version || '1.21.1';
    const lType = (pack.loader && pack.loader.type) || 'neoforge';
    const lVer = (pack.loader && pack.loader.version !== undefined) ? pack.loader.version : (pack.neoforge_version || '');
    const jMaj = pack.java_major ? String(pack.java_major) : String(suggestJavaMajorForMcVersion(mcVer));

    const existingIdx = state.profiles.findIndex((p) => p.default_profile);
    const profObj = {
      id: slugifyId(pack.channel || 'main', 'main'),
      name: pack.name || '主频道',
      channel: pack.channel || 'stable',
      release_url: releaseUrl,
      verify_url: verifyUrl,
      game_host: state.gameHost || '',
      game_port: state.gamePort || '25565',
      minecraft_version: mcVer,
      loader_type: lType,
      loader_version: lVer,
      java_major: jMaj,
      default_profile: true
    };
    if (existingIdx >= 0) {
      state.profiles[existingIdx] = Object.assign(state.profiles[existingIdx], profObj);
    } else {
      state.profiles.forEach((p) => { p.default_profile = false; });
      state.profiles.unshift(profObj);
    }
    renderProfiles();
    renderPreview();
    showToast('已从当前工作区同步默认 Profile', 'ok');
  }

  function renderProfiles() {
    clearEl(profilesMount);
    if (state.profiles.length === 0) {
      profilesMount.appendChild(el('div', {
        className: 'empty-state',
        text: '未手工配置额外频道时，发布流水线会自动将当前工作区导出为默认 Profile；如需挂载正式服 / 测试服 / 活动服，可点击上方同步或添加。'
      }));
      return;
    }
    state.profiles.forEach((p, idx) => {
      const defChk = el('input', {
        type: 'checkbox',
        checked: !!p.default_profile,
        onChange: (e) => {
          if (e.target.checked) {
            state.profiles.forEach((item, i) => { item.default_profile = (i === idx); });
          } else {
            p.default_profile = false;
          }
          renderProfiles();
          renderPreview();
        }
      });

      profilesMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'row-between' },
          el('div', { className: 'row' },
            el('strong', { text: 'Profile #' + (idx + 1) + (p.name ? (' · ' + p.name) : '') }),
            p.default_profile ? el('span', { className: 'badge badge-blue', text: '默认频道' }) : null
          ),
          el('div', { className: 'row' },
            el('label', { className: 'check-row' }, defChk, el('span', { text: '设为默认' })),
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-danger-soft',
              text: '删除',
              onClick: () => {
                state.profiles.splice(idx, 1);
                renderProfiles();
                renderPreview();
              }
            })
          )
        ),
        el('div', { className: 'grid-3' },
          el('div', { className: 'field' },
            el('label', { text: '频道标识 *' }),
            el('input', { type: 'text', value: p.id, placeholder: 'main / beta / event', onInput: (e) => { p.id = e.target.value.trim(); renderPreview(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '展示名称 *' }),
            el('input', { type: 'text', value: p.name, placeholder: '正式服 / 测试服', onInput: (e) => { p.name = e.target.value; renderPreview(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '发布通道' }),
            el('input', { type: 'text', value: p.channel, placeholder: 'stable / beta', onInput: (e) => { p.channel = e.target.value.trim(); renderPreview(); } })
          )
        ),
        el('div', { className: 'split-2' },
          el('div', { className: 'field' },
            el('label', { text: '清单地址 *' }),
            el('input', { type: 'url', value: p.release_url, placeholder: 'https://dl.example.com/pack/release.json', onInput: (e) => { p.release_url = e.target.value.trim(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '握手地址（可选）' }),
            el('input', { type: 'url', value: p.verify_url, placeholder: 'https://hs.example.com/pack/handshake', onInput: (e) => { p.verify_url = e.target.value.trim(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: 'Minecraft 版本' }),
            el('input', { type: 'text', value: p.minecraft_version, placeholder: '1.21.1 / 1.20.1 / 1.7.10', onInput: (e) => { p.minecraft_version = e.target.value.trim(); renderPreview(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '加载器类型与版本' }),
            el('div', { className: 'row' },
              el('select', {
                onChange: (e) => {
                  const nextL = e.target.value;
                  if (nextL !== p.loader_type) {
                    p.loader_type = nextL;
                    p.loader_version = '';
                  }
                  renderProfiles();
                  renderPreview();
                }
              },
                el('option', { value: 'neoforge', text: 'NeoForge', selected: p.loader_type === 'neoforge' }),
                el('option', { value: 'forge', text: 'Forge', selected: p.loader_type === 'forge' }),
                el('option', { value: 'fabric', text: 'Fabric', selected: p.loader_type === 'fabric' }),
                el('option', { value: 'vanilla', text: 'Vanilla', selected: p.loader_type === 'vanilla' })
              ),
              el('input', {
                type: 'text',
                value: p.loader_type === 'vanilla' ? '' : p.loader_version,
                disabled: p.loader_type === 'vanilla',
                placeholder: loaderVersionPlaceholder(p.loader_type),
                onInput: (e) => { p.loader_version = e.target.value.trim(); renderPreview(); }
              })
            )
          ),
          el('div', { className: 'field' },
            el('label', { text: '独立进服地址（可选）' }),
            el('input', { type: 'text', value: p.game_host, placeholder: '留空继承上方进服地址', onInput: (e) => { p.game_host = e.target.value.trim(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '独立进服端口 / 推荐 Java' }),
            el('div', { className: 'row' },
              el('input', { type: 'number', min: '1', max: '65535', value: p.game_port, placeholder: '25565', onInput: (e) => { p.game_port = e.target.value.trim(); } }),
              el('input', { type: 'number', min: '8', max: '99', value: p.java_major, placeholder: 'Java 版本', onInput: (e) => { p.java_major = e.target.value.trim(); } })
            )
          )
        )
      ));
    });
  }

  profilesCardEl = el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '多频道管理' }),
        el('p', { className: 'card-desc', text: '可在同一服务器下挂载正式服、测试服或活动服等多个整合包通道。' })
      ),
      el('div', { className: 'row' },
        el('button', { type: 'button', className: 'btn btn-sm btn-soft', text: '同步当前工作区为默认', onClick: syncDefaultProfileFromWorkspace }),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-primary',
          text: '+ 添加频道',
          onClick: () => {
            state.profiles.push({
              id: 'channel-' + (state.profiles.length + 1),
              name: '',
              channel: 'beta',
              release_url: '',
              verify_url: '',
              game_host: '',
              game_port: '25565',
              minecraft_version: pack.minecraft_version || pack.mc_version || '1.21.1',
              loader_type: (pack.loader && pack.loader.type) || 'neoforge',
              loader_version: (pack.loader && pack.loader.version) || '',
              java_major: '',
              default_profile: state.profiles.length === 0
            });
            renderProfiles();
            renderPreview();
          }
        })
      )
    ),
    profilesMount
  );
  leftCol.appendChild(profilesCardEl);

  // ==================== Left Column Card 4: Online Status Query (Experimental) ====================
  function renderTargets() {
    clearEl(targetsMount);
    if (state.targets.length === 0) {
      targetsMount.appendChild(el('div', {
        className: 'empty-state',
        text: '暂未添加服务器地址'
      }));
      return;
    }

    state.targets.forEach((t, idx) => {
      const diagBox = el('div', { className: 'stack-sm' });
      const renderDiag = () => {
        clearEl(diagBox);
        const pr = state.probeResults[t.id || ('idx-' + idx)];
        if (!pr) return;
        if (pr.reachable) {
          diagBox.appendChild(el('div', { className: 'callout success-callout' },
            el('div', {
              className: 'row-between',
              text: ''
            },
              el('strong', { text: '✓ SLP 连通成功 · 在线 ' + pr.online_players + ' / ' + pr.max_players + ' · 延迟 ' + pr.latency_ms + ' ms' }),
              el('span', { className: 'badge badge-green mono', text: (pr.version || 'MC') + ' (proto ' + pr.protocol_version + ')' })
            ),
            el('div', { className: 'row-meta', text: 'MOTD：' + (pr.motd || '（空）') + ' · 本次探测总耗时 ' + pr.probe_elapsed_ms + ' ms' })
          ));
        } else {
          diagBox.appendChild(el('div', { className: 'callout danger-callout' },
            el('strong', { text: '✗ SLP 探测失败 · 错误码：' + (pr.error_code || 'UNREACHABLE') }),
            el('div', { className: 'row-meta', text: '耗时 ' + (pr.probe_elapsed_ms || 0) + ' ms · 请核对内网/公网游戏服主机、TCP 端口与防火墙设置。' })
          ));
        }
      };
      renderDiag();

      const testBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-soft',
        text: '一键连通性测试',
        onClick: async () => {
          if (!t.host || !t.host.trim()) {
            showToast('请先填写探测目标主机地址 (host)', 'warn');
            return;
          }
          const portNum = Number.parseInt(t.port, 10);
          if (!Number.isFinite(portNum) || portNum < 1 || portNum > 65535) {
            showToast('端口必须为 1 ~ 65535 之间的整数', 'err');
            return;
          }
          try {
            testBtn.disabled = true;
            testBtn.textContent = '探测中…';
            const res = await apiRequest('/api/workbench/status/test', {
              method: 'POST',
              json: { host: t.host.trim(), port: portNum }
            });
            state.probeResults[t.id || ('idx-' + idx)] = res;
            renderDiag();
            renderPreview();
            showToast(res.reachable ? ('探测成功：' + res.online_players + '/' + res.max_players + ' 在线') : ('探测未连通：' + res.error_code), res.reachable ? 'ok' : 'warn');
          } catch (e) {
            showToast(e.message, 'err');
          } finally {
            testBtn.disabled = false;
            testBtn.textContent = '一键连通性测试';
          }
        }
      });

      targetsMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'row-between' },
          el('div', { className: 'row' },
            el('strong', { text: '服务器地址 #' + (idx + 1) }),
            t.primary ? el('span', { className: 'badge badge-blue', text: '主入口' }) : null,
            !t.enabled ? el('span', { className: 'badge badge-neutral', text: '已停用' }) : null
          ),
          el('div', { className: 'row' },
            testBtn,
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-danger-soft',
              text: '删除',
              onClick: () => {
                state.targets.splice(idx, 1);
                renderTargets();
                renderPreview();
              }
            })
          )
        ),
        el('div', { className: 'split-2' },
          el('div', { className: 'field' },
            el('label', { text: '目标标识 *' }),
            el('input', { type: 'text', value: t.id, placeholder: 'proxy / survival-1', onInput: (e) => { t.id = e.target.value.trim(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '对外显示名称 *' }),
            el('input', { type: 'text', value: t.name, placeholder: '主群组入口 / 生存一区', onInput: (e) => { t.name = e.target.value; } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '后端服务器地址（仅服务端使用）*' }),
            el('input', { type: 'text', value: t.host, placeholder: '127.0.0.1 或内网 IP', onInput: (e) => { t.host = e.target.value.trim(); } })
          ),
          el('div', { className: 'field' },
            el('label', { text: '游戏服端口 *' }),
            el('input', { type: 'number', min: '1', max: '65535', value: t.port, placeholder: '25565', onInput: (e) => { t.port = e.target.value.trim(); } })
          )
        ),
        el('div', { className: 'row' },
          el('label', { className: 'check-row' },
            el('input', { type: 'checkbox', checked: !!t.enabled, onChange: (e) => { t.enabled = e.target.checked; renderTargets(); renderPreview(); } }),
            el('span', { text: '启用查询' })
          ),
          el('label', { className: 'check-row' },
            el('input', { type: 'checkbox', checked: !!t.primary, onChange: (e) => { t.primary = e.target.checked; renderTargets(); renderPreview(); } }),
            el('span', { text: '标记为主入口（多子服群组仅汇总主入口人数）' })
          )
        ),
        diagBox
      ));
    });
  }

  leftCol.appendChild(el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '在线状态查询（实验性）' }),
        el('p', { className: 'card-desc', text: '定时查询游戏服在线人数与延迟并缓存，避免高频请求直接打到游戏服。' })
      ),
      el('button', {
        type: 'button',
        className: 'btn btn-sm btn-primary',
        text: '+ 添加服务器地址',
        onClick: () => {
          state.targets.push({
            id: state.targets.length === 0 ? 'main' : ('node-' + (state.targets.length + 1)),
            name: state.targets.length === 0 ? '主服务器' : ('子服 ' + state.targets.length),
            host: '127.0.0.1',
            port: '25565',
            enabled: true,
            primary: state.targets.length === 0
          });
          renderTargets();
          renderPreview();
        }
      })
    ),
    el('div', {
      className: 'callout info-callout',
      text: '状态接口仅用于展示在线人数与延迟，不参与更新校验。'
    }),
    el('div', { className: 'split-2' },
      el('label', { className: 'check-row' },
        el('input', {
          type: 'checkbox',
          checked: state.statusEnabled,
          onChange: (e) => { state.statusEnabled = e.target.checked; renderPreview(); }
        }),
        el('strong', { text: '启用在线状态查询接口' })
      ),
      el('div', { className: 'field' },
        el('label', { text: '状态缓存时长（5 ~ 120 秒，默认 20 秒）' }),
        el('input', {
          type: 'number',
          min: '5',
          max: '120',
          value: String(state.cacheTtlSeconds),
          onInput: (e) => {
            const n = Number.parseInt(e.target.value, 10);
            if (Number.isFinite(n)) state.cacheTtlSeconds = n;
          }
        })
      )
    ),
    targetsMount
  ));

  // ==================== Save Action Bar ====================
  const saveBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: '保存启动器首页与状态设置',
    onClick: async () => {
      if (!isValidHexColor(state.accentColor)) {
        showToast('主题强调色格式必须为 #RRGGBB（例如 #2563eb）', 'err');
        return;
      }
      if (!Number.isFinite(state.cacheTtlSeconds) || state.cacheTtlSeconds < 5 || state.cacheTtlSeconds > 120) {
        showToast('缓存 TTL 必须在 5 ~ 120 秒之间', 'err');
        return;
      }

      let gameEndpoint = null;
      if (state.gameHost.trim()) {
        const gp = Number.parseInt(state.gamePort, 10) || 25565;
        if (gp < 1 || gp > 65535) {
          showToast('对外进服端口必须在 1 ~ 65535 之间', 'err');
          return;
        }
        gameEndpoint = { host: state.gameHost.trim(), port: gp };
      }

      const cleanLinks = [];
      for (const lk of state.links) {
        if (!lk.id && !lk.label && !lk.url) continue;
        if (!lk.id || !lk.label || !lk.url) {
          showToast('请完整填写每条社群外链的标识、名称和 HTTPS 链接', 'err');
          return;
        }
        cleanLinks.push({ id: lk.id.trim(), label: lk.label.trim(), url: lk.url.trim() });
      }

      const cleanBanners = [];
      for (const b of state.banners) {
        if (!b.id && !b.title && !b.image_url) continue;
        if (!b.id || !b.title || !b.image_url) {
          showToast('请完整填写每个轮播 Banner 的标识、标题和图片 URL', 'err');
          return;
        }
        cleanBanners.push({
          id: b.id.trim(),
          title: b.title.trim(),
          subtitle: (b.subtitle || '').trim(),
          image_url: b.image_url.trim(),
          link_url: (b.link_url || '').trim() || null
        });
      }

      const cleanProfiles = [];
      for (const p of state.profiles) {
        if (!p.id && !p.name && !p.release_url) continue;
        if (!p.id || !p.release_url) {
          showToast('每个 Profile 必须填写 ID 与 release_url', 'err');
          return;
        }
        const profOut = {
          id: p.id.trim(),
          name: (p.name || p.id).trim(),
          channel: (p.channel || 'stable').trim(),
          release_url: p.release_url.trim(),
          verify_url: (p.verify_url || '').trim() || null,
          minecraft_version: (p.minecraft_version || '').trim() || null,
          loader: {
            type: p.loader_type || 'neoforge',
            version: p.loader_type === 'vanilla' ? '' : (p.loader_version || '').trim()
          },
          default_profile: !!p.default_profile
        };
        if (p.game_host && p.game_host.trim()) {
          profOut.game_endpoint = {
            host: p.game_host.trim(),
            port: Number.parseInt(p.game_port, 10) || 25565
          };
        }
        if (p.java_major) {
          const jm = Number.parseInt(p.java_major, 10);
          if (Number.isFinite(jm) && jm > 0) profOut.java_major = jm;
        }
        cleanProfiles.push(profOut);
      }

      const cleanTargets = [];
      for (const t of state.targets) {
        if (!t.id || !t.host) {
          showToast('每个 SLP 探测目标必须填写目标 ID 与后端主机地址', 'err');
          return;
        }
        const tp = Number.parseInt(t.port, 10) || 25565;
        if (tp < 1 || tp > 65535) {
          showToast('探测目标端口必须在 1 ~ 65535 之间', 'err');
          return;
        }
        cleanTargets.push({
          id: t.id.trim(),
          name: (t.name || t.id).trim(),
          host: t.host.trim(),
          port: tp,
          mode: 'slp',
          enabled: !!t.enabled,
          primary: !!t.primary
        });
      }

      try {
        saveBtn.disabled = true;
        await apiRequest('/api/workbench/launcher', {
          method: 'PUT',
          json: {
            launcher: {
              enabled: state.enabled,
              server_id: state.serverId || null,
              display_name: state.displayName || null,
              tagline: state.tagline,
              description: state.description,
              icon_url: state.iconUrl || null,
              banner_url: state.bannerUrl || null,
              accent_color: state.accentColor,
              game_endpoint: gameEndpoint,
              links: cleanLinks,
              banners: cleanBanners,
              profiles: cleanProfiles,
              expose_status_url: state.exposeStatusUrl
            },
            status: {
              enabled: state.statusEnabled,
              cache_ttl_seconds: state.cacheTtlSeconds,
              targets: cleanTargets
            }
          }
        });
        showToast('启动器首页与在线状态设置已保存', 'ok');
        if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('launcher');
        await renderLauncherPage(container, ctx);
      } catch (e) {
        showToast(e.message, 'err');
      } finally {
        saveBtn.disabled = false;
      }
    }
  });

  leftCol.appendChild(el('div', { className: 'row' }, saveBtn));

  renderLinks();
  renderBanners();
  renderProfiles();
  renderTargets();
  syncL0EnabledState();
}
