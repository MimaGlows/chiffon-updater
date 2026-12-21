import {
  apiRequest,
  clearEl,
  createLoaderVersionControl,
  el,
  isValidHexColor,
  loaderDisplayName,
  setStylesheetRuleVar,
  showToast,
  suggestJavaMajorForMcVersion,
  uploadBinary
} from './api.js';

function assetUrl(relPath) {
  if (!relPath) return null;
  return '/api/workbench/branding/asset?path=' + encodeURIComponent(relPath);
}

export async function renderBrandingPage(container, ctx) {
  const res = await apiRequest('/api/workbench/branding', { method: 'GET' });
  const pack = Object.assign({
    name: '我的整合包',
    version: '1.0.0',
    channel: 'stable',
    mc_version: '1.21.1',
    neoforge_version: '21.1.264',
    maintainer: ''
  }, res.pack || {});

  const branding = Object.assign({
    theme_accent: '#2563eb',
    logo_asset_rel_path: null,
    icon_asset_rel_path: null,
    background_mode: 'SLIDESHOW',
    slideshow: { images: [], interval_seconds: 8, fade_ms: 600 },
    video: { ffmpeg: {} },
    web: { mode: 'local_html', entry: '', remote_url: '', muted: true, fps_limit: 30, mcef_runtime: {} },
    agreement: { enabled: false, version: '1.0', title: {}, terms_zh: '', terms_en: '', privacy_zh: '', privacy_en: '' }
  }, res.branding || {});

  const state = {
    packName: pack.name || '',
    version: pack.version || '1.0.0',
    channel: pack.channel || 'stable',
    mcVersion: pack.minecraft_version || pack.mc_version || '1.21.1',
    loaderType: (pack.loader && pack.loader.type) || 'neoforge',
    loaderVersion: (pack.loader && pack.loader.version !== undefined)
      ? pack.loader.version
      : (pack.neoforge_version || '21.1.264'),
    javaMajor: pack.java_major ? String(pack.java_major) : '',
    maintainer: pack.maintainer || '',
    themeAccent: isValidHexColor(branding.theme_accent) ? branding.theme_accent : '#2563eb',
    logoRel: branding.logo_asset_rel_path || null,
    iconRel: branding.icon_asset_rel_path || null,
    bgMode: (branding.background_mode || 'SLIDESHOW').toUpperCase(),
    slides: Array.isArray(branding.slideshow && branding.slideshow.images) ? branding.slideshow.images.slice() : [],
    slideInterval: (branding.slideshow && branding.slideshow.interval_seconds) || 8,
    slideFadeMs: (branding.slideshow && branding.slideshow.fade_ms) || 600,
    ffmpegJsonText: JSON.stringify((branding.video && branding.video.ffmpeg) || {}, null, 2),
    webMode: (branding.web && branding.web.mode) || 'local_html',
    webEntry: (branding.web && branding.web.entry) || '',
    webRemoteUrl: (branding.web && branding.web.remote_url) || '',
    webMuted: branding.web ? branding.web.muted !== false : true,
    webFpsLimit: (branding.web && branding.web.fps_limit) || 30,
    mcefJsonText: JSON.stringify((branding.web && branding.web.mcef_runtime) || {}, null, 2),
    agEnabled: !!(branding.agreement && branding.agreement.enabled),
    agVersion: (branding.agreement && branding.agreement.version) || '1.0',
    agTitleZh: (branding.agreement && branding.agreement.title && branding.agreement.title.zh_cn) || '使用条款与隐私政策',
    agTitleEn: (branding.agreement && branding.agreement.title && branding.agreement.title.en_us) || 'Terms of Use & Privacy Policy',
    agTermsZh: (branding.agreement && branding.agreement.terms_zh) || '',
    agTermsEn: (branding.agreement && branding.agreement.terms_en) || '',
    agPrivacyZh: (branding.agreement && branding.agreement.privacy_zh) || '',
    agPrivacyEn: (branding.agreement && branding.agreement.privacy_en) || '',
    previewTab: 'loading'
  };

  clearEl(container);

  const leftCol = el('div', { className: 'stack-md' });
  const rightCol = el('div', { className: 'sticky-col stack-md' });
  const previewMount = el('div');

  const split = el('div', { className: 'split-branding' }, leftCol, rightCol);
  container.appendChild(split);

  // ---------- Arknights-Style Dual-Slot Slideshow Preview State ----------
  let previewSlideIndex = 0;
  let previewTimerId = null;
  let previewNoteExpanded = false;

  function stopPreviewTimer() {
    if (previewTimerId !== null) {
      window.clearInterval(previewTimerId);
      previewTimerId = null;
    }
  }

  if (ctx && typeof ctx.setPageCleanup === 'function') {
    ctx.setPageCleanup(stopPreviewTimer);
  }

  // ---------- Preview Renderer ----------
  function renderPreview() {
    stopPreviewTimer();
    clearEl(previewMount);

    const tabs = el('div', { className: 'tabs-bar' },
      el('button', {
        type: 'button',
        className: 'tab-pill' + (state.previewTab === 'loading' ? ' active' : ''),
        text: '游戏内更新加载页',
        onClick: () => { state.previewTab = 'loading'; renderPreview(); }
      }),
      el('button', {
        type: 'button',
        className: 'tab-pill' + (state.previewTab === 'agreement' ? ' active' : ''),
        text: '首次启动条款同意弹窗',
        onClick: () => { state.previewTab = 'agreement'; renderPreview(); }
      })
    );

    const stage = el('div', { className: 'preview-stage' });
    const safeAccent = isValidHexColor(state.themeAccent) ? state.themeAccent : '#2563eb';
    setStylesheetRuleVar('.preview-stage', '--preview-accent', safeAccent);
    const clampedDurMs = Math.max(400, Math.min(600, Number(state.slideFadeMs) || 520));
    setStylesheetRuleVar('.preview-stage', '--slide-dur', clampedDurMs + 'ms');

    // Dual-slot Arknights slideshow background layer
    const slideViewport = el('div', { className: 'preview-slide-viewport' });
    const slotA = el('div', { className: 'preview-slide-slot is-active' });
    const slotB = el('div', { className: 'preview-slide-slot is-idle' });
    const imgA = el('img', { className: 'preview-slide-img', alt: '背景预览图' });
    const imgB = el('img', { className: 'preview-slide-img', alt: '背景预览图' });
    slotA.appendChild(imgA);
    slotB.appendChild(imgB);
    slideViewport.appendChild(slotA);
    slideViewport.appendChild(slotB);
    stage.appendChild(slideViewport);

    const slideCount = state.slides.length;
    if (previewSlideIndex >= slideCount) {
      previewSlideIndex = 0;
    }

    let activeSlot = slotA;
    let standbySlot = slotB;
    let activeImg = imgA;
    let standbyImg = imgB;
    const dotNodes = [];

    if (slideCount > 0) {
      activeImg.src = assetUrl(state.slides[previewSlideIndex]);
      activeSlot.className = 'preview-slide-slot is-active';
      standbySlot.className = 'preview-slide-slot is-idle';
    } else {
      activeSlot.className = 'preview-slide-slot is-idle';
      standbySlot.className = 'preview-slide-slot is-idle';
    }

    function updateDots() {
      dotNodes.forEach((dot, idx) => {
        dot.classList.toggle('active', idx === previewSlideIndex);
      });
    }

    function transitionToSlide(targetIdx, direction) {
      if (slideCount <= 1) return;
      const wrapped = ((targetIdx % slideCount) + slideCount) % slideCount;
      if (wrapped === previewSlideIndex) return;
      const dir = direction >= 0 ? 1 : -1;

      // Prepare incoming standby slot at +/-35% without transition
      standbyImg.src = assetUrl(state.slides[wrapped]);
      standbySlot.className = 'preview-slide-slot no-trans ' + (dir > 0 ? 'enter-from-right' : 'enter-from-left');
      // Force reflow so browser registers start transform before applying cubic-bezier(0.16, 1, 0.3, 1)
      void standbySlot.offsetWidth;

      // Animate outgoing slot to -/+20% + fade out, incoming slot to 0 + fade in
      activeSlot.className = 'preview-slide-slot is-leaving ' + (dir > 0 ? 'exit-to-left' : 'exit-to-right');
      standbySlot.className = 'preview-slide-slot is-active';

      const prevSlot = activeSlot;
      const prevImg = activeImg;
      activeSlot = standbySlot;
      activeImg = standbyImg;
      standbySlot = prevSlot;
      standbyImg = prevImg;

      previewSlideIndex = wrapped;
      updateDots();
    }

    function restartAutoTimer() {
      stopPreviewTimer();
      if (state.previewTab === 'loading' && slideCount > 1) {
        const intervalMs = Math.max(2000, Math.min(300000, (Number(state.slideInterval) || 8) * 1000));
        previewTimerId = window.setInterval(() => {
          transitionToSlide(previewSlideIndex + 1, 1);
        }, intervalMs);
      }
    }

    if (state.previewTab === 'loading') {
      const brandRow = el('div', { className: 'preview-brand-row' });
      if (state.logoRel) {
        brandRow.appendChild(el('img', { className: 'preview-logo-img', src: assetUrl(state.logoRel), alt: 'Logo' }));
      } else {
        if (state.iconRel) {
          brandRow.appendChild(el('img', { className: 'preview-icon-img', src: assetUrl(state.iconRel), alt: 'Icon' }));
        }
        brandRow.appendChild(el('span', { className: 'preview-pack-name', text: state.packName || '我的整合包' }));
      }

      const fp16 = (ctx.setup && ctx.setup.key_a_fingerprint_16) || '2cc4f6dc28be78d0';
      const sigLine = (ctx.setup && ctx.setup.mode === 'standalone'
        && ctx.setup.public_base_url && ctx.setup.public_base_url.startsWith('http://'))
        ? '未加密直连 · 内容已验签 · ' + fp16
        : '已验签 · ' + fp16;

      const leftInfo = el('div', null,
        brandRow,
        el('div', {
          className: 'preview-meta-line',
          text: '正在更新至 ' + (state.version || '1.0.0') + '（MC ' + (state.mcVersion || '1.21.1')
            + ' · ' + loaderDisplayName(state.loaderType)
            + ' · Java ' + (state.javaMajor || suggestJavaMajorForMcVersion(state.mcVersion)) + '）'
        }),
        el('div', { className: 'preview-meta-line', text: '+12 新增 / ~3 更新 / -1 移除 · 预计大小 48.2 MB' }),
        el('div', { className: 'preview-meta-line', text: sigLine })
      );

      // Collapsible announcement pill preview (matching v0.2.1 client UX)
      const annWrap = el('div', { className: 'preview-ann-wrap' });
      const annBody = el('div', { className: 'preview-note-box' + (previewNoteExpanded ? '' : ' hidden') },
        el('div', { text: '· 本次更新已同步最新模组与优化配置' }),
        el('div', { text: '· 维护者：' + (state.maintainer || '服主团队') }),
        el('div', { text: '· 背景模式：' + (state.bgMode === 'VIDEO' ? '动态视频 (FFmpeg)' : (state.bgMode === 'WEB' ? '交互网页 (MCEF)' : '明日方舟风格幻灯片')) })
      );
      const annChev = el('span', { text: previewNoteExpanded ? '▴' : '▾' });
      const annPill = el('button', {
        type: 'button',
        className: 'preview-ann-pill',
        onClick: () => {
          previewNoteExpanded = !previewNoteExpanded;
          annBody.classList.toggle('hidden', !previewNoteExpanded);
          annChev.textContent = previewNoteExpanded ? '▴' : '▾';
        }
      },
        el('span', { text: '更新公告 · v' + (state.version || '1.0.0') }),
        annChev
      );
      annWrap.appendChild(annPill);
      annWrap.appendChild(annBody);

      // Stationary slideshow navigation arrows & synced pagination indicator bar
      let navControls = null;
      let dotsBar = null;
      if (slideCount > 1) {
        navControls = el('div', { className: 'preview-slide-arrows' },
          el('button', {
            type: 'button',
            className: 'preview-slide-arrow',
            title: '上一张',
            text: '‹',
            onClick: () => { transitionToSlide(previewSlideIndex - 1, -1); restartAutoTimer(); }
          }),
          el('button', {
            type: 'button',
            className: 'preview-slide-arrow',
            title: '下一张',
            text: '›',
            onClick: () => { transitionToSlide(previewSlideIndex + 1, 1); restartAutoTimer(); }
          })
        );
        dotsBar = el('div', { className: 'preview-slide-dots' });
        for (let i = 0; i < slideCount; i++) {
          const idx = i;
          const dot = el('button', {
            type: 'button',
            className: 'preview-slide-dot' + (idx === previewSlideIndex ? ' active' : ''),
            title: '第 ' + (idx + 1) + ' 张',
            onClick: () => {
              const dir = idx > previewSlideIndex ? 1 : -1;
              transitionToSlide(idx, dir);
              restartAutoTimer();
            }
          });
          dotNodes.push(dot);
          dotsBar.appendChild(dot);
        }
      }

      const progressWrap = el('div', null,
        dotsBar,
        el('div', { className: 'row-between' },
          el('span', { className: 'preview-meta-line', text: '正在下载并校验更新文件 (10/15)...' }),
          el('span', { className: 'preview-meta-line', text: '68%' })
        ),
        el('div', { className: 'preview-progress-track' }, el('div', { className: 'preview-progress-fill' }))
      );

      const footer = el('div', { className: 'preview-footer' },
        el('span', { text: 'Chiffon Updater' }),
        el('span', { text: '© 2026 MimaGlows' })
      );

      stage.appendChild(el('div', { className: 'preview-content' },
        el('div', { className: 'preview-top-grid' }, leftInfo, annWrap),
        navControls,
        el('div', { className: 'stack-sm' }, progressWrap, footer)
      ));
      restartAutoTimer();
    } else {
      const agBodyText = [
        state.agTermsZh ? '【使用条款】\n' + state.agTermsZh : '（尚未填写使用条款内容）',
        state.agPrivacyZh ? '\n【隐私说明】\n' + state.agPrivacyZh : ''
      ].join('\n').trim();

      stage.appendChild(el('div', { className: 'preview-agreement-box' },
        el('div', { className: 'row-between' },
          el('strong', { text: state.agTitleZh || '使用条款与隐私政策' }),
          el('span', { className: 'badge badge-blue', text: 'v' + (state.agVersion || '1.0') })
        ),
        !state.agEnabled
          ? el('div', { className: 'callout warn-callout', text: '当前未开启「首次启动条款弹窗」，玩家启动时将跳过此界面。' })
          : null,
        el('div', { className: 'preview-agreement-body', text: agBodyText }),
        el('div', { className: 'row-between' },
          el('span', { className: 'preview-meta-line', text: state.packName || '我的整合包' }),
          el('div', { className: 'row' },
            el('button', { type: 'button', className: 'btn btn-sm', text: '拒绝并退出', disabled: true }),
            el('button', { type: 'button', className: 'preview-accent-btn', text: '同意并继续', disabled: true })
          )
        )
      ));
    }

    previewMount.appendChild(el('div', { className: 'card stack-md' },
      el('div', null,
        el('h3', { className: 'card-title', text: '游戏内实时预览' }),
        el('p', { className: 'card-desc', text: '修改左侧名称、主题色、Logo 或条款时自动实时刷新预览效果。' })
      ),
      tabs,
      stage
    ));
  }

  rightCol.appendChild(previewMount);

  // ---------- Left Column Card 1: Basic Metadata & Logo/Icon ----------
  const accentColorPicker = el('input', {
    type: 'color',
    value: state.themeAccent,
    onInput: (e) => {
      state.themeAccent = e.target.value;
      accentHexInput.value = e.target.value;
      renderPreview();
    }
  });
  const accentHexInput = el('input', {
    type: 'text',
    value: state.themeAccent,
    placeholder: '#2563eb',
    onInput: (e) => {
      const val = e.target.value.trim();
      state.themeAccent = val;
      if (isValidHexColor(val)) {
        accentHexInput.classList.remove('input-invalid');
        accentColorPicker.value = val;
        renderPreview();
      } else {
        accentHexInput.classList.add('input-invalid');
      }
    }
  });

  const makeUploadButton = (slot, labelText) => {
    const inp = el('input', {
      type: 'file',
      accept: '.png,.jpg,.jpeg,.webp',
      className: 'hidden',
      onChange: async (ev) => {
        const file = ev.target.files && ev.target.files[0];
        ev.target.value = '';
        if (!file) return;
        try {
          const up = await uploadBinary('/api/workbench/branding/logo', file, { 'X-Chiffon-Slot': slot });
          if (slot === 'logo') state.logoRel = up.asset_rel_path;
          if (slot === 'icon') state.iconRel = up.asset_rel_path;
          if (slot === 'slideshow') state.slides.push(up.asset_rel_path);
          showToast('图片上传成功：' + file.name, 'ok');
          if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('branding');
          renderBgSection();
          renderPreview();
        } catch (e) {
          showToast(e.message, 'err');
        }
      }
    });
    return el('div', { className: 'row' },
      el('button', { type: 'button', className: 'btn btn-sm btn-soft', text: labelText, onClick: () => inp.click() }),
      inp
    );
  };

  const javaHintEl = el('div', {
    className: 'field-hint',
    text: '留空将按 MC 版本自动建议：Java ' + suggestJavaMajorForMcVersion(state.mcVersion)
  });
  const loaderVerCtrl = createLoaderVersionControl({
    getMcVersion: () => state.mcVersion,
    getLoaderType: () => state.loaderType,
    getLoaderVersion: () => state.loaderVersion,
    onChange: (val) => { state.loaderVersion = val; }
  });
  const javaMajorInput = el('input', {
    type: 'number',
    min: '8',
    max: '99',
    value: state.javaMajor,
    placeholder: '自动：Java ' + suggestJavaMajorForMcVersion(state.mcVersion),
    onInput: (e) => {
      state.javaMajor = e.target.value.trim();
      renderPreview();
    }
  });

  leftCol.appendChild(el('div', { className: 'card stack-md' },
    el('div', null,
      el('h3', { className: 'card-title', text: '整合包信息与品牌标识' }),
      el('p', { className: 'card-desc', text: '配置名称、目标 Minecraft 版本、加载器与品牌图片（支持 PNG / JPG / WEBP）。' })
    ),
    el('div', { className: 'split-2' },
      el('div', { className: 'field' },
        el('label', { text: '整合包名称' }),
        el('input', { type: 'text', value: state.packName, onInput: (e) => { state.packName = e.target.value; renderPreview(); } })
      ),
      el('div', { className: 'field' },
        el('label', { text: '当前版本号' }),
        el('input', { type: 'text', value: state.version, onInput: (e) => { state.version = e.target.value; renderPreview(); } })
      ),
      el('div', { className: 'field' },
        el('label', { text: 'Minecraft 版本' }),
        el('input', {
          type: 'text',
          value: state.mcVersion,
          placeholder: '如 1.7.10 / 1.20.1 / 1.21.1 / 26.1.2 / 26.3',
          onInput: (e) => {
            state.mcVersion = e.target.value.trim();
            const suggested = suggestJavaMajorForMcVersion(state.mcVersion);
            javaHintEl.textContent = '留空将按 MC 版本自动建议：Java ' + suggested;
            javaMajorInput.placeholder = '自动：Java ' + suggested;
            loaderVerCtrl.scheduleRefresh({ autoPickRecommended: true });
            renderPreview();
          },
          onBlur: () => {
            loaderVerCtrl.refresh({ autoPickRecommended: true });
          }
        })
      ),
      el('div', { className: 'field' },
        el('label', { text: '加载器类型' }),
        el('select', {
          onChange: (e) => {
            const nextLoader = e.target.value;
            if (nextLoader !== state.loaderType) {
              state.loaderType = nextLoader;
              state.loaderVersion = '';
            }
            loaderVerCtrl.refresh({ autoPickRecommended: true });
            renderPreview();
          }
        },
          el('option', { value: 'neoforge', text: 'NeoForge', selected: state.loaderType === 'neoforge' }),
          el('option', { value: 'forge', text: 'Forge (1.7.10 ~ 1.20.1+)', selected: state.loaderType === 'forge' }),
          el('option', { value: 'fabric', text: 'Fabric', selected: state.loaderType === 'fabric' }),
          el('option', { value: 'vanilla', text: 'Vanilla（原版）', selected: state.loaderType === 'vanilla' })
        )
      ),
      el('div', { className: 'field' },
        el('label', { text: '加载器版本' }),
        loaderVerCtrl.root
      ),
      el('div', { className: 'field' },
        el('label', { text: '推荐 Java 主版本' }),
        javaMajorInput,
        javaHintEl
      ),
      el('div', { className: 'field' },
        el('label', { text: '服主 / 维护者署名' }),
        el('input', { type: 'text', value: state.maintainer, onInput: (e) => { state.maintainer = e.target.value; renderPreview(); } })
      ),
      el('div', { className: 'field' },
        el('label', { text: '主题强调色' }),
        el('div', { className: 'color-row' }, accentColorPicker, accentHexInput)
      )
    ),
    el('div', { className: 'row' },
      makeUploadButton('logo', '上传横版 Logo（PNG/JPG/WEBP）'),
      makeUploadButton('icon', '上传方形图标（24×24）')
    )
  ));

  // ---------- Left Column Card 2: Background Mode & Conditional FFmpeg / MCEF ----------
  const profile = (ctx && typeof ctx.getUiProfile === 'function') ? ctx.getUiProfile() : null;
  const brandingExpanded = Boolean(profile && profile.modules && profile.modules.branding);

  const bgDynamicMount = el('div', { className: 'stack-md' });
  const bgCard = el('details', { className: 'card details-card', open: brandingExpanded },
    el('summary', { text: '加载屏背景模式' }),
    el('div', { className: 'details-body stack-md' },
      el('p', { className: 'card-desc', text: '根据你选择的背景类型自动展开对应设置，无需手动配置复杂运行时。' }),
      bgDynamicMount
    )
  );
  leftCol.appendChild(bgCard);

  function renderBgSection() {
    clearEl(bgDynamicMount);

    const modes = [
      { id: 'SLIDESHOW', title: '静态图 / 多图幻灯片', desc: '最轻量、兼容性 100%，零额外运行库下载' },
      { id: 'VIDEO', title: '动态视频背景', desc: '选择此项自动展开 FFmpeg 跨平台托管配置' },
      { id: 'WEB', title: '交互网页背景', desc: '选择此项自动展开 MCEF 运行时与防崩自愈配置' }
    ];

    bgDynamicMount.appendChild(el('div', { className: 'grid-3' },
      modes.map((m) => el('button', {
        type: 'button',
        className: 'mode-card' + (state.bgMode === m.id ? ' selected' : ''),
        onClick: () => {
          state.bgMode = m.id;
          renderBgSection();
          renderPreview();
        }
      },
        el('div', { className: 'mode-card-title', text: m.title }),
        el('div', { className: 'mode-card-desc', text: m.desc })
      ))
    ));

    if (state.bgMode === 'SLIDESHOW') {
      const slideList = el('div', { className: 'stack-sm' });
      if (state.slides.length === 0) {
        slideList.appendChild(el('div', { className: 'row-meta', text: '暂未上传背景图，客户端将使用内置优雅暗色渐变背景。' }));
      } else {
        state.slides.forEach((rel, idx) => {
          slideList.appendChild(el('div', { className: 'subcard row-between' },
            el('span', { className: 'mono', text: (idx + 1) + '. ' + rel }),
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-danger-soft',
              text: '移除',
              onClick: () => {
                state.slides.splice(idx, 1);
                renderBgSection();
                renderPreview();
              }
            })
          ));
        });
      }

      bgDynamicMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'row-between' },
          el('strong', { text: '背景幻灯片图片设置' }),
          makeUploadButton('slideshow', '+ 上传背景图')
        ),
        slideList,
        el('div', { className: 'split-2' },
          el('div', { className: 'field' },
            el('label', { text: '轮播间隔（秒，2~300）' }),
            el('input', {
              type: 'number',
              min: '2',
              max: '300',
              value: String(state.slideInterval),
              onInput: (e) => {
                state.slideInterval = parseInt(e.target.value, 10) || 8;
                renderPreview();
              }
            })
          ),
          el('div', { className: 'field' },
            el('label', { text: '切换动画时长（毫秒，建议 400~600）' }),
            el('input', {
              type: 'number',
              min: '0',
              max: '5000',
              value: String(state.slideFadeMs),
              onInput: (e) => {
                state.slideFadeMs = parseInt(e.target.value, 10) || 520;
                renderPreview();
              }
            })
          )
        )
      ));
    } else if (state.bgMode === 'VIDEO') {
      bgDynamicMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: 'FFmpeg 自动托管配置（仅动态视频模式展开）' }),
        el('div', {
          className: 'callout info-callout',
          text: '填写各平台（如 win32-x64 / darwin-arm64 / linux-x64）的 FFmpeg 归档地址与 SHA-256，玩家端会自动校验下载并安全调用，若未安装则无感退回静态背景。'
        }),
        el('div', { className: 'field' },
          el('label', { text: 'FFmpeg 清单 JSON（可选，留空对象 {} 表示暂不托管）' }),
          el('textarea', {
            className: 'mono',
            value: state.ffmpegJsonText,
            onInput: (e) => { state.ffmpegJsonText = e.target.value; }
          })
        )
      ));
    } else if (state.bgMode === 'WEB') {
      const webModeSel = el('select', {
        onChange: (e) => {
          state.webMode = e.target.value;
          renderBgSection();
        }
      },
        el('option', { value: 'local_html', text: '随包本地网页', selected: state.webMode === 'local_html' }),
        el('option', { value: 'remote_url', text: '远端 HTTPS 网页', selected: state.webMode === 'remote_url' })
      );

      bgDynamicMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '交互网页背景设置' }),
        el('details', { className: 'details-card' },
          el('summary', { text: '了解更多：网页背景自动回退说明' }),
          el('div', {
            className: 'details-body muted-sm',
            text: '若玩家未安装 MCEF、加载超时或开启省电模式，客户端会自动回退至幻灯片背景，不会影响进服。'
          })
        ),
        el('div', { className: 'split-2' },
          el('div', { className: 'field' }, el('label', { text: '网页加载方式' }), webModeSel),
          el('div', { className: 'field' },
            el('label', { text: '帧率上限（5~60 FPS）' }),
            el('input', {
              type: 'number',
              min: '5',
              max: '60',
              value: String(state.webFpsLimit),
              onInput: (e) => { state.webFpsLimit = parseInt(e.target.value, 10) || 30; }
            })
          )
        ),
        state.webMode === 'local_html'
          ? el('div', { className: 'field' },
              el('label', { text: '本地入口 HTML 路径' }),
              el('input', {
                type: 'text',
                value: state.webEntry,
                placeholder: '例如 web/index.html',
                onInput: (e) => { state.webEntry = e.target.value; }
              })
            )
          : el('div', { className: 'field' },
              el('label', { text: '远端 HTTPS 网页地址' }),
              el('input', {
                type: 'url',
                value: state.webRemoteUrl,
                placeholder: 'https://pack.example.com/splash/',
                onInput: (e) => { state.webRemoteUrl = e.target.value; }
              })
            ),
        el('label', { className: 'check-row' },
          el('input', {
            type: 'checkbox',
            checked: state.webMuted,
            onChange: (e) => { state.webMuted = e.target.checked; }
          }),
          el('span', { text: '默认静音播放（推荐开启，避免惊扰玩家）' })
        ),
        el('div', { className: 'field' },
          el('label', { text: 'MCEF 运行时托管清单 JSON（可选）' }),
          el('textarea', {
            className: 'mono',
            value: state.mcefJsonText,
            onInput: (e) => { state.mcefJsonText = e.target.value; }
          })
        )
      ));
    }
  }
  renderBgSection();

  // ---------- Left Column Card 3: Terms & Privacy Agreement ----------
  leftCol.appendChild(el('details', { className: 'card details-card', open: brandingExpanded },
    el('summary', { text: '服务条款与隐私政策（首次启动确认）' }),
    el('div', { className: 'details-body stack-md' },
      el('p', { className: 'card-desc', text: '开启后，玩家首次下载整合包前需阅读并同意以下条款，版本升级时会自动重新弹出确认。' }),
      el('label', { className: 'check-row' },
        el('input', {
          type: 'checkbox',
          checked: state.agEnabled,
          onChange: (e) => { state.agEnabled = e.target.checked; renderPreview(); }
        }),
        el('span', { text: '启用首次启动「使用条款与隐私政策」确认弹窗' })
      ),
      el('div', { className: 'split-2' },
        el('div', { className: 'field' },
          el('label', { text: '条款版本号' }),
          el('input', { type: 'text', value: state.agVersion, onInput: (e) => { state.agVersion = e.target.value; renderPreview(); } })
        ),
        el('div', { className: 'field' },
          el('label', { text: '弹窗标题（中文）' }),
          el('input', { type: 'text', value: state.agTitleZh, onInput: (e) => { state.agTitleZh = e.target.value; renderPreview(); } })
        )
      ),
      el('div', { className: 'field' },
        el('label', { text: '服务条款正文（中文）' }),
        el('textarea', {
          value: state.agTermsZh,
          placeholder: '例如：欢迎游玩本服整合包，请遵守服务器规则，严禁作弊…',
          onInput: (e) => { state.agTermsZh = e.target.value; renderPreview(); }
        })
      ),
      el('div', { className: 'field' },
        el('label', { text: '隐私政策说明（中文）' }),
        el('textarea', {
          value: state.agPrivacyZh,
          placeholder: '例如：本更新器仅拉取公开整合包清单，不收集任何游戏存档或个人账号信息。',
          onInput: (e) => { state.agPrivacyZh = e.target.value; renderPreview(); }
        })
      ),
      el('div', { className: 'split-2' },
        el('div', { className: 'field' },
          el('label', { text: 'Terms of Use (English, 可选)' }),
          el('textarea', { value: state.agTermsEn, onInput: (e) => { state.agTermsEn = e.target.value; } })
        ),
        el('div', { className: 'field' },
          el('label', { text: 'Privacy Policy (English, 可选)' }),
          el('textarea', { value: state.agPrivacyEn, onInput: (e) => { state.agPrivacyEn = e.target.value; } })
        )
      )
    )
  ));

  // Save button bar
  const saveBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: '保存外观、背景与条款设置',
    onClick: async () => {
      if (!isValidHexColor(state.themeAccent)) {
        showToast('主题强调色格式必须为 #RRGGBB（例如 #2563eb）', 'err');
        return;
      }
      let ffmpegObj = {};
      let mcefObj = {};
      try {
        ffmpegObj = state.ffmpegJsonText.trim() ? JSON.parse(state.ffmpegJsonText) : {};
      } catch (e) {
        showToast('FFmpeg 清单 JSON 格式无效：' + e.message, 'err');
        return;
      }
      try {
        mcefObj = state.mcefJsonText.trim() ? JSON.parse(state.mcefJsonText) : {};
      } catch (e) {
        showToast('MCEF 运行时清单 JSON 格式无效：' + e.message, 'err');
        return;
      }

      let parsedJavaMajor = null;
      if (state.javaMajor) {
        const n = Number.parseInt(state.javaMajor, 10);
        if (!Number.isFinite(n) || n <= 0 || n > 999) {
          showToast('推荐 Java 主版本必须为 1~999 的正整数（例如 8 / 17 / 21 / 25）', 'err');
          return;
        }
        parsedJavaMajor = n;
      }

      try {
        saveBtn.disabled = true;
        const packPayload = {
          name: state.packName,
          version: state.version,
          channel: state.channel,
          minecraft_version: state.mcVersion,
          mc_version: state.mcVersion,
          loader: {
            type: state.loaderType || 'neoforge',
            version: state.loaderType === 'vanilla' ? '' : (state.loaderVersion || '')
          },
          java_major: parsedJavaMajor,
          maintainer: state.maintainer
        };
        if (state.loaderType === 'neoforge') {
          packPayload.neoforge_version = state.loaderVersion || '';
        }
        const saved = await apiRequest('/api/workbench/branding', {
          method: 'PUT',
          json: {
            pack: packPayload,
            branding: {
              theme_accent: state.themeAccent,
              background_mode: state.bgMode,
              slideshow: {
                images: state.slides,
                interval_seconds: state.slideInterval,
                fade_ms: state.slideFadeMs
              },
              video: { ffmpeg: ffmpegObj },
              web: {
                mode: state.webMode,
                entry: state.webEntry || null,
                remote_url: state.webRemoteUrl || null,
                muted: state.webMuted,
                fps_limit: state.webFpsLimit,
                mcef_runtime: mcefObj
              },
              agreement: {
                enabled: state.agEnabled,
                version: state.agVersion,
                title: { zh_cn: state.agTitleZh, en_us: state.agTitleEn },
                terms_zh: state.agTermsZh,
                terms_en: state.agTermsEn,
                privacy_zh: state.agPrivacyZh,
                privacy_en: state.agPrivacyEn
              }
            }
          }
        });
        ctx.packMeta = saved.pack || ctx.packMeta;
        if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('branding');
        ctx.emit('brandingChanged', saved);
        showToast('基本信息与外观设置已保存', 'ok');
      } catch (e) {
        showToast(e.message, 'err');
      } finally {
        saveBtn.disabled = false;
      }
    }
  });

  leftCol.appendChild(el('div', { className: 'row' }, saveBtn));
  renderPreview();
}
