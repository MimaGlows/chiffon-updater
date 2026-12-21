import {
  apiRequest,
  clearEl,
  copyText,
  createLoaderVersionControl,
  el,
  formatBytes,
  getDefaultModulesForRole,
  getRoleDefinition,
  getRoleLabel,
  loaderDisplayName,
  loadUiProfile,
  openModal,
  ROLE_DEFINITIONS,
  showToast,
  suggestJavaMajorForMcVersion,
  uploadBinary
} from './api.js';

const DEFAULT_CHINA_MIRROR_HOST = 'mod.mcimirror.top';

/**
 * 5-Step Configuration Wizard
 * Step 1: Choose Role (1x4 vertical cards + inline customizer for 'custom')
 * Step 2: Import Modpack & Environment (Standard pack upload / Local instance scan / Manual)
 * Step 3: Public Access Address (3-way standalone guide + live reachability probe / production deploy-kit)
 * Step 4: Publishing Protection (local password for standalone / offline notice for production)
 * Step 5: Summary & copyable bootstrap URI
 */
export function openSetupWizard(ctx) {
  const initialSetup = ctx.setup || {};
  const serverMode = initialSetup.mode === 'production' ? 'production' : 'standalone';
  const savedProfile = (ctx && ctx.uiProfile) ? ctx.uiProfile : loadUiProfile(serverMode);

  const downloadPort = (Number.isInteger(initialSetup.download_port) && initialSetup.download_port > 0)
    ? initialSetup.download_port
    : 8765;
  const localIpv4List = Array.isArray(initialSetup.local_ipv4_addresses)
    ? initialSetup.local_ipv4_addresses
    : [];

  function inferInitialAccessMethod(url) {
    if (!url) return 'frp';
    try {
      const parsed = new URL(url);
      const h = (parsed.hostname || '').toLowerCase();
      if (h === '127.0.0.1' || h === 'localhost' || h === '::1') return 'local';
      if (localIpv4List.some((c) => c && c.ip === h)) return 'lan';
    } catch (_) {
      // Ignore parse error
    }
    return 'frp';
  }

  const hasExistingEnv = Boolean(
    initialSetup.workspace_initialized
    && ctx.packMeta
    && (ctx.packMeta.minecraft_version || ctx.packMeta.mc_version)
  );

  const state = {
    step: 1,
    selectedRole: savedProfile.role || (serverMode === 'production' ? 'pro' : 'casual'),
    selectedMode: savedProfile.role === 'custom'
      ? (savedProfile.mode === 'production' ? 'production' : 'standalone')
      : getRoleDefinition(savedProfile.role).defaultMode,
    modules: Object.assign(
      getDefaultModulesForRole(savedProfile.role || 'casual'),
      savedProfile.modules || {}
    ),
    // Step 2: Modpack import & environment
    hasExistingEnv,
    importMode: hasExistingEnv ? 'keep' : 'upload', // 'keep' | 'upload' | 'local_dir' | 'manual'
    selectedPackFile: null,
    useChinaMirrorForImport: Boolean(initialSetup.modrinth_mirror_host),
    importAnalyzing: false,
    importCommitting: false,
    importPreview: null,
    importConflictMode: 'merge', // 'merge' | 'replace'
    importError: '',
    // Step 2 local directory scan
    localDirPath: '',
    localDirUseModrinth: true,
    localDirScanning: false,
    localDirCommitting: false,
    localDirReport: null,
    localDirError: '',
    // Step 2 -> Step 3 bandwidth echo
    bandwidthBill: null, // { totalFiles, modrinthOffloadCount, modrinthOffloadBytes, selfHostedCount, selfHostedBytes }
    // Target environment
    mcVersion: (ctx.packMeta && (ctx.packMeta.minecraft_version || ctx.packMeta.mc_version)) || '1.21.1',
    loaderType: (ctx.packMeta && ctx.packMeta.loader && ctx.packMeta.loader.type) || 'neoforge',
    loaderVersion: (ctx.packMeta && ctx.packMeta.loader && ctx.packMeta.loader.version)
      || (ctx.packMeta && ctx.packMeta.neoforge_version) || '21.1.264',
    javaMajor: (ctx.packMeta && ctx.packMeta.java_major) ? String(ctx.packMeta.java_major) : '',
    // Step 3: Access address & probe
    publicBaseUrl: initialSetup.public_base_url || '',
    accessMethod: inferInitialAccessMethod(initialSetup.public_base_url || ''),
    downloadPort,
    localIpv4List,
    probeBusy: false,
    probeResult: null,
    probeOverrideConfirmed: false,
    allowOfflineFallback: initialSetup.allow_offline_fallback !== false,
    modrinthMirrorHost: initialSetup.modrinth_mirror_host || '',
    modrinthRewriteDownloads: !!initialSetup.modrinth_rewrite_downloads,
    // Production deploy-kit fields
    staticDomain: 'dl.example.com',
    handshakeDomain: 'hs.example.com',
    useCdn: true,
    cdnDomain: '',
    deployKit: null,
    // Step 4 password (standalone only)
    password: '',
    passwordConfirm: '',
    saving: false,
    latestSetup: initialSetup
  };

  function persistChosenUiProfile() {
    if (ctx && typeof ctx.setUiProfile === 'function') {
      ctx.setUiProfile({
        role: state.selectedRole,
        mode: state.selectedMode,
        modules: Object.assign({}, state.modules)
      });
    }
  }

  async function cancelActiveImportPreviewQuietly() {
    if (state.importPreview && state.importPreview.preview_id) {
      const pid = state.importPreview.preview_id;
      state.importPreview = null;
      try {
        await apiRequest('/api/workbench/import-pack/cancel', {
          method: 'POST',
          json: { preview_id: pid }
        });
      } catch (_) {
        // Best-effort cleanup
      }
    }
  }

  async function saveWizardEnvironment() {
    if (!state.mcVersion) return;
    try {
      const parsedJava = state.javaMajor ? Number.parseInt(state.javaMajor, 10) : null;
      const packPayload = {
        minecraft_version: state.mcVersion,
        mc_version: state.mcVersion,
        loader: {
          type: state.loaderType || 'neoforge',
          version: state.loaderType === 'vanilla' ? '' : (state.loaderVersion || '')
        },
        java_major: Number.isFinite(parsedJava) && parsedJava > 0 ? parsedJava : null
      };
      const brRes = await apiRequest('/api/workbench/branding', {
        method: 'PUT',
        json: { pack: packPayload }
      });
      if (brRes && brRes.pack) {
        ctx.packMeta = brRes.pack;
        ctx.emit('brandingChanged', brRes);
      }
    } catch (_) {
      // Non-fatal: user can refine environment later in Settings -> Branding
    }
  }

  function isSuspectedGamePortUrl(rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      return Number.parseInt(parsed.port || '', 10) === 25565;
    } catch (_) {
      return false;
    }
  }

  function computeScanBandwidthBill(report) {
    if (!report) return null;
    let mrCount = 0;
    let mrBytes = 0;
    let selfCount = 0;
    let selfBytes = 0;

    for (const m of (report.mods || [])) {
      if (!m.default_selected) continue;
      if (m.modrinth) {
        mrCount++;
        mrBytes += Math.max(0, m.size_bytes || 0);
      } else {
        selfCount++;
        selfBytes += Math.max(0, m.size_bytes || 0);
      }
    }
    for (const c of (report.configs || [])) {
      if (c.ignored || c.hard_security_block) continue;
      selfCount++;
      selfBytes += Math.max(0, c.size_bytes || 0);
    }
    for (const rp of (report.resourcepacks || [])) {
      if (rp.modrinth) {
        mrCount++;
        mrBytes += Math.max(0, rp.size_bytes || 0);
      } else {
        selfCount++;
        selfBytes += Math.max(0, rp.size_bytes || 0);
      }
    }
    for (const sp of (report.shaderpacks || [])) {
      if (sp.modrinth) {
        mrCount++;
        mrBytes += Math.max(0, sp.size_bytes || 0);
      } else {
        selfCount++;
        selfBytes += Math.max(0, sp.size_bytes || 0);
      }
    }
    for (const d of (report.extra_directories || [])) {
      if (!d.dense_directory_suggested) continue;
      selfCount += Math.max(0, d.file_count || 0);
      selfBytes += Math.max(0, d.total_bytes || 0);
    }

    return {
      totalFiles: mrCount + selfCount,
      modrinthOffloadCount: mrCount,
      modrinthOffloadBytes: mrBytes,
      selfHostedCount: selfCount,
      selfHostedBytes: selfBytes
    };
  }

  let modalHandle = null;

  function render() {
    if (!modalHandle) return;
    const { body, panel } = modalHandle;
    clearEl(body);
    let foot = panel.querySelector('.modal-foot');
    if (!foot) {
      foot = el('div', { className: 'modal-foot' });
      panel.appendChild(foot);
    }
    clearEl(foot);

    const stepLabels = [
      '1. 选择角色',
      '2. 导入整合包与环境',
      '3. 访问地址',
      '4. 发版保护与安全',
      '5. 完成就绪'
    ];
    const stepper = el('div', { className: 'wizard-steps' },
      stepLabels.map((lbl, idx) => {
        const num = idx + 1;
        const cls = num === state.step ? 'wizard-step-pill active'
          : (num < state.step ? 'wizard-step-pill done' : 'wizard-step-pill');
        return el('div', { className: cls, text: lbl, title: lbl });
      })
    );
    body.appendChild(stepper);

    if (state.step === 1) {
      renderStep1(body, foot);
    } else if (state.step === 2) {
      renderStep2(body, foot);
    } else if (state.step === 3) {
      renderStep3(body, foot);
    } else if (state.step === 4) {
      renderStep4(body, foot);
    } else {
      renderStep5(body, foot);
    }
  }

  // ==================== Step 1: Choose Role ====================

  function renderStep1(body, foot) {
    body.appendChild(el('div', null,
      el('h3', { className: 'card-title', text: '你是什么角色？' }),
      el('p', {
        className: 'card-desc',
        text: 'Chiffon Server 根据您的选择自动配置一些选项，您可以随时调整这些选项。'
      })
    ));

    const roleList = el('div', { className: 'role-list' });
    for (const def of ROLE_DEFINITIONS) {
      const isSelected = state.selectedRole === def.id;
      const card = el('button', {
        type: 'button',
        className: 'mode-card role-card' + (isSelected ? ' selected' : ''),
        onClick: () => {
          state.selectedRole = def.id;
          if (def.id !== 'custom') {
            state.selectedMode = def.defaultMode;
            state.modules = getDefaultModulesForRole(def.id);
          }
          render();
        }
      },
        el('div', { className: 'row-between' },
          el('span', { className: 'mode-card-title', text: def.label }),
          isSelected ? el('span', { className: 'badge badge-blue', text: '已选择' }) : null
        ),
        el('div', { className: 'mode-card-desc', text: def.desc })
      );
      roleList.appendChild(card);
    }
    body.appendChild(roleList);

    if (state.selectedRole === 'custom') {
      const customPanel = el('div', { className: 'subcard custom-role-panel' },
        el('div', { className: 'field' },
          el('label', { text: '托管方式' }),
          el('div', { className: 'option-inline-group' },
            el('label', { className: 'check-row' },
              el('input', {
                type: 'radio',
                name: 'wizard-custom-mode',
                value: 'standalone',
                checked: state.selectedMode === 'standalone',
                onChange: () => {
                  state.selectedMode = 'standalone';
                  render();
                }
              }),
              el('span', { text: '本机电脑 / 内网穿透' })
            ),
            el('label', { className: 'check-row' },
              el('input', {
                type: 'radio',
                name: 'wizard-custom-mode',
                value: 'production',
                checked: state.selectedMode === 'production',
                onChange: () => {
                  state.selectedMode = 'production';
                  render();
                }
              }),
              el('span', { text: '自有服务器 / 域名' })
            )
          )
        ),
        el('div', { className: 'field' },
          el('label', { text: '默认展开的功能' }),
          el('div', { className: 'option-inline-group' },
            el('label', { className: 'check-row' },
              el('input', {
                type: 'checkbox',
                checked: Boolean(state.modules.deepConfig),
                onChange: (e) => { state.modules.deepConfig = e.target.checked; }
              }),
              el('span', { text: '深度配置与打包' })
            ),
            el('label', { className: 'check-row' },
              el('input', {
                type: 'checkbox',
                checked: Boolean(state.modules.branding),
                onChange: (e) => { state.modules.branding = e.target.checked; }
              }),
              el('span', { text: '外观与品牌定制' })
            ),
            el('label', { className: 'check-row' },
              el('input', {
                type: 'checkbox',
                checked: Boolean(state.modules.advancedOps),
                onChange: (e) => { state.modules.advancedOps = e.target.checked; }
              }),
              el('span', { text: '高级运维与部署模板' })
            )
          )
        )
      );
      body.appendChild(customPanel);
    }

    if (state.selectedMode !== serverMode) {
      const switchHint = state.selectedMode === 'standalone'
        ? '当前服务端正以「专业生产模式」运行。如需切换为本机/穿透运行方式，请改用 standalone 命令启动；你仍可继续浏览下一步配置。'
        : '当前服务端正以「单机穿透模式」运行。你可以在后续步骤提前预览部署配置模板；正式上线时请使用 --config 以自有服务器模式启动。';
      body.appendChild(el('div', { className: 'callout warn-callout', text: switchHint }));
    }

    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn',
      text: '稍后配置',
      onClick: () => modalHandle.close()
    }));
    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn btn-primary',
      text: '下一步：导入整合包与环境',
      onClick: () => {
        state.step = 2;
        render();
      }
    }));
  }

  // ==================== Step 2: Import Modpack & Environment ====================

  function buildEnvironmentSubcard(heading = '整合包目标运行环境') {
    const suggestedJava = suggestJavaMajorForMcVersion(state.mcVersion);
    const javaBadge = el('span', { className: 'badge badge-blue', text: '建议 Java ' + suggestedJava });
    const javaInput = el('input', {
      type: 'number',
      min: '8',
      max: '99',
      value: state.javaMajor,
      placeholder: '默认按 MC 自动推导：Java ' + suggestedJava,
      onInput: (e) => { state.javaMajor = e.target.value.trim(); }
    });
    const loaderVerCtrl = createLoaderVersionControl({
      getMcVersion: () => state.mcVersion,
      getLoaderType: () => state.loaderType,
      getLoaderVersion: () => state.loaderVersion,
      onChange: (val) => { state.loaderVersion = val; }
    });

    return el('div', { className: 'subcard stack-sm' },
      el('div', { className: 'row-between' },
        el('strong', { text: heading }),
        javaBadge
      ),
      el('div', { className: 'split-2' },
        el('div', { className: 'field' },
          el('label', { text: 'Minecraft 版本' }),
          el('input', {
            type: 'text',
            value: state.mcVersion,
            placeholder: '如 1.7.10 / 1.20.1 / 1.21.1 / 26.1.2',
            onInput: (e) => {
              state.mcVersion = e.target.value.trim();
              const nextJava = suggestJavaMajorForMcVersion(state.mcVersion);
              javaBadge.textContent = '建议 Java ' + nextJava;
              javaInput.placeholder = '默认按 MC 自动推导：Java ' + nextJava;
              loaderVerCtrl.scheduleRefresh({ autoPickRecommended: true });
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
          el('label', { text: '推荐 Java 主版本（留空自动推导）' }),
          javaInput
        )
      )
    );
  }

  function renderStep2(body, foot) {
    // If reopening wizard with an existing environment, show concise summary card allowing direct skip
    if (state.hasExistingEnv) {
      const envLine = 'MC ' + state.mcVersion + ' · ' + loaderDisplayName(state.loaderType)
        + (state.loaderType !== 'vanilla' && state.loaderVersion ? (' ' + state.loaderVersion) : '')
        + ' · Java ' + (state.javaMajor || suggestJavaMajorForMcVersion(state.mcVersion));
      const existingContentDesc = (ctx.changeSummary && ctx.changeSummary.loaded)
        ? ('当前已有 ' + ctx.changeSummary.requiredModsCount + ' 个必装模组、' + ctx.changeSummary.optionalCount + ' 个可选包。')
        : '工作区已初始化运行环境。';
      body.appendChild(el('div', { className: 'callout info-callout row-between' },
        el('div', { className: 'row-main' },
          el('strong', { text: '当前环境：' + envLine }),
          el('div', { className: 'row-meta', text: existingContentDesc + ' 若无需重新导入，可直接点击「保持当前，下一步」。' })
        ),
        el('button', {
          type: 'button',
          className: 'btn btn-primary btn-sm',
          text: '保持当前，下一步',
          onClick: () => {
            state.step = 3;
            render();
          }
        })
      ));
    }

    const importEntryCards = [
      {
        id: 'upload',
        title: '上传标准整合包',
        desc: '自动识别 .mrpack / Prism / CurseForge 导出包环境与模组，省心且节省流量'
      },
      {
        id: 'local_dir',
        title: '导入本机游戏目录',
        desc: '只读扫描你电脑上已装好的客户端目录（.minecraft），自动匹配 Modrinth'
      },
      {
        id: 'manual',
        title: '从零开始 / 手动填写',
        desc: '直接填写 MC 版本与加载器信息，稍后在工作台自由添加模组'
      }
    ];

    const activeCardMode = state.importMode === 'keep' ? '' : state.importMode;
    body.appendChild(el('div', { className: 'field' },
      el('label', { text: '选择你的整合包来源' }),
      el('div', { className: 'grid-3' },
        importEntryCards.map((ic) => el('button', {
          type: 'button',
          className: 'mode-card access-method-card' + (activeCardMode === ic.id ? ' selected' : ''),
          disabled: state.importAnalyzing || state.importCommitting || state.localDirScanning || state.localDirCommitting,
          onClick: async () => {
            if (state.importMode !== ic.id) {
              await cancelActiveImportPreviewQuietly();
              state.importMode = ic.id;
              state.importError = '';
              state.localDirError = '';
              render();
            }
          }
        },
          el('div', { className: 'mode-card-title', text: ic.title }),
          el('div', { className: 'mode-card-desc', text: ic.desc })
        ))
      )
    ));

    // Mode A: Upload standard modpack (.mrpack / Prism .zip / CurseForge .zip)
    if (state.importMode === 'upload') {
      const fileInput = el('input', {
        type: 'file',
        accept: '.mrpack,.zip',
        disabled: state.importAnalyzing || state.importCommitting,
        onChange: (e) => {
          state.selectedPackFile = (e.target.files && e.target.files[0]) ? e.target.files[0] : null;
          state.importError = '';
          render();
        }
      });

      const mirrorLabel = state.modrinthMirrorHost
        ? ('使用已配置的国内镜像加速识别（' + state.modrinthMirrorHost + '）')
        : ('使用国内镜像加速识别（' + DEFAULT_CHINA_MIRROR_HOST + '）');

      const analyzeBtn = el('button', {
        type: 'button',
        className: 'btn btn-soft',
        text: state.importAnalyzing ? '正在上传并分析…' : '上传并分析整合包',
        disabled: !state.selectedPackFile || state.importAnalyzing || state.importCommitting,
        onClick: async () => {
          if (!state.selectedPackFile) return;
          await cancelActiveImportPreviewQuietly();
          state.importAnalyzing = true;
          state.importError = '';
          render();
          try {
            const extraHeaders = {};
            if (state.useChinaMirrorForImport) {
              const effectiveMirror = state.modrinthMirrorHost || DEFAULT_CHINA_MIRROR_HOST;
              extraHeaders['X-Chiffon-Mirror-Host'] = encodeURIComponent(effectiveMirror);
              if (!state.modrinthMirrorHost) {
                state.modrinthMirrorHost = effectiveMirror;
              }
            }
            const report = await uploadBinary('/api/workbench/import-pack/analyze', state.selectedPackFile, extraHeaders);
            state.importPreview = report;
            state.importConflictMode = 'merge';
            if (report && report.environment) {
              if (report.environment.mc_version) state.mcVersion = report.environment.mc_version;
              if (report.environment.loader_type) state.loaderType = report.environment.loader_type;
              state.loaderVersion = report.environment.loader_version || '';
            }
            showToast('整合包分析完成，请确认下方账单与环境', 'ok');
          } catch (e) {
            state.importError = e.message || '分析整合包失败，请重试。';
          } finally {
            state.importAnalyzing = false;
            render();
          }
        }
      });

      body.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'field' },
          el('label', { text: '选择整合包文件（支持 .mrpack、Prism .zip、CurseForge .zip，最大 4096 MB）' }),
          fileInput,
          state.selectedPackFile
            ? el('div', { className: 'field-hint', text: '已选择：' + state.selectedPackFile.name + '（' + formatBytes(state.selectedPackFile.size) + '）' })
            : el('div', { className: 'field-hint', text: '自动识别 MC 版本、加载器，并尽量把模组交由 Modrinth 官方直链分发，大幅节省你的带宽。' })
        ),
        el('div', { className: 'row-between' },
          el('label', { className: 'check-row' },
            el('input', {
              type: 'checkbox',
              checked: state.useChinaMirrorForImport,
              disabled: state.importAnalyzing || state.importCommitting,
              onChange: (e) => { state.useChinaMirrorForImport = e.target.checked; }
            }),
            el('span', { text: mirrorLabel })
          ),
          analyzeBtn
        )
      ));

      if (state.importAnalyzing) {
        body.appendChild(el('div', {
          className: 'callout info-callout',
          text: '正在上传并分析整合包（大文件解析与 SHA-512 识别可能需要几秒到数十秒），请稍候…'
        }));
      }

      if (state.importError) {
        body.appendChild(el('div', { className: 'form-error', text: state.importError }));
      }

      if (state.importPreview) {
        const rep = state.importPreview;
        const env = rep.environment || {};
        const sum = rep.summary || {};
        const envLabel = 'MC ' + (env.mc_version || state.mcVersion) + ' · ' + loaderDisplayName(env.loader_type || state.loaderType)
          + ((env.loader_type !== 'vanilla' && env.loader_version) ? (' ' + env.loader_version) : '');
        const billText = '已识别 ' + envLabel + '（' + (rep.format_label || rep.format) + '）。共 '
          + (sum.total_files_count || 0) + ' 个文件：'
          + (sum.modrinth_offload_count || 0) + ' 个文件（约 ' + formatBytes(sum.modrinth_offload_bytes || 0)
          + '）将直接从 Modrinth 下载，不走你的网速；剩余 '
          + (sum.self_hosted_count || 0) + ' 个文件（约 ' + formatBytes(sum.self_hosted_bytes || 0)
          + '）将由你的更新地址提供。';

        body.appendChild(el('div', { className: 'callout success-callout stack-sm' },
          el('strong', { text: '带宽账单预览' }),
          el('div', { text: billText }),
          sum.ignored_files_count > 0
            ? el('div', { className: 'field-hint', text: '已自动跳过 ' + sum.ignored_files_count + ' 个个人设置（如 options.txt）、服务端专用模组或受限文件。' })
            : null
        ));

        if (rep.unbundled_curseforge_mod_count > 0) {
          body.appendChild(el('div', {
            className: 'callout warn-callout',
            text: '检测到 CurseForge 清单中包含 ' + rep.unbundled_curseforge_mod_count
              + ' 个未附带本体的模组引用（已自动识别环境与配置文件）。如需把这些模组一并导入，建议导出为 .mrpack，或改用「导入本机游戏目录」直接扫描已安装的模组文件夹。'
          }));
        }

        if (rep.modrinth_lookup_degraded) {
          body.appendChild(el('div', {
            className: 'callout warn-callout',
            text: rep.modrinth_lookup_warning || '部分或全部模组未能连接 Modrinth 完成识别，已暂归为自托管（可在配置镜像后重试）。'
          }));
        }

        if (rep.existing_workspace_has_content) {
          body.appendChild(el('div', { className: 'subcard stack-sm' },
            el('strong', {
              text: '当前工作区已有内容（' + rep.existing_mods_count + ' 个模组、'
                + rep.existing_configs_count + ' 个配置、' + rep.existing_extra_items_count + ' 个附加资源）'
            }),
            el('div', { className: 'option-inline-group' },
              el('label', { className: 'check-row' },
                el('input', {
                  type: 'radio',
                  name: 'wizard-import-conflict',
                  value: 'merge',
                  checked: state.importConflictMode === 'merge',
                  onChange: () => { state.importConflictMode = 'merge'; }
                }),
                el('span', { text: '合并导入（保留现有文件，按文件名更新同名项）' })
              ),
              el('label', { className: 'check-row' },
                el('input', {
                  type: 'radio',
                  name: 'wizard-import-conflict',
                  value: 'replace',
                  checked: state.importConflictMode === 'replace',
                  onChange: () => { state.importConflictMode = 'replace'; }
                }),
                el('span', { text: '覆盖导入（清空旧模组与配置后导入本次整合包）' })
              )
            )
          ));
        }

        body.appendChild(buildEnvironmentSubcard('确认或微调识别出的运行环境'));
      }
    }

    // Mode B: Import local instance directory (reuses /api/workbench/scan/preview & commit)
    if (state.importMode === 'local_dir') {
      const dirInput = el('input', {
        type: 'text',
        value: state.localDirPath,
        disabled: state.localDirScanning || state.localDirCommitting,
        placeholder: '例如 D:\\Games\\Minecraft\\.minecraft 或 Prism 实例的 minecraft 目录路径',
        onInput: (e) => {
          state.localDirPath = e.target.value.trim();
          state.localDirError = '';
        }
      });

      const scanBtn = el('button', {
        type: 'button',
        className: 'btn btn-soft',
        text: state.localDirScanning ? '正在扫描…' : '扫描目录',
        disabled: state.localDirScanning || state.localDirCommitting,
        onClick: async () => {
          if (!state.localDirPath) {
            state.localDirError = '请先输入本机客户端游戏目录的完整路径。';
            render();
            return;
          }
          state.localDirScanning = true;
          state.localDirError = '';
          state.localDirReport = null;
          render();
          try {
            const report = await apiRequest('/api/workbench/scan/preview', {
              method: 'POST',
              json: {
                instance_dir: state.localDirPath,
                use_modrinth_lookup: state.localDirUseModrinth
              }
            });
            state.localDirReport = report;
            showToast('本机游戏目录扫描完成', 'ok');
          } catch (e) {
            state.localDirError = e.message || '扫描目录失败，请确认路径存在且可读。';
          } finally {
            state.localDirScanning = false;
            render();
          }
        }
      });

      body.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'field' },
          el('label', { text: '本机客户端游戏目录路径（严格只读，绝不修改原目录）' }),
          el('div', { className: 'input-action-row' }, dirInput, scanBtn)
        ),
        el('label', { className: 'check-row' },
          el('input', {
            type: 'checkbox',
            checked: state.localDirUseModrinth,
            disabled: state.localDirScanning || state.localDirCommitting,
            onChange: (e) => { state.localDirUseModrinth = e.target.checked; }
          }),
          el('span', { text: '启用 Modrinth SHA-512 识别（已上架的模组将走官方直链，不占你的上传带宽）' })
        )
      ));

      if (state.localDirScanning) {
        body.appendChild(el('div', {
          className: 'callout info-callout',
          text: '正在扫描本机目录并计算文件哈希，请稍候…'
        }));
      }

      if (state.localDirError) {
        body.appendChild(el('div', { className: 'form-error', text: state.localDirError }));
      }

      if (state.localDirReport) {
        const rep = state.localDirReport;
        if (rep.dedicated_server_warning && rep.server_warning_zh) {
          body.appendChild(el('div', { className: 'callout danger-callout', text: rep.server_warning_zh }));
        }
        const bill = computeScanBandwidthBill(rep);
        if (bill) {
          body.appendChild(el('div', { className: 'callout success-callout stack-sm' },
            el('strong', { text: '扫描结果与带宽账单' }),
            el('div', {
              text: '共发现 ' + bill.totalFiles + ' 个待导入文件：'
                + bill.modrinthOffloadCount + ' 个文件（约 ' + formatBytes(bill.modrinthOffloadBytes)
                + '）将直接从 Modrinth 下载，不走你的网速；剩余 '
                + bill.selfHostedCount + ' 个文件（约 ' + formatBytes(bill.selfHostedBytes)
                + '）将由你的更新地址提供。'
            })
          ));
        }
      }

      body.appendChild(buildEnvironmentSubcard('确认本机整合包的目标运行环境'));
    }

    // Mode C: Manual / start from scratch
    if (state.importMode === 'manual') {
      body.appendChild(buildEnvironmentSubcard('整合包目标运行环境'));
    }

    // Footer buttons for Step 2
    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn',
      text: '上一步',
      disabled: state.importAnalyzing || state.importCommitting || state.localDirScanning || state.localDirCommitting,
      onClick: async () => {
        await cancelActiveImportPreviewQuietly();
        state.step = 1;
        render();
      }
    }));

    if (state.importMode === 'upload' && state.importPreview) {
      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn',
        text: '取消导入',
        disabled: state.importCommitting,
        onClick: async () => {
          await cancelActiveImportPreviewQuietly();
          state.selectedPackFile = null;
          render();
        }
      }));
      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: state.importCommitting ? '正在导入…' : '确认导入并进入下一步',
        disabled: state.importCommitting,
        onClick: async () => {
          state.importCommitting = true;
          state.importError = '';
          render();
          try {
            const parsedJava = state.javaMajor ? Number.parseInt(state.javaMajor, 10) : null;
            const res = await apiRequest('/api/workbench/import-pack/commit', {
              method: 'POST',
              json: {
                preview_id: state.importPreview.preview_id,
                conflict_mode: state.importConflictMode,
                mc_version: state.mcVersion,
                loader_type: state.loaderType,
                loader_version: state.loaderType === 'vanilla' ? '' : (state.loaderVersion || ''),
                java_major: Number.isFinite(parsedJava) && parsedJava > 0 ? parsedJava : null
              }
            });
            state.importPreview = null;
            state.selectedPackFile = null;
            state.bandwidthBill = {
              totalFiles: (res.modrinth_offload_count || 0) + (res.self_hosted_count || 0),
              modrinthOffloadCount: res.modrinth_offload_count || 0,
              modrinthOffloadBytes: res.modrinth_offload_bytes || 0,
              selfHostedCount: res.self_hosted_count || 0,
              selfHostedBytes: res.self_hosted_bytes || 0
            };
            if (res.pack) {
              ctx.packMeta = res.pack;
              ctx.emit('brandingChanged', { pack: res.pack });
            }
            if (typeof ctx.markSessionDirty === 'function') {
              ctx.markSessionDirty('mods');
            }
            if (typeof ctx.refreshChangeSummary === 'function') {
              await ctx.refreshChangeSummary();
            }
            showToast('整合包已导入工作区', 'ok');
            state.step = 3;
          } catch (e) {
            state.importError = e.message || '导入工作区失败，请重试。';
          } finally {
            state.importCommitting = false;
            render();
          }
        }
      }));
    } else if (state.importMode === 'local_dir' && state.localDirReport) {
      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: state.localDirCommitting ? '正在导入…' : '确认导入目录并进入下一步',
        disabled: state.localDirCommitting,
        onClick: async () => {
          state.localDirCommitting = true;
          state.localDirError = '';
          render();
          try {
            const bill = computeScanBandwidthBill(state.localDirReport);
            await apiRequest('/api/workbench/scan/commit', {
              method: 'POST',
              json: {
                instance_dir: state.localDirPath,
                use_modrinth_lookup: state.localDirUseModrinth
              }
            });
            await saveWizardEnvironment();
            state.bandwidthBill = bill;
            if (typeof ctx.markSessionDirty === 'function') {
              ctx.markSessionDirty('mods');
            }
            if (typeof ctx.refreshChangeSummary === 'function') {
              await ctx.refreshChangeSummary();
            }
            showToast('本机游戏目录已导入工作区', 'ok');
            state.step = 3;
          } catch (e) {
            state.localDirError = e.message || '提交目录导入失败。';
          } finally {
            state.localDirCommitting = false;
            render();
          }
        }
      }));
    } else {
      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '下一步：访问地址',
        disabled: state.importAnalyzing || state.localDirScanning,
        onClick: () => {
          state.step = 3;
          render();
        }
      }));
    }
  }

  // ==================== Step 3: Access Address & Probe ====================

  function renderProbeFeedback(mount) {
    clearEl(mount);
    if (state.probeBusy) {
      mount.appendChild(el('div', {
        className: 'callout info-callout',
        text: '正在测试连接，请稍候（最多 4 秒）…'
      }));
      return;
    }
    const res = state.probeResult;
    if (!res) return;

    if (res.status === 'ok') {
      mount.appendChild(el('div', {
        className: 'callout success-callout',
        text: res.message || '连接成功，已确认为当前 Chiffon Server。'
      }));
      return;
    }

    if (res.blocking) {
      mount.appendChild(el('div', {
        className: 'form-error',
        text: res.message || '地址校验未通过，请核对后重试。'
      }));
      return;
    }

    const warnBox = el('div', { className: 'callout warn-callout stack-sm' },
      el('div', { text: res.message || '未能回连该地址，请确认配置无误。' })
    );
    if (res.can_override) {
      warnBox.appendChild(el('label', { className: 'check-row' },
        el('input', {
          type: 'checkbox',
          checked: state.probeOverrideConfirmed,
          onChange: (e) => {
            state.probeOverrideConfirmed = e.target.checked;
          }
        }),
        el('span', { text: '我已确认可用，仍要保存（例如路由器不支持 NAT 回流，但朋友外部可访问）' })
      ));
    }
    mount.appendChild(warnBox);
  }

  function renderBandwidthEchoBanner(body) {
    const bill = state.bandwidthBill;
    if (!bill) return;
    let msg;
    if (bill.selfHostedCount <= 0 && bill.modrinthOffloadCount > 0) {
      msg = '本次导入的 ' + bill.modrinthOffloadCount + ' 个模组/资源将全部由玩家直接从 Modrinth 下载，你的更新地址只需提供极小的清单文件（不到 1 MB）。';
    } else if (bill.modrinthOffloadCount > 0) {
      msg = '只需为剩余约 ' + formatBytes(bill.selfHostedBytes) + '（' + bill.selfHostedCount
        + ' 个文件）提供下载地址，其余 ' + bill.modrinthOffloadCount + ' 个文件（约 '
        + formatBytes(bill.modrinthOffloadBytes) + '）将由玩家直接从 Modrinth 下载。';
    } else {
      msg = '本次导入共 ' + bill.selfHostedCount + ' 个文件（约 ' + formatBytes(bill.selfHostedBytes) + '）将由你的更新地址提供。';
    }
    body.appendChild(el('div', { className: 'callout info-callout', text: msg }));
  }

  function renderStep3(body, foot) {
    const isProdView = state.selectedMode === 'production';
    const errBox = el('div', { className: 'form-error hidden' });
    const probeFeedbackMount = el('div', { className: 'stack-sm' });

    renderBandwidthEchoBanner(body);

    if (!isProdView) {
      const portStr = String(state.downloadPort || 8765);

      const urlInput = el('input', {
        type: 'url',
        value: state.publicBaseUrl,
        placeholder: '例如 http://frp.example.com:12345 或 http://192.168.1.10:' + portStr,
        onInput: (e) => {
          state.publicBaseUrl = e.target.value.trim();
          state.probeResult = null;
          state.probeOverrideConfirmed = false;
          urlInput.classList.remove('input-invalid');
          errBox.classList.add('hidden');
          renderProbeFeedback(probeFeedbackMount);
        }
      });

      const runProbe = async () => {
        errBox.classList.add('hidden');
        urlInput.classList.remove('input-invalid');
        const targetUrl = (state.publicBaseUrl || '').trim();
        if (!targetUrl) {
          urlInput.classList.add('input-invalid');
          errBox.textContent = '请先填写或选择一个更新下载地址，再测试连接。';
          errBox.classList.remove('hidden');
          urlInput.focus();
          return;
        }
        state.probeBusy = true;
        state.probeResult = null;
        state.probeOverrideConfirmed = false;
        renderProbeFeedback(probeFeedbackMount);
        probeBtn.disabled = true;
        try {
          const res = await apiRequest('/api/workbench/setup/probe-address', {
            method: 'POST',
            json: { url: targetUrl, mode: 'standalone' }
          });
          state.probeResult = res;
          if (res && res.pack_suffix_stripped && res.normalized_url) {
            state.publicBaseUrl = res.normalized_url;
            urlInput.value = res.normalized_url;
          }
          if (res && res.blocking) {
            urlInput.classList.add('input-invalid');
          }
        } catch (e) {
          state.probeResult = {
            ok: false,
            status: 'probe_error',
            blocking: false,
            can_override: true,
            message: '探测请求失败：' + e.message
          };
        } finally {
          state.probeBusy = false;
          probeBtn.disabled = false;
          renderProbeFeedback(probeFeedbackMount);
        }
      };

      const probeBtn = el('button', {
        type: 'button',
        className: 'btn btn-soft',
        text: '测试连接',
        disabled: state.probeBusy,
        onClick: runProbe
      });

      const methodCards = [
        {
          id: 'frp',
          title: '和异地朋友联机（内网穿透）',
          desc: '通过 SakuraFRP、OpenFrp 等工具映射更新下载端口 ' + portStr
        },
        {
          id: 'lan',
          title: '同局域网 / 虚拟局域网',
          desc: '同寝室、同 Wi-Fi，或 ZeroTier / Tailscale 等虚拟局域网'
        },
        {
          id: 'local',
          title: '还没配好，先在本机试跑',
          desc: '先用本机地址体验完整流程，配好穿透后随时回设置修改'
        }
      ];

      body.appendChild(el('div', { className: 'field' },
        el('label', { text: '选择玩家连接你的方式' }),
        el('div', { className: 'grid-3' },
          methodCards.map((mc) => el('button', {
            type: 'button',
            className: 'mode-card access-method-card' + (state.accessMethod === mc.id ? ' selected' : ''),
            onClick: () => {
              state.accessMethod = mc.id;
              if (mc.id === 'local') {
                state.publicBaseUrl = 'http://127.0.0.1:' + portStr;
                state.probeResult = null;
                state.probeOverrideConfirmed = false;
              }
              render();
            }
          },
            el('div', { className: 'mode-card-title', text: mc.title }),
            el('div', { className: 'mode-card-desc', text: mc.desc })
          ))
        )
      ));

      if (state.accessMethod === 'frp') {
        const frpGuide = el('details', { className: 'subcard details-card', open: true },
          el('summary', { text: '3 步配置内网穿透（端口 ' + portStr + '，不要填游戏端口 25565）' }),
          el('div', { className: 'details-body stack-sm' },
            el('div', { className: 'row-meta', text: '1. 在穿透工具中新建一条「TCP」隧道。' }),
            el('div', { className: 'row-meta', text: '2. 本地 IP 填 127.0.0.1，本地端口填当前更新下载端口 ' + portStr + '（切勿填写 MC 游戏联机端口 25565）。' }),
            el('div', { className: 'row-meta', text: '3. 启动隧道后，将生成的节点地址和远程端口拼成 http://域名:远程端口 粘贴到下方输入框。' })
          )
        );
        body.appendChild(frpGuide);
      } else if (state.accessMethod === 'lan') {
        const ipButtons = state.localIpv4List.length > 0
          ? el('div', { className: 'ip-chip-list' },
              state.localIpv4List.map((cand) => {
                const candidateUrl = 'http://' + cand.ip + ':' + portStr;
                const isSelectedIp = state.publicBaseUrl === candidateUrl;
                const tag = cand.category === 'vlan' ? '虚拟局域网'
                  : (cand.category === 'virtual' ? '虚拟网卡' : '局域网');
                const label = cand.display_name || cand.interface_name || tag;
                return el('button', {
                  type: 'button',
                  className: 'btn btn-sm ' + (isSelectedIp ? 'btn-primary' : 'btn-soft'),
                  onClick: () => {
                    state.publicBaseUrl = candidateUrl;
                    state.probeResult = null;
                    state.probeOverrideConfirmed = false;
                    urlInput.value = candidateUrl;
                    urlInput.classList.remove('input-invalid');
                    errBox.classList.add('hidden');
                    render();
                  }
                },
                  el('span', { className: 'mono', text: cand.ip + ':' + portStr }),
                  el('span', { className: 'ip-chip-meta', text: '· ' + label })
                );
              })
            )
          : el('div', {
              className: 'row-meta',
              text: '未自动检测到可用的局域网 IPv4 地址，请手动在下方输入 http://你的局域网IP:' + portStr + '。'
            });
        body.appendChild(el('div', { className: 'subcard stack-sm' },
          el('strong', { text: '点击一键填入本机局域网 / 虚拟局域网地址（端口 ' + portStr + '）' }),
          el('div', { className: 'row-meta', text: '请优先选择你实际连网的网卡或 ZeroTier / Tailscale 地址，避开 WSL / Docker / VMware 等虚拟网卡。' }),
          ipButtons
        ));
      } else {
        const localUrl = 'http://127.0.0.1:' + portStr;
        body.appendChild(el('div', { className: 'callout info-callout row-between' },
          el('div', { text: '已准备本机试跑地址 ' + localUrl + '（仅限本机测试，配好穿透后随时回「设置」修改）。' }),
          state.publicBaseUrl !== localUrl
            ? el('button', {
                type: 'button',
                className: 'btn btn-sm btn-soft',
                text: '一键填入',
                onClick: () => {
                  state.publicBaseUrl = localUrl;
                  state.probeResult = null;
                  state.probeOverrideConfirmed = false;
                  render();
                }
              })
            : null
        ));
      }

      const mirrorInput = el('input', {
        type: 'text',
        value: state.modrinthMirrorHost,
        placeholder: '可选，如 mod.mcimirror.top（国内加速 Modrinth 搜索）',
        onInput: (e) => { state.modrinthMirrorHost = e.target.value.trim(); }
      });

      const rewriteChk = el('input', {
        type: 'checkbox',
        checked: state.modrinthRewriteDownloads,
        onChange: (e) => { state.modrinthRewriteDownloads = e.target.checked; }
      });

      const offlineChk = el('input', {
        type: 'checkbox',
        checked: state.allowOfflineFallback,
        onChange: (e) => { state.allowOfflineFallback = e.target.checked; }
      });

      body.appendChild(el('div', { className: 'field' },
        el('label', { text: '玩家访问的更新下载地址 *' }),
        el('div', { className: 'input-action-row' }, urlInput, probeBtn),
        el('div', { className: 'field-hint', text: '请包含 http:// 或 https:// 及端口号，末尾无需加 /pack。' })
      ));

      renderProbeFeedback(probeFeedbackMount);
      body.appendChild(probeFeedbackMount);

      const mirrorSection = el('div', { className: 'split-2' },
        el('div', { className: 'field' },
          el('label', { text: 'Modrinth 国内镜像加速（可选）' }),
          mirrorInput
        ),
        el('div', { className: 'stack-sm' },
          el('label', { className: 'check-row' }, rewriteChk, el('span', { text: '发版时将 Modrinth 下载链接也指向该镜像' })),
          el('label', { className: 'check-row' }, offlineChk, el('span', { text: '更新源暂时离线时允许玩家以本地版本进服' }))
        )
      );

      if (state.selectedRole === 'casual') {
        body.appendChild(el('details', { className: 'subcard details-card' },
          el('summary', { text: '国内网络与离线选项（可选）' }),
          el('div', { className: 'details-body' }, mirrorSection)
        ));
      } else {
        body.appendChild(mirrorSection);
      }
      body.appendChild(errBox);

      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn',
        text: '上一步',
        onClick: () => { state.step = 2; render(); }
      }));
      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '下一步：发版保护与安全',
        onClick: () => {
          errBox.classList.add('hidden');
          const trimmed = (state.publicBaseUrl || '').trim();
          if (!trimmed || !/^https?:\/\/[^/\s]+/i.test(trimmed)) {
            urlInput.classList.add('input-invalid');
            errBox.textContent = '请填写合法的对外更新地址（需以 http:// 或 https:// 开头，例如 http://frp.example.com:12345）。';
            errBox.classList.remove('hidden');
            urlInput.focus();
            return;
          }
          if (isSuspectedGamePortUrl(trimmed)) {
            urlInput.classList.add('input-invalid');
            errBox.textContent = '检测到端口 25565：这通常是 Minecraft 游戏联机端口，不是更新下载端口（' + portStr + '）。请改填更新下载端口地址。';
            errBox.classList.remove('hidden');
            urlInput.focus();
            return;
          }
          if (state.probeResult && state.probeResult.blocking) {
            urlInput.classList.add('input-invalid');
            errBox.textContent = state.probeResult.message || '连接测试未通过，请修正地址后重试。';
            errBox.classList.remove('hidden');
            urlInput.focus();
            return;
          }
          if (state.probeResult && !state.probeResult.ok && state.probeResult.can_override && !state.probeOverrideConfirmed) {
            errBox.textContent = '连接测试未能在本机回连该地址。如已通过朋友确认外部可访问，请勾选上方「我已确认可用，仍要保存」后再继续。';
            errBox.classList.remove('hidden');
            return;
          }
          state.publicBaseUrl = trimmed.replace(/\/+$/, '').replace(/\/pack$/i, '');
          state.step = 4;
          render();
        }
      }));
      return;
    }

    // Production mode Step 3: domains + live deploy-kit preview + address reachability probe
    const staticInput = el('input', {
      type: 'text',
      value: state.staticDomain,
      placeholder: '例如 dl.example.com',
      onInput: (e) => {
        state.staticDomain = e.target.value.trim();
        state.probeResult = null;
        state.probeOverrideConfirmed = false;
        renderProbeFeedback(probeFeedbackMount);
      }
    });
    const hsInput = el('input', {
      type: 'text',
      value: state.handshakeDomain,
      placeholder: '例如 hs.example.com（不要套 CDN）',
      onInput: (e) => { state.handshakeDomain = e.target.value.trim(); }
    });
    const cdnChk = el('input', {
      type: 'checkbox',
      checked: state.useCdn,
      onChange: (e) => {
        state.useCdn = e.target.checked;
        cdnDomainField.classList.toggle('hidden', !state.useCdn);
      }
    });
    const cdnDomainInput = el('input', {
      type: 'text',
      value: state.cdnDomain,
      placeholder: '例如 cdn.example.com（留空则直接回源静态域名）',
      onInput: (e) => {
        state.cdnDomain = e.target.value.trim();
        state.probeResult = null;
        state.probeOverrideConfirmed = false;
        renderProbeFeedback(probeFeedbackMount);
      }
    });
    const cdnDomainField = el('div', { className: 'field' + (state.useCdn ? '' : ' hidden') },
      el('label', { text: '对外 CDN 加速域名（可选）' }),
      cdnDomainInput
    );

    const prodUrlInput = el('input', {
      type: 'url',
      value: state.publicBaseUrl,
      placeholder: '例如 https://dl.example.com（留空默认按上方域名生成 https:// 地址）',
      onInput: (e) => {
        state.publicBaseUrl = e.target.value.trim();
        state.probeResult = null;
        state.probeOverrideConfirmed = false;
        prodUrlInput.classList.remove('input-invalid');
        errBox.classList.add('hidden');
        renderProbeFeedback(probeFeedbackMount);
      }
    });

    const prodProbeBtn = el('button', {
      type: 'button',
      className: 'btn btn-soft',
      text: '测试连接',
      disabled: state.probeBusy,
      onClick: async () => {
        errBox.classList.add('hidden');
        prodUrlInput.classList.remove('input-invalid');
        const fallbackHost = (state.useCdn && state.cdnDomain) ? state.cdnDomain : state.staticDomain;
        const targetUrl = (state.publicBaseUrl || (fallbackHost ? ('https://' + fallbackHost) : '')).trim();
        if (!targetUrl) {
          errBox.textContent = '请先填写静态源站域名或对外更新地址。';
          errBox.classList.remove('hidden');
          return;
        }
        state.probeBusy = true;
        state.probeResult = null;
        state.probeOverrideConfirmed = false;
        renderProbeFeedback(probeFeedbackMount);
        prodProbeBtn.disabled = true;
        try {
          const res = await apiRequest('/api/workbench/setup/probe-address', {
            method: 'POST',
            json: { url: targetUrl, mode: 'production' }
          });
          state.probeResult = res;
          if (res && res.pack_suffix_stripped && res.normalized_url) {
            state.publicBaseUrl = res.normalized_url;
            prodUrlInput.value = res.normalized_url;
          }
          if (res && res.blocking) {
            prodUrlInput.classList.add('input-invalid');
          }
        } catch (e) {
          state.probeResult = {
            ok: false,
            status: 'probe_error',
            blocking: false,
            can_override: true,
            message: '探测请求失败：' + e.message
          };
        } finally {
          state.probeBusy = false;
          prodProbeBtn.disabled = false;
          renderProbeFeedback(probeFeedbackMount);
        }
      }
    });

    const kitPreviewMount = el('div', { className: 'stack-sm' });
    const renderKitBox = () => {
      clearEl(kitPreviewMount);
      if (!state.deployKit) return;
      for (const w of (state.deployKit.warnings || [])) {
        kitPreviewMount.appendChild(el('div', { className: 'callout warn-callout', text: w }));
      }
      kitPreviewMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'row-between' },
          el('strong', { text: 'Caddyfile' }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-soft',
            text: '复制 Caddyfile',
            onClick: () => copyText(state.deployKit.caddyfile, '已复制 Caddyfile')
          })
        ),
        el('pre', { className: 'code-block', text: state.deployKit.caddyfile })
      ));
      kitPreviewMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'row-between' },
          el('strong', { text: 'docker-compose.yml' }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-soft',
            text: '复制 docker-compose.yml',
            onClick: () => copyText(state.deployKit.docker_compose_yml, '已复制 docker-compose.yml')
          })
        ),
        el('pre', { className: 'code-block', text: state.deployKit.docker_compose_yml })
      ));
    };

    const previewBtn = el('button', {
      type: 'button',
      className: 'btn btn-soft',
      text: '实时生成部署配置模板',
      onClick: async () => {
        errBox.classList.add('hidden');
        try {
          previewBtn.disabled = true;
          const kit = await apiRequest('/api/workbench/deploy-kit/preview', {
            method: 'POST',
            json: {
              static_domain: state.staticDomain,
              handshake_domain: state.handshakeDomain,
              use_cdn: state.useCdn,
              cdn_domain: state.useCdn && state.cdnDomain ? state.cdnDomain : null
            }
          });
          state.deployKit = kit;
          const publicHost = (state.useCdn && state.cdnDomain) ? state.cdnDomain : state.staticDomain;
          if (publicHost && !state.publicBaseUrl) {
            state.publicBaseUrl = 'https://' + publicHost;
            prodUrlInput.value = state.publicBaseUrl;
          }
          renderKitBox();
          showToast('部署模板已生成，可直接复制使用', 'ok');
        } catch (e) {
          errBox.textContent = e.message;
          errBox.classList.remove('hidden');
        } finally {
          previewBtn.disabled = false;
        }
      }
    });

    body.appendChild(el('div', { className: 'split-2' },
      el('div', { className: 'field' }, el('label', { text: '静态源站域名 *' }), staticInput),
      el('div', { className: 'field' }, el('label', { text: '握手服务域名（不要套 CDN）*' }), hsInput)
    ));
    body.appendChild(el('label', { className: 'check-row' }, cdnChk, el('span', { text: '静态文件接入 CDN 加速（推荐大服开启）' })));
    body.appendChild(cdnDomainField);
    body.appendChild(el('div', { className: 'field' },
      el('label', { text: '玩家对外更新地址（可选连通性探测）' }),
      el('div', { className: 'input-action-row' }, prodUrlInput, prodProbeBtn)
    ));
    renderProbeFeedback(probeFeedbackMount);
    body.appendChild(probeFeedbackMount);
    body.appendChild(el('div', { className: 'row' }, previewBtn));
    body.appendChild(errBox);
    renderKitBox();
    body.appendChild(kitPreviewMount);

    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn',
      text: '上一步',
      onClick: () => { state.step = 2; render(); }
    }));
    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn btn-primary',
      text: '下一步：发版保护与安全',
      onClick: () => {
        const host = (state.useCdn && state.cdnDomain) ? state.cdnDomain : state.staticDomain;
        if (!state.publicBaseUrl && host) {
          state.publicBaseUrl = 'https://' + host;
        }
        if (state.publicBaseUrl && isSuspectedGamePortUrl(state.publicBaseUrl)) {
          prodUrlInput.classList.add('input-invalid');
          errBox.textContent = '检测到端口 25565：这通常是 Minecraft 游戏联机端口，请填写 HTTPS 静态源站或 CDN 地址。';
          errBox.classList.remove('hidden');
          return;
        }
        if (state.probeResult && state.probeResult.blocking) {
          prodUrlInput.classList.add('input-invalid');
          errBox.textContent = state.probeResult.message || '地址检测未通过，请修正后再继续。';
          errBox.classList.remove('hidden');
          return;
        }
        state.step = 4;
        render();
      }
    }));
  }

  // ==================== Step 4: Publishing Protection & Security ====================

  function renderStep4(body, foot) {
    const isStandaloneServer = serverMode === 'standalone' && state.selectedMode === 'standalone';
    const errBox = el('div', { className: 'form-error hidden' });

    if (!isStandaloneServer) {
      body.appendChild(el('div', { className: 'callout success-callout' },
        el('strong', { text: '私钥只留在你的电脑上，服务器不保存密码' }),
        el('div', {
          text: '专业生产模式下，工作台只负责整理内容和生成待签名发布包，不会要求你在这里输入或设置发版密码。'
        })
      ));
      body.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '发版流程' }),
        el('div', { className: 'row-meta', text: '1. 在工作台添加模组与说明，点击「生成待签名发布包」；' }),
        el('div', { className: 'row-meta', text: '2. 在自己电脑上用 chiffon-updater-tools.jar sign 完成离线签名；' }),
        el('div', { className: 'row-meta', text: '3. 上传至静态站并同步生效。' })
      ));
      body.appendChild(errBox);

      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn',
        text: '上一步',
        onClick: () => { state.step = 3; render(); }
      }));
      const finishBtn = el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '保存并查看摘要',
        onClick: async () => {
          errBox.classList.add('hidden');
          try {
            finishBtn.disabled = true;
            const payload = {
              allow_offline_fallback: state.allowOfflineFallback,
              modrinth_mirror_host: state.modrinthMirrorHost || null,
              modrinth_rewrite_downloads: state.modrinthRewriteDownloads
            };
            if (state.publicBaseUrl) {
              payload.public_base_url = state.publicBaseUrl;
            }
            const res = await apiRequest('/api/workbench/setup', { method: 'POST', json: payload });
            await saveWizardEnvironment();
            persistChosenUiProfile();
            state.latestSetup = res;
            ctx.setup = res;
            ctx.onSetupChanged();
            showToast('配置已保存', 'ok');
            state.step = 5;
            render();
          } catch (e) {
            errBox.textContent = e.message;
            errBox.classList.remove('hidden');
          } finally {
            finishBtn.disabled = false;
          }
        }
      });
      foot.appendChild(finishBtn);
      return;
    }

    const exists = !!state.latestSetup.key_a_store_exists;
    const alreadyUnlocked = !!state.latestSetup.key_a_unlocked;

    body.appendChild(el('div', {
      className: 'callout info-callout',
      text: exists
        ? '检测到本机已有加密的发版签名私钥（Key A）。它与登录后台的「管理口令」分开保护：管理口令只管登录网页，发版保护密码专门用来解锁给整合包签名的私钥。'
        : '请设置一个「发版保护密码」（至少 8 位），用来加密保护你的整合包签名私钥（Key A）。它和登录后台的「管理口令」不同——管理口令只管进网页，发版保护密码防止他人伪造更新推给玩家。'
    }));

    if (alreadyUnlocked) {
      body.appendChild(el('div', {
        className: 'callout success-callout',
        text: '当前本机发版保护已处于解锁状态（指纹：' + (state.latestSetup.key_a_fingerprint_16 || '-') + '），可以直接保存进入下一步。'
      }));
    }

    const pwInput = el('input', {
      type: 'password',
      autocomplete: exists ? 'current-password' : 'new-password',
      value: state.password,
      placeholder: exists ? '输入发版保护密码（至少 8 位）' : '设置发版保护密码（至少 8 位字符）'
    });
    const pwConfirmInput = el('input', {
      type: 'password',
      autocomplete: 'new-password',
      value: state.passwordConfirm,
      placeholder: '再次输入发版保护密码以确认'
    });

    const submitBtn = el('button', {
      type: 'button',
      className: 'btn btn-primary',
      text: alreadyUnlocked ? '保存并查看摘要' : (exists ? '解锁并查看摘要' : '创建保护并查看摘要')
    });

    const validateLive = () => {
      if (alreadyUnlocked && !pwInput.value) {
        pwInput.classList.remove('input-invalid');
        pwConfirmInput.classList.remove('input-invalid');
        errBox.classList.add('hidden');
        submitBtn.disabled = false;
        return true;
      }
      const pw = pwInput.value;
      const pw2 = pwConfirmInput.value;
      if (pw.length < 8) {
        pwInput.classList.add('input-invalid');
        errBox.textContent = '发版保护密码长度不能少于 8 位（当前 ' + pw.length + ' 位）。';
        errBox.classList.remove('hidden');
        submitBtn.disabled = true;
        return false;
      }
      pwInput.classList.remove('input-invalid');
      if (!exists && pw !== pw2) {
        pwConfirmInput.classList.add('input-invalid');
        errBox.textContent = '两次输入的发版保护密码不一致，请重新核对。';
        errBox.classList.remove('hidden');
        submitBtn.disabled = true;
        return false;
      }
      pwConfirmInput.classList.remove('input-invalid');
      errBox.classList.add('hidden');
      submitBtn.disabled = false;
      return true;
    };

    pwInput.addEventListener('input', () => {
      state.password = pwInput.value;
      validateLive();
    });
    pwConfirmInput.addEventListener('input', () => {
      state.passwordConfirm = pwConfirmInput.value;
      validateLive();
    });

    body.appendChild(el('div', { className: 'field' },
      el('label', { text: exists ? '发版保护密码' : '设置发版保护密码 *' }),
      pwInput,
      el('div', { className: 'field-hint', text: '密码不会以明文保存在硬盘中，请牢记以便下次重启服务端后解锁发版。' })
    ));

    if (!exists) {
      body.appendChild(el('div', { className: 'field' },
        el('label', { text: '再次确认发版保护密码 *' }),
        pwConfirmInput
      ));
    }

    body.appendChild(errBox);

    if (!alreadyUnlocked) {
      submitBtn.disabled = state.password.length < 8 || (!exists && state.password !== state.passwordConfirm);
    }

    submitBtn.addEventListener('click', async () => {
      if (!validateLive()) return;
      errBox.classList.add('hidden');
      try {
        submitBtn.disabled = true;
        const payload = {
          public_base_url: state.publicBaseUrl,
          allow_offline_fallback: state.allowOfflineFallback,
          modrinth_mirror_host: state.modrinthMirrorHost || null,
          modrinth_rewrite_downloads: state.modrinthRewriteDownloads
        };
        if (state.password) {
          payload.publishing_password = state.password;
        }
        const res = await apiRequest('/api/workbench/setup', { method: 'POST', json: payload });
        await saveWizardEnvironment();
        persistChosenUiProfile();
        state.latestSetup = res;
        state.password = '';
        state.passwordConfirm = '';
        ctx.setup = res;
        ctx.onSetupChanged();
        showToast('发版保护与对外地址已保存就绪', 'ok');
        state.step = 5;
        render();
      } catch (e) {
        pwInput.classList.add('input-invalid');
        errBox.textContent = e.message;
        errBox.classList.remove('hidden');
        submitBtn.disabled = false;
      }
    });

    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn',
      text: '上一步',
      onClick: () => { state.step = 3; render(); }
    }));
    foot.appendChild(submitBtn);
  }

  // ==================== Step 5: Summary ====================

  function renderStep5(body, foot) {
    const s = state.latestSetup || {};
    const isProd = s.mode === 'production' || state.selectedMode === 'production';
    const isPlainHttp = typeof s.public_base_url === 'string' && s.public_base_url.toLowerCase().startsWith('http://');

    body.appendChild(el('div', { className: 'callout success-callout' },
      el('strong', { text: '配置已保存！你的整合包工作台已就绪' }),
      el('div', {
        text: isProd
          ? '接下来请核对模组与文件，然后在「发布」页生成待签名发布包，在本机完成离线签名并上传生效。'
          : '接下来请核对模组与文件，然后在「发布」页发布第一个版本并导出引导包发给玩家。'
      })
    ));

    if (isProd && isPlainHttp) {
      body.appendChild(el('div', {
        className: 'callout warn-callout',
        text: '提醒：专业生产模式下当前填写的是未加密的 HTTP 地址，建议正式对外时使用 HTTPS 域名。'
      }));
    }

    if (s.bootstrap_uri) {
      body.appendChild(el('div', { className: 'field' },
        el('label', { text: '玩家引导链接（玩家可在游戏内向导粘贴接入）' }),
        el('div', { className: 'uri-box' },
          el('span', { className: 'uri-text', text: s.bootstrap_uri }),
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            text: '复制链接',
            onClick: () => copyText(s.bootstrap_uri, '已复制玩家引导链接')
          })
        )
      ));
    } else {
      body.appendChild(el('div', {
        className: 'callout info-callout',
        text: '引导链接将在配置对外地址与公钥后自动生成，随时可在「发布」页查看和复制。'
      }));
    }

    body.appendChild(el('div', { className: 'kv-grid' },
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '当前使用角色' }),
        el('div', { className: 'kv-value', text: getRoleLabel(state.selectedRole) })
      ),
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '对外更新地址' }),
        el('div', { className: 'kv-value mono', text: s.public_base_url || '尚未填写' })
      ),
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '目标运行环境' }),
        el('div', {
          className: 'kv-value mono',
          text: 'MC ' + state.mcVersion + ' · ' + loaderDisplayName(state.loaderType)
            + (state.loaderType !== 'vanilla' && state.loaderVersion ? (' ' + state.loaderVersion) : '')
            + ' · Java ' + (state.javaMajor || suggestJavaMajorForMcVersion(state.mcVersion))
        })
      ),
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '公钥短指纹' }),
        el('div', { className: 'kv-value mono', text: s.key_a_fingerprint_16 || '未初始化' })
      )
    ));

    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn',
      text: '返回修改',
      onClick: () => { state.step = 4; render(); }
    }));
    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn btn-primary',
      text: '进入工作台',
      onClick: () => modalHandle.close()
    }));
  }

  modalHandle = openModal({
    title: '配置向导',
    sizeClass: 'modal-lg wizard-modal',
    bodyNodes: [],
    onClose: () => {
      cancelActiveImportPreviewQuietly();
    }
  });
  render();
}
