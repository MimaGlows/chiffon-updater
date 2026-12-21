import {
  apiRequest,
  clearEl,
  closeModal,
  copyText,
  downloadTextFile,
  el,
  formatBytes,
  loaderDisplayName,
  openConfirmModal,
  openModal,
  showToast,
  suggestJavaMajorForMcVersion,
  uploadBinary
} from './api.js';

const STEP_LABELS = {
  VALIDATE_WORKSPACE: '1. 检查工作区文件与规则',
  STAGE_PACKWIZ: '2. 整理模组与资源索引',
  GENERATE_RELEASE: '3. 生成版本清单',
  SIGN_OR_PREPARE: '4. 签名或生成待签名发布包',
  VERIFY_INTEGRITY: '5. 校验文件完整性',
  ATOMIC_COMMIT: '6. 切换线上版本'
};

const ANNOUNCEMENT_LANGUAGES = [
  { code: 'zh_cn', label: '简体中文 (zh_cn)' },
  { code: 'en_us', label: 'English (en_us)' },
  { code: 'zh_tw', label: '繁體中文 (zh_tw)' },
  { code: 'ja_jp', label: '日本語 (ja_jp)' },
  { code: 'ko_kr', label: '한국어 (ko_kr)' }
];

function buildLanguageSelect(selectedCode, onChange) {
  const knownCodes = ANNOUNCEMENT_LANGUAGES.map((l) => l.code);
  const opts = ANNOUNCEMENT_LANGUAGES.map((l) => el('option', {
    value: l.code,
    text: l.label,
    selected: selectedCode === l.code
  }));
  if (selectedCode && !knownCodes.includes(selectedCode)) {
    opts.push(el('option', { value: selectedCode, text: selectedCode, selected: true }));
  }
  return el('select', { onChange: (e) => onChange(e.target.value) }, opts);
}

function nextFallbackLanguage(usedCodes) {
  for (const l of ANNOUNCEMENT_LANGUAGES) {
    if (!usedCodes.includes(l.code)) return l.code;
  }
  return 'en_us';
}

function mrpackErrorText(code) {
  switch (code) {
    case 'project_id_not_configured':
      return '当前为预发测试版：尚未绑定正式 Modrinth ID，官方引导包暂未解锁。'
        + '如需本地自测，可勾选下方「本地测试模式」并上传对应的更新器 JAR。';
    case 'unsupported_environment':
      return '当前环境暂不在游戏内更新器支持范围内（目前支持 MC 1.21.1 / 26.1.2 / 26.3 的 NeoForge 与 Fabric）。';
    case 'no_matching_version':
      return '未找到适配当前 Minecraft 版本与加载器的官方更新器，请核对运行环境或稍后重试。';
    case 'untrusted_metadata':
      return '官方更新器元数据校验未通过，已停止导出，请稍后重试。';
    case 'network_error':
      return '暂时无法连接到 Modrinth 或镜像源，请检查网络后重试。';
    case 'local_jar_missing':
    case 'local_updater_jar_missing':
      return '已开启本地测试模式，但尚未上传本地更新器 JAR，请先上传与当前加载器匹配的文件。';
    case 'local_jar_incompatible':
      return '本地更新器 JAR 与当前工作区加载器不匹配，请重新上传对应的文件。';
    case 'bootstrap_not_initialized':
      return '请先在「设置」中运行配置向导，填写对外地址并完成初始化。';
    default:
      return '导出引导包失败' + (code ? '（错误码：' + code + '）' : '')
        + '，请稍后重试或查看服务端日志。';
  }
}

function isPlainHttpUrl(urlStr) {
  if (!urlStr || typeof urlStr !== 'string') return false;
  try {
    return new URL(urlStr).protocol === 'http:';
  } catch (_) {
    return urlStr.trim().toLowerCase().startsWith('http:');
  }
}

function buildPlayerShareGuide(pack, setup) {
  const packName = (pack && pack.name) ? pack.name : '本服整合包';
  const lines = [
    '【' + packName + ' 安装与更新说明】',
    '1. 推荐导入方式：将群里的 .mrpack 引导包直接拖进 PCL / HMCL / Prism 启动器导入并启动，游戏会自动下载整个整合包。'
  ];
  if (setup && setup.bootstrap_uri) {
    lines.push('   （也可以在游戏内首次配置向导中粘贴引导链接：' + setup.bootstrap_uri + '）');
  }
  if (setup && setup.key_a_fingerprint_16) {
    lines.push('2. 首次启动会弹出安全信任确认框，请核对公钥指纹：' + setup.key_a_fingerprint_16 + '，确认一致后点击同意。');
  } else {
    lines.push('2. 首次启动会弹出安全信任确认框，核对整合包名称与地址无误后点击同意。');
  }
  lines.push('3. 提醒：Windows 下点完「退出并应用更新」后游戏会自动关闭，这不是闪退，回到启动器重新启动游戏即可。');
  return lines.join('\n');
}

let activePollTimer = null;

function stopPolling() {
  if (activePollTimer !== null) {
    window.clearInterval(activePollTimer);
    activePollTimer = null;
  }
}

export async function renderPublishPage(container, ctx, renderOpts = {}) {
  stopPolling();
  if (ctx && typeof ctx.setPageCleanup === 'function') {
    ctx.setPageCleanup(stopPolling);
  }

  const [{ setup, status }, brandingRes, configsRes, summary] = await Promise.all([
    ctx.refreshSetupAndHeader(),
    apiRequest('/api/workbench/branding', { method: 'GET' }),
    apiRequest('/api/workbench/configs', { method: 'GET' }),
    ctx.refreshChangeSummary()
  ]);

  const pack = brandingRes.pack || {};
  const configsList = (configsRes && configsRes.configs) || [];
  const bundlesCfg = Object.assign({ enabled: true, target_shard_mb: 12 }, (configsRes && configsRes.bundles) || {});
  const isStandalone = setup.mode === 'standalone';
  const isPublished = Boolean(setup.current_published_version);
  const isPlaintextStandalone = isStandalone && (!setup.public_base_url || isPlainHttpUrl(setup.public_base_url));
  const profile = (ctx && typeof ctx.getUiProfile === 'function') ? ctx.getUiProfile() : null;
  const isAuthorRole = Boolean(profile && profile.role === 'author');
  const advancedOpsExpanded = Boolean(profile && profile.modules && profile.modules.advancedOps);

  clearEl(container);

  // ==================== 1. Top: Pending Changes Summary ====================
  const summaryCard = el('div', { className: 'card stack-sm' });
  const unpubOpt = (summary && summary.unpublishedOptionalCount) || 0;
  const reqMods = (summary && summary.requiredModsCount) || 0;
  const optCount = (summary && summary.optionalCount) || 0;
  const totalContent = (summary && summary.totalContentCount) || 0;
  const hasNonOptionalDirty = ctx.sessionDirtyCategories
    ? Array.from(ctx.sessionDirtyCategories).some((c) => c !== 'optional')
    : false;

  if (ctx.pendingOfflineBundle) {
    summaryCard.appendChild(el('div', { className: 'row-between' },
      el('div', null,
        el('strong', { text: '已生成待签名发布包' }),
        el('div', {
          className: 'row-meta',
          text: '版本 ' + (ctx.pendingOfflineBundle.version || pack.version || '-')
            + ' 已写入暂存目录，完成本机离线签名并上传后即正式上线。'
        })
      ),
      el('span', { className: 'badge badge-blue', text: '待离线签名' })
    ));
  } else if (!isPublished) {
    if (totalContent > 0) {
      const parts = [];
      if (reqMods > 0) parts.push('+' + reqMods + ' 个必装模组');
      if (optCount > 0) parts.push('+' + optCount + ' 个可选包');
      if (configsList.length > 0) parts.push(configsList.length + ' 个配置文件');
      summaryCard.appendChild(el('div', { className: 'row-between' },
        el('div', null,
          el('strong', { text: '本次待发布内容' }),
          el('div', { className: 'row-meta', text: '首次发布：' + parts.join(' · ') })
        ),
        el('span', { className: 'badge badge-amber', text: '待首次发布' })
      ));
    } else {
      summaryCard.appendChild(el('div', { className: 'row-between' },
        el('div', null,
          el('strong', { text: '尚未添加整合包内容' }),
          el('div', { className: 'row-meta', text: '建议先前往「内容」页导入或添加模组，再发布第一个版本。' })
        ),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '去添加内容',
          onClick: () => ctx.navigateTo('content', { tab: 'mods' })
        })
      ));
    }
  } else if (unpubOpt > 0 || ctx.sessionDirty) {
    const detailText = (unpubOpt > 0 && !hasNonOptionalDirty)
      ? ('待发布：+' + unpubOpt + ' 个可选包改动')
      : (unpubOpt > 0
          ? ('工作区有未发布的改动（含 ' + unpubOpt + ' 个待发布可选包）')
          : '工作区有未发布的改动，发布后将同步给玩家。');
    summaryCard.appendChild(el('div', { className: 'row-between' },
      el('div', null,
        el('strong', { text: '本次变动摘要' }),
        el('div', { className: 'row-meta', text: detailText })
      ),
      el('span', { className: 'badge badge-amber', text: '有待发布改动' })
    ));
  } else {
    summaryCard.appendChild(el('div', { className: 'row-between' },
      el('div', null,
        el('strong', { text: '当前没有未发布的改动，无需重复发布' }),
        el('div', {
          className: 'row-meta',
          text: '线上版本 ' + setup.current_published_version + ' · 如修改了模组、可选包或设置，再来这里发布新版本即可。'
        })
      ),
      el('span', { className: 'badge badge-green', text: '已同步' })
    ));
  }
  container.appendChild(summaryCard);

  if (isAuthorRole) {
    container.appendChild(el('div', {
      className: 'callout info-callout',
      text: '内测分发提醒：建议保留默认排除的 options.txt 等玩家个人设置；整合包正式公开发布前，记得从稳定包中移除更新器。'
    }));
  }

  // ==================== 2. Middle: Publish Form ====================
  const verInput = el('input', {
    type: 'text',
    value: pack.version || '1.0.0',
    placeholder: '例如 1.0.1（每次发布需比线上版本更高）'
  });

  const existingTitles = (pack.announcement && pack.announcement.title) || {};
  const existingBodies = (pack.announcement && pack.announcement.body) || {};
  const existingLocaleKeys = Array.from(new Set([...Object.keys(existingTitles), ...Object.keys(existingBodies)]));
  let primaryLang = existingLocaleKeys.includes('zh_cn')
    ? 'zh_cn'
    : (existingLocaleKeys[0] || 'zh_cn');

  const titlePrimaryInput = el('input', {
    type: 'text',
    value: existingTitles[primaryLang] || '',
    placeholder: '例如：v1.0.1 更新公告'
  });
  const bodyPrimaryInput = el('textarea', {
    value: existingBodies[primaryLang] || '',
    placeholder: '写下本次新增或调整的内容，玩家更新时会看到这份说明…'
  });
  const primaryLangSelect = buildLanguageSelect(primaryLang, (nextCode) => {
    primaryLang = nextCode;
  });

  const extraLangEntries = [];
  for (const loc of existingLocaleKeys) {
    if (loc === primaryLang) continue;
    extraLangEntries.push({
      lang: loc,
      title: existingTitles[loc] || '',
      body: existingBodies[loc] || ''
    });
  }
  let extraLangsExpanded = extraLangEntries.length > 0;
  if (extraLangEntries.length === 0) {
    extraLangEntries.push({
      lang: nextFallbackLanguage([primaryLang]),
      title: '',
      body: ''
    });
  }

  const otherLangsMount = el('div', { className: 'stack-sm' });
  const otherLangsWrap = el('div', { className: 'subcard stack-md' + (extraLangsExpanded ? '' : ' hidden') }, otherLangsMount);

  function renderExtraLangEntries() {
    clearEl(otherLangsMount);
    extraLangEntries.forEach((entry, idx) => {
      const langSel = buildLanguageSelect(entry.lang, (nextCode) => {
        entry.lang = nextCode;
      });
      const tInput = el('input', {
        type: 'text',
        value: entry.title,
        placeholder: '对应语言的更新标题（可选）',
        onInput: (e) => { entry.title = e.target.value; }
      });
      const bInput = el('textarea', {
        value: entry.body,
        placeholder: '对应语言的更新说明（可选）',
        onInput: (e) => { entry.body = e.target.value; }
      });
      otherLangsMount.appendChild(el('div', { className: 'stack-sm' },
        el('div', { className: 'row-between' },
          el('div', { className: 'field' }, el('label', { text: '公告语言' }), langSel),
          extraLangEntries.length > 1
            ? el('button', {
                type: 'button',
                className: 'btn btn-sm btn-danger-soft',
                text: '移除该语言',
                onClick: () => {
                  extraLangEntries.splice(idx, 1);
                  renderExtraLangEntries();
                }
              })
            : null
        ),
        el('div', { className: 'field' }, el('label', { text: '更新标题（可选）' }), tInput),
        el('div', { className: 'field' }, el('label', { text: '更新说明（可选）' }), bInput)
      ));
    });

    if (extraLangEntries.length < ANNOUNCEMENT_LANGUAGES.length - 1) {
      otherLangsMount.appendChild(el('div', { className: 'row' },
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '+ 再添加一种语言',
          onClick: () => {
            const used = [primaryLang, ...extraLangEntries.map((x) => x.lang)];
            extraLangEntries.push({ lang: nextFallbackLanguage(used), title: '', body: '' });
            renderExtraLangEntries();
          }
        })
      ));
    }
  }
  renderExtraLangEntries();

  const toggleOtherLangsBtn = el('button', {
    type: 'button',
    className: 'btn btn-sm btn-ghost',
    text: extraLangsExpanded ? '收起其他语言更新说明' : '+ 添加其他语言更新说明（可选）',
    onClick: () => {
      extraLangsExpanded = !extraLangsExpanded;
      otherLangsWrap.classList.toggle('hidden', !extraLangsExpanded);
      toggleOtherLangsBtn.textContent = extraLangsExpanded ? '收起其他语言更新说明' : '+ 添加其他语言更新说明（可选）';
    }
  });

  const pipelineMount = el('div', { className: 'stack-sm' });
  let openOpsTabHelper = null;

  function renderJobSnapshot(job) {
    clearEl(pipelineMount);
    if (!job) return;

    const list = el('div', { className: 'pipeline-list' });
    for (const st of (job.steps || [])) {
      const stateCls = st.status === 'DONE' ? 'step-done'
        : (st.status === 'RUNNING' ? 'step-running'
          : (st.status === 'FAILED' ? 'step-failed' : ''));
      const dotText = st.status === 'DONE' ? '✓'
        : (st.status === 'FAILED' ? '!' : (st.status === 'RUNNING' ? '…' : '·'));
      list.appendChild(el('div', { className: 'pipeline-step ' + stateCls },
        el('div', { className: 'pipeline-dot', text: dotText }),
        el('div', { className: 'row-main' },
          el('div', { className: 'row-title', text: STEP_LABELS[st.name] || st.name }),
          st.message ? el('div', { className: 'row-meta', text: st.message }) : null
        )
      ));
    }
    pipelineMount.appendChild(list);

    const bundleSummaryText = (job.bundle_count && job.bundle_count > 0)
      ? ('小文件自动打包：已生成 ' + job.bundle_count + ' 个压缩片，合计 ' + formatBytes(job.bundle_total_bytes || 0))
      : '小文件自动打包：本次未生成额外压缩片';

    if (job.state === 'SUCCEEDED') {
      pipelineMount.appendChild(el('div', { className: 'callout success-callout stack-sm' },
        el('strong', { text: '发布成功！版本 ' + (job.version || '') + ' 已上线' }),
        el('div', { text: bundleSummaryText }),
        el('div', { className: 'row-meta mono', text: '清单校验摘要：' + (job.release_sha256 || '-') })
      ));
    } else if (job.state === 'READY_FOR_OFFLINE_SIGNING') {
      const stagingPath = job.staging_bundle_path || '-';
      pipelineMount.appendChild(el('div', { className: 'callout info-callout stack-sm' },
        el('strong', { text: '待签名发布包已生成，请按以下 3 步完成上线' }),
        el('div', { className: 'row-meta mono', text: '暂存目录：' + stagingPath }),
        el('div', { text: '1. 获取上方暂存目录中的待签名发布包。' }),
        el('div', { text: '2. 在维护者本机运行 chiffon-updater-tools.jar sign 完成离线签名（如开启了实验性首页功能，可一并使用 --launcher 签名）。' }),
        el('div', { text: '3. 将签名后的产物上传至你的静态站/服务器并同步生效。' }),
        el('div', { className: 'row-meta', text: bundleSummaryText }),
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-soft',
            text: '复制暂存路径',
            onClick: () => copyText(stagingPath, '已复制暂存目录路径')
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm',
            text: '展开部署模板',
            onClick: () => { if (openOpsTabHelper) openOpsTabHelper('deploy'); }
          })
        )
      ));
    } else if (job.state === 'FAILED') {
      const failedStep = (job.steps || []).find((s) => s.status === 'FAILED');
      pipelineMount.appendChild(el('div', { className: 'callout danger-callout stack-sm' },
        el('div', { text: '发布未完成（停在：' + (failedStep ? (STEP_LABELS[failedStep.name] || failedStep.name) : '未知步骤') + '）' }),
        el('div', { text: '原因：' + (job.error_message || '请核对配置后重试') }),
        el('div', { text: '本次失败不会影响线上原有版本，玩家可以继续正常游玩。' })
      ));
    }
  }

  async function executePublish() {
    const title = {};
    const body = {};
    if (titlePrimaryInput.value.trim()) title[primaryLang] = titlePrimaryInput.value.trim();
    if (bodyPrimaryInput.value.trim()) body[primaryLang] = bodyPrimaryInput.value.trim();
    for (const entry of extraLangEntries) {
      if (!entry.lang) continue;
      if (entry.title && entry.title.trim()) title[entry.lang] = entry.title.trim();
      if (entry.body && entry.body.trim()) body[entry.lang] = entry.body.trim();
    }

    const payload = { version: verInput.value.trim() || null };
    if (Object.keys(title).length > 0 || Object.keys(body).length > 0) {
      payload.announcement = { title, body };
    }

    try {
      publishBtn.disabled = true;
      const initialJob = await apiRequest('/api/workbench/publish', { method: 'POST', json: payload });
      renderJobSnapshot(initialJob);
      stopPolling();
      activePollTimer = window.setInterval(async () => {
        try {
          const snap = await apiRequest('/api/workbench/publish/' + encodeURIComponent(initialJob.job_id), { method: 'GET' });
          renderJobSnapshot(snap);
          if (snap.state !== 'RUNNING') {
            stopPolling();
            publishBtn.disabled = false;
            if (snap.state === 'SUCCEEDED') {
              showToast('版本 ' + (snap.version || '') + ' 发布成功！', 'ok');
              if (typeof ctx.clearSessionDirtyAfterLivePublish === 'function') {
                ctx.clearSessionDirtyAfterLivePublish();
              }
              await renderPublishPage(container, ctx, { lastJob: snap });
            } else if (snap.state === 'READY_FOR_OFFLINE_SIGNING') {
              showToast('待签名发布包已生成，请按指引在本机完成离线签名', 'ok');
              if (typeof ctx.setPendingOfflineBundle === 'function') {
                ctx.setPendingOfflineBundle({
                  version: snap.version || payload.version,
                  path: snap.staging_bundle_path || ''
                });
              }
              await renderPublishPage(container, ctx, { lastJob: snap });
            } else {
              showToast('发布失败：' + (snap.error_message || snap.error_code), 'err');
            }
          }
        } catch (pollErr) {
          stopPolling();
          publishBtn.disabled = false;
          showToast(pollErr.message, 'err');
        }
      }, 500);
    } catch (e) {
      publishBtn.disabled = false;
      showToast(e.message, 'err');
    }
  }

  function promptStandaloneUnlockThenPublish() {
    const pwInput = el('input', {
      type: 'password',
      autocomplete: 'current-password',
      placeholder: '请输入发版保护密码（至少 8 位）'
    });
    const errBox = el('div', { className: 'form-error hidden' });
    const unlockBtn = el('button', {
      type: 'button',
      className: 'btn btn-primary',
      text: '解锁并发布',
      onClick: async () => {
        if (pwInput.value.length < 8) {
          pwInput.classList.add('input-invalid');
          errBox.textContent = '发版保护密码长度至少 8 位。';
          errBox.classList.remove('hidden');
          return;
        }
        try {
          unlockBtn.disabled = true;
          const updatedSetup = await apiRequest('/api/workbench/setup', {
            method: 'POST',
            json: { publishing_password: pwInput.value }
          });
          ctx.setup = updatedSetup;
          ctx.onSetupChanged();
          closeModal();
          showToast('发版保护已解锁，正在开始发布…', 'ok');
          await executePublish();
        } catch (e) {
          pwInput.classList.add('input-invalid');
          errBox.textContent = e.message;
          errBox.classList.remove('hidden');
          unlockBtn.disabled = false;
        }
      }
    });

    openModal({
      title: '解锁发版保护',
      sizeClass: 'modal-sm',
      bodyNodes: [
        el('div', {
          className: 'callout info-callout',
          text: ctx.setup.key_a_store_exists
            ? '当前本机发版保护处于锁定状态，输入密码解锁后即可发布新版本。'
            : '尚未设置本机发版保护，输入至少 8 位新密码即可立即创建并发布。'
        }),
        el('div', { className: 'field' }, el('label', { text: '发版保护密码' }), pwInput),
        errBox
      ],
      footerNodes: [
        el('button', { type: 'button', className: 'btn', text: '取消', onClick: closeModal }),
        unlockBtn
      ]
    });
  }

  const publishBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: isStandalone ? '发布新版本' : '生成待签名发布包',
    onClick: () => {
      if (isStandalone && !(ctx.setup && ctx.setup.key_a_unlocked)) {
        promptStandaloneUnlockThenPublish();
      } else {
        executePublish();
      }
    }
  });

  const lockKeyBtn = (isStandalone && setup.key_a_unlocked)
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
            await renderPublishPage(container, ctx);
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      })
    : null;

  const publishFormCard = el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '发布新版本' }),
        el('p', {
          className: 'card-desc',
          text: isStandalone
            ? '将当前工作区的模组、可选包与设置打包签名并上线；中途失败不会影响现有线上版本。'
            : '私钥只留在你的电脑上，服务器不保存密码。点击下方按钮将生成待签名发布包，供你在本机离线签名。'
        })
      ),
      el('div', { className: 'row' },
        el('span', { className: 'badge badge-blue', text: '当前线上：' + (setup.current_published_version || '尚未发布') }),
        el('span', {
          className: 'badge badge-neutral mono',
          text: 'MC ' + (pack.minecraft_version || pack.mc_version || '1.21.1')
            + ' · ' + loaderDisplayName(pack.loader && pack.loader.type)
            + ' · Java ' + (pack.java_major || suggestJavaMajorForMcVersion(pack.minecraft_version || pack.mc_version || '1.21.1'))
        }),
        el('button', {
          type: 'button',
          className: bundlesCfg.enabled ? 'badge badge-green' : 'badge badge-neutral',
          text: bundlesCfg.enabled ? ('小文件打包：开 (' + bundlesCfg.target_shard_mb + ' MiB)') : '小文件打包：关',
          title: '点击前往「整合包 → 同步与打包」调整',
          onClick: () => ctx.navigateTo('modpack', { tab: 'packaging' })
        }),
        lockKeyBtn
      )
    ),
    el('div', { className: 'grid-3' },
      el('div', { className: 'field' }, el('label', { text: '目标版本号 *' }), verInput),
      el('div', { className: 'field' }, el('label', { text: '公告默认语言' }), primaryLangSelect),
      el('div', { className: 'field' }, el('label', { text: '更新标题' }), titlePrimaryInput)
    ),
    el('div', { className: 'field' }, el('label', { text: '更新说明' }), bodyPrimaryInput),
    el('div', { className: 'row' }, toggleOtherLangsBtn),
    otherLangsWrap,
    el('div', { className: 'row' }, publishBtn),
    pipelineMount
  );
  container.appendChild(publishFormCard);

  if (renderOpts && renderOpts.lastJob) {
    renderJobSnapshot(renderOpts.lastJob);
  }

  // ==================== 3. Bottom: Player Bootstrap (.mrpack + Share Template) ====================
  let mrpackLocalOverride = false;
  let lastMrpackPreview = null;
  let mrpackPreviewSeq = 0;
  let mrpackPreviewLoading = false;
  let mrpackDownloading = false;

  const mrpackStatusBadgeMount = el('div', { className: 'row' });
  const mrpackPreviewMount = el('div', { className: 'stack-sm' });
  const mrpackExportHintMount = el('div', { className: 'muted-sm' });
  const localOverrideWrap = el('div', { className: 'subcard stack-sm hidden' });

  function currentMrpackModeParam() {
    return mrpackLocalOverride ? 'local_override' : 'modrinth_official';
  }

  function syncMrpackExportButton() {
    const modeParam = currentMrpackModeParam();
    const ready = isPublished
      && !mrpackPreviewLoading
      && !mrpackDownloading
      && Boolean(lastMrpackPreview)
      && lastMrpackPreview.mode === modeParam
      && Boolean(lastMrpackPreview.export_ready);
    downloadMrpackBtn.disabled = !ready;
  }

  const localOverrideChk = el('input', {
    type: 'checkbox',
    checked: false,
    onChange: async () => {
      mrpackLocalOverride = localOverrideChk.checked;
      lastMrpackPreview = null;
      syncMrpackExportButton();
      localOverrideWrap.classList.toggle('hidden', !mrpackLocalOverride);
      await refreshMrpackPreview();
    }
  });

  const updaterJarFileInput = el('input', {
    type: 'file',
    accept: '.jar',
    className: 'hidden',
    onChange: async (ev) => {
      const file = ev.target.files && ev.target.files[0];
      ev.target.value = '';
      if (!file) return;
      try {
        await uploadBinary('/api/workbench/setup/updater-mod', file);
        showToast('已上传本地更新器：' + file.name, 'ok');
        await ctx.refreshSetupAndHeader();
        await refreshMrpackPreview();
      } catch (e) {
        showToast(e.message, 'err');
      }
    }
  });

  const updaterPathInput = el('input', {
    type: 'text',
    placeholder: '或填写本机 chiffon-updater-*.jar 路径'
  });

  const saveUpdaterPathBtn = el('button', {
    type: 'button',
    className: 'btn btn-sm btn-soft',
    text: '从路径导入',
    onClick: async () => {
      const p = updaterPathInput.value.trim();
      if (!p) {
        showToast('请先输入本地更新器 JAR 路径', 'warn');
        return;
      }
      try {
        saveUpdaterPathBtn.disabled = true;
        await apiRequest('/api/workbench/setup', { method: 'POST', json: { updater_mod_jar_path: p } });
        showToast('已导入本地更新器 JAR', 'ok');
        await ctx.refreshSetupAndHeader();
        await refreshMrpackPreview();
      } catch (e) {
        showToast(e.message, 'err');
      } finally {
        saveUpdaterPathBtn.disabled = false;
      }
    }
  });

  localOverrideWrap.appendChild(el('div', {
    className: 'callout warn-callout',
    text: '本地测试模式会把本地更新器 JAR 直接打进引导包，仅适合离线测试或预发自测。'
  }));
  localOverrideWrap.appendChild(el('div', { className: 'row' },
    el('button', {
      type: 'button',
      className: 'btn btn-soft btn-sm',
      text: '上传本地更新器 JAR',
      onClick: () => updaterJarFileInput.click()
    }),
    updaterJarFileInput
  ));
  localOverrideWrap.appendChild(el('div', { className: 'row' },
    el('div', { className: 'row-main' }, updaterPathInput),
    saveUpdaterPathBtn
  ));

  const refreshPreviewBtn = el('button', {
    type: 'button',
    className: 'btn btn-sm btn-soft',
    text: '刷新解析',
    onClick: () => refreshMrpackPreview()
  });

  const downloadMrpackBtn = el('button', {
    type: 'button',
    className: 'btn btn-success',
    disabled: true,
    text: '导出玩家引导包 (.mrpack)',
    onClick: async () => {
      const modeParam = currentMrpackModeParam();
      const url = '/api/workbench/export/mrpack?mode=' + encodeURIComponent(modeParam);
      mrpackDownloading = true;
      syncMrpackExportButton();
      try {
        const resp = await window.fetch(url, { method: 'GET', credentials: 'same-origin' });
        if (!resp.ok) {
          let errCode = null;
          try {
            const errJson = await resp.json();
            if (errJson && errJson.error) {
              errCode = errJson.error;
            }
          } catch (_) {
            // ignore non-JSON body
          }
          showToast(mrpackErrorText(errCode), 'err');
          await refreshMrpackPreview();
          return;
        }
        const blob = await resp.blob();
        const disp = resp.headers.get('Content-Disposition') || '';
        const match = /filename="([^"]+)"/.exec(disp);
        const filename = (match && match[1]) ? match[1] : 'chiffon-modpack.mrpack';
        let objectUrl = null;
        let anchor = null;
        try {
          objectUrl = window.URL.createObjectURL(blob);
          anchor = el('a', { href: objectUrl, download: filename, className: 'hidden' });
          document.body.appendChild(anchor);
          anchor.click();
        } finally {
          if (anchor && anchor.parentNode) {
            anchor.parentNode.removeChild(anchor);
          }
          if (objectUrl !== null) {
            window.URL.revokeObjectURL(objectUrl);
          }
        }
        if (resp.headers.get('X-Chiffon-Export-Mode') === 'local_override') {
          showToast('已导出本地测试引导包：' + filename, 'warn');
        } else {
          showToast('已导出玩家引导包：' + filename, 'ok');
        }
      } catch (e) {
        showToast(e.message || '导出引导包请求失败', 'err');
      } finally {
        mrpackDownloading = false;
        syncMrpackExportButton();
      }
    }
  });

  function renderMrpackPreview(preview) {
    lastMrpackPreview = preview;
    clearEl(mrpackStatusBadgeMount);
    clearEl(mrpackPreviewMount);
    syncMrpackExportButton();
    const exportReady = Boolean(isPublished && preview && preview.mode === currentMrpackModeParam() && preview.export_ready);
    clearEl(mrpackExportHintMount);
    mrpackExportHintMount.appendChild(el('div', {
      className: 'muted-sm',
      text: exportReady
        ? '已就绪，可以导出引导包发给玩家。'
        : '请先处理上方提示后再导出。'
    }));

    if (!preview) {
      mrpackStatusBadgeMount.appendChild(el('span', { className: 'badge badge-neutral', text: '正在检查引导包状态…' }));
      return;
    }

    const envLabel = 'MC ' + (preview.mc_version || '-') + ' · ' + loaderDisplayName(preview.loader);

    if (preview.mode === 'local_override') {
      mrpackStatusBadgeMount.appendChild(el('span', {
        className: preview.local_jar_available ? 'badge badge-amber' : 'badge badge-neutral',
        text: preview.local_jar_available
          ? ('本地测试模式 · ' + (preview.local_jar_filename || '已就绪'))
          : '本地测试模式 · 尚未上传 JAR'
      }));
      if (preview.error_message) {
        mrpackPreviewMount.appendChild(el('div', { className: 'callout warn-callout', text: mrpackErrorText(preview.error_code) }));
      } else {
        mrpackPreviewMount.appendChild(el('div', {
          className: 'callout warn-callout',
          text: '将使用本地更新器（' + (preview.local_jar_filename || 'chiffon-updater.jar') + '）打包导出；适用环境：' + envLabel + '。'
        }));
      }
      return;
    }

    if (preview.resolved_official) {
      const off = preview.resolved_official;
      mrpackStatusBadgeMount.appendChild(el('span', {
        className: 'badge badge-green',
        text: '官方更新器已就绪 · ' + (off.version_number || '')
      }));
      mrpackPreviewMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'kv-grid' },
          el('div', { className: 'kv-card' },
            el('div', { className: 'kv-label', text: '官方更新器版本' }),
            el('div', { className: 'kv-value mono', text: off.version_number || '-' })
          ),
          el('div', { className: 'kv-card' },
            el('div', { className: 'kv-label', text: '适用环境' }),
            el('div', { className: 'kv-value mono', text: envLabel })
          ),
          el('div', { className: 'kv-card' },
            el('div', { className: 'kv-label', text: '文件与大小' }),
            el('div', { className: 'kv-value mono', text: (off.filename || '-') + ' · ' + formatBytes(off.file_size || 0) })
          )
        ),
        el('details', { className: 'details-card' },
          el('summary', { text: '了解更多：查看官方校验摘要' }),
          el('div', { className: 'details-body uri-box' },
            el('span', { className: 'uri-text mono', text: off.sha512 || '-' }),
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-soft',
              text: '复制',
              onClick: () => copyText(off.sha512 || '', '已复制校验摘要')
            })
          )
        )
      ));
      if (preview.error_message) {
        mrpackPreviewMount.appendChild(el('div', { className: 'callout warn-callout', text: mrpackErrorText(preview.error_code) }));
      }
    } else {
      mrpackStatusBadgeMount.appendChild(el('span', {
        className: 'badge badge-amber',
        text: preview.error_code === 'project_id_not_configured'
          ? '当前为预发测试版：尚未绑定正式 Modrinth ID，官方引导包暂未解锁'
          : (preview.environment_supported ? '官方更新器解析受阻' : '当前环境暂不支持游戏内更新器')
      }));
      mrpackPreviewMount.appendChild(el('div', {
        className: 'callout warn-callout',
        text: mrpackErrorText(preview.error_code)
          + (preview.supported_targets && preview.supported_targets.length > 0
            ? (' 当前支持环境：' + preview.supported_targets.join(' / ') + '。')
            : '')
      }));
    }
  }

  async function refreshMrpackPreview() {
    const reqId = ++mrpackPreviewSeq;
    const modeParam = currentMrpackModeParam();
    lastMrpackPreview = null;
    mrpackPreviewLoading = true;
    syncMrpackExportButton();
    refreshPreviewBtn.disabled = true;
    renderMrpackPreview(null);
    try {
      const preview = await apiRequest('/api/workbench/export/mrpack/preview?mode=' + encodeURIComponent(modeParam), { method: 'GET' });
      if (reqId !== mrpackPreviewSeq) {
        return;
      }
      mrpackPreviewLoading = false;
      renderMrpackPreview(preview);
    } catch (e) {
      if (reqId !== mrpackPreviewSeq) {
        return;
      }
      lastMrpackPreview = null;
      mrpackPreviewLoading = false;
      clearEl(mrpackPreviewMount);
      mrpackPreviewMount.appendChild(el('div', { className: 'callout danger-callout', text: '检查官方更新器失败：' + e.message }));
      syncMrpackExportButton();
      clearEl(mrpackExportHintMount);
      mrpackExportHintMount.appendChild(el('div', {
        className: 'muted-sm',
        text: '检查失败，导出按钮已禁用；请稍后重试。'
      }));
    } finally {
      if (reqId === mrpackPreviewSeq) {
        mrpackPreviewLoading = false;
        refreshPreviewBtn.disabled = false;
        syncMrpackExportButton();
      }
    }
  }

  const bootstrapCard = el('div', { id: 'publish-bootstrap-section', className: 'card stack-md' });
  if (!isPublished) {
    bootstrapCard.appendChild(el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '玩家引导包（.mrpack）' }),
        el('p', {
          className: 'card-desc',
          text: '导出轻量引导包。新玩家拖进 PCL / HMCL / Prism 启动，就会自动下载整个整合包。'
        })
      ),
      el('span', { className: 'badge badge-neutral', text: '未解锁' })
    ));
    bootstrapCard.appendChild(el('div', {
      className: 'empty-state',
      text: '发布第一个版本后，就可以在这里导出引导包'
    }));
  } else {
    const copyGuideBtn = el('button', {
      type: 'button',
      className: 'btn btn-soft',
      text: '复制玩家安装说明',
      onClick: () => copyText(buildPlayerShareGuide(pack, setup), '已复制玩家安装说明，可直接发群')
    });

    bootstrapCard.appendChild(el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '玩家引导包（.mrpack）' }),
        el('p', {
          className: 'card-desc',
          text: '导出轻量引导包。新玩家拖进 PCL / HMCL / Prism 启动，就会自动下载整个整合包。'
        })
      ),
      mrpackStatusBadgeMount
    ));
    bootstrapCard.appendChild(mrpackPreviewMount);
    bootstrapCard.appendChild(mrpackExportHintMount);
    bootstrapCard.appendChild(el('label', { className: 'check-row' },
      localOverrideChk,
      el('span', { text: '本地测试模式：直接打包本地更新器 JAR（仅用于离线或预发自测）' })
    ));
    bootstrapCard.appendChild(localOverrideWrap);
    bootstrapCard.appendChild(el('div', { className: 'row' },
      downloadMrpackBtn,
      copyGuideBtn,
      refreshPreviewBtn
    ));
    if (setup.bootstrap_uri) {
      bootstrapCard.appendChild(el('div', { className: 'field' },
        el('label', { text: '玩家引导链接（玩家也可粘贴进游戏内向导）' }),
        el('div', { className: 'uri-box' },
          el('span', { className: 'uri-text', text: setup.bootstrap_uri }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-primary',
            text: '复制链接',
            onClick: () => copyText(setup.bootstrap_uri, '已复制玩家引导链接')
          })
        )
      ));
    } else {
      bootstrapCard.appendChild(el('div', {
        className: 'callout warn-callout',
        text: '尚未生成引导链接，请先在「设置」中完成对外地址配置。'
      }));
    }
    refreshMrpackPreview();
  }
  container.appendChild(bootstrapCard);

  // ==================== 4. Collapsible Ops & Advanced Deploy Toolbox ====================
  const opsBodyMount = el('div', { className: 'stack-md details-body' });
  let opsTab = 'health';
  let opsRendered = false;

  const opsDetails = el('details', {
    id: 'publish-ops-details',
    className: 'card details-card',
    open: advancedOpsExpanded
  },
    el('summary', { text: '运维与高级部署工具（维护模式 / 公告 / 部署模板）' }),
    opsBodyMount
  );
  container.appendChild(opsDetails);

  opsDetails.addEventListener('toggle', () => {
    if (opsDetails.open && !opsRendered) {
      opsRendered = true;
      renderOpsSection();
    }
  });

  if (advancedOpsExpanded) {
    opsRendered = true;
    renderOpsSection();
  }

  openOpsTabHelper = (targetTab) => {
    opsTab = targetTab || 'health';
    opsDetails.open = true;
    opsRendered = true;
    renderOpsSection();
    opsDetails.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  async function renderOpsSection() {
    clearEl(opsBodyMount);
    const tabsBar = el('div', { className: 'tabs-bar' },
      el('button', { type: 'button', className: 'tab-pill' + (opsTab === 'health' ? ' active' : ''), text: '运行状态与限流', onClick: () => { opsTab = 'health'; renderOpsSection(); } }),
      el('button', { type: 'button', className: 'tab-pill' + (opsTab === 'controls' ? ' active' : ''), text: '维护模式 / 紧急公告 / 口令', onClick: () => { opsTab = 'controls'; renderOpsSection(); } }),
      el('button', { type: 'button', className: 'tab-pill' + (opsTab === 'deploy' ? ' active' : ''), text: 'Caddy / Docker 模板', onClick: () => { opsTab = 'deploy'; renderOpsSection(); } }),
      el('button', { type: 'button', className: 'tab-pill' + (opsTab === 'staging' ? ' active' : ''), text: '公开条款', onClick: () => { opsTab = 'staging'; renderOpsSection(); } })
    );
    opsBodyMount.appendChild(tabsBar);

    const s = ctx.adminStatus || status;

    if (opsTab === 'health') {
      const keyAList = (s.key_a_keys || []).map((k) => k.key_id + ':' + k.fingerprint_16).join(', ') || '尚未初始化';
      const up = s.upstream || {};

      opsBodyMount.appendChild(el('div', { className: 'kv-grid' },
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: '当前已发布版本 / 通道' }), el('div', { className: 'kv-value', text: (s.version || '未发布') + ' · ' + (s.channel || '-') })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: '版本摘要（前 16 位）' }), el('div', { className: 'kv-value mono', text: s.release_sha256_16 || '-' })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: '发布公钥指纹' }), el('div', { className: 'kv-value mono', text: keyAList })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: '握手公钥指纹' }), el('div', { className: 'kv-value mono', text: s.key_b_fingerprint_16 || '-' })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: 'CDN 防盗链签名器' }), el('div', { className: 'kv-value mono', text: s.cdn_signer_type || 'none' })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: '上游同步状态' }), el('div', { className: 'kv-value', text: up.configured ? ((up.synced_version || '未同步') + ' · ' + (up.last_result || 'idle')) : '未配置上游同步' }))
      ));

      opsBodyMount.appendChild(el('div', { className: 'row' },
        el('button', {
          type: 'button',
          className: 'btn btn-sm',
          text: '刷新状态',
          onClick: async () => {
            await ctx.refreshSetupAndHeader();
            await renderOpsSection();
            showToast('状态已刷新', 'ok');
          }
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          disabled: !up.configured,
          text: '立即从上游同步',
          onClick: async () => {
            try {
              const r = await apiRequest('/api/admin/refresh', { method: 'POST', json: {} });
              showToast('上游同步结果：' + r.status, 'ok');
              await ctx.refreshSetupAndHeader();
              await renderOpsSection();
            } catch (e) {
              showToast(e.message, 'err');
            }
          }
        })
      ));

      const limited = s.rate_limited_ips || [];
      const rlWrap = el('div', { className: 'subcard stack-sm' }, el('strong', { text: '限流 / 锁定 IP 列表' }));
      if (limited.length === 0) {
        rlWrap.appendChild(el('div', { className: 'row-meta', text: '当前无触发限流或锁定的 IP。' }));
      } else {
        for (const rec of limited) {
          rlWrap.appendChild(el('div', { className: 'row-between' },
            el('div', null,
              el('strong', { className: 'mono', text: rec.ip }),
              el('div', { className: 'row-meta', text: '范围：' + rec.scope + ' · 剩余 ' + rec.remaining_seconds + 's' })
            ),
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-soft',
              text: '解封',
              onClick: async () => {
                try {
                  await apiRequest('/api/admin/rate-limit/unblock', { method: 'POST', json: { ip: rec.ip } });
                  showToast('已解封 IP：' + rec.ip, 'ok');
                  await ctx.refreshSetupAndHeader();
                  await renderOpsSection();
                } catch (e) {
                  showToast(e.message, 'err');
                }
              }
            })
          ));
        }
      }
      opsBodyMount.appendChild(rlWrap);
      return;
    }

    if (opsTab === 'controls') {
      const maint = s.maintenance || { enabled: false, message: {}, eta: '' };
      const maintMsgs = maint.message || {};
      const maintLocs = Object.keys(maintMsgs);
      let maintPrimaryLang = maintLocs.includes('zh_cn') ? 'zh_cn' : (maintLocs[0] || 'zh_cn');
      const maintChk = el('input', { type: 'checkbox', checked: !!maint.enabled });
      const maintPrimaryLangSel = buildLanguageSelect(maintPrimaryLang, (nextCode) => { maintPrimaryLang = nextCode; });
      const maintPrimaryInput = el('input', {
        type: 'text',
        value: maintMsgs[maintPrimaryLang] || '',
        placeholder: '维护提示说明'
      });
      const maintEta = el('input', { type: 'text', value: maint.eta || '', placeholder: '预计恢复时间（可选）' });

      const maintExtraEntries = [];
      for (const loc of maintLocs) {
        if (loc === maintPrimaryLang) continue;
        maintExtraEntries.push({ lang: loc, text: maintMsgs[loc] || '' });
      }
      let maintExtraOpen = maintExtraEntries.length > 0;
      if (maintExtraEntries.length === 0) {
        maintExtraEntries.push({ lang: nextFallbackLanguage([maintPrimaryLang]), text: '' });
      }
      const maintExtraMount = el('div', { className: 'stack-sm' });
      const maintExtraWrap = el('div', { className: 'subcard stack-sm' + (maintExtraOpen ? '' : ' hidden') }, maintExtraMount);

      function renderMaintExtraEntries() {
        clearEl(maintExtraMount);
        maintExtraEntries.forEach((entry, idx) => {
          const langSel = buildLanguageSelect(entry.lang, (nextCode) => { entry.lang = nextCode; });
          const textInput = el('input', {
            type: 'text',
            value: entry.text,
            placeholder: '对应语言的维护说明（可选）',
            onInput: (e) => { entry.text = e.target.value; }
          });
          maintExtraMount.appendChild(el('div', { className: 'split-2' },
            el('div', { className: 'field' }, el('label', { text: '维护说明语言' }), langSel),
            el('div', { className: 'field' },
              el('div', { className: 'row-between' },
                el('label', { text: '维护说明（可选）' }),
                maintExtraEntries.length > 1
                  ? el('button', {
                      type: 'button',
                      className: 'btn btn-sm btn-danger-soft',
                      text: '移除',
                      onClick: () => {
                        maintExtraEntries.splice(idx, 1);
                        renderMaintExtraEntries();
                      }
                    })
                  : null
              ),
              textInput
            )
          ));
        });
        if (maintExtraEntries.length < ANNOUNCEMENT_LANGUAGES.length - 1) {
          maintExtraMount.appendChild(el('div', { className: 'row' },
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-soft',
              text: '+ 再添加一种语言',
              onClick: () => {
                const used = [maintPrimaryLang, ...maintExtraEntries.map((x) => x.lang)];
                maintExtraEntries.push({ lang: nextFallbackLanguage(used), text: '' });
                renderMaintExtraEntries();
              }
            })
          ));
        }
      }
      renderMaintExtraEntries();

      const maintToggleExtraBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-ghost',
        text: maintExtraOpen ? '收起其他语言维护说明' : '+ 添加其他语言维护说明',
        onClick: () => {
          maintExtraOpen = !maintExtraOpen;
          maintExtraWrap.classList.toggle('hidden', !maintExtraOpen);
          maintToggleExtraBtn.textContent = maintExtraOpen ? '收起其他语言维护说明' : '+ 添加其他语言维护说明';
        }
      });

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '维护模式' }),
        el('label', { className: 'check-row' }, maintChk, el('span', { text: '开启维护模式（玩家启动将看到维护提示，暂停下载授权）' })),
        el('div', { className: 'grid-3' },
          el('div', { className: 'field' }, el('label', { text: '默认语言' }), maintPrimaryLangSel),
          el('div', { className: 'field' }, el('label', { text: '维护说明' }), maintPrimaryInput),
          el('div', { className: 'field' }, el('label', { text: '预计恢复时间' }), maintEta)
        ),
        el('div', { className: 'row' }, maintToggleExtraBtn),
        maintExtraWrap,
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-primary',
            text: '保存维护状态',
            onClick: async () => {
              const message = {};
              if (maintPrimaryInput.value.trim()) message[maintPrimaryLang] = maintPrimaryInput.value.trim();
              for (const entry of maintExtraEntries) {
                if (entry.lang && entry.text && entry.text.trim()) {
                  message[entry.lang] = entry.text.trim();
                }
              }
              try {
                await apiRequest('/api/admin/maintenance', {
                  method: 'POST',
                  json: { enabled: maintChk.checked, message, eta: maintEta.value.trim() || null }
                });
                showToast('维护模式已更新生效', 'ok');
                await ctx.refreshSetupAndHeader();
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          })
        )
      ));

      const notice = s.live_notice || null;
      const nExistingTitles = (notice && notice.title) || {};
      const nExistingBodies = (notice && notice.body) || {};
      const nExistingLocs = Array.from(new Set([...Object.keys(nExistingTitles), ...Object.keys(nExistingBodies)]));
      let nPrimaryLang = nExistingLocs.includes('zh_cn') ? 'zh_cn' : (nExistingLocs[0] || 'zh_cn');
      const nPrimaryLangSel = buildLanguageSelect(nPrimaryLang, (nextCode) => { nPrimaryLang = nextCode; });
      const nTitlePrimary = el('input', { type: 'text', value: nExistingTitles[nPrimaryLang] || '', placeholder: '紧急公告标题' });
      const nBodyPrimary = el('textarea', { value: nExistingBodies[nPrimaryLang] || '', placeholder: '无需发版，立即向玩家推送紧急公告…' });
      const nTtl = el('select', null,
        el('option', { value: '0', text: '长期有效直至撤回' }),
        el('option', { value: '3600', text: '1 小时后自动失效' }),
        el('option', { value: '21600', text: '6 小时后自动失效' }),
        el('option', { value: '86400', text: '24 小时后自动失效' })
      );

      let nExtraLang = nExistingLocs.find((l) => l !== nPrimaryLang) || nextFallbackLanguage([nPrimaryLang]);
      const nExtraTitle = el('input', { type: 'text', value: nExistingTitles[nExtraLang] || '', placeholder: '其他语言公告标题（可选）' });
      const nExtraBody = el('textarea', { value: nExistingBodies[nExtraLang] || '', placeholder: '其他语言公告正文（可选）' });
      const nExtraLangSel = buildLanguageSelect(nExtraLang, (nextCode) => { nExtraLang = nextCode; });
      let nExtraOpen = Boolean(nExtraTitle.value.trim() || nExtraBody.value.trim());
      const nExtraWrap = el('div', { className: 'subcard stack-sm' + (nExtraOpen ? '' : ' hidden') },
        el('div', { className: 'split-2' },
          el('div', { className: 'field' }, el('label', { text: '公告语言' }), nExtraLangSel),
          el('div', { className: 'field' }, el('label', { text: '公告标题（可选）' }), nExtraTitle)
        ),
        el('div', { className: 'field' }, el('label', { text: '公告正文（可选）' }), nExtraBody)
      );
      const nToggleExtraBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-ghost',
        text: nExtraOpen ? '收起其他语言公告' : '+ 添加其他语言更新说明（可选）',
        onClick: () => {
          nExtraOpen = !nExtraOpen;
          nExtraWrap.classList.toggle('hidden', !nExtraOpen);
          nToggleExtraBtn.textContent = nExtraOpen ? '收起其他语言公告' : '+ 添加其他语言更新说明（可选）';
        }
      });

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '紧急公告（免发版即时生效）' }),
        el('div', { className: 'grid-3' },
          el('div', { className: 'field' }, el('label', { text: '公告默认语言' }), nPrimaryLangSel),
          el('div', { className: 'field' }, el('label', { text: '公告标题' }), nTitlePrimary),
          el('div', { className: 'field' }, el('label', { text: '有效期' }), nTtl)
        ),
        el('div', { className: 'field' }, el('label', { text: '公告正文' }), nBodyPrimary),
        el('div', { className: 'row' }, nToggleExtraBtn),
        nExtraWrap,
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-primary',
            text: '发布紧急公告',
            onClick: async () => {
              const title = {};
              const body = {};
              if (nTitlePrimary.value.trim()) title[nPrimaryLang] = nTitlePrimary.value.trim();
              if (nBodyPrimary.value.trim()) body[nPrimaryLang] = nBodyPrimary.value.trim();
              if (nExtraTitle.value.trim()) title[nExtraLang] = nExtraTitle.value.trim();
              if (nExtraBody.value.trim()) body[nExtraLang] = nExtraBody.value.trim();
              try {
                await apiRequest('/api/admin/notice', {
                  method: 'POST',
                  json: { title, body, ttl_seconds: parseInt(nTtl.value, 10) || 0 }
                });
                showToast('紧急公告已推送', 'ok');
                await ctx.refreshSetupAndHeader();
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-danger-soft',
            text: '撤回公告',
            onClick: async () => {
              const ok = await openConfirmModal({ title: '撤回紧急公告', message: '确认撤回当前生效的紧急公告？', confirmText: '确认撤回', danger: true });
              if (!ok) return;
              try {
                await apiRequest('/api/admin/notice', { method: 'POST', json: { action: 'clear' } });
                showToast('已撤回紧急公告', 'ok');
                await ctx.refreshSetupAndHeader();
                await renderOpsSection();
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          })
        )
      ));

      const auth = s.download_auth || {};
      const authChk = el('input', { type: 'checkbox', checked: !!auth.required, disabled: isPlaintextStandalone });
      const authPass = el('input', { type: 'password', autocomplete: 'new-password', disabled: isPlaintextStandalone, placeholder: '留空保留当前口令' });
      const authHintZh = el('input', { type: 'text', disabled: isPlaintextStandalone, value: (auth.hint && auth.hint.zh_cn) || '', placeholder: '例如：请在群公告查看今日口令' });

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '下载口令门禁（需 HTTPS 生产域名）' }),
        isPlaintextStandalone
          ? el('div', { className: 'callout warn-callout', text: '当前为单机未加密的 HTTP 地址，为防止口令明文传输，下载口令已自动禁用；配置 HTTPS 域名后可用。' })
          : null,
        el('label', { className: 'check-row' }, authChk, el('span', { text: '启用下载口令门禁（' + (auth.passcode_configured ? '已设置口令' : '尚未设置口令') + '）' })),
        el('div', { className: 'split-2' },
          el('div', { className: 'field' }, el('label', { text: '新下载口令' }), authPass),
          el('div', { className: 'field' }, el('label', { text: '中文提示文案' }), authHintZh)
        ),
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-primary',
            disabled: isPlaintextStandalone,
            text: '保存口令设置',
            onClick: async () => {
              const payload = {
                required: authChk.checked,
                hint: authHintZh.value.trim() ? { zh_cn: authHintZh.value.trim() } : {}
              };
              if (authPass.value) payload.passcode = authPass.value;
              try {
                await apiRequest('/api/admin/auth-config', { method: 'POST', json: payload });
                authPass.value = '';
                showToast('下载口令设置已生效', 'ok');
                await ctx.refreshSetupAndHeader();
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          })
        )
      ));
      return;
    }

    if (opsTab === 'deploy') {
      const sd = el('input', { type: 'text', value: 'dl.example.com' });
      const hd = el('input', { type: 'text', value: 'hs.example.com' });
      const useCdn = el('input', { type: 'checkbox', checked: true });
      const cd = el('input', { type: 'text', placeholder: '可选，如 cdn.example.com' });
      const outMount = el('div', { className: 'stack-sm' });

      const genBtn = el('button', {
        type: 'button',
        className: 'btn btn-primary btn-sm',
        text: '生成部署模板',
        onClick: async () => {
          try {
            genBtn.disabled = true;
            const kit = await apiRequest('/api/workbench/deploy-kit/preview', {
              method: 'POST',
              json: {
                static_domain: sd.value.trim(),
                handshake_domain: hd.value.trim(),
                use_cdn: useCdn.checked,
                cdn_domain: useCdn.checked && cd.value.trim() ? cd.value.trim() : null
              }
            });
            clearEl(outMount);
            const items = [
              { title: 'Caddyfile', file: 'Caddyfile', text: kit.caddyfile },
              { title: 'docker-compose.yml', file: 'docker-compose.yml', text: kit.docker_compose_yml },
              { title: 'DEPLOY-README.md', file: 'DEPLOY-README.md', text: kit.readme_md }
            ];
            for (const it of items) {
              outMount.appendChild(el('div', { className: 'subcard stack-sm' },
                el('div', { className: 'row-between' },
                  el('strong', { text: it.title }),
                  el('div', { className: 'row' },
                    el('button', { type: 'button', className: 'btn btn-sm btn-soft', text: '复制', onClick: () => copyText(it.text, '已复制 ' + it.title) }),
                    el('button', { type: 'button', className: 'btn btn-sm', text: '下载', onClick: () => downloadTextFile(it.file, it.text) })
                  )
                ),
                el('pre', { className: 'code-block', text: it.text })
              ));
            }
          } catch (e) {
            showToast(e.message, 'err');
          } finally {
            genBtn.disabled = false;
          }
        }
      });

      opsBodyMount.appendChild(el('div', { className: 'callout info-callout stack-sm' },
        el('strong', { text: '这是什么？谁需要使用此页？' }),
        el('div', { text: '本页用于为拥有独立云服务器（VPS）和自有域名的「专业服主（生产模式）」一键生成 HTTPS 反向代理（Caddyfile）、Docker 容器编排（docker-compose.yml）和部署指南（DEPLOY-README.md）。如果你使用单机穿透或局域网联机，可以忽略此页。' }),
        el('div', { text: '• 静态源站域名（如 dl.example.com）：存放整合包与资源文件（/pack/*），适合接入 CDN 加速下载并减轻源站带宽压力。' }),
        el('div', { text: '• 握手服务域名（如 hs.example.com）：负责玩家启动时的实时版本校验、维护状态、紧急公告与下载口令鉴权，切勿套 CDN，以免动态响应被缓存导致玩家看不到最新状态。' }),
        el('div', { text: '• CDN 加速域名（可选）：若静态源站前挂载了 CDN，在此填写对外给玩家访问的加速域名；不接 CDN 时取消勾选即可让玩家直连静态源站。' }),
        el('div', { text: '• 使用方式：填好域名后点击「生成部署模板」，将生成的 3 个文件保存到服务器目录，域名 DNS 解析指向服务器后执行 docker compose up -d 即可自动申请 HTTPS 证书并启动。' })
      ));
      opsBodyMount.appendChild(el('div', { className: 'split-2' },
        el('div', { className: 'field' }, el('label', { text: '静态源站域名' }), sd),
        el('div', { className: 'field' }, el('label', { text: '握手服务域名（不要套 CDN）' }), hd)
      ));
      opsBodyMount.appendChild(el('label', { className: 'check-row' }, useCdn, el('span', { text: '静态源站接入 CDN' })));
      opsBodyMount.appendChild(el('div', { className: 'field' }, el('label', { text: 'CDN 加速域名（可选）' }), cd));
      opsBodyMount.appendChild(el('div', { className: 'row' }, genBtn));
      opsBodyMount.appendChild(outMount);
      return;
    }

    if (opsTab === 'staging') {
      const polData = await apiRequest('/api/admin/policy', { method: 'GET' });

      const pPack = el('input', { type: 'text', value: polData.pack_name || pack.name || '', placeholder: '整合包名称 *' });
      const pOp = el('input', { type: 'text', value: polData.operator_name || pack.maintainer || '', placeholder: '运营方 / 服主 *' });
      const pContact = el('input', { type: 'text', value: polData.contact || '', placeholder: '联系方式（邮箱/群号）*' });
      const pCollectIp = el('input', { type: 'checkbox', checked: polData.collects_ip_rate_limit !== false });
      const pUseCdn = el('input', { type: 'checkbox', checked: polData.uses_third_party_cdn !== false });
      const pCollectDiag = el('input', { type: 'checkbox', checked: !!polData.collects_crash_diagnostics });
      const pPub = el('input', { type: 'checkbox', checked: !!polData.public_enabled });

      const pTermsZh = el('textarea', {
        value: (polData.terms && polData.terms.zh_cn) || '',
        placeholder: '可先点击「生成默认模板」自动起草，再在此直接修改使用条款正文（支持 Markdown）…'
      });
      const pPrivacyZh = el('textarea', {
        value: (polData.privacy && polData.privacy.zh_cn) || '',
        placeholder: '可先点击「生成默认模板」自动起草，再在此直接修改隐私说明正文（支持 Markdown）…'
      });
      const pTermsEn = el('textarea', {
        value: (polData.terms && polData.terms.en_us) || '',
        placeholder: 'English Terms of Use (optional, Markdown supported)…'
      });
      const pPrivacyEn = el('textarea', {
        value: (polData.privacy && polData.privacy.en_us) || '',
        placeholder: 'English Privacy Policy (optional, Markdown supported)…'
      });

      const buildBasePolicyPayload = () => ({
        pack_name: pPack.value.trim(),
        operator_name: pOp.value.trim(),
        contact: pContact.value.trim(),
        collects_ip_rate_limit: pCollectIp.checked,
        uses_third_party_cdn: pUseCdn.checked,
        collects_crash_diagnostics: pCollectDiag.checked,
        public_enabled: pPub.checked
      });

      const genTemplateBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-soft',
        text: '按上方信息生成默认模板',
        onClick: async () => {
          try {
            genTemplateBtn.disabled = true;
            const res = await apiRequest('/api/admin/policy', {
              method: 'POST',
              json: buildBasePolicyPayload()
            });
            pTermsZh.value = (res.terms && res.terms.zh_cn) || '';
            pPrivacyZh.value = (res.privacy && res.privacy.zh_cn) || '';
            pTermsEn.value = (res.terms && res.terms.en_us) || '';
            pPrivacyEn.value = (res.privacy && res.privacy.en_us) || '';
            showToast('已生成默认条款模板，可直接编辑下方正文并保存', 'ok');
          } catch (e) {
            showToast(e.message, 'err');
          } finally {
            genTemplateBtn.disabled = false;
          }
        }
      });

      const enPolicyDetails = el('details', { className: 'subcard details-card' },
        el('summary', { text: '编辑英文条款与隐私说明（可选）' }),
        el('div', { className: 'details-body stack-sm' },
          el('div', { className: 'field' }, el('label', { text: 'Terms of Use (en_us)' }), pTermsEn),
          el('div', { className: 'field' }, el('label', { text: 'Privacy Policy (en_us)' }), pPrivacyEn)
        )
      );

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-md' },
        el('div', null,
          el('strong', { text: '公开条款页面 (/pack/policy)' }),
          el('div', {
            className: 'row-meta',
            text: '填写基本信息后可先点「按上方信息生成默认模板」，再直接在下方编辑框内自由修改使用条款与隐私说明文案。'
          })
        ),
        el('div', { className: 'grid-3' },
          el('div', { className: 'field' }, el('label', { text: '整合包名称 *' }), pPack),
          el('div', { className: 'field' }, el('label', { text: '运营方 / 服主 *' }), pOp),
          el('div', { className: 'field' }, el('label', { text: '联系方式（邮箱/群号）*' }), pContact)
        ),
        el('div', { className: 'option-inline-group' },
          el('label', { className: 'check-row' }, pCollectIp, el('span', { text: '包含限流 IP 说明' })),
          el('label', { className: 'check-row' }, pUseCdn, el('span', { text: '包含第三方 CDN / Modrinth 说明' })),
          el('label', { className: 'check-row' }, pCollectDiag, el('span', { text: '包含手动排障诊断说明' })),
          el('label', { className: 'check-row' }, pPub, el('span', { text: '在玩家端口公开条款页面' }))
        ),
        el('div', { className: 'row' }, genTemplateBtn),
        el('div', { className: 'field' },
          el('label', { text: '使用条款正文（可直接修改表述，支持 Markdown）' }),
          pTermsZh
        ),
        el('div', { className: 'field' },
          el('label', { text: '隐私说明正文（可直接修改表述，支持 Markdown）' }),
          pPrivacyZh
        ),
        enPolicyDetails,
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-primary',
            text: '保存公开条款',
            onClick: async () => {
              const payload = buildBasePolicyPayload();
              const termsMap = {};
              const privacyMap = {};
              if (pTermsZh.value.trim()) termsMap.zh_cn = pTermsZh.value.trim();
              if (pTermsEn.value.trim()) termsMap.en_us = pTermsEn.value.trim();
              if (pPrivacyZh.value.trim()) privacyMap.zh_cn = pPrivacyZh.value.trim();
              if (pPrivacyEn.value.trim()) privacyMap.en_us = pPrivacyEn.value.trim();
              if (Object.keys(termsMap).length > 0) payload.terms = termsMap;
              if (Object.keys(privacyMap).length > 0) payload.privacy = privacyMap;
              try {
                const saved = await apiRequest('/api/admin/policy', {
                  method: 'POST',
                  json: payload
                });
                pTermsZh.value = (saved.terms && saved.terms.zh_cn) || pTermsZh.value;
                pPrivacyZh.value = (saved.privacy && saved.privacy.zh_cn) || pPrivacyZh.value;
                pTermsEn.value = (saved.terms && saved.terms.en_us) || pTermsEn.value;
                pPrivacyEn.value = (saved.privacy && saved.privacy.en_us) || pPrivacyEn.value;
                showToast('公开条款已保存', 'ok');
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-danger-soft',
            text: '清除公开条款',
            onClick: async () => {
              try {
                await apiRequest('/api/admin/policy', { method: 'POST', json: { action: 'clear' } });
                showToast('已清除公开条款', 'ok');
                await renderOpsSection();
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          })
        )
      ));
    }
  }
}
