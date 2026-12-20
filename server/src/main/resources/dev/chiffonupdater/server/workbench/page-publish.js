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
  VALIDATE_WORKSPACE: '1. 校验工作区规则与安全红线',
  STAGE_PACKWIZ: '2. 生成内容寻址文件与双端索引',
  GENERATE_RELEASE: '3. 组装规范化发布清单 (release.json)',
  SIGN_OR_PREPARE: '4. 数字签名 / 生成待签名发布包',
  VERIFY_INTEGRITY: '5. 全量哈希回读与完整性自检',
  ATOMIC_COMMIT: '6. 原子切换线上版本指针'
};

function mrpackErrorText(code) {
  switch (code) {
    case 'project_id_not_configured':
      return '当前为预发占位版本，尚未绑定正式 Modrinth 项目 ID，默认官方引用导出已被阻断。'
        + '请勾选下方「本地测试 / 离线降级」，并上传与当前加载器匹配的 chiffon-updater-*.jar 进行本地测试。';
    case 'unsupported_environment':
      return '当前整合包环境不在游戏内 Mod 支持矩阵内（仅支持 MC 1.21.1 / 26.1.2 / 26.3 的 NeoForge 与 Fabric）。'
        + '请切换环境，或等待独立 Chiffon Launcher。';
    case 'no_matching_version':
      return '未找到匹配当前 MC 版本与加载器的官方 Chiffon Updater 版本，请检查目标环境或稍后重试。';
    case 'untrusted_metadata':
      return 'Modrinth 返回的更新器元数据未通过安全校验（URL 或哈希异常），已拒绝导出。请稍后重试或联系维护者。';
    case 'network_error':
      return '无法访问 Modrinth 官方 API 或镜像源，请检查服务器网络后重试。';
    case 'local_jar_missing':
    case 'local_updater_jar_missing':
      return '已勾选本地离线降级模式，但尚未上传本地 chiffon-updater-*.jar。'
        + '请先上传与当前加载器匹配的 JAR。';
    case 'local_jar_incompatible':
      return '本地 chiffon-updater JAR 校验失败，或与当前工作区加载器不匹配。'
        + '请上传与当前环境一致的 chiffon-updater-*.jar。';
    case 'bootstrap_not_initialized':
      return '请先在「首次配置向导」中填写对外更新地址并初始化签名密钥，然后再导出引导包。';
    default:
      return 'mrpack 操作失败' + (code ? '（错误码：' + code + '）' : '')
        + '，请稍后重试或查看服务端日志。';
  }
}

let activePollTimer = null;

function stopPolling() {
  if (activePollTimer !== null) {
    window.clearInterval(activePollTimer);
    activePollTimer = null;
  }
}

export async function renderPublishPage(container, ctx) {
  stopPolling();
  const [{ setup, status }, brandingRes, configsRes] = await Promise.all([
    ctx.refreshSetupAndHeader(),
    apiRequest('/api/workbench/branding', { method: 'GET' }),
    apiRequest('/api/workbench/configs', { method: 'GET' })
  ]);

  const pack = brandingRes.pack || {};
  const bundlesCfg = Object.assign({ enabled: true, target_shard_mb: 12 }, (configsRes && configsRes.bundles) || {});
  const isStandalone = setup.mode === 'standalone';
  const isPlaintextStandalone = isStandalone && (!setup.public_base_url || setup.public_base_url.startsWith('http:'));

  clearEl(container);

  // ==================== 1. One-Click Publish & 6-Step Atomic Pipeline ====================
  const verInput = el('input', {
    type: 'text',
    value: pack.version || '1.0.0',
    placeholder: '例如 1.0.1（每次发布版本号须严格递增）'
  });
  const titleZhInput = el('input', {
    type: 'text',
    value: (pack.announcement && pack.announcement.title && pack.announcement.title.zh_cn) || '',
    placeholder: '例如：v1.0.1 更新公告'
  });
  const bodyZhInput = el('textarea', {
    value: (pack.announcement && pack.announcement.body && pack.announcement.body.zh_cn) || '',
    placeholder: '用简明中文写下本次新增或修改的内容，将展示在玩家加载屏右侧…'
  });
  const titleEnInput = el('input', {
    type: 'text',
    value: (pack.announcement && pack.announcement.title && pack.announcement.title.en_us) || '',
    placeholder: 'English title (optional)'
  });
  const bodyEnInput = el('textarea', {
    value: (pack.announcement && pack.announcement.body && pack.announcement.body.en_us) || '',
    placeholder: 'English changelog (optional)'
  });

  const pipelineMount = el('div', { className: 'stack-sm' });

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
      ? ('通用分片压缩包：已生成 ' + job.bundle_count + ' 个分片，合计 ' + formatBytes(job.bundle_total_bytes || 0))
      : '通用分片压缩包：本次未生成分片（文件数未达阈值或已关闭）';

    if (job.state === 'SUCCEEDED') {
      pipelineMount.appendChild(el('div', { className: 'callout success-callout' },
        el('strong', { text: '🎉 发布成功！版本 ' + (job.version || '') + ' 已原子上线' }),
        el('div', { className: 'mono', text: 'Release SHA-256: ' + (job.release_sha256 || '-') }),
        el('div', { text: bundleSummaryText })
      ));
    } else if (job.state === 'READY_FOR_OFFLINE_SIGNING') {
      pipelineMount.appendChild(el('div', { className: 'callout info-callout' },
        el('strong', { text: '✅ 待离线签名发布包已生成（专业生产模式）' }),
        el('div', { text: '输出目录：' + (job.staging_bundle_path || '-') }),
        el('div', { text: bundleSummaryText }),
        el('div', { text: '请将其拉回离线电脑，用 chiffon-updater-tools.jar sign 完成离线签名（如启用了 L0 首页，请一并使用 --launcher 签名 chiffon-launcher.json）后上传静态站并 push。' })
      ));
    } else if (job.state === 'FAILED') {
      const failedStep = (job.steps || []).find((s) => s.status === 'FAILED');
      pipelineMount.appendChild(el('div', { className: 'callout danger-callout' },
        el('div', { text: '❌ 发布中止（阶段：' + (failedStep ? (STEP_LABELS[failedStep.name] || failedStep.name) : '未知') + ' · 错误码：' + (job.error_code || 'error') + '）' }),
        el('div', { text: '详情：' + (job.error_message || '请核对配置后重试') }),
        el('div', { text: '原子回滚保障：本次失败未破坏线上已发布版本，玩家端仍可正常同步旧版本。' })
      ));
    }
  }

  async function executePublish() {
    const title = {};
    const body = {};
    if (titleZhInput.value.trim()) title.zh_cn = titleZhInput.value.trim();
    if (titleEnInput.value.trim()) title.en_us = titleEnInput.value.trim();
    if (bodyZhInput.value.trim()) body.zh_cn = bodyZhInput.value.trim();
    if (bodyEnInput.value.trim()) body.en_us = bodyEnInput.value.trim();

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
              await ctx.refreshSetupAndHeader();
            } else if (snap.state === 'READY_FOR_OFFLINE_SIGNING') {
              showToast('待签名发布包已准备就绪', 'ok');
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
      text: '解锁并立即发布',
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
          showToast('发版保护已解锁，开始执行 6 步原子发布…', 'ok');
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
            ? '当前本机发版保护处于锁定状态，输入密码解锁后即可签发新版本。'
            : '尚未初始化本机发版保护，输入至少 8 位新密码即可立即创建并发布。'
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
    text: isStandalone ? '一键签名并原子发布' : '生成待离线签名发布包',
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
        text: '手动锁定发版保护',
        onClick: async () => {
          try {
            const res = await apiRequest('/api/workbench/setup', { method: 'POST', json: { action: 'lock' } });
            ctx.setup = res;
            ctx.onSetupChanged();
            showToast('已从内存清除并锁定发版保护密钥', 'ok');
            await renderPublishPage(container, ctx);
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      })
    : null;

  container.appendChild(el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '发布新版本（6 步原子流水线）' }),
        el('p', {
          className: 'card-desc',
          text: isStandalone
            ? '校验、打包、签名、完整性自检与原子上线一气呵成；任一步骤失败自动回滚，绝不影响群友正在使用的版本。'
            : '专业生产模式绝不触碰 Key A 私钥，仅在暂存目录生成校验完备的未签名发布包供离线签名。'
        })
      ),
      el('div', { className: 'row' },
        el('span', { className: 'badge badge-blue', text: '当前线上版本：' + (setup.current_published_version || '尚未发布') }),
        el('span', {
          className: 'badge badge-neutral mono',
          text: 'MC ' + (pack.minecraft_version || pack.mc_version || '1.21.1')
            + ' · ' + loaderDisplayName(pack.loader && pack.loader.type)
            + ' · Java ' + (pack.java_major || suggestJavaMajorForMcVersion(pack.minecraft_version || pack.mc_version || '1.21.1'))
        }),
        el('button', {
          type: 'button',
          className: bundlesCfg.enabled ? 'badge badge-green' : 'badge badge-neutral',
          text: bundlesCfg.enabled ? ('分片包：开 (' + bundlesCfg.target_shard_mb + ' MiB)') : '分片包：关',
          title: '点击前往「配置与特殊文件」调整分片压缩包设置',
          onClick: () => ctx.navigateTo('configs')
        }),
        lockKeyBtn
      )
    ),
    el('div', { className: 'split-2' },
      el('div', { className: 'field' }, el('label', { text: '目标发布版本号 *' }), verInput),
      el('div', { className: 'field' }, el('label', { text: '中文公告标题' }), titleZhInput)
    ),
    el('div', { className: 'field' }, el('label', { text: '中文更新公告正文（支持基础 Markdown）' }), bodyZhInput),
    el('div', { className: 'split-2' },
      el('div', { className: 'field' }, el('label', { text: '英文公告标题（可选）' }), titleEnInput),
      el('div', { className: 'field' }, el('label', { text: '英文公告正文（可选）' }), bodyEnInput)
    ),
    el('div', { className: 'row' }, publishBtn),
    pipelineMount
  ));

  // ==================== 2. Player One-Click Bootstrap (.mrpack + chiffon URI) ====================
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
    const ready = !mrpackPreviewLoading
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
      if (mrpackLocalOverride) {
        localOverrideWrap.classList.remove('hidden');
      } else {
        localOverrideWrap.classList.add('hidden');
      }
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
        showToast('已上传本地降级用更新器 Mod：' + file.name, 'ok');
        await ctx.refreshSetupAndHeader();
        await refreshMrpackPreview();
      } catch (e) {
        showToast(e.message, 'err');
      }
    }
  });

  const updaterPathInput = el('input', {
    type: 'text',
    placeholder: '或填写本机 chiffon-updater-<mc>-<loader>-0.3.5-rc.1.jar 路径'
  });

  const saveUpdaterPathBtn = el('button', {
    type: 'button',
    className: 'btn btn-sm btn-soft',
    text: '从路径导入本地 JAR',
    onClick: async () => {
      const p = updaterPathInput.value.trim();
      if (!p) {
        showToast('请先输入 chiffon-updater-*.jar 本地路径', 'warn');
        return;
      }
      try {
        saveUpdaterPathBtn.disabled = true;
        await apiRequest('/api/workbench/setup', { method: 'POST', json: { updater_mod_jar_path: p } });
        showToast('已配置本地降级用更新器 Mod JAR', 'ok');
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
    className: 'callout danger-callout',
    text: '安全警示（本地降级模式 local_override）：勾选此项会将本地 chiffon-updater-*.jar 直接打入 overrides/mods/。在此模式下，玩家启动器无法通过 Modrinth 官方源与官方 SHA-512 校验更新器本体完整性；仅建议用于断网测试或 Modrinth 过审前的预发自测。'
  }));
  localOverrideWrap.appendChild(el('div', { className: 'row' },
    el('button', {
      type: 'button',
      className: 'btn btn-soft btn-sm',
      text: '上传本地 chiffon-updater-*.jar',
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
    text: '刷新官方版本解析',
    onClick: () => refreshMrpackPreview()
  });

  const downloadMrpackBtn = el('button', {
    type: 'button',
    className: 'btn btn-success',
    disabled: true,
    text: '一键导出玩家引导包 (.mrpack)',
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
          showToast('已导出本地降级引导包（含本地 JAR，未通过 Modrinth 官方源校验）', 'warn');
        } else {
          showToast('已导出 Modrinth 官方引用引导包：' + filename, 'ok');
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
    const exportReady = Boolean(preview && preview.mode === currentMrpackModeParam() && preview.export_ready);
    clearEl(mrpackExportHintMount);
    mrpackExportHintMount.appendChild(el('div', {
      className: 'muted-sm',
      text: exportReady
        ? '已就绪，可导出玩家引导包。'
        : '当前未就绪，导出按钮已禁用；请先处理上方提示。'
    }));

    if (!preview) {
      mrpackStatusBadgeMount.appendChild(el('span', { className: 'badge badge-neutral', text: '正在解析官方版本…' }));
      return;
    }

    const envLabel = 'MC ' + (preview.mc_version || '-') + ' · ' + loaderDisplayName(preview.loader);

    if (preview.mode === 'local_override') {
      mrpackStatusBadgeMount.appendChild(el('span', {
        className: preview.local_jar_available ? 'badge badge-amber' : 'badge badge-neutral',
        text: preview.local_jar_available
          ? ('本地降级模式 · ' + (preview.local_jar_filename || '已配置本地 JAR'))
          : '本地降级模式 · 未配置本地 JAR'
      }));
      if (preview.error_message) {
        mrpackPreviewMount.appendChild(el('div', { className: 'callout warn-callout', text: mrpackErrorText(preview.error_code) }));
      } else {
        mrpackPreviewMount.appendChild(el('div', {
          className: 'callout warn-callout',
          text: '当前将把本地 JAR（' + (preview.local_jar_filename || 'chiffon-updater.jar') + '）打包至 overrides/mods/；目标环境：' + envLabel + '。'
        }));
      }
      return;
    }

    // Default MODRINTH_OFFICIAL mode
    if (preview.resolved_official) {
      const off = preview.resolved_official;
      mrpackStatusBadgeMount.appendChild(el('span', {
        className: 'badge badge-green',
        text: '✓ Modrinth 官方引用 · ' + (off.version_number || '')
      }));
      mrpackPreviewMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'kv-grid' },
          el('div', { className: 'kv-card' },
            el('div', { className: 'kv-label', text: '命中官方 Modrinth 版本' }),
            el('div', { className: 'kv-value mono', text: (off.version_number || '-') + ' (' + (off.version_type || 'release') + ')' })
          ),
          el('div', { className: 'kv-card' },
            el('div', { className: 'kv-label', text: '适用目标环境' }),
            el('div', { className: 'kv-value mono', text: envLabel })
          ),
          el('div', { className: 'kv-card' },
            el('div', { className: 'kv-label', text: '官方更新器文件名 / 大小' }),
            el('div', { className: 'kv-value mono', text: (off.filename || '-') + ' · ' + formatBytes(off.file_size || 0) })
          )
        ),
        el('div', { className: 'field' },
          el('label', { text: '官方 SHA-512 校验摘要（写入 modrinth.index.json，overrides/mods/ 零内置 JAR）' }),
          el('div', { className: 'uri-box' },
            el('span', { className: 'uri-text mono', text: off.sha512 || '-' }),
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-soft',
              text: '复制摘要',
              onClick: () => copyText(off.sha512 || '', '已复制官方 SHA-512 摘要')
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
          ? '预发占位构建 · 尚未绑定正式 Modrinth ID'
          : (preview.environment_supported ? '官方版本解析受阻' : '当前环境暂不支持游戏内 Mod')
      }));
      mrpackPreviewMount.appendChild(el('div', {
        className: 'callout warn-callout',
        text: mrpackErrorText(preview.error_code)
          + (preview.supported_targets && preview.supported_targets.length > 0
            ? (' 当前游戏内 Mod 支持矩阵：' + preview.supported_targets.join(' / ') + '。')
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
      mrpackPreviewMount.appendChild(el('div', { className: 'callout danger-callout', text: '预览官方版本失败：' + e.message }));
      syncMrpackExportButton();
      clearEl(mrpackExportHintMount);
      mrpackExportHintMount.appendChild(el('div', {
        className: 'muted-sm',
        text: '预览失败，导出按钮已禁用；请检查服务端或稍后重试。'
      }));
    } finally {
      if (reqId === mrpackPreviewSeq) {
        mrpackPreviewLoading = false;
        refreshPreviewBtn.disabled = false;
        syncMrpackExportButton();
      }
    }
  }

  container.appendChild(el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '玩家一键引导包（.mrpack）与引导链接' }),
        el('p', {
          className: 'card-desc',
          text: '默认采用 Modrinth 官方引用模式：modrinth.index.json 写入官方下载链接与官方 SHA-512，overrides/mods/ 保持干净无内置 JAR；玩家拖入 HMCL / PCL2 / Prism 启动器即可自动安全拉取。'
        })
      ),
      mrpackStatusBadgeMount
    ),
    el('div', { className: 'callout info-callout', text: '说明：导出的 .mrpack 是轻量级「玩家引导包」（默认仅引用 Modrinth 官方更新器 + 内含连接配置与首屏品牌素材）；玩家首次启动游戏时自动验签并同步完整整合包。' }),
    (!setup.current_published_version)
      ? el('div', {
          className: 'callout warn-callout',
          text: '发包前检查：尚未完成首次发布（请先点击上方「一键发布」再发给玩家，以免首次同步 404）。'
        })
      : null,
    mrpackPreviewMount,
    mrpackExportHintMount,
    el('label', { className: 'check-row' },
      localOverrideChk,
      el('span', { text: '本地测试 / 离线降级：改用本地 JAR 写入 overrides/mods/（不推荐用于正式发包）' })
    ),
    localOverrideWrap,
    el('div', { className: 'row' },
      downloadMrpackBtn,
      refreshPreviewBtn
    ),
    setup.bootstrap_uri
      ? el('div', { className: 'field' },
          el('label', { text: '玩家引导链接（也可让玩家直接粘贴进游戏内向导）' }),
          el('div', { className: 'uri-box' },
            el('span', { className: 'uri-text', text: setup.bootstrap_uri }),
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-primary',
              text: '复制链接',
              onClick: () => copyText(setup.bootstrap_uri, '已复制玩家引导链接')
            })
          )
        )
      : el('div', {
          className: 'callout warn-callout',
          text: '尚未生成引导链接，请先在右上角「首次配置向导」中填写对外更新地址并初始化签名密钥。'
        })
  ));

  refreshMrpackPreview();

  // ==================== 3. Production Ops & Deploy-Kit Panel (All /api/admin/* + Deploy Kit) ====================
  const opsBodyMount = el('div', { className: 'stack-md' });
  let opsTab = 'health';

  const opsCard = el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '运维控制与生产部署工具箱' }),
        el('p', {
          className: 'card-desc',
          text: '整合维护模式、紧急热更公告、下载口令门禁、上游同步体检、限流解封及生产 Caddy/Docker 模板生成。'
        })
      )
    ),
    opsBodyMount
  );
  container.appendChild(opsCard);

  async function renderOpsSection() {
    clearEl(opsBodyMount);
    const tabsBar = el('div', { className: 'tabs-bar' },
      el('button', { type: 'button', className: 'tab-pill' + (opsTab === 'health' ? ' active' : ''), text: '状态体检与限流', onClick: () => { opsTab = 'health'; renderOpsSection(); } }),
      el('button', { type: 'button', className: 'tab-pill' + (opsTab === 'controls' ? ' active' : ''), text: '维护模式 / 紧急公告 / 口令', onClick: () => { opsTab = 'controls'; renderOpsSection(); } }),
      el('button', { type: 'button', className: 'tab-pill' + (opsTab === 'deploy' ? ' active' : ''), text: 'Caddy / Docker 模板', onClick: () => { opsTab = 'deploy'; renderOpsSection(); } }),
      el('button', { type: 'button', className: 'tab-pill' + (opsTab === 'staging' ? ' active' : ''), text: '运维暂存与公开条款', onClick: () => { opsTab = 'staging'; renderOpsSection(); } })
    );
    opsBodyMount.appendChild(tabsBar);

    const s = ctx.adminStatus || status;

    if (opsTab === 'health') {
      const keyAList = (s.key_a_keys || []).map((k) => k.key_id + ':' + k.fingerprint_16).join(', ') || '尚未初始化';
      const up = s.upstream || {};

      opsBodyMount.appendChild(el('div', { className: 'kv-grid' },
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: '当前已发布版本 / 通道' }), el('div', { className: 'kv-value', text: (s.version || '未发布') + ' · ' + (s.channel || '-') })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: 'Release SHA-256 (前16位)' }), el('div', { className: 'kv-value mono', text: s.release_sha256_16 || '-' })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: 'Key A 发布公钥指纹' }), el('div', { className: 'kv-value mono', text: keyAList })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: 'Key B 握手公钥指纹' }), el('div', { className: 'kv-value mono', text: s.key_b_fingerprint_16 || '-' })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: 'CDN 防盗链签名器' }), el('div', { className: 'kv-value mono', text: s.cdn_signer_type || 'none' })),
        el('div', { className: 'kv-card' }, el('div', { className: 'kv-label', text: '上游同步状态' }), el('div', { className: 'kv-value', text: up.configured ? ((up.synced_version || '未同步') + ' · ' + (up.last_result || 'idle')) : '未配置 upstream' }))
      ));

      opsBodyMount.appendChild(el('div', { className: 'row' },
        el('button', {
          type: 'button',
          className: 'btn btn-sm',
          text: '刷新体检状态',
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
      const rlWrap = el('div', { className: 'subcard stack-sm' }, el('strong', { text: '429 限流 / 锁定 IP 列表' }));
      if (limited.length === 0) {
        rlWrap.appendChild(el('div', { className: 'row-meta', text: '当前无触发 429 限流或锁定的 IP。' }));
      } else {
        for (const rec of limited) {
          rlWrap.appendChild(el('div', { className: 'row-between' },
            el('div', null,
              el('strong', { className: 'mono', text: rec.ip }),
              el('div', { className: 'row-meta', text: '作用域：' + rec.scope + ' · 剩余 ' + rec.remaining_seconds + 's' })
            ),
            el('button', {
              type: 'button',
              className: 'btn btn-sm btn-soft',
              text: '一键解封',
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
      // Maintenance mode
      const maint = s.maintenance || { enabled: false, message: {}, eta: '' };
      const maintChk = el('input', { type: 'checkbox', checked: !!maint.enabled });
      const maintZh = el('input', { type: 'text', value: (maint.message && maint.message.zh_cn) || '', placeholder: '中文维护提示' });
      const maintEn = el('input', { type: 'text', value: (maint.message && maint.message.en_us) || '', placeholder: 'English maintenance message' });
      const maintEta = el('input', { type: 'text', value: maint.eta || '', placeholder: '预计恢复时间（可选）' });

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '一键维护模式（Key B 即时签入握手）' }),
        el('label', { className: 'check-row' }, maintChk, el('span', { text: '开启维护模式（玩家启动即进入维护页，暂停下载授权）' })),
        el('div', { className: 'split-2' },
          el('div', { className: 'field' }, el('label', { text: '中文维护说明' }), maintZh),
          el('div', { className: 'field' }, el('label', { text: '英文维护说明' }), maintEn)
        ),
        el('div', { className: 'field' }, el('label', { text: '预计恢复时间 (ETA)' }), maintEta),
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-primary',
            text: '保存维护状态',
            onClick: async () => {
              const message = {};
              if (maintZh.value.trim()) message.zh_cn = maintZh.value.trim();
              if (maintEn.value.trim()) message.en_us = maintEn.value.trim();
              try {
                await apiRequest('/api/admin/maintenance', {
                  method: 'POST',
                  json: { enabled: maintChk.checked, message, eta: maintEta.value.trim() || null }
                });
                showToast('维护模式已更新并重签生效', 'ok');
                await ctx.refreshSetupAndHeader();
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          })
        )
      ));

      // Live Notice
      const notice = s.live_notice || null;
      const nTitleZh = el('input', { type: 'text', value: (notice && notice.title && notice.title.zh_cn) || '', placeholder: '紧急公告标题（中文）' });
      const nBodyZh = el('textarea', { value: (notice && notice.body && notice.body.zh_cn) || '', placeholder: '不发版即可向玩家推送紧急公告…' });
      const nTtl = el('select', null,
        el('option', { value: '0', text: '长期有效直至撤回' }),
        el('option', { value: '3600', text: '1 小时后自动失效' }),
        el('option', { value: '21600', text: '6 小时后自动失效' }),
        el('option', { value: '86400', text: '24 小时后自动失效' })
      );

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '紧急热更公告（免发版即时重签）' }),
        el('div', { className: 'split-2' },
          el('div', { className: 'field' }, el('label', { text: '公告标题' }), nTitleZh),
          el('div', { className: 'field' }, el('label', { text: '有效期' }), nTtl)
        ),
        el('div', { className: 'field' }, el('label', { text: '公告正文' }), nBodyZh),
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-primary',
            text: '发布紧急公告',
            onClick: async () => {
              const title = nTitleZh.value.trim() ? { zh_cn: nTitleZh.value.trim() } : {};
              const body = nBodyZh.value.trim() ? { zh_cn: nBodyZh.value.trim() } : {};
              try {
                await apiRequest('/api/admin/notice', {
                  method: 'POST',
                  json: { title, body, ttl_seconds: parseInt(nTtl.value, 10) || 0 }
                });
                showToast('紧急公告已推送并重签', 'ok');
                await ctx.refreshSetupAndHeader();
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-danger-soft',
            text: '一键撤回公告',
            onClick: async () => {
              const ok = await openConfirmModal({ title: '撤回紧急公告', message: '确认撤回当前生效的紧急热更公告？', confirmText: '确认撤回', danger: true });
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

      // Download Auth (Passcode Gate — HTTPS production only)
      const auth = s.download_auth || {};
      const authChk = el('input', { type: 'checkbox', checked: !!auth.required, disabled: isPlaintextStandalone });
      const authPass = el('input', { type: 'password', autocomplete: 'new-password', disabled: isPlaintextStandalone, placeholder: '留空保留当前口令（只写不回显）' });
      const authHintZh = el('input', { type: 'text', disabled: isPlaintextStandalone, value: (auth.hint && auth.hint.zh_cn) || '', placeholder: '例如：请在群公告查看今日口令' });

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: 'HTTPS 生产模式下载口令门禁' }),
        isPlaintextStandalone
          ? el('div', { className: 'callout warn-callout', text: '安全策略：当前为单机明文 HTTP 模式，为防止口令在公网明文泄露，系统已自动禁用下载口令功能；接入 HTTPS 生产域名后可用。' })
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
        text: '生成生产部署套件',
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

      opsBodyMount.appendChild(el('div', { className: 'split-2' },
        el('div', { className: 'field' }, el('label', { text: '静态源站域名' }), sd),
        el('div', { className: 'field' }, el('label', { text: '握手服务域名（严禁套 CDN）' }), hd)
      ));
      opsBodyMount.appendChild(el('label', { className: 'check-row' }, useCdn, el('span', { text: '静态源站接入 CDN' })));
      opsBodyMount.appendChild(el('div', { className: 'field' }, el('label', { text: 'CDN 加速域名（可选）' }), cd));
      opsBodyMount.appendChild(el('div', { className: 'row' }, genBtn));
      opsBodyMount.appendChild(outMount);
      return;
    }

    if (opsTab === 'staging') {
      const [modsData, polData] = await Promise.all([
        apiRequest('/api/admin/mods', { method: 'GET' }),
        apiRequest('/api/admin/policy', { method: 'GET' })
      ]);

      // Admin staging mods
      const stFile = el('input', { type: 'file', accept: '.jar,.zip,.toml' });
      const stTarget = el('select', null,
        el('option', { value: 'both', text: '双端 (both)' }),
        el('option', { value: 'client', text: '仅客户端 (client)' }),
        el('option', { value: 'server', text: '仅服务端 (server)' })
      );
      const stNote = el('input', { type: 'text', placeholder: '备注（可选）' });
      const stUploadBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-primary',
        text: '上传至运维暂存区',
        onClick: async () => {
          const f = stFile.files && stFile.files[0];
          if (!f) { showToast('请选择暂存文件', 'warn'); return; }
          try {
            stUploadBtn.disabled = true;
            await uploadBinary('/api/admin/mods/upload', f, {
              'X-Chiffon-Target': stTarget.value,
              'X-Chiffon-Note': encodeURIComponent(stNote.value.trim())
            });
            showToast('已上传至暂存区：' + f.name, 'ok');
            await renderOpsSection();
          } catch (e) {
            showToast(e.message, 'err');
          } finally {
            stUploadBtn.disabled = false;
          }
        }
      });

      const stagedList = el('div', { className: 'list-table' });
      const stagedMods = modsData.mods || [];
      if (stagedMods.length === 0) {
        stagedList.appendChild(el('div', { className: 'list-row muted-row', text: '暂存区为空' }));
      } else {
        for (const sm of stagedMods) {
          stagedList.appendChild(el('div', { className: 'list-row' },
            el('div', { className: 'row-main' },
              el('div', { className: 'row-title' },
                el('span', { text: sm.filename }),
                el('span', { className: 'badge badge-neutral', text: sm.target })
              ),
              el('div', { className: 'row-meta mono', text: formatBytes(sm.size_bytes) + ' · ' + (sm.note || '') })
            ),
            el('div', { className: 'row-actions' },
              el('button', {
                type: 'button',
                className: 'btn btn-sm',
                text: '下载',
                onClick: () => { window.location.href = '/api/admin/mods/download?id=' + encodeURIComponent(sm.id); }
              }),
              el('button', {
                type: 'button',
                className: 'btn btn-sm btn-danger-soft',
                text: '删除',
                onClick: async () => {
                  try {
                    await apiRequest('/api/admin/mods/delete', { method: 'POST', json: { id: sm.id } });
                    showToast('已删除暂存文件', 'ok');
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

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: 'Key B 运维暂存上传区（供生产离线签名流转）' }),
        el('div', { className: 'split-2' }, stFile, stTarget),
        el('div', { className: 'row' }, el('div', { className: 'row-main' }, stNote), stUploadBtn),
        stagedList
      ));

      // Public /pack/policy quick editor
      const pPack = el('input', { type: 'text', value: polData.pack_name || pack.name || '', placeholder: '整合包名称 *' });
      const pOp = el('input', { type: 'text', value: polData.operator_name || pack.maintainer || '', placeholder: '运营方 / 服主 *' });
      const pContact = el('input', { type: 'text', value: polData.contact || '', placeholder: '联系方式（邮箱/群号）*' });
      const pPub = el('input', { type: 'checkbox', checked: !!polData.public_enabled });

      opsBodyMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '玩家端口只读条款接口 (/pack/policy)' }),
        el('div', { className: 'grid-3' }, pPack, pOp, pContact),
        el('label', { className: 'check-row' }, pPub, el('span', { text: '在玩家端口公开 GET /pack/policy' })),
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-primary',
            text: '生成并保存公开条款',
            onClick: async () => {
              try {
                await apiRequest('/api/admin/policy', {
                  method: 'POST',
                  json: {
                    pack_name: pPack.value.trim(),
                    operator_name: pOp.value.trim(),
                    contact: pContact.value.trim(),
                    collects_ip_rate_limit: true,
                    uses_third_party_cdn: true,
                    collects_crash_diagnostics: false,
                    public_enabled: pPub.checked
                  }
                });
                showToast('条款已保存', 'ok');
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

  await renderOpsSection();
}
