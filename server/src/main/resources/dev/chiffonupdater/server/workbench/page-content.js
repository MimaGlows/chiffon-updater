import {
  apiRequest,
  clearEl,
  closeModal,
  el,
  formatBytes,
  isLegacyLowModrinthMcVersion,
  loaderDisplayName,
  openConfirmModal,
  openDrawer,
  openModal,
  showToast,
  uploadBinary
} from './api.js';

const STRATEGY_LABELS = {
  EXCLUDE: '不同步',
  PRESERVE: '首次下发保留修改',
  OVERWRITE: '每次强制覆盖'
};

export async function renderContentPage(container, ctx) {
  const [modsData, groupsData] = await Promise.all([
    apiRequest('/api/workbench/mods', { method: 'GET' }),
    apiRequest('/api/workbench/optional-groups', { method: 'GET' })
  ]);

  const mods = modsData.mods || [];
  const groups = groupsData.optional_groups || [];
  if (ctx && typeof ctx.refreshChangeSummary === 'function') {
    ctx.refreshChangeSummary();
  }
  const groupNameMap = new Map();
  for (const g of groups) {
    const label = (g.name && (g.name.zh_cn || g.name.en_us)) || g.id;
    groupNameMap.set(g.id, label);
  }

  let searchTerm = '';
  let scopeFilter = 'all';

  clearEl(container);

  // Header Action Card
  const fileInput = el('input', {
    type: 'file',
    accept: '.jar',
    className: 'hidden',
    onChange: async (ev) => {
      const file = ev.target.files && ev.target.files[0];
      ev.target.value = '';
      if (!file) return;
      try {
        await uploadBinary('/api/workbench/mods', file);
        showToast('已上传本地模组：' + file.name, 'ok');
        if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('mods');
        await renderContentPage(container, ctx);
      } catch (e) {
        showToast(e.message, 'err');
      }
    }
  });

  const actionCard = el('div', { className: 'card stack-md' },
    el('div', { className: 'row-between' },
      el('p', {
        className: 'card-desc',
        text: '点击任意模组可在右侧调整必装/可选归属，或单独设置它关联的配置文件同步方式。'
      }),
      el('div', { className: 'row' },
        el('button', {
          type: 'button',
          className: 'btn btn-soft',
          text: '从本机游戏目录导入',
          onClick: () => openScanImportModal(async () => {
            if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('mods');
            await renderContentPage(container, ctx);
          })
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-primary',
          text: '+ 从 Modrinth 搜索添加',
          onClick: () => openModrinthSearchModal({
            projectType: 'mod',
            category: 'MOD',
            optionalGroupId: null,
            mcVersion: (ctx.packMeta && (ctx.packMeta.minecraft_version || ctx.packMeta.mc_version)) || '1.21.1',
            loaderType: (ctx.packMeta && ctx.packMeta.loader && ctx.packMeta.loader.type) || 'neoforge',
            onInstalled: async () => {
              if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('mods');
              await renderContentPage(container, ctx);
            }
          })
        }),
        el('button', {
          type: 'button',
          className: 'btn',
          text: '+ 上传本地模组 JAR',
          onClick: () => fileInput.click()
        }),
        fileInput
      )
    ),
    el('div', { className: 'toolbar' },
      el('div', { className: 'search-box' },
        el('input', {
          type: 'search',
          placeholder: '搜索模组名称、Mod ID 或文件名…',
          onInput: (e) => {
            searchTerm = e.target.value.trim().toLowerCase();
            renderList();
          }
        })
      ),
      el('div', { className: 'row' },
        el('select', {
          onChange: (e) => {
            scopeFilter = e.target.value;
            renderList();
          }
        },
          el('option', { value: 'all', text: '全部模组 (' + mods.length + ')' }),
          el('option', { value: 'required', text: '仅必装模组' }),
          el('option', { value: 'optional', text: '仅可选组模组' }),
          el('option', { value: 'modrinth', text: 'Modrinth 源' }),
          el('option', { value: 'local', text: '本地上传/导入' })
        )
      )
    )
  );

  const listCard = el('div', { className: 'card' });
  container.appendChild(actionCard);
  container.appendChild(listCard);

  function renderList() {
    clearEl(listCard);
    const filtered = mods.filter((m) => {
      if (scopeFilter === 'required' && m.optional_group_id) return false;
      if (scopeFilter === 'optional' && !m.optional_group_id) return false;
      if (scopeFilter === 'modrinth' && m.source_type !== 'MODRINTH') return false;
      if (scopeFilter === 'local' && m.source_type !== 'LOCAL') return false;
      if (searchTerm) {
        const hay = [m.display_name, m.mod_id, m.filename, m.version, m.loader_type || ''].join(' ').toLowerCase();
        if (!hay.includes(searchTerm)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      listCard.appendChild(el('div', { className: 'empty-state' },
        el('strong', { text: mods.length === 0 ? '还没有添加任何模组' : '没有符合筛选条件的模组' }),
        el('span', { text: mods.length === 0 ? '可以直接导入本机游戏目录，或上传本地 JAR / 从 Modrinth 搜索添加。' : '尝试清空搜索词或切换筛选范围。' })
      ));
      return;
    }

    const table = el('div', { className: 'list-table' });
    for (const m of filtered) {
      const groupBadge = m.optional_group_id
        ? el('span', { className: 'badge badge-amber', text: '可选组：' + (groupNameMap.get(m.optional_group_id) || m.optional_group_id) })
        : el('span', { className: 'badge badge-blue', text: '必装' });

      const srcBadge = m.source_type === 'MODRINTH'
        ? el('span', { className: 'badge badge-green', text: 'Modrinth 直链' })
        : el('span', { className: 'badge badge-neutral', text: '本地文件' });

      const loaderBadge = (m.loader_type && m.loader_type !== 'unknown')
        ? el('span', { className: 'badge badge-blue', text: String(m.loader_type).toUpperCase() })
        : null;

      const cfgCount = m.linked_configs_count || 0;
      const cfgBadge = el('span', {
        className: cfgCount > 0 ? 'badge badge-blue' : 'badge badge-neutral',
        text: '关联配置 ' + cfgCount + ' 个'
      });

      const delBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-danger-soft',
        text: '移除',
        onClick: async (ev) => {
          ev.stopPropagation();
          const ok = await openConfirmModal({
            title: '移除模组',
            message: '确认从工作区移除模组「' + m.display_name + '」(' + m.filename + ')？此操作不会改动你原游戏目录的文件。',
            confirmText: '确认移除',
            danger: true
          });
          if (!ok) return;
          try {
            await apiRequest('/api/workbench/mods/' + encodeURIComponent(m.id), { method: 'DELETE' });
            showToast('已移除模组：' + m.display_name, 'ok');
            if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('mods');
            await renderContentPage(container, ctx);
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      });

      const detailBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-soft',
        text: '配置详情',
        onClick: (ev) => {
          ev.stopPropagation();
          openModConfigDrawer(m.id, groups, ctx, () => renderContentPage(container, ctx));
        }
      });

      const row = el('div', {
        className: 'list-row clickable',
        onClick: () => openModConfigDrawer(m.id, groups, ctx, () => renderContentPage(container, ctx))
      },
        el('div', { className: 'row-main' },
          el('div', { className: 'row-title' },
            el('span', { text: m.display_name || m.filename }),
            m.version ? el('span', { className: 'badge badge-neutral mono', text: m.version }) : null,
            loaderBadge,
            groupBadge,
            srcBadge,
            m.server_only_detected ? el('span', { className: 'badge badge-red', text: '疑似仅服务端' }) : null
          ),
          el('div', {
            className: 'row-meta mono',
            text: m.filename + ' · id=' + m.mod_id + ' · ' + formatBytes(m.size_bytes) + ' · side=' + m.side
              + (m.source_descriptor_path ? (' · ' + m.source_descriptor_path) : '')
          })
        ),
        el('div', { className: 'row-actions' }, cfgBadge, detailBtn, delBtn)
      );
      table.appendChild(row);
    }
    listCard.appendChild(table);
  }

  renderList();
}

/**
 * Right-side drawer for a single mod's /config/* files and required/optional membership.
 */
async function openModConfigDrawer(modId, groups, ctx, onSaved) {
  let data;
  try {
    data = await apiRequest('/api/workbench/mods/' + encodeURIComponent(modId) + '/configs', { method: 'GET' });
  } catch (e) {
    showToast(e.message, 'err');
    return;
  }

  const mod = data.mod;
  let linkedConfigs = (data.configs || []).map((c) => Object.assign({}, c));
  const unassignedConfigs = data.unassigned_configs || [];
  let selectedGroupId = mod.optional_group_id || '';
  let isOptionalMod = !!(mod.optional || mod.optional_group_id);
  const strategyEdits = {};
  const bindPaths = new Set();
  const unbindPaths = new Set();

  let drawerHandle = null;

  function renderDrawerBody() {
    if (!drawerHandle) return;
    const { body } = drawerHandle;
    clearEl(body);

    // 1. Required / Optional membership
    const membershipSelect = el('select', {
      onChange: (e) => {
        const val = e.target.value;
        if (val === '__required__') {
          isOptionalMod = false;
          selectedGroupId = '';
        } else if (val === '__optional__') {
          isOptionalMod = true;
          selectedGroupId = '';
        } else {
          isOptionalMod = true;
          selectedGroupId = val;
        }
      }
    },
      el('option', { value: '__required__', text: '必装模组（所有玩家默认同步）', selected: !isOptionalMod }),
      el('option', { value: '__optional__', text: '可选模组（放入「模组」可选文件夹）', selected: isOptionalMod && !selectedGroupId }),
      groups.map((g) => el('option', {
        value: g.id,
        text: '可选模组 · 兼容分组：' + ((g.name && (g.name.zh_cn || g.name.en_us)) || g.id),
        selected: isOptionalMod && selectedGroupId === g.id
      }))
    );

    body.appendChild(el('div', { className: 'subcard stack-sm' },
      el('strong', { text: '安装归属（必装 / 可选模组）' }),
      membershipSelect,
      mod.side === 'both'
        ? el('div', { className: 'callout warn-callout', text: '提示：该模组为双端模组，仅建议将纯客户端模组设为可选；若移入可选，玩家未勾选时可能无法进服。' })
        : el('div', { className: 'field-hint', text: '与「可选包」页实时同步，可随时移入可选或移回必装。' })
    ));

    // 2. Linked /config/* files with tri-state strategy
    const cfgListWrap = el('div', { className: 'stack-sm' });
    cfgListWrap.appendChild(el('strong', { text: '关联配置文件 (/config/*)' }));

    const activeConfigs = linkedConfigs.filter((c) => !unbindPaths.has(c.relative_path));
    if (activeConfigs.length === 0) {
      cfgListWrap.appendChild(el('div', {
        className: 'empty-state',
        text: '当前尚未关联任何配置文件，可在下方手动绑定已有配置路径。'
      }));
    } else {
      for (const cfg of activeConfigs) {
        const curStrategy = strategyEdits[cfg.relative_path] || cfg.strategy || 'PRESERVE';
        const warnContainer = el('div', { className: 'stack-sm' });

        const updateRiskBanner = (strat) => {
          clearEl(warnContainer);
          if (cfg.rewrite_risk_warning && strat === 'OVERWRITE') {
            warnContainer.appendChild(el('div', {
              className: 'callout warn-callout',
              text: '⚠️ 易回写风险警告（' + cfg.rewrite_risk_warning.mod_family + '）：'
                + cfg.rewrite_risk_warning.reason_zh
                + ' 设为「每次强制覆盖」可能导致玩家每次启动都重复下载更新，强烈建议改为「首次下发保留修改」！'
            }));
          }
        };
        updateRiskBanner(curStrategy);

        const seg = el('div', { className: 'seg-group' });
        for (const strat of ['EXCLUDE', 'PRESERVE', 'OVERWRITE']) {
          const isAct = curStrategy === strat;
          const activeCls = strat === 'OVERWRITE' ? ' active-warn' : (strat === 'EXCLUDE' ? ' active-muted' : ' active');
          const btn = el('button', {
            type: 'button',
            className: 'seg-btn' + (isAct ? activeCls : ''),
            text: STRATEGY_LABELS[strat],
            onClick: () => {
              strategyEdits[cfg.relative_path] = strat;
              renderDrawerBody();
            }
          });
          seg.appendChild(btn);
        }

        const unbindBtn = el('button', {
          type: 'button',
          className: 'btn btn-sm btn-ghost',
          text: '解绑',
          onClick: () => {
            unbindPaths.add(cfg.relative_path);
            bindPaths.delete(cfg.relative_path);
            renderDrawerBody();
          }
        });

        cfgListWrap.appendChild(el('div', { className: 'subcard stack-sm' },
          el('div', { className: 'row-between' },
            el('div', { className: 'mono', text: cfg.relative_path }),
            unbindBtn
          ),
          el('div', { className: 'row-between' },
            seg,
            cfg.delivery_channel === 'mrpack_override'
              ? el('span', { className: 'badge badge-amber', text: '仅随引导包首装下发' })
              : null
          ),
          warnContainer
        ));
      }
    }
    body.appendChild(cfgListWrap);

    // 3. Manual bind /config/* path
    const bindInput = el('input', {
      type: 'text',
      placeholder: '输入配置相对路径，例如 config/my_mod.toml'
    });
    const bindSelect = el('select', null,
      el('option', { value: '', text: '-- 或从当前未归属的配置文件中选择 --' }),
      unassignedConfigs.map((uc) => el('option', { value: uc.relative_path, text: uc.relative_path }))
    );
    bindSelect.addEventListener('change', () => {
      if (bindSelect.value) bindInput.value = bindSelect.value;
    });

    const addBindBtn = el('button', {
      type: 'button',
      className: 'btn btn-sm btn-soft',
      text: '绑定到此模组',
      onClick: () => {
        const p = bindInput.value.trim().replace(/\\/g, '/').replace(/^\/+/, '');
        if (!p) {
          showToast('请先输入或选择一个配置路径', 'warn');
          return;
        }
        unbindPaths.delete(p);
        bindPaths.add(p);
        if (!linkedConfigs.some((c) => c.relative_path === p)) {
          const found = unassignedConfigs.find((u) => u.relative_path === p);
          linkedConfigs.push(found ? Object.assign({}, found) : {
            relative_path: p,
            strategy: 'PRESERVE',
            delivery_channel: 'pack_index'
          });
        }
        bindInput.value = '';
        renderDrawerBody();
      }
    });

    body.appendChild(el('div', { className: 'subcard stack-sm' },
      el('strong', { text: '手动关联额外配置文件' }),
      unassignedConfigs.length > 0 ? bindSelect : null,
      el('div', { className: 'row' },
        el('div', { className: 'row-main' }, bindInput),
        addBindBtn
      )
    ));
  }

  const saveModChanges = async (forceBothSide) => {
    await apiRequest('/api/workbench/mods/' + encodeURIComponent(modId) + '/configs', {
      method: 'PUT',
      json: {
        strategies: strategyEdits,
        bind_paths: Array.from(bindPaths),
        unbind_paths: Array.from(unbindPaths),
        optional: isOptionalMod,
        optional_group_id: isOptionalMod ? (selectedGroupId || null) : null,
        force_both_side: !!forceBothSide
      }
    });
  };

  const saveBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: '保存并同步到配置页',
    onClick: async () => {
      try {
        saveBtn.disabled = true;
        await saveModChanges(false);
        showToast('已保存模组与配置文件设置', 'ok');
        if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('mods');
        ctx.emit('configsChanged', { modId });
        drawerHandle.close();
        if (typeof onSaved === 'function') await onSaved();
      } catch (e) {
        if (e.status === 409 && e.code === 'both_side_confirmation_required') {
          openBothSideConfirmModal(mod.display_name || mod.filename, async () => {
            await saveModChanges(true);
            showToast('已强制将双端模组移入可选并保存设置', 'warn');
            if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('mods');
            ctx.emit('configsChanged', { modId });
            drawerHandle.close();
            if (typeof onSaved === 'function') await onSaved();
          });
        } else {
          showToast(e.message, 'err');
        }
      } finally {
        saveBtn.disabled = false;
      }
    }
  });

  drawerHandle = openDrawer({
    title: mod.display_name || mod.filename,
    subtitle: mod.filename + ' · ' + (mod.version || '未知版本'),
    bodyNodes: [],
    footerNodes: [
      el('button', { type: 'button', className: 'btn', text: '取消', onClick: () => drawerHandle.close() }),
      saveBtn
    ]
  });
  renderDrawerBody();
}

/**
 * Detached modal: "从本机游戏目录导入"
 */
function openScanImportModal(onCommitted) {
  let dirPath = '';
  let useModrinth = true;
  let previewReport = null;
  const selectedMods = new Set();
  const selectedConfigs = new Set();
  const selectedRps = new Set();
  const selectedSps = new Set();
  const denseModes = {};

  let modalHandle = null;

  function renderBody() {
    const { body, panel } = modalHandle;
    clearEl(body);
    let foot = panel.querySelector('.modal-foot');
    if (!foot) {
      foot = el('div', { className: 'modal-foot' });
      panel.appendChild(foot);
    }
    clearEl(foot);

    // Mandatory prominent red warning banner
    body.appendChild(el('div', {
      className: 'callout danger-callout',
      text: '⚠️ 重要提醒：请选择客户端游戏目录或局域网开服目录（如 .minecraft/versions/你的版本/），切勿选择纯专用服务端文件夹！扫描过程 100% 只读，绝不改动原目录任何文件。'
    }));

    const dirInput = el('input', {
      type: 'text',
      value: dirPath,
      placeholder: '粘贴本机游戏实例完整路径，例如 D:\\Games\\Minecraft\\.minecraft\\versions\\MyPack',
      onInput: (e) => { dirPath = e.target.value.trim(); }
    });
    const mrChk = el('input', {
      type: 'checkbox',
      checked: useModrinth,
      onChange: (e) => { useModrinth = e.target.checked; }
    });

    const scanBtn = el('button', {
      type: 'button',
      className: 'btn btn-primary',
      text: '只读扫描预览',
      onClick: async () => {
        if (!dirPath) {
          showToast('请先输入本机客户端游戏目录路径', 'warn');
          return;
        }
        try {
          scanBtn.disabled = true;
          scanBtn.textContent = '正在扫描与识别…';
          const report = await apiRequest('/api/workbench/scan/preview', {
            method: 'POST',
            json: {
              instance_dir: dirPath,
              use_modrinth_lookup: useModrinth
            }
          });
          previewReport = report;
          selectedMods.clear();
          selectedConfigs.clear();
          selectedRps.clear();
          selectedSps.clear();
          for (const m of (report.mods || [])) {
            if (m.default_selected) selectedMods.add(m.relative_path);
          }
          for (const c of (report.configs || [])) {
            if (!c.ignored) selectedConfigs.add(c.relative_path);
          }
          for (const r of (report.resourcepacks || [])) selectedRps.add(r.relative_path);
          for (const s of (report.shaderpacks || [])) selectedSps.add(s.relative_path);
          for (const d of (report.extra_directories || [])) {
            denseModes[d.dir_name] = !!d.dense_directory_suggested;
          }
          renderBody();
        } catch (e) {
          showToast(e.message, 'err');
        } finally {
          scanBtn.disabled = false;
          scanBtn.textContent = '只读扫描预览';
        }
      }
    });

    body.appendChild(el('div', { className: 'field' },
      el('label', { text: '本机游戏目录路径' }),
      el('div', { className: 'row' },
        el('div', { className: 'row-main' }, dirInput),
        scanBtn
      ),
      el('label', { className: 'check-row' }, mrChk, el('span', { text: '自动通过 Modrinth 哈希反查识别外链（命中的模组由玩家直接从 Modrinth 下载，节省你的带宽）' }))
    ));

    if (previewReport) {
      if (previewReport.dedicated_server_warning) {
        body.appendChild(el('div', {
          className: 'callout danger-callout',
          text: '🚫 拦截提醒：' + (previewReport.server_warning_zh || '检测到疑似专用服务端目录特征，请核实后再决定是否导入！')
            + '（特征：' + (previewReport.server_indicators || []).join('、') + '）'
        }));
      }

      const modsArr = previewReport.mods || [];
      const mrHit = modsArr.filter((m) => !!m.modrinth).length;
      const hitRate = modsArr.length > 0 ? Math.round((mrHit / modsArr.length) * 100) : 0;
      const nonIgnoredCfgs = (previewReport.configs || []).filter((c) => !c.ignored);
      const ignoredCfgs = (previewReport.configs || []).filter((c) => !!c.ignored);
      const loaderCounts = new Map();
      for (const m of modsArr) {
        const lt = (m.loader_type || 'unknown').toLowerCase();
        loaderCounts.set(lt, (loaderCounts.get(lt) || 0) + 1);
      }
      const loaderSummaryText = loaderCounts.size > 0
        ? Array.from(loaderCounts.entries()).map(([k, v]) => loaderDisplayName(k) + ' ' + v).join(' / ')
        : '无';

      body.appendChild(el('div', { className: 'kv-grid' },
        el('div', { className: 'kv-card' },
          el('div', { className: 'kv-label', text: '扫描到模组' }),
          el('div', { className: 'kv-value', text: modsArr.length + ' 个（已勾选 ' + selectedMods.size + ' 个）' })
        ),
        el('div', { className: 'kv-card' },
          el('div', { className: 'kv-label', text: '识别加载器分布' }),
          el('div', { className: 'kv-value', text: loaderSummaryText })
        ),
        el('div', { className: 'kv-card' },
          el('div', { className: 'kv-label', text: 'Modrinth 哈希命中率' }),
          el('div', { className: 'kv-value', text: mrHit + ' / ' + modsArr.length + ' (' + hitRate + '%)' })
        ),
        el('div', { className: 'kv-card' },
          el('div', { className: 'kv-label', text: '配置文件 / 资源包 / 光影' }),
          el('div', {
            className: 'kv-value',
            text: selectedConfigs.size + '（自动忽略 ' + ignoredCfgs.length + '） / '
              + (previewReport.resourcepacks || []).length + ' / ' + (previewReport.shaderpacks || []).length
          })
        )
      ));

      // Dense directory archive recommendations
      const extraDirs = previewReport.extra_directories || [];
      if (extraDirs.length > 0) {
        const denseWrap = el('div', { className: 'subcard stack-sm' },
          el('strong', { text: '检测到特殊/密集目录（建议自动打包为压缩包同步，大幅提升下载速度）' })
        );
        for (const d of extraDirs) {
          const chk = el('input', {
            type: 'checkbox',
            checked: !!denseModes[d.dir_name],
            onChange: (e) => { denseModes[d.dir_name] = e.target.checked; }
          });
          denseWrap.appendChild(el('label', { className: 'check-row' },
            chk,
            el('span', {
              text: d.dir_name + '/（' + d.file_count + ' 个文件，' + formatBytes(d.total_bytes) + '）'
                + (d.dense_directory_suggested ? ' — 强烈建议自动打包为 ' + d.suggested_archive_path : '')
            })
          ));
        }
        body.appendChild(denseWrap);
      }

      // Ignored configs visibility (P2-10): explicitly show auto-ignored configs & reasons so nothing is silently dropped
      if (ignoredCfgs.length > 0) {
        const ignoredList = el('div', { className: 'list-table' });
        for (const c of ignoredCfgs) {
          const isHard = !!c.hard_security_block;
          const chk = el('input', {
            type: 'checkbox',
            checked: !isHard && selectedConfigs.has(c.relative_path),
            disabled: isHard,
            onChange: (e) => {
              if (isHard) return;
              if (e.target.checked) selectedConfigs.add(c.relative_path);
              else selectedConfigs.delete(c.relative_path);
              renderBody();
            }
          });
          ignoredList.appendChild(el('div', { className: 'list-row muted-row' },
            el('label', { className: 'check-row row-main' },
              chk,
              el('div', null,
                el('div', { className: 'row-title' },
                  el('span', { className: 'mono', text: c.relative_path }),
                  isHard
                    ? el('span', { className: 'badge badge-red', text: '安全红线（永久锁定）' })
                    : el('span', { className: 'badge badge-amber', text: '默认忽略（核查后可勾选纳入）' })
                ),
                el('div', {
                  className: 'row-meta',
                  text: (c.ignore_reason_zh || '命中系统默认忽略规则') + ' · ' + formatBytes(c.size_bytes || 0)
                })
              )
            )
          ));
        }
        const details = el('details', { className: 'subcard stack-sm' },
          el('summary', {
            text: '被自动忽略的配置文件（' + ignoredCfgs.length + ' 个，默认不导入）— 点击展开核对原因或按需勾选'
          }),
          ignoredList
        );
        body.appendChild(details);
      }

      // Mods selection list (server-only dimmed and unchecked by default)
      if (modsArr.length > 0) {
        const serverOnlyCount = modsArr.filter((m) => !!m.server_only).length;
        if (serverOnlyCount > 0) {
          body.appendChild(el('div', {
            className: 'callout warn-callout',
            text: '提示：检测到 ' + serverOnlyCount + ' 个在 Modrinth 标注为仅服务端（client_side=unsupported）的模组并已默认取消勾选。少数结构/内容模组可能仍被整合包其它客户端模组依赖；如玩家启动报缺模组，可在此勾选保留或稍后重新加入。'
          }));
        }
        const modBox = el('div', { className: 'list-table' });
        for (const m of modsArr) {
          const chk = el('input', {
            type: 'checkbox',
            checked: selectedMods.has(m.relative_path),
            onChange: (e) => {
              if (e.target.checked) selectedMods.add(m.relative_path);
              else selectedMods.delete(m.relative_path);
            }
          });
          modBox.appendChild(el('div', { className: 'list-row' + (m.server_only ? ' muted-row' : '') },
            el('label', { className: 'check-row row-main' },
              chk,
              el('div', null,
                el('div', { className: 'row-title' },
                  el('span', { text: m.display_name || m.filename }),
                  el('span', { className: 'badge badge-blue', text: loaderDisplayName(m.loader_type) }),
                  el('span', { className: 'badge badge-neutral mono', text: m.source_descriptor_path || '文件名降级' }),
                  m.server_only ? el('span', { className: 'badge badge-red', text: '仅服务端（已默认取消勾选）' }) : null,
                  m.modrinth ? el('span', { className: 'badge badge-green', text: 'Modrinth 命中' }) : el('span', { className: 'badge badge-neutral', text: '本地拷贝' })
                ),
                el('div', { className: 'row-meta mono', text: m.filename + ' · ' + formatBytes(m.size_bytes) })
              )
            )
          ));
        }
        body.appendChild(el('strong', { text: '模组导入清单（仅服务端模组已自动标灰并取消勾选）' }));
        body.appendChild(modBox);
      }
    }

    foot.appendChild(el('button', { type: 'button', className: 'btn', text: '关闭', onClick: () => modalHandle.close() }));
    if (previewReport) {
      const commitBtn = el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '确认导入已勾选项',
        onClick: async () => {
          try {
            commitBtn.disabled = true;
            commitBtn.textContent = '正在导入…';
            const res = await apiRequest('/api/workbench/scan/commit', {
              method: 'POST',
              json: {
                instance_dir: dirPath,
                selected_mod_paths: Array.from(selectedMods),
                selected_config_paths: Array.from(selectedConfigs),
                selected_resourcepacks: Array.from(selectedRps),
                selected_shaderpacks: Array.from(selectedSps),
                dense_dir_modes: denseModes,
                use_modrinth_lookup: useModrinth
              }
            });
            showToast('导入完成：' + res.mods_count + ' 个模组，' + res.configs_count + ' 个配置，' + res.extra_items_count + ' 个资源/光影', 'ok');
            closeModal();
            if (typeof onCommitted === 'function') await onCommitted();
          } catch (e) {
            showToast(e.message, 'err');
          } finally {
            commitBtn.disabled = false;
            commitBtn.textContent = '确认导入已勾选项';
          }
        }
      });
      foot.appendChild(commitBtn);
    }
  }

  modalHandle = openModal({
    title: '从本机游戏目录导入整合包',
    sizeClass: 'modal-lg',
    bodyNodes: []
  });
  renderBody();
}

export function openBothSideConfirmModal(modDisplayName, onConfirm) {
  let handle = null;
  const confirmBtn = el('button', {
    type: 'button',
    className: 'btn btn-danger',
    text: '我已知晓风险，强制移入可选',
    onClick: async () => {
      try {
        confirmBtn.disabled = true;
        await onConfirm();
        handle.close();
      } catch (err) {
        showToast(err.message || '操作失败', 'err');
      } finally {
        confirmBtn.disabled = false;
      }
    }
  });
  handle = openModal({
    title: '⚠️ 双端模组设为可选风险警告',
    sizeClass: 'modal-sm',
    bodyNodes: [
      el('div', {
        className: 'callout danger-callout',
        text: '模组「' + modDisplayName + '」被识别为双端（both）模组！将其移入可选后，该模组不会进入服务端索引，且未勾选该模组的玩家可能无法连接服务器。建议仅将纯客户端（client）模组设为可选。'
      })
    ],
    footerNodes: [
      el('button', { type: 'button', className: 'btn', text: '取消', onClick: () => handle.close() }),
      confirmBtn
    ]
  });
}

/**
 * Reusable Modrinth search + version picker + install modal (shared by Page 1 & Page 2).
 */
export function openModrinthSearchModal({ projectType, category, optionalGroupId, optional, mcVersion, loaderType, onInstalled }) {
  const isOptionalInstall = !!optional || !!optionalGroupId;
  const effectiveLoader = String(loaderType || 'neoforge').trim().toLowerCase();
  const effectiveModrinthLoader = (category === 'MOD' && effectiveLoader !== 'vanilla' && effectiveLoader !== 'unknown')
    ? effectiveLoader
    : null;
  let query = '';
  let hits = [];
  let loading = false;
  let modalHandle = null;

  const typeLabel = category === 'SHADERPACK' ? '光影包' : (category === 'RESOURCEPACK' ? '资源包' : '模组');

  function renderBody() {
    const { body } = modalHandle;
    clearEl(body);

    if (category === 'MOD' && (effectiveLoader === 'vanilla' || isLegacyLowModrinthMcVersion(mcVersion))) {
      body.appendChild(el('div', {
        className: 'callout warn-callout',
        text: effectiveLoader === 'vanilla'
          ? '当前工作区加载器为 Vanilla（原版），通常无需安装模组；如需添加自托管文件请优先使用「从本机游戏目录导入」或「上传本地模组 JAR」。'
          : '提示：MC ' + mcVersion + ' 属于经典早期版本，Modrinth 上部分老模组可能未收录；未命中的模组可直接走「从本机游戏目录导入」或「上传本地模组 JAR」直管链路，并在发版时自动享受通用分片压缩包加速。'
      }));
    }

    const searchInput = el('input', {
      type: 'search',
      value: query,
      placeholder: '输入英文或中文关键词搜索 Modrinth ' + typeLabel + '，例如 sodium / iris / complementary…',
      onInput: (e) => { query = e.target.value; },
      onKeydown: (e) => { if (e.key === 'Enter') doSearch(); }
    });
    const searchBtn = el('button', {
      type: 'button',
      className: 'btn btn-primary',
      disabled: loading,
      text: loading ? '搜索中…' : '搜索',
      onClick: doSearch
    });

    body.appendChild(el('div', { className: 'row' },
      el('div', { className: 'row-main' }, searchInput),
      searchBtn
    ));

    if (hits.length === 0) {
      body.appendChild(el('div', { className: 'empty-state' },
        el('strong', { text: '在 Modrinth 搜索' + typeLabel }),
        el('span', {
          text: '当前筛选条件：MC ' + (mcVersion || '1.21.1')
            + (effectiveModrinthLoader ? (' · ' + loaderDisplayName(effectiveModrinthLoader)) : '')
            + '，支持一键安装最新正式版或展开版本列表指定版本。'
        })
      ));
      return;
    }

    const list = el('div', { className: 'list-table' });
    for (const h of hits) {
      const versionPanel = el('div', { className: 'stack-sm hidden' });

      const installLatestBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-primary',
        text: '一键安装最新',
        onClick: async () => {
          const doInstall = async (forceBoth) => {
            await apiRequest('/api/workbench/modrinth/install', {
              method: 'POST',
              json: {
                project_id: h.project_id,
                category,
                optional: isOptionalInstall,
                optional_group_id: optionalGroupId || null,
                force_both_side: !!forceBoth
              }
            });
            showToast('已从 Modrinth 添加：' + h.title, 'ok');
            if (typeof onInstalled === 'function') await onInstalled();
          };
          try {
            installLatestBtn.disabled = true;
            await doInstall(false);
          } catch (e) {
            if (e.status === 409 && e.code === 'both_side_confirmation_required') {
              openBothSideConfirmModal(h.title, () => doInstall(true));
            } else {
              showToast(e.message, 'err');
            }
          } finally {
            installLatestBtn.disabled = false;
          }
        }
      });

      const pickVerBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-soft',
        text: '选择版本',
        onClick: async () => {
          if (!versionPanel.classList.contains('hidden')) {
            versionPanel.classList.add('hidden');
            return;
          }
          try {
            pickVerBtn.disabled = true;
            const qs = new URLSearchParams();
            if (mcVersion) qs.set('mc_version', mcVersion);
            if (effectiveModrinthLoader) qs.set('loader', effectiveModrinthLoader);
            qs.set('project_type', projectType);
            const vRes = await apiRequest(
              '/api/workbench/modrinth/projects/' + encodeURIComponent(h.project_id) + '/versions?' + qs.toString(),
              { method: 'GET' }
            );
            clearEl(versionPanel);
            const versions = (vRes.versions || []).slice(0, 8);
            if (versions.length === 0) {
              versionPanel.appendChild(el('div', { className: 'row-meta', text: '未找到适配当前 MC 版本的发布文件。' }));
            } else {
              for (const v of versions) {
                const vBtn = el('button', {
                  type: 'button',
                  className: 'btn btn-sm',
                  text: '安装此版本',
                  onClick: async () => {
                    const doVerInstall = async (forceBoth) => {
                      await apiRequest('/api/workbench/modrinth/install', {
                        method: 'POST',
                        json: {
                          project_id: h.project_id,
                          version_id: v.id,
                          category,
                          optional: isOptionalInstall,
                          optional_group_id: optionalGroupId || null,
                          force_both_side: !!forceBoth
                        }
                      });
                      showToast('已安装：' + h.title + ' (' + v.version_number + ')', 'ok');
                      if (typeof onInstalled === 'function') await onInstalled();
                    };
                    try {
                      vBtn.disabled = true;
                      await doVerInstall(false);
                    } catch (e) {
                      if (e.status === 409 && e.code === 'both_side_confirmation_required') {
                        openBothSideConfirmModal(h.title, () => doVerInstall(true));
                      } else {
                        showToast(e.message, 'err');
                      }
                    } finally {
                      vBtn.disabled = false;
                    }
                  }
                });
                versionPanel.appendChild(el('div', { className: 'subcard row-between' },
                  el('div', null,
                    el('strong', { text: v.version_number || v.name }),
                    el('span', { className: 'badge badge-neutral', text: v.version_type || 'release' }),
                    v.primary_file ? el('div', { className: 'row-meta mono', text: v.primary_file.filename + ' · ' + formatBytes(v.primary_file.size) }) : null
                  ),
                  vBtn
                ));
              }
            }
            versionPanel.classList.remove('hidden');
          } catch (e) {
            showToast(e.message, 'err');
          } finally {
            pickVerBtn.disabled = false;
          }
        }
      });

      list.appendChild(el('div', { className: 'list-row' },
        el('div', { className: 'row-main stack-sm' },
          el('div', { className: 'row-title' },
            el('span', { text: h.title }),
            el('span', { className: 'badge badge-neutral', text: 'by ' + (h.author || 'unknown') }),
            el('span', { className: 'badge badge-neutral', text: (h.downloads || 0).toLocaleString() + ' 次下载' })
          ),
          el('div', { className: 'row-meta', text: h.description || '' }),
          versionPanel
        ),
        el('div', { className: 'row-actions' }, pickVerBtn, installLatestBtn)
      ));
    }
    body.appendChild(list);
  }

  async function doSearch() {
    try {
      loading = true;
      renderBody();
      const qs = new URLSearchParams({
        q: query.trim(),
        project_type: projectType,
        limit: '15'
      });
      if (mcVersion) qs.set('mc_version', mcVersion);
      if (effectiveModrinthLoader) qs.set('loader', effectiveModrinthLoader);
      const res = await apiRequest('/api/workbench/modrinth/search?' + qs.toString(), { method: 'GET' });
      hits = res.hits || [];
    } catch (e) {
      showToast(e.message, 'err');
    } finally {
      loading = false;
      renderBody();
    }
  }

  modalHandle = openModal({
    title: '从 Modrinth 搜索添加' + typeLabel,
    sizeClass: 'modal-lg',
    bodyNodes: [],
    footerNodes: [el('button', { type: 'button', className: 'btn', text: '完成', onClick: () => modalHandle.close() })]
  });
  renderBody();
}
