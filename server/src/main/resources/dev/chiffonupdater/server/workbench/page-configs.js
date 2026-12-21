import {
  apiRequest,
  clearEl,
  el,
  formatBytes,
  openConfirmModal,
  showToast
} from './api.js';

const STRATEGY_LABELS = {
  EXCLUDE: '不同步',
  PRESERVE: '首次下发保留修改',
  OVERWRITE: '每次强制覆盖'
};

/**
 * Tab view for 「内容 → 配置文件」: config sync strategies only.
 */
export async function renderConfigsOnlyView(container, ctx) {
  const cfgRes = await apiRequest('/api/workbench/configs', { method: 'GET' });
  const configs = cfgRes.configs || [];
  const isPublished = Boolean(ctx && ctx.setup && ctx.setup.current_published_version);
  const profile = (ctx && typeof ctx.getUiProfile === 'function') ? ctx.getUiProfile() : null;
  const isAuthorRole = Boolean(profile && profile.role === 'author');
  let searchTerm = '';

  clearEl(container);

  const cfgListMount = el('div', { className: 'stack-sm' });
  const headerChildren = [
    el('div', { className: 'row-between' },
      el('p', {
        className: 'card-desc',
        text: '控制各类配置文件的同步方式，默认仅首次下发、保留玩家修改，不会覆盖个人按键与画质。'
      }),
      el('div', { className: 'search-box' },
        el('input', {
          type: 'search',
          placeholder: '搜索配置文件路径…',
          onInput: (e) => {
            searchTerm = e.target.value.trim().toLowerCase();
            renderConfigsList();
          }
        })
      )
    )
  ];

  if (isAuthorRole) {
    headerChildren.push(el('div', {
      className: 'callout info-callout',
      text: '整合包作者提示：建议保留默认排除的 options.txt 等玩家个人设置；整合包正式公开发布前，记得从稳定包中移除更新器。'
    }));
  }

  if (!isPublished) {
    headerChildren.push(el('div', { className: 'subcard skip-bar' },
      el('span', { className: 'muted-sm', text: '第一次试跑可以直接跳过这一步，采用默认配置策略即可。' }),
      el('button', {
        type: 'button',
        className: 'btn btn-sm btn-ghost',
        text: '跳过，去发布 →',
        onClick: () => ctx.navigateTo('publish')
      })
    ));
  }

  const cfgCard = el('div', { className: 'card stack-md' },
    headerChildren,
    cfgListMount
  );
  container.appendChild(cfgCard);

  function renderConfigsList() {
    clearEl(cfgListMount);
    const filtered = configs.filter((c) => !searchTerm || c.relative_path.toLowerCase().includes(searchTerm));
    if (filtered.length === 0) {
      cfgListMount.appendChild(el('div', { className: 'empty-state' },
        el('strong', { text: configs.length === 0 ? '还没有导入配置文件' : '未找到匹配的配置文件' }),
        el('span', {
          text: configs.length === 0
            ? '在「内容 → 模组」中从本机游戏目录导入后，配置文件会自动汇总到这里。'
            : '试试清空搜索关键词。'
        })
      ));
      return;
    }

    const table = el('div', { className: 'list-table' });
    for (const c of filtered) {
      const seg = el('div', { className: 'seg-group' });
      for (const strat of ['EXCLUDE', 'PRESERVE', 'OVERWRITE']) {
        const isAct = c.strategy === strat;
        const activeCls = strat === 'OVERWRITE' ? ' active-warn' : (strat === 'EXCLUDE' ? ' active-muted' : ' active');
        seg.appendChild(el('button', {
          type: 'button',
          className: 'seg-btn' + (isAct ? activeCls : ''),
          text: STRATEGY_LABELS[strat],
          onClick: async () => {
            if (strat === 'OVERWRITE' && c.rewrite_risk_warning) {
              const ok = await openConfirmModal({
                title: '易回写配置提醒',
                message: '文件「' + c.relative_path + '」属于 ' + c.rewrite_risk_warning.mod_family + '：'
                  + c.rewrite_risk_warning.reason_zh + ' 设为「每次强制覆盖」可能导致玩家反复下载，确认继续吗？',
                confirmText: '仍然强制覆盖'
              });
              if (!ok) return;
            }
            try {
              await apiRequest('/api/workbench/configs', {
                method: 'PUT',
                json: { strategies: { [c.relative_path]: strat } }
              });
              showToast('已更新策略：' + c.relative_path + ' → ' + STRATEGY_LABELS[strat], 'ok');
              if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('configs');
              ctx.emit('configsChanged', { path: c.relative_path });
              await renderConfigsOnlyView(container, ctx);
            } catch (e) {
              showToast(e.message, 'err');
            }
          }
        }));
      }

      const badges = [];
      if (c.delivery_channel === 'mrpack_override') {
        badges.push(el('span', { className: 'badge badge-amber', text: '仅随引导包首次安装下发' }));
      }
      if (c.manually_unignored) {
        badges.push(el('span', { className: 'badge badge-blue', text: '已手动取消忽略' }));
      }
      if (c.rewrite_risk_warning) {
        badges.push(el('span', {
          className: 'badge badge-amber',
          text: '易被游戏改写（' + c.rewrite_risk_warning.mod_family + '）'
        }));
      }

      const restoreBtn = c.manually_unignored
        ? el('button', {
            type: 'button',
            className: 'btn btn-sm',
            text: '恢复自动忽略',
            onClick: async () => {
              try {
                await apiRequest('/api/workbench/ignores/restore', {
                  method: 'POST',
                  json: { path: c.relative_path }
                });
                showToast('已恢复自动忽略：' + c.relative_path, 'ok');
                if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('configs');
                await renderConfigsOnlyView(container, ctx);
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          })
        : null;

      table.appendChild(el('div', { className: 'list-row' },
        el('div', { className: 'row-main' },
          el('div', { className: 'row-title' },
            el('span', { className: 'mono', text: c.relative_path }),
            badges
          ),
          el('div', {
            className: 'row-meta',
            text: (c.size_bytes ? formatBytes(c.size_bytes) + ' · ' : '')
              + (c.rewrite_risk_warning ? c.rewrite_risk_warning.reason_zh : '标准整合包配置')
          })
        ),
        el('div', { className: 'row-actions' }, seg, restoreBtn)
      ));
    }
    cfgListMount.appendChild(table);
  }

  renderConfigsList();
}

/**
 * Tab view for 「设置 → 同步与打包」: dense directories, sharded bundles, and ignore rules.
 */
export async function renderPackagingAndIgnoresView(container, ctx) {
  const [cfgRes, ignRes] = await Promise.all([
    apiRequest('/api/workbench/configs', { method: 'GET' }),
    apiRequest('/api/workbench/ignores', { method: 'GET' })
  ]);

  const denseDirs = cfgRes.dense_directories || [];
  const bundlesCfg = Object.assign({ enabled: true, target_shard_mb: 12 }, cfgRes.bundles || {});
  const systemRules = ignRes.system_rules || [];
  const customPatterns = ignRes.custom_patterns || [];
  const hardSecurityRules = systemRules.filter((r) => !!r.hard_security_block);
  const editableSystemRules = systemRules.filter((r) => !r.hard_security_block);
  const profile = (ctx && typeof ctx.getUiProfile === 'function') ? ctx.getUiProfile() : null;
  const deepExpanded = Boolean(profile && profile.modules && profile.modules.deepConfig);

  clearEl(container);

  // 1. Dense directories card (e.g. tacz/)
  const denseBody = el('div', { className: 'details-body stack-md' },
    el('p', {
      className: 'card-desc',
      text: '包含大量零散小文件的目录开启打包后，发版时会自动合并为压缩包并在玩家端自动解压，显著加快首次下载速度。'
    })
  );

  if (denseDirs.length === 0) {
    denseBody.appendChild(el('div', {
      className: 'empty-state',
      text: '当前尚未导入包含大量小文件的特殊目录（如 tacz/）。从本机游戏目录导入时会自动识别并显示在这里。'
    }));
  } else {
    const dTable = el('div', { className: 'list-table' });
    for (const d of denseDirs) {
      const toggleBtn = el('button', {
        type: 'button',
        className: d.pack_as_archive ? 'btn btn-sm btn-success' : 'btn btn-sm',
        text: d.pack_as_archive ? '已开启自动打包（点击关闭）' : '已关闭（点击开启自动打包）',
        onClick: async () => {
          try {
            await apiRequest('/api/workbench/configs', {
              method: 'PUT',
              json: { dense_directories: { [d.dir_name]: !d.pack_as_archive } }
            });
            showToast('已更新目录打包设置：' + d.dir_name + '/', 'ok');
            if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('packaging');
            await renderPackagingAndIgnoresView(container, ctx);
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      });
      dTable.appendChild(el('div', { className: 'list-row' },
        el('div', { className: 'row-main' },
          el('div', { className: 'row-title' },
            el('span', { className: 'mono', text: d.dir_name + '/' }),
            el('span', { className: 'badge badge-blue', text: d.file_count + ' 个文件 · ' + formatBytes(d.total_bytes) })
          ),
          el('div', { className: 'row-meta mono', text: '打包路径：' + d.archive_rel_path + ' → 解压到 ' + d.extract_dir + '/' })
        ),
        toggleBtn
      ));
    }
    denseBody.appendChild(dTable);
  }
  container.appendChild(el('details', { className: 'card details-card', open: deepExpanded },
    el('summary', { text: '大目录自动打包（如 tacz/、kubejs/）' }),
    denseBody
  ));

  // 2. Small file auto-bundling acceleration
  let bundleEnabled = !!bundlesCfg.enabled;
  let bundleTargetMb = Number(bundlesCfg.target_shard_mb) || 12;

  const bundleEnableChk = el('input', {
    type: 'checkbox',
    checked: bundleEnabled,
    onChange: (e) => {
      bundleEnabled = e.target.checked;
      bundleSizeInput.disabled = !bundleEnabled;
    }
  });
  const bundleSizeInput = el('input', {
    type: 'number',
    min: '4',
    max: '32',
    value: String(bundleTargetMb),
    disabled: !bundleEnabled,
    onInput: (e) => {
      const n = Number.parseInt(e.target.value, 10);
      if (Number.isFinite(n)) bundleTargetMb = n;
    }
  });
  const saveBundleBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary btn-sm',
    text: '保存打包设置',
    onClick: async () => {
      if (!Number.isFinite(bundleTargetMb) || bundleTargetMb < 4 || bundleTargetMb > 32) {
        showToast('单包体积上限需在 4 ~ 32 MiB 之间', 'err');
        return;
      }
      try {
        saveBundleBtn.disabled = true;
        await apiRequest('/api/workbench/configs', {
          method: 'PUT',
          json: {
            bundles: {
              enabled: bundleEnabled,
              target_shard_mb: bundleTargetMb
            }
          }
        });
        showToast(
          bundleEnabled
            ? ('已启用小文件自动打包加速（上限 ' + bundleTargetMb + ' MiB）')
            : '已关闭小文件自动打包加速',
          'ok'
        );
        if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('packaging');
        await renderPackagingAndIgnoresView(container, ctx);
      } catch (e) {
        showToast(e.message, 'err');
      } finally {
        saveBundleBtn.disabled = false;
      }
    }
  });

  container.appendChild(el('details', { className: 'card details-card', open: deepExpanded },
    el('summary', null,
      el('span', { text: '小文件自动打包加速' }),
      el('span', {
        className: bundleEnabled ? 'badge badge-green' : 'badge badge-neutral',
        text: bundleEnabled ? ('已开启 · ' + bundleTargetMb + ' MiB/片') : '已关闭'
      })
    ),
    el('div', { className: 'details-body stack-md' },
      el('p', {
        className: 'card-desc',
        text: '将本地零散的模组与配置文件自动打包成若干压缩分片，减少穿透或弱网下的连接次数。'
      }),
      el('div', { className: 'split-2' },
        el('label', { className: 'check-row' },
          bundleEnableChk,
          el('span', { text: '发版时自动合并零散小文件（推荐开启）' })
        ),
        el('div', { className: 'field' },
          el('label', { text: '单个压缩片大小上限（4 ~ 32 MiB，默认 12）' }),
          bundleSizeInput
        )
      ),
      el('details', { className: 'subcard details-card' },
        el('summary', { text: '了解更多：自动打包的隔离与回退说明' }),
        el('div', {
          className: 'details-body muted-sm',
          text: '不同可选包条目不会混打在同一个压缩片中，存档与敏感文件也不会被打包；玩家若只缺少极少数小文件会自动直接下载，压缩片损坏时也会自动回退为单文件拉取。'
        })
      ),
      el('div', { className: 'row' }, saveBundleBtn)
    )
  ));

  // 3. System Auto-Ignore List & Custom Ignore Rules
  const ignoreBody = el('div', { className: 'details-body stack-md' },
    el('p', {
      className: 'card-desc',
      text: '系统默认跳过日志、截图、玩家个人配置与服务端敏感文件；下方常规规则可按需取消忽略并纳入同步。'
    })
  );

  // Collapse the 6 non-editable hard security red-line paths into a single expandable row
  if (hardSecurityRules.length > 0) {
    const hardTable = el('div', { className: 'list-table details-body' });
    for (const r of hardSecurityRules) {
      hardTable.appendChild(el('div', { className: 'list-row muted-row' },
        el('div', { className: 'row-main' },
          el('div', { className: 'row-title mono', text: r.pattern }),
          el('div', { className: 'row-meta', text: r.reason_zh || r.reason_en || '' })
        ),
        el('span', { className: 'badge badge-red', text: '系统保护，不可同步' })
      ));
    }
    ignoreBody.appendChild(el('details', { className: 'subcard details-card' },
      el('summary', { text: '已自动保护 ' + hardSecurityRules.length + ' 项系统敏感路径（点击查看）' }),
      hardTable
    ));
  }

  const sysTable = el('div', { className: 'list-table' });
  for (const r of editableSystemRules) {
    let actionEl;
    if (r.unignored) {
      actionEl = el('div', { className: 'row' },
        el('span', { className: 'badge badge-blue', text: '已取消忽略' }),
        el('button', {
          type: 'button',
          className: 'btn btn-sm',
          text: '恢复自动忽略',
          onClick: async () => {
            try {
              await apiRequest('/api/workbench/ignores/restore', {
                method: 'POST',
                json: { path: r.pattern }
              });
              showToast('已恢复自动忽略：' + r.pattern, 'ok');
              if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('packaging');
              await renderPackagingAndIgnoresView(container, ctx);
            } catch (e) {
              showToast(e.message, 'err');
            }
          }
        })
      );
    } else {
      actionEl = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-soft',
        text: '取消忽略并加入同步',
        onClick: async () => {
          const ok = await openConfirmModal({
            title: '确认取消自动忽略',
            message: '系统默认忽略「' + r.pattern + '」的原因：' + r.reason_zh
              + ' 取消忽略后将默认以「首次下发保留修改」加入配置文件列表，且随时可恢复。确认继续？',
            confirmText: '确认取消忽略'
          });
          if (!ok) return;
          try {
            await apiRequest('/api/workbench/ignores/unignore', {
              method: 'POST',
              json: { path: r.pattern }
            });
            showToast('已取消忽略并加入配置文件列表：' + r.pattern, 'ok');
            if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('packaging');
            await renderPackagingAndIgnoresView(container, ctx);
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      });
    }

    sysTable.appendChild(el('div', { className: 'list-row' },
      el('div', { className: 'row-main' },
        el('div', { className: 'row-title mono', text: r.pattern }),
        el('div', { className: 'row-meta', text: r.reason_zh || r.reason_en || '' })
      ),
      actionEl
    ));
  }
  ignoreBody.appendChild(sysTable);

  // Custom ignore patterns
  const customInput = el('input', {
    type: 'text',
    placeholder: '添加自定义忽略规则（支持通配符，如 config/local-*.toml 或 debug/**）'
  });
  const addCustomBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: '添加规则',
    onClick: async () => {
      const pat = customInput.value.trim();
      if (!pat) {
        showToast('请输入要忽略的路径规则', 'warn');
        return;
      }
      try {
        addCustomBtn.disabled = true;
        await apiRequest('/api/workbench/ignores/custom', {
          method: 'POST',
          json: { pattern: pat }
        });
        showToast('已添加自定义忽略规则：' + pat, 'ok');
        if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('packaging');
        await renderPackagingAndIgnoresView(container, ctx);
      } catch (e) {
        showToast(e.message, 'err');
      } finally {
        addCustomBtn.disabled = false;
      }
    }
  });

  const customList = el('div', { className: 'row' });
  if (customPatterns.length === 0) {
    customList.appendChild(el('span', { className: 'row-meta', text: '暂无自定义忽略规则' }));
  } else {
    for (const pat of customPatterns) {
      customList.appendChild(el('span', { className: 'badge badge-neutral mono' },
        el('span', { text: pat }),
        el('button', {
          type: 'button',
          className: 'btn btn-ghost btn-sm',
          text: '×',
          onClick: async () => {
            try {
              await apiRequest('/api/workbench/ignores/custom?pattern=' + encodeURIComponent(pat), {
                method: 'DELETE'
              });
              showToast('已删除自定义忽略规则：' + pat, 'ok');
              if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('packaging');
              await renderPackagingAndIgnoresView(container, ctx);
            } catch (e) {
              showToast(e.message, 'err');
            }
          }
        })
      ));
    }
  }

  ignoreBody.appendChild(el('div', { className: 'subcard stack-sm' },
    el('strong', { text: '自定义排除规则' }),
    el('div', { className: 'row' },
      el('div', { className: 'row-main' }, customInput),
      addCustomBtn
    ),
    customList
  ));

  container.appendChild(el('details', { className: 'card details-card', open: deepExpanded },
    el('summary', { text: '自动忽略清单与自定义排除规则' }),
    ignoreBody
  ));
}

/**
 * Legacy combined entrypoint kept for compatibility.
 */
export async function renderConfigsPage(container, ctx) {
  await renderConfigsOnlyView(container, ctx);
}
