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

export async function renderConfigsPage(container, ctx) {
  const [cfgRes, ignRes] = await Promise.all([
    apiRequest('/api/workbench/configs', { method: 'GET' }),
    apiRequest('/api/workbench/ignores', { method: 'GET' })
  ]);

  const configs = cfgRes.configs || [];
  const denseDirs = cfgRes.dense_directories || [];
  const bundlesCfg = Object.assign({ enabled: true, target_shard_mb: 12 }, cfgRes.bundles || {});
  const systemRules = ignRes.system_rules || [];
  const customPatterns = ignRes.custom_patterns || [];

  let searchTerm = '';

  clearEl(container);

  // 1. Config files tri-state summary card
  const cfgListMount = el('div', { className: 'stack-sm' });
  const cfgCard = el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '配置文件同步策略总览' }),
        el('p', {
          className: 'card-desc',
          text: '与「整合包内容」中单个模组的配置抽屉双向实时同步。默认采用「首次下发保留修改」，避免覆盖玩家个性化设置。'
        })
      ),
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
    ),
    cfgListMount
  );
  container.appendChild(cfgCard);

  function renderConfigsList() {
    clearEl(cfgListMount);
    const filtered = configs.filter((c) => !searchTerm || c.relative_path.toLowerCase().includes(searchTerm));
    if (filtered.length === 0) {
      cfgListMount.appendChild(el('div', { className: 'empty-state' },
        el('strong', { text: configs.length === 0 ? '尚未导入配置文件' : '未找到匹配的配置文件' }),
        el('span', { text: '从本机游戏目录导入整合包后，所有 /config/* 文件将自动汇总于此。' })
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
                title: '易回写配置风险提示',
                message: '文件「' + c.relative_path + '」属于 ' + c.rewrite_risk_warning.mod_family + '：'
                  + c.rewrite_risk_warning.reason_zh + ' 确认仍要设为「每次强制覆盖」吗？',
                confirmText: '仍然强制覆盖'
              });
              if (!ok) return;
            }
            try {
              await apiRequest('/api/workbench/configs', {
                method: 'PUT',
                json: { strategies: { [c.relative_path]: strat } }
              });
              showToast('已更新策略：' + c.relative_path + ' -> ' + STRATEGY_LABELS[strat], 'ok');
              ctx.emit('configsChanged', { path: c.relative_path });
              await renderConfigsPage(container, ctx);
            } catch (e) {
              showToast(e.message, 'err');
            }
          }
        }));
      }

      const badges = [];
      if (c.delivery_channel === 'mrpack_override') {
        badges.push(el('span', { className: 'badge badge-amber', text: '仅随引导包首装下发 (mrpack_override)' }));
      }
      if (c.manually_unignored) {
        badges.push(el('span', { className: 'badge badge-blue', text: '已手动取消忽略' }));
      }
      if (c.rewrite_risk_warning) {
        badges.push(el('span', {
          className: 'badge badge-amber',
          text: '⚠️ 易被游戏回写 (' + c.rewrite_risk_warning.mod_family + ')'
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
                await renderConfigsPage(container, ctx);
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

  // 2. Dense directories card (e.g. tacz/)
  const denseCard = el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '密集小文件目录自动打包（如 tacz/、kubejs/）' }),
        el('p', {
          className: 'card-desc',
          text: '包含数百个散碎小文件的目录开启打包后，发版时会自动打包成单个 .zip 并在玩家端校验后自动解压，大幅缩短首次安装耗时。'
        })
      )
    )
  );

  if (denseDirs.length === 0) {
    denseCard.appendChild(el('div', {
      className: 'empty-state',
      text: '当前尚未导入包含密集小文件的特殊目录（如 tacz/）。从本机游戏目录导入时会自动识别并展示于此。'
    }));
  } else {
    const dTable = el('div', { className: 'list-table' });
    for (const d of denseDirs) {
      const toggleBtn = el('button', {
        type: 'button',
        className: d.pack_as_archive ? 'btn btn-sm btn-success' : 'btn btn-sm',
        text: d.pack_as_archive ? '已开启单包压缩同步（点击关闭）' : '已关闭（点击开启自动打包）',
        onClick: async () => {
          try {
            await apiRequest('/api/workbench/configs', {
              method: 'PUT',
              json: { dense_directories: { [d.dir_name]: !d.pack_as_archive } }
            });
            showToast('已更新密集目录打包策略：' + d.dir_name + '/', 'ok');
            await renderConfigsPage(container, ctx);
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
          el('div', { className: 'row-meta mono', text: '归档目标：' + d.archive_rel_path + ' -> 解压到 ' + d.extract_dir + '/' })
        ),
        toggleBtn
      ));
    }
    denseCard.appendChild(dTable);
  }
  container.appendChild(denseCard);

  // 2b. Generic Sharded Bundles card (v0.3.0)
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
    text: '保存分片压缩包设置',
    onClick: async () => {
      if (!Number.isFinite(bundleTargetMb) || bundleTargetMb < 4 || bundleTargetMb > 32) {
        showToast('目标分片大小必须在 4 ~ 32 MiB 之间', 'err');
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
            ? ('已启用通用分片压缩包（目标上限 ' + bundleTargetMb + ' MiB）')
            : '已关闭通用分片压缩包（发版将仅按单文件同步）',
          'ok'
        );
        await renderConfigsPage(container, ctx);
      } catch (e) {
        showToast(e.message, 'err');
      } finally {
        saveBundleBtn.disabled = false;
      }
    }
  });

  container.appendChild(el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '通用分片压缩包（小文件聚合加速）' }),
        el('p', {
          className: 'card-desc',
          text: '将同作用域的本地散碎小文件（如未命中 Modrinth 的 1.7.10/1.20.1 老模组与配置）确定性切分打包为内容寻址 bundles/bundle-*.zip，大幅降低 SakuraFRP / 弱网下的 HTTP 建连开销。'
        })
      ),
      el('span', {
        className: bundleEnabled ? 'badge badge-green' : 'badge badge-neutral',
        text: bundleEnabled ? ('已启用 · 目标 ' + bundleTargetMb + ' MiB/片') : '已关闭'
      })
    ),
    el('div', {
      className: 'callout info-callout',
      text: '安全隔离保障：不同可选条目绝不混打入同一分片；saves/ 存档与敏感文件永不进入分片；客户端与服务端分片严格分离；玩家端若仅缺 1 个小文件自动直下避免浪费流量，且分片损坏自动回退单文件拉取。'
    }),
    el('div', { className: 'split-2' },
      el('label', { className: 'check-row' },
        bundleEnableChk,
        el('span', { text: '发版时自动生成通用分片压缩包（推荐开启）' })
      ),
      el('div', { className: 'field' },
        el('label', { text: '单分片目标体积上限（4 ~ 32 MiB，默认 12 MiB）' }),
        bundleSizeInput
      )
    ),
    el('div', { className: 'row' }, saveBundleBtn)
  ));

  // 3. System Auto-Ignore List & Custom Ignore Rules
  const ignoreCard = el('div', { className: 'card stack-md' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '系统自动忽略清单与自定义排除规则' }),
        el('p', {
          className: 'card-desc',
          text: '为防止误发私钥、覆盖玩家存档或触发游戏循环更新，系统默认忽略以下路径。非安全红线项可按需手动「取消忽略并加入同步」。'
        })
      )
    )
  );

  const sysTable = el('div', { className: 'list-table' });
  for (const r of systemRules) {
    let actionEl;
    if (r.hard_security_block) {
      actionEl = el('span', { className: 'badge badge-red', text: '🔒 安全红线，不可同步' });
    } else if (r.unignored) {
      actionEl = el('div', { className: 'row' },
        el('span', { className: 'badge badge-blue', text: '已手动取消忽略' }),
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
              await renderConfigsPage(container, ctx);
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
            title: '确认取消系统自动忽略',
            message: '系统默认忽略「' + r.pattern + '」的原因：' + r.reason_zh
              + ' 取消忽略后将默认以「首次下发保留修改」加入上方配置列表，且随时可一键恢复。确认继续？',
            confirmText: '确认取消忽略'
          });
          if (!ok) return;
          try {
            await apiRequest('/api/workbench/ignores/unignore', {
              method: 'POST',
              json: { path: r.pattern }
            });
            showToast('已取消忽略并以「首次下发保留修改」加入配置表：' + r.pattern, 'ok');
            await renderConfigsPage(container, ctx);
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      });
    }

    sysTable.appendChild(el('div', { className: 'list-row' + (r.hard_security_block ? ' muted-row' : '') },
      el('div', { className: 'row-main' },
        el('div', { className: 'row-title mono', text: r.pattern }),
        el('div', { className: 'row-meta', text: r.reason_zh || r.reason_en || '' })
      ),
      actionEl
    ));
  }
  ignoreCard.appendChild(sysTable);

  // Custom ignore patterns
  const customInput = el('input', {
    type: 'text',
    placeholder: '添加自定义忽略规则（支持 Glob 通配符，如 config/local-*.toml 或 debug/**）'
  });
  const addCustomBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: '添加忽略规则',
    onClick: async () => {
      const pat = customInput.value.trim();
      if (!pat) {
        showToast('请输入要忽略的路径模式', 'warn');
        return;
      }
      try {
        addCustomBtn.disabled = true;
        await apiRequest('/api/workbench/ignores/custom', {
          method: 'POST',
          json: { pattern: pat }
        });
        showToast('已添加自定义忽略规则：' + pat, 'ok');
        await renderConfigsPage(container, ctx);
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
              await renderConfigsPage(container, ctx);
            } catch (e) {
              showToast(e.message, 'err');
            }
          }
        })
      ));
    }
  }

  ignoreCard.appendChild(el('div', { className: 'subcard stack-sm' },
    el('strong', { text: '自定义忽略规则' }),
    el('div', { className: 'row' },
      el('div', { className: 'row-main' }, customInput),
      addCustomBtn
    ),
    customList
  ));

  container.appendChild(ignoreCard);
}
