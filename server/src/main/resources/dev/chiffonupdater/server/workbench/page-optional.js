import {
  apiRequest,
  clearEl,
  el,
  formatBytes,
  openModal,
  showToast,
  uploadBinary
} from './api.js';
import { openBothSideConfirmModal, openModrinthSearchModal } from './page-content.js';

const FOLDER_META = {
  SHADERPACK: {
    title: '光影包',
    dir: 'shaderpacks/',
    addLabel: '+ 添加光影包',
    accept: '.zip',
    supportsModrinth: true,
    modrinthType: 'shader',
    desc: '玩家可按显卡性能逐项勾选下载，切换后热重载资源生效。'
  },
  RESOURCEPACK: {
    title: '资源包',
    dir: 'resourcepacks/',
    addLabel: '+ 添加资源包',
    accept: '.zip',
    supportsModrinth: true,
    modrinthType: 'resourcepack',
    desc: '材质、汉化与音效包，支持逐项独立勾选与热重载生效。'
  },
  MOD: {
    title: '模组',
    dir: 'mods/',
    addLabel: '+ 添加可选模组',
    accept: '.jar',
    supportsModrinth: true,
    modrinthType: 'mod',
    desc: '建议仅添加纯客户端模组；可选模组不会进入服务端索引。'
  },
  SAVES: {
    title: '存档',
    dir: 'saves/',
    addLabel: '+ 添加存档包',
    accept: '.zip',
    supportsModrinth: false,
    modrinthType: null,
    desc: '玩家可按需下载的单人世界存档包，不会影响服务器运行存档。'
  }
};

const APPLY_MODE_LABELS = {
  restart: '需重启游戏',
  reload_resources: '热重载生效',
  immediate: '立即生效'
};

export async function renderOptionalPage(container, ctx) {
  const collapsedState = {
    SHADERPACK: false,
    RESOURCEPACK: false,
    MOD: false,
    SAVES: false
  };

  async function reload() {
    const [optRes, modsRes] = await Promise.all([
      apiRequest('/api/workbench/optional-content', { method: 'GET' }),
      apiRequest('/api/workbench/mods', { method: 'GET' })
    ]);

    const categories = optRes.categories || [];
    const allMods = modsRes.mods || [];
    const requiredMods = allMods.filter((m) => !m.optional && !m.optional_group_id && m.side !== 'server');
    const limits = optRes.limits || {};
    const isPublished = Boolean(ctx && ctx.setup && ctx.setup.current_published_version);

    if (ctx && typeof ctx.updateChangeSummaryFromData === 'function') {
      ctx.updateChangeSummaryFromData(allMods, optRes.items || []);
    }

    clearEl(container);

    // Concise plain-language positioning (no duplicate title) + first-run skip出口
    const introChildren = [
      el('p', {
        className: 'card-desc',
        text: '让玩家按需自选下载光影、资源包、客户端模组或单人存档，不会覆盖玩家的个人按键与画质设置。'
      })
    ];
    if (!isPublished) {
      introChildren.push(el('div', { className: 'subcard skip-bar' },
        el('span', { className: 'muted-sm', text: '第一次试跑可以直接跳过这一步，后续随时可以补充可选包。' }),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-ghost',
          text: '跳过，去发布 →',
          onClick: () => ctx.navigateTo('publish')
        })
      ));
    }
    container.appendChild(el('div', { className: 'card stack-sm' }, introChildren));

    // Render 4 fixed collapsible folders
    for (const catData of categories) {
      const catId = catData.id;
      const meta = FOLDER_META[catId] || {
        title: (catData.name && catData.name.zh_cn) || catId,
        dir: (catData.target_dir || '') + '/',
        addLabel: '+ 添加内容',
        accept: '.zip',
        supportsModrinth: false,
        modrinthType: null,
        desc: ''
      };
      const items = catData.items || [];
      const isCollapsed = !!collapsedState[catId];
      const totalSizeText = catData.total_bytes >= 0 ? formatBytes(catData.total_bytes) : '含未知大小项';

      const folderCard = el('div', { className: 'card opt-folder' });

      const chevronBtn = el('button', {
        type: 'button',
        className: 'opt-folder-toggle',
        onClick: () => {
          collapsedState[catId] = !collapsedState[catId];
          renderFolderBody();
        }
      },
        el('span', { className: 'opt-folder-chevron', text: isCollapsed ? '▸' : '▾' }),
        el('strong', { className: 'opt-folder-title', text: meta.title }),
        el('span', { className: 'badge badge-neutral mono', text: meta.dir }),
        el('span', { className: 'badge badge-blue', text: items.length + ' 项 · ' + totalSizeText })
      );

      const selectAllBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-ghost',
        text: '全选默认',
        disabled: items.length === 0,
        onClick: async () => {
          try {
            await apiRequest('/api/workbench/optional-content/categories/' + encodeURIComponent(catId), {
              method: 'PUT',
              json: { default_enabled: true }
            });
            showToast('已将「' + meta.title + '」全部条目设为默认勾选', 'ok');
            if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('optional_meta');
            await reload();
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      });

      const deselectAllBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-ghost',
        text: '全不选',
        disabled: items.length === 0,
        onClick: async () => {
          try {
            await apiRequest('/api/workbench/optional-content/categories/' + encodeURIComponent(catId), {
              method: 'PUT',
              json: { default_enabled: false }
            });
            showToast('已将「' + meta.title + '」全部条目设为默认不选', 'ok');
            if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('optional_meta');
            await reload();
          } catch (e) {
            showToast(e.message, 'err');
          }
        }
      });

      const addBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm btn-primary',
        text: meta.addLabel,
        onClick: () => openAddItemModal({
          category: catId,
          meta,
          requiredMods,
          limits,
          ctx,
          onChanged: async () => {
            if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('optional');
            await reload();
          }
        })
      });

      const head = el('div', { className: 'opt-folder-head' },
        chevronBtn,
        el('div', { className: 'row' }, selectAllBtn, deselectAllBtn, addBtn)
      );
      folderCard.appendChild(head);

      const bodyWrap = el('div', { className: 'opt-folder-body stack-sm' });
      folderCard.appendChild(bodyWrap);

      function renderFolderBody() {
        const collapsedNow = !!collapsedState[catId];
        const chev = chevronBtn.querySelector('.opt-folder-chevron');
        if (chev) chev.textContent = collapsedNow ? '▸' : '▾';
        bodyWrap.classList.toggle('hidden', collapsedNow);
        if (collapsedNow) return;

        clearEl(bodyWrap);
        if (meta.desc) {
          bodyWrap.appendChild(el('p', { className: 'card-desc', text: meta.desc }));
        }

        if (catId === 'SAVES') {
          bodyWrap.appendChild(el('div', {
            className: 'callout warn-callout',
            text: '⚠️ 隐私与授权提醒：存档包可能包含建筑作品、玩家背包/UUID/坐标等数据，请服主在添加与发布前自行确认内容授权。此处仅面向玩家提供客户端单人世界下载，绝不会同步或覆写专用服务器运行存档。'
          }));
        }

        if (items.length === 0) {
          bodyWrap.appendChild(el('div', {
            className: 'empty-state',
            text: '「' + meta.title + '」文件夹暂无条目，点击右上角「' + meta.addLabel + '」直接添加。'
          }));
          return;
        }

        const list = el('div', { className: 'list-table' });
        for (const item of items) {
          const defaultChk = el('input', {
            type: 'checkbox',
            checked: !!item.default_enabled,
            title: '玩家首次更新时是否默认勾选',
            onChange: async (e) => {
              const nextVal = e.target.checked;
              try {
                await apiRequest('/api/workbench/optional-content/items/' + encodeURIComponent(item.id), {
                  method: 'PUT',
                  json: { default_enabled: nextVal }
                });
                showToast('已更新默认勾选：' + item.name, 'ok');
                if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('optional_meta');
                await reload();
              } catch (err) {
                e.target.checked = !nextVal;
                showToast(err.message, 'err');
              }
            }
          });

          const pubBadge = item.published_state === 'published'
            ? el('span', { className: 'badge badge-green', text: '已发布' })
            : el('span', { className: 'badge badge-amber', text: '待发布' });

          const modeBadge = el('span', {
            className: 'badge badge-blue',
            text: APPLY_MODE_LABELS[item.apply_mode] || item.apply_mode || '需重启'
          });

          const sideWarnBadge = (catId === 'MOD' && item.side === 'both')
            ? el('span', { className: 'badge badge-red', text: '双端模组 · 注意进服依赖' })
            : null;

          const editBtn = el('button', {
            type: 'button',
            className: 'btn btn-sm btn-soft',
            text: '编辑',
            onClick: () => openEditItemModal(item, async () => {
              if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('optional_meta');
              await reload();
            })
          });

          const moveBackBtn = catId === 'MOD'
            ? el('button', {
                type: 'button',
                className: 'btn btn-sm',
                text: '移回必装',
                onClick: async () => {
                  try {
                    await apiRequest(
                      '/api/workbench/optional-content/items/' + encodeURIComponent(item.id) + '?move_to_required=true',
                      { method: 'DELETE' }
                    );
                    showToast('已移回必装模组：' + item.name, 'ok');
                    if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('mods');
                    await reload();
                  } catch (e) {
                    showToast(e.message, 'err');
                  }
                }
              })
            : null;

          const delBtn = el('button', {
            type: 'button',
            className: 'btn btn-sm btn-danger-soft',
            text: '删除',
            onClick: async () => {
              try {
                await apiRequest(
                  '/api/workbench/optional-content/items/' + encodeURIComponent(item.id),
                  { method: 'DELETE' }
                );
                showToast('已删除单项条目：' + item.name, 'ok');
                if (ctx && typeof ctx.markSessionDirty === 'function') ctx.markSessionDirty('optional_meta');
                await reload();
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          });

          const primaryLocation = item.world_folder_name
            ? ('世界目录 saves/' + item.world_folder_name)
            : (item.target_rel_path || item.filename || '');
          const metaParts = [];
          if (primaryLocation) metaParts.push(primaryLocation);
          metaParts.push(item.size_bytes >= 0 ? formatBytes(item.size_bytes) : '大小未知');
          const metaText = metaParts.join(' · ');

          list.appendChild(el('div', { className: 'list-row' },
            el('div', { className: 'row-main' },
              el('div', { className: 'row-title' },
                el('label', { className: 'check-row opt-item-check' },
                  defaultChk,
                  el('span', { text: item.name || item.filename })
                ),
                pubBadge,
                modeBadge,
                sideWarnBadge,
                item.source_type === 'MODRINTH'
                  ? el('span', { className: 'badge badge-neutral', text: 'Modrinth' })
                  : el('span', { className: 'badge badge-neutral', text: '本地文件' })
              ),
              el('div', { className: 'row-meta mono', text: metaText })
            ),
            el('div', { className: 'row-actions' }, editBtn, moveBackBtn, delBtn)
          ));
        }
        bodyWrap.appendChild(list);
      }

      renderFolderBody();
      container.appendChild(folderCard);
    }
  }

  await reload();
}

function openEditItemModal(item, onSaved) {
  let name = item.name || item.filename || '';
  let defaultEnabled = !!item.default_enabled;
  let applyMode = item.apply_mode || 'restart';
  let worldFolderName = item.world_folder_name || '';
  let requiresText = (item.requires || []).join(', ');
  let conflictsText = (item.conflicts || []).join(', ');
  let handle = null;

  const parseCsv = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);

  const saveBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: '保存修改',
    onClick: async () => {
      try {
        saveBtn.disabled = true;
        const payload = {
          name: name.trim(),
          default_enabled: defaultEnabled,
          apply_mode: applyMode,
          requires: parseCsv(requiresText),
          conflicts: parseCsv(conflictsText)
        };
        if (item.category === 'SAVES' && worldFolderName.trim()) {
          payload.world_folder_name = worldFolderName.trim();
        }
        await apiRequest('/api/workbench/optional-content/items/' + encodeURIComponent(item.id), {
          method: 'PUT',
          json: payload
        });
        showToast('已更新条目：' + name, 'ok');
        handle.close();
        if (typeof onSaved === 'function') await onSaved();
      } catch (e) {
        showToast(e.message, 'err');
      } finally {
        saveBtn.disabled = false;
      }
    }
  });

  const bodyNodes = [
    el('div', { className: 'field' },
      el('label', { text: '条目显示名称' }),
      el('input', { type: 'text', value: name, onInput: (e) => { name = e.target.value; } })
    ),
    item.category === 'SAVES'
      ? el('div', { className: 'field' },
          el('label', { text: '客户端解压世界目录名（位于 saves/ 下，重名默认另存绝不覆盖）' }),
          el('input', { type: 'text', value: worldFolderName, onInput: (e) => { worldFolderName = e.target.value; } })
        )
      : null,
    el('div', { className: 'field' },
      el('label', { text: '生效方式' }),
      el('select', { onChange: (e) => { applyMode = e.target.value; } },
        el('option', { value: 'immediate', text: '立即生效（推荐用于存档包）', selected: applyMode === 'immediate' }),
        el('option', { value: 'reload_resources', text: '热重载资源生效（推荐用于光影/资源包）', selected: applyMode === 'reload_resources' }),
        el('option', { value: 'restart', text: '需重启游戏生效（推荐用于模组）', selected: applyMode === 'restart' })
      )
    ),
    el('label', { className: 'check-row' },
      el('input', { type: 'checkbox', checked: defaultEnabled, onChange: (e) => { defaultEnabled = e.target.checked; } }),
      el('span', { text: '玩家首次更新时默认勾选此条目' })
    ),
    el('div', { className: 'field' },
      el('label', { text: '前置依赖条目/分组 ID（可选，英文逗号分隔）' }),
      el('input', { type: 'text', value: requiresText, placeholder: '例如 item-xxx, shaders', onInput: (e) => { requiresText = e.target.value; } })
    ),
    el('div', { className: 'field' },
      el('label', { text: '互斥冲突条目/分组 ID（可选，英文逗号分隔）' }),
      el('input', { type: 'text', value: conflictsText, placeholder: '例如 item-yyy', onInput: (e) => { conflictsText = e.target.value; } })
    )
  ].filter(Boolean);

  handle = openModal({
    title: '编辑可选条目 · ' + (item.name || item.filename),
    sizeClass: 'modal-sm',
    bodyNodes,
    footerNodes: [
      el('button', { type: 'button', className: 'btn', text: '取消', onClick: () => handle.close() }),
      saveBtn
    ]
  });
}

function openAddItemModal({ category, meta, requiredMods, limits, ctx, onChanged }) {
  let tab = 'upload';
  let localPath = '';
  let customName = '';
  let defaultEnabled = false;
  let handle = null;

  function renderBody() {
    const { body } = handle;
    clearEl(body);

    const tabsBar = el('div', { className: 'tabs-bar' },
      el('button', {
        type: 'button',
        className: 'tab-pill' + (tab === 'upload' ? ' active' : ''),
        text: '本地文件上传 / 路径导入',
        onClick: () => { tab = 'upload'; renderBody(); }
      }),
      meta.supportsModrinth
        ? el('button', {
            type: 'button',
            className: 'tab-pill' + (tab === 'modrinth' ? ' active' : ''),
            text: '从 Modrinth 搜索添加',
            onClick: () => {
              handle.close();
              openModrinthSearchModal({
                projectType: meta.modrinthType,
                category,
                optional: true,
                mcVersion: (ctx.packMeta && (ctx.packMeta.minecraft_version || ctx.packMeta.mc_version)) || '1.21.1',
                loaderType: (ctx.packMeta && ctx.packMeta.loader && ctx.packMeta.loader.type) || 'neoforge',
                onInstalled: onChanged
              });
            }
          })
        : null,
      category === 'MOD'
        ? el('button', {
            type: 'button',
            className: 'tab-pill' + (tab === 'move' ? ' active' : ''),
            text: '从必装模组移入',
            onClick: () => { tab = 'move'; renderBody(); }
          })
        : null
    );
    body.appendChild(tabsBar);

    if (category === 'SAVES') {
      body.appendChild(el('div', {
        className: 'callout warn-callout',
        text: '请上传包含 level.dat 的标准单人世界 .zip 压缩包（支持根目录直接含 level.dat 或单层目录 <世界名>/level.dat）。请确认存档已清除敏感坐标/个人隐私并具备分发授权。'
      }));
    }

    if (tab === 'upload') {
      const capText = category === 'MOD'
        ? formatBytes(limits.max_mod_upload_bytes || 67108864)
        : (category === 'SAVES'
            ? formatBytes(limits.max_save_upload_bytes || 536870912)
            : formatBytes(limits.max_pack_item_upload_bytes || 268435456));

      body.appendChild(el('div', { className: 'field' },
        el('label', { text: '显示名称（可选，留空自动使用文件名或世界目录名）' }),
        el('input', {
          type: 'text',
          value: customName,
          placeholder: category === 'SAVES' ? '例如：空岛新手教学世界' : '留空自动识别',
          onInput: (e) => { customName = e.target.value; }
        })
      ));

      body.appendChild(el('label', { className: 'check-row' },
        el('input', { type: 'checkbox', checked: defaultEnabled, onChange: (e) => { defaultEnabled = e.target.checked; } }),
        el('span', { text: '添加后设为默认勾选' })
      ));

      const fileInput = el('input', { type: 'file', accept: meta.accept });
      const uploadBtn = el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '流式上传到「' + meta.title + '」',
        onClick: async () => {
          const file = fileInput.files && fileInput.files[0];
          if (!file) {
            showToast('请先选择要上传的文件', 'warn');
            return;
          }
          const doUpload = async (forceBoth) => {
            const headers = {
              'X-Chiffon-Category': category,
              'X-Chiffon-Default-Enabled': defaultEnabled ? 'true' : 'false'
            };
            if (customName.trim()) {
              headers['X-Chiffon-Name'] = encodeURIComponent(customName.trim());
            }
            if (forceBoth) {
              headers['X-Chiffon-Force-Both-Side'] = 'true';
            }
            await uploadBinary('/api/workbench/optional-content/items', file, headers);
            showToast('上传成功：' + file.name, 'ok');
            handle.close();
            if (typeof onChanged === 'function') await onChanged();
          };
          try {
            uploadBtn.disabled = true;
            await doUpload(false);
          } catch (e) {
            if (e.status === 409 && e.code === 'both_side_confirmation_required') {
              openBothSideConfirmModal(file.name, () => doUpload(true));
            } else {
              showToast(e.message, 'err');
            }
          } finally {
            uploadBtn.disabled = false;
          }
        }
      });

      const localInput = el('input', {
        type: 'text',
        value: localPath,
        placeholder: '或输入本机绝对文件路径，例如 D:\\worlds\\skyblock.zip',
        onInput: (e) => { localPath = e.target.value; }
      });
      const localImportBtn = el('button', {
        type: 'button',
        className: 'btn btn-soft',
        text: '从本机路径导入',
        onClick: async () => {
          if (!localPath.trim()) {
            showToast('请输入本机文件路径', 'warn');
            return;
          }
          const doImport = async (forceBoth) => {
            await apiRequest('/api/workbench/optional-content/items', {
              method: 'POST',
              json: {
                category,
                local_path: localPath.trim(),
                name: customName.trim() || null,
                default_enabled: defaultEnabled,
                force_both_side: !!forceBoth
              }
            });
            showToast('导入成功', 'ok');
            handle.close();
            if (typeof onChanged === 'function') await onChanged();
          };
          try {
            localImportBtn.disabled = true;
            await doImport(false);
          } catch (e) {
            if (e.status === 409 && e.code === 'both_side_confirmation_required') {
              openBothSideConfirmModal(localPath.trim(), () => doImport(true));
            } else {
              showToast(e.message, 'err');
            }
          } finally {
            localImportBtn.disabled = false;
          }
        }
      });

      body.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '方式一：浏览器流式上传（单文件上限 ' + capText + '）' }),
        fileInput,
        el('div', { className: 'row' }, uploadBtn)
      ));

      body.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '方式二：从本机磁盘路径直接拷贝导入' }),
        el('div', { className: 'row' },
          el('div', { className: 'row-main' }, localInput),
          localImportBtn
        )
      ));
    } else if (tab === 'move') {
      if (requiredMods.length === 0) {
        body.appendChild(el('div', {
          className: 'empty-state',
          text: '当前没有可移入的必装模组（已自动排除仅服务端模组）。'
        }));
      } else {
          body.appendChild(el('div', {
          className: 'callout info-callout',
          text: '建议仅移入纯客户端模组；若移入双端模组，玩家未勾选时可能无法进入服务器。'
        }));
        const sortedMods = requiredMods.slice().sort((a, b) => {
          const aClient = a.side === 'client' ? 0 : 1;
          const bClient = b.side === 'client' ? 0 : 1;
          return aClient - bClient;
        });
        const list = el('div', { className: 'list-table' });
        for (const m of sortedMods) {
          const moveBtn = el('button', {
            type: 'button',
            className: 'btn btn-sm ' + (m.side === 'client' ? 'btn-soft' : 'btn-danger-soft'),
            text: m.side === 'client' ? '移入可选' : '移入可选（双端警告）',
            onClick: async () => {
              const doMove = async (forceBoth) => {
                await apiRequest('/api/workbench/optional-content/items', {
                  method: 'POST',
                  json: {
                    existing_mod_id: m.id,
                    default_enabled: defaultEnabled,
                    force_both_side: !!forceBoth
                  }
                });
                showToast('已移入可选模组：' + (m.display_name || m.filename), 'ok');
                handle.close();
                if (typeof onChanged === 'function') await onChanged();
              };
              try {
                moveBtn.disabled = true;
                await doMove(false);
              } catch (e) {
                if (e.status === 409 && e.code === 'both_side_confirmation_required') {
                  openBothSideConfirmModal(m.display_name || m.filename, () => doMove(true));
                } else {
                  showToast(e.message, 'err');
                }
              } finally {
                moveBtn.disabled = false;
              }
            }
          });
          list.appendChild(el('div', { className: 'list-row' },
            el('div', { className: 'row-main' },
              el('div', { className: 'row-title' },
                el('span', { text: m.display_name || m.filename }),
                m.side === 'client'
                  ? el('span', { className: 'badge badge-green', text: '仅客户端' })
                  : el('span', { className: 'badge badge-amber', text: '双端模组' })
              ),
              el('div', { className: 'row-meta mono', text: m.filename + ' · ' + formatBytes(m.size_bytes) })
            ),
            el('div', { className: 'row-actions' }, moveBtn)
          ));
        }
        body.appendChild(list);
      }
    }
  }

  handle = openModal({
    title: meta.addLabel + ' · ' + meta.title,
    sizeClass: 'modal-md',
    bodyNodes: [],
    footerNodes: [el('button', { type: 'button', className: 'btn', text: '关闭', onClick: () => handle.close() })]
  });
  renderBody();
}
