import {
  apiRequest,
  clearEl,
  closeModal,
  el,
  formatBytes,
  openConfirmModal,
  openModal,
  showToast,
  uploadBinary
} from './api.js';
import { openModrinthSearchModal } from './page-content.js';

const APPLY_MODE_LABELS = {
  restart: '重启游戏生效',
  reload_resources: '免重启重载资源生效',
  immediate: '立即生效'
};

const CATEGORY_LABELS = {
  MOD: '可选模组',
  SHADERPACK: '光影包',
  RESOURCEPACK: '资源包'
};

export async function renderOptionalPage(container, ctx) {
  const [groupsRes, modsRes] = await Promise.all([
    apiRequest('/api/workbench/optional-groups', { method: 'GET' }),
    apiRequest('/api/workbench/mods', { method: 'GET' })
  ]);

  const groups = groupsRes.optional_groups || [];
  const requiredMods = (modsRes.mods || []).filter((m) => !m.optional_group_id);

  clearEl(container);

  container.appendChild(el('div', { className: 'card' },
    el('div', { className: 'card-header' },
      el('div', null,
        el('h3', { className: 'card-title', text: '可选下载内容分组' }),
        el('p', {
          className: 'card-desc',
          text: '把光影包、高清资源包或可选辅助模组放进可选组，玩家在游戏内可按电脑配置自由勾选开关。'
        })
      ),
      el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '+ 新建可选分组',
        onClick: () => openGroupFormModal(null, () => renderOptionalPage(container, ctx))
      })
    )
  ));

  if (groups.length === 0) {
    container.appendChild(el('div', { className: 'card' },
      el('div', { className: 'empty-state' },
        el('strong', { text: '还没有创建可选分组' }),
        el('span', { text: '点击右上角「+ 新建可选分组」，例如创建“光影包”或“高清材质包”分组。' })
      )
    ));
    return;
  }

  for (const g of groups) {
    const title = (g.name && (g.name.zh_cn || g.name.en_us)) || g.id;
    const desc = (g.description && (g.description.zh_cn || g.description.en_us)) || '';
    const items = g.items || [];

    const groupCard = el('div', { className: 'card stack-md' },
      el('div', { className: 'card-header' },
        el('div', null,
          el('div', { className: 'row-title' },
            el('h3', { className: 'card-title', text: title }),
            el('span', { className: 'badge badge-neutral mono', text: g.id }),
            g.default_enabled
              ? el('span', { className: 'badge badge-green', text: '默认开启' })
              : el('span', { className: 'badge badge-neutral', text: '默认关闭' }),
            el('span', { className: 'badge badge-blue', text: APPLY_MODE_LABELS[g.apply_mode] || g.apply_mode })
          ),
          desc ? el('p', { className: 'card-desc', text: desc }) : null
        ),
        el('div', { className: 'row' },
          el('button', {
            type: 'button',
            className: 'btn btn-sm',
            text: '编辑分组',
            onClick: () => openGroupFormModal(g, () => renderOptionalPage(container, ctx))
          }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm btn-danger-soft',
            text: '删除分组',
            onClick: async () => {
              const ok = await openConfirmModal({
                title: '删除可选分组',
                message: '确认删除可选分组「' + title + '」？分组内的可选模组会自动移回必装模组列表，光影与资源包将从该组移除。',
                confirmText: '确认删除',
                danger: true
              });
              if (!ok) return;
              try {
                await apiRequest('/api/workbench/optional-groups/' + encodeURIComponent(g.id) + '?move_mods_to_required=true', {
                  method: 'DELETE'
                });
                showToast('已删除可选分组：' + title, 'ok');
                await renderOptionalPage(container, ctx);
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          })
        )
      ),

      // Three explicit entry buttons per group
      el('div', { className: 'row' },
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '+ 添加光影包',
          onClick: () => openAddItemModal({
            group: g,
            category: 'SHADERPACK',
            requiredMods,
            ctx,
            onChanged: () => renderOptionalPage(container, ctx)
          })
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '+ 添加资源包',
          onClick: () => openAddItemModal({
            group: g,
            category: 'RESOURCEPACK',
            requiredMods,
            ctx,
            onChanged: () => renderOptionalPage(container, ctx)
          })
        }),
        el('button', {
          type: 'button',
          className: 'btn btn-sm btn-soft',
          text: '+ 添加可选模组',
          onClick: () => openAddItemModal({
            group: g,
            category: 'MOD',
            requiredMods,
            ctx,
            onChanged: () => renderOptionalPage(container, ctx)
          })
        })
      )
    );

    if (items.length === 0) {
      groupCard.appendChild(el('div', { className: 'empty-state', text: '该分组下暂无内容，请点击上方按钮添加光影、资源包或可选模组。' }));
    } else {
      const table = el('div', { className: 'list-table' });
      for (const item of items) {
        const isMod = item.category === 'MOD';
        const actions = [];
        if (isMod) {
          actions.push(el('button', {
            type: 'button',
            className: 'btn btn-sm btn-soft',
            text: '移回必装',
            onClick: async () => {
              try {
                await apiRequest(
                  '/api/workbench/optional-groups/' + encodeURIComponent(g.id)
                  + '/items/' + encodeURIComponent(item.id) + '?move_to_required=true',
                  { method: 'DELETE' }
                );
                showToast('已移回必装模组：' + (item.display_name || item.filename), 'ok');
                await renderOptionalPage(container, ctx);
              } catch (e) {
                showToast(e.message, 'err');
              }
            }
          }));
        }
        actions.push(el('button', {
          type: 'button',
          className: 'btn btn-sm btn-danger-soft',
          text: '删除',
          onClick: async () => {
            try {
              await apiRequest(
                '/api/workbench/optional-groups/' + encodeURIComponent(g.id)
                + '/items/' + encodeURIComponent(item.id) + '?move_to_required=false',
                { method: 'DELETE' }
              );
              showToast('已移除：' + (item.display_name || item.filename), 'ok');
              await renderOptionalPage(container, ctx);
            } catch (e) {
              showToast(e.message, 'err');
            }
          }
        }));

        table.appendChild(el('div', { className: 'list-row' },
          el('div', { className: 'row-main' },
            el('div', { className: 'row-title' },
              el('span', { text: item.display_name || item.filename }),
              el('span', { className: 'badge badge-blue', text: CATEGORY_LABELS[item.category] || item.category }),
              item.source_type === 'MODRINTH'
                ? el('span', { className: 'badge badge-green', text: 'Modrinth' })
                : el('span', { className: 'badge badge-neutral', text: '本地文件' })
            ),
            el('div', { className: 'row-meta mono', text: item.filename + ' · ' + formatBytes(item.size_bytes) })
          ),
          el('div', { className: 'row-actions' }, actions)
        ));
      }
      groupCard.appendChild(table);
    }
    container.appendChild(groupCard);
  }
}

function openGroupFormModal(existing, onSaved) {
  const isEdit = !!existing;
  const idInput = el('input', {
    type: 'text',
    value: existing ? existing.id : '',
    disabled: isEdit,
    placeholder: '英文标识，如 shaders_high 或 hd_resources'
  });
  const nameZhInput = el('input', {
    type: 'text',
    value: (existing && existing.name && existing.name.zh_cn) || '',
    placeholder: '例如：高清光影包'
  });
  const nameEnInput = el('input', {
    type: 'text',
    value: (existing && existing.name && existing.name.en_us) || '',
    placeholder: '例如：High-End Shaders（可选）'
  });
  const descZhInput = el('textarea', {
    value: (existing && existing.description && existing.description.zh_cn) || '',
    placeholder: '向玩家说明该可选包的用途和配置要求'
  });
  const defaultChk = el('input', {
    type: 'checkbox',
    checked: existing ? !!existing.default_enabled : false
  });
  const modeSel = el('select', null,
    el('option', { value: 'reload_resources', text: '免重启重载资源（推荐纯光影/资源包）', selected: !existing || existing.apply_mode === 'reload_resources' }),
    el('option', { value: 'restart', text: '需重启游戏（包含模组时必选）', selected: existing && existing.apply_mode === 'restart' }),
    el('option', { value: 'immediate', text: '立即生效', selected: existing && existing.apply_mode === 'immediate' })
  );

  const saveBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: isEdit ? '保存分组修改' : '创建分组',
    onClick: async () => {
      const id = idInput.value.trim();
      const nameZh = nameZhInput.value.trim();
      if (!id || !nameZh) {
        showToast('请填写分组标识 ID 与中文名称', 'warn');
        return;
      }
      const payload = {
        id,
        name: { zh_cn: nameZh, en_us: nameEnInput.value.trim() || nameZh },
        description: descZhInput.value.trim() ? { zh_cn: descZhInput.value.trim() } : {},
        default_enabled: defaultChk.checked,
        apply_mode: modeSel.value
      };
      try {
        saveBtn.disabled = true;
        if (isEdit) {
          await apiRequest('/api/workbench/optional-groups/' + encodeURIComponent(id), {
            method: 'PUT',
            json: payload
          });
        } else {
          await apiRequest('/api/workbench/optional-groups', {
            method: 'POST',
            json: payload
          });
        }
        showToast(isEdit ? '分组已更新' : '已创建可选分组', 'ok');
        closeModal();
        if (typeof onSaved === 'function') await onSaved();
      } catch (e) {
        showToast(e.message, 'err');
      } finally {
        saveBtn.disabled = false;
      }
    }
  });

  openModal({
    title: isEdit ? '编辑可选分组' : '新建可选分组',
    sizeClass: 'modal-sm',
    bodyNodes: [
      el('div', { className: 'field' }, el('label', { text: '分组 ID *' }), idInput),
      el('div', { className: 'field' }, el('label', { text: '中文名称 *' }), nameZhInput),
      el('div', { className: 'field' }, el('label', { text: '英文名称（可选）' }), nameEnInput),
      el('div', { className: 'field' }, el('label', { text: '简介说明' }), descZhInput),
      el('div', { className: 'field' }, el('label', { text: '生效方式' }), modeSel),
      el('label', { className: 'check-row' }, defaultChk, el('span', { text: '新玩家首次安装时默认勾选开启' }))
    ],
    footerNodes: [
      el('button', { type: 'button', className: 'btn', text: '取消', onClick: closeModal }),
      saveBtn
    ]
  });
}

function openAddItemModal({ group, category, requiredMods, ctx, onChanged }) {
  const catLabel = CATEGORY_LABELS[category] || category;
  const projectType = category === 'SHADERPACK' ? 'shader' : (category === 'RESOURCEPACK' ? 'resourcepack' : 'mod');
  const acceptExt = category === 'MOD' ? '.jar' : '.zip';

  let activeTab = 'upload';
  let modalHandle = null;

  function renderBody() {
    const { body } = modalHandle;
    clearEl(body);

    const tabs = el('div', { className: 'tabs-bar' },
      el('button', {
        type: 'button',
        className: 'tab-pill' + (activeTab === 'upload' ? ' active' : ''),
        text: '本地文件上传 / 路径导入',
        onClick: () => { activeTab = 'upload'; renderBody(); }
      }),
      el('button', {
        type: 'button',
        className: 'tab-pill' + (activeTab === 'modrinth' ? ' active' : ''),
        text: '从 Modrinth 搜索安装',
        onClick: () => {
          closeModal();
          openModrinthSearchModal({
            projectType,
            category,
            optionalGroupId: group.id,
            mcVersion: (ctx.packMeta && ctx.packMeta.mc_version) || '1.21.1',
            onInstalled: onChanged
          });
        }
      }),
      category === 'MOD'
        ? el('button', {
            type: 'button',
            className: 'tab-pill' + (activeTab === 'move' ? ' active' : ''),
            text: '从必装模组移入 (' + requiredMods.length + ')',
            onClick: () => { activeTab = 'move'; renderBody(); }
          })
        : null
    );
    body.appendChild(tabs);

    if (activeTab === 'upload') {
      const fileInput = el('input', { type: 'file', accept: acceptExt });
      const uploadBtn = el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '上传并加入该分组',
        onClick: async () => {
          const file = fileInput.files && fileInput.files[0];
          if (!file) {
            showToast('请先选择本地文件', 'warn');
            return;
          }
          try {
            uploadBtn.disabled = true;
            await uploadBinary(
              '/api/workbench/optional-groups/' + encodeURIComponent(group.id) + '/items',
              file,
              { 'X-Chiffon-Category': category }
            );
            showToast('已添加' + catLabel + '：' + file.name, 'ok');
            closeModal();
            await onChanged();
          } catch (e) {
            showToast(e.message, 'err');
          } finally {
            uploadBtn.disabled = false;
          }
        }
      });

      const localPathInput = el('input', {
        type: 'text',
        placeholder: '或直接输入本机文件完整路径，例如 D:\\shaderpacks\\Complementary.zip'
      });
      const importPathBtn = el('button', {
        type: 'button',
        className: 'btn btn-soft',
        text: '从本机路径导入',
        onClick: async () => {
          const p = localPathInput.value.trim();
          if (!p) {
            showToast('请输入本机文件路径', 'warn');
            return;
          }
          try {
            importPathBtn.disabled = true;
            await apiRequest('/api/workbench/optional-groups/' + encodeURIComponent(group.id) + '/items', {
              method: 'POST',
              json: { category, local_path: p }
            });
            showToast('已从本机路径导入' + catLabel, 'ok');
            closeModal();
            await onChanged();
          } catch (e) {
            showToast(e.message, 'err');
          } finally {
            importPathBtn.disabled = false;
          }
        }
      });

      body.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '方式 1：浏览器选择文件上传' }),
        fileInput,
        el('div', { className: 'row' }, uploadBtn)
      ));
      body.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '方式 2：直接从本机磁盘路径导入（适合超大光影/材质包）' }),
        localPathInput,
        el('div', { className: 'row' }, importPathBtn)
      ));
      return;
    }

    if (activeTab === 'move') {
      if (requiredMods.length === 0) {
        body.appendChild(el('div', { className: 'empty-state', text: '当前没有可移入的必装模组。' }));
        return;
      }
      const list = el('div', { className: 'list-table' });
      for (const m of requiredMods) {
        const moveBtn = el('button', {
          type: 'button',
          className: 'btn btn-sm btn-primary',
          text: '移入此分组',
          onClick: async () => {
            try {
              moveBtn.disabled = true;
              await apiRequest('/api/workbench/optional-groups/' + encodeURIComponent(group.id) + '/items', {
                method: 'POST',
                json: { existing_mod_id: m.id }
              });
              showToast('已将模组移入可选分组：' + (m.display_name || m.filename), 'ok');
              closeModal();
              await onChanged();
            } catch (e) {
              showToast(e.message, 'err');
              moveBtn.disabled = false;
            }
          }
        });
        list.appendChild(el('div', { className: 'list-row' },
          el('div', { className: 'row-main' },
            el('div', { className: 'row-title', text: m.display_name || m.filename }),
            el('div', { className: 'row-meta mono', text: m.filename })
          ),
          moveBtn
        ));
      }
      body.appendChild(list);
    }
  }

  modalHandle = openModal({
    title: '向「' + ((group.name && (group.name.zh_cn || group.name.en_us)) || group.id) + '」添加' + catLabel,
    sizeClass: 'modal-md',
    bodyNodes: [],
    footerNodes: [el('button', { type: 'button', className: 'btn', text: '关闭', onClick: closeModal })]
  });
  renderBody();
}
