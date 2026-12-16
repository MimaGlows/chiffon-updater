import { apiRequest, clearEl, copyText, el, loaderDisplayName, openModal, showToast, suggestJavaMajorForMcVersion } from './api.js';

/**
 * 4-Step First-Run Configuration Wizard (v3 Blueprint)
 * Step 1: Choose mode (Standalone + FRP/LAN vs Production VPS + Domain + CDN)
 * Step 2: Public address (+ 3-step tunnel diagram for standalone / live Deploy-Kit preview for production)
 * Step 3: Publishing protection password (>=8 chars + match for standalone / offline Key A notice for production)
 * Step 4: Ready + copyable chiffon-http:// or chiffon:// bootstrap URI
 */
export function openSetupWizard(ctx) {
  const initialSetup = ctx.setup || {};
  const serverMode = initialSetup.mode === 'production' ? 'production' : 'standalone';

  const state = {
    step: 1,
    selectedMode: serverMode,
    publicBaseUrl: initialSetup.public_base_url || '',
    allowOfflineFallback: initialSetup.allow_offline_fallback !== false,
    modrinthMirrorHost: initialSetup.modrinth_mirror_host || '',
    modrinthRewriteDownloads: !!initialSetup.modrinth_rewrite_downloads,
    // Production deploy-kit fields
    staticDomain: 'dl.example.com',
    handshakeDomain: 'hs.example.com',
    useCdn: true,
    cdnDomain: '',
    deployKit: null,
    // Step 3 password (standalone only)
    password: '',
    passwordConfirm: '',
    saving: false,
    latestSetup: initialSetup,
    // Multi-era runtime environment quick-set (v0.3.0)
    mcVersion: (ctx.packMeta && (ctx.packMeta.minecraft_version || ctx.packMeta.mc_version)) || '1.21.1',
    loaderType: (ctx.packMeta && ctx.packMeta.loader && ctx.packMeta.loader.type) || 'neoforge',
    loaderVersion: (ctx.packMeta && ctx.packMeta.loader && ctx.packMeta.loader.version)
      || (ctx.packMeta && ctx.packMeta.neoforge_version) || '21.1.264',
    javaMajor: (ctx.packMeta && ctx.packMeta.java_major) ? String(ctx.packMeta.java_major) : ''
  };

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
      // Non-fatal: user can refine environment later in Branding page
    }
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

    // Stepper header
    const stepLabels = [
      '1. 选择运行模式',
      '2. 对外访问地址',
      '3. 发版保护与安全',
      '4. 完成就绪'
    ];
    const stepper = el('div', { className: 'wizard-steps' },
      stepLabels.map((lbl, idx) => {
        const num = idx + 1;
        const cls = num === state.step ? 'wizard-step-pill active'
          : (num < state.step ? 'wizard-step-pill done' : 'wizard-step-pill');
        return el('div', { className: cls, text: lbl });
      })
    );
    body.appendChild(stepper);

    if (state.step === 1) {
      renderStep1(body, foot);
    } else if (state.step === 2) {
      renderStep2(body, foot);
    } else if (state.step === 3) {
      renderStep3(body, foot);
    } else {
      renderStep4(body, foot);
    }
  }

  function renderStep1(body, foot) {
    body.appendChild(el('div', {
      className: 'callout info-callout',
      text: '选择你的开服场景，向导会自动隐藏不需要的高级概念，只保留必要配置。'
    }));

    const standaloneCard = el('button', {
      type: 'button',
      className: 'mode-card' + (state.selectedMode === 'standalone' ? ' selected' : ''),
      onClick: () => {
        state.selectedMode = 'standalone';
        render();
      }
    },
      el('div', { className: 'row-between' },
        el('span', { className: 'mode-card-title', text: '单机电脑 + 内网穿透（小白 / 亲友服推荐）' }),
        serverMode === 'standalone' ? el('span', { className: 'badge badge-green', text: '当前运行中' }) : null
      ),
      el('div', {
        className: 'mode-card-desc',
        text: '在自己电脑运行，通过 SakuraFRP 等内网穿透工具或局域网 IP 给群友下载整合包。无需购买域名和 HTTPS 证书，所有文件依然强制 Ed25519 数字签名与哈希校验。'
      })
    );

    const prodCard = el('button', {
      type: 'button',
      className: 'mode-card' + (state.selectedMode === 'production' ? ' selected' : ''),
      onClick: () => {
        state.selectedMode = 'production';
        render();
      }
    },
      el('div', { className: 'row-between' },
        el('span', { className: 'mode-card-title', text: '专业服务器（VPS + 域名 + CDN 生产模式）' }),
        serverMode === 'production' ? el('span', { className: 'badge badge-green', text: '当前运行中' }) : null
      ),
      el('div', {
        className: 'mode-card-desc',
        text: '独立 VPS 配合 Caddy 自动 HTTPS 与可选 CDN 加速，发版私钥 Key A 严格离线保管在维护者本地电脑，服务端零私钥风险。'
      })
    );

    body.appendChild(el('div', { className: 'split-2' }, standaloneCard, prodCard));

    // Multi-era Minecraft / Loader / Java environment quick-set
    const suggestedJava = suggestJavaMajorForMcVersion(state.mcVersion);
    const loaderVerInput = el('input', {
      type: 'text',
      value: state.loaderType === 'vanilla' ? '' : state.loaderVersion,
      disabled: state.loaderType === 'vanilla',
      placeholder: state.loaderType === 'vanilla' ? '原版无需填写加载器版本' : '例如 21.1.264 / 47.3.0 / 0.16.10',
      onInput: (e) => { state.loaderVersion = e.target.value.trim(); }
    });
    const envCard = el('div', { className: 'subcard stack-sm' },
      el('div', { className: 'row-between' },
        el('strong', { text: '整合包目标运行环境（支持全时代 MC / Forge / NeoForge / Fabric / Vanilla）' }),
        el('span', { className: 'badge badge-blue', text: '建议 Java ' + suggestedJava })
      ),
      el('div', { className: 'split-2' },
        el('div', { className: 'field' },
          el('label', { text: 'Minecraft 版本' }),
          el('input', {
            type: 'text',
            value: state.mcVersion,
            placeholder: '如 1.7.10 / 1.20.1 / 1.21.1 / 26.1.2',
            onInput: (e) => { state.mcVersion = e.target.value.trim(); }
          })
        ),
        el('div', { className: 'field' },
          el('label', { text: '加载器类型' }),
          el('select', {
            onChange: (e) => {
              state.loaderType = e.target.value;
              if (state.loaderType === 'vanilla') state.loaderVersion = '';
              render();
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
          loaderVerInput
        ),
        el('div', { className: 'field' },
          el('label', { text: '推荐 Java 主版本（留空按 MC 自动推导）' }),
          el('input', {
            type: 'number',
            min: '8',
            max: '99',
            value: state.javaMajor,
            placeholder: '默认按 MC 自动推导：Java ' + suggestedJava,
            onInput: (e) => { state.javaMajor = e.target.value.trim(); }
          })
        )
      )
    );
    body.appendChild(envCard);

    if (state.selectedMode !== serverMode) {
      const switchHint = state.selectedMode === 'standalone'
        ? '当前服务端正以「专业生产模式」运行。如需切换为单机穿透模式，请使用 `java -jar chiffon-server.jar standalone --open-browser` 启动。你仍可继续浏览配置步骤。'
        : '当前服务端正以「单机穿透模式」运行。你可继续在下一步免费预览并复制生产环境 Caddyfile 与 docker-compose.yml；正式上线时请改用 `--config` 以生产模式启动。';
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
      text: '下一步：填写对外地址',
      onClick: () => {
        state.step = 2;
        render();
      }
    }));
  }

  function renderStep2(body, foot) {
    const isProdView = state.selectedMode === 'production';
    const errBox = el('div', { className: 'form-error hidden' });

    if (!isProdView) {
      body.appendChild(el('div', {
        className: 'callout warn-callout',
        text: '重要区分：这里填写的是「整合包更新下载端口」（默认本机 TCP 8765）的穿透或局域网地址，不是 Minecraft 游戏联机端口（25565）！'
      }));

      // 3-step tunnel diagram
      const diagram = el('div', { className: 'diagram-box' },
        el('div', { className: 'diagram-flow' },
          el('div', { className: 'diagram-node' },
            el('strong', { text: '1. 群友游戏客户端' }),
            el('span', { text: '启动 MC 自动检查更新' })
          ),
          el('div', { className: 'diagram-arrow', text: '→' }),
          el('div', { className: 'diagram-node' },
            el('strong', { text: '2. 内网穿透隧道 / 局域网' }),
            el('span', { text: '例如 SakuraFRP TCP 隧道' })
          ),
          el('div', { className: 'diagram-arrow', text: '→' }),
          el('div', { className: 'diagram-node' },
            el('strong', { text: '3. 本机更新下载端口' }),
            el('span', { text: '默认 8765（非 25565）' })
          )
        )
      );
      body.appendChild(diagram);

      const urlInput = el('input', {
        type: 'url',
        value: state.publicBaseUrl,
        placeholder: '例如 http://cn-sz.natfrp.cloud:12345 或 http://192.168.1.10:8765',
        onInput: (e) => {
          state.publicBaseUrl = e.target.value.trim();
          urlInput.classList.remove('input-invalid');
          errBox.classList.add('hidden');
        }
      });

      const mirrorInput = el('input', {
        type: 'text',
        value: state.modrinthMirrorHost,
        placeholder: '可选，如 mod.mcimirror.top（国内加速 Modrinth 搜索与哈希识别）',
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
        el('label', { text: '群友访问的更新下载地址 *' }),
        urlInput,
        el('div', { className: 'field-hint', text: '请包含 http:// 或 https:// 以及穿透分配的端口号，末尾无需加 /pack。' })
      ));

      body.appendChild(el('div', { className: 'split-2' },
        el('div', { className: 'field' },
          el('label', { text: 'Modrinth 国内镜像加速（可选）' }),
          mirrorInput,
          el('div', {
            className: 'field-hint',
            text: '安全边界：玩家首次信任确认屏仅将已知公共镜像（mod.mcimirror.top）归类为 Modrinth 来源；填写其他自定义镜像并开启下载重写时，将按「服主自托管/第三方源」统计展示。'
          })
        ),
        el('div', { className: 'stack-sm' },
          el('label', { className: 'check-row' }, rewriteChk, el('span', { text: '发版时将 Modrinth 下载链接也指向该镜像' })),
          el('label', { className: 'check-row' }, offlineChk, el('span', { text: '更新源暂时离线时允许玩家以本地版本进服' }))
        )
      ));
      body.appendChild(errBox);

      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn',
        text: '上一步',
        onClick: () => { state.step = 1; render(); }
      }));
      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '下一步：发版保护与安全',
        onClick: () => {
          if (!state.publicBaseUrl || !/^https?:\/\/[^/\s]+/i.test(state.publicBaseUrl)) {
            urlInput.classList.add('input-invalid');
            errBox.textContent = '请填写合法的对外更新地址（需以 http:// 或 https:// 开头，例如 http://frp.example.com:12345）。';
            errBox.classList.remove('hidden');
            urlInput.focus();
            return;
          }
          state.step = 3;
          render();
        }
      }));
      return;
    }

    // Production mode Step 2: domains + live deploy-kit preview
    const staticInput = el('input', {
      type: 'text',
      value: state.staticDomain,
      placeholder: '例如 dl.example.com',
      onInput: (e) => { state.staticDomain = e.target.value.trim(); }
    });
    const hsInput = el('input', {
      type: 'text',
      value: state.handshakeDomain,
      placeholder: '例如 hs.example.com（必须绕过 CDN 直连）',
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
      onInput: (e) => { state.cdnDomain = e.target.value.trim(); }
    });
    const cdnDomainField = el('div', { className: 'field' + (state.useCdn ? '' : ' hidden') },
      el('label', { text: '对外 CDN 加速域名（可选）' }),
      cdnDomainInput
    );

    const kitPreviewMount = el('div', { className: 'stack-sm' });
    const renderKitBox = () => {
      clearEl(kitPreviewMount);
      if (!state.deployKit) return;
      for (const w of (state.deployKit.warnings || [])) {
        kitPreviewMount.appendChild(el('div', { className: 'callout warn-callout', text: w }));
      }
      kitPreviewMount.appendChild(el('div', { className: 'subcard stack-sm' },
        el('div', { className: 'row-between' },
          el('strong', { text: 'Caddyfile（已内置两级缓存头与反代）' }),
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
          el('strong', { text: 'docker-compose.yml（host 网络防 429 误判）' }),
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
      text: '实时生成 Caddyfile 与 docker-compose.yml',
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
      el('div', { className: 'field' }, el('label', { text: '静态源站域名（托管 /pack/*）*' }), staticInput),
      el('div', { className: 'field' }, el('label', { text: '握手服务域名（严禁套 CDN）*' }), hsInput)
    ));
    body.appendChild(el('label', { className: 'check-row' }, cdnChk, el('span', { text: '静态文件接入 CDN 加速（推荐大服开启）' })));
    body.appendChild(cdnDomainField);
    body.appendChild(el('div', { className: 'row' }, previewBtn));
    body.appendChild(errBox);
    renderKitBox();
    body.appendChild(kitPreviewMount);

    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn',
      text: '上一步',
      onClick: () => { state.step = 1; render(); }
    }));
    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn btn-primary',
      text: '下一步：安全架构确认',
      onClick: () => {
        const host = (state.useCdn && state.cdnDomain) ? state.cdnDomain : state.staticDomain;
        if (!state.publicBaseUrl && host) {
          state.publicBaseUrl = 'https://' + host;
        }
        state.step = 3;
        render();
      }
    }));
  }

  function renderStep3(body, foot) {
    const isStandaloneServer = serverMode === 'standalone' && state.selectedMode === 'standalone';
    const errBox = el('div', { className: 'form-error hidden' });

    if (!isStandaloneServer) {
      // Production mode strictly NEVER shows Key A password creation/unlock form
      body.appendChild(el('div', { className: 'callout success-callout' },
        el('strong', { text: 'Key A 离线签名安全红线（服务端绝不保存私钥）' }),
        el('div', {
          text: '专业生产模式下，您的整合包发布私钥（Key A）始终安全保存在维护者自己的离线电脑上。本工作台仅负责编排整合包内容、生成未签名发布包（staging bundle）与运维控制，绝不会要求您输入或创建 Key A 密码。'
        })
      ));
      body.appendChild(el('div', { className: 'subcard stack-sm' },
        el('strong', { text: '发版工作流摘要' }),
        el('div', { className: 'row-meta', text: '1. 在工作台配置模组、可选包与公告后点击「生成待签名发布包」；' }),
        el('div', { className: 'row-meta', text: '2. 在维护者本机使用 chiffon-updater-tools.jar sign 完成离线签名；' }),
        el('div', { className: 'row-meta', text: '3. 上传至静态站并通过 push 或上游自动同步生效。' })
      ));
      body.appendChild(errBox);

      foot.appendChild(el('button', {
        type: 'button',
        className: 'btn',
        text: '上一步',
        onClick: () => { state.step = 2; render(); }
      }));
      const finishBtn = el('button', {
        type: 'button',
        className: 'btn btn-primary',
        text: '保存配置并完成',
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
            state.latestSetup = res;
            ctx.setup = res;
            ctx.onSetupChanged();
            state.step = 4;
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

    // Standalone mode Step 3: friendly "设置发版保护密码" with strong validation (>= 8 & match)
    const exists = !!state.latestSetup.key_a_store_exists;
    const alreadyUnlocked = !!state.latestSetup.key_a_unlocked;

    body.appendChild(el('div', {
      className: 'callout info-callout',
      text: exists
        ? '检测到本机已有加密的发版保护密钥。请输入发版保护密码解锁，即可在工作台一键签发整合包更新。'
        : '请设置一个「发版保护密码」（至少 8 位）。它用于加密保护本机的整合包签名凭证，确保只有你本人能向群友发布更新。'
    }));

    if (alreadyUnlocked) {
      body.appendChild(el('div', {
        className: 'callout success-callout',
        text: '当前本机发版保护已处于解锁状态（密钥指纹：' + (state.latestSetup.key_a_fingerprint_16 || '-') + '），可以直接完成配置。'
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
      text: alreadyUnlocked ? '保存地址并完成' : (exists ? '解锁并完成配置' : '创建发版保护并完成')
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
      // Initially disable until valid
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
        state.latestSetup = res;
        state.password = '';
        state.passwordConfirm = '';
        ctx.setup = res;
        ctx.onSetupChanged();
        showToast('发版保护与对外地址已保存就绪', 'ok');
        state.step = 4;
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
      onClick: () => { state.step = 2; render(); }
    }));
    foot.appendChild(submitBtn);
  }

  function renderStep4(body, foot) {
    const s = state.latestSetup || {};
    body.appendChild(el('div', { className: 'callout success-callout' },
      el('strong', { text: '配置完成！你的整合包工作台已就绪' }),
      el('div', { text: '接下来可以直接导入你的本地游戏目录、添加模组与光影，然后点击「一键发布」并分享给群友。' })
    ));

    if (s.bootstrap_uri) {
      body.appendChild(el('div', { className: 'field' },
        el('label', { text: '玩家引导链接（发群即可让新玩家一键接入）' }),
        el('div', { className: 'uri-box' },
          el('span', { className: 'uri-text', text: s.bootstrap_uri }),
          el('button', {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            text: '一键复制',
            onClick: () => copyText(s.bootstrap_uri, '已复制玩家引导链接')
          })
        )
      ));
    } else {
      body.appendChild(el('div', {
        className: 'callout info-callout',
        text: '引导链接将在配置对外地址与签名公钥后自动生成，你随时可以在「发布与引导包」页面查看并复制。'
      }));
    }

    body.appendChild(el('div', { className: 'kv-grid' },
      el('div', { className: 'kv-card' },
        el('div', { className: 'kv-label', text: '当前运行模式' }),
        el('div', { className: 'kv-value', text: s.mode === 'production' ? '专业生产模式' : '单机穿透模式' })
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
        el('div', { className: 'kv-label', text: '签名公钥指纹 (16位)' }),
        el('div', { className: 'kv-value mono', text: s.key_a_fingerprint_16 || '未初始化' })
      )
    ));

    foot.appendChild(el('button', {
      type: 'button',
      className: 'btn btn-primary',
      text: '进入工作台',
      onClick: () => modalHandle.close()
    }));
  }

  modalHandle = openModal({
    title: '首次配置向导',
    sizeClass: 'modal-lg',
    bodyNodes: []
  });
  render();
}
