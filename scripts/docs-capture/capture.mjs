#!/usr/bin/env node
/**
 * Automated WebUI screenshot pipeline for Chiffon Updater documentation.
 *
 * Strictly writes ONLY to `docs/assets/webui-*.png`.
 * Never touches `docs/assets/providers/`, `docs/assets/client/`, or `docs/assets/launcher/`.
 *
 * Usage:
 *   npm run capture
 *   node capture.mjs --jar ../../server/build/libs/chiffon-server.jar
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');
const ASSETS_DIR = path.join(REPO_ROOT, 'docs', 'assets');
const SANDBOX_ROOT = path.join(REPO_ROOT, '.test', 'docs-sandbox');

const VIEWPORT = { width: 1440, height: 900 };
const DEVICE_SCALE_FACTOR = 2;

const STANDALONE_PORT = Number(process.env.CAPTURE_STANDALONE_PORT || 18765);
const STANDALONE_ADMIN_PORT = Number(process.env.CAPTURE_STANDALONE_ADMIN_PORT || 18766);
const PRO_PORT = Number(process.env.CAPTURE_PRO_PORT || 18775);
const PRO_ADMIN_PORT = Number(process.env.CAPTURE_PRO_ADMIN_PORT || 18776);

function parseArgs(argv) {
  let jarPath = process.env.CHIFFON_SERVER_JAR || '';
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--jar' && argv[i + 1]) {
      jarPath = argv[++i];
    } else if (argv[i].startsWith('--jar=')) {
      jarPath = argv[i].slice('--jar='.length);
    }
  }
  if (!jarPath) {
    jarPath = path.join(REPO_ROOT, 'server', 'build', 'libs', 'chiffon-server.jar');
  }
  return { jarPath: path.resolve(jarPath) };
}

// ==================== Minimal Zero-Dependency ZIP & PNG Generators ====================

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name.replace(/\\/g, '/'), 'utf8');
    const rawData = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, 'utf8');
    const compData = zlib.deflateRawSync(rawData);
    const useDeflate = compData.length < rawData.length;
    const payload = useDeflate ? compData : rawData;
    const method = useDeflate ? 8 : 0;
    const crc = crc32(rawData);

    const localHdr = Buffer.alloc(30);
    localHdr.writeUInt32LE(0x04034b50, 0);
    localHdr.writeUInt16LE(20, 4);
    localHdr.writeUInt16LE(0x0800, 6); // UTF-8
    localHdr.writeUInt16LE(method, 8);
    localHdr.writeUInt16LE(0, 10);
    localHdr.writeUInt16LE(0x5421, 12);
    localHdr.writeUInt32LE(crc, 14);
    localHdr.writeUInt32LE(payload.length, 18);
    localHdr.writeUInt32LE(rawData.length, 22);
    localHdr.writeUInt16LE(nameBuf.length, 26);
    localHdr.writeUInt16LE(0, 28);

    localParts.push(localHdr, nameBuf, payload);

    const centralHdr = Buffer.alloc(46);
    centralHdr.writeUInt32LE(0x02014b50, 0);
    centralHdr.writeUInt16LE(20, 4);
    centralHdr.writeUInt16LE(20, 6);
    centralHdr.writeUInt16LE(0x0800, 8);
    centralHdr.writeUInt16LE(method, 10);
    centralHdr.writeUInt16LE(0, 12);
    centralHdr.writeUInt16LE(0x5421, 14);
    centralHdr.writeUInt32LE(crc, 16);
    centralHdr.writeUInt32LE(payload.length, 20);
    centralHdr.writeUInt32LE(rawData.length, 24);
    centralHdr.writeUInt16LE(nameBuf.length, 28);
    centralHdr.writeUInt16LE(0, 30);
    centralHdr.writeUInt16LE(0, 32);
    centralHdr.writeUInt16LE(0, 34);
    centralHdr.writeUInt16LE(0, 36);
    centralHdr.writeUInt32LE(0, 38);
    centralHdr.writeUInt32LE(offset, 42);

    centralParts.push(centralHdr, nameBuf);
    offset += localHdr.length + nameBuf.length + payload.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

function pngChunk(type, data) {
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

/**
 * Generates a clean, copyright-free procedural gradient PNG (for branding slideshow preview).
 */
function buildGradientPng(width, height, topRgb, bottomRgb) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = 1 + width * 3;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const ty = y / Math.max(1, height - 1);
    const rowOff = y * stride;
    raw[rowOff] = 0; // filter None
    for (let x = 0; x < width; x++) {
      const tx = x / Math.max(1, width - 1);
      const glow = Math.max(0, 1 - Math.hypot(tx - 0.72, ty - 0.35) * 1.45) * 32;
      const r = Math.min(255, Math.round(topRgb[0] + (bottomRgb[0] - topRgb[0]) * ty + glow * 0.4));
      const g = Math.min(255, Math.round(topRgb[1] + (bottomRgb[1] - topRgb[1]) * ty + glow * 0.9));
      const b = Math.min(255, Math.round(topRgb[2] + (bottomRgb[2] - topRgb[2]) * ty + glow * 0.7));
      const px = rowOff + 1 + x * 3;
      raw[px] = r;
      raw[px + 1] = g;
      raw[px + 2] = b;
    }
  }

  const idat = zlib.deflateSync(raw, { level: 6 });
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0))
  ]);
}

function buildFakeNeoForgeModJar({ modId, displayName, version, side = 'BOTH', extraBytes = 24576 }) {
  const toml = [
    'modLoader="javafml"',
    'loaderVersion="[4,)"',
    'license="MIT"',
    '',
    '[[mods]]',
    `modId="${modId}"`,
    `version="${version}"`,
    `displayName="${displayName}"`,
    'description="Fictional documentation fixture mod for Clover SMP."',
    '',
    `[[dependencies.${modId}]]`,
    'modId="neoforge"',
    'type="required"',
    'versionRange="[21.1,)"',
    'ordering="NONE"',
    `side="${side}"`
  ].join('\n');

  const pad = crypto.createHash('sha256').update(modId + version).digest();
  const filler = Buffer.alloc(extraBytes);
  for (let i = 0; i < extraBytes; i++) {
    filler[i] = pad[i % pad.length] ^ (i & 0xff);
  }

  return buildZipBuffer([
    { name: 'META-INF/MANIFEST.MF', data: 'Manifest-Version: 1.0\r\nCreated-By: CloverDocsFixture\r\n\r\n' },
    { name: 'META-INF/neoforge.mods.toml', data: toml },
    { name: `assets/${modId}/fixture.bin`, data: filler }
  ]);
}

function buildFixtures(fixturesDir) {
  fs.mkdirSync(fixturesDir, { recursive: true });

  const modCore = buildFakeNeoForgeModJar({ modId: 'clover_core', displayName: 'Clover Core', version: '2.4.0', side: 'BOTH', extraBytes: 42000 });
  const modAtmo = buildFakeNeoForgeModJar({ modId: 'clover_atmosphere', displayName: 'Clover Atmosphere', version: '2.4.0', side: 'CLIENT', extraBytes: 36000 });
  const modTerrain = buildFakeNeoForgeModJar({ modId: 'clover_terrain', displayName: 'Clover Terrain', version: '2.4.0', side: 'BOTH', extraBytes: 51000 });
  const modHud = buildFakeNeoForgeModJar({ modId: 'clover_hud', displayName: 'Clover HUD', version: '2.4.0', side: 'CLIENT', extraBytes: 28000 });

  const modHudPath = path.join(fixturesDir, 'Clover-HUD-2.4.0.jar');
  fs.writeFileSync(modHudPath, modHud);

  const mkHash = (seed, alg) => crypto.createHash(alg).update(seed).digest('hex');

  const mrpackIndex = {
    formatVersion: 1,
    game: 'minecraft',
    versionId: '2.4.0',
    name: 'Clover SMP',
    summary: 'Clover SMP 2.4.0 虚构示例整合包',
    files: [
      {
        path: 'mods/sodium-neoforge-0.6.5+mc1.21.1.jar',
        hashes: {
          sha1: mkHash('clover-sodium-0.6.5', 'sha1'),
          sha512: mkHash('clover-sodium-0.6.5', 'sha512')
        },
        env: { client: 'required', server: 'unsupported' },
        downloads: ['https://cdn.modrinth.com/data/AANobbMI/versions/demo065/sodium-neoforge-0.6.5%2Bmc1.21.1.jar'],
        fileSize: 1245184
      },
      {
        path: 'mods/jei-1.21.1-neoforge-19.21.0.247.jar',
        hashes: {
          sha1: mkHash('clover-jei-19.21', 'sha1'),
          sha512: mkHash('clover-jei-19.21', 'sha512')
        },
        env: { client: 'required', server: 'optional' },
        downloads: ['https://cdn.modrinth.com/data/u6dRKJwZ/versions/demo247/jei-1.21.1-neoforge-19.21.0.247.jar'],
        fileSize: 1622016
      },
      {
        path: 'mods/jade-1.21.1-neoforge-15.9.2.jar',
        hashes: {
          sha1: mkHash('clover-jade-15.9', 'sha1'),
          sha512: mkHash('clover-jade-15.9', 'sha512')
        },
        env: { client: 'required', server: 'optional' },
        downloads: ['https://cdn.modrinth.com/data/nvQzSEkH/versions/demo159/jade-1.21.1-neoforge-15.9.2.jar'],
        fileSize: 688128
      }
    ],
    dependencies: {
      minecraft: '1.21.1',
      neoforge: '21.1.264'
    }
  };

  const mrpackEntries = [
    { name: 'modrinth.index.json', data: JSON.stringify(mrpackIndex, null, 2) },
    { name: 'overrides/mods/Clover-Core-2.4.0.jar', data: modCore },
    { name: 'overrides/mods/Clover-Atmosphere-2.4.0.jar', data: modAtmo },
    { name: 'overrides/mods/Clover-Terrain-2.4.0.jar', data: modTerrain },
    { name: 'overrides/config/clover_core-common.toml', data: '[world]\nseason_cycle_days = 14\nauto_lanterns = true\n' },
    { name: 'overrides/config/clover_atmosphere-client.toml', data: '[atmosphere]\nfirefly_density = 0.75\nfog_softness = 0.6\n' },
    { name: 'overrides/config/clover_terrain.json', data: JSON.stringify({ biomeScale: 1.2, villageSpacing: 28 }, null, 2) },
    { name: 'overrides/config/iris.properties', data: 'enableShaders=true\nshaderPack=CloverLight-2.4.0.zip\n' },
    { name: 'overrides/options.txt', data: 'lang:zh_cn\nfov:0.0\n' }
  ];

  // Add a dense kubejs/ directory (> 30 files) so "大目录自动打包" displays real data
  for (let i = 1; i <= 36; i++) {
    const idx = String(i).padStart(2, '0');
    mrpackEntries.push({
      name: `overrides/kubejs/server_scripts/clover_recipe_${idx}.js`,
      data: `// Clover SMP fictional recipe script ${idx}\nServerEvents.recipes(e => {});\n`
    });
  }

  const mrpackPath = path.join(fixturesDir, 'Clover-SMP-2.4.0.mrpack');
  fs.writeFileSync(mrpackPath, buildZipBuffer(mrpackEntries));

  const shaderA = path.join(fixturesDir, 'CloverLight-2.4.0.zip');
  fs.writeFileSync(shaderA, buildZipBuffer([
    { name: 'shaders/shaders.properties', data: 'profile.HIGH=SHADOW_MAP_RESOLUTION=2048\n' },
    { name: 'shaders/gbuffers_terrain.fsh', data: '// CloverLight fictional shader\nvoid main() {}\n' }
  ]));

  const shaderB = path.join(fixturesDir, 'MoonlitSky-2.4.0.zip');
  fs.writeFileSync(shaderB, buildZipBuffer([
    { name: 'shaders/shaders.properties', data: 'profile.LOW=SHADOW_MAP_RESOLUTION=1024\n' }
  ]));

  const rpA = path.join(fixturesDir, 'CloverUI-2.4.0.zip');
  fs.writeFileSync(rpA, buildZipBuffer([
    { name: 'pack.mcmeta', data: JSON.stringify({ pack: { pack_format: 34, description: 'Clover UI Resource Pack' } }) }
  ]));

  const slidePng = path.join(fixturesDir, 'clover-bg-01.png');
  fs.writeFileSync(slidePng, buildGradientPng(960, 540, [14, 34, 48], [22, 68, 56]));

  return { mrpackPath, modHudPath, shaderA, shaderB, rpA, slidePng };
}

// ==================== Server Process Manager ====================

async function waitForHttpReady(url, timeoutMs = 20000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const resp = await fetch(url);
      if (resp.status >= 200 && resp.status < 500) {
        return;
      }
    } catch (_) {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

function startJavaServer(jarPath, args, cwd, label) {
  const proc = spawn('java', ['-jar', jarPath, ...args], {
    cwd,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true
  });

  let stdoutAll = '';
  let stderrAll = '';
  let adminToken = '';
  let tokenResolve;
  const tokenPromise = new Promise((resolve, reject) => {
    tokenResolve = resolve;
    proc.once('exit', (code) => {
      if (!adminToken) {
        reject(new Error(`[${label}] exited early with code ${code}\nSTDOUT:\n${stdoutAll}\nSTDERR:\n${stderrAll}`));
      }
    });
  });

  const onChunk = (chunk, isErr) => {
    const text = chunk.toString('utf8');
    if (isErr) stderrAll += text;
    else stdoutAll += text;
    if (!adminToken) {
      const m = /admin_token\s*:\s*([A-Za-z0-9._~+/-]+)/.exec(stdoutAll);
      if (m) {
        adminToken = m[1].trim();
        tokenResolve(adminToken);
      }
    }
  };

  proc.stdout.on('data', (c) => onChunk(c, false));
  proc.stderr.on('data', (c) => onChunk(c, true));

  const stop = async () => {
    if (proc.exitCode !== null) return;
    proc.kill('SIGTERM');
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (proc.exitCode === null) {
          try { proc.kill('SIGKILL'); } catch (_) {}
        }
        resolve();
      }, 3000);
      proc.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  };

  return { proc, tokenPromise, stop, getLogs: () => ({ stdout: stdoutAll, stderr: stderrAll }) };
}

// ==================== Portable Browser Launcher ====================

async function launchBrowser() {
  const customExe = (process.env.PLAYWRIGHT_CHROME_PATH || '').trim();
  if (customExe) {
    console.log(`[browser] Launching via PLAYWRIGHT_CHROME_PATH`);
    return chromium.launch({ executablePath: customExe, headless: true });
  }

  for (const channel of ['chrome', 'msedge']) {
    try {
      const browser = await chromium.launch({ channel, headless: true });
      console.log(`[browser] Launched system browser via channel='${channel}'`);
      return browser;
    } catch (_) {
      // try next channel
    }
  }

  console.log('[browser] Falling back to default Playwright Chromium');
  return chromium.launch({ headless: true });
}

// ==================== Screenshot Helper with Privacy Assertion ====================

async function settleUi(page, delayMs = 350) {
  await page.waitForLoadState('networkidle').catch(() => {});
  await page.evaluate(() => document.fonts ? document.fonts.ready : Promise.resolve());
  await page.waitForTimeout(delayMs);
}

async function captureWebui(page, filename, { redactStagingPath = false } = {}) {
  if (!filename.startsWith('webui-') || !filename.endsWith('.png')) {
    throw new Error(`Refusing to write non-webui asset path: ${filename}`);
  }
  await settleUi(page, 400);

  if (redactStagingPath) {
    const sandboxPrefixWin = SANDBOX_ROOT.replace(/\//g, '\\');
    const sandboxPrefixPosix = SANDBOX_ROOT.replace(/\\/g, '/');
    const homeDir = os.homedir();
    await page.evaluate(({ sandboxPrefixWin, sandboxPrefixPosix, homeDir }) => {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      let node;
      while ((node = walker.nextNode())) {
        if (!node.nodeValue) continue;
        let v = node.nodeValue;
        if (v.includes('暂存目录：')) {
          v = '暂存目录：/srv/chiffon/data/staging/release-2.4.0';
        }
        if (v.includes(sandboxPrefixWin)) {
          v = v.split(sandboxPrefixWin).join('/srv/chiffon').replace(/\\/g, '/');
        }
        if (v.includes(sandboxPrefixPosix)) {
          v = v.split(sandboxPrefixPosix).join('/srv/chiffon');
        }
        if (homeDir && v.includes(homeDir)) {
          v = v.split(homeDir).join('/srv/chiffon').replace(/\\/g, '/');
        }
        node.nodeValue = v;
      }
    }, { sandboxPrefixWin, sandboxPrefixPosix, homeDir });
  }

  // Assert zero leakage of personal OS paths or real domains
  const homeDir = os.homedir();
  const bodyText = await page.evaluate(() => document.body.innerText || '');
  const forbiddenPatterns = [
    /[A-Za-z]:\\Users\\[^\\\s]+/i,
    /\/Users\/[^/\s]+/i,
    /mimaglows\.com/i
  ];
  if (homeDir && homeDir.length > 4 && bodyText.includes(homeDir)) {
    throw new Error(`Privacy check failed in ${filename}: found host home directory in visible DOM text`);
  }
  for (const re of forbiddenPatterns) {
    if (re.test(bodyText)) {
      throw new Error(`Privacy check failed in ${filename}: matched forbidden pattern ${re}`);
    }
  }

  // Hide transient toast notifications so screenshots are clean and deterministic
  await page.evaluate(() => {
    const toastRoot = document.getElementById('toast-root');
    if (toastRoot) toastRoot.innerHTML = '';
  });

  const outPath = path.join(ASSETS_DIR, filename);
  await page.screenshot({ path: outPath, fullPage: false });
  console.log(`[capture] Saved docs/assets/${filename}`);
}

async function loginWorkbench(page, adminUrl, adminToken) {
  await page.goto(adminUrl, { waitUntil: 'networkidle' });
  await page.locator('#login-token').waitFor({ state: 'visible' });
  await page.fill('#login-token', adminToken);
  await page.click('#btn-login-submit');
  await page.locator('#app-shell').waitFor({ state: 'visible' });
  await settleUi(page, 400);
}

// ==================== Main Capture Pipeline ====================

async function main() {
  const { jarPath } = parseArgs(process.argv);
  if (!fs.existsSync(jarPath)) {
    throw new Error(`chiffon-server.jar not found at ${jarPath}. Build it first with './gradlew :server:shadowJar'.`);
  }

  // Prepare isolated sandbox
  fs.rmSync(SANDBOX_ROOT, { recursive: true, force: true });
  fs.mkdirSync(SANDBOX_ROOT, { recursive: true });
  fs.mkdirSync(ASSETS_DIR, { recursive: true });

  const fixtures = buildFixtures(path.join(SANDBOX_ROOT, 'fixtures'));
  const standaloneDir = path.join(SANDBOX_ROOT, 'standalone');
  const proDir = path.join(SANDBOX_ROOT, 'production');
  fs.mkdirSync(standaloneDir, { recursive: true });
  fs.mkdirSync(proDir, { recursive: true });

  // Prepare production mode config with a throwaway Ed25519 keypair (never committed)
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  const pubSpkiBase64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
  const proConfigPath = path.join(proDir, 'chiffon-updater-server.json');
  fs.writeFileSync(proConfigPath, JSON.stringify({
    mode: 'production',
    bind_host: '127.0.0.1',
    port: PRO_PORT,
    data_dir: './data',
    channel: 'stable',
    trusted_keys: [
      {
        key_id: 'clover-docs-2026',
        public_key: pubSpkiBase64
      }
    ],
    admin_ui_enabled: true,
    admin_bind_host: '127.0.0.1',
    admin_bind_port: PRO_ADMIN_PORT,
    trust_proxy_headers: false,
    trusted_proxy_cidrs: ['127.0.0.1/32', '::1/128'],
    global_rate_limit_per_minute: 300,
    auth_max_failed_attempts: 5,
    auth_lockout_seconds: 60,
    max_publish_body_bytes: 2097152,
    cdn_signer: { type: 'none' }
  }, null, 2));

  let standaloneSrv = null;
  let proSrv = null;
  let browser = null;

  try {
    console.log('[server] Starting standalone sandbox server...');
    standaloneSrv = startJavaServer(
      jarPath,
      ['standalone', '--data-dir', standaloneDir, '--port', String(STANDALONE_PORT), '--admin-port', String(STANDALONE_ADMIN_PORT)],
      standaloneDir,
      'standalone'
    );
    const standaloneToken = await standaloneSrv.tokenPromise;
    const standaloneAdminUrl = `http://127.0.0.1:${STANDALONE_ADMIN_PORT}/`;
    await waitForHttpReady(standaloneAdminUrl);

    console.log('[server] Starting production sandbox server...');
    proSrv = startJavaServer(
      jarPath,
      ['--config', proConfigPath],
      proDir,
      'production'
    );
    const proToken = await proSrv.tokenPromise;
    const proAdminUrl = `http://127.0.0.1:${PRO_ADMIN_PORT}/`;
    await waitForHttpReady(proAdminUrl);

    browser = await launchBrowser();

    // ==================== Flow 1: Standalone Workbench ====================
    const ctxStandalone = await browser.newContext({
      viewport: VIEWPORT,
      deviceScaleFactor: DEVICE_SCALE_FACTOR,
      locale: 'zh-CN'
    });
    const page = await ctxStandalone.newPage();

    // 1. Login screen
    await page.goto(standaloneAdminUrl, { waitUntil: 'networkidle' });
    await page.locator('#login-token').waitFor({ state: 'visible' });
    await captureWebui(page, 'webui-login.png');

    // Login -> auto-opens 5-step wizard on fresh standalone
    await page.fill('#login-token', standaloneToken);
    await page.click('#btn-login-submit');
    await page.locator('.wizard-modal').waitFor({ state: 'visible' });

    // 2. Wizard Step 1: Role selection
    await captureWebui(page, 'webui-wizard-01-role.png');

    // Go to Step 2: Upload Clover-SMP-2.4.0.mrpack & analyze
    await page.getByRole('button', { name: '下一步：导入整合包与环境' }).click();
    await page.locator('.wizard-modal input[type="file"]').setInputFiles(fixtures.mrpackPath);
    await page.getByRole('button', { name: '上传并分析整合包' }).click();
    await page.locator('.wizard-modal .callout.success-callout').waitFor({ state: 'visible', timeout: 20000 });
    await settleUi(page, 600);

    // 3. Wizard Step 2: Modpack analysis & bandwidth bill
    await captureWebui(page, 'webui-wizard-02-import.png');

    // Commit import -> moves to Step 3
    await page.getByRole('button', { name: '确认导入并进入下一步' }).click();
    await page.getByRole('button', { name: '测试连接' }).waitFor({ state: 'visible', timeout: 20000 });

    // Select local trial option so probe succeeds cleanly on 127.0.0.1
    await page.locator('.wizard-modal .access-method-card', { hasText: '还没配好，先在本机试跑' }).click();
    await page.getByRole('button', { name: '测试连接' }).click();
    await page.locator('.wizard-modal .callout.success-callout').waitFor({ state: 'visible', timeout: 10000 });

    // 4. Wizard Step 3 (Standalone): Access address & probe success
    await captureWebui(page, 'webui-wizard-03-address-standalone.png');

    // Go to Step 4: Security (Standalone publishing password)
    await page.getByRole('button', { name: '下一步：发版保护与安全' }).click();
    const pwInputs = page.locator('.wizard-modal input[type="password"]');
    await pwInputs.nth(0).waitFor({ state: 'visible' });
    await pwInputs.nth(0).fill('CloverDemoPass2026');
    await pwInputs.nth(1).fill('CloverDemoPass2026');

    // 6. Wizard Step 4 (Standalone): Publishing protection
    await captureWebui(page, 'webui-wizard-04-security-standalone.png');

    // Submit Step 4 -> Step 5 Ready summary
    await page.getByRole('button', { name: '创建保护并查看摘要' }).click();
    await page.locator('.wizard-modal .callout.success-callout').waitFor({ state: 'visible', timeout: 15000 });

    // 8. Wizard Step 5: Summary & bootstrap URI
    await captureWebui(page, 'webui-wizard-05-ready.png');

    // Enter workbench -> Overview State A (Onboarding checklist)
    await page.getByRole('button', { name: '进入工作台' }).click();
    await page.locator('.wizard-modal').waitFor({ state: 'hidden' });
    await page.locator('#page-overview .overview-step-row').first().waitFor({ state: 'visible' });

    // 9. Overview State A (Unpublished onboarding)
    await captureWebui(page, 'webui-overview-onboarding.png');

    // Navigate to Content -> Mods & open config drawer on Clover Core
    await page.locator('#sidebar-nav .nav-item[data-page="content"]').click();
    await page.locator('#page-content .list-row').first().waitFor({ state: 'visible' });
    await page.locator('#page-content .list-row', { hasText: 'Clover Core' }).getByRole('button', { name: '配置详情' }).click();
    await page.locator('#drawer-root .drawer-panel').waitFor({ state: 'visible' });

    // 11. Content -> Mods + right config drawer
    await captureWebui(page, 'webui-content-mods.png');
    await page.locator('#drawer-root').getByRole('button', { name: '取消' }).click();
    await page.locator('#drawer-root').waitFor({ state: 'hidden' });

    // Switch UI role preference to 'author' (整合包作者（内测分发）) so optional/configs/packaging show author-friendly expanded views
    await page.locator('#sidebar-nav .nav-item[data-page="settings"]').click();
    await page.locator('#page-settings select').first().selectOption('author');
    await settleUi(page, 300);

    // Go to Content -> Optional and add fictional shader/resourcepack/optional mod items
    await page.locator('#sidebar-nav .nav-item[data-page="content"]').click();
    await page.locator('#page-content .tab-pill', { hasText: '可选包' }).click();
    await page.locator('#page-content .opt-folder').first().waitFor({ state: 'visible' });

    // Add Shader 1 (default enabled)
    await page.getByRole('button', { name: '+ 添加光影包' }).click();
    await page.locator('#modal-root input[type="checkbox"]').check();
    await page.locator('#modal-root input[type="file"]').setInputFiles(fixtures.shaderA);
    await page.getByRole('button', { name: '流式上传到「光影包」' }).click();
    await page.locator('#modal-root').waitFor({ state: 'hidden' });

    // Add Shader 2
    await page.getByRole('button', { name: '+ 添加光影包' }).click();
    await page.locator('#modal-root input[type="file"]').setInputFiles(fixtures.shaderB);
    await page.getByRole('button', { name: '流式上传到「光影包」' }).click();
    await page.locator('#modal-root').waitFor({ state: 'hidden' });

    // Add Resourcepack 1 (default enabled)
    await page.getByRole('button', { name: '+ 添加资源包' }).click();
    await page.locator('#modal-root input[type="checkbox"]').check();
    await page.locator('#modal-root input[type="file"]').setInputFiles(fixtures.rpA);
    await page.getByRole('button', { name: '流式上传到「资源包」' }).click();
    await page.locator('#modal-root').waitFor({ state: 'hidden' });

    // Add Optional Client Mod
    await page.getByRole('button', { name: '+ 添加可选模组' }).click();
    await page.locator('#modal-root input[type="checkbox"]').check();
    await page.locator('#modal-root input[type="file"]').setInputFiles(fixtures.modHudPath);
    await page.getByRole('button', { name: '流式上传到「模组」' }).click();
    await page.locator('#modal-root').waitFor({ state: 'hidden' });
    await settleUi(page, 400);

    // 12. Content -> Optional packs (reset scroll to top so tabs & shaderpacks folder are visible)
    await page.evaluate(() => {
      window.scrollTo(0, 0);
      const pm = document.getElementById('page-mount');
      if (pm) pm.scrollTop = 0;
    });
    await captureWebui(page, 'webui-content-optional.png');

    // Go to Content -> Configs
    await page.locator('#page-content .tab-pill', { hasText: '配置文件' }).click();
    await page.locator('#page-content .list-row').first().waitFor({ state: 'visible' });

    // 13. Content -> Configs
    await captureWebui(page, 'webui-content-configs.png');

    // Go to Modpack -> Packaging (author role keeps deepConfig expanded!)
    await page.locator('#sidebar-nav .nav-item[data-page="modpack"]').click();
    await page.locator('#page-modpack .tab-pill', { hasText: '同步与打包' }).click();
    await page.locator('#page-modpack details').first().waitFor({ state: 'visible' });

    // 15. Modpack -> Packaging & Ignores
    await captureWebui(page, 'webui-modpack-packaging.png');

    // Switch role back to 'casual' (普通服主) for standalone Publish / Overview / Settings screenshots
    await page.locator('#sidebar-nav .nav-item[data-page="settings"]').click();
    await page.locator('#page-settings select').first().selectOption('casual');
    await settleUi(page, 300);

    // 18. Settings page (Standalone, casual role)
    await captureWebui(page, 'webui-settings.png');

    // Go to Publish page and publish first version (2.4.0)
    await page.locator('#sidebar-nav .nav-item[data-page="publish"]').click();
    await page.locator('#page-publish .card').first().waitFor({ state: 'visible' });
    await page.locator('#page-publish input[placeholder*="每次发布"]').fill('2.4.0');
    await page.locator('#page-publish input[placeholder*="更新公告"]').fill('Clover SMP 2.4.0 首个同步版本');
    await page.locator('#page-publish textarea').first().fill('- 新增 Clover Core / Atmosphere / Terrain 基础模组\n- 提供 CloverLight 光影与 CloverUI 资源包按需勾选\n- 优化配置文件保留策略，不覆盖玩家个人按键与画质');
    await page.getByRole('button', { name: '发布新版本' }).click();
    await page.locator('#page-publish .callout.success-callout', { hasText: '发布成功' }).waitFor({ state: 'visible', timeout: 30000 });
    await settleUi(page, 800);

    // Scroll slightly so both publish result & player bootstrap (.mrpack) card are visible cleanly
    await page.evaluate(() => {
      const target = document.getElementById('publish-bootstrap-section');
      if (target) target.scrollIntoView({ behavior: 'instant', block: 'end' });
    });

    // 16. Publish page (Standalone, published + bootstrap export card)
    await captureWebui(page, 'webui-publish-standalone.png');

    // Go back to Overview -> State B (Daily Dashboard)
    await page.locator('#sidebar-nav .nav-item[data-page="overview"]').click();
    await page.locator('#page-overview .kv-grid').waitFor({ state: 'visible' });

    // 10. Overview State B (Published dashboard)
    await captureWebui(page, 'webui-overview-dashboard.png');

    await ctxStandalone.close();

    // ==================== Flow 2: Production Workbench ====================
    const ctxPro = await browser.newContext({
      viewport: VIEWPORT,
      deviceScaleFactor: DEVICE_SCALE_FACTOR,
      locale: 'zh-CN'
    });
    const proPage = await ctxPro.newPage();

    await loginWorkbench(proPage, proAdminUrl, proToken);

    // Open Setup Wizard from Settings (production doesn't auto-pop wizard)
    await proPage.locator('#sidebar-nav .nav-item[data-page="settings"]').click();
    await proPage.getByRole('button', { name: '重新运行配置向导' }).click();
    await proPage.locator('.wizard-modal').waitFor({ state: 'visible' });

    // Step 1 -> Step 2 (upload Clover-SMP-2.4.0.mrpack)
    await proPage.getByRole('button', { name: '下一步：导入整合包与环境' }).click();
    await proPage.locator('.wizard-modal input[type="file"]').setInputFiles(fixtures.mrpackPath);
    await proPage.getByRole('button', { name: '上传并分析整合包' }).click();
    await proPage.locator('.wizard-modal .callout.success-callout').waitFor({ state: 'visible', timeout: 20000 });
    await proPage.getByRole('button', { name: '确认导入并进入下一步' }).click();

    // Step 3 (Production): fill reserved example domains & generate deploy kit preview
    await proPage.locator('.wizard-modal input[type="text"][placeholder*="dl.example.com"]').fill('pack.example.com');
    await proPage.locator('.wizard-modal input[placeholder*="hs.example.com"]').fill('handshake.example.com');
    await proPage.locator('.wizard-modal input[placeholder*="cdn.example.com"]').fill('cdn.example.com');
    await proPage.locator('.wizard-modal input[type="url"]').fill('https://cdn.example.com');
    await proPage.getByRole('button', { name: '实时生成部署配置模板' }).click();
    await proPage.locator('.wizard-modal pre.code-block').first().waitFor({ state: 'visible', timeout: 10000 });

    // 5. Wizard Step 3 (Production): Domains & deploy-kit preview
    await captureWebui(proPage, 'webui-wizard-03-address-pro.png');

    // Step 4 (Production): Offline signing notice
    await proPage.getByRole('button', { name: '下一步：发版保护与安全' }).click();
    await proPage.locator('.wizard-modal .callout.success-callout').waitFor({ state: 'visible' });

    // 7. Wizard Step 4 (Production): Offline signing protection
    await captureWebui(proPage, 'webui-wizard-04-security-pro.png');

    // Save & finish wizard
    await proPage.getByRole('button', { name: '保存并查看摘要' }).click();
    await proPage.getByRole('button', { name: '进入工作台' }).waitFor({ state: 'visible', timeout: 15000 });
    await proPage.getByRole('button', { name: '进入工作台' }).click();
    await proPage.locator('.wizard-modal').waitFor({ state: 'hidden' });

    // Configure Branding on Modpack -> Basic Info & Appearance (with copyright-free gradient slide + terms)
    await proPage.locator('#sidebar-nav .nav-item[data-page="modpack"]').click();
    await proPage.locator('#page-modpack .split-branding').waitFor({ state: 'visible' });
    await proPage.locator('#page-modpack .field', { hasText: '整合包名称' }).locator('input').fill('Clover SMP');
    await proPage.locator('#page-modpack .field', { hasText: '当前版本号' }).locator('input').fill('2.4.0');
    await proPage.locator('#page-modpack .field', { hasText: '服主 / 维护者署名' }).locator('input').fill('Clover Team');
    await proPage.locator('#page-modpack .color-row input[type="text"]').fill('#10b981');
    // Upload clean gradient background image into slideshow slot
    const slideshowCard = proPage.locator('#page-modpack .subcard', { hasText: '背景幻灯片图片设置' });
    await slideshowCard.locator('input[type="file"]').setInputFiles(fixtures.slidePng);
    await settleUi(proPage, 500);
    await proPage.getByRole('button', { name: '保存外观、背景与条款设置' }).click();
    await settleUi(proPage, 500);

    // 14. Modpack -> Branding & Live Preview (scroll back to top so tabs, pack info & sticky preview are framed cleanly)
    await proPage.evaluate(() => {
      window.scrollTo(0, 0);
      const pm = document.getElementById('page-mount');
      if (pm) pm.scrollTop = 0;
    });
    await captureWebui(proPage, 'webui-modpack-branding.png');

    // Go to Publish (Production) -> Generate unsigned staging bundle
    await proPage.locator('#sidebar-nav .nav-item[data-page="publish"]').click();
    await proPage.locator('#page-publish .card').first().waitFor({ state: 'visible' });
    await proPage.locator('#page-publish input[placeholder*="每次发布"]').fill('2.4.0');
    await proPage.locator('#page-publish input[placeholder*="更新公告"]').fill('Clover SMP 2.4.0 正式上线');
    await proPage.locator('#page-publish textarea').first().fill('- 全量同步 Clover SMP 2.4.0 必装模组与配置文件\n- 静态资源已接入 CDN 分流加速');
    await proPage.getByRole('button', { name: '生成待签名发布包' }).click();
    await proPage.locator('#page-publish .callout.info-callout', { hasText: '待签名发布包已生成' }).waitFor({ state: 'visible', timeout: 30000 });
    await settleUi(proPage, 600);

    // Scroll to show the generated staging bundle instructions & ops toolbox cleanly
    await proPage.evaluate(() => {
      const card = document.querySelector('#page-publish .callout.info-callout');
      if (card) card.scrollIntoView({ behavior: 'instant', block: 'center' });
    });

    // 17. Publish page (Production: offline signing instructions + ops toolbox)
    await captureWebui(proPage, 'webui-publish-pro.png', { redactStagingPath: true });

    await ctxPro.close();

    console.log('\n[done] All 18 WebUI screenshots captured cleanly into docs/assets/webui-*.png');
  } finally {
    if (browser) await browser.close().catch(() => {});
    if (standaloneSrv) await standaloneSrv.stop().catch(() => {});
    if (proSrv) await proSrv.stop().catch(() => {});
  }
}

main().catch((err) => {
  console.error('[capture] FAILED:', err);
  process.exit(1);
});
