package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.config.BrandingConfig;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigWriter;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Pure Java 21 {@link ZipOutputStream} exporter generating a standard Modrinth {@code .mrpack}
 * player one-click bootstrap archive:
 * <ul>
 *   <li>{@code modrinth.index.json} (Minecraft + NeoForge dependency declaration)</li>
 *   <li>{@code overrides/config/chiffon-updater.json} (validated via {@link UpdaterConfigWriter}, auto-populated
 *       with {@code release_url}, Key A, Key B, {@code allow_signed_http}, {@code allow_offline_fallback},
 *       {@code allowed_hosts}, {@code branding}, and {@code background})</li>
 *   <li>{@code overrides/mods/<chiffon-updater.jar>} (loaded from configured server path or workspace {@code assets/updater-mod/})</li>
 *   <li>Optional first-screen overrides (logo/icon/slideshow images and manually un-ignored {@code options.txt})</li>
 * </ul>
 */
public final class MrpackBootstrapExporter {
    public record ExportContext(
            WorkspaceModels.WorkspaceState workspace,
            URI publicBaseUrl,
            TrustedKey keyA,
            PublicKey keyB,
            Path configuredUpdaterModJarPath,
            String publishedVersionOverride
    ) {
        public ExportContext(
                WorkspaceModels.WorkspaceState workspace,
                URI publicBaseUrl,
                TrustedKey keyA,
                PublicKey keyB,
                Path configuredUpdaterModJarPath
        ) {
            this(workspace, publicBaseUrl, keyA, keyB, configuredUpdaterModJarPath, null);
        }
    }

    public record ExportedMrpack(
            String filename,
            byte[] zipBytes
    ) {
    }

    private final WorkspaceStore store;

    public MrpackBootstrapExporter(WorkspaceStore store) {
        this.store = Objects.requireNonNull(store, "store");
    }

    public ExportedMrpack export(ExportContext ctx) throws IOException {
        Objects.requireNonNull(ctx, "ctx");
        WorkspaceModels.WorkspaceState ws = Objects.requireNonNull(ctx.workspace(), "workspace");
        if (ctx.publicBaseUrl() == null) {
            throw new IllegalStateException("public_base_url must be configured before exporting .mrpack");
        }
        if (ctx.keyA() == null) {
            throw new IllegalStateException("Key A public key must be configured before exporting .mrpack");
        }

        String baseStr = ctx.publicBaseUrl().toASCIIString();
        while (baseStr.endsWith("/") && baseStr.length() > "http://a".length()) {
            baseStr = baseStr.substring(0, baseStr.length() - 1);
        }
        URI packBase = URI.create(baseStr + "/pack");
        URI releaseUrl = PackUrlEncoder.resolveRelative(packBase, "release.json");
        URI verifyUrl = URI.create(baseStr + "/pack/handshake");
        boolean allowSignedHttp = "http".equalsIgnoreCase(ctx.publicBaseUrl().getScheme());

        ModrinthClientConfig mrConfig = (ws.setup().modrinthMirrorHost() != null && !ws.setup().modrinthMirrorHost().isBlank())
                ? ModrinthClientConfig.withMirror(ws.setup().modrinthMirrorHost(), ws.setup().modrinthRewriteDownloads())
                : ModrinthClientConfig.defaults();

        List<String> allowedHosts = WorkspacePublisher.collectAllowedHosts(
                ctx.publicBaseUrl(), mrConfig, ws.branding().ffmpegConfig(), ws.branding().mcefRuntimeConfig()
        );

        VerifyConfig verifyCfg = ctx.keyB() != null
                ? VerifyConfig.of(verifyUrl, ctx.keyB(), false)
                : VerifyConfig.DISABLED;

        BrandingConfig brandingCfg = buildBrandingConfig(ws);
        BackgroundConfig bgCfg = buildBackgroundConfig(ws);
        ThemeConfig themeCfg = new ThemeConfig(ws.branding().themeAccent());

        UpdaterConfig updaterConfig = new UpdaterConfig(
                UpdaterConfig.CURRENT_CONFIG_VERSION,
                ws.pack().name(),
                releaseUrl,
                List.of(ctx.keyA()),
                allowedHosts,
                List.of(),
                UpdaterConfig.DEFAULT_CONCURRENCY,
                ws.hasAnyOptionalContent(),
                themeCfg,
                true,
                ws.pack().channel(),
                verifyCfg,
                List.of(),
                bgCfg,
                brandingCfg,
                Optional.ofNullable(ws.pack().packId()),
                allowSignedHttp,
                ws.setup().allowOfflineFallback()
        );
        byte[] updaterConfigBytes = UpdaterConfigWriter.toValidatedPrettyBytes(updaterConfig);

        // Locate chiffon-updater mod JAR (workspace uploaded asset takes precedence, fallback to ServerConfig path)
        Path modJarPath = resolveUpdaterModJar(ws, ctx.configuredUpdaterModJarPath());

        String effectiveVersion = (ctx.publishedVersionOverride() != null && !ctx.publishedVersionOverride().isBlank())
                ? ctx.publishedVersionOverride().trim()
                : ws.pack().version();
        byte[] indexJsonBytes = buildModrinthIndexJson(ws, effectiveVersion);

        ByteArrayOutputStream baos = new ByteArrayOutputStream(64 * 1024);
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            writeBytesEntry(zos, "modrinth.index.json", indexJsonBytes);
            writeBytesEntry(zos, "overrides/config/chiffon-updater.json", updaterConfigBytes);

            if (modJarPath != null) {
                String jarName = WorkspaceStore.sanitizeFilename(modJarPath.getFileName().toString());
                writeFileEntry(zos, "overrides/mods/" + jarName, modJarPath);
            }

            // First-screen branding images (logo, icon, slideshow)
            writeBrandingOverrideIfPresent(zos, ws.branding().logoAssetRelPath());
            writeBrandingOverrideIfPresent(zos, ws.branding().iconAssetRelPath());
            for (String img : ws.branding().slideshowImages()) {
                writeBrandingOverrideIfPresent(zos, img);
            }

            // Manually un-ignored client-protected overrides (e.g. options.txt) & optional FancyMenu/Drippy base configs
            for (WorkspaceModels.WorkspaceConfigEntry cfg : ws.configs()) {
                if (cfg.strategy() == WorkspaceModels.ConfigSyncStrategy.EXCLUDE || cfg.assetRelPath() == null) {
                    continue;
                }
                boolean includeInMrpackOverride = "mrpack_override".equalsIgnoreCase(cfg.deliveryChannel())
                        || cfg.relativePath().toLowerCase(java.util.Locale.ROOT).startsWith("config/fancymenu/")
                        || cfg.relativePath().toLowerCase(java.util.Locale.ROOT).startsWith("config/drippyloadingscreen/");
                if (!includeInMrpackOverride) {
                    continue;
                }
                Path assetFile = store.resolveAssetPath(cfg.assetRelPath());
                if (Files.isRegularFile(assetFile, LinkOption.NOFOLLOW_LINKS)) {
                    writeFileEntry(zos, "overrides/" + cfg.relativePath(), assetFile);
                }
            }
        }

        // P2-04: Preserve clean ASCII portion; avoid ugly leading underscores like "______Ver5.3"
        String safePack = ws.pack().name()
                .replaceAll("[^A-Za-z0-9._-]+", "_")
                .replaceAll("^[_.-]+|[_.-]+$", "");
        if (safePack.isBlank() || !safePack.matches(".*[A-Za-z0-9].*")) {
            safePack = "chiffon-modpack";
        }
        String safeVer = effectiveVersion
                .replaceAll("[^A-Za-z0-9._-]+", "_")
                .replaceAll("^[_.-]+|[_.-]+$", "");
        if (safeVer.isBlank()) {
            safeVer = "1.0.0";
        }
        String outName = safePack + "-" + safeVer + ".mrpack";
        return new ExportedMrpack(outName, baos.toByteArray());
    }

    private Path resolveUpdaterModJar(WorkspaceModels.WorkspaceState ws, Path configuredPath) throws IOException {
        if (ws.setup().updaterModAssetRelPath() != null && !ws.setup().updaterModAssetRelPath().isBlank()) {
            Path p = store.resolveAssetPath(ws.setup().updaterModAssetRelPath());
            if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                WorkspaceStore.assertZipMagic(p, p.getFileName().toString());
                return p;
            }
        }
        if (configuredPath != null && Files.isRegularFile(configuredPath, LinkOption.NOFOLLOW_LINKS)) {
            WorkspaceStore.assertZipMagic(configuredPath, configuredPath.getFileName().toString());
            return configuredPath;
        }
        return null;
    }

    private BrandingConfig buildBrandingConfig(WorkspaceModels.WorkspaceState ws) {
        Optional<String> icon = assetFilenameOptional(ws.branding().iconAssetRelPath());
        Optional<String> logo = assetFilenameOptional(ws.branding().logoAssetRelPath());
        if (icon.isEmpty() && logo.isEmpty()) {
            return BrandingConfig.EMPTY;
        }
        return new BrandingConfig(icon, logo);
    }

    private BackgroundConfig buildBackgroundConfig(WorkspaceModels.WorkspaceState ws) {
        Optional<BackgroundConfig.PrimaryMcefConfig> primary = Optional.empty();
        if (ws.branding().backgroundMode() == WorkspaceModels.BackgroundMode.WEB) {
            if ("remote_url".equalsIgnoreCase(ws.branding().webMode())
                    && ws.branding().webRemoteUrl() != null && !ws.branding().webRemoteUrl().isBlank()) {
                primary = Optional.of(new BackgroundConfig.PrimaryMcefConfig(
                        BackgroundConfig.PrimaryMcefConfig.TYPE_MCEF,
                        BackgroundConfig.McefMode.REMOTE_URL,
                        null,
                        URI.create(ws.branding().webRemoteUrl().trim()),
                        ws.branding().webMuted(),
                        ws.branding().webFpsLimit()
                ));
            } else if (ws.branding().webEntry() != null && !ws.branding().webEntry().isBlank()) {
                primary = Optional.of(new BackgroundConfig.PrimaryMcefConfig(
                        BackgroundConfig.PrimaryMcefConfig.TYPE_MCEF,
                        BackgroundConfig.McefMode.LOCAL_HTML,
                        ws.branding().webEntry().trim(),
                        null,
                        ws.branding().webMuted(),
                        ws.branding().webFpsLimit()
                ));
            }
        }

        List<String> slideNames = new ArrayList<>();
        for (String rel : ws.branding().slideshowImages()) {
            assetFilenameOptional(rel).ifPresent(slideNames::add);
        }
        Optional<BackgroundConfig.FallbackSlideshowConfig> fallback = slideNames.isEmpty()
                ? Optional.empty()
                : Optional.of(new BackgroundConfig.FallbackSlideshowConfig(
                        BackgroundConfig.FallbackSlideshowConfig.TYPE_SLIDESHOW,
                        slideNames,
                        ws.branding().slideshowIntervalSeconds(),
                        ws.branding().slideshowFadeMs()
                ));
        return new BackgroundConfig(primary, fallback);
    }

    private Optional<String> assetFilenameOptional(String assetRelPath) {
        if (assetRelPath == null || assetRelPath.isBlank()) {
            return Optional.empty();
        }
        Path p = store.resolveAssetPath(assetRelPath);
        if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        return Optional.of(p.getFileName().toString());
    }

    private void writeBrandingOverrideIfPresent(ZipOutputStream zos, String assetRelPath) throws IOException {
        if (assetRelPath == null || assetRelPath.isBlank()) {
            return;
        }
        Path p = store.resolveAssetPath(assetRelPath);
        if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
            writeFileEntry(zos, "overrides/config/chiffon-updater/" + p.getFileName().toString(), p);
        }
    }

    private static byte[] buildModrinthIndexJson(WorkspaceModels.WorkspaceState ws, String effectiveVersion) {
        Map<String, JsonValue> deps = new LinkedHashMap<>();
        deps.put("minecraft", new JsonValue.JsonString(ws.pack().mcVersion()));
        String loaderDepKey = ws.pack().loaderType().mrpackDependencyKey();
        String loaderVersion = ws.pack().loaderVersion();
        if (loaderDepKey != null && loaderVersion != null && !loaderVersion.isBlank()) {
            deps.put(loaderDepKey, new JsonValue.JsonString(loaderVersion));
        }

        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("formatVersion", JsonValue.JsonNumber.of(1));
        root.put("game", new JsonValue.JsonString("minecraft"));
        root.put("versionId", new JsonValue.JsonString(effectiveVersion));
        root.put("name", new JsonValue.JsonString(ws.pack().name()));
        root.put("summary", new JsonValue.JsonString("Chiffon Updater bootstrap modpack for " + ws.pack().name()));
        root.put("files", new JsonValue.JsonArray(List.of()));
        root.put("dependencies", new JsonValue.JsonObject(deps));
        return JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root));
    }

    private static void writeBytesEntry(ZipOutputStream zos, String entryName, byte[] data) throws IOException {
        ZipEntry ze = new ZipEntry(entryName);
        ze.setTime(0L);
        zos.putNextEntry(ze);
        zos.write(data);
        zos.closeEntry();
    }

    private static void writeFileEntry(ZipOutputStream zos, String entryName, Path file) throws IOException {
        ZipEntry ze = new ZipEntry(entryName);
        ze.setTime(0L);
        zos.putNextEntry(ze);
        byte[] buf = new byte[16 * 1024];
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buf)) != -1) {
                zos.write(buf, 0, n);
            }
        }
        zos.closeEntry();
    }
}
