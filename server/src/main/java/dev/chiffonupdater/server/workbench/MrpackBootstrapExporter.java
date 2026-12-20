package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.config.BrandingConfig;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigWriter;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.mrpack.ChiffonOfficialReleaseSpec;
import dev.chiffonupdater.core.mrpack.ModrinthOfficialUpdaterResolver;
import dev.chiffonupdater.core.mrpack.MrpackBootstrapAssembler;
import dev.chiffonupdater.core.mrpack.MrpackModels;
import dev.chiffonupdater.core.mrpack.MrpackModels.ExportMode;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportRequest;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportResult;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException.ErrorCode;
import dev.chiffonupdater.core.mrpack.MrpackModels.OverrideEntry;
import dev.chiffonupdater.core.mrpack.MrpackModels.ResolvedOfficialUpdater;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * Thin {@code :server} workbench adapter over {@code :core}'s {@link MrpackBootstrapAssembler} and
 * {@link ModrinthOfficialUpdaterResolver}.
 *
 * <p>Defaults strictly to {@link ExportMode#MODRINTH_OFFICIAL} (writing the canonical Modrinth official
 * reference + dual hashes into {@code modrinth.index.json} and zero {@code chiffon-updater*.jar} under
 * {@code overrides/mods/}). Local JAR bundling occurs ONLY when {@link ExportMode#LOCAL_OVERRIDE} is
 * explicitly requested.
 */
public final class MrpackBootstrapExporter {
    public static final String ERR_UNSUPPORTED_ENVIRONMENT = "unsupported_environment";
    public static final String ERR_PROJECT_ID_NOT_CONFIGURED = "project_id_not_configured";
    public static final String ERR_NO_MATCHING_VERSION = "no_matching_version";
    public static final String ERR_UNTRUSTED_METADATA = "untrusted_metadata";
    public static final String ERR_NETWORK_ERROR = "network_error";
    public static final String ERR_LOCAL_JAR_MISSING = "local_jar_missing";
    public static final String ERR_LOCAL_JAR_INCOMPATIBLE = "local_jar_incompatible";
    public static final String ERR_BOOTSTRAP_NOT_INITIALIZED = "bootstrap_not_initialized";

    /**
     * Structured export failure carrying a stable machine error code aligned between
     * {@link #preview(ExportContext)}, {@link #export(ExportContext)}, and the Workbench UI.
     */
    public static final class MrpackExportException extends RuntimeException {
        private final int httpStatus;
        private final String errorCode;

        public MrpackExportException(int httpStatus, String errorCode, String message) {
            this(httpStatus, errorCode, message, null);
        }

        public MrpackExportException(int httpStatus, String errorCode, String message, Throwable cause) {
            super(message, cause);
            this.httpStatus = httpStatus;
            this.errorCode = Objects.requireNonNull(errorCode, "errorCode");
        }

        public int httpStatus() {
            return httpStatus;
        }

        public String errorCode() {
            return errorCode;
        }
    }

    public record ExportContext(
            WorkspaceModels.WorkspaceState workspace,
            URI publicBaseUrl,
            TrustedKey keyA,
            PublicKey keyB,
            Path configuredUpdaterModJarPath,
            String publishedVersionOverride,
            ExportMode mode,
            String requestedOfficialVersion
    ) {
        public ExportContext {
            mode = mode != null ? mode : ExportMode.MODRINTH_OFFICIAL;
        }

        public ExportContext(
                WorkspaceModels.WorkspaceState workspace,
                URI publicBaseUrl,
                TrustedKey keyA,
                PublicKey keyB,
                Path configuredUpdaterModJarPath,
                String publishedVersionOverride
        ) {
            this(workspace, publicBaseUrl, keyA, keyB, configuredUpdaterModJarPath,
                    publishedVersionOverride, ExportMode.MODRINTH_OFFICIAL, null);
        }

        public ExportContext(
                WorkspaceModels.WorkspaceState workspace,
                URI publicBaseUrl,
                TrustedKey keyA,
                PublicKey keyB,
                Path configuredUpdaterModJarPath
        ) {
            this(workspace, publicBaseUrl, keyA, keyB, configuredUpdaterModJarPath,
                    null, ExportMode.MODRINTH_OFFICIAL, null);
        }
    }

    public record ExportedMrpack(
            String filename,
            byte[] zipBytes,
            ExportMode effectiveMode,
            Optional<ResolvedOfficialUpdater> resolvedOfficialUpdater,
            List<String> securityWarnings
    ) {
        public ExportedMrpack {
            Objects.requireNonNull(filename, "filename");
            Objects.requireNonNull(zipBytes, "zipBytes");
            effectiveMode = effectiveMode != null ? effectiveMode : ExportMode.MODRINTH_OFFICIAL;
            resolvedOfficialUpdater = Objects.requireNonNullElse(resolvedOfficialUpdater, Optional.empty());
            securityWarnings = List.copyOf(Objects.requireNonNullElse(securityWarnings, List.of()));
        }
    }

    public record ExportPreview(
            ExportMode mode,
            String mcVersion,
            String loaderType,
            String loaderVersion,
            boolean environmentSupported,
            boolean officialProjectIdConfigured,
            List<String> supportedTargets,
            boolean localJarAvailable,
            String localJarFilename,
            Optional<ResolvedOfficialUpdater> resolvedOfficial,
            String errorCode,
            String errorMessage,
            List<String> securityWarnings,
            boolean exportReady
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("mode", new JsonValue.JsonString(mode.wireValue()));
            obj.put("mc_version", WorkspaceModels.strOrNull(mcVersion));
            obj.put("loader", WorkspaceModels.strOrNull(loaderType));
            obj.put("loader_version", WorkspaceModels.strOrNull(loaderVersion));
            obj.put("environment_supported", JsonValue.JsonBoolean.of(environmentSupported));
            obj.put("official_project_id_configured", JsonValue.JsonBoolean.of(officialProjectIdConfigured));
            obj.put("supported_targets", new JsonValue.JsonArray(
                    supportedTargets.stream().<JsonValue>map(JsonValue.JsonString::new).toList()));
            obj.put("local_jar_available", JsonValue.JsonBoolean.of(localJarAvailable));
            obj.put("local_jar_filename", WorkspaceModels.strOrNull(localJarFilename));
            obj.put("resolved_official", resolvedOfficial.map(ResolvedOfficialUpdater::toPreviewJson)
                    .<JsonValue>map(v -> v).orElse(JsonValue.JsonNull.INSTANCE));
            obj.put("error_code", WorkspaceModels.strOrNull(errorCode));
            obj.put("error_message", WorkspaceModels.strOrNull(errorMessage));
            obj.put("security_warnings", new JsonValue.JsonArray(
                    securityWarnings.stream().<JsonValue>map(JsonValue.JsonString::new).toList()));
            obj.put("export_ready", JsonValue.JsonBoolean.of(exportReady));
            return new JsonValue.JsonObject(obj);
        }
    }

    private final WorkspaceStore store;
    private volatile ModrinthOfficialUpdaterResolver officialResolver;

    public MrpackBootstrapExporter(WorkspaceStore store) {
        this(store, new ModrinthOfficialUpdaterResolver());
    }

    public MrpackBootstrapExporter(WorkspaceStore store, ModrinthOfficialUpdaterResolver officialResolver) {
        this.store = Objects.requireNonNull(store, "store");
        this.officialResolver = Objects.requireNonNull(officialResolver, "officialResolver");
    }

    /**
     * Replaces the resolver in offline unit tests (package-private + test-only hook).
     */
    public void setOfficialResolverForTesting(ModrinthOfficialUpdaterResolver resolver) {
        this.officialResolver = Objects.requireNonNull(resolver, "resolver");
    }

    public ExportPreview preview(ExportContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        WorkspaceModels.WorkspaceState ws = Objects.requireNonNull(ctx.workspace(), "workspace");
        String mcVersion = ws.pack().mcVersion();
        var loaderType = ws.pack().loaderType();
        String loaderVersion = ws.pack().loaderVersion();
        EnvironmentSpec envSpec = EnvironmentSpec.standardized(
                mcVersion,
                new LoaderSpec(loaderType, loaderVersion != null ? loaderVersion : ""),
                OptionalInt.of(ws.pack().effectiveJavaMajor()),
                Optional.empty()
        );
        boolean envSupported = ChiffonOfficialReleaseSpec.isInGameModSupported(envSpec);
        boolean configured = officialResolver.isOfficialProjectIdConfigured();
        List<String> targets = ChiffonOfficialReleaseSpec.supportedTargets().stream()
                .map(ChiffonOfficialReleaseSpec.SupportedTarget::label)
                .toList();

        Path localJar = null;
        String localJarName = null;
        String localJarValidationError = null;
        try {
            localJar = resolveUpdaterModJar(ws, ctx.configuredUpdaterModJarPath());
            if (localJar != null && localJar.getFileName() != null) {
                localJarName = localJar.getFileName().toString();
            }
        } catch (IOException | IllegalArgumentException e) {
            localJarValidationError = e.getMessage();
        }

        List<String> securityWarnings = ctx.mode() == ExportMode.LOCAL_OVERRIDE
                ? List.of(MrpackModels.LOCAL_OVERRIDE_SECURITY_WARNING)
                : List.of();

        // Both modes share the same six-target in-game Mod support matrix. Unsupported environments
        // are rejected before any network resolution or archive assembly.
        if (!envSupported) {
            return new ExportPreview(
                    ctx.mode(), mcVersion, loaderType.jsonValue(), loaderVersion,
                    false, configured, targets, localJar != null, localJarName, Optional.empty(),
                    ERR_UNSUPPORTED_ENVIRONMENT,
                    unsupportedEnvironmentMessage(mcVersion, loaderType.displayName()),
                    securityWarnings, false
            );
        }

        if (ctx.mode() == ExportMode.LOCAL_OVERRIDE) {
            if (localJar == null) {
                if (localJarValidationError != null) {
                    return new ExportPreview(
                            ExportMode.LOCAL_OVERRIDE, mcVersion, loaderType.jsonValue(), loaderVersion,
                            true, configured, targets, false, null, Optional.empty(),
                            ERR_LOCAL_JAR_INCOMPATIBLE,
                            "本地更新器 JAR 校验失败：" + localJarValidationError,
                            securityWarnings, false
                    );
                }
                return new ExportPreview(
                        ExportMode.LOCAL_OVERRIDE, mcVersion, loaderType.jsonValue(), loaderVersion,
                        true, configured, targets, false, null, Optional.empty(),
                        ERR_LOCAL_JAR_MISSING,
                        "已勾选本地离线降级模式，但尚未上传或配置本地 chiffon-updater-*.jar。",
                        securityWarnings, false
                );
            }
            try {
                MrpackBootstrapAssembler.validateChiffonUpdaterJar(localJar, envSpec);
            } catch (IOException | IllegalArgumentException e) {
                return new ExportPreview(
                        ExportMode.LOCAL_OVERRIDE, mcVersion, loaderType.jsonValue(), loaderVersion,
                        true, configured, targets, false, localJarName, Optional.empty(),
                        ERR_LOCAL_JAR_INCOMPATIBLE,
                        "本地更新器 JAR 与当前工作区不兼容：" + e.getMessage(),
                        securityWarnings, false
                );
            }
            boolean ready = ctx.publicBaseUrl() != null && ctx.keyA() != null;
            return new ExportPreview(
                    ExportMode.LOCAL_OVERRIDE, mcVersion, loaderType.jsonValue(), loaderVersion,
                    true, configured, targets, true, localJarName, Optional.empty(),
                    ready ? null : ERR_BOOTSTRAP_NOT_INITIALIZED,
                    ready ? null : "请先在「首次配置向导」中填写对外更新地址并初始化签名密钥。",
                    securityWarnings, ready
            );
        }

        // Default MODRINTH_OFFICIAL mode preview
        try {
            String mirrorHost = resolveWhitelistedMirrorHost(ws.setup().modrinthMirrorHost());
            ResolvedOfficialUpdater resolved = officialResolver.resolve(
                    mcVersion, loaderType, ctx.requestedOfficialVersion(), mirrorHost
            );
            boolean ready = ctx.publicBaseUrl() != null && ctx.keyA() != null;
            return new ExportPreview(
                    ExportMode.MODRINTH_OFFICIAL, mcVersion, loaderType.jsonValue(), loaderVersion,
                    true, configured, targets, localJar != null, localJarName,
                    Optional.of(resolved),
                    ready ? null : ERR_BOOTSTRAP_NOT_INITIALIZED,
                    ready ? null : "请先在「首次配置向导」中填写对外更新地址并初始化签名密钥。",
                    List.of(), ready
            );
        } catch (OfficialUpdaterResolutionException ex) {
            return new ExportPreview(
                    ExportMode.MODRINTH_OFFICIAL, mcVersion, loaderType.jsonValue(), loaderVersion,
                    true, configured, targets, localJar != null, localJarName,
                    Optional.empty(),
                    ex.errorCode().name().toLowerCase(Locale.ROOT),
                    ex.getMessage(),
                    List.of(), false
            );
        }
    }

    public ExportedMrpack export(ExportContext ctx) throws IOException {
        Objects.requireNonNull(ctx, "ctx");
        WorkspaceModels.WorkspaceState ws = Objects.requireNonNull(ctx.workspace(), "workspace");
        EnvironmentSpec envSpec = EnvironmentSpec.standardized(
                ws.pack().mcVersion(),
                new LoaderSpec(ws.pack().loaderType(), ws.pack().loaderVersion() != null ? ws.pack().loaderVersion() : ""),
                OptionalInt.of(ws.pack().effectiveJavaMajor()),
                Optional.empty()
        );
        if (!ChiffonOfficialReleaseSpec.isInGameModSupported(envSpec)) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNSUPPORTED_ENVIRONMENT,
                    unsupportedEnvironmentMessage(ws.pack().mcVersion(), ws.pack().loaderType().displayName())
            );
        }
        if (ctx.publicBaseUrl() == null) {
            throw new MrpackExportException(409, ERR_BOOTSTRAP_NOT_INITIALIZED,
                    "public_base_url must be configured before exporting .mrpack");
        }
        if (ctx.keyA() == null) {
            throw new MrpackExportException(409, ERR_BOOTSTRAP_NOT_INITIALIZED,
                    "Key A public key must be configured before exporting .mrpack");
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

        String effectiveVersion = (ctx.publishedVersionOverride() != null && !ctx.publishedVersionOverride().isBlank())
                ? ctx.publishedVersionOverride().trim()
                : ws.pack().version();

        List<OverrideEntry> extraOverrides = collectExtraOverrides(ws);

        ResolvedOfficialUpdater officialUpdater = null;
        Path localJarPath = null;
        if (ctx.mode() == ExportMode.MODRINTH_OFFICIAL) {
            String mirrorHost = resolveWhitelistedMirrorHost(ws.setup().modrinthMirrorHost());
            officialUpdater = officialResolver.resolve(
                    ws.pack().mcVersion(), ws.pack().loaderType(), ctx.requestedOfficialVersion(), mirrorHost
            );
        } else {
            try {
                localJarPath = resolveUpdaterModJar(ws, ctx.configuredUpdaterModJarPath());
            } catch (IOException | IllegalArgumentException e) {
                throw new MrpackExportException(409, ERR_LOCAL_JAR_INCOMPATIBLE,
                        "Local updater JAR validation failed: " + e.getMessage(), e);
            }
            if (localJarPath == null) {
                throw new MrpackExportException(409, ERR_LOCAL_JAR_MISSING,
                        "LOCAL_OVERRIDE export requires an uploaded or configured local chiffon-updater-*.jar");
            }
            try {
                MrpackBootstrapAssembler.validateChiffonUpdaterJar(localJarPath, envSpec);
            } catch (IOException | IllegalArgumentException e) {
                throw new MrpackExportException(409, ERR_LOCAL_JAR_INCOMPATIBLE,
                        "Local updater JAR is incompatible with workspace environment: " + e.getMessage(), e);
            }
        }

        MrpackExportResult assembled = MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                ws.pack().name(),
                effectiveVersion,
                "Chiffon Updater bootstrap modpack for " + ws.pack().name(),
                envSpec,
                updaterConfigBytes,
                extraOverrides,
                ctx.mode(),
                officialUpdater,
                localJarPath
        ));

        return new ExportedMrpack(
                assembled.filename(),
                assembled.zipBytes(),
                assembled.effectiveMode(),
                assembled.resolvedOfficialUpdater(),
                assembled.securityWarnings()
        );
    }

    private List<OverrideEntry> collectExtraOverrides(WorkspaceModels.WorkspaceState ws) {
        List<OverrideEntry> overrides = new ArrayList<>();
        addBrandingOverrideIfPresent(overrides, ws.branding().logoAssetRelPath());
        addBrandingOverrideIfPresent(overrides, ws.branding().iconAssetRelPath());
        for (String img : ws.branding().slideshowImages()) {
            addBrandingOverrideIfPresent(overrides, img);
        }

        // Manually un-ignored client-protected overrides (e.g. options.txt) & optional FancyMenu/Drippy base configs
        for (WorkspaceModels.WorkspaceConfigEntry cfg : ws.configs()) {
            if (cfg.strategy() == WorkspaceModels.ConfigSyncStrategy.EXCLUDE || cfg.assetRelPath() == null) {
                continue;
            }
            boolean includeInMrpackOverride = "mrpack_override".equalsIgnoreCase(cfg.deliveryChannel())
                    || cfg.relativePath().toLowerCase(Locale.ROOT).startsWith("config/fancymenu/")
                    || cfg.relativePath().toLowerCase(Locale.ROOT).startsWith("config/drippyloadingscreen/");
            if (!includeInMrpackOverride) {
                continue;
            }
            Path assetFile = store.resolveAssetPath(cfg.assetRelPath());
            if (Files.isRegularFile(assetFile, LinkOption.NOFOLLOW_LINKS)) {
                overrides.add(OverrideEntry.ofFile(cfg.relativePath(), assetFile));
            }
        }
        return overrides;
    }

    private static String resolveWhitelistedMirrorHost(String rawMirror) {
        if (rawMirror == null || rawMirror.isBlank()) {
            return null;
        }
        String trimmed = rawMirror.trim().toLowerCase(Locale.ROOT);
        if (trimmed.startsWith("https://")) {
            try {
                String h = URI.create(trimmed).getHost();
                if (h != null) {
                    trimmed = h.toLowerCase(Locale.ROOT);
                }
            } catch (IllegalArgumentException ignored) {
                return null;
            }
        }
        return ModrinthClientConfig.KNOWN_MODRINTH_MIRROR_HOSTS.contains(trimmed) ? trimmed : null;
    }

    private Path resolveUpdaterModJar(WorkspaceModels.WorkspaceState ws, Path configuredPath) throws IOException {
        if (ws.setup().updaterModAssetRelPath() != null && !ws.setup().updaterModAssetRelPath().isBlank()) {
            Path p = store.resolveAssetPath(ws.setup().updaterModAssetRelPath());
            if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                MrpackBootstrapAssembler.validateChiffonUpdaterJar(p);
                return p;
            }
        }
        if (configuredPath != null && Files.isRegularFile(configuredPath, LinkOption.NOFOLLOW_LINKS)) {
            MrpackBootstrapAssembler.validateChiffonUpdaterJar(configuredPath);
            return configuredPath;
        }
        return null;
    }

    private static String unsupportedEnvironmentMessage(String mcVersion, String loaderDisplayName) {
        String mcLabel = (mcVersion == null || mcVersion.isBlank()) ? "unknown" : mcVersion.trim();
        String loaderLabel = (loaderDisplayName == null || loaderDisplayName.isBlank())
                ? "Unknown"
                : loaderDisplayName;
        return "In-game Chiffon Updater Mod does not support MC " + mcLabel + " (" + loaderLabel + "). "
                + "Supported in-game Mod matrix: " + ChiffonOfficialReleaseSpec.supportedTargetsSummary() + ". "
                + "Legacy or Vanilla environments require the upcoming standalone Chiffon Launcher.";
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

    private void addBrandingOverrideIfPresent(List<OverrideEntry> overrides, String assetRelPath) {
        if (assetRelPath == null || assetRelPath.isBlank()) {
            return;
        }
        Path p = store.resolveAssetPath(assetRelPath);
        if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
            overrides.add(OverrideEntry.ofFile("config/chiffon-updater/" + p.getFileName().toString(), p));
        }
    }
}
