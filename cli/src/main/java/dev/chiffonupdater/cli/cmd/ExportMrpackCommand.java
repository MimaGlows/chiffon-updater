package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.config.BrandingConfig;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.UpdaterConfigWriter;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.mrpack.ChiffonOfficialReleaseSpec;
import dev.chiffonupdater.core.mrpack.ModrinthOfficialUpdaterResolver;
import dev.chiffonupdater.core.mrpack.MrpackBootstrapAssembler;
import dev.chiffonupdater.core.mrpack.MrpackModels.ExportMode;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportRequest;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportResult;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException;
import dev.chiffonupdater.core.mrpack.MrpackModels.OverrideEntry;
import dev.chiffonupdater.core.mrpack.MrpackModels.ResolvedOfficialUpdater;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;

/**
 * {@code chiffon-updater-tools export-mrpack}:
 * exports a player one-click {@code .mrpack} bootstrap archive using {@code :core}'s
 * {@link MrpackBootstrapAssembler} and {@link ModrinthOfficialUpdaterResolver} (100% parity with
 * the standalone Workbench).
 *
 * <p>Defaults strictly to {@link ExportMode#MODRINTH_OFFICIAL} (canonical Modrinth CDN URL + dual
 * hashes in {@code modrinth.index.json}, zero local JAR under {@code overrides/mods/}). Local JAR
 * bundling is ONLY enabled when {@code --allow-local-updater-jar <path>} is explicitly supplied.
 */
public final class ExportMrpackCommand {
    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--config",
            "--release",
            "--pack-name",
            "--pack-version",
            "--summary",
            "--release-url",
            "--public-key",
            "--key-id",
            "--allowed-host",
            "--verify-url",
            "--verify-public-key",
            "--mc-version",
            "--loader",
            "--loader-version",
            "--out",
            "--out-dir",
            "--override",
            "--updater-version",
            "--modrinth-mirror",
            "--allow-local-updater-jar"
    );

    private static final Set<String> BOOLEAN_FLAGS = Set.of(
            "--verify-required",
            "--allow-signed-http",
            "--allow-loopback-http"
    );

    private ExportMrpackCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out, PrintStream err) throws IOException {
        execute(rawArgs, out, err, new ModrinthOfficialUpdaterResolver());
    }

    static void execute(
            String[] rawArgs,
            PrintStream out,
            PrintStream err,
            ModrinthOfficialUpdaterResolver officialResolver
    ) throws IOException {
        Objects.requireNonNull(officialResolver, "officialResolver");
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        boolean allowLoopbackHttp = args.hasFlag("--allow-loopback-http");

        // 1. Optional release.json metadata shortcut
        ReleaseMeta releaseMeta = null;
        Optional<Path> releaseOpt = args.getOptionalPath("--release");
        if (releaseOpt.isPresent()) {
            releaseMeta = parseReleaseMeta(releaseOpt.get());
        }

        // 2. Load or construct UpdaterConfig bytes
        UpdaterConfig loadedConfig = null;
        Optional<Path> configOpt = args.getOptionalPath("--config");
        if (configOpt.isPresent()) {
            try {
                loadedConfig = allowLoopbackHttp
                        ? UpdaterConfigLoader.loadAllowingLoopbackHttp(configOpt.get())
                        : UpdaterConfigLoader.load(configOpt.get());
            } catch (ConfigValidationException e) {
                throw CliException.failure("Invalid --config file: " + e.getMessage(), e);
            }
        }

        String packName = args.getOptional("--pack-name")
                .orElse(loadedConfig != null ? loadedConfig.packName() : null);
        if (packName == null || packName.isBlank()) {
            throw CliException.usage("Missing --pack-name <name> (or provide --config <chiffon-updater.json>)");
        }
        packName = packName.trim();

        String packVersion = args.getOptional("--pack-version")
                .orElse(releaseMeta != null && releaseMeta.version() != null ? releaseMeta.version() : "1.0.0");
        String summary = args.getOptional("--summary").orElse(null);

        UpdaterConfig effectiveConfig = buildEffectiveUpdaterConfig(args, loadedConfig, packName, allowLoopbackHttp);
        byte[] updaterConfigBytes;
        try {
            if (allowLoopbackHttp && "http".equalsIgnoreCase(effectiveConfig.releaseUrl().getScheme())
                    && !effectiveConfig.allowSignedHttp()) {
                updaterConfigBytes = JsonWriter.writePrettyBytes(UpdaterConfigWriter.toJsonObject(effectiveConfig));
            } else {
                updaterConfigBytes = UpdaterConfigWriter.toValidatedPrettyBytes(effectiveConfig);
            }
        } catch (ConfigValidationException e) {
            throw CliException.failure("Generated config/chiffon-updater.json failed validation: " + e.getMessage(), e);
        }

        // 3. Resolve target EnvironmentSpec
        String mcVersion = args.getOptional("--mc-version")
                .orElse(releaseMeta != null ? releaseMeta.mcVersion() : null);
        if (mcVersion == null || mcVersion.isBlank()) {
            throw CliException.usage("Missing --mc-version <ver> (or provide --release <release.json>)");
        }

        String loaderRaw = args.getOptional("--loader")
                .orElse(releaseMeta != null ? releaseMeta.loaderType() : null);
        if (loaderRaw == null || loaderRaw.isBlank()) {
            throw CliException.usage("Missing --loader <neoforge|fabric|forge|vanilla> (or provide --release <release.json>)");
        }
        ModLoaderType loaderType;
        try {
            loaderType = ModLoaderType.parseDeclared(loaderRaw);
        } catch (IllegalArgumentException e) {
            throw CliException.usage(e.getMessage());
        }

        String loaderVersion = args.getOptional("--loader-version")
                .orElse(releaseMeta != null ? releaseMeta.loaderVersion() : "");
        if (loaderType.requiresLoaderVersion() && (loaderVersion == null || loaderVersion.isBlank())) {
            throw CliException.usage("Missing --loader-version <ver> for loader " + loaderType.displayName());
        }
        if (loaderType == ModLoaderType.VANILLA) {
            loaderVersion = "";
        }

        int javaMajor = (releaseMeta != null && releaseMeta.javaMajor() != null)
                ? releaseMeta.javaMajor()
                : EnvironmentSpec.inferDefaultJavaMajor(mcVersion);
        EnvironmentSpec envSpec = EnvironmentSpec.standardized(
                mcVersion.trim(),
                new LoaderSpec(loaderType, loaderVersion != null ? loaderVersion.trim() : ""),
                OptionalInt.of(javaMajor),
                Optional.empty()
        );

        // 4. Parse extra --override relPath=localFile entries
        List<OverrideEntry> extraOverrides = parseOverrides(args.getAll("--override"));

        // 5. Resolve export mode (strictly MODRINTH_OFFICIAL unless --allow-local-updater-jar is explicitly passed)
        Optional<Path> localJarOpt = args.getOptionalPath("--allow-local-updater-jar");
        ExportMode mode = localJarOpt.isPresent() ? ExportMode.LOCAL_OVERRIDE : ExportMode.MODRINTH_OFFICIAL;

        ResolvedOfficialUpdater officialUpdater = null;
        Path localJarPath = null;
        if (mode == ExportMode.MODRINTH_OFFICIAL) {
            String requestedUpdaterVer = args.getOptional("--updater-version").orElse(null);
            String mirrorHost = args.getOptional("--modrinth-mirror").orElse(null);
            try {
                officialUpdater = officialResolver.resolve(envSpec, requestedUpdaterVer, mirrorHost);
            } catch (OfficialUpdaterResolutionException e) {
                throw CliException.failure("[" + e.errorCode().name() + "] " + e.getMessage(), e);
            }
        } else {
            if (!ChiffonOfficialReleaseSpec.isInGameModSupported(envSpec)) {
                throw CliException.failure("[UNSUPPORTED_ENVIRONMENT] In-game Chiffon Updater Mod does not support MC "
                        + envSpec.minecraft().orElse("unknown") + " (" + loaderType.displayName() + "). "
                        + "Supported in-game Mod matrix: " + ChiffonOfficialReleaseSpec.supportedTargetsSummary() + ". "
                        + "Legacy or Vanilla environments require the upcoming standalone Chiffon Launcher.");
            }
            localJarPath = localJarOpt.get().toAbsolutePath().normalize();
        }

        // 6. Assemble .mrpack via :core MrpackBootstrapAssembler
        MrpackExportResult result;
        try {
            result = MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                    packName,
                    packVersion,
                    summary,
                    envSpec,
                    updaterConfigBytes,
                    extraOverrides,
                    mode,
                    officialUpdater,
                    localJarPath
            ));
        } catch (IllegalArgumentException e) {
            throw CliException.failure("Failed to assemble .mrpack: " + e.getMessage(), e);
        }

        Path outFile = resolveOutputFile(args, result.filename());
        AtomicFileOps.writeAtomically(outFile, result.zipBytes());

        // 7. Emit prominent security warnings to stderr for LOCAL_OVERRIDE
        if (!result.securityWarnings().isEmpty()) {
            err.println("========================================================================");
            for (String warning : result.securityWarnings()) {
                err.println("WARNING: " + warning);
            }
            err.println("========================================================================");
        }

        out.println("Exported Chiffon Updater .mrpack bootstrap archive:");
        out.println("  output_file : " + outFile);
        out.println("  mode        : " + result.effectiveMode().wireValue());
        out.println("  pack        : " + packName + " " + packVersion);
        out.println("  environment : MC " + mcVersion.trim() + " / " + loaderType.displayName()
                + (loaderVersion != null && !loaderVersion.isBlank() ? (" " + loaderVersion.trim()) : ""));
        if (result.resolvedOfficialUpdater().isPresent()) {
            ResolvedOfficialUpdater off = result.resolvedOfficialUpdater().get();
            out.println("  updater_ver : " + off.versionNumber() + " (" + off.filename() + ")");
            out.println("  updater_sha : " + off.sha512());
            out.println("  source      : " + off.metadataSource());
        } else if (localJarPath != null) {
            out.println("  local_jar   : " + localJarPath + " (UNVERIFIED BY MODRINTH)");
        }
    }

    private static UpdaterConfig buildEffectiveUpdaterConfig(
            CliArgs args,
            UpdaterConfig loadedConfig,
            String packName,
            boolean allowLoopbackHttp
    ) throws IOException {
        if (loadedConfig != null
                && args.getOptional("--release-url").isEmpty()
                && args.getOptional("--public-key").isEmpty()
                && args.getAll("--allowed-host").isEmpty()
                && args.getOptional("--verify-url").isEmpty()
                && args.getOptional("--verify-public-key").isEmpty()
                && !args.hasFlag("--allow-signed-http")
                && packName.equals(loadedConfig.packName())) {
            return loadedConfig;
        }

        String releaseUrlRaw = args.getOptional("--release-url")
                .orElse(loadedConfig != null ? loadedConfig.releaseUrl().toASCIIString() : null);
        if (releaseUrlRaw == null || releaseUrlRaw.isBlank()) {
            throw CliException.usage("Missing --release-url <https://...> (or provide --config <chiffon-updater.json>)");
        }
        boolean allowSignedHttp = args.hasFlag("--allow-signed-http")
                || (loadedConfig != null && loadedConfig.allowSignedHttp());
        URI releaseUrl = parseUrl(releaseUrlRaw, "--release-url", allowLoopbackHttp || allowSignedHttp);

        List<TrustedKey> trustedKeys;
        Optional<String> pubOpt = args.getOptional("--public-key");
        if (pubOpt.isPresent()) {
            PublicKey pub = KeyFiles.readPublicKeyOrBase64(pubOpt.get());
            String keyId = args.getOptional("--key-id")
                    .map(KeyFiles::validateKeyId)
                    .orElse("key-" + Ed25519Keys.shortFingerprint(pub).substring(0, 8));
            trustedKeys = List.of(TrustedKey.of(keyId, pub));
        } else if (loadedConfig != null && !loadedConfig.trustedKeys().isEmpty()) {
            trustedKeys = loadedConfig.trustedKeys();
        } else {
            throw CliException.usage("Missing --public-key <keyA.pub-or-base64> (or provide --config <chiffon-updater.json>)");
        }

        Set<String> allowedHosts = new LinkedHashSet<>();
        if (loadedConfig != null) {
            allowedHosts.addAll(loadedConfig.allowedHosts());
        }
        for (String h : args.getAll("--allowed-host")) {
            try {
                allowedHosts.add(HostPolicy.normalizeAndValidateHost(h));
            } catch (IllegalArgumentException e) {
                throw CliException.usage("Invalid --allowed-host '" + h + "': " + e.getMessage());
            }
        }
        if (releaseUrl.getHost() != null) {
            allowedHosts.add(HostPolicy.normalizeAndValidateHost(releaseUrl.getHost()));
        }
        allowedHosts.add("cdn.modrinth.com");

        VerifyConfig verifyCfg = resolveVerifyConfig(args, loadedConfig, allowLoopbackHttp || allowSignedHttp);

        return new UpdaterConfig(
                UpdaterConfig.CURRENT_CONFIG_VERSION,
                packName,
                releaseUrl,
                trustedKeys,
                List.copyOf(allowedHosts),
                loadedConfig != null ? loadedConfig.mirrors() : List.of(),
                loadedConfig != null ? loadedConfig.concurrency() : UpdaterConfig.DEFAULT_CONCURRENCY,
                loadedConfig != null && loadedConfig.optionalGroups(),
                loadedConfig != null ? loadedConfig.theme() : ThemeConfig.DEFAULT,
                loadedConfig == null || loadedConfig.restartAfterUpdate(),
                loadedConfig != null ? loadedConfig.channel() : "stable",
                verifyCfg,
                loadedConfig != null ? loadedConfig.mirrorSpecs() : List.of(),
                loadedConfig != null ? loadedConfig.background() : BackgroundConfig.EMPTY,
                loadedConfig != null ? loadedConfig.branding() : BrandingConfig.EMPTY,
                loadedConfig != null ? loadedConfig.packId() : Optional.empty(),
                allowSignedHttp,
                loadedConfig != null && loadedConfig.allowOfflineFallback()
        );
    }

    private static VerifyConfig resolveVerifyConfig(
            CliArgs args,
            UpdaterConfig loadedConfig,
            boolean allowHttp
    ) throws IOException {
        Optional<String> urlOpt = args.getOptional("--verify-url");
        Optional<String> keyOpt = args.getOptional("--verify-public-key");
        boolean flagRequired = args.hasFlag("--verify-required");

        if (urlOpt.isPresent() || keyOpt.isPresent()) {
            if (urlOpt.isEmpty() || keyOpt.isEmpty()) {
                throw CliException.usage("--verify-url and --verify-public-key must be provided together");
            }
            URI vUri = parseUrl(urlOpt.get(), "--verify-url", allowHttp);
            PublicKey vKey = KeyFiles.readPublicKeyOrBase64(keyOpt.get());
            return VerifyConfig.of(vUri, vKey, flagRequired);
        }
        if (loadedConfig != null && loadedConfig.verify().isConfigured()) {
            VerifyConfig base = loadedConfig.verify();
            return VerifyConfig.of(
                    base.verifyUrl().orElseThrow(),
                    base.verifyPublicKey().orElseThrow(),
                    flagRequired || base.verifyRequired()
            );
        }
        if (flagRequired) {
            throw CliException.usage("--verify-required requires both --verify-url and --verify-public-key");
        }
        return VerifyConfig.DISABLED;
    }

    private static URI parseUrl(String raw, String option, boolean allowHttp) {
        try {
            if (allowHttp && raw.regionMatches(true, 0, "http://", 0, 7)) {
                URI uri = URI.create(raw.trim());
                if (uri.getHost() == null || uri.getHost().isBlank()) {
                    throw CliException.failure("Invalid " + option + ": missing host");
                }
                return uri;
            }
            return HostPolicy.validateHttpsUrl(raw);
        } catch (SecurityPolicyException | IllegalArgumentException e) {
            throw CliException.failure("Invalid " + option + ": " + e.getMessage(), e);
        }
    }

    private static List<OverrideEntry> parseOverrides(List<String> specs) {
        List<OverrideEntry> out = new ArrayList<>();
        for (String raw : specs) {
            int eq = raw.indexOf('=');
            if (eq <= 0 || eq == raw.length() - 1) {
                throw CliException.usage("Invalid --override '" + raw + "' (expected <relPath>=<localFile>)");
            }
            String relPath = raw.substring(0, eq).trim();
            Path localFile = Path.of(raw.substring(eq + 1).trim()).toAbsolutePath().normalize();
            out.add(OverrideEntry.ofFile(relPath, localFile));
        }
        return out;
    }

    private static Path resolveOutputFile(CliArgs args, String defaultFilename) {
        Optional<Path> outOpt = args.getOptionalPath("--out");
        Optional<Path> outDirOpt = args.getOptionalPath("--out-dir");
        if (outOpt.isPresent() && outDirOpt.isPresent()) {
            throw CliException.usage("Specify either --out <file.mrpack> or --out-dir <dir>, not both");
        }
        if (outOpt.isPresent()) {
            return outOpt.get().toAbsolutePath().normalize();
        }
        if (outDirOpt.isPresent()) {
            return outDirOpt.get().toAbsolutePath().normalize().resolve(defaultFilename);
        }
        throw CliException.usage("Missing output destination: specify --out <file.mrpack> or --out-dir <dir>");
    }

    private static ReleaseMeta parseReleaseMeta(Path releasePath) throws IOException {
        if (!Files.isRegularFile(releasePath)) {
            throw CliException.failure("Release manifest file does not exist: " + releasePath);
        }
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(Files.readAllBytes(releasePath));
        } catch (JsonParseException e) {
            throw CliException.failure("Invalid --release JSON: " + e.getMessage(), e);
        }
        String version = optStr(root, "version");
        String mcVersion = null;
        String loaderType = null;
        String loaderVersion = null;
        Integer javaMajor = null;
        if (root.get("environment") instanceof JsonValue.JsonObject env) {
            mcVersion = optStr(env, "minecraft_version");
            if (mcVersion == null) {
                mcVersion = optStr(env, "minecraft");
            }
            if (env.get("loader") instanceof JsonValue.JsonObject lObj) {
                loaderType = optStr(lObj, "type");
                loaderVersion = optStr(lObj, "version");
            } else {
                String nfMin = optStr(env, "neoforge_min");
                if (nfMin != null) {
                    loaderType = "neoforge";
                    loaderVersion = nfMin;
                }
            }
            if (env.get("java_major") instanceof JsonValue.JsonNumber jn && jn.isInteger()) {
                javaMajor = jn.asIntExact();
            }
        }
        return new ReleaseMeta(version, mcVersion, loaderType, loaderVersion, javaMajor);
    }

    private static String optStr(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s && !s.value().isBlank()) ? s.value().trim() : null;
    }

    private record ReleaseMeta(
            String version,
            String mcVersion,
            String loaderType,
            String loaderVersion,
            Integer javaMajor
    ) {
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools export-mrpack (--out <file.mrpack> | --out-dir <dir>) [options]

                Exports a Modrinth .mrpack bootstrap archive using the official Chiffon Updater Modrinth reference
                (canonical cdn.modrinth.com URL + SHA-1/SHA-512 in modrinth.index.json; zero local JAR in overrides/mods/).

                Options:
                  --config <chiffon-updater.json> Load existing client updater config (recommended)
                  --release <release.json>        Auto-populate pack version and target environment from release.json
                  --pack-name <name>              Modpack display name (required if --config omitted)
                  --pack-version <version>        Modpack versionId inside modrinth.index.json (default: release version or 1.0.0)
                  --summary <text>                Optional summary text inside modrinth.index.json
                  --release-url <https://...>     Signed release.json URL (if --config omitted)
                  --public-key <b64-or-pubfile>   Trusted Key A public key (if --config omitted)
                  --key-id <id>                   Trusted Key A key_id
                  --allowed-host <host>           Allowed download host (repeatable)
                  --verify-url <https://...>      Optional handshake server URL
                  --verify-public-key <b64|file>  Optional Key B public key
                  --verify-required               Require handshake verification
                  --allow-signed-http             Mark config allow_signed_http=true (standalone FRP HTTP mode)
                  --mc-version <ver>              Target Minecraft version (e.g. 1.21.1, 26.1.2, 26.3)
                  --loader <type>                 Target loader (neoforge | fabric | forge | vanilla)
                  --loader-version <ver>          Target loader version (e.g. 21.1.264, 0.20.1)
                  --override <relPath=file>       Add an extra file under overrides/ (repeatable; updater JAR blocked in official mode)
                  --updater-version <ver>         Explicit official Chiffon Updater version on Modrinth (default: latest release)
                  --modrinth-mirror <host>        Optional whitelisted public mirror fallback (e.g. mod.mcimirror.top)
                  --allow-local-updater-jar <jar> Explicit offline/pre-release downgrade: bundle local JAR into overrides/mods/
                  --allow-loopback-http           Allow http://127.0.0.1 for local testing
                  --out <file.mrpack>             Exact output .mrpack file path
                  --out-dir <dir>                 Output directory (filename auto-derived from pack name & version)""";
    }
}
