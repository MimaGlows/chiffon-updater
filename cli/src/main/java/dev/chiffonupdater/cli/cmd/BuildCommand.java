package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.build.ReleaseBuilder;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.cli.util.PrefetchUrlCollector;
import dev.chiffonupdater.core.bundle.BundlePackConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * {@code chiffon-updater-cli build}: runs sensitive file leak checks, pre-flight static checks (A15),
 * single-file size scan (FR-9.9), and builds the content-addressed release directory + {@code release.json}
 * (§2.1, FR-7.2~7.4, FR-8.1~8.2, §12.2).
 */
public final class BuildCommand {
    private static final Pattern CHANNEL_PATTERN = Pattern.compile("^[a-z0-9._-]{1,32}$");

    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--pack-dir",
            "--out-dir",
            "--base-url",
            "--key-id",
            "--version",
            "--channel",
            "--published",
            "--announcement",
            "--title-zh",
            "--title-en",
            "--body-zh",
            "--body-en",
            "--body-zh-file",
            "--body-en-file",
            "--ffmpeg",
            "--mcef-runtime",
            "--optional-groups",
            "--agreement",
            "--mc-version",
            "--loader-type",
            "--loader-version",
            "--neoforge-min",
            "--neoforge-max",
            "--java-min",
            "--java-major",
            "--upgrade-guide-url",
            "--max-file-bytes",
            "--default-max-file-bytes",
            "--assumed-instance-root",
            "--bundle-threshold-bytes",
            "--bundle-max-shard-bytes",
            "--emit-prefetch-urls",
            "--prefetch-min-bytes"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of("--rehash", "--clean", "--dry-run", "--skip-dep-check", "--no-bundles");

    private BuildCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out, PrintStream err) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        boolean dryRun = args.hasFlag("--dry-run");
        Path packDir = args.getRequiredPath("--pack-dir");
        Path outDir = dryRun
                ? args.getOptionalPath("--out-dir").orElse(null)
                : args.getRequiredPath("--out-dir");
        String baseUrl = args.getRequired("--base-url");
        String keyId = KeyFiles.validateKeyId(args.getRequired("--key-id"));
        String version = args.getOptional("--version").orElse(null);
        String channel = args.getOptional("--channel").orElse(UpdaterConfig.DEFAULT_CHANNEL);
        if (!CHANNEL_PATTERN.matcher(channel).matches()) {
            throw CliException.usage("Invalid --channel '" + channel + "': must match [a-z0-9._-]{1,32}");
        }
        String published = args.getOptional("--published").orElse(null);

        Map<String, String> titles = new LinkedHashMap<>();
        Map<String, String> bodies = new LinkedHashMap<>();
        Optional<Path> announcementFile = args.getOptionalPath("--announcement");
        if (announcementFile.isPresent()) {
            JsonValue.JsonObject annObj = ReleaseBuilder.readJsonObjectFile(announcementFile.get(), "--announcement");
            loadLocaleMap(annObj.get("title"), "announcement.title", titles);
            loadLocaleMap(annObj.get("body"), "announcement.body", bodies);
        }
        args.getOptionalRaw("--title-zh").ifPresent(v -> titles.put("zh_cn", v));
        args.getOptionalRaw("--title-en").ifPresent(v -> titles.put("en_us", v));
        args.getOptionalRaw("--body-zh").ifPresent(v -> bodies.put("zh_cn", v));
        args.getOptionalRaw("--body-en").ifPresent(v -> bodies.put("en_us", v));
        if (args.getOptionalPath("--body-zh-file").isPresent()) {
            bodies.put("zh_cn", readTextFile(args.getOptionalPath("--body-zh-file").get(), "--body-zh-file"));
        }
        if (args.getOptionalPath("--body-en-file").isPresent()) {
            bodies.put("en_us", readTextFile(args.getOptionalPath("--body-en-file").get(), "--body-en-file"));
        }

        JsonValue.JsonObject ffmpegJson = null;
        if (args.getOptionalPath("--ffmpeg").isPresent()) {
            ffmpegJson = ReleaseBuilder.readJsonObjectFile(args.getOptionalPath("--ffmpeg").get(), "--ffmpeg");
        }

        JsonValue.JsonObject mcefRuntimeJson = null;
        if (args.getOptionalPath("--mcef-runtime").isPresent()) {
            mcefRuntimeJson = ReleaseBuilder.readJsonObjectFile(args.getOptionalPath("--mcef-runtime").get(), "--mcef-runtime");
        }

        JsonValue.JsonArray optionalGroupsJson = null;
        if (args.getOptionalPath("--optional-groups").isPresent()) {
            optionalGroupsJson = ReleaseBuilder.readJsonArrayFile(args.getOptionalPath("--optional-groups").get(), "--optional-groups");
        }

        JsonValue.JsonObject agreementJson = null;
        Path agreementBaseDir = null;
        if (args.getOptionalPath("--agreement").isPresent()) {
            Path agPath = args.getOptionalPath("--agreement").get().toAbsolutePath().normalize();
            agreementJson = ReleaseBuilder.readJsonObjectFile(agPath, "--agreement");
            agreementBaseDir = agPath.getParent();
        }

        OptionalLong explicitMaxFileBytes = args.getOptionalPositiveLong("--max-file-bytes");
        long defaultMaxFileBytes = args.getOptionalPositiveLong("--default-max-file-bytes")
                .orElse(DownloadConfig.DEFAULT_MAX_FILE_BYTES);
        Path assumedInstanceRoot = args.getOptionalPath("--assumed-instance-root").orElse(null);
        boolean rehash = args.hasFlag("--rehash");
        boolean clean = args.hasFlag("--clean");
        boolean skipDepCheck = args.hasFlag("--skip-dep-check");
        boolean disableBundles = args.hasFlag("--no-bundles");
        Optional<Path> emitPrefetchPath = args.getOptionalPath("--emit-prefetch-urls");
        long prefetchMinBytes = parseNonNegativeLongOption(args, "--prefetch-min-bytes", PrefetchUrlCollector.DEFAULT_MIN_BYTES);
        if (dryRun && emitPrefetchPath.isPresent()) {
            throw CliException.usage("--emit-prefetch-urls cannot be combined with --dry-run because release artifacts are not written to disk");
        }
        long bundleThreshold = args.getOptionalPositiveLong("--bundle-threshold-bytes")
                .orElse(BundlePackConfig.DEFAULT_MAX_SINGLE_FILE_BYTES);
        long bundleMaxShard = args.getOptionalPositiveLong("--bundle-max-shard-bytes")
                .orElse(BundlePackConfig.DEFAULT_TARGET_SHARD_BYTES);
        BundlePackConfig bundlePackConfig;
        try {
            bundlePackConfig = disableBundles
                    ? BundlePackConfig.disabled()
                    : BundlePackConfig.validatedUserConfig(true, bundleThreshold, bundleMaxShard);
        } catch (IllegalArgumentException e) {
            throw CliException.usage("Invalid bundle configuration: " + e.getMessage());
        }

        EnvironmentSpec cliEnvOverrides = parseCliEnvironmentOverrides(args);

        ReleaseBuilder builder = new ReleaseBuilder();
        ReleaseBuilder.BuildResult result = builder.build(
                new ReleaseBuilder.BuildRequest(
                        packDir,
                        outDir,
                        baseUrl,
                        keyId,
                        version,
                        channel,
                        published,
                        titles,
                        bodies,
                        ffmpegJson,
                        optionalGroupsJson,
                        explicitMaxFileBytes,
                        defaultMaxFileBytes,
                        assumedInstanceRoot,
                        rehash,
                        clean,
                        dryRun,
                        agreementJson,
                        agreementBaseDir,
                        cliEnvOverrides,
                        skipDepCheck,
                        mcefRuntimeJson,
                        bundlePackConfig
                ),
                out,
                err
        );

        if (dryRun) {
            out.println("Dry-run dual-target build classification (no files written):");
        } else {
            out.println("Built dual-target content-addressed release successfully:");
        }
        out.println("  version          : " + result.version());
        out.println("  channel          : " + result.channel());
        if (outDir != null) {
            out.println("  output_dir       : " + outDir.toAbsolutePath().normalize() + (dryRun ? " (dry-run, untouched)" : ""));
        }
        out.println("  summary          : both=" + result.bothCount()
                + " | client-only=" + result.clientOnlyCount()
                + " | server-only=" + result.serverOnlyCount()
                + " | excluded=" + result.excludedCount());
        out.println("  direct_files     : " + result.directFileCount());
        out.println("  metafiles        : " + result.metafileCount());
        out.println("  largest_file     : " + (result.largestFilePath() != null
                ? result.largestFilePath() + " (" + result.largestFileBytes() + " bytes)" : "none"));
        if (result.writtenMaxFileBytes().isPresent()) {
            out.println("  max_file_bytes   : " + result.writtenMaxFileBytes().getAsLong());
        }
        if (result.writtenEnvironment().isPresent()) {
            EnvironmentSpec env = result.writtenEnvironment().get();
            out.println("  environment      : mc=" + env.minecraft().orElse("*")
                    + (env.loader().isPresent() ? ", loader=" + env.loader().get().displayString() : "")
                    + (env.neoforgeMin().isPresent() ? ", neoforge_min=" + env.neoforgeMin().get() : "")
                    + (env.neoforgeMax().isPresent() ? ", neoforge_max=" + env.neoforgeMax().get() : "")
                    + (env.javaMajor().isPresent() ? ", java_major=" + env.javaMajor().getAsInt()
                            : (env.javaMin().isPresent() ? ", java_min=" + env.javaMin().getAsInt() : ""))
                    + (env.upgradeGuideUrl().isPresent() ? ", guide=" + env.upgradeGuideUrl().get() : ""));
        }
        out.println("  client_index     : " + result.indexFileName() + " (sha256=" + result.indexSha256() + ")");
        out.println("  server_index     : " + result.serverIndexFileName()
                + " (sha256=" + result.serverIndexSha256() + ", file_count=" + result.serverFileCount() + ")");
        out.println("  pack_sha256      : " + result.packSha256());
        if (!dryRun && result.releaseJsonPath() != null) {
            out.println("  release_json     : " + result.releaseJsonPath());
        }
        out.println("  release_sha256_16: " + result.releaseSha256().substring(0, 16));

        if (!dryRun && emitPrefetchPath.isPresent() && outDir != null) {
            PrefetchUrlCollector.PrefetchResult prefetch = PrefetchUrlCollector.collectFromLocalReleaseDir(outDir, prefetchMinBytes);
            PrefetchUrlCollector.writePlainUrlList(emitPrefetchPath.get(), prefetch);
            out.println("  prefetch_urls    : " + emitPrefetchPath.get().toAbsolutePath().normalize()
                    + " (" + prefetch.urls().size() + " URL(s): manifests=" + prefetch.manifestCount()
                    + ", pinned=" + prefetch.pinnedArtifactCount()
                    + ", content=" + prefetch.contentFileCount() + ")");
        }

        if (dryRun) {
            out.println();
            out.println("Classification details:");
            for (var entry : result.entries()) {
                String label = switch (entry.classification()) {
                    case BOTH -> "both";
                    case CLIENT_ONLY -> "client-only";
                    case SERVER_ONLY -> "server-only";
                    case EXCLUDED -> "excluded";
                };
                String targetNote = "";
                if (entry.serverTargetPath() != null && !entry.serverTargetPath().equals(entry.indexEntry().file())) {
                    targetNote = " -> " + entry.serverTargetPath();
                }
                out.println("  [" + label + "] " + entry.indexEntry().file() + targetNote
                        + " (" + entry.classificationReason() + ")");
            }
            for (var excluded : result.excludedItems()) {
                out.println("  [excluded] " + excluded.relativePath() + " (" + excluded.reason() + ")");
            }
        }
    }

    private static void loadLocaleMap(JsonValue val, String fieldPath, Map<String, String> target) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return;
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw CliException.failure("'" + fieldPath + "' must be a JSON object mapping locale to text");
        }
        for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
            if (!(e.getValue() instanceof JsonValue.JsonString str)) {
                throw CliException.failure("'" + fieldPath + "." + e.getKey() + "' must be a string");
            }
            target.put(e.getKey(), str.value());
        }
    }

    private static String readTextFile(Path path, String optionName) throws IOException {
        if (!Files.isRegularFile(path)) {
            throw CliException.failure("File specified by " + optionName + " does not exist: " + path);
        }
        return Files.readString(path, StandardCharsets.UTF_8);
    }

    private static EnvironmentSpec parseCliEnvironmentOverrides(CliArgs args) {
        Optional<String> mc = args.getOptional("--mc-version");
        Optional<String> loaderTypeRaw = args.getOptional("--loader-type");
        Optional<String> loaderVerRaw = args.getOptional("--loader-version");
        Optional<LoaderSpec> loader = Optional.empty();
        if (loaderTypeRaw.isPresent()) {
            try {
                ModLoaderType lt = ModLoaderType.parseDeclared(loaderTypeRaw.get());
                loader = Optional.of(new LoaderSpec(lt, loaderVerRaw.orElse("")));
            } catch (IllegalArgumentException e) {
                throw CliException.usage("Invalid --loader-type: " + e.getMessage());
            }
        } else if (loaderVerRaw.isPresent()) {
            throw CliException.usage("--loader-version requires --loader-type (forge | neoforge | fabric | vanilla)");
        }
        Optional<String> nfMin = args.getOptional("--neoforge-min");
        Optional<String> nfMax = args.getOptional("--neoforge-max");
        OptionalInt javaMin = parseBoundedJavaOption(args, "--java-min");
        OptionalInt javaMajor = parseBoundedJavaOption(args, "--java-major");
        Optional<URI> guideUrl = Optional.empty();
        Optional<String> guideRaw = args.getOptional("--upgrade-guide-url");
        if (guideRaw.isPresent()) {
            try {
                guideUrl = Optional.of(HostPolicy.validateHttpsUrl(guideRaw.get().trim()));
            } catch (SecurityPolicyException e) {
                throw CliException.usage("Invalid HTTPS URL for --upgrade-guide-url: " + e.getMessage());
            }
        }
        EnvironmentSpec spec = new EnvironmentSpec(mc, loader, nfMin, nfMax, javaMin, javaMajor, guideUrl);
        return spec.isEmpty() ? null : spec;
    }

    private static long parseNonNegativeLongOption(CliArgs args, String optionName, long defaultValue) {
        Optional<String> raw = args.getOptional(optionName);
        if (raw.isEmpty()) {
            return defaultValue;
        }
        try {
            long val = Long.parseLong(raw.get().trim());
            if (val < 0L) {
                throw CliException.usage("Invalid " + optionName + ": must be >= 0");
            }
            return val;
        } catch (NumberFormatException e) {
            throw CliException.usage("Invalid integer for " + optionName + ": " + raw.get());
        }
    }

    private static OptionalInt parseBoundedJavaOption(CliArgs args, String optionName) {
        Optional<String> raw = args.getOptional(optionName);
        if (raw.isEmpty()) {
            return OptionalInt.empty();
        }
        try {
            int v = Integer.parseInt(raw.get().trim());
            if (v <= 0 || v > 999) {
                throw CliException.usage("Invalid " + optionName + ": must be between 1 and 999");
            }
            return OptionalInt.of(v);
        } catch (NumberFormatException e) {
            throw CliException.usage("Invalid integer for " + optionName + ": " + raw.get());
        }
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools build --pack-dir <dir> --out-dir <dir> --base-url <url> --key-id <id> [options]

                Options:
                  --version <semver>             Release version (defaults to pack.toml version)
                  --channel <name>               Release channel (default: stable)
                  --published <ISO-8601>         Published timestamp with offset (default: now)
                  --announcement <file.json>     Bilingual announcement JSON ({title, body})
                  --title-zh / --title-en <str>  Announcement title overrides
                  --body-zh / --body-en <md>     Announcement Markdown body overrides
                  --body-zh-file / --body-en-file <file>  Read Markdown body from UTF-8 file
                  --ffmpeg <file.json>           Platform FFmpeg manifest JSON
                  --optional-groups <file.json>  Optional groups array JSON
                  --agreement <file.json>        Optional pre-download Terms/Privacy agreement JSON ({version, title, content_file, external_links})
                  --mc-version <ver>             Override environment.minecraft_version (default: extracted from pack.toml)
                  --loader-type <type>           Loader type: neoforge | forge | fabric | vanilla (default: inferred from pack.toml)
                  --loader-version <ver>         Loader version paired with --loader-type
                  --neoforge-min <ver>           Override environment.neoforge_min (default: extracted from pack.toml)
                  --neoforge-max <ver>           Optional environment.neoforge_max upper bound
                  --java-min <int>               Optional environment.java_min major version (e.g. 21)
                  --java-major <int>             Optional environment.java_major target Java major version (e.g. 8, 17, 21, 25)
                  --upgrade-guide-url <https://> Optional environment.upgrade_guide_url (HTTPS only)
                  --max-file-bytes <bytes>       Explicit max_file_bytes for release.json
                  --assumed-instance-root <dir>  Extra base path used for FR-7.3 <=220 total length check
                  --rehash                       Recompute hashes from disk instead of failing on stale index.toml
                  --clean                        Clear existing output directory before emitting release files
                  --dry-run                      Print dual-target classification summary and file ownership without writing to disk
                  --skip-dep-check               Skip build-time mod dependency closure validation
                  --no-bundles                   Disable sharded small-file ZIP bundle generation
                  --bundle-threshold-bytes <n>   Max single file size eligible for bundle sharding (default: 2 MiB)
                  --bundle-max-shard-bytes <n>   Target shard size in bytes (4 MiB..32 MiB, default: 12 MiB)
                  --emit-prefetch-urls <file>    Write prioritized self-hosted CDN prefetch URL list (one URL per line)
                  --prefetch-min-bytes <bytes>   Minimum content file size for prefetch list (default: 1048576; 0 = include all)

                Pre-flight checks abort the build on:
                  - Sensitive files: chiffon-updater-server.json, chiffon-server/, or any *.priv
                  - Case-insensitive duplicate paths, path lengths (>160 rel / >220 total),
                    Windows reserved names, illegal characters, symlinks, or disallowed executables.""";
    }
}
