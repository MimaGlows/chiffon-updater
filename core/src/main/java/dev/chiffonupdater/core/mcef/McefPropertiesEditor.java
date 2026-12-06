package dev.chiffonupdater.core.mcef;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.security.PathSafetyPolicy;

import java.io.IOException;
import java.io.StringReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;

/**
 * Pure-Java editor for MCEF 2.1.6 {@code config/mcef/mcef.properties}.
 *
 * <p>Preserves all user-defined and standard MCEF keys ({@code download-mirror}, {@code skip-download},
 * {@code use-cache}, {@code user-agent}, plus any custom keys) while writing standard
 * {@link Properties}-compatible syntax atomically.
 */
public final class McefPropertiesEditor {
    public static final String CHIFFON_MANAGED_MARKER = "# chiffon-managed-skip-download";
    public static final String CHIFFON_RECOVERY_MARKER = "# chiffon-recovery-skip-download";

    private McefPropertiesEditor() {
    }

    public record LoadedProperties(Map<String, String> entries, boolean hasChiffonMarker, boolean hasRecoveryMarker) {
        public LoadedProperties(Map<String, String> entries, boolean hasChiffonMarker) {
            this(entries, hasChiffonMarker, false);
        }

        public boolean isSkipDownloadTrue() {
            String val = entries.get(McefPlatformSpec.PROP_SKIP_DOWNLOAD);
            return val != null && "true".equalsIgnoreCase(val.trim());
        }

        public String downloadMirror() {
            return entries.get(McefPlatformSpec.PROP_DOWNLOAD_MIRROR);
        }
    }

    public static Optional<LoadedProperties> readIfExists(Path propertiesFile) throws IOException {
        Objects.requireNonNull(propertiesFile, "propertiesFile");
        if (!Files.exists(propertiesFile, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(propertiesFile, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        String raw = Files.readString(propertiesFile, StandardCharsets.UTF_8);
        return Optional.of(parse(raw));
    }

    public static LoadedProperties parse(String rawContent) throws IOException {
        Objects.requireNonNull(rawContent, "rawContent");
        boolean hasMarker = rawContent.contains(CHIFFON_MANAGED_MARKER);
        boolean hasRecoveryMarker = rawContent.contains(CHIFFON_RECOVERY_MARKER);
        Properties props = new Properties();
        props.load(new StringReader(rawContent));
        Map<String, String> sorted = new TreeMap<>();
        for (String name : props.stringPropertyNames()) {
            sorted.put(name, props.getProperty(name));
        }
        return new LoadedProperties(sorted, hasMarker, hasRecoveryMarker);
    }

    /**
     * Renders {@code config/mcef/mcef.properties} bytes for Chiffon-managed MCEF runtime installation:
     * sets {@code skip-download=true} (so MCEF never contacts cinemamod.com on launch), optionally sets
     * {@code download-mirror} to {@code fallbackMirror}, and preserves all existing user keys.
     */
    public static byte[] renderManagedInstallBytes(Path existingPropertiesFile, Optional<URI> fallbackMirror)
            throws IOException {
        Map<String, String> entries = new TreeMap<>();
        entries.put(McefPlatformSpec.PROP_DOWNLOAD_MIRROR, McefPlatformSpec.DEFAULT_DOWNLOAD_MIRROR);
        entries.put(McefPlatformSpec.PROP_SKIP_DOWNLOAD, "false");
        entries.put(McefPlatformSpec.PROP_USE_CACHE, "true");
        entries.put(McefPlatformSpec.PROP_USER_AGENT, "null");

        Optional<LoadedProperties> existing = existingPropertiesFile != null
                ? readIfExists(existingPropertiesFile)
                : Optional.empty();
        existing.ifPresent(loaded -> entries.putAll(loaded.entries()));

        entries.put(McefPlatformSpec.PROP_SKIP_DOWNLOAD, "true");
        if (fallbackMirror != null && fallbackMirror.isPresent()) {
            entries.put(McefPlatformSpec.PROP_DOWNLOAD_MIRROR, fallbackMirror.get().toString());
        }

        return serialize(entries, true, false);
    }

    /**
     * Renders {@code config/mcef/mcef.properties} bytes ensuring {@code skip-download=true} during a
     * Chiffon-managed startup recovery session so MCEF skips contacting {@code cinemamod.com} while
     * letting {@code MCEFDownloadListener.INSTANCE.setDone(true)} complete normally.
     *
     * <p>Preserves {@link #CHIFFON_MANAGED_MARKER} when already present; otherwise tags the file with
     * {@link #CHIFFON_RECOVERY_MARKER} so unmanaged packs can revert cleanly if no {@code mcef_runtime}
     * is declared in {@code release.json}.
     */
    public static Optional<byte[]> renderRecoverySkipDownloadBytes(
            Path existingPropertiesFile,
            Optional<URI> fallbackMirror
    ) throws IOException {
        Optional<LoadedProperties> existingOpt = existingPropertiesFile != null
                ? readIfExists(existingPropertiesFile)
                : Optional.empty();

        boolean keepManagedMarker = existingOpt.map(LoadedProperties::hasChiffonMarker).orElse(false);
        boolean writeRecoveryMarker = !keepManagedMarker;

        if (existingOpt.isPresent()) {
            LoadedProperties existing = existingOpt.get();
            boolean mirrorNeedsUpdate = false;
            if (fallbackMirror != null && fallbackMirror.isPresent()) {
                String currentMirror = existing.downloadMirror();
                if (currentMirror == null || currentMirror.isBlank()
                        || McefPlatformSpec.DEFAULT_DOWNLOAD_MIRROR.equals(currentMirror.trim())) {
                    mirrorNeedsUpdate = !fallbackMirror.get().toString().equals(
                            currentMirror == null ? "" : currentMirror.trim()
                    );
                }
            }
            if (existing.isSkipDownloadTrue()
                    && (existing.hasChiffonMarker() || existing.hasRecoveryMarker())
                    && !mirrorNeedsUpdate) {
                return Optional.empty();
            }
        }

        Map<String, String> entries = new TreeMap<>();
        entries.put(McefPlatformSpec.PROP_DOWNLOAD_MIRROR, McefPlatformSpec.DEFAULT_DOWNLOAD_MIRROR);
        entries.put(McefPlatformSpec.PROP_SKIP_DOWNLOAD, "true");
        entries.put(McefPlatformSpec.PROP_USE_CACHE, "true");
        entries.put(McefPlatformSpec.PROP_USER_AGENT, "null");
        existingOpt.ifPresent(loaded -> entries.putAll(loaded.entries()));

        entries.put(McefPlatformSpec.PROP_SKIP_DOWNLOAD, "true");
        if (fallbackMirror != null && fallbackMirror.isPresent()) {
            String currentMirror = entries.get(McefPlatformSpec.PROP_DOWNLOAD_MIRROR);
            if (currentMirror == null || currentMirror.isBlank()
                    || McefPlatformSpec.DEFAULT_DOWNLOAD_MIRROR.equals(currentMirror.trim())) {
                entries.put(McefPlatformSpec.PROP_DOWNLOAD_MIRROR, fallbackMirror.get().toString());
            }
        }
        return Optional.of(serialize(entries, keepManagedMarker, writeRecoveryMarker));
    }

    /**
     * Atomically writes {@code skip-download=true} into {@code <instanceRoot>/config/mcef/mcef.properties}
     * for a Chiffon-managed startup recovery session.
     *
     * @return {@code true} if the file was created or updated, {@code false} if already in recovery/managed state.
     */
    public static boolean ensureSkipDownloadForRecoveryAtomically(
            Path instanceRoot,
            PathSafetyPolicy pathPolicy,
            Optional<URI> fallbackMirror
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(pathPolicy, "pathPolicy");
        Path propsPath = pathPolicy.resolveMcefPropertiesFile(instanceRoot);
        Optional<byte[]> updated = renderRecoverySkipDownloadBytes(propsPath, fallbackMirror);
        if (updated.isEmpty()) {
            return false;
        }
        AtomicFileOps.writeAtomically(propsPath, updated.get());
        return true;
    }

    /**
     * Clears a temporary {@link #CHIFFON_RECOVERY_MARKER} {@code skip-download=true} override if the verified
     * release turns out not to manage {@code mcef_runtime} for this client. Never modifies files carrying
     * {@link #CHIFFON_MANAGED_MARKER} or user-authored {@code skip-download=true}.
     */
    public static boolean clearTemporaryRecoverySkipDownloadAtomically(
            Path instanceRoot,
            PathSafetyPolicy pathPolicy
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(pathPolicy, "pathPolicy");
        Path propsPath = pathPolicy.resolveMcefPropertiesFile(instanceRoot);
        Optional<LoadedProperties> existingOpt = readIfExists(propsPath);
        if (existingOpt.isEmpty()) {
            return false;
        }
        LoadedProperties existing = existingOpt.get();
        if (!existing.hasRecoveryMarker() || existing.hasChiffonMarker()) {
            return false;
        }
        Map<String, String> entries = new TreeMap<>(existing.entries());
        entries.put(McefPlatformSpec.PROP_SKIP_DOWNLOAD, "false");
        AtomicFileOps.writeAtomically(propsPath, serialize(entries, false, false));
        return true;
    }

    /**
     * Renders {@code config/mcef/mcef.properties} bytes with {@code skip-download=false} while
     * preserving all other existing user keys. Returns {@link Optional#empty()} if the file does
     * not exist or {@code skip-download} is already not {@code true} (and no mirror update is needed).
     */
    public static Optional<byte[]> renderResetSkipDownloadBytes(
            Path existingPropertiesFile,
            Optional<URI> fallbackMirrorIfBlank
    ) throws IOException {
        Optional<LoadedProperties> existingOpt = existingPropertiesFile != null
                ? readIfExists(existingPropertiesFile)
                : Optional.empty();
        if (existingOpt.isEmpty()) {
            return Optional.empty();
        }
        LoadedProperties existing = existingOpt.get();
        Map<String, String> entries = new TreeMap<>(existing.entries());
        boolean changed = false;

        if (existing.isSkipDownloadTrue()) {
            entries.put(McefPlatformSpec.PROP_SKIP_DOWNLOAD, "false");
            changed = true;
        }
        if (fallbackMirrorIfBlank != null && fallbackMirrorIfBlank.isPresent()) {
            String currentMirror = entries.get(McefPlatformSpec.PROP_DOWNLOAD_MIRROR);
            if (currentMirror == null || currentMirror.isBlank()) {
                entries.put(McefPlatformSpec.PROP_DOWNLOAD_MIRROR, fallbackMirrorIfBlank.get().toString());
                changed = true;
            }
        }
        if (!changed && !existing.hasChiffonMarker() && !existing.hasRecoveryMarker()) {
            return Optional.empty();
        }
        return Optional.of(serialize(entries, false, false));
    }

    /**
     * Atomically resets {@code skip-download=false} in {@code <instanceRoot>/config/mcef/mcef.properties}
     * after verifying the path contains no symlinks.
     *
     * @return {@code true} if the file was updated, {@code false} if no change was needed.
     */
    public static boolean resetSkipDownloadAtomically(
            Path instanceRoot,
            PathSafetyPolicy pathPolicy,
            Optional<URI> fallbackMirrorIfBlank
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(pathPolicy, "pathPolicy");
        Path propsPath = pathPolicy.resolveMcefPropertiesFile(instanceRoot);
        Optional<byte[]> updated = renderResetSkipDownloadBytes(propsPath, fallbackMirrorIfBlank);
        if (updated.isEmpty()) {
            return false;
        }
        AtomicFileOps.writeAtomically(propsPath, updated.get());
        return true;
    }

    /**
     * Checks whether {@code config/mcef/mcef.properties} currently matches the managed state expected by
     * an installed {@link dev.chiffonupdater.core.manifest.McefRuntimeArtifact}.
     */
    public static boolean matchesManagedState(Path propertiesFile, Optional<URI> expectedFallbackMirror)
            throws IOException {
        Optional<LoadedProperties> loadedOpt = readIfExists(propertiesFile);
        if (loadedOpt.isEmpty()) {
            return false;
        }
        LoadedProperties loaded = loadedOpt.get();
        if (!loaded.isSkipDownloadTrue()) {
            return false;
        }
        if (expectedFallbackMirror != null && expectedFallbackMirror.isPresent()) {
            String actualMirror = loaded.downloadMirror();
            return actualMirror != null && expectedFallbackMirror.get().toString().equals(actualMirror.trim());
        }
        return true;
    }

    private static byte[] serialize(
            Map<String, String> entries,
            boolean includeManagedMarker,
            boolean includeRecoveryMarker
    ) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("# Managed by Chiffon Updater (MCEF 2.1.6 compatible)\n");
        if (includeManagedMarker) {
            sb.append(CHIFFON_MANAGED_MARKER).append('\n');
        } else if (includeRecoveryMarker) {
            sb.append(CHIFFON_RECOVERY_MARKER).append('\n');
        }
        for (Map.Entry<String, String> entry : entries.entrySet()) {
            sb.append(escapeKey(entry.getKey()))
                    .append('=')
                    .append(escapeValue(entry.getValue() == null ? "" : entry.getValue()))
                    .append('\n');
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String escapeKey(String key) {
        return escapePropertyString(key, true);
    }

    private static String escapeValue(String value) {
        return escapePropertyString(value, false);
    }

    private static String escapePropertyString(String input, boolean escapeSpace) {
        StringBuilder out = new StringBuilder(input.length() + 8);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case ' ' -> {
                    if (i == 0 || escapeSpace) {
                        out.append("\\ ");
                    } else {
                        out.append(' ');
                    }
                }
                case '\\' -> out.append("\\\\");
                case '\t' -> out.append("\\t");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\f' -> out.append("\\f");
                case '=', ':', '#', '!' -> out.append('\\').append(c);
                default -> out.append(c);
            }
        }
        return out.toString();
    }
}
