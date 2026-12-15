package dev.chiffonupdater.core.packwiz;

import java.util.Locale;
import java.util.Objects;

/**
 * Canonical content-addressed &amp; versioned remote artifact path helpers shared between
 * {@code :server} ({@code WorkspacePublisher}) and {@code :cli} ({@code ReleaseBuilder}).
 */
public final class PackArtifactPaths {
    private PackArtifactPaths() {
    }

    /**
     * Maps a direct file to a content-addressed remote path:
     * <ul>
     *   <li>{@code .js} files under {@code kubejs/} -&gt; {@code kubejs/_files/<sha256前16>/<originalFilename>} so that both
     *       v0.2.x and v0.3.x {@code PathSafetyPolicy} rules allow {@code .js} strictly inside {@code kubejs/}.</li>
     *   <li>All other direct files -&gt; {@code files/<sha256前16>/<originalFilename>}.</li>
     * </ul>
     */
    public static String contentAddressedPath(String sourceRelativePath, String sha256Hex) {
        Objects.requireNonNull(sourceRelativePath, "sourceRelativePath");
        Objects.requireNonNull(sha256Hex, "sha256Hex");
        String norm = sourceRelativePath.replace('\\', '/');
        String lower = norm.toLowerCase(Locale.ROOT);
        int lastSlash = norm.lastIndexOf('/');
        String originalName = lastSlash >= 0 ? norm.substring(lastSlash + 1) : norm;
        if (lower.startsWith("kubejs/") && lower.endsWith(".js")) {
            return "kubejs/_files/" + sha256Hex.substring(0, 16) + "/" + originalName;
        }
        return "files/" + sha256Hex.substring(0, 16) + "/" + originalName;
    }

    /**
     * Maps a {@code .pw.toml} metafile to {@code <stem>-<hash8>.pw.toml} (idempotent if already suffixed).
     */
    public static String versionedMetafilePath(String sourceRelativePath, String sha256Hex) {
        Objects.requireNonNull(sourceRelativePath, "sourceRelativePath");
        Objects.requireNonNull(sha256Hex, "sha256Hex");
        String hash8 = sha256Hex.substring(0, 8);
        String suffix = ".pw.toml";
        if (sourceRelativePath.toLowerCase(Locale.ROOT).endsWith(suffix)) {
            String stem = sourceRelativePath.substring(0, sourceRelativePath.length() - suffix.length());
            if (stem.endsWith("-" + hash8)) {
                return sourceRelativePath;
            }
            return stem + "-" + hash8 + suffix;
        }
        int dot = sourceRelativePath.lastIndexOf('.');
        if (dot > sourceRelativePath.lastIndexOf('/')) {
            return sourceRelativePath.substring(0, dot) + "-" + hash8 + sourceRelativePath.substring(dot);
        }
        return sourceRelativePath + "-" + hash8;
    }

    /**
     * Produces a safe ASCII slug suitable for {@code .pw.toml} filenames.
     */
    public static String sanitizeSlug(String raw) {
        if (raw == null || raw.isBlank()) {
            return "item";
        }
        StringBuilder sb = new StringBuilder();
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        boolean lastDash = false;
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                sb.append(c);
                lastDash = false;
            } else if ((c == '-' || c == '_' || c == ' ' || c == '.') && !lastDash && !sb.isEmpty()) {
                sb.append('-');
                lastDash = true;
            }
            if (sb.length() >= 48) {
                break;
            }
        }
        while (!sb.isEmpty() && sb.charAt(sb.length() - 1) == '-') {
            sb.setLength(sb.length() - 1);
        }
        return sb.isEmpty() ? "item" : sb.toString();
    }
}
