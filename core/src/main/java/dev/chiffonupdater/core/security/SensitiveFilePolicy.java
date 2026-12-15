package dev.chiffonupdater.core.security;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Shared sensitive-file leak prevention policy across {@code :core}, {@code :server}, and {@code :cli}.
 *
 * <p>Covers private keys ({@code *.priv}, {@code *.pem}, {@code *.key}, {@code *.p12}, {@code *.jks}),
 * encrypted keystores ({@code *.enc.json}), server configurations &amp; runtime secrets
 * ({@code chiffon-updater-server.json}, {@code chiffon-server/}, {@code admin-token.json},
 * {@code runtime-state.json}, {@code handshake-state.json}, {@code .server.lock}, {@code .env}),
 * and player-local preference files ({@code config/chiffon-updater-user.json}).
 */
public final class SensitiveFilePolicy {
    public static final String SERVER_CONFIG_FILENAME = "chiffon-updater-server.json";
    public static final String SERVER_DIR_NAME = "chiffon-server";
    public static final String PRIVATE_KEY_SUFFIX = ".priv";
    public static final String ENCRYPTED_KEY_STORE_SUFFIX = ".enc.json";

    public static final Set<String> FORBIDDEN_EXACT_FILENAMES = Set.of(
            "chiffon-updater-server.json",
            "admin-token.json",
            "runtime-state.json",
            "handshake-state.json",
            "key-a.enc.json",
            ".server.lock",
            ".env"
    );

    public static final Set<String> FORBIDDEN_DIRECTORY_NAMES = Set.of(
            "chiffon-server",
            ".git"
    );

    public static final List<String> FORBIDDEN_FILE_SUFFIXES = List.of(
            ".priv",
            ".enc.json",
            ".pem",
            ".key",
            ".p12",
            ".jks"
    );

    public static final Set<String> FORBIDDEN_EXACT_RELATIVE_PATHS = Set.of(
            "config/chiffon-updater-user.json",
            "config/chiffon-updater-server.json"
    );

    private static final List<String> SUSPECTED_CREDENTIAL_FILENAME_MARKERS = List.of(
            "secret",
            "token",
            "credential",
            "apikey",
            "api_key",
            "api-key",
            "password",
            "passwd"
    );

    /** Benign Minecraft mod prefixes containing "secret" that are not credential files. */
    private static final List<String> BENIGN_CREDENTIAL_NAME_PREFIXES = List.of(
            "secretrooms",
            "secret_rooms",
            "secret-rooms"
    );

    private static final List<String> SUSPECTED_CREDENTIAL_CONTENT_MARKERS = List.of(
            "client_secret",
            "api_key",
            "apikey",
            "access_token",
            "refresh_token",
            "private_key",
            "bearer ",
            "-----begin private key-----",
            "-----begin rsa private key-----",
            "-----begin ec private key-----",
            "-----begin openssh private key-----"
    );

    private static final int MAX_CONTENT_SCAN_BYTES = 64 * 1024;

    private SensitiveFilePolicy() {
    }

    /**
     * Scans {@code rootDir} recursively (without following symlinks) for pack-leak sensitive files
     * ({@code chiffon-updater-server.json}, {@code chiffon-server/}, {@code *.priv}, {@code *.enc.json},
     * private key extensions, and symbolic links).
     */
    public static List<String> scanPackDirectory(Path rootDir) throws IOException {
        Objects.requireNonNull(rootDir, "rootDir");
        Path normalizedRoot = rootDir.toAbsolutePath().normalize();
        List<String> hits = new ArrayList<>();

        Files.walkFileTree(normalizedRoot, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (dir.equals(normalizedRoot)) {
                    return FileVisitResult.CONTINUE;
                }
                String name = dir.getFileName().toString();
                if (".git".equalsIgnoreCase(name)) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                String rel = toForwardSlashRelative(normalizedRoot, dir);
                if (Files.isSymbolicLink(dir)) {
                    hits.add(rel + "/ (forbidden symbolic link directory)");
                    return FileVisitResult.SKIP_SUBTREE;
                }
                if (isPackForbiddenDirectoryName(name)) {
                    hits.add(rel + "/ (forbidden directory '" + SERVER_DIR_NAME + "/')");
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                String name = file.getFileName().toString();
                String rel = toForwardSlashRelative(normalizedRoot, file);
                if (Files.isSymbolicLink(file)) {
                    hits.add(rel + " (forbidden symbolic link)");
                }
                String reason = classifyPackSensitiveFileName(name);
                if (reason != null) {
                    hits.add(rel + " (" + reason + ")");
                }
                return FileVisitResult.CONTINUE;
            }
        });

        return hits;
    }

    /**
     * Checks a manifest-declared relative path against pack leak rules ({@code chiffon-server/},
     * {@code chiffon-updater-server.json}, {@code *.priv}, {@code *.enc.json}, etc.).
     *
     * @return violation description if sensitive, or {@code null} if clean
     */
    public static String checkPackManifestPath(String relativePath) {
        if (relativePath == null || relativePath.isBlank()) {
            return null;
        }
        String normalized = normalizeRelative(relativePath);
        String[] segments = normalized.split("/", -1);
        for (int i = 0; i < segments.length; i++) {
            String seg = segments[i];
            if (isPackForbiddenDirectoryName(seg)) {
                return relativePath + " (references forbidden directory '" + SERVER_DIR_NAME + "/')";
            }
            if (i == segments.length - 1) {
                String reason = classifyPackSensitiveFileName(seg);
                if (reason != null) {
                    return relativePath + " (" + reason + ")";
                }
            }
        }
        return null;
    }

    /**
     * Strict static-serving and un-ignore red-line check covering all sensitive files, key materials,
     * server control files, and player-local updater preferences.
     *
     * @return human-readable block reason if sensitive, or {@code null} if not a sensitive red-line path
     */
    public static String checkHardBlockedSensitivePath(String relativePath) {
        if (relativePath == null || relativePath.isBlank()) {
            return null;
        }
        String normalized = normalizeRelative(relativePath);
        String lowerFull = normalized.toLowerCase(Locale.ROOT);
        if (FORBIDDEN_EXACT_RELATIVE_PATHS.contains(lowerFull)) {
            return "forbidden sensitive local file '" + normalized + "'";
        }
        String[] segments = normalized.split("/", -1);
        return checkHardBlockedSegments(List.of(segments));
    }

    /**
     * Segment-based check for static HTTP handlers ({@code StaticPackHttpHandler}) and workbench rules.
     */
    public static String checkHardBlockedSegments(List<String> segments) {
        if (segments == null || segments.isEmpty()) {
            return null;
        }
        for (int i = 0; i < segments.size(); i++) {
            String segLower = segments.get(i).toLowerCase(Locale.ROOT);
            if (FORBIDDEN_DIRECTORY_NAMES.contains(segLower)) {
                return "forbidden sensitive directory '" + segments.get(i) + "/'";
            }
            if (i == segments.size() - 1) {
                if (FORBIDDEN_EXACT_FILENAMES.contains(segLower) || segLower.startsWith(".env.")) {
                    return "forbidden sensitive file '" + segments.get(i) + "'";
                }
                for (String suffix : FORBIDDEN_FILE_SUFFIXES) {
                    if (segLower.endsWith(suffix)) {
                        return "forbidden key/secret file '*" + suffix + "'";
                    }
                }
            }
        }
        return null;
    }

    public static boolean isHardBlockedSensitivePath(String relativePath) {
        return checkHardBlockedSensitivePath(relativePath) != null;
    }

    public static boolean isHardBlockedSegments(List<String> segments) {
        return checkHardBlockedSegments(segments) != null;
    }

    /**
     * Checks whether {@code relativePath} has a filename suggesting credentials or secrets (e.g.
     * {@code *secret*}, {@code *token*}, {@code *credential*}, {@code *apikey*}, {@code *password*}).
     * Returns a short reason string if suspected, or {@code null} otherwise.
     *
     * <p>Unlike {@link #checkHardBlockedSensitivePath(String)}, suspected credential paths are treated as
     * soft/default-excluded warnings so admins can explicitly review or un-ignore benign mod configs.
     */
    public static String checkSuspectedCredentialPath(String relativePath) {
        if (relativePath == null || relativePath.isBlank()) {
            return null;
        }
        String norm = normalizeRelative(relativePath);
        int lastSlash = norm.lastIndexOf('/');
        String fileName = lastSlash >= 0 ? norm.substring(lastSlash + 1) : norm;
        String lower = fileName.toLowerCase(Locale.ROOT);
        for (String benign : BENIGN_CREDENTIAL_NAME_PREFIXES) {
            if (lower.startsWith(benign)) {
                return null;
            }
        }
        for (String marker : SUSPECTED_CREDENTIAL_FILENAME_MARKERS) {
            if (lower.contains(marker)) {
                return "suspected credential filename matching '*" + marker + "*' ('" + fileName + "')";
            }
        }
        return null;
    }

    /**
     * Performs a bounded (first 64 KiB, text-only) read-only inspection of {@code file} for common
     * credential/token/private-key markers. Returns a short reason string if matched, or {@code null}.
     */
    public static String checkSuspectedCredentialContent(Path file) {
        if (file == null || Files.isSymbolicLink(file) || !Files.isRegularFile(file)) {
            return null;
        }
        byte[] buf;
        try (java.io.InputStream in = Files.newInputStream(file)) {
            buf = in.readNBytes(MAX_CONTENT_SCAN_BYTES);
        } catch (IOException e) {
            return null;
        }
        if (buf.length == 0) {
            return null;
        }
        // Skip binary files (NUL byte check)
        for (byte b : buf) {
            if (b == 0) {
                return null;
            }
        }
        String lower = new String(buf, java.nio.charset.StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
        for (String marker : SUSPECTED_CREDENTIAL_CONTENT_MARKERS) {
            if (lower.contains(marker)) {
                return "suspected credential content containing '" + marker.trim() + "'";
            }
        }
        return null;
    }

    private static boolean isPackForbiddenDirectoryName(String name) {
        return SERVER_DIR_NAME.equalsIgnoreCase(name);
    }

    private static String classifyPackSensitiveFileName(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        if (SERVER_CONFIG_FILENAME.equals(lower)) {
            return "forbidden server config '" + SERVER_CONFIG_FILENAME + "'";
        }
        if (lower.endsWith(PRIVATE_KEY_SUFFIX)) {
            return "forbidden private key file '*" + PRIVATE_KEY_SUFFIX + "'";
        }
        if (lower.endsWith(ENCRYPTED_KEY_STORE_SUFFIX)) {
            return "forbidden encrypted key store file '*" + ENCRYPTED_KEY_STORE_SUFFIX + "'";
        }
        if (FORBIDDEN_EXACT_FILENAMES.contains(lower) || lower.startsWith(".env.")) {
            return "forbidden sensitive file '" + fileName + "'";
        }
        for (String suffix : FORBIDDEN_FILE_SUFFIXES) {
            if (lower.endsWith(suffix)) {
                return "forbidden key/secret file '*" + suffix + "'";
            }
        }
        return null;
    }

    private static String normalizeRelative(String raw) {
        String s = Normalizer.normalize(raw.trim().replace('\\', '/'), Normalizer.Form.NFC);
        while (s.startsWith("./")) {
            s = s.substring(2);
        }
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        return s;
    }

    private static String toForwardSlashRelative(Path root, Path target) {
        Path rel = root.relativize(target);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rel.getNameCount(); i++) {
            if (i > 0) {
                sb.append('/');
            }
            sb.append(rel.getName(i).toString());
        }
        return sb.toString();
    }
}
