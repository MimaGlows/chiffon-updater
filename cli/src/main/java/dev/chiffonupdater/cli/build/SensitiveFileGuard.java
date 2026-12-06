package dev.chiffonupdater.cli.build;

import dev.chiffonupdater.cli.CliException;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Sensitive file leak-prevention guard for {@code chiffon-updater-cli build}.
 *
 * <p>Aborts the build immediately if the pack directory or its index contains:
 * <ul>
 *   <li>{@code chiffon-updater-server.json} (server configuration / admin token hash / Key B metadata)</li>
 *   <li>{@code chiffon-server/} directory (any depth, empty or non-empty)</li>
 *   <li>Any {@code *.priv} private key file (any depth)</li>
 * </ul>
 */
public final class SensitiveFileGuard {
    public static final String SERVER_CONFIG_FILENAME = "chiffon-updater-server.json";
    public static final String SERVER_DIR_NAME = "chiffon-server";
    public static final String PRIVATE_KEY_SUFFIX = ".priv";
    public static final String ENCRYPTED_KEY_STORE_SUFFIX = ".enc.json";

    private SensitiveFileGuard() {
    }

    /**
     * Scans the entire {@code packDir} recursively (without following symlinks) and returns all detected
     * sensitive relative paths.
     */
    public static List<String> scanDirectory(Path packDir) throws IOException {
        Objects.requireNonNull(packDir, "packDir");
        Path normalizedRoot = packDir.toAbsolutePath().normalize();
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
                if (isSensitiveDirectoryName(name)) {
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
                String reason = classifySensitiveFileName(name);
                if (reason != null) {
                    hits.add(rel + " (" + reason + ")");
                }
                return FileVisitResult.CONTINUE;
            }
        });

        return hits;
    }

    /**
     * Checks a manifest-declared relative path (e.g. from {@code index.toml}) against sensitive file rules.
     */
    public static String checkManifestPath(String relativePath) {
        if (relativePath == null || relativePath.isBlank()) {
            return null;
        }
        String normalized = relativePath.replace('\\', '/');
        String[] segments = normalized.split("/", -1);
        for (int i = 0; i < segments.length; i++) {
            String seg = segments[i];
            if (isSensitiveDirectoryName(seg)) {
                return relativePath + " (references forbidden directory '" + SERVER_DIR_NAME + "/')";
            }
            if (i == segments.length - 1) {
                String reason = classifySensitiveFileName(seg);
                if (reason != null) {
                    return relativePath + " (" + reason + ")";
                }
            }
        }
        return null;
    }

    public static void assertNoSensitiveFiles(Path packDir, List<String> extraManifestPaths) throws IOException {
        List<String> violations = new ArrayList<>(scanDirectory(packDir));
        if (extraManifestPaths != null) {
            for (String path : extraManifestPaths) {
                String hit = checkManifestPath(path);
                if (hit != null && !violations.contains(hit)) {
                    violations.add(hit);
                }
            }
        }
        if (!violations.isEmpty()) {
            StringBuilder sb = new StringBuilder();
            sb.append("[SECURITY ABORT] Sensitive file leak check failed! Build aborted because forbidden secret/server files were found in pack directory:\n");
            for (String v : violations) {
                sb.append("  - ").append(v).append('\n');
            }
            sb.append("Remove chiffon-updater-server.json, chiffon-server/, and all *.priv files from the pack directory before building.");
            throw CliException.failure(sb.toString());
        }
    }

    private static boolean isSensitiveDirectoryName(String name) {
        return SERVER_DIR_NAME.equalsIgnoreCase(name);
    }

    private static String classifySensitiveFileName(String fileName) {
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
        return null;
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
