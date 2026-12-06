package dev.chiffonupdater.cli.build;

import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.core.security.SensitiveFilePolicy;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Sensitive file leak-prevention guard for {@code chiffon-updater-cli build},
 * delegating core rules to {@link SensitiveFilePolicy} in {@code :core}.
 */
public final class SensitiveFileGuard {
    public static final String SERVER_CONFIG_FILENAME = SensitiveFilePolicy.SERVER_CONFIG_FILENAME;
    public static final String SERVER_DIR_NAME = SensitiveFilePolicy.SERVER_DIR_NAME;
    public static final String PRIVATE_KEY_SUFFIX = SensitiveFilePolicy.PRIVATE_KEY_SUFFIX;
    public static final String ENCRYPTED_KEY_STORE_SUFFIX = SensitiveFilePolicy.ENCRYPTED_KEY_STORE_SUFFIX;

    private SensitiveFileGuard() {
    }

    public static List<String> scanDirectory(Path packDir) throws IOException {
        return SensitiveFilePolicy.scanPackDirectory(packDir);
    }

    public static String checkManifestPath(String relativePath) {
        return SensitiveFilePolicy.checkPackManifestPath(relativePath);
    }

    public static void assertNoSensitiveFiles(Path packDir, List<String> extraManifestPaths) throws IOException {
        List<String> violations = new ArrayList<>(SensitiveFilePolicy.scanPackDirectory(packDir));
        if (extraManifestPaths != null) {
            for (String path : extraManifestPaths) {
                String hit = SensitiveFilePolicy.checkPackManifestPath(path);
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
}
