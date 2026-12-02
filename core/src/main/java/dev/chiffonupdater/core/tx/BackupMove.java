package dev.chiffonupdater.core.tx;

import java.text.Normalizer;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Single legacy mod isolation backup move persisted in {@code .chiffon-journal.json} ({@code backup_moves}).
 *
 * <p>Strictly constrained to direct JAR files inside {@code mods/} moved into
 * {@code mods-backup-pre-chiffon/<timestamp>/<filename>.jar} so player data ({@code saves/},
 * {@code screenshots/}, {@code options.txt}, {@code config/chiffon-updater-user.json}) can NEVER be touched.
 */
public record BackupMove(
        String sourceRelativePath,
        String targetRelativePath
) {
    public static final String BACKUP_ROOT_DIR = "mods-backup-pre-chiffon";
    private static final Pattern SAFE_TIMESTAMP_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    public BackupMove {
        sourceRelativePath = validateSourceModJarPath(sourceRelativePath);
        targetRelativePath = validateBackupTargetPath(targetRelativePath);
    }

    public static String validateSourceModJarPath(String raw) {
        Objects.requireNonNull(raw, "sourceRelativePath");
        String norm = Normalizer.normalize(raw.trim(), Normalizer.Form.NFC);
        if (norm.contains("\\") || norm.startsWith("/") || (norm.length() >= 2 && norm.charAt(1) == ':')) {
            throw new IllegalArgumentException("Backup source must be a forward-slash relative path: " + raw);
        }
        String[] parts = norm.split("/", -1);
        if (parts.length != 2 || !"mods".equals(parts[0])) {
            throw new IllegalArgumentException("Backup source must be directly under 'mods/': " + raw);
        }
        String fileName = parts[1];
        if (fileName.isEmpty() || ".".equals(fileName) || "..".equals(fileName)
                || !fileName.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            throw new IllegalArgumentException("Backup source must be a .jar file under 'mods/': " + raw);
        }
        return norm;
    }

    public static String validateBackupTargetPath(String raw) {
        Objects.requireNonNull(raw, "targetRelativePath");
        String norm = Normalizer.normalize(raw.trim(), Normalizer.Form.NFC);
        if (norm.contains("\\") || norm.startsWith("/") || (norm.length() >= 2 && norm.charAt(1) == ':')) {
            throw new IllegalArgumentException("Backup target must be a forward-slash relative path: " + raw);
        }
        String[] parts = norm.split("/", -1);
        if (parts.length != 3 || !BACKUP_ROOT_DIR.equals(parts[0])) {
            throw new IllegalArgumentException("Backup target must be under '" + BACKUP_ROOT_DIR + "/<timestamp>/<file>.jar': " + raw);
        }
        if (!SAFE_TIMESTAMP_PATTERN.matcher(parts[1]).matches() || ".".equals(parts[1]) || "..".equals(parts[1])) {
            throw new IllegalArgumentException("Backup target timestamp segment is invalid: " + raw);
        }
        String fileName = parts[2];
        if (fileName.isEmpty() || ".".equals(fileName) || "..".equals(fileName)
                || !fileName.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            throw new IllegalArgumentException("Backup target must be a .jar file: " + raw);
        }
        return norm;
    }

    public String fileName() {
        int slash = sourceRelativePath.lastIndexOf('/');
        return slash >= 0 ? sourceRelativePath.substring(slash + 1) : sourceRelativePath;
    }
}
