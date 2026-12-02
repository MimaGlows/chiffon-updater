package dev.chiffonupdater.core.state;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.Objects;

/**
 * Cached metadata for a single file managed by Chiffon Updater in {@code .chiffon-state.json} (FR-9.10, §12.4).
 *
 * <p>Stores exact {@code (size, mtimeEpochSecond, mtimeNano, hashFormat, hash)} so stat fast-checks
 * catch both millisecond and sub-millisecond modification timestamp changes (A39, A40).
 */
public record ManagedFileRecord(
        long size,
        long mtimeEpochSecond,
        int mtimeNano,
        HashAlgorithm hashFormat,
        String hash
) {
    public ManagedFileRecord {
        if (size < 0) {
            throw new IllegalArgumentException("File size must not be negative: " + size);
        }
        if (mtimeNano < 0 || mtimeNano > 999_999_999) {
            throw new IllegalArgumentException("mtimeNano out of range: " + mtimeNano);
        }
        Objects.requireNonNull(hashFormat, "hashFormat");
        hash = HashUtil.normalizeHex(hashFormat, hash);
    }

    public static ManagedFileRecord fromAttributes(BasicFileAttributes attrs, HashAlgorithm hashFormat, String hash) {
        Objects.requireNonNull(attrs, "attrs");
        Instant mtime = attrs.lastModifiedTime().toInstant();
        return new ManagedFileRecord(attrs.size(), mtime.getEpochSecond(), mtime.getNano(), hashFormat, hash);
    }

    public long mtimeMillis() {
        return Instant.ofEpochSecond(mtimeEpochSecond, mtimeNano).toEpochMilli();
    }

    public boolean matchesStat(BasicFileAttributes attrs) {
        if (attrs == null || !attrs.isRegularFile()) {
            return false;
        }
        if (attrs.size() != size) {
            return false;
        }
        Instant actual = attrs.lastModifiedTime().toInstant();
        return actual.getEpochSecond() == mtimeEpochSecond && actual.getNano() == mtimeNano;
    }
}
