package dev.chiffonupdater.core.state;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Local file integrity checker implementing {@code (size, mtime)} fast-check caching with
 * automatic fallback to cryptographic hashing on any metadata mismatch (FR-9.10, FR-9.11, A9, A39, A40).
 */
public final class LocalIntegrityChecker {
    public enum Verdict {
        MISSING,
        PRESERVED,
        CACHE_HIT,
        HASH_MATCH,
        HASH_MISMATCH
    }

    public record CheckResult(
            Verdict verdict,
            ManagedFileRecord refreshedRecord,
            String actualHash
    ) {
        public boolean needsDownload() {
            return verdict == Verdict.MISSING || verdict == Verdict.HASH_MISMATCH;
        }
    }

    private final Consumer<Path> hashComputedHook;

    public LocalIntegrityChecker() {
        this(path -> {});
    }

    /**
     * Creates a checker with an instrumentation callback invoked whenever a full file hash is computed
     * (useful for observability and proving zero hashes are computed on fast-check hits in A39).
     */
    public LocalIntegrityChecker(Consumer<Path> hashComputedHook) {
        this.hashComputedHook = Objects.requireNonNull(hashComputedHook, "hashComputedHook");
    }

    public CheckResult checkManagedFile(
            Path localFile,
            HashAlgorithm expectedAlgorithm,
            String expectedHash,
            boolean preserve,
            ManagedFileRecord cachedRecord,
            boolean bypassCache
    ) throws IOException {
        Objects.requireNonNull(localFile, "localFile");
        Objects.requireNonNull(expectedAlgorithm, "expectedAlgorithm");
        String normalizedExpected = HashUtil.normalizeHex(expectedAlgorithm, expectedHash);

        if (!Files.exists(localFile, LinkOption.NOFOLLOW_LINKS)) {
            return new CheckResult(Verdict.MISSING, null, null);
        }

        BasicFileAttributes attrs = Files.readAttributes(localFile, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attrs.isRegularFile()) {
            return new CheckResult(Verdict.HASH_MISMATCH, null, null);
        }

        if (preserve) {
            return new CheckResult(Verdict.PRESERVED, cachedRecord, null);
        }

        if (!bypassCache
                && cachedRecord != null
                && cachedRecord.hashFormat() == expectedAlgorithm
                && HashUtil.constantTimeEqualsHex(cachedRecord.hash(), normalizedExpected)
                && cachedRecord.matchesStat(attrs)) {
            return new CheckResult(Verdict.CACHE_HIT, cachedRecord, cachedRecord.hash());
        }

        hashComputedHook.accept(localFile);
        String actualHash = HashUtil.hashHex(expectedAlgorithm, localFile);
        if (HashUtil.constantTimeEqualsHex(normalizedExpected, actualHash)) {
            ManagedFileRecord refreshed = ManagedFileRecord.fromAttributes(attrs, expectedAlgorithm, actualHash);
            return new CheckResult(Verdict.HASH_MATCH, refreshed, actualHash);
        }
        return new CheckResult(Verdict.HASH_MISMATCH, null, actualHash);
    }

    /**
     * Always computes the actual hash on disk (never relies solely on mtime) before authorizing a delete (FR-9.5, A10).
     */
    public boolean matchesRecordedHashOnDisk(Path localFile, ManagedFileRecord recorded) throws IOException {
        Objects.requireNonNull(localFile, "localFile");
        Objects.requireNonNull(recorded, "recorded");
        if (!Files.exists(localFile, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        BasicFileAttributes attrs = Files.readAttributes(localFile, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attrs.isRegularFile()) {
            return false;
        }
        hashComputedHook.accept(localFile);
        String actual = HashUtil.hashHex(recorded.hashFormat(), localFile);
        return HashUtil.constantTimeEqualsHex(recorded.hash(), actual);
    }
}
