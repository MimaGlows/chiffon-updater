package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Objects;
import java.util.UUID;

/**
 * Cross-platform atomic file persistence and cleanup utilities (FR-7.5, FR-6.4).
 *
 * <p>Writes to a sibling {@code .tmp} file, invokes {@code fsync} ({@link FileChannel#force(boolean)}),
 * and moves atomically with a safe non-atomic fallback if the filesystem does not support {@code ATOMIC_MOVE}.
 */
public final class AtomicFileOps {
    private AtomicFileOps() {
    }

    public static void writeAtomically(Path target, byte[] bytes) throws IOException {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(bytes, "bytes");
        Path parent = target.toAbsolutePath().normalize().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        String tmpName = "." + target.getFileName().toString() + "." + UUID.randomUUID() + ".tmp";
        Path tmp = parent != null ? parent.resolve(tmpName) : target.resolveSibling(tmpName);
        boolean moved = false;
        try {
            try (FileChannel channel = FileChannel.open(
                    tmp,
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE
            )) {
                ByteBuffer buf = ByteBuffer.wrap(bytes);
                while (buf.hasRemaining()) {
                    channel.write(buf);
                }
                channel.force(true);
            }
            moveAtomicallyWithFallback(tmp, target);
            moved = true;
        } finally {
            if (!moved) {
                deleteQuietly(tmp);
            }
        }
    }

    /**
     * Moves {@code source} to {@code target}, preferring {@code ATOMIC_MOVE | REPLACE_EXISTING}.
     * If {@link AtomicMoveNotSupportedException} is thrown, falls back safely via a sibling temporary copy
     * + {@code fsync} + {@code REPLACE_EXISTING} so a half-written file never lands at {@code target} (FR-7.5).
     */
    public static void moveAtomicallyWithFallback(Path source, Path target) throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
        Path parent = target.toAbsolutePath().normalize().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            // Safe fallback: if source is in another directory/mount, stage into target's directory first
            Path siblingTmp = parent != null
                    ? parent.resolve("." + target.getFileName().toString() + "." + UUID.randomUUID() + ".tmp")
                    : target.resolveSibling("." + target.getFileName().toString() + "." + UUID.randomUUID() + ".tmp");
            boolean replaced = false;
            try {
                Files.copy(source, siblingTmp, StandardCopyOption.REPLACE_EXISTING);
                fsyncFile(siblingTmp);
                Files.move(siblingTmp, target, StandardCopyOption.REPLACE_EXISTING);
                replaced = true;
                deleteQuietly(source);
            } finally {
                if (!replaced) {
                    deleteQuietly(siblingTmp);
                }
            }
        }
    }

    /**
     * Moves {@code source} to {@code target}, preferring {@code ATOMIC_MOVE | REPLACE_EXISTING}.
     * On cross-partition fallback ({@link AtomicMoveNotSupportedException}), copies to a sibling temp file,
     * calls {@code fsync}, verifies SHA-256 equality with {@code source}, moves into {@code target}, and
     * deletes {@code source} ONLY after verified replacement succeeds.
     */
    public static void moveAtomicallyVerifiedWithFallback(Path source, Path target) throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(target, "target");
        Path parent = target.toAbsolutePath().normalize().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            String sourceSha256 = HashUtil.sha256Hex(source);
            Path siblingTmp = parent != null
                    ? parent.resolve("." + target.getFileName().toString() + "." + UUID.randomUUID() + ".tmp")
                    : target.resolveSibling("." + target.getFileName().toString() + "." + UUID.randomUUID() + ".tmp");
            boolean replaced = false;
            try {
                Files.copy(source, siblingTmp, StandardCopyOption.REPLACE_EXISTING);
                fsyncFile(siblingTmp);
                String copiedSha256 = HashUtil.sha256Hex(siblingTmp);
                if (!HashUtil.constantTimeEqualsHex(sourceSha256, copiedSha256)) {
                    throw new IOException("Cross-partition backup copy SHA-256 verification failed for " + source);
                }
                Files.move(siblingTmp, target, StandardCopyOption.REPLACE_EXISTING);
                replaced = true;
                Files.deleteIfExists(source);
            } finally {
                if (!replaced) {
                    deleteQuietly(siblingTmp);
                }
            }
        }
    }

    public static void fsyncFile(Path path) throws IOException {
        try (FileChannel ch = FileChannel.open(path, StandardOpenOption.WRITE)) {
            ch.force(true);
        }
    }

    /**
     * Moves a directory {@code sourceDir} to non-existent {@code targetDir}, preferring an O(1)
     * same-filesystem {@code ATOMIC_MOVE} rename and falling back to a recursive copy + delete if
     * cross-volume moves are ever encountered.
     */
    public static void moveDirectoryAtomicallyWithFallback(Path sourceDir, Path targetDir) throws IOException {
        Objects.requireNonNull(sourceDir, "sourceDir");
        Objects.requireNonNull(targetDir, "targetDir");
        Path normalizedSource = sourceDir.toAbsolutePath().normalize();
        Path normalizedTarget = targetDir.toAbsolutePath().normalize();
        Path parent = normalizedTarget.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try {
            Files.move(normalizedSource, normalizedTarget, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            try {
                Files.move(normalizedSource, normalizedTarget);
            } catch (IOException crossDeviceEx) {
                copyDirectoryRecursively(normalizedSource, normalizedTarget);
                deleteRecursivelyQuietly(normalizedSource);
            }
        }
    }

    private static void copyDirectoryRecursively(Path sourceDir, Path targetDir) throws IOException {
        Files.walkFileTree(sourceDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) throws IOException {
                Path rel = sourceDir.relativize(dir);
                Files.createDirectories(targetDir.resolve(rel));
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Path rel = sourceDir.relativize(file);
                Path dest = targetDir.resolve(rel);
                if (dest.getParent() != null) {
                    Files.createDirectories(dest.getParent());
                }
                Files.copy(file, dest, StandardCopyOption.REPLACE_EXISTING);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    /**
     * Grants POSIX {@code 755} ({@code rwxr-xr-x}) permissions ONLY for the verified FFmpeg binary on macOS/Linux (FR-6.4, FR-7.6).
     */
    public static void setPosixExecutable755(Path ffmpegBinary) throws IOException {
        Objects.requireNonNull(ffmpegBinary, "ffmpegBinary");
        if (Files.getFileStore(ffmpegBinary).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(ffmpegBinary, PosixFilePermissions.fromString("rwxr-xr-x"));
        }
    }

    /**
     * Restricts a sensitive local file to owner-only read/write ({@code rw-------}, POSIX {@code 0600})
     * when running on a POSIX filesystem. No-op on non-POSIX filesystems.
     */
    public static void setPosixOwnerReadWrite600(Path file) throws IOException {
        Objects.requireNonNull(file, "file");
        if (Files.exists(file) && Files.getFileStore(file).supportsFileAttributeView("posix")) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
    }

    public static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
        }
    }

    public static void deleteRecursivelyQuietly(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try {
            Files.walkFileTree(root, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    deleteQuietly(file);
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path dir, IOException exc) {
                    deleteQuietly(dir);
                    return FileVisitResult.CONTINUE;
                }
            });
        } catch (IOException ignored) {
        }
    }
}
