package dev.chiffonupdater.cli.util;

import dev.chiffonupdater.cli.CliException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Objects;
import java.util.Optional;

/**
 * Safety guard preventing Ed25519 release private keys (Key A) from ever being created inside
 * or read from any Git repository working tree (§3.3).
 *
 * <p>Detects both standard {@code .git/} directories and worktree/submodule {@code .git} files,
 * and checks both the normalized lexical path and the real path of the deepest existing ancestor
 * so symlinks cannot bypass the check.
 */
public final class GitRepoGuard {
    private GitRepoGuard() {
    }

    /**
     * Checks whether {@code targetPath} lies inside a Git repository and throws {@link CliException}
     * with an explicit security warning if so.
     */
    public static void assertNotInsideGitRepository(Path targetPath, String roleDescription) {
        Objects.requireNonNull(targetPath, "targetPath");
        Optional<Path> gitRoot = findEnclosingGitRoot(targetPath);
        if (gitRoot.isPresent()) {
            throw CliException.failure(
                    "[SECURITY WARNING] Refusing to use " + roleDescription + " inside a Git repository!\n"
                            + "  Target path : " + targetPath.toAbsolutePath().normalize() + "\n"
                            + "  Git repo    : " + gitRoot.get() + "\n"
                            + "  Reason      : Release signing private keys (Key A) must be stored offline outside any Git repository (§3.3)."
            );
        }
    }

    /**
     * Returns the enclosing Git repository root directory if {@code path} is inside any Git repo.
     */
    public static Optional<Path> findEnclosingGitRoot(Path path) {
        Objects.requireNonNull(path, "path");
        Path normalized = path.toAbsolutePath().normalize();

        Optional<Path> lexicalHit = scanPathAndAncestors(normalized);
        if (lexicalHit.isPresent()) {
            return lexicalHit;
        }

        // Also resolve real path of the deepest existing ancestor to defeat symlinks pointing into a Git repo
        Path existing = normalized;
        while (existing != null && !Files.exists(existing, LinkOption.NOFOLLOW_LINKS)) {
            existing = existing.getParent();
        }
        if (existing != null) {
            try {
                Path realExisting = existing.toRealPath();
                Optional<Path> realHit = scanPathAndAncestors(realExisting);
                if (realHit.isPresent()) {
                    return realHit;
                }
            } catch (IOException ignored) {
                // Fall back to lexical scan result already evaluated above
            }
        }
        return Optional.empty();
    }

    private static Optional<Path> scanPathAndAncestors(Path normalized) {
        // Direct hit if any path component itself is ".git"
        for (int i = 0; i < normalized.getNameCount(); i++) {
            if (".git".equalsIgnoreCase(normalized.getName(i).toString())) {
                Path parent = normalized.getRoot();
                for (int j = 0; j < i; j++) {
                    parent = parent != null ? parent.resolve(normalized.getName(j)) : normalized.getName(j);
                }
                return Optional.of(parent != null ? parent : normalized);
            }
        }

        // Walk upward from normalized itself (if dir or not-yet-created dir) and all ancestors
        Path cursor = Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)
                ? normalized.getParent()
                : normalized;

        while (cursor != null) {
            Path gitMarker = cursor.resolve(".git");
            if (Files.exists(gitMarker, LinkOption.NOFOLLOW_LINKS)) {
                return Optional.of(cursor);
            }
            cursor = cursor.getParent();
        }
        return Optional.empty();
    }
}
