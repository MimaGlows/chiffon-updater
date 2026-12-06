package dev.chiffonupdater.cli.build;

import dev.chiffonupdater.core.packwiz.GlobPathMatcher;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * CLI glob matcher facade delegating to {@link GlobPathMatcher} in {@code :core}.
 */
public final class BuildGlobMatcher {
    private final GlobPathMatcher delegate;

    public BuildGlobMatcher(String rawPattern) {
        this.delegate = new GlobPathMatcher(rawPattern);
    }

    private BuildGlobMatcher(GlobPathMatcher delegate) {
        this.delegate = delegate;
    }

    public String rawPattern() {
        return delegate.rawPattern();
    }

    public boolean matches(String relativePath) {
        return delegate.matches(relativePath);
    }

    public static String normalizePath(String path) {
        return GlobPathMatcher.normalizePath(path);
    }

    public static List<BuildGlobMatcher> loadPackwizIgnore(Path packDir) throws IOException {
        return GlobPathMatcher.loadPackwizIgnore(packDir).stream()
                .map(BuildGlobMatcher::new)
                .toList();
    }
}
