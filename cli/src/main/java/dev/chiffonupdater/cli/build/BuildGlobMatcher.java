package dev.chiffonupdater.cli.build;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Pure Java 21 glob matcher supporting {@code *}, {@code **}, {@code ?} on forward-slash NFC-normalized
 * relative paths, plus basic {@code .packwizignore} parsing.
 */
public final class BuildGlobMatcher {
    private final String rawPattern;
    private final Pattern compiled;

    public BuildGlobMatcher(String rawPattern) {
        Objects.requireNonNull(rawPattern, "rawPattern");
        String trimmed = rawPattern.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Glob pattern must not be blank");
        }
        this.rawPattern = trimmed;
        this.compiled = compileGlob(normalizePattern(trimmed));
    }

    public String rawPattern() {
        return rawPattern;
    }

    public boolean matches(String relativePath) {
        if (relativePath == null || relativePath.isEmpty()) {
            return false;
        }
        String norm = normalizePath(relativePath);
        return compiled.matcher(norm).matches();
    }

    public static String normalizePath(String path) {
        String s = Normalizer.normalize(path.replace('\\', '/'), Normalizer.Form.NFC);
        while (s.startsWith("./")) {
            s = s.substring(2);
        }
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        return s;
    }

    private static String normalizePattern(String pattern) {
        String s = normalizePath(pattern);
        if (s.endsWith("/")) {
            s = s + "**";
        }
        return s;
    }

    private static Pattern compileGlob(String glob) {
        StringBuilder rx = new StringBuilder("^");
        int i = 0;
        int len = glob.length();
        while (i < len) {
            char c = glob.charAt(i);
            if (c == '*') {
                boolean isDoubleStar = (i + 1 < len && glob.charAt(i + 1) == '*');
                if (isDoubleStar) {
                    // Handle "/**/" (zero or more intermediate directories)
                    boolean slashBefore = (i > 0 && glob.charAt(i - 1) == '/');
                    boolean slashAfter = (i + 2 < len && glob.charAt(i + 2) == '/');
                    if (slashBefore && slashAfter) {
                        // Already emitted '/' from previous char -> replace trailing '/' with '(?:/|/.+/)'
                        rx.setLength(rx.length() - 1);
                        rx.append("(?:/|/.+/)");
                        i += 3;
                    } else if (slashAfter && i == 0) {
                        // Leading "**/" matches zero or more directories
                        rx.append("(?:.+/)?");
                        i += 3;
                    } else if (slashBefore && i + 2 == len) {
                        // Trailing "/**" matches directory itself or anything underneath
                        rx.setLength(rx.length() - 1);
                        rx.append("(?:/.*)?");
                        i += 2;
                    } else {
                        rx.append(".*");
                        i += 2;
                    }
                } else {
                    rx.append("[^/]*");
                    i++;
                }
            } else if (c == '?') {
                rx.append("[^/]");
                i++;
            } else if ("\\^$.|+()[]{}".indexOf(c) >= 0) {
                rx.append('\\').append(c);
                i++;
            } else {
                rx.append(c);
                i++;
            }
        }
        rx.append('$');
        return Pattern.compile(rx.toString(), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
    }

    /**
     * Loads ignore patterns from {@code <packDir>/.packwizignore} if present.
     */
    public static List<BuildGlobMatcher> loadPackwizIgnore(Path packDir) throws IOException {
        Path ignoreFile = packDir.resolve(".packwizignore");
        if (!Files.isRegularFile(ignoreFile, LinkOption.NOFOLLOW_LINKS)) {
            return List.of();
        }
        List<String> lines = Files.readAllLines(ignoreFile, StandardCharsets.UTF_8);
        List<BuildGlobMatcher> matchers = new ArrayList<>();
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("!")) {
                continue;
            }
            String normalized = line.replace('\\', '/');
            boolean anchored = normalized.startsWith("/");
            if (anchored) {
                normalized = normalized.substring(1);
            }
            if (normalized.isEmpty()) {
                continue;
            }
            if (normalized.endsWith("/")) {
                String dir = normalized.substring(0, normalized.length() - 1);
                if (!anchored && !dir.contains("/")) {
                    matchers.add(new BuildGlobMatcher("**/" + dir + "/**"));
                } else {
                    matchers.add(new BuildGlobMatcher(dir + "/**"));
                }
            } else if (!anchored && !normalized.contains("/")) {
                matchers.add(new BuildGlobMatcher("**/" + normalized));
                matchers.add(new BuildGlobMatcher("**/" + normalized + "/**"));
            } else {
                matchers.add(new BuildGlobMatcher(normalized));
                if (!normalized.contains("*")) {
                    matchers.add(new BuildGlobMatcher(normalized + "/**"));
                }
            }
        }
        return List.copyOf(matchers);
    }
}
