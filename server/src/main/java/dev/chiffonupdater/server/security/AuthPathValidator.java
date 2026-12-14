package dev.chiffonupdater.server.security;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Strict validator for {@code POST /pack/auth} requested paths.
 *
 * <p>Permits ONLY paths starting with {@code /files/}, rejecting traversal ({@code ..} including percent-encoded),
 * schemes ({@code ://}), query strings ({@code ?}), fragments ({@code #}), backslashes, double slashes,
 * control characters, and excessive batch counts/lengths.
 */
public final class AuthPathValidator {
    public static final int DEFAULT_MAX_PATHS = 256;
    public static final int DEFAULT_MAX_SINGLE_PATH_LEN = 256;
    public static final int DEFAULT_MAX_TOTAL_PATH_CHARS = 32 * 1024;
    private static final String REQUIRED_FILES_PREFIX = "/files/";
    private static final String REQUIRED_BUNDLES_PREFIX = "/bundles/";

    private AuthPathValidator() {
    }

    public static List<String> validateBatch(List<String> rawPaths) {
        return validateBatch(rawPaths, DEFAULT_MAX_PATHS, DEFAULT_MAX_SINGLE_PATH_LEN, DEFAULT_MAX_TOTAL_PATH_CHARS);
    }

    public static List<String> validateBatch(
            List<String> rawPaths,
            int maxPaths,
            int maxSinglePathLen,
            int maxTotalChars
    ) {
        if (rawPaths == null || rawPaths.isEmpty()) {
            throw new IllegalArgumentException("'paths' must be a non-empty array");
        }
        if (rawPaths.size() > maxPaths) {
            throw new IllegalArgumentException("'paths' exceeds maximum allowed count of " + maxPaths);
        }
        long totalChars = 0L;
        Set<String> validated = new LinkedHashSet<>(rawPaths.size());
        for (int i = 0; i < rawPaths.size(); i++) {
            String raw = rawPaths.get(i);
            validateSinglePath(raw, maxSinglePathLen);
            totalChars += raw.length();
            if (totalChars > maxTotalChars) {
                throw new IllegalArgumentException("Total length of 'paths' exceeds limit of " + maxTotalChars + " characters");
            }
            validated.add(raw);
        }
        return new ArrayList<>(validated);
    }

    public static void validateSinglePath(String rawPath, int maxSinglePathLen) {
        if (rawPath == null || rawPath.isEmpty()) {
            throw new IllegalArgumentException("Path must not be null or empty");
        }
        if (rawPath.length() > maxSinglePathLen) {
            throw new IllegalArgumentException("Path exceeds maximum length of " + maxSinglePathLen);
        }
        if (!rawPath.equals(rawPath.trim())) {
            throw new IllegalArgumentException("Path must not have leading or trailing whitespace");
        }
        checkForbiddenSyntax(rawPath);

        // Also decode percent-encoding and re-check to prevent %2e%2e / %5c / %2f traversal bypasses
        String decoded;
        try {
            decoded = URLDecoder.decode(rawPath.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Path contains malformed percent-encoding");
        }
        checkForbiddenSyntax(decoded);
    }

    private static void checkForbiddenSyntax(String path) {
        String matchedPrefix = null;
        if (path.startsWith(REQUIRED_FILES_PREFIX) && path.length() > REQUIRED_FILES_PREFIX.length()) {
            matchedPrefix = REQUIRED_FILES_PREFIX;
        } else if (path.startsWith(REQUIRED_BUNDLES_PREFIX) && path.length() > REQUIRED_BUNDLES_PREFIX.length()) {
            matchedPrefix = REQUIRED_BUNDLES_PREFIX;
        }
        if (matchedPrefix == null) {
            throw new IllegalArgumentException("Path must start with '/files/' or '/bundles/' and name an object beneath it");
        }
        if (path.contains("://") || path.indexOf(':') >= 0) {
            throw new IllegalArgumentException("Path must not contain URL schemes or ':'");
        }
        if (path.indexOf('?') >= 0 || path.indexOf('#') >= 0) {
            throw new IllegalArgumentException("Path must not contain query strings or fragments");
        }
        if (path.indexOf('\\') >= 0 || path.contains("//")) {
            throw new IllegalArgumentException("Path must not contain backslashes or empty segments");
        }
        for (int i = 0; i < path.length(); i++) {
            char ch = path.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                throw new IllegalArgumentException("Path must not contain control characters");
            }
        }
        String suffix = path.substring(matchedPrefix.length());
        String[] segments = suffix.split("/", -1);
        for (String seg : segments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw new IllegalArgumentException("Path contains forbidden traversal or empty segment");
            }
        }
    }
}
