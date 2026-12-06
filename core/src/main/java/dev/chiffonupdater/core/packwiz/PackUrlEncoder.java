package dev.chiffonupdater.core.packwiz;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * RFC 3986 path-segment percent-encoding and query manipulation helpers for Packwiz URLs (A14, FR-8.6).
 */
public final class PackUrlEncoder {
    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    private PackUrlEncoder() {
    }

    /**
     * Percent-encodes each {@code '/'} separated segment of {@code relativePath} using UTF-8,
     * preserving {@code '/'} separators so Chinese characters, spaces, and parentheses work reliably (A14).
     */
    public static String encodeRelativePath(String relativePath) {
        Objects.requireNonNull(relativePath, "relativePath");
        String[] segments = relativePath.split("/", -1);
        StringBuilder out = new StringBuilder(relativePath.length() + 16);
        for (int i = 0; i < segments.length; i++) {
            if (i > 0) {
                out.append('/');
            }
            encodeSegment(segments[i], out);
        }
        return out.toString();
    }

    /**
     * Resolves {@code relativePath} against {@code baseDirUri} (ensuring a trailing slash on the base directory).
     */
    public static URI resolveRelative(URI baseDirUri, String relativePath) {
        Objects.requireNonNull(baseDirUri, "baseDirUri");
        Objects.requireNonNull(relativePath, "relativePath");
        String baseStr = baseDirUri.toASCIIString();
        if (!baseStr.endsWith("/")) {
            baseStr = baseStr + "/";
        }
        String trimmedRel = relativePath.startsWith("/") ? relativePath.substring(1) : relativePath;
        return URI.create(baseStr + encodeRelativePath(trimmedRel));
    }

    /**
     * Computes the parent directory URI of a manifest file URI (e.g. {@code https://cdn/pack/pack.toml} -> {@code https://cdn/pack/}).
     */
    public static URI parentDirectoryUri(URI fileUri) {
        Objects.requireNonNull(fileUri, "fileUri");
        String raw = fileUri.toASCIIString();
        int queryIdx = raw.indexOf('?');
        if (queryIdx >= 0) {
            raw = raw.substring(0, queryIdx);
        }
        int fragIdx = raw.indexOf('#');
        if (fragIdx >= 0) {
            raw = raw.substring(0, fragIdx);
        }
        int lastSlash = raw.lastIndexOf('/');
        if (lastSlash < 0) {
            return URI.create(raw + "/");
        }
        return URI.create(raw.substring(0, lastSlash + 1));
    }

    /**
     * Appends {@code ?v=<hash8>} (or {@code &v=<hash8>} if a query already exists) for CDN cache busting (FR-8.6, A12).
     */
    public static URI withCacheBuster(URI uri, String expectedHashHex) {
        Objects.requireNonNull(uri, "uri");
        Objects.requireNonNull(expectedHashHex, "expectedHashHex");
        String prefix8 = expectedHashHex.length() >= 8 ? expectedHashHex.substring(0, 8) : expectedHashHex;
        String raw = uri.toASCIIString();
        int fragIdx = raw.indexOf('#');
        String fragment = fragIdx >= 0 ? raw.substring(fragIdx) : "";
        String withoutFrag = fragIdx >= 0 ? raw.substring(0, fragIdx) : raw;
        if (withoutFrag.contains("?v=" + prefix8) || withoutFrag.contains("&v=" + prefix8)) {
            return uri;
        }
        char sep = withoutFrag.contains("?") ? '&' : '?';
        return URI.create(withoutFrag + sep + "v=" + prefix8 + fragment);
    }

    /**
     * Safely normalizes an HTTP 301/302/303/307/308 {@code Location} header value (percent-encoding
     * raw spaces, square brackets {@code [}/{@code ]}, and non-ASCII characters in path/query/fragment
     * without double-encoding existing valid {@code %XX} escape sequences) and resolves it against
     * {@code baseUri}.
     *
     * <p>Callers MUST still validate the returned {@link URI} through {@code UrlValidator} /
     * {@code HostPolicy} / {@code SsrfGuard}.
     *
     * @throws IllegalArgumentException if {@code rawLocation} is blank, contains control characters,
     *                                  contains an invalid authority, or cannot be parsed as a URI
     */
    public static URI resolveRedirectLocation(URI baseUri, String rawLocation) {
        Objects.requireNonNull(baseUri, "baseUri");
        String normalized = normalizeRedirectLocation(rawLocation);
        URI target = URI.create(normalized);
        return baseUri.resolve(target);
    }

    /**
     * Normalizes a raw HTTP {@code Location} string so path, query, and fragment components satisfy
     * RFC 3986 ASCII URI syntax without double-encoding existing {@code %XX} triplets.
     */
    public static String normalizeRedirectLocation(String rawLocation) {
        if (rawLocation == null || rawLocation.isBlank()) {
            throw new IllegalArgumentException("Redirect Location must not be blank");
        }
        String trimmed = rawLocation.trim();
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                throw new IllegalArgumentException("Redirect Location contains illegal control character");
            }
        }

        int fragIdx = trimmed.indexOf('#');
        String withoutFrag = fragIdx >= 0 ? trimmed.substring(0, fragIdx) : trimmed;
        String rawFrag = fragIdx >= 0 ? trimmed.substring(fragIdx + 1) : null;

        int queryIdx = withoutFrag.indexOf('?');
        String beforeQuery = queryIdx >= 0 ? withoutFrag.substring(0, queryIdx) : withoutFrag;
        String rawQuery = queryIdx >= 0 ? withoutFrag.substring(queryIdx + 1) : null;

        StringBuilder out = new StringBuilder(trimmed.length() + 16);
        int schemeSep = findSchemeSeparator(beforeQuery);
        if (schemeSep >= 0) {
            int authStart = schemeSep + 3;
            int pathStart = findAuthorityEnd(beforeQuery, authStart);
            String authority = beforeQuery.substring(authStart, pathStart);
            validateRedirectAuthority(authority);
            out.append(beforeQuery, 0, pathStart);
            if (pathStart < beforeQuery.length()) {
                encodeRedirectComponent(beforeQuery.substring(pathStart), false, out);
            }
        } else if (beforeQuery.startsWith("//")) {
            int pathStart = findAuthorityEnd(beforeQuery, 2);
            String authority = beforeQuery.substring(2, pathStart);
            validateRedirectAuthority(authority);
            out.append(beforeQuery, 0, pathStart);
            if (pathStart < beforeQuery.length()) {
                encodeRedirectComponent(beforeQuery.substring(pathStart), false, out);
            }
        } else {
            encodeRedirectComponent(beforeQuery, false, out);
        }

        if (rawQuery != null) {
            out.append('?');
            encodeRedirectComponent(rawQuery, true, out);
        }
        if (rawFrag != null) {
            out.append('#');
            encodeRedirectComponent(rawFrag, true, out);
        }
        return out.toString();
    }

    private static int findSchemeSeparator(String s) {
        int sep = s.indexOf("://");
        if (sep <= 0) {
            return -1;
        }
        char first = s.charAt(0);
        if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z'))) {
            return -1;
        }
        for (int i = 1; i < sep; i++) {
            char c = s.charAt(i);
            boolean valid = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '+' || c == '-' || c == '.';
            if (!valid) {
                return -1;
            }
        }
        return sep;
    }

    private static int findAuthorityEnd(String s, int authStart) {
        int slash = s.indexOf('/', authStart);
        return slash >= 0 ? slash : s.length();
    }

    private static void validateRedirectAuthority(String authority) {
        if (authority.isEmpty()) {
            throw new IllegalArgumentException("Redirect Location has empty authority");
        }
        for (int i = 0; i < authority.length(); i++) {
            char c = authority.charAt(i);
            if (c <= 0x20 || c == 0x7F || c == '\\') {
                throw new IllegalArgumentException("Redirect Location authority contains illegal character");
            }
        }
    }

    private static void encodeRedirectComponent(String input, boolean isQueryOrFragment, StringBuilder out) {
        int i = 0;
        int len = input.length();
        while (i < len) {
            char c = input.charAt(i);
            if (c == '%' && i + 2 < len && isHexDigit(input.charAt(i + 1)) && isHexDigit(input.charAt(i + 2))) {
                out.append('%').append(input.charAt(i + 1)).append(input.charAt(i + 2));
                i += 3;
                continue;
            }
            if (c < 0x80 && isAllowedRedirectChar(c, isQueryOrFragment)) {
                out.append(c);
                i++;
                continue;
            }
            int cp = input.codePointAt(i);
            int charCount = Character.charCount(cp);
            byte[] utf8 = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8);
            for (byte b : utf8) {
                int ub = b & 0xFF;
                out.append('%');
                out.append(HEX[(ub >>> 4) & 0x0F]);
                out.append(HEX[ub & 0x0F]);
            }
            i += charCount;
        }
    }

    private static boolean isAllowedRedirectChar(char c, boolean isQueryOrFragment) {
        if (isUnreserved(c)) {
            return true;
        }
        return switch (c) {
            case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/' -> true;
            case '?' -> isQueryOrFragment;
            default -> false;
        };
    }

    private static boolean isHexDigit(char c) {
        return (c >= '0' && c <= '9')
                || (c >= 'A' && c <= 'F')
                || (c >= 'a' && c <= 'f');
    }

    private static void encodeSegment(String segment, StringBuilder out) {
        byte[] bytes = segment.getBytes(StandardCharsets.UTF_8);
        for (byte b : bytes) {
            int ub = b & 0xFF;
            if (isUnreserved(ub)) {
                out.append((char) ub);
            } else {
                out.append('%');
                out.append(HEX[(ub >>> 4) & 0x0F]);
                out.append(HEX[ub & 0x0F]);
            }
        }
    }

    private static boolean isUnreserved(int c) {
        return (c >= 'A' && c <= 'Z')
                || (c >= 'a' && c <= 'z')
                || (c >= '0' && c <= '9')
                || c == '-' || c == '.' || c == '_' || c == '~';
    }
}
