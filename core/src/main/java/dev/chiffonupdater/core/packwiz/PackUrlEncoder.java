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
