package dev.chiffonupdater.server;

import com.sun.net.httpserver.HttpExchange;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure Java 21 read-only static modpack HTTP file handler for {@code standalone} mode ({@code /pack/*}).
 *
 * <p>Security &amp; performance guarantees:
 * <ul>
 *   <li>Strictly supports {@code GET} and {@code HEAD} only ({@code 405} otherwise)</li>
 *   <li>Raw + decoded path normalization, encoded traversal rejection, and per-segment
 *       {@link LinkOption#NOFOLLOW_LINKS} symlink blocking</li>
 *   <li>Defense-in-depth sensitive filename blocklist (never exposes {@code *.priv}, {@code *.enc.json},
 *       {@code chiffon-updater-server.json}, {@code admin-token.json}, etc.)</li>
 *   <li>Two-tier {@code Cache-Control}: immutable content-addressed paths ({@code index-*.toml},
 *       {@code files/*}, {@code mods/*}, {@code runtimes/*}) emit {@code public, max-age=2592000, immutable};
 *       all other paths (including {@code release.json}, {@code release.json.sig}, {@code pack.toml},
 *       {@code .well-known/*}) emit {@code no-cache, no-store, must-revalidate}</li>
 *   <li>Single-range RFC 9110 {@code Range} resume ({@code 206}/{@code 416}); multi-range requests cleanly
 *       fall back to full {@code 200 OK}</li>
 *   <li>Fixed 64 KB {@link FileChannel} streaming so multi-hundred-MB archives never load into heap</li>
 *   <li>Proper JDK {@code HttpServer} {@code HEAD} handling: explicit {@code Content-Length} header with
 *       {@code sendResponseHeaders(status, -1)}</li>
 * </ul>
 */
public final class StaticPackHttpHandler {
    public static final String CACHE_CONTROL_NO_STORE = "no-cache, no-store, must-revalidate";
    public static final String CACHE_CONTROL_IMMUTABLE = "public, max-age=2592000, immutable";
    private static final int STREAM_BUFFER_BYTES = 64 * 1024;
    private static final Pattern VERSIONED_INDEX_PATTERN = Pattern.compile("^index-[^.][^/]*\\.toml$", Pattern.CASE_INSENSITIVE);
    private static final Set<String> FORBIDDEN_EXACT_FILENAMES = Set.of(
            "chiffon-updater-server.json",
            "admin-token.json",
            "runtime-state.json",
            "handshake-state.json",
            "key-a.enc.json",
            ".server.lock",
            ".env"
    );
    private static final Set<String> FORBIDDEN_DIRECTORIES = Set.of(
            "chiffon-server",
            ".git"
    );
    private static final List<String> FORBIDDEN_SUFFIXES = List.of(
            ".priv",
            ".pem",
            ".key",
            ".p12",
            ".jks",
            ".enc.json"
    );

    private final Path staticRootDir;

    public StaticPackHttpHandler(Path staticRootDir) {
        Objects.requireNonNull(staticRootDir, "staticRootDir");
        this.staticRootDir = staticRootDir.toAbsolutePath().normalize();
    }

    public Path staticRootDir() {
        return staticRootDir;
    }

    /**
     * Handles a {@code /pack/<relative>} request on the business port.
     */
    public void handlePackRequest(HttpExchange exchange, String rawRequestPath) throws IOException {
        Objects.requireNonNull(exchange, "exchange");
        String prefix = "/pack/";
        if (rawRequestPath == null || !rawRequestPath.startsWith(prefix) || rawRequestPath.length() <= prefix.length()) {
            sendErrorJson(exchange, 404, "not_found", "Static pack resource not found");
            return;
        }
        String rawRelative = rawRequestPath.substring(prefix.length());
        serveRelativePath(exchange, rawRelative, false);
    }

    /**
     * Serves {@code /.well-known/chiffon.json} or {@code /.well-known/chiffon.json.sig} strictly
     * from {@code <staticPackDir>/.well-known/} with {@code no-cache, no-store, must-revalidate}.
     */
    public void handleWellKnownBootstrap(HttpExchange exchange, boolean signatureFile) throws IOException {
        String rel = signatureFile ? ".well-known/chiffon.json.sig" : ".well-known/chiffon.json";
        serveRelativePath(exchange, rel, true);
    }

    /**
     * Serves {@code /.well-known/chiffon-launcher.json} or {@code .sig} (falling back to root
     * {@code chiffon-launcher.json(.sig)}) strictly with {@code no-cache, no-store, must-revalidate}.
     */
    public void handleWellKnownLauncher(HttpExchange exchange, boolean signatureFile) throws IOException {
        String wellKnownRel = signatureFile ? ".well-known/chiffon-launcher.json.sig" : ".well-known/chiffon-launcher.json";
        Path wk = staticRootDir.resolve(wellKnownRel);
        if (Files.isRegularFile(wk, LinkOption.NOFOLLOW_LINKS)) {
            serveRelativePath(exchange, wellKnownRel, true);
            return;
        }
        String rootRel = signatureFile ? "chiffon-launcher.json.sig" : "chiffon-launcher.json";
        serveRelativePath(exchange, rootRel, true);
    }

    /**
     * Core read-only static file serving routine with traversal, symlink, Range, ETag, and HEAD support.
     */
    public void serveRelativePath(HttpExchange exchange, String rawRelativePath, boolean forceNoStore) throws IOException {
        String method = exchange.getRequestMethod();
        boolean isGet = "GET".equalsIgnoreCase(method);
        boolean isHead = "HEAD".equalsIgnoreCase(method);
        if (!isGet && !isHead) {
            exchange.getResponseHeaders().set("Allow", "GET, HEAD");
            sendErrorJson(exchange, 405, "method_not_allowed", "Only GET and HEAD are allowed for static pack files");
            return;
        }

        List<String> segments;
        try {
            segments = parseAndValidateRelativeSegments(rawRelativePath);
        } catch (IllegalArgumentException e) {
            sendErrorJson(exchange, 400, "invalid_path", e.getMessage());
            return;
        }

        if (isSensitiveSegments(segments)) {
            sendErrorJson(exchange, 403, "forbidden_path", "Access to sensitive file is forbidden");
            return;
        }

        // Refuse if staticRootDir itself does not exist, is not a directory, or is a symbolic link
        if (!Files.exists(staticRootDir, LinkOption.NOFOLLOW_LINKS)
                || Files.isSymbolicLink(staticRootDir)
                || !Files.isDirectory(staticRootDir, LinkOption.NOFOLLOW_LINKS)) {
            sendErrorJson(exchange, 404, "not_found", "Static pack root is unavailable");
            return;
        }

        // Walk each path component checking NOFOLLOW_LINKS to block directory and file symlink escapes
        Path cursor = staticRootDir;
        for (String seg : segments) {
            cursor = cursor.resolve(seg);
            if (!cursor.toAbsolutePath().normalize().startsWith(staticRootDir)) {
                sendErrorJson(exchange, 403, "forbidden_path", "Path escapes static pack root");
                return;
            }
            if (Files.isSymbolicLink(cursor)) {
                sendErrorJson(exchange, 403, "symlink_forbidden", "Symbolic links are forbidden in static pack directory");
                return;
            }
        }

        Path targetFile = cursor.toAbsolutePath().normalize();
        if (!targetFile.startsWith(staticRootDir) || !Files.isRegularFile(targetFile, LinkOption.NOFOLLOW_LINKS)) {
            sendErrorJson(exchange, 404, "not_found", "File not found");
            return;
        }

        // Defense-in-depth canonical real-path containment check
        Path realRoot = staticRootDir.toRealPath(LinkOption.NOFOLLOW_LINKS);
        Path realTarget = targetFile.toRealPath(LinkOption.NOFOLLOW_LINKS);
        if (!realTarget.startsWith(realRoot)) {
            sendErrorJson(exchange, 403, "forbidden_path", "Resolved path escapes static pack root");
            return;
        }

        BasicFileAttributes attrs = Files.readAttributes(targetFile, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long fileSize = attrs.size();
        Instant lastModified = attrs.lastModifiedTime().toInstant();
        String etag = computeEtag(fileSize, lastModified.toEpochMilli());
        String lastModifiedHeader = DateTimeFormatter.RFC_1123_DATE_TIME.format(lastModified.atOffset(ZoneOffset.UTC));
        String normalizedRelPath = String.join("/", segments);
        String cacheControl = forceNoStore ? CACHE_CONTROL_NO_STORE : resolveCacheControl(normalizedRelPath);
        String contentType = resolveContentType(segments.get(segments.size() - 1));

        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Cache-Control", cacheControl);
        exchange.getResponseHeaders().set("ETag", etag);
        exchange.getResponseHeaders().set("Last-Modified", lastModifiedHeader);
        exchange.getResponseHeaders().set("Accept-Ranges", "bytes");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");

        // Conditional GET/HEAD via If-None-Match
        String ifNoneMatch = exchange.getRequestHeaders().getFirst("If-None-Match");
        if (ifNoneMatch != null && etagMatches(ifNoneMatch, etag)) {
            exchange.sendResponseHeaders(304, -1);
            return;
        }

        // Parse optional single-range HTTP Range header (RFC 9110)
        String rangeHeader = exchange.getRequestHeaders().getFirst("Range");
        String ifRangeHeader = exchange.getRequestHeaders().getFirst("If-Range");
        boolean applyRange = rangeHeader != null && !rangeHeader.isBlank()
                && (ifRangeHeader == null || ifRangeHeader.isBlank() || etagMatches(ifRangeHeader, etag));

        long rangeStart = 0L;
        long rangeEnd = fileSize > 0L ? (fileSize - 1L) : -1L;
        boolean partial = false;

        if (applyRange) {
            RangeParseResult parsedRange = parseSingleByteRange(rangeHeader, fileSize);
            if (parsedRange.kind == RangeKind.UNSATISFIABLE) {
                exchange.getResponseHeaders().set("Content-Range", "bytes */" + fileSize);
                exchange.getResponseHeaders().set("Content-Length", "0");
                exchange.sendResponseHeaders(416, -1);
                return;
            }
            if (parsedRange.kind == RangeKind.VALID_SINGLE) {
                rangeStart = parsedRange.start;
                rangeEnd = parsedRange.end;
                partial = true;
            }
            // MULTI_RANGE_FALLBACK or IGNORE_NON_BYTES -> intentionally falls back to full 200 OK per RFC 9110
        }

        long contentLength = partial ? (rangeEnd - rangeStart + 1L) : fileSize;
        int status = partial ? 206 : 200;
        if (partial) {
            exchange.getResponseHeaders().set("Content-Range", "bytes " + rangeStart + "-" + rangeEnd + "/" + fileSize);
        }

        if (isHead) {
            // JDK HttpServer requires explicit Content-Length header + -1 length for HEAD responses
            exchange.getResponseHeaders().set("Content-Length", Long.toString(contentLength));
            exchange.sendResponseHeaders(status, -1);
            return;
        }

        if (contentLength == 0L) {
            exchange.getResponseHeaders().set("Content-Length", "0");
            exchange.sendResponseHeaders(status, -1);
            return;
        }

        exchange.sendResponseHeaders(status, contentLength);
        streamFileSlice(targetFile, rangeStart, contentLength, exchange.getResponseBody());
    }

    /**
     * Two-tier {@code Cache-Control} policy:
     * <ul>
     *   <li>Immutable content-addressed/versioned resources ({@code index-*.toml}, {@code files/*},
     *       {@code mods/*}, {@code runtimes/*}): {@code public, max-age=2592000, immutable}</li>
     *   <li>All other paths (including {@code release.json}, {@code release.json.sig}, {@code pack.toml},
     *       {@code .well-known/*}): {@code no-cache, no-store, must-revalidate}</li>
     * </ul>
     */
    public static String resolveCacheControl(String normalizedRelPath) {
        if (normalizedRelPath == null || normalizedRelPath.isBlank()) {
            return CACHE_CONTROL_NO_STORE;
        }
        String lower = normalizedRelPath.toLowerCase(Locale.ROOT);
        if (lower.startsWith("files/") || lower.startsWith("kubejs/_files/")
                || lower.startsWith("bundles/") || lower.startsWith("mods/") || lower.startsWith("runtimes/")) {
            return CACHE_CONTROL_IMMUTABLE;
        }
        if (lower.indexOf('/') < 0 && VERSIONED_INDEX_PATTERN.matcher(lower).matches()) {
            return CACHE_CONTROL_IMMUTABLE;
        }
        return CACHE_CONTROL_NO_STORE;
    }

    static List<String> parseAndValidateRelativeSegments(String rawRelativePath) {
        if (rawRelativePath == null || rawRelativePath.isEmpty()) {
            throw new IllegalArgumentException("Empty static pack path");
        }
        if (rawRelativePath.length() > 1024) {
            throw new IllegalArgumentException("Static pack path exceeds maximum length");
        }
        for (int i = 0; i < rawRelativePath.length(); i++) {
            char ch = rawRelativePath.charAt(i);
            if (ch <= 0x1F || ch == 0x7F || ch == '\\') {
                throw new IllegalArgumentException("Static pack path contains illegal character");
            }
        }
        String lowerRaw = rawRelativePath.toLowerCase(Locale.ROOT);
        // Traversal is defined per path segment, not by any ".." substring: real packs may legally
        // contain filenames such as "litematica_Spleef..json". Encoded dots are decoded below and
        // rejected only when the whole decoded segment is "." or "..".
        if (lowerRaw.contains("//")
                || lowerRaw.contains("%2f")
                || lowerRaw.contains("%5c")
                || lowerRaw.contains("%00")) {
            throw new IllegalArgumentException("Static pack path contains forbidden traversal or encoded sequence");
        }

        String[] rawSegments = rawRelativePath.split("/", -1);
        List<String> decodedSegments = new ArrayList<>(rawSegments.length);
        for (String rawSeg : rawSegments) {
            if (rawSeg.isEmpty()) {
                throw new IllegalArgumentException("Static pack path contains empty segment");
            }
            String decoded;
            try {
                decoded = URLDecoder.decode(rawSeg, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Malformed percent-encoding in static pack path", e);
            }
            if (decoded.isEmpty() || ".".equals(decoded) || "..".equals(decoded)) {
                throw new IllegalArgumentException("Static pack path contains forbidden segment");
            }
            for (int i = 0; i < decoded.length(); i++) {
                char ch = decoded.charAt(i);
                if (ch <= 0x1F || ch == 0x7F || ch == '/' || ch == '\\' || ch == '\0') {
                    throw new IllegalArgumentException("Decoded static pack path segment contains illegal character");
                }
            }
            decodedSegments.add(decoded);
        }
        return decodedSegments;
    }

    private static boolean isSensitiveSegments(List<String> segments) {
        return dev.chiffonupdater.core.security.SensitiveFilePolicy.isHardBlockedSegments(segments);
    }

    private enum RangeKind {
        VALID_SINGLE,
        UNSATISFIABLE,
        MULTI_RANGE_FALLBACK,
        IGNORE_NON_BYTES
    }

    private record RangeParseResult(RangeKind kind, long start, long end) {
    }

    private static RangeParseResult parseSingleByteRange(String headerValue, long fileSize) {
        String trimmed = headerValue.trim();
        if (!trimmed.regionMatches(true, 0, "bytes=", 0, 6)) {
            return new RangeParseResult(RangeKind.IGNORE_NON_BYTES, 0L, -1L);
        }
        String spec = trimmed.substring(6).trim();
        if (spec.isEmpty()) {
            return new RangeParseResult(RangeKind.UNSATISFIABLE, 0L, -1L);
        }
        // RFC 9110: multi-range requests cleanly fall back to full 200 OK
        if (spec.indexOf(',') >= 0) {
            return new RangeParseResult(RangeKind.MULTI_RANGE_FALLBACK, 0L, -1L);
        }
        if (fileSize <= 0L) {
            return new RangeParseResult(RangeKind.UNSATISFIABLE, 0L, -1L);
        }
        int dash = spec.indexOf('-');
        if (dash < 0) {
            return new RangeParseResult(RangeKind.UNSATISFIABLE, 0L, -1L);
        }
        String startStr = spec.substring(0, dash).trim();
        String endStr = spec.substring(dash + 1).trim();
        try {
            if (startStr.isEmpty()) {
                // Suffix range: bytes=-<suffixLen>
                if (endStr.isEmpty()) {
                    return new RangeParseResult(RangeKind.UNSATISFIABLE, 0L, -1L);
                }
                long suffixLen = Long.parseLong(endStr);
                if (suffixLen <= 0L) {
                    return new RangeParseResult(RangeKind.UNSATISFIABLE, 0L, -1L);
                }
                long start = Math.max(0L, fileSize - suffixLen);
                return new RangeParseResult(RangeKind.VALID_SINGLE, start, fileSize - 1L);
            }
            long start = Long.parseLong(startStr);
            if (start < 0L || start >= fileSize) {
                return new RangeParseResult(RangeKind.UNSATISFIABLE, 0L, -1L);
            }
            long end;
            if (endStr.isEmpty()) {
                end = fileSize - 1L;
            } else {
                end = Long.parseLong(endStr);
                if (end < start) {
                    return new RangeParseResult(RangeKind.UNSATISFIABLE, 0L, -1L);
                }
                if (end >= fileSize) {
                    end = fileSize - 1L;
                }
            }
            return new RangeParseResult(RangeKind.VALID_SINGLE, start, end);
        } catch (NumberFormatException e) {
            return new RangeParseResult(RangeKind.UNSATISFIABLE, 0L, -1L);
        }
    }

    private static void streamFileSlice(Path file, long offset, long length, OutputStream out) throws IOException {
        byte[] arrayBuf = new byte[STREAM_BUFFER_BYTES];
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ); OutputStream os = out) {
            channel.position(offset);
            long remaining = length;
            while (remaining > 0L) {
                int toRead = (int) Math.min(arrayBuf.length, remaining);
                ByteBuffer bb = ByteBuffer.wrap(arrayBuf, 0, toRead);
                int n = channel.read(bb);
                if (n < 0) {
                    break;
                }
                os.write(arrayBuf, 0, n);
                remaining -= n;
            }
        }
    }

    private static String computeEtag(long size, long lastModifiedMillis) {
        return "\"" + Long.toHexString(size) + "-" + Long.toHexString(lastModifiedMillis) + "\"";
    }

    private static boolean etagMatches(String headerValue, String currentEtag) {
        String trimmed = headerValue.trim();
        if ("*".equals(trimmed)) {
            return true;
        }
        for (String token : trimmed.split(",")) {
            String candidate = token.trim();
            if (candidate.startsWith("W/")) {
                candidate = candidate.substring(2).trim();
            }
            if (currentEtag.equals(candidate)) {
                return true;
            }
        }
        return false;
    }

    private static String resolveContentType(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".json")) {
            return "application/json; charset=utf-8";
        }
        if (lower.endsWith(".toml") || lower.endsWith(".sig") || lower.endsWith(".txt") || lower.endsWith(".md")) {
            return "text/plain; charset=utf-8";
        }
        if (lower.endsWith(".gz") || lower.endsWith(".tgz")) {
            return "application/gzip";
        }
        if (lower.endsWith(".png")) {
            return "image/png";
        }
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) {
            return "image/jpeg";
        }
        if (lower.endsWith(".webp")) {
            return "image/webp";
        }
        return "application/octet-stream";
    }

    private static void sendErrorJson(HttpExchange exchange, int status, String code, String message) throws IOException {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("error", new JsonValue.JsonString(code));
        obj.put("message", new JsonValue.JsonString(message));
        byte[] bytes = JsonWriter.writeCompact(new JsonValue.JsonObject(obj)).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", CACHE_CONTROL_NO_STORE);
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.getResponseHeaders().set("Content-Length", Integer.toString(bytes.length));
            exchange.sendResponseHeaders(status, -1);
            return;
        }
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
