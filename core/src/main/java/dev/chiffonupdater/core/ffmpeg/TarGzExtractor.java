package dev.chiffonupdater.core.ffmpeg;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.Objects;
import java.util.zip.GZIPInputStream;

/**
 * Pure Java 21 GZIP + TAR single-entry extractor for npm-packaged FFmpeg {@code .tgz} archives (FR-6.3).
 *
 * <p>Supports POSIX ustar ({@code prefix + name}), PAX extended headers ({@code 'x'}), and GNU longname ({@code 'L'}).
 * Extracts ONLY the exact requested {@code expectedEntryPath} while enforcing a hard streaming byte limit.
 */
public final class TarGzExtractor {
    private static final int TAR_BLOCK_SIZE = 512;
    private static final int IO_BUFFER_SIZE = 16 * 1024;
    private static final int MAX_METADATA_BYTES = 1024 * 1024;

    public record ExtractedBinary(Path destination, long sizeBytes, String sha256) {
    }

    private TarGzExtractor() {
    }

    public static ExtractedBinary extractSingleEntry(
            Path tgzArchive,
            String expectedEntryPath,
            Path destinationFile,
            long maxExtractedBytes
    ) throws IOException {
        Objects.requireNonNull(tgzArchive, "tgzArchive");
        Objects.requireNonNull(expectedEntryPath, "expectedEntryPath");
        Objects.requireNonNull(destinationFile, "destinationFile");
        if (maxExtractedBytes <= 0) {
            throw new IllegalArgumentException("maxExtractedBytes must be positive");
        }

        String normalizedTarget = normalizeArchivePath(expectedEntryPath);
        byte[] header = new byte[TAR_BLOCK_SIZE];
        String pendingPaxPath = null;
        Long pendingPaxSize = null;
        String pendingGnuLongName = null;

        try (InputStream fis = Files.newInputStream(tgzArchive);
             BufferedInputStream bis = new BufferedInputStream(fis);
             GZIPInputStream gis = new GZIPInputStream(bis)) {

            while (true) {
                int headerRead = readFullyOrEof(gis, header, TAR_BLOCK_SIZE);
                if (headerRead == 0 || isAllZero(header)) {
                    break;
                }
                if (headerRead < TAR_BLOCK_SIZE) {
                    throw new EOFException("Truncated TAR header in " + tgzArchive);
                }

                byte typeFlag = header[156];
                long entrySize = parseTarSize(header, 124, 12);
                if (pendingPaxSize != null && typeFlag != 'x' && typeFlag != 'g') {
                    entrySize = pendingPaxSize;
                }
                if (entrySize < 0) {
                    throw new IOException("Negative TAR entry size in " + tgzArchive);
                }

                String entryName = readTarName(header);
                if (pendingGnuLongName != null && typeFlag != 'L') {
                    entryName = pendingGnuLongName;
                }
                if (pendingPaxPath != null && typeFlag != 'x' && typeFlag != 'g') {
                    entryName = pendingPaxPath;
                }

                if (typeFlag == 'L') {
                    // GNU longname for the immediately following entry
                    byte[] nameBytes = readBoundedBytes(gis, entrySize, MAX_METADATA_BYTES);
                    skipPadding(gis, entrySize);
                    pendingGnuLongName = trimNulls(new String(nameBytes, StandardCharsets.UTF_8));
                    continue;
                }

                if (typeFlag == 'x') {
                    // PAX extended header for the next entry
                    byte[] paxBytes = readBoundedBytes(gis, entrySize, MAX_METADATA_BYTES);
                    skipPadding(gis, entrySize);
                    PaxMeta pax = parsePaxRecords(paxBytes);
                    if (pax.path != null) {
                        pendingPaxPath = pax.path;
                    }
                    if (pax.size != null) {
                        pendingPaxSize = pax.size;
                    }
                    continue;
                }

                // Consume pending metadata overrides for this real entry
                pendingPaxPath = null;
                pendingPaxSize = null;
                pendingGnuLongName = null;

                boolean isRegularFile = (typeFlag == 0 || typeFlag == '0');
                String normalizedEntry = normalizeArchivePath(entryName);

                if (isRegularFile && normalizedTarget.equals(normalizedEntry)) {
                    if (entrySize > maxExtractedBytes) {
                        throw new IOException("TAR entry '" + entryName + "' size " + entrySize
                                + " exceeds limit " + maxExtractedBytes);
                    }
                    return copyEntryToFile(gis, entrySize, destinationFile);
                }

                // Skip all other entries (package.json, README, etc.) without writing anything to disk
                skipExact(gis, entrySize);
                skipPadding(gis, entrySize);
            }
        }

        throw new IOException("Archive does not contain required binary entry '" + expectedEntryPath + "'");
    }

    private static ExtractedBinary copyEntryToFile(InputStream in, long entrySize, Path destinationFile) throws IOException {
        Path normalizedDest = destinationFile.toAbsolutePath().normalize();
        Path parent = normalizedDest.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        MessageDigest sha256 = HashUtil.newDigest(HashAlgorithm.SHA256);
        byte[] buffer = new byte[IO_BUFFER_SIZE];
        long remaining = entrySize;
        boolean ok = false;

        try (OutputStream out = Files.newOutputStream(
                normalizedDest,
                StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING,
                StandardOpenOption.WRITE
        )) {
            while (remaining > 0) {
                int toRead = (int) Math.min(buffer.length, remaining);
                int read = in.read(buffer, 0, toRead);
                if (read == -1) {
                    throw new EOFException("Unexpected EOF while extracting TAR entry");
                }
                sha256.update(buffer, 0, read);
                out.write(buffer, 0, read);
                remaining -= read;
            }
            out.flush();
            ok = true;
            return new ExtractedBinary(normalizedDest, entrySize, HashUtil.formatHex(sha256.digest()));
        } finally {
            if (!ok) {
                AtomicFileOps.deleteQuietly(normalizedDest);
            }
        }
    }

    static String normalizeArchivePath(String rawPath) {
        String s = rawPath.replace('\\', '/').trim();
        while (s.startsWith("./")) {
            s = s.substring(2);
        }
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        return s;
    }

    private static String readTarName(byte[] header) {
        String name = readNullTerminatedAsciiOrUtf8(header, 0, 100);
        String prefix = readNullTerminatedAsciiOrUtf8(header, 345, 155);
        if (!prefix.isEmpty()) {
            return prefix + "/" + name;
        }
        return name;
    }

    private static String readNullTerminatedAsciiOrUtf8(byte[] buf, int offset, int maxLen) {
        int len = 0;
        while (len < maxLen && buf[offset + len] != 0) {
            len++;
        }
        return new String(buf, offset, len, StandardCharsets.UTF_8);
    }

    private static long parseTarSize(byte[] header, int offset, int length) throws IOException {
        if ((header[offset] & 0x80) != 0) {
            // GNU base-256 positive integer encoding
            long val = 0;
            for (int i = 1; i < length; i++) {
                val = (val << 8) | (header[offset + i] & 0xFFL);
            }
            return val;
        }
        String raw = readNullTerminatedAsciiOrUtf8(header, offset, length).trim();
        if (raw.isEmpty()) {
            return 0L;
        }
        try {
            return Long.parseLong(raw, 8);
        } catch (NumberFormatException e) {
            throw new IOException("Invalid octal TAR size '" + raw + "'", e);
        }
    }

    private static boolean isAllZero(byte[] block) {
        for (byte b : block) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static int readFullyOrEof(InputStream in, byte[] buf, int length) throws IOException {
        int total = 0;
        while (total < length) {
            int read = in.read(buf, total, length - total);
            if (read == -1) {
                return total;
            }
            total += read;
        }
        return total;
    }

    private static byte[] readBoundedBytes(InputStream in, long size, int maxAllowed) throws IOException {
        if (size > maxAllowed) {
            throw new IOException("TAR metadata entry exceeds allowed size: " + size);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream((int) size);
        byte[] buf = new byte[4096];
        long remaining = size;
        while (remaining > 0) {
            int read = in.read(buf, 0, (int) Math.min(buf.length, remaining));
            if (read == -1) {
                throw new EOFException("Unexpected EOF while reading TAR metadata");
            }
            out.write(buf, 0, read);
            remaining -= read;
        }
        return out.toByteArray();
    }

    private static void skipPadding(InputStream in, long entrySize) throws IOException {
        long remainder = entrySize % TAR_BLOCK_SIZE;
        if (remainder != 0) {
            skipExact(in, TAR_BLOCK_SIZE - remainder);
        }
    }

    private static void skipExact(InputStream in, long bytes) throws IOException {
        byte[] skipBuf = new byte[4096];
        long remaining = bytes;
        while (remaining > 0) {
            int read = in.read(skipBuf, 0, (int) Math.min(skipBuf.length, remaining));
            if (read == -1) {
                throw new EOFException("Unexpected EOF while skipping TAR entry");
            }
            remaining -= read;
        }
    }

    private static String trimNulls(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '\0') {
            end--;
        }
        return s.substring(0, end);
    }

    private record PaxMeta(String path, Long size) {
    }

    private static PaxMeta parsePaxRecords(byte[] paxBytes) {
        String text = new String(paxBytes, StandardCharsets.UTF_8);
        String path = null;
        Long size = null;
        int pos = 0;
        while (pos < text.length()) {
            int space = text.indexOf(' ', pos);
            if (space <= pos) {
                break;
            }
            int nl = text.indexOf('\n', space);
            if (nl < 0) {
                nl = text.length();
            }
            String kv = text.substring(space + 1, nl);
            int eq = kv.indexOf('=');
            if (eq > 0) {
                String k = kv.substring(0, eq);
                String v = kv.substring(eq + 1);
                if ("path".equals(k)) {
                    path = v;
                } else if ("size".equals(k)) {
                    try {
                        size = Long.parseLong(v);
                    } catch (NumberFormatException ignored) {
                    }
                }
            }
            pos = nl + 1;
        }
        return new PaxMeta(path, size);
    }
}
