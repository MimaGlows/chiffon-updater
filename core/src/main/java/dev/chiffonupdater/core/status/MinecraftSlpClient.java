package dev.chiffonupdater.core.status;

import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Pure Java 21 TCP Minecraft Server List Ping (SLP) client covering MC 1.7.10 through modern versions.
 *
 * <p>Protocol framing:
 * <ol>
 *   <li>Handshake packet ({@code 0x00}): protocol version VarInt, server address UTF-8 string,
 *       unsigned 16-bit port, {@code nextState = 1} (Status).</li>
 *   <li>Status Request packet ({@code 0x00}, empty payload).</li>
 *   <li>Status Response packet ({@code 0x00}): bounded VarInt length + UTF-8 JSON status object.</li>
 *   <li>Optional Ping ({@code 0x01} + 8-byte payload) / Pong ({@code 0x01} + echoed 8-byte payload)
 *       for accurate round-trip latency measurement.</li>
 * </ol>
 *
 * <p>Hardened against DoS / OOM: VarInt packet &amp; string lengths are validated against
 * {@link SlpProbeConfig#maxResponseBytes()} (default 1 MiB) BEFORE allocating byte buffers, and
 * sockets are always closed deterministically via {@code try-with-resources}.
 */
public final class MinecraftSlpClient {
    private static final int PACKET_ID_HANDSHAKE = 0x00;
    private static final int PACKET_ID_STATUS_REQUEST = 0x00;
    private static final int PACKET_ID_STATUS_RESPONSE = 0x00;
    private static final int PACKET_ID_PING_PONG = 0x01;
    private static final int NEXT_STATE_STATUS = 1;
    private static final int MAX_VARINT_BYTES = 5;
    private static final int MAX_MOTD_RECURSION_DEPTH = 32;
    private static final int MAX_MOTD_CHARS = 4096;
    private static final String PNG_DATA_URI_PREFIX = "data:image/png;base64,";

    private final Clock clock;

    public MinecraftSlpClient() {
        this(Clock.systemUTC());
    }

    public MinecraftSlpClient(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public SlpStatusResult probe(String host, int port) {
        return probe(host, port, SlpProbeConfig.defaults());
    }

    public SlpStatusResult probe(String host, int port, SlpProbeConfig config) {
        SlpProbeConfig cfg = config != null ? config : SlpProbeConfig.defaults();
        Instant now = clock.instant();
        if (host == null || host.isBlank() || port < 1 || port > 65535) {
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.PROTOCOL_ERROR, now);
        }
        String trimmedHost = host.trim();

        boolean connected = false;
        try (Socket socket = new Socket()) {
            InetSocketAddress endpoint = new InetSocketAddress(trimmedHost, port);
            if (endpoint.isUnresolved()) {
                return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.UNRESOLVED_HOST, clock.instant());
            }

            long handshakeStartNanos = System.nanoTime();
            socket.connect(endpoint, cfg.connectTimeoutMs());
            connected = true;
            socket.setSoTimeout(cfg.readTimeoutMs());
            socket.setTcpNoDelay(true);

            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();

            // 1. Send Handshake (0x00, nextState = 1) + Status Request (0x00)
            byte[] handshakePacket = buildHandshakePacket(cfg.protocolVersion(), trimmedHost, port);
            out.write(handshakePacket);
            out.write(new byte[]{0x01, PACKET_ID_STATUS_REQUEST});
            out.flush();

            // 2. Read Status Response (0x00) with strict pre-allocation size cap
            int packetLength = readVarInt(in);
            if (packetLength <= 0) {
                return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.PROTOCOL_ERROR, clock.instant());
            }
            if (packetLength > cfg.maxResponseBytes()) {
                return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.RESPONSE_TOO_LARGE, clock.instant());
            }

            byte[] packetBody = readExactBytes(in, packetLength);
            long statusRttMs = Math.max(0L, (System.nanoTime() - handshakeStartNanos) / 1_000_000L);

            ByteCursor cursor = new ByteCursor(packetBody);
            int packetId = cursor.readVarInt();
            if (packetId != PACKET_ID_STATUS_RESPONSE) {
                return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.PROTOCOL_ERROR, clock.instant());
            }
            int jsonByteLen = cursor.readVarInt();
            if (jsonByteLen < 0 || jsonByteLen > cfg.maxResponseBytes() || jsonByteLen > cursor.remaining()) {
                return SlpStatusResult.unreachable(
                        jsonByteLen > cfg.maxResponseBytes()
                                ? SlpStatusResult.ErrorCode.RESPONSE_TOO_LARGE
                                : SlpStatusResult.ErrorCode.PROTOCOL_ERROR,
                        clock.instant()
                );
            }
            String jsonText = new String(packetBody, cursor.position(), jsonByteLen, StandardCharsets.UTF_8);

            JsonValue.JsonObject statusObj;
            try {
                statusObj = StrictJsonParser.parseObject(jsonText);
            } catch (JsonParseException e) {
                return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.INVALID_JSON, clock.instant());
            }

            // 3. Optional Ping / Pong latency probe (gracefully falls back to statusRttMs if peer closes early)
            long latencyMs = statusRttMs;
            if (cfg.measurePingLatency()) {
                long pingPayload = clock.millis();
                long pingStartNanos = System.nanoTime();
                try {
                    out.write(buildPingPacket(pingPayload));
                    out.flush();

                    int pongLen = readVarInt(in);
                    if (pongLen > 0 && pongLen <= 32) {
                        byte[] pongBody = readExactBytes(in, pongLen);
                        ByteCursor pongCursor = new ByteCursor(pongBody);
                        int pongId = pongCursor.readVarInt();
                        if (pongId == PACKET_ID_PING_PONG && pongCursor.remaining() >= 8) {
                            long echoed = pongCursor.readLongBigEndian();
                            if (echoed == pingPayload) {
                                latencyMs = Math.max(0L, (System.nanoTime() - pingStartNanos) / 1_000_000L);
                            }
                        }
                    }
                } catch (IOException ignored) {
                    // Some legacy 1.7.10 servers or proxies close immediately after Status Response; keep valid status!
                }
            }

            return parseStatusJson(statusObj, latencyMs, cfg, clock.instant());
        } catch (UnknownHostException e) {
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.UNRESOLVED_HOST, clock.instant());
        } catch (SocketTimeoutException e) {
            return SlpStatusResult.unreachable(
                    connected ? SlpStatusResult.ErrorCode.READ_TIMEOUT : SlpStatusResult.ErrorCode.CONNECT_TIMEOUT,
                    clock.instant()
            );
        } catch (ConnectException e) {
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.CONNECTION_REFUSED, clock.instant());
        } catch (ResponseTooLargeException e) {
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.RESPONSE_TOO_LARGE, clock.instant());
        } catch (ProtocolFormatException | EOFException e) {
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.PROTOCOL_ERROR, clock.instant());
        } catch (IOException e) {
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.IO_ERROR, clock.instant());
        }
    }

    private static SlpStatusResult parseStatusJson(
            JsonValue.JsonObject root,
            long latencyMs,
            SlpProbeConfig cfg,
            Instant probedAt
    ) {
        int online = 0;
        int max = 0;
        List<SlpStatusResult.PlayerSample> samples = List.of();
        if (root.get("players") instanceof JsonValue.JsonObject playersObj) {
            online = optInt(playersObj, "online", 0);
            max = optInt(playersObj, "max", 0);
            if (cfg.includePlayerSamples() && cfg.maxPlayerSamples() > 0
                    && playersObj.get("sample") instanceof JsonValue.JsonArray sampleArr) {
                int limit = Math.min(sampleArr.size(), cfg.maxPlayerSamples());
                List<SlpStatusResult.PlayerSample> parsedSamples = new ArrayList<>(limit);
                for (int i = 0; i < limit; i++) {
                    if (sampleArr.get(i) instanceof JsonValue.JsonObject so) {
                        String name = stripFormattingCodes(optString(so, "name", "")).trim();
                        String id = optString(so, "id", "").trim();
                        if (!name.isEmpty()) {
                            parsedSamples.add(new SlpStatusResult.PlayerSample(name, id, true));
                        }
                    }
                }
                samples = List.copyOf(parsedSamples);
            }
        }

        String versionName = "";
        int protocolVersion = -1;
        if (root.get("version") instanceof JsonValue.JsonObject verObj) {
            versionName = stripFormattingCodes(optString(verObj, "name", "")).trim();
            protocolVersion = optInt(verObj, "protocol", -1);
        }

        String motdPlain = extractPlainMotd(root.get("description"));
        Optional<String> favicon = sanitizeFavicon(optString(root, "favicon", null), cfg.maxFaviconChars());

        return new SlpStatusResult(
                true,
                online,
                max,
                motdPlain,
                versionName,
                protocolVersion,
                latencyMs,
                favicon,
                samples,
                probedAt,
                SlpStatusResult.ErrorCode.NONE
        );
    }

    /**
     * Extracts plain-text MOTD from either a legacy JSON string or a nested Minecraft JSON Text
     * Component ({@code text} / {@code translate} / {@code extra[]}), stripping {@code §x} color codes.
     */
    public static String extractPlainMotd(JsonValue descriptionValue) {
        if (descriptionValue == null || descriptionValue instanceof JsonValue.JsonNull) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        appendTextComponent(descriptionValue, sb, 0);
        return stripFormattingCodes(sb.toString()).trim();
    }

    private static void appendTextComponent(JsonValue val, StringBuilder sb, int depth) {
        if (val == null || depth > MAX_MOTD_RECURSION_DEPTH || sb.length() >= MAX_MOTD_CHARS) {
            return;
        }
        if (val instanceof JsonValue.JsonString s) {
            appendBounded(sb, s.value());
        } else if (val instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size() && sb.length() < MAX_MOTD_CHARS; i++) {
                appendTextComponent(arr.get(i), sb, depth + 1);
            }
        } else if (val instanceof JsonValue.JsonObject obj) {
            JsonValue textVal = obj.get("text");
            if (textVal instanceof JsonValue.JsonString ts) {
                appendBounded(sb, ts.value());
            } else if (obj.get("translate") instanceof JsonValue.JsonString tr) {
                appendBounded(sb, tr.value());
            }
            JsonValue extraVal = obj.get("extra");
            if (extraVal != null) {
                appendTextComponent(extraVal, sb, depth + 1);
            }
        }
    }

    private static void appendBounded(StringBuilder sb, String fragment) {
        if (fragment == null || fragment.isEmpty()) {
            return;
        }
        int room = MAX_MOTD_CHARS - sb.length();
        if (room <= 0) {
            return;
        }
        if (fragment.length() <= room) {
            sb.append(fragment);
        } else {
            sb.append(fragment, 0, room);
        }
    }

    /**
     * Strips Minecraft section-sign formatting codes ({@code §0-9, §a-f, §k-o, §r, §x}) and
     * normalizes control characters except newlines.
     */
    public static String stripFormattingCodes(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(raw.length());
        int n = raw.length();
        for (int i = 0; i < n; i++) {
            char c = raw.charAt(i);
            if (c == '\u00A7' && i + 1 < n) {
                char code = Character.toLowerCase(raw.charAt(i + 1));
                if ((code >= '0' && code <= '9')
                        || (code >= 'a' && code <= 'f')
                        || (code >= 'k' && code <= 'o')
                        || code == 'r'
                        || code == 'x') {
                    i++;
                    continue;
                }
            }
            if (c == '\r') {
                continue;
            }
            if (c < 0x20 && c != '\n' && c != '\t') {
                continue;
            }
            out.append(c);
        }
        return out.toString();
    }

    private static Optional<String> sanitizeFavicon(String raw, int maxChars) {
        if (raw == null || raw.isBlank() || maxChars <= 0) {
            return Optional.empty();
        }
        String cleaned = raw.replace("\r", "").replace("\n", "").trim();
        if (cleaned.length() > maxChars) {
            return Optional.empty();
        }
        if (!cleaned.regionMatches(true, 0, PNG_DATA_URI_PREFIX, 0, PNG_DATA_URI_PREFIX.length())) {
            return Optional.empty();
        }
        String payload = cleaned.substring(PNG_DATA_URI_PREFIX.length());
        if (payload.isEmpty()) {
            return Optional.empty();
        }
        for (int i = 0; i < payload.length(); i++) {
            char c = payload.charAt(i);
            boolean valid = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '+' || c == '/' || c == '=';
            if (!valid) {
                return Optional.empty();
            }
        }
        return Optional.of(PNG_DATA_URI_PREFIX + payload);
    }

    // ==================== Wire Framing (VarInt & Packets) ====================

    public static void writeVarInt(OutputStream out, int value) throws IOException {
        int v = value;
        do {
            int temp = v & 0x7F;
            v >>>= 7;
            if (v != 0) {
                temp |= 0x80;
            }
            out.write(temp);
        } while (v != 0);
    }

    public static int readVarInt(InputStream in) throws IOException {
        int numRead = 0;
        int result = 0;
        while (true) {
            int read = in.read();
            if (read == -1) {
                throw new EOFException("Unexpected EOF while reading VarInt");
            }
            int value = read & 0x7F;
            result |= (value << (7 * numRead));
            numRead++;
            if (numRead > MAX_VARINT_BYTES) {
                throw new ProtocolFormatException("VarInt exceeds 5 bytes");
            }
            if ((read & 0x80) == 0) {
                return result;
            }
        }
    }

    private static byte[] buildHandshakePacket(int protocolVersion, String host, int port) throws IOException {
        ByteArrayOutputStream payload = new ByteArrayOutputStream(64);
        writeVarInt(payload, PACKET_ID_HANDSHAKE);
        writeVarInt(payload, protocolVersion);
        byte[] hostBytes = host.getBytes(StandardCharsets.UTF_8);
        writeVarInt(payload, hostBytes.length);
        payload.write(hostBytes);
        payload.write((port >>> 8) & 0xFF);
        payload.write(port & 0xFF);
        writeVarInt(payload, NEXT_STATE_STATUS);

        byte[] body = payload.toByteArray();
        ByteArrayOutputStream framed = new ByteArrayOutputStream(body.length + 5);
        writeVarInt(framed, body.length);
        framed.write(body);
        return framed.toByteArray();
    }

    private static byte[] buildPingPacket(long payloadValue) throws IOException {
        ByteArrayOutputStream payload = new ByteArrayOutputStream(16);
        writeVarInt(payload, PACKET_ID_PING_PONG);
        for (int shift = 56; shift >= 0; shift -= 8) {
            payload.write((int) ((payloadValue >>> shift) & 0xFF));
        }
        byte[] body = payload.toByteArray();
        ByteArrayOutputStream framed = new ByteArrayOutputStream(body.length + 5);
        writeVarInt(framed, body.length);
        framed.write(body);
        return framed.toByteArray();
    }

    private static byte[] readExactBytes(InputStream in, int length) throws IOException {
        byte[] buf = new byte[length];
        int offset = 0;
        while (offset < length) {
            int n = in.read(buf, offset, length - offset);
            if (n < 0) {
                throw new EOFException("Unexpected EOF after " + offset + " of " + length + " bytes");
            }
            offset += n;
        }
        return buf;
    }

    private static int optInt(JsonValue.JsonObject obj, String key, int def) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonNumber n && n.isInteger()) {
            try {
                return n.asIntExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return def;
    }

    private static String optString(JsonValue.JsonObject obj, String key, String def) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s) ? s.value() : def;
    }

    private static final class ByteCursor {
        private final byte[] data;
        private int pos;

        ByteCursor(byte[] data) {
            this.data = data;
        }

        int position() {
            return pos;
        }

        int remaining() {
            return data.length - pos;
        }

        int readVarInt() throws ProtocolFormatException {
            int numRead = 0;
            int result = 0;
            while (true) {
                if (pos >= data.length) {
                    throw new ProtocolFormatException("Truncated VarInt inside packet body");
                }
                int read = data[pos++] & 0xFF;
                result |= ((read & 0x7F) << (7 * numRead));
                numRead++;
                if (numRead > MAX_VARINT_BYTES) {
                    throw new ProtocolFormatException("VarInt exceeds 5 bytes inside packet body");
                }
                if ((read & 0x80) == 0) {
                    return result;
                }
            }
        }

        long readLongBigEndian() throws ProtocolFormatException {
            if (remaining() < 8) {
                throw new ProtocolFormatException("Truncated 64-bit integer");
            }
            long value = 0L;
            for (int i = 0; i < 8; i++) {
                value = (value << 8) | (data[pos++] & 0xFFL);
            }
            return value;
        }
    }

    private static final class ProtocolFormatException extends IOException {
        ProtocolFormatException(String message) {
            super(message);
        }
    }

    private static final class ResponseTooLargeException extends IOException {
        ResponseTooLargeException(String message) {
            super(message);
        }
    }
}
