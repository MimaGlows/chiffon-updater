package dev.chiffonupdater.core.status;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 coverage for {@link MinecraftSlpClient} using ephemeral loopback {@link ServerSocket}
 * mocks spanning 1.7.10 plain-string MOTD, 1.21.1 JSON Text Components, Velocity spoofed player
 * samples, oversized anti-DoS packets (&gt; 1 MiB), read timeout, and premature EOF.
 */
class MinecraftSlpClientTest {

    @Test
    void probesLegacy1710PlainStringMotdWithColorStrippingAndPingLatency() throws Exception {
        String statusJson = """
                {
                  "version": { "name": "Forge 1.7.10", "protocol": 5 },
                  "players": { "max": 60, "online": 14 },
                  "description": "§a§lClassic 1.7.10 §rServer\\n§eLine Two"
                }
                """;
        try (MockSlpServer mock = new MockSlpServer(statusJson, true, 0L, -1)) {
            MinecraftSlpClient client = new MinecraftSlpClient();
            SlpProbeConfig cfg = SlpProbeConfig.defaults().withProtocolVersion(5);
            SlpStatusResult res = client.probe("127.0.0.1", mock.port(), cfg);

            assertTrue(res.reachable());
            assertEquals(SlpStatusResult.ErrorCode.NONE, res.errorCode());
            assertEquals(14, res.onlinePlayers());
            assertEquals(60, res.maxPlayers());
            assertEquals("Forge 1.7.10", res.versionName());
            assertEquals(5, res.protocolVersion());
            assertEquals("Classic 1.7.10 Server\nLine Two", res.motdPlain());
            assertTrue(res.latencyMs() >= 0L);
            assertTrue(res.playerSamples().isEmpty());
        }
    }

    @Test
    void probesModern1211TextComponentFaviconAndStripsSpoofedVelocitySamplesByDefault() throws Exception {
        String tinyPngB64 = Base64.getEncoder().encodeToString(new byte[]{(byte) 0x89, 'P', 'N', 'G', 0, 1, 2});
        String statusJson = """
                {
                  "version": { "name": "Velocity 3.4.0", "protocol": 767 },
                  "players": {
                    "max": 200,
                    "online": 42,
                    "sample": [
                      { "name": "§bSpoofedAdLine1", "id": "00000000-0000-0000-0000-000000000001" },
                      { "name": "§cRealPlayerName", "id": "00000000-0000-0000-0000-000000000002" }
                    ]
                  },
                  "description": {
                    "text": "§6Welcome to ",
                    "extra": [
                      { "text": "§bChiffon ", "bold": true },
                      { "text": "§fRealm", "extra": [{ "text": " v1.21.1" }] }
                    ]
                  },
                  "favicon": "data:image/png;base64,%s"
                }
                """.formatted(tinyPngB64);

        try (MockSlpServer mock = new MockSlpServer(statusJson, true, 0L, -1)) {
            MinecraftSlpClient client = new MinecraftSlpClient();

            // Default config: player samples MUST be stripped for privacy & anti-spoofing
            SlpStatusResult defaultRes = client.probe("127.0.0.1", mock.port());
            assertTrue(defaultRes.reachable());
            assertEquals(42, defaultRes.onlinePlayers());
            assertEquals(200, defaultRes.maxPlayers());
            assertEquals("Welcome to Chiffon Realm v1.21.1", defaultRes.motdPlain());
            assertTrue(defaultRes.faviconBase64().isPresent());
            assertEquals("data:image/png;base64," + tinyPngB64, defaultRes.faviconBase64().get());
            assertTrue(defaultRes.playerSamples().isEmpty(), "Player samples must be omitted by default");

            // Explicit opt-in: bounded & explicitly marked unverified=true
            SlpStatusResult withSamples = client.probe(
                    "127.0.0.1",
                    mock.port(),
                    SlpProbeConfig.defaults().withIncludePlayerSamples(true, 1)
            );
            assertTrue(withSamples.reachable());
            assertEquals(1, withSamples.playerSamples().size());
            assertEquals("SpoofedAdLine1", withSamples.playerSamples().get(0).name());
            assertTrue(withSamples.playerSamples().get(0).unverified());
        }
    }

    @Test
    void rejectsOversizedPacketBeforeAllocatingBufferAndHandlesTimeoutAndEof() throws Exception {
        // 1. Oversized VarInt packet length (> 1 MiB) -> RESPONSE_TOO_LARGE immediately without OOM
        int fakeHugeLength = 2 * 1024 * 1024;
        try (MockSlpServer hugeMock = new MockSlpServer("{}", false, 0L, fakeHugeLength)) {
            SlpStatusResult res = new MinecraftSlpClient().probe("127.0.0.1", hugeMock.port());
            assertFalse(res.reachable());
            assertEquals(SlpStatusResult.ErrorCode.RESPONSE_TOO_LARGE, res.errorCode());
        }

        // 2. Slow server exceeding readTimeoutMs -> READ_TIMEOUT
        try (MockSlpServer slowMock = new MockSlpServer("{}", false, 800L, -1)) {
            SlpProbeConfig fastTimeout = SlpProbeConfig.defaults().withTimeouts(500, 150);
            SlpStatusResult res = new MinecraftSlpClient().probe("127.0.0.1", slowMock.port(), fastTimeout);
            assertFalse(res.reachable());
            assertEquals(SlpStatusResult.ErrorCode.READ_TIMEOUT, res.errorCode());
        }

        // 3. Premature EOF (server closes immediately without sending packet) -> PROTOCOL_ERROR
        try (ServerSocket eofServer = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))) {
            Thread acceptor = new Thread(() -> {
                try (Socket s = eofServer.accept()) {
                    s.close();
                } catch (IOException ignored) {
                }
            });
            acceptor.setDaemon(true);
            acceptor.start();

            SlpStatusResult res = new MinecraftSlpClient().probe("127.0.0.1", eofServer.getLocalPort());
            assertFalse(res.reachable());
            assertTrue(res.errorCode() == SlpStatusResult.ErrorCode.PROTOCOL_ERROR
                    || res.errorCode() == SlpStatusResult.ErrorCode.IO_ERROR);
        }
    }

    @Test
    void varIntRoundTripCoversEdgeBoundaries() throws Exception {
        int[] values = {0, 1, 127, 128, 255, 767, 16384, 2_097_151, Integer.MAX_VALUE, -1};
        for (int expected : values) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MinecraftSlpClient.writeVarInt(out, expected);
            int decoded = MinecraftSlpClient.readVarInt(new java.io.ByteArrayInputStream(out.toByteArray()));
            assertEquals(expected, decoded);
        }
    }

    private static final class MockSlpServer implements AutoCloseable {
        private final ServerSocket serverSocket;
        private final ExecutorService pool = Executors.newCachedThreadPool();
        private final AtomicInteger probeCount = new AtomicInteger();

        MockSlpServer(String responseJson, boolean handlePing, long artificialDelayMs, int overrideHugeLength) throws IOException {
            this.serverSocket = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
            pool.execute(() -> {
                while (!serverSocket.isClosed()) {
                    try {
                        Socket client = serverSocket.accept();
                        pool.execute(() -> handleClient(client, responseJson, handlePing, artificialDelayMs, overrideHugeLength));
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });
        }

        int port() {
            return serverSocket.getLocalPort();
        }

        private void handleClient(Socket socket, String responseJson, boolean handlePing, long delayMs, int hugeLen) {
            try (socket) {
                socket.setSoTimeout(3000);
                InputStream in = socket.getInputStream();
                OutputStream out = socket.getOutputStream();

                // Read Handshake packet
                int hsLen = MinecraftSlpClient.readVarInt(in);
                in.readNBytes(hsLen);
                // Read Status Request packet
                int reqLen = MinecraftSlpClient.readVarInt(in);
                in.readNBytes(reqLen);
                probeCount.incrementAndGet();

                if (delayMs > 0L) {
                    Thread.sleep(delayMs);
                }
                if (hugeLen > 0) {
                    MinecraftSlpClient.writeVarInt(out, hugeLen);
                    out.flush();
                    return;
                }

                byte[] jsonBytes = responseJson.getBytes(StandardCharsets.UTF_8);
                ByteArrayOutputStream body = new ByteArrayOutputStream();
                MinecraftSlpClient.writeVarInt(body, 0x00);
                MinecraftSlpClient.writeVarInt(body, jsonBytes.length);
                body.write(jsonBytes);
                byte[] bodyBytes = body.toByteArray();

                MinecraftSlpClient.writeVarInt(out, bodyBytes.length);
                out.write(bodyBytes);
                out.flush();

                if (handlePing) {
                    int pingLen = MinecraftSlpClient.readVarInt(in);
                    byte[] pingBody = in.readNBytes(pingLen);
                    MinecraftSlpClient.writeVarInt(out, pingBody.length);
                    out.write(pingBody);
                    out.flush();
                }
            } catch (Exception ignored) {
            }
        }

        @Override
        public void close() throws IOException {
            serverSocket.close();
            pool.shutdownNow();
        }
    }
}
