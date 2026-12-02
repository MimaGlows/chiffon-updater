package dev.chiffonupdater.server.security;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpPrincipal;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for P1-2 {@link ClientIpResolver} pure syntactic IPv4/IPv6 parsing
 * (zero blocking {@code InetAddress.getByName} DNS calls).
 */
class ClientIpResolverTest {

    @Test
    void rejectsHexLookingHostnamesAndMalformedIpsWithoutDnsLookup() {
        long startNanos = System.nanoTime();
        assertNull(ClientIpResolver.parseCanonicalIpLiteralOrNull("cafe.de"));
        assertNull(ClientIpResolver.parseCanonicalIpLiteralOrNull("dead.beef"));
        assertNull(ClientIpResolver.parseCanonicalIpLiteralOrNull("1.2.3.4.5"));
        assertNull(ClientIpResolver.parseCanonicalIpLiteralOrNull("999.1.1.1"));
        assertNull(ClientIpResolver.parseCanonicalIpLiteralOrNull("2001:db8:::1"));
        assertNull(ClientIpResolver.parseCanonicalIpLiteralOrNull("fe80::1%eth0"));
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;
        assertTrue(elapsedMs < 500L, "Pure syntactic parsing must never block on DNS (took " + elapsedMs + "ms)");

        // Valid IPv4 and IPv6 literals parse canonically
        assertEquals("203.0.113.42", ClientIpResolver.parseCanonicalIpLiteralOrNull("203.0.113.42"));
        assertEquals("0:0:0:0:0:0:0:1", ClientIpResolver.parseCanonicalIpLiteralOrNull("::1"));
        assertEquals("2001:db8:0:0:0:0:0:1", ClientIpResolver.parseCanonicalIpLiteralOrNull("[2001:db8::1]"));
    }

    @Test
    void discardsSpoofedMalformedXffAndXRealIpValuesAndFallsBackSafely() throws Exception {
        ClientIpResolver resolver = new ClientIpResolver(true, List.of("127.0.0.1/32", "::1/128"));
        InetSocketAddress loopbackPeer = new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), 54321);

        // Malformed X-Real-IP ("cafe.de", "1.2.3.4.5") must NEVER be returned verbatim; falls back to peer IP
        assertEquals("127.0.0.1", resolver.resolve(fakeExchange(loopbackPeer, null, "cafe.de")));
        assertEquals("127.0.0.1", resolver.resolve(fakeExchange(loopbackPeer, null, "dead.beef")));
        assertEquals("127.0.0.1", resolver.resolve(fakeExchange(loopbackPeer, null, "1.2.3.4.5")));

        // X-Forwarded-For skips invalid hex domain hop and extracts rightmost valid untrusted IP
        assertEquals("198.51.100.7", resolver.resolve(fakeExchange(loopbackPeer, "198.51.100.7, cafe.de, 127.0.0.1", null)));
        assertEquals("127.0.0.1", resolver.resolve(fakeExchange(loopbackPeer, "dead.beef, 1.2.3.4.5", null)));

        // Invalid CIDR hostname rejected without DNS
        assertThrows(IllegalArgumentException.class, () -> ClientIpResolver.validateCidr("cafe.de/32"));
    }

    private static HttpExchange fakeExchange(InetSocketAddress remote, String xff, String xRealIp) {
        Headers reqHeaders = new Headers();
        if (xff != null) {
            reqHeaders.add("X-Forwarded-For", xff);
        }
        if (xRealIp != null) {
            reqHeaders.add("X-Real-IP", xRealIp);
        }
        return new HttpExchange() {
            @Override public Headers getRequestHeaders() { return reqHeaders; }
            @Override public Headers getResponseHeaders() { return new Headers(); }
            @Override public URI getRequestURI() { return URI.create("/pack/handshake"); }
            @Override public String getRequestMethod() { return "GET"; }
            @Override public HttpContext getHttpContext() { return null; }
            @Override public void close() {}
            @Override public InputStream getRequestBody() { return InputStream.nullInputStream(); }
            @Override public OutputStream getResponseBody() { return OutputStream.nullOutputStream(); }
            @Override public void sendResponseHeaders(int rCode, long responseLength) {}
            @Override public InetSocketAddress getRemoteAddress() { return remote; }
            @Override public int getResponseCode() { return 200; }
            @Override public InetSocketAddress getLocalAddress() { return remote; }
            @Override public String getProtocol() { return "HTTP/1.1"; }
            @Override public Object getAttribute(String name) { return null; }
            @Override public void setAttribute(String name, Object value) {}
            @Override public void setStreams(InputStream i, OutputStream o) {}
            @Override public HttpPrincipal getPrincipal() { return null; }
        };
    }
}
