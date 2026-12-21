package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.mod.ModLoaderType;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LoaderVersionLookupServiceTest {

    @Test
    void parsesFabricNeoForgeAndForgeVersionsAndCachesResults() {
        AtomicInteger calls = new AtomicInteger(0);
        LoaderVersionLookupService svc = new LoaderVersionLookupService(uri -> {
            calls.incrementAndGet();
            String url = uri.toString();
            if (url.contains("meta.fabricmc.net")) {
                return """
                        [
                          { "loader": { "version": "0.16.11-beta.1", "stable": false } },
                          { "loader": { "version": "0.16.10", "stable": true } },
                          { "loader": { "version": "0.16.9", "stable": true } }
                        ]
                        """.getBytes(StandardCharsets.UTF_8);
            }
            if (url.contains("maven.neoforged.net")) {
                return """
                        {
                          "versions": [
                            "20.4.237",
                            "21.1.100",
                            "21.1.264",
                            "21.1.265-beta",
                            "26.1.2.1",
                            "26.1.2.5"
                          ]
                        }
                        """.getBytes(StandardCharsets.UTF_8);
            }
            if (url.contains("promotions_slim.json")) {
                return """
                        {
                          "promos": {
                            "1.20.1-recommended": "47.3.0",
                            "1.20.1-latest": "47.3.12"
                          }
                        }
                        """.getBytes(StandardCharsets.UTF_8);
            }
            if (url.contains("maven-metadata.xml")) {
                return """
                        <metadata><versioning><versions>
                          <version>1.20.1-47.3.12</version>
                          <version>1.20.1-47.3.0</version>
                          <version>1.20.1-47.2.0</version>
                          <version>1.19.2-43.4.0</version>
                        </versions></versioning></metadata>
                        """.getBytes(StandardCharsets.UTF_8);
            }
            throw new IOException("Unexpected URL: " + url);
        }, Clock.fixed(Instant.parse("2026-12-21T07:00:00Z"), ZoneOffset.UTC));

        // Fabric
        LoaderVersionLookupService.LookupResult fab = svc.lookup(ModLoaderType.FABRIC, "1.21.1");
        assertFalse(fab.offlineFallback());
        assertEquals("0.16.10", fab.recommended());
        assertEquals("0.16.11-beta.1", fab.latest());
        assertEquals(3, fab.versions().size());

        // Cached hit
        int callsAfterFab = calls.get();
        svc.lookup(ModLoaderType.FABRIC, "1.21.1");
        assertEquals(callsAfterFab, calls.get(), "Expected cached Fabric result");

        // NeoForge 1.21.1 (newest first, recommends stable 21.1.264 over beta 21.1.265-beta)
        LoaderVersionLookupService.LookupResult nf121 = svc.lookup(ModLoaderType.NEOFORGE, "1.21.1");
        assertFalse(nf121.offlineFallback());
        assertEquals("21.1.264", nf121.recommended());
        assertEquals("21.1.265-beta", nf121.latest());
        assertEquals(3, nf121.versions().size());

        // NeoForge 26.1.2 era
        LoaderVersionLookupService.LookupResult nf26 = svc.lookup(ModLoaderType.NEOFORGE, "26.1.2");
        assertEquals("26.1.2.5", nf26.recommended());
        assertEquals(2, nf26.versions().size());

        // Forge 1.20.1
        LoaderVersionLookupService.LookupResult fg = svc.lookup(ModLoaderType.FORGE, "1.20.1");
        assertFalse(fg.offlineFallback());
        assertEquals("47.3.0", fg.recommended());
        assertEquals("47.3.12", fg.latest());
        assertTrue(fg.versions().contains("47.2.0"));
        assertFalse(fg.versions().contains("43.4.0"));
    }

    @Test
    void degradesGracefullyOnNetworkFailure() {
        LoaderVersionLookupService svc = new LoaderVersionLookupService(uri -> {
            throw new IOException("offline");
        }, Clock.systemUTC());

        LoaderVersionLookupService.LookupResult res = svc.lookup(ModLoaderType.NEOFORGE, "1.21.1");
        assertTrue(res.offlineFallback());
        assertTrue(res.versions().isEmpty());
        assertTrue(res.message() != null && !res.message().isBlank());
    }
}
