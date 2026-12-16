package dev.chiffonupdater.core.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Regression tests for v0.3.1 P2-10 narrowed credential filename &amp; content scanning.
 */
class SensitiveFilePolicy031Test {

    @Test
    void filenameScannerUsesWordBoundariesAndAvoidsBenignFalsePositives() {
        // Real suspected credential filenames must still match
        assertNotNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/azure-client-secret.json"));
        assertNotNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/discord_bot_token.toml"));
        assertNotNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/myApiKey.json"));
        assertNotNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/credentials.json"));
        assertNotNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/db-password.cfg"));

        // Benign substring collisions must NOT be falsely ignored
        assertNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/tokenizer.toml"));
        assertNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/secretshop.toml"));
        assertNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/secretroomsmod.toml"));
        assertNull(SensitiveFilePolicy.checkSuspectedCredentialPath("config/secret_rooms-client.toml"));
    }

    @Test
    void contentScannerIgnoresEmptyDefaultTemplatesButCatchesPopulatedSecrets(@TempDir Path tempDir) throws Exception {
        Path emptyToml = tempDir.resolve("mod-defaults.toml");
        Files.writeString(emptyToml, "api_key = \"\"\nclient_secret = ''\naccess_token = null\n", StandardCharsets.UTF_8);
        assertNull(SensitiveFilePolicy.checkSuspectedCredentialContent(emptyToml));

        Path emptyJson = tempDir.resolve("mod-defaults.json");
        Files.writeString(emptyJson, "{\"api_key\": \"\", \"refresh_token\": null, \"private_key\": false}\n", StandardCharsets.UTF_8);
        assertNull(SensitiveFilePolicy.checkSuspectedCredentialContent(emptyJson));

        Path proseBearer = tempDir.resolve("lore.txt");
        Files.writeString(proseBearer, "The ring bearer walked through the forest.\n", StandardCharsets.UTF_8);
        assertNull(SensitiveFilePolicy.checkSuspectedCredentialContent(proseBearer));

        Path realKv = tempDir.resolve("populated.json");
        Files.writeString(realKv, "{\"api_key\": \"sk-live-987654321\"}\n", StandardCharsets.UTF_8);
        assertNotNull(SensitiveFilePolicy.checkSuspectedCredentialContent(realKv));

        Path realBearer = tempDir.resolve("auth.cfg");
        Files.writeString(realBearer, "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload\n", StandardCharsets.UTF_8);
        assertNotNull(SensitiveFilePolicy.checkSuspectedCredentialContent(realBearer));

        Path realPem = tempDir.resolve("embedded.txt");
        Files.writeString(realPem, "-----BEGIN PRIVATE KEY-----\nMIIE...\n", StandardCharsets.UTF_8);
        assertNotNull(SensitiveFilePolicy.checkSuspectedCredentialContent(realPem));
    }
}
