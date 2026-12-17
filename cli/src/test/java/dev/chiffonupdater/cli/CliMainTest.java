package dev.chiffonupdater.cli;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliMainTest {
    @Test
    void cliLinksCore() {
        assertEquals("chiffon-updater-cli", Main.cliName());
    }

    @Test
    void versionUsesToolsBinaryName() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int code = CliApp.run(
                new String[]{"--version"},
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8)
        );
        assertEquals(0, code);
        String text = out.toString(StandardCharsets.UTF_8);
        assertTrue(text.startsWith("chiffon-updater-tools "), "Unexpected --version output: " + text);
        assertTrue(text.contains("0.3.5-rc.1") || text.contains("dev"), "Unexpected version text: " + text);
    }
}
