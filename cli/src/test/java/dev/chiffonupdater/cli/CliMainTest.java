package dev.chiffonupdater.cli;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CliMainTest {
    @Test
    void cliLinksCore() {
        assertEquals("chiffon-updater-cli", Main.cliName());
    }
}
