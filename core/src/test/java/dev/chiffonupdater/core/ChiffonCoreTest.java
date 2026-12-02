package dev.chiffonupdater.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ChiffonCoreTest {
    @Test
    void constantsMatchSpecification() {
        assertEquals("chiffon_updater", ChiffonCore.MOD_ID);
        assertEquals("Chiffon Updater", ChiffonCore.DISPLAY_NAME);
        assertEquals("chiffon-updater-cli", ChiffonCore.CLI_NAME);
    }
}
