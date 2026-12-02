package dev.chiffonupdater.helper;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class HelperMainTest {
    @Test
    void helperLinksCoreWithoutMinecraft() {
        assertEquals("Chiffon Updater", Main.displayName());
    }
}
