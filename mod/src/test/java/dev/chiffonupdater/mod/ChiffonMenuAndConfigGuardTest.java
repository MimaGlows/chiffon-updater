package dev.chiffonupdater.mod;

import dev.chiffonupdater.mod.client.ui.ChiffonConfigScreen;
import dev.chiffonupdater.mod.client.ui.ChiffonIconButton;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Modifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * Shared UI encapsulation &amp; bundled asset tests for REQ-MENU-001:
 * ensures {@link ChiffonConfigScreen} has no public constructor (forcing all entries through
 * {@code ConfigWarningScreen}) and verifies {@code chiffon_icon.png} PNG asset presence.
 */
class ChiffonMenuAndConfigGuardTest {

    @Test
    void configScreenConstructorIsNotPublicSoWarningGateCannotBeBypassed() {
        for (Constructor<?> ctor : ChiffonConfigScreen.class.getDeclaredConstructors()) {
            assertFalse(Modifier.isPublic(ctor.getModifiers()),
                    "ChiffonConfigScreen constructor must NOT be public (all entries must pass through ConfigWarningScreen)");
        }
    }

    @Test
    void bundledTitleIconTextureExistsAndHasValidPngHeader() throws Exception {
        try (InputStream in = ChiffonIconButton.class.getClassLoader()
                .getResourceAsStream("assets/chiffon_updater/textures/gui/chiffon_icon.png")) {
            assertNotNull(in, "Missing bundled textures/gui/chiffon_icon.png");
            byte[] header = in.readNBytes(8);
            assertEquals(8, header.length);
            assertEquals((byte) 0x89, header[0]);
            assertEquals((byte) 0x50, header[1]);
            assertEquals((byte) 0x4E, header[2]);
            assertEquals((byte) 0x47, header[3]);
        }
    }
}
