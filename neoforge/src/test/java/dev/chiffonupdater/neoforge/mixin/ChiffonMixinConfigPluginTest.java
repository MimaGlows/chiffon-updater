package dev.chiffonupdater.neoforge.mixin;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for [K1/K2] {@link ChiffonMixinConfigPlugin} covering:
 * <ul>
 *   <li>Dynamic activation of ONLY init/startup guards when client + MCEF present + managed recovery active</li>
 *   <li>No {@code WebDownloadGuardMixin} (so {@code MCEFDownloadListener.INSTANCE.setDone(true)} is never skipped)</li>
 *   <li>Zero mixins applied when MCEF is absent, healthy, or on dedicated server (zero {@code NoClassDefFoundError})</li>
 *   <li>Strict isolation invariant: ZERO references to {@code net.minecraft.*} or {@code com.mojang.*} in early preflight classes</li>
 * </ul>
 */
class ChiffonMixinConfigPluginTest {

    @Test
    void activatesOnlyInitAndNativeStartupGuardsInClientManagedRecoveryMode() {
        List<String> active = ChiffonMixinConfigPlugin.resolveDynamicMixins(true, true, true);
        assertEquals(List.of("WebRuntimeInitGuardMixin", "WebNativeStartupGuardMixin"), active);
        assertTrue(active.stream().noneMatch(name -> name.contains("Download")),
                "Must NOT include any download-short-circuit mixin that could skip MCEFDownloadListener.setDone(true)");

        assertTrue(ChiffonMixinConfigPlugin.resolveDynamicMixins(true, false, true).isEmpty(),
                "When MCEF is not installed, zero mixins may be registered");
        assertTrue(ChiffonMixinConfigPlugin.resolveDynamicMixins(true, true, false).isEmpty(),
                "When MCEF libraries are healthy or unmanaged, zero mixins may be registered");
        assertTrue(ChiffonMixinConfigPlugin.resolveDynamicMixins(false, true, true).isEmpty(),
                "Dedicated server must never register client MCEF recovery mixins");
    }

    @Test
    void earlyMixinPluginAndPreflightContainZeroMinecraftOrMojangReferences() throws Exception {
        Path pluginSrc = Path.of("src/main/java/dev/chiffonupdater/neoforge/mixin/ChiffonMixinConfigPlugin.java");
        Path preflightSrc = Path.of("src/main/java/dev/chiffonupdater/neoforge/client/runtime/McefStartupPreflight.java");
        assertTrue(Files.isRegularFile(pluginSrc), "Expected source file at " + pluginSrc.toAbsolutePath());
        assertTrue(Files.isRegularFile(preflightSrc), "Expected source file at " + preflightSrc.toAbsolutePath());

        for (Path src : List.of(pluginSrc, preflightSrc)) {
            String text = Files.readString(src, StandardCharsets.UTF_8);
            for (String line : text.split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.startsWith("*") || trimmed.startsWith("//") || trimmed.startsWith("/*")) {
                    continue;
                }
                assertFalse(trimmed.contains("net.minecraft."),
                        src.getFileName() + " must NEVER reference net.minecraft.* (found: " + trimmed + ")");
                assertFalse(trimmed.contains("com.mojang."),
                        src.getFileName() + " must NEVER reference com.mojang.* (found: " + trimmed + ")");
            }
        }
    }
}
