package dev.chiffonupdater.mod.neoforge.mixin;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for [K1/K2] {@link NeoForgeChiffonMixinConfigPlugin} covering:
 * <ul>
 *   <li>Dynamic activation of ONLY init/startup guards when client + MCEF present + managed recovery active</li>
 *   <li>No {@code WebDownloadGuardMixin} (so {@code MCEFDownloadListener.INSTANCE.setDone(true)} is never skipped)</li>
 *   <li>Zero mixins applied when MCEF is absent, healthy, or on dedicated server (zero {@code NoClassDefFoundError})</li>
 *   <li>Strict isolation invariant: ZERO references to {@code net.minecraft.*} or {@code com.mojang.*} in early preflight classes</li>
 * </ul>
 */
class NeoForgeChiffonMixinConfigPluginTest {

    @Test
    void activatesOnlyInitAndNativeStartupGuardsInClientManagedRecoveryMode() {
        List<String> active = NeoForgeChiffonMixinConfigPlugin.resolveDynamicMixins(true, true, true);
        assertEquals(List.of("WebRuntimeInitGuardMixin", "WebNativeStartupGuardMixin"), active);
        assertTrue(active.stream().noneMatch(name -> name.contains("Download")),
                "Must NOT include any download-short-circuit mixin that could skip MCEFDownloadListener.setDone(true)");

        assertTrue(NeoForgeChiffonMixinConfigPlugin.resolveDynamicMixins(true, false, true).isEmpty(),
                "When MCEF is not installed, zero mixins may be registered");
        assertTrue(NeoForgeChiffonMixinConfigPlugin.resolveDynamicMixins(true, true, false).isEmpty(),
                "When MCEF libraries are healthy or unmanaged, zero mixins may be registered");
        assertTrue(NeoForgeChiffonMixinConfigPlugin.resolveDynamicMixins(false, true, true).isEmpty(),
                "Dedicated server must never register client MCEF recovery mixins");
    }

    @Test
    void earlyMixinPluginAndPreflightContainZeroMinecraftOrMojangReferences() throws Exception {
        Path repoRoot = locateRepoRoot();
        Path pluginSrc = repoRoot.resolve("mod/src/neoforge/java/dev/chiffonupdater/mod/neoforge/mixin/NeoForgeChiffonMixinConfigPlugin.java");
        Path compat121Src = repoRoot.resolve("mod/src/neoforge-121/java/dev/chiffonupdater/mod/neoforge/NeoForgeLoaderCompat.java");
        Path compat26Src = repoRoot.resolve("mod/src/neoforge-26/java/dev/chiffonupdater/mod/neoforge/NeoForgeLoaderCompat.java");
        Path preflightSrc = repoRoot.resolve("client-common/src/main/java/dev/chiffonupdater/client/runtime/McefStartupPreflight.java");
        for (Path p : List.of(pluginSrc, compat121Src, compat26Src, preflightSrc)) {
            assertTrue(Files.isRegularFile(p), "Expected source file at " + p.toAbsolutePath());
        }

        for (Path src : List.of(pluginSrc, compat121Src, compat26Src, preflightSrc)) {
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

    private static Path locateRepoRoot() {
        Path cur = Path.of("").toAbsolutePath().normalize();
        while (cur != null) {
            if (Files.isRegularFile(cur.resolve("settings.gradle")) && Files.isDirectory(cur.resolve("mod"))) {
                return cur;
            }
            cur = cur.getParent();
        }
        assertNotNull(null, "Unable to locate repository root containing settings.gradle and mod/");
        return Path.of("");
    }
}
