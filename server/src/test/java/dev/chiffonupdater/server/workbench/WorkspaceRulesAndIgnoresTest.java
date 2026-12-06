package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.packwiz.ModSide;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for per-mod {@code /config/*} three-state strategy consistency, manual un-ignore/restore,
 * hard-blocked {@code SensitiveFilePolicy} protection, custom ignores, and optional group rules.
 */
class WorkspaceRulesAndIgnoresTest {
    @TempDir
    Path tempDir;

    @Test
    void perModConfigsThreeStateToggleAndBidirectionalConsistency() throws Exception {
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("data"), Clock.systemUTC());
        Path jar = tempDir.resolve("jei.jar");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(jar))) {
            zos.putNextEntry(new ZipEntry("META-INF/neoforge.mods.toml"));
            zos.write("[[mods]]\nmodId=\"jei\"\nversion=\"19.0.0\"\ndisplayName=\"JEI\"\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        WorkspaceModels.WorkspaceMod mod = store.addLocalModFromFile(jar, "jei-19.0.0.jar", null);

        // Bind config to mod & switch strategy to OVERWRITE
        WorkspaceModels.WorkspaceState s1 = store.updateModConfigsAndMembership(
                mod.id(),
                Map.of("config/jei-client.toml", WorkspaceModels.ConfigSyncStrategy.OVERWRITE),
                List.of("config/jei-client.toml"),
                List.of(),
                false,
                null
        );
        WorkspaceModels.WorkspaceConfigEntry cfg = s1.configs().stream()
                .filter(c -> c.relativePath().equals("config/jei-client.toml")).findFirst().orElseThrow();
        assertEquals(mod.id(), cfg.linkedModId());
        assertTrue(cfg.manuallyBound());
        assertEquals(WorkspaceModels.ConfigSyncStrategy.OVERWRITE, cfg.strategy());
        assertTrue(RewrittenConfigAdvisor.check("config/jei-client.toml").isPresent());

        // Toggle from global config view -> must immediately reflect when queried per-mod
        WorkspaceModels.WorkspaceState s2 = store.updateConfigsAndDenseDirs(
                Map.of("config/jei-client.toml", WorkspaceModels.ConfigSyncStrategy.EXCLUDE),
                Map.of()
        );
        WorkspaceModels.WorkspaceConfigEntry cfg2 = s2.configs().stream()
                .filter(c -> c.relativePath().equals("config/jei-client.toml")).findFirst().orElseThrow();
        assertEquals(WorkspaceModels.ConfigSyncStrategy.EXCLUDE, cfg2.strategy());
        assertEquals(mod.id(), cfg2.linkedModId());

        // Unbind from mod -> returns to shared config pool
        WorkspaceModels.WorkspaceState s3 = store.updateModConfigsAndMembership(
                mod.id(),
                Map.of("config/jei-client.toml", WorkspaceModels.ConfigSyncStrategy.PRESERVE),
                List.of(),
                List.of("config/jei-client.toml"),
                false,
                null
        );
        WorkspaceModels.WorkspaceConfigEntry cfg3 = s3.configs().stream()
                .filter(c -> c.relativePath().equals("config/jei-client.toml")).findFirst().orElseThrow();
        assertNull(cfg3.linkedModId());
        assertEquals(WorkspaceModels.ConfigSyncStrategy.PRESERVE, cfg3.strategy());
    }

    @Test
    void manualUnignoreRestoreAndHardBlockedSensitiveFiles() throws Exception {
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("data"), Clock.systemUTC());

        // 1. Non-security system auto-ignored file config/fml.toml can be un-ignored -> PRESERVE + pack_index
        WorkspaceModels.WorkspaceState s1 = store.unignorePath("config/fml.toml");
        assertTrue(s1.ignores().unignoredPaths().contains("config/fml.toml"));
        WorkspaceModels.WorkspaceConfigEntry fml = s1.configs().stream()
                .filter(c -> c.relativePath().equals("config/fml.toml")).findFirst().orElseThrow();
        assertTrue(fml.manuallyUnignored());
        assertEquals(WorkspaceModels.ConfigSyncStrategy.PRESERVE, fml.strategy());
        assertEquals("pack_index", fml.deliveryChannel());
        assertFalse(WorkspaceIgnoreRules.evaluate("config/fml.toml", s1.ignores().unignoredPaths(), List.of()).ignored());

        // 2. options.txt can be un-ignored -> PRESERVE + mrpack_override (preserving client P0-5 red-line)
        WorkspaceModels.WorkspaceState s2 = store.unignorePath("options.txt");
        WorkspaceModels.WorkspaceConfigEntry opts = s2.configs().stream()
                .filter(c -> c.relativePath().equals("options.txt")).findFirst().orElseThrow();
        assertTrue(opts.manuallyUnignored());
        assertEquals(WorkspaceModels.ConfigSyncStrategy.PRESERVE, opts.strategy());
        assertEquals("mrpack_override", opts.deliveryChannel());

        // 3. One-click restore re-enables auto-ignore
        WorkspaceModels.WorkspaceState s3 = store.restoreIgnore("config/fml.toml");
        assertFalse(s3.ignores().unignoredPaths().contains("config/fml.toml"));
        assertTrue(WorkspaceIgnoreRules.evaluate("config/fml.toml", s3.ignores().unignoredPaths(), List.of()).ignored());

        // 4. Hard security red-line files MUST NEVER be un-ignorable
        for (String forbidden : List.of(
                "keyA.priv",
                "keys/master.priv",
                "key-a.enc.json",
                "chiffon-updater-server.json",
                "chiffon-server/handshake-state.json",
                "config/chiffon-updater-user.json",
                ".env"
        )) {
            assertThrows(
                    WorkspaceIgnoreRules.ForbiddenUnignoreException.class,
                    () -> store.unignorePath(forbidden),
                    "Sensitive path must NEVER be un-ignorable: " + forbidden
            );
            assertTrue(WorkspaceIgnoreRules.evaluate(forbidden, List.of(forbidden), List.of()).hardSecurityBlock());
        }

        // 5. Custom ignore pattern add/remove
        WorkspaceModels.WorkspaceState s4 = store.addCustomIgnorePattern("config/debug-*.toml");
        assertTrue(WorkspaceIgnoreRules.evaluate("config/debug-1.toml", List.of(), s4.ignores().customPatterns()).ignored());
        WorkspaceModels.WorkspaceState s5 = store.removeCustomIgnorePattern("config/debug-*.toml");
        assertFalse(WorkspaceIgnoreRules.evaluate("config/debug-1.toml", List.of(), s5.ignores().customPatterns()).ignored());
    }

    @Test
    void optionalGroupsCrudCycleCheckAndModRequiredOptionalToggle() throws Exception {
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("data"), Clock.systemUTC());

        store.createOptionalGroup(new WorkspaceModels.WorkspaceOptionalGroup(
                "shaders",
                Map.of("zh_cn", "光影包", "en_us", "Shaders"),
                Map.of("zh_cn", "可选光影"),
                false,
                ApplyMode.RELOAD_RESOURCES,
                List.of(),
                List.of()
        ));
        store.createOptionalGroup(new WorkspaceModels.WorkspaceOptionalGroup(
                "hd-pack",
                Map.of("zh_cn", "高清材质", "en_us", "HD Pack"),
                Map.of(),
                false,
                ApplyMode.RELOAD_RESOURCES,
                List.of("shaders"),
                List.of()
        ));

        // Circular requires (shaders -> hd-pack -> shaders) MUST be rejected
        assertThrows(IllegalArgumentException.class, () -> store.updateOptionalGroup(
                new WorkspaceModels.WorkspaceOptionalGroup(
                        "shaders",
                        Map.of("zh_cn", "光影包"),
                        Map.of(),
                        false,
                        ApplyMode.RELOAD_RESOURCES,
                        List.of("hd-pack"),
                        List.of()
                )
        ));

        // Add Modrinth mod as required -> move into optional group -> move back to required
        WorkspaceModels.WorkspaceMod mod = store.addModrinthMod(
                "iris", "Iris Shaders", "1.8.0", "iris-1.8.0.jar", ModSide.CLIENT,
                "a".repeat(128), 50000L, null,
                new WorkspaceModels.ModrinthRef("YL57xq9U", "v1", "iris", "https://cdn.modrinth.com/data/YL57xq9U/v1/iris-1.8.0.jar")
        );
        assertNull(mod.optionalGroupId());

        WorkspaceModels.WorkspaceState movedIn = store.updateModConfigsAndMembership(
                mod.id(), Map.of(), List.of(), List.of(), true, "shaders"
        );
        assertEquals("shaders", movedIn.mods().get(0).optionalGroupId());

        // Remove from group with moveModToRequired=true
        assertTrue(store.removeOptionalGroupItem("shaders", mod.id(), true));
        WorkspaceModels.WorkspaceState movedBack = store.load();
        assertNull(movedBack.mods().get(0).optionalGroupId());

        // Delete group cleanly
        assertTrue(store.deleteOptionalGroup("hd-pack", true));
        assertEquals(1, store.load().optionalGroups().size());
    }
}
