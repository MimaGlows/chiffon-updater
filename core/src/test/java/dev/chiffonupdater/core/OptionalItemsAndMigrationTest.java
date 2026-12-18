package dev.chiffonupdater.core;

import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.OptionalArchiveFormat;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.manifest.OptionalCategorySpec;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.manifest.ReleaseManifestWriter;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.options.OptionalItemResolver;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Core unit tests for v0.2.1 UX-OPT-001:
 * {@code optional_categories}/{@code optional_items} serialization &amp; parsing (no {@code installedState}),
 * lossless migration from {@code optional_group_selections} to {@code optional_item_selections},
 * per-item filtering &amp; {@code requires}/{@code conflicts} compatibility, {@code mcef_runtime} binding compatibility,
 * and {@link PathSafetyPolicy} continuing to block generic {@code saves/} writes.
 */
class OptionalItemsAndMigrationTest {
    private static final String SHA_A = "a".repeat(64);
    private static final String SHA_B = "b".repeat(64);
    private static final String SHA_SAVE = "c".repeat(64);
    private static final String SHA_MCEF = "d".repeat(64);
    private static final String SHA_PACK = "e".repeat(64);

    @Test
    void manifestRoundTripEmitsOptionalCategoriesAndItemsWithoutInstalledStateAndSupportsMcefBinding() {
        OptionalItemSpec shaderItem = new OptionalItemSpec(
                "item-shader-1",
                OptionalCategory.SHADERPACK,
                "Complementary Shaders",
                "complementary.zip",
                "shaderpacks/complementary.zip",
                1024L,
                SHA_A,
                null,
                false,
                ApplyMode.RELOAD_RESOURCES,
                OptionalArchiveFormat.RAW,
                "shaders",
                null,
                null,
                List.of(),
                List.of()
        );
        OptionalItemSpec modItem = new OptionalItemSpec(
                "item-mcef-mod",
                OptionalCategory.MOD,
                "WebDisplays",
                "webdisplays.jar",
                "mods/webdisplays.jar",
                2048L,
                SHA_B,
                null,
                true,
                ApplyMode.RELOAD_RESOURCES, // Will be forced to RESTART by mcef_runtime binding
                OptionalArchiveFormat.RAW,
                "web_group",
                null,
                null,
                List.of(),
                List.of()
        );
        OptionalItemSpec saveItem = new OptionalItemSpec(
                "item-save-1",
                OptionalCategory.SAVES,
                "Skyblock Tutorial",
                "skyblock.zip",
                "saves/skyblock",
                4096L,
                SHA_SAVE,
                null,
                false,
                ApplyMode.IMMEDIATE,
                OptionalArchiveFormat.ZIP_DIR,
                null,
                URI.create("https://pack.example.com/files/cccccccccccccccc/skyblock.zip"),
                "skyblock",
                List.of(),
                List.of()
        );
        List<OptionalItemSpec> items = List.of(shaderItem, modItem, saveItem);
        List<OptionalCategorySpec> categories = List.of(
                new OptionalCategorySpec(OptionalCategory.SHADERPACK, OptionalCategory.SHADERPACK.defaultLocalizedName(), Map.of(), 1, 1024L),
                new OptionalCategorySpec(OptionalCategory.MOD, OptionalCategory.MOD.defaultLocalizedName(), Map.of(), 1, 2048L),
                new OptionalCategorySpec(OptionalCategory.SAVES, OptionalCategory.SAVES.defaultLocalizedName(), Map.of(), 1, 4096L)
        );

        // Bind mcef_runtime directly to optional_items[].id ("item-mcef-mod")
        Map<String, JsonValue> mcefWin = new LinkedHashMap<>();
        mcefWin.put("version", new JsonValue.JsonString("2.1.6"));
        mcefWin.put("url", new JsonValue.JsonString("https://pack.example.com/mcef-win.zip"));
        mcefWin.put("archive_sha256", new JsonValue.JsonString(SHA_MCEF));
        mcefWin.put("required_files", new JsonValue.JsonObject(Map.of("libcef.dll", new JsonValue.JsonString(SHA_A))));
        mcefWin.put("group", new JsonValue.JsonString("item-mcef-mod"));
        JsonValue.JsonObject mcefRoot = new JsonValue.JsonObject(Map.of("win32-x64", new JsonValue.JsonObject(mcefWin)));

        JsonValue.JsonObject releaseJson = ReleaseManifestWriter.buildReleaseJsonObject(
                "1.2.0",
                "stable",
                "2026-12-07T00:00:00Z",
                "key-1",
                "https://pack.example.com/pack.toml",
                SHA_PACK,
                null,
                null,
                0,
                Map.of(),
                Map.of(),
                null,
                OptionalLong.empty(),
                null,
                null,
                null,
                mcefRoot,
                "demo-pack",
                ReleaseManifestWriter.optionalCategoriesToJson(categories),
                ReleaseManifestWriter.optionalItemsToJson(items)
        );

        String pretty = JsonWriter.writePretty(releaseJson);
        assertFalse(pretty.contains("installedState"), "release.json must NEVER contain installedState");
        assertFalse(pretty.contains("installed_state"), "release.json must NEVER contain installed_state");

        HostPolicy hostPolicy = new HostPolicy(List.of("pack.example.com"));
        ReleaseManifest parsed = ReleaseManifestParser.parse(StrictJsonParser.parseObject(pretty), hostPolicy::validateAllowedUrl);
        assertEquals(3, parsed.optionalCategories().size());
        assertEquals(3, parsed.optionalItems().size());

        // mcef_runtime binding forced item-mcef-mod to RESTART
        OptionalItemSpec parsedMod = parsed.optionalItems().stream()
                .filter(i -> i.id().equals("item-mcef-mod"))
                .findFirst().orElseThrow();
        assertEquals(ApplyMode.RESTART, parsedMod.applyMode());
        assertTrue(OptionalItemResolver.isMcefBindingEnabled("item-mcef-mod", parsed.optionalItems(), Set.of("item-mcef-mod"), Set.of()));
        assertFalse(OptionalItemResolver.isMcefBindingEnabled("item-mcef-mod", parsed.optionalItems(), Set.of(), Set.of()));
        // Also compatible with legacy_group_id binding ("web_group")
        assertTrue(OptionalItemResolver.isMcefBindingEnabled("web_group", parsed.optionalItems(), Set.of("item-mcef-mod"), Set.of()));
        assertFalse(OptionalItemResolver.isMcefBindingEnabled("web_group", parsed.optionalItems(), Set.of(), Set.of("web_group")));

        // Injecting installedState into optional_items must be rejected by ReleaseManifestParser
        String tampered = pretty.replace("\"default_enabled\": false", "\"default_enabled\": false, \"installedState\": true");
        assertThrows(SignatureChainException.class, () ->
                ReleaseManifestParser.parse(StrictJsonParser.parseObject(tampered), hostPolicy::validateAllowedUrl));
    }

    @Test
    void losslessMigrationFromGroupSelectionsToItemSelectionsPreservesRollbackAndAllowsPerItemControl(@TempDir Path tempDir) throws Exception {
        OptionalItemSpec s1 = new OptionalItemSpec("s1", OptionalCategory.SHADERPACK, "S1", "s1.zip",
                "shaderpacks/s1.zip", 100, SHA_A, null, false, ApplyMode.RELOAD_RESOURCES, OptionalArchiveFormat.RAW, "grp_shaders");
        OptionalItemSpec s2 = new OptionalItemSpec("s2", OptionalCategory.SHADERPACK, "S2", "s2.zip",
                "shaderpacks/s2.zip", 200, SHA_B, null, false, ApplyMode.RELOAD_RESOURCES, OptionalArchiveFormat.RAW, "grp_shaders");
        OptionalItemSpec r1 = new OptionalItemSpec("r1", OptionalCategory.RESOURCEPACK, "R1", "r1.zip",
                "resourcepacks/r1.zip", 300, SHA_A, null, true, ApplyMode.RELOAD_RESOURCES, OptionalArchiveFormat.RAW, "grp_rp");
        List<OptionalItemSpec> items = List.of(s1, s2, r1);

        UserPreferences oldPrefs = UserPreferences.defaults()
                .withOptionalGroupSelections(Map.of("grp_shaders", true, "grp_rp", false));
        UserPreferencesStore.save(tempDir, oldPrefs);

        UserPreferences loaded = UserPreferencesStore.load(tempDir).preferences();
        OptionalItemResolver.MigrationResult mig = OptionalItemResolver.migrateGroupSelectionsToItems(
                items,
                loaded.optionalItemSelections(),
                loaded.optionalGroupSelections(),
                Optional.empty()
        );
        assertTrue(mig.migratedAny());
        assertEquals(Boolean.TRUE, mig.mergedItemSelections().get("s1"));
        assertEquals(Boolean.TRUE, mig.mergedItemSelections().get("s2"));
        assertEquals(Boolean.FALSE, mig.mergedItemSelections().get("r1"));

        // Player independently turns off s2 while keeping s1 enabled; optional_group_selections stays intact for rollback
        Map<String, Boolean> customized = new LinkedHashMap<>(mig.mergedItemSelections());
        customized.put("s2", false);
        UserPreferences saved = loaded.withOptionalItemSelections(customized);
        UserPreferencesStore.save(tempDir, saved);

        UserPreferences reloaded = UserPreferencesStore.load(tempDir).preferences();
        assertEquals(Boolean.TRUE, reloaded.optionalGroupSelections().get("grp_shaders"));
        assertEquals(Boolean.TRUE, reloaded.optionalItemSelections().get("s1"));
        assertEquals(Boolean.FALSE, reloaded.optionalItemSelections().get("s2"));
        assertEquals(Boolean.FALSE, reloaded.optionalItemSelections().get("r1"));

        // Per-item file filtering keeps required files + enabled s1, drops disabled s2 & r1
        List<PackFileSpec> allFiles = List.of(
                new PackFileSpec("mods/core.jar", URI.create("https://pack.example.com/core.jar"), List.of(), HashAlgorithm.SHA256, SHA_A, false, false, null, 500, null, null),
                new PackFileSpec("shaderpacks/s1.zip", URI.create("https://pack.example.com/s1.zip"), List.of(), HashAlgorithm.SHA256, SHA_A, false, false, null, 100, "grp_shaders", "s1"),
                new PackFileSpec("shaderpacks/s2.zip", URI.create("https://pack.example.com/s2.zip"), List.of(), HashAlgorithm.SHA256, SHA_B, false, false, null, 200, "grp_shaders", "s2"),
                new PackFileSpec("resourcepacks/r1.zip", URI.create("https://pack.example.com/r1.zip"), List.of(), HashAlgorithm.SHA256, SHA_A, false, false, null, 300, "grp_rp", "r1")
        );
        Set<String> enabledIds = OptionalItemResolver.resolveEnabledItemIds(
                items, List.of(), reloaded.optionalItemSelections(), reloaded.optionalGroupSelections(), Optional.empty());
        assertEquals(Set.of("s1"), enabledIds);

        List<PackFileSpec> desired = OptionalItemResolver.filterDesiredFiles(allFiles, items, List.of(), enabledIds, Set.of());
        assertEquals(List.of("mods/core.jar", "shaderpacks/s1.zip"),
                desired.stream().map(PackFileSpec::relativePath).toList());
    }

    @Test
    void requiresAndConflictsRulesApplyAcrossItemsAndLegacyGroups() {
        OptionalItemSpec base = new OptionalItemSpec("item-iris", OptionalCategory.MOD, "Iris", "iris.jar",
                "mods/iris.jar", 100, SHA_A, null, false, ApplyMode.RESTART, OptionalArchiveFormat.RAW, "grp_iris");
        OptionalItemSpec shaderA = new OptionalItemSpec("item-sh-a", OptionalCategory.SHADERPACK, "ShaderA", "a.zip",
                "shaderpacks/a.zip", 100, SHA_A, null, false, ApplyMode.RELOAD_RESOURCES, OptionalArchiveFormat.RAW, "grp_a",
                null, null, List.of("item-iris"), List.of("item-sh-b"));
        OptionalItemSpec shaderB = new OptionalItemSpec("item-sh-b", OptionalCategory.SHADERPACK, "ShaderB", "b.zip",
                "shaderpacks/b.zip", 100, SHA_B, null, false, ApplyMode.RELOAD_RESOURCES, OptionalArchiveFormat.RAW, "grp_b",
                null, null, List.of("grp_iris"), List.of("item-sh-a"));
        List<OptionalItemSpec> items = List.of(base, shaderA, shaderB);
        List<OptionalGroupSpec> legacyGroups = List.of(
                new OptionalGroupSpec("grp_iris", null, Map.of("en_us", "Iris"), Map.of(), false, 1, 100, List.of(), List.of(), List.of(), ApplyMode.RESTART)
        );

        // Enabling shaderA auto-enables item-iris
        OptionalItemResolver.ItemSelectionChange c1 = OptionalItemResolver.enableItem("item-sh-a", Set.of(), items, legacyGroups);
        assertEquals(Set.of("item-sh-a", "item-iris"), c1.enabledItemIds());
        assertEquals(Set.of("item-iris"), c1.autoEnabledDependencies());

        // Enabling shaderB auto-disables conflicting shaderA while keeping item-iris
        OptionalItemResolver.ItemSelectionChange c2 = OptionalItemResolver.enableItem("item-sh-b", c1.enabledItemIds(), items, legacyGroups);
        assertEquals(Set.of("item-sh-b", "item-iris"), c2.enabledItemIds());
        assertEquals(Set.of("item-sh-a"), c2.autoDisabledConflicts());

        // Disabling item-iris cascade-disables dependent shaderB
        OptionalItemResolver.ItemSelectionChange c3 = OptionalItemResolver.disableItem("item-iris", c2.enabledItemIds(), items, legacyGroups);
        assertTrue(c3.enabledItemIds().isEmpty());
        assertEquals(Set.of("item-sh-b"), c3.autoDisabledDependents());
    }

    @Test
    void pathSafetyPolicyStillBlocksGenericSavesAccess(@TempDir Path instanceRoot) {
        PathSafetyPolicy policy = new PathSafetyPolicy();
        assertFalse(PathSafetyPolicy.DEFAULT_ALLOWED_DIRECTORIES.contains("saves"),
                "saves/ must NEVER be added to PathSafetyPolicy.DEFAULT_ALLOWED_DIRECTORIES");

        SecurityPolicyException fileEx = assertThrows(SecurityPolicyException.class,
                () -> policy.resolveManagedFile(instanceRoot, "saves/myworld/level.dat"));
        assertEquals(SecurityErrorCode.DISALLOWED_DIRECTORY, fileEx.getErrorCode());

        SecurityPolicyException dirEx = assertThrows(SecurityPolicyException.class,
                () -> policy.resolveManagedDirectory(instanceRoot, "saves/myworld"));
        assertEquals(SecurityErrorCode.DISALLOWED_DIRECTORY, dirEx.getErrorCode());
    }

    @Test
    void p2_04_manifestParserRejectsDuplicateAndCaseConflictingTargetRelPath() {
        String shaA = HashUtil.sha256Hex("A".getBytes(StandardCharsets.UTF_8));
        String shaB = HashUtil.sha256Hex("B".getBytes(StandardCharsets.UTF_8));
        String packSha = HashUtil.sha256Hex("PACK".getBytes(StandardCharsets.UTF_8));
        String dupTargetJson = """
                {
                  "schema_version": 1,
                  "version": "0.2.2",
                  "channel": "stable",
                  "published": "2026-12-07T14:00:00+08:00",
                  "key_id": "k1",
                  "pack": { "url": "https://pack.example.com/pack.toml", "sha256": "%s" },
                  "optional_items": [
                    {
                      "id": "sh-1",
                      "category": "SHADERPACK",
                      "name": "Shader One",
                      "filename": "BSL.zip",
                      "target_rel_path": "shaderpacks/BSL.zip",
                      "size_bytes": 100,
                      "sha256": "%s",
                      "default_enabled": false,
                      "apply_mode": "reload_resources",
                      "archive_format": "raw"
                    },
                    {
                      "id": "sh-2",
                      "category": "SHADERPACK",
                      "name": "Shader Two",
                      "filename": "bsl.zip",
                      "target_rel_path": "shaderpacks/bsl.zip",
                      "size_bytes": 100,
                      "sha256": "%s",
                      "default_enabled": false,
                      "apply_mode": "reload_resources",
                      "archive_format": "raw"
                    }
                  ]
                }
                """.formatted(packSha, shaA, shaB);

        JsonValue.JsonObject obj = StrictJsonParser.parseObject(dupTargetJson);
        HostPolicy hostPolicy = new HostPolicy(List.of("pack.example.com"));
        SignatureChainException ex = assertThrows(SignatureChainException.class,
                () -> ReleaseManifestParser.parse(obj, hostPolicy::validateAllowedUrl));
        assertTrue(ex.getMessage().contains("target_rel_path"), "Expected duplicate target_rel_path error, got: " + ex.getMessage());
    }

    @Test
    void p2_08_toggleCategoryDeterministicallyReportsSkippedMutuallyConflictingItems() {
        OptionalItemSpec shaderA = new OptionalItemSpec(
                "item-sh-a", OptionalCategory.SHADERPACK, "BSL", "BSL.zip", "shaderpacks/BSL.zip",
                100L, null, null, false, ApplyMode.RELOAD_RESOURCES, OptionalArchiveFormat.RAW,
                null, null, null, List.of(), List.of("item-sh-b")
        );
        OptionalItemSpec shaderB = new OptionalItemSpec(
                "item-sh-b", OptionalCategory.SHADERPACK, "Complementary", "Complementary.zip", "shaderpacks/Complementary.zip",
                100L, null, null, false, ApplyMode.RELOAD_RESOURCES, OptionalArchiveFormat.RAW,
                null, null, null, List.of(), List.of("item-sh-a")
        );
        OptionalItemSpec shaderC = new OptionalItemSpec(
                "item-sh-c", OptionalCategory.SHADERPACK, "VanillaPlus", "VanillaPlus.zip", "shaderpacks/VanillaPlus.zip",
                100L, null, null, false, ApplyMode.RELOAD_RESOURCES, OptionalArchiveFormat.RAW,
                null, null, null, List.of(), List.of()
        );
        List<OptionalItemSpec> items = List.of(shaderA, shaderB, shaderC);

        OptionalItemResolver.ItemSelectionChange change = OptionalItemResolver.toggleCategory(
                OptionalCategory.SHADERPACK, true, Set.of(), items, List.of()
        );
        assertEquals(Set.of("item-sh-a", "item-sh-c"), change.enabledItemIds());
        assertEquals(Set.of("item-sh-b"), change.skippedConflictItems());
    }
}
