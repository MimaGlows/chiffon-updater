package dev.chiffonupdater.mod.fabric;

import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.mod.fabric.client.resource.SelfBuiltinPackPolicy;
import dev.chiffonupdater.mod.fabric.client.resource.SelfBuiltinResourcePackSource;
import dev.chiffonupdater.mod.fabric.mixin.FabricChiffonMixinConfigPlugin;
import dev.chiffonupdater.mod.fabric.server.ChiffonFabricDedicatedServerEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 boundary tests for the Route A {@code 1.21.1-fabric} platform shell:
 * <ul>
 *   <li>Scheme 5-2 dedicated server entry zero client/UI class references (source + bytecode)</li>
 *   <li>Lazy-loaded {@code ChiffonModMenuIntegration} zero static references from any other class</li>
 *   <li>Strict split between permanent {@code chiffon_updater.client.mixins.json} and gated {@code chiffon_updater.mcef.mixins.json}</li>
 *   <li>Strict Route A zero Fabric API / zero ModMenu hard dependencies in {@code fabric.mod.json}</li>
 *   <li>Conditional self-mounted resource pack policy and multi-root {@code pack.mcmeta + assets/chiffon_updater} resolution</li>
 *   <li>Mandatory {@code EarlyCommitLockGuard}-before-{@code LauncherBypassPolicy} client startup ordering</li>
 *   <li>Early {@code FabricChiffonMixinConfigPlugin} zero MC/Mojang/MCEF isolation</li>
 * </ul>
 */
class FabricPlatformBoundaryTest {

    @Test
    void dedicatedServerEntryHasZeroClientOrUiReferencesInSourceAndBytecode(@TempDir Path tempDir) throws Exception {
        // 1. Runtime safe-sleep behavior check
        List<String> logs = new ArrayList<>();
        assertFalse(ChiffonFabricDedicatedServerEntry.checkConfigAndSleepSafely(tempDir, logs::add));
        assertEquals(1, logs.size());
        assertTrue(logs.get(0).contains("config/chiffon-updater.json"));
        assertTrue(logs.get(0).contains("sync-server"));

        // 2. Source-level hard check
        Path repoRoot = locateRepoRoot();
        Path serverSrc = repoRoot.resolve("mod/src/fabric/java/dev/chiffonupdater/mod/fabric/server/ChiffonFabricDedicatedServerEntry.java");
        assertTrue(Files.isRegularFile(serverSrc), "Missing " + serverSrc);
        String source = Files.readString(serverSrc, StandardCharsets.UTF_8);
        for (String line : source.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
                continue;
            }
            assertFalse(trimmed.contains("net.minecraft.client."), "Dedicated server entry must NOT reference net.minecraft.client.*: " + trimmed);
            assertFalse(trimmed.contains("dev.chiffonupdater.mod.client."), "Dedicated server entry must NOT reference client UI/port classes: " + trimmed);
            assertFalse(trimmed.contains("dev.chiffonupdater.mod.fabric.client."), "Dedicated server entry must NOT reference Fabric client classes: " + trimmed);
            assertFalse(trimmed.contains("dev.chiffonupdater.mod.fabric.compat."), "Dedicated server entry must NOT reference ModMenu compat: " + trimmed);
            assertFalse(trimmed.contains("Screen"), "Dedicated server entry must NOT reference Screen types: " + trimmed);
        }

        // 3. Compiled bytecode constant-pool check
        String classRes = ChiffonFabricDedicatedServerEntry.class.getName().replace('.', '/') + ".class";
        try (InputStream in = ChiffonFabricDedicatedServerEntry.class.getClassLoader().getResourceAsStream(classRes)) {
            assertNotNull(in, "Unable to read compiled bytecode for " + classRes);
            String rawAscii = new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
            assertFalse(rawAscii.contains("net/minecraft/client/"), "Bytecode must contain ZERO net/minecraft/client/ references");
            assertFalse(rawAscii.contains("dev/chiffonupdater/mod/client/ui/"), "Bytecode must contain ZERO UI class references");
            assertFalse(rawAscii.contains("com/terraformersmc/modmenu/"), "Bytecode must contain ZERO ModMenu references");
        }
    }

    @Test
    void modMenuIntegrationIsNeverStaticallyReferencedByAnyOtherClass() throws Exception {
        Path repoRoot = locateRepoRoot();
        Path modSrcRoot = repoRoot.resolve("mod/src");
        assertTrue(Files.isDirectory(modSrcRoot), "Missing " + modSrcRoot);

        List<String> violations = new ArrayList<>();
        try (var stream = Files.walk(modSrcRoot)) {
            for (Path file : stream.filter(Files::isRegularFile).filter(p -> p.toString().endsWith(".java")).toList()) {
                String normalized = file.toString().replace('\\', '/');
                if (normalized.endsWith("/ChiffonModMenuIntegration.java")
                        || normalized.endsWith("/FabricPlatformBoundaryTest.java")) {
                    continue;
                }
                String content = Files.readString(file, StandardCharsets.UTF_8);
                int lineNo = 0;
                for (String line : content.split("\\R")) {
                    lineNo++;
                    String trimmed = line.trim();
                    if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
                        continue;
                    }
                    if (trimmed.contains("ChiffonModMenuIntegration") || trimmed.contains("com.terraformersmc.modmenu")) {
                        violations.add(modSrcRoot.relativize(file) + ":" + lineNo + " -> " + trimmed);
                    }
                }
            }
        }
        assertTrue(violations.isEmpty(),
                "ChiffonModMenuIntegration / ModMenu API must NEVER be referenced outside itself:\n"
                        + String.join("\n", violations));
    }

    @Test
    void splitFabricMixinConfigsAndFabricModJsonObeyRouteAInvariants() throws Exception {
        Path repoRoot = locateRepoRoot();
        Path clientMixinsPath = repoRoot.resolve("mod/src/fabric/resources/chiffon_updater.client.mixins.json");
        Path mcefMixinsPath = repoRoot.resolve("mod/src/fabric/resources/chiffon_updater.mcef.mixins.json");
        Path fabricModJsonPath = repoRoot.resolve("mod/src/fabric/resources/fabric.mod.json");

        var clientMixins = StrictJsonParser.parseObject(Files.readAllBytes(clientMixinsPath));
        assertNull(clientMixins.get("plugin"), "Permanent client mixins.json must NOT be gated by a MixinConfigPlugin");
        assertEquals("dev.chiffonupdater.mod.fabric.mixin",
                ((JsonValue.JsonString) clientMixins.get("package")).value());
        JsonValue.JsonArray clientArr = (JsonValue.JsonArray) clientMixins.get("client");
        Set<String> permanentMixins = clientArr.elements().stream()
                .map(v -> ((JsonValue.JsonString) v).value())
                .collect(Collectors.toSet());
        assertEquals(Set.of(
                "MinecraftScreenGateMixin",
                "TitleScreenInitMixin",
                "ScreenClickInterceptMixin",
                "ScreenRenderOverlayMixin",
                "ScreenAccessor",
                "PackRepositoryMixin"
        ), permanentMixins, "chiffon_updater.client.mixins.json must list all 6 permanent client mixins");

        var mcefMixins = StrictJsonParser.parseObject(Files.readAllBytes(mcefMixinsPath));
        assertEquals("dev.chiffonupdater.mod.mixin",
                ((JsonValue.JsonString) mcefMixins.get("package")).value());
        assertEquals("dev.chiffonupdater.mod.fabric.mixin.FabricChiffonMixinConfigPlugin",
                ((JsonValue.JsonString) mcefMixins.get("plugin")).value());
        assertTrue(((JsonValue.JsonArray) mcefMixins.get("mixins")).elements().isEmpty());
        assertTrue(((JsonValue.JsonArray) mcefMixins.get("client")).elements().isEmpty());

        var fmj = StrictJsonParser.parseObject(Files.readAllBytes(fabricModJsonPath));
        assertEquals("*", ((JsonValue.JsonString) fmj.get("environment")).value());
        var depends = (JsonValue.JsonObject) fmj.get("depends");
        for (String depId : depends.members().keySet()) {
            assertFalse(depId.equals("fabric-api") || depId.equals("fabric") || depId.equals("modmenu")
                            || (depId.startsWith("fabric-") && !depId.equals("fabricloader")),
                    "fabric.mod.json depends must NEVER declare Fabric API or ModMenu: " + depId);
        }
        assertTrue(depends.members().containsKey("fabricloader"));
        assertTrue(depends.members().containsKey("minecraft"));
        assertTrue(depends.members().containsKey("java"));
    }

    @Test
    void conditionalSelfBuiltinPackPolicyAndRootLocatorBehaveCorrectly(@TempDir Path tempDir) throws Exception {
        // Yield whenever either fabric-resource-loader-v0 or v1 is installed
        assertFalse(SelfBuiltinPackPolicy.shouldActivateSelfPack(true, false));
        assertFalse(SelfBuiltinPackPolicy.shouldActivateSelfPack(false, true));
        assertFalse(SelfBuiltinPackPolicy.shouldActivateSelfPack(true, true));
        // Activate ONLY on bare Fabric Loader without resource loader
        assertTrue(SelfBuiltinPackPolicy.shouldActivateSelfPack(false, false));

        // Multi-root locator (simulating Loom dev runClient with classes dir + resources dir)
        Path classesDir = tempDir.resolve("classes");
        Files.createDirectories(classesDir);

        Path assetsOnlyDir = tempDir.resolve("assets-only");
        Files.createDirectories(assetsOnlyDir.resolve("assets/chiffon_updater"));

        Path validResourcesDir = tempDir.resolve("resources");
        Files.createDirectories(validResourcesDir.resolve("assets/chiffon_updater/lang"));
        Files.writeString(validResourcesDir.resolve("pack.mcmeta"), "{\"pack\":{\"pack_format\":34,\"description\":\"test\"}}");

        assertEquals(Optional.empty(), SelfBuiltinResourcePackSource.locateResourceRoot(List.of(classesDir, assetsOnlyDir)),
                "Must require BOTH pack.mcmeta and assets/chiffon_updater");
        assertEquals(Optional.of(validResourcesDir),
                SelfBuiltinResourcePackSource.locateResourceRoot(List.of(classesDir, assetsOnlyDir, validResourcesDir)));
    }

    @Test
    void fabricClientStartupAlwaysRunsEarlyCommitLockGuardBeforeLauncherBypass(@TempDir Path tempDir) {
        List<String> orderWhenBypassed = new ArrayList<>();
        ChiffonFabricClientEntry.executeStartupSequence(
                tempDir,
                () -> orderWhenBypassed.add("early_lock_guard"),
                () -> {
                    orderWhenBypassed.add("launcher_bypass_check");
                    return true;
                },
                () -> orderWhenBypassed.add("mcef_preflight"),
                () -> orderWhenBypassed.add("client_bootstrap")
        );
        assertEquals(
                List.of("early_lock_guard", "launcher_bypass_check", "client_bootstrap"),
                orderWhenBypassed,
                "EarlyCommitLockGuard MUST execute before LauncherBypassPolicy and skip MCEF preflight when bypassed"
        );

        List<String> orderNormal = new ArrayList<>();
        ChiffonFabricClientEntry.executeStartupSequence(
                tempDir,
                () -> orderNormal.add("early_lock_guard"),
                () -> {
                    orderNormal.add("launcher_bypass_check");
                    return false;
                },
                () -> orderNormal.add("mcef_preflight"),
                () -> orderNormal.add("client_bootstrap")
        );
        assertEquals(
                List.of("early_lock_guard", "launcher_bypass_check", "mcef_preflight", "client_bootstrap"),
                orderNormal
        );
    }

    @Test
    void fabricMcefMixinPluginRespectsDynamicGuardPolicyAndZeroMcIsolation() throws Exception {
        assertEquals(List.of("WebRuntimeInitGuardMixin", "WebNativeStartupGuardMixin"),
                FabricChiffonMixinConfigPlugin.resolveDynamicMixins(true, true, true));
        assertTrue(FabricChiffonMixinConfigPlugin.resolveDynamicMixins(true, false, true).isEmpty());
        assertTrue(FabricChiffonMixinConfigPlugin.resolveDynamicMixins(true, true, false).isEmpty());
        assertTrue(FabricChiffonMixinConfigPlugin.resolveDynamicMixins(false, true, true).isEmpty());

        Path repoRoot = locateRepoRoot();
        Path pluginSrc = repoRoot.resolve("mod/src/fabric/java/dev/chiffonupdater/mod/fabric/mixin/FabricChiffonMixinConfigPlugin.java");
        assertTrue(Files.isRegularFile(pluginSrc));
        for (String line : Files.readString(pluginSrc, StandardCharsets.UTF_8).split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
                continue;
            }
            assertFalse(trimmed.contains("net.minecraft."), "FabricChiffonMixinConfigPlugin must NOT reference net.minecraft.*: " + trimmed);
            assertFalse(trimmed.contains("com.mojang."), "FabricChiffonMixinConfigPlugin must NOT reference com.mojang.*: " + trimmed);
            assertFalse(trimmed.contains("com.cinemamod."), "FabricChiffonMixinConfigPlugin must NOT reference com.cinemamod.*: " + trimmed);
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
