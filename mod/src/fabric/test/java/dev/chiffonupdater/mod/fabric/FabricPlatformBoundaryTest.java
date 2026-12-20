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
 * Pure JUnit 5 boundary tests for the Route A Fabric platform shells ({@code 1.21.1}, {@code 26.1.2}, {@code 26.3}):
 * <ul>
 *   <li>Scheme 5-2 dedicated server entry zero client/UI class references (source + bytecode)</li>
 *   <li>Lazy-loaded {@code ChiffonModMenuIntegration} zero static references across {@code fabric}, {@code fabric-121}, {@code fabric-26} and all other mod sources</li>
 *   <li>Common {@code FabricClientBootstrap} zero era-specific rendering/input API leakage</li>
 *   <li>Strict split between permanent {@code chiffon_updater.client.mixins.json} and gated {@code chiffon_updater.mcef.mixins.json}, zero hardcoded {@code refmap}, and target {@code JAVA_21}/{@code JAVA_25} compatibility</li>
 *   <li>Strict Route A zero Fabric API / zero ModMenu hard dependencies in {@code fabric.mod.json}</li>
 *   <li>Target {@code pack.mcmeta} strict JSON validity and era format assertions</li>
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
        assertTrue(Files.isDirectory(repoRoot.resolve("mod/src/fabric/java")), "Missing mod/src/fabric/java");
        assertTrue(Files.isDirectory(repoRoot.resolve("mod/src/fabric-121/java")), "Missing mod/src/fabric-121/java");
        assertTrue(Files.isDirectory(repoRoot.resolve("mod/src/fabric-26/java")), "Missing mod/src/fabric-26/java");
        assertTrue(Files.isDirectory(repoRoot.resolve("mod/src/fabric-261/java")), "Missing mod/src/fabric-261/java");
        assertTrue(Files.isDirectory(repoRoot.resolve("mod/src/fabric-263/java")), "Missing mod/src/fabric-263/java");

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
    void fabricCommonBootstrapIsFreeOfEraSpecificUiAndInputApis() throws Exception {
        Path repoRoot = locateRepoRoot();
        Path bootstrapSrc = repoRoot.resolve("mod/src/fabric/java/dev/chiffonupdater/mod/fabric/client/FabricClientBootstrap.java");
        assertTrue(Files.isRegularFile(bootstrapSrc), "Missing " + bootstrapSrc);
        String source = Files.readString(bootstrapSrc, StandardCharsets.UTF_8);
        for (String line : source.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
                continue;
            }
            assertFalse(trimmed.contains("GuiGraphics"), "Common FabricClientBootstrap must NOT reference GuiGraphics/GuiGraphicsExtractor directly: " + trimmed);
            assertFalse(trimmed.contains("MouseButtonEvent"), "Common FabricClientBootstrap must NOT reference MouseButtonEvent directly: " + trimmed);
            assertFalse(trimmed.contains(".mouseClicked("), "Common FabricClientBootstrap must delegate widget clicks via FabricUiEventBridge: " + trimmed);
        }
    }

    @Test
    void splitFabricMixinConfigsAndFabricModJsonObeyRouteAInvariants() throws Exception {
        Path repoRoot = locateRepoRoot();
        Path clientMixinsPath = repoRoot.resolve("mod/src/fabric/resources/chiffon_updater.client.mixins.json");
        Path mcefMixinsPath = repoRoot.resolve("mod/src/fabric/resources/chiffon_updater.mcef.mixins.json");
        Path fabricModJsonPath = repoRoot.resolve("mod/src/fabric/resources/fabric.mod.json");

        var clientMixins = StrictJsonParser.parseObject(Files.readAllBytes(clientMixinsPath));
        assertNull(clientMixins.get("plugin"), "Permanent client mixins.json must NOT be gated by a MixinConfigPlugin");
        assertNull(clientMixins.get("refmap"), "chiffon_updater.client.mixins.json must NOT hardcode a refmap key");
        assertEquals("client", ((JsonValue.JsonString) clientMixins.get("environment")).value(),
                "chiffon_updater.client.mixins.json must declare environment=client so dedicated servers never load it");
        assertTrue(clientMixins.get("mixins") == null
                        || ((JsonValue.JsonArray) clientMixins.get("mixins")).elements().isEmpty(),
                "chiffon_updater.client.mixins.json must NOT declare common 'mixins' entries");
        assertTrue(clientMixins.get("server") == null
                        || ((JsonValue.JsonArray) clientMixins.get("server")).elements().isEmpty(),
                "chiffon_updater.client.mixins.json must NOT declare 'server' mixin entries");
        assertEquals("dev.chiffonupdater.mod.fabric.mixin",
                ((JsonValue.JsonString) clientMixins.get("package")).value());
        JsonValue.JsonArray clientArr = (JsonValue.JsonArray) clientMixins.get("client");
        Set<String> permanentMixins = clientArr.elements().stream()
                .map(v -> ((JsonValue.JsonString) v).value())
                .collect(Collectors.toSet());
        assertTrue(permanentMixins.contains("PackRepositoryMixin"),
                "PackRepositoryMixin must be registered strictly in the 'client' array");
        Set<String> expectedPermanent = Set.of(
                "MinecraftScreenGateMixin",
                "TitleScreenInitMixin",
                "ScreenClickInterceptMixin",
                "ScreenRenderOverlayMixin",
                "ScreenAccessor",
                "PackRepositoryMixin"
        );
        assertEquals(expectedPermanent, permanentMixins, "chiffon_updater.client.mixins.json must list all 6 permanent client mixins");

        // Every permanent mixin class must exist cleanly for 1.21.1, 26.1.2, and 26.3 without duplicates
        Path commonMixinDir = repoRoot.resolve("mod/src/fabric/java/dev/chiffonupdater/mod/fabric/mixin");
        Path era121MixinDir = repoRoot.resolve("mod/src/fabric-121/java/dev/chiffonupdater/mod/fabric/mixin");
        Path era26MixinDir = repoRoot.resolve("mod/src/fabric-26/java/dev/chiffonupdater/mod/fabric/mixin");
        Path era261MixinDir = repoRoot.resolve("mod/src/fabric-261/java/dev/chiffonupdater/mod/fabric/mixin");
        Path era263MixinDir = repoRoot.resolve("mod/src/fabric-263/java/dev/chiffonupdater/mod/fabric/mixin");
        for (String mixinName : expectedPermanent) {
            int count121 = (Files.isRegularFile(commonMixinDir.resolve(mixinName + ".java")) ? 1 : 0)
                    + (Files.isRegularFile(era121MixinDir.resolve(mixinName + ".java")) ? 1 : 0);
            int count261 = (Files.isRegularFile(commonMixinDir.resolve(mixinName + ".java")) ? 1 : 0)
                    + (Files.isRegularFile(era26MixinDir.resolve(mixinName + ".java")) ? 1 : 0)
                    + (Files.isRegularFile(era261MixinDir.resolve(mixinName + ".java")) ? 1 : 0);
            int count263 = (Files.isRegularFile(commonMixinDir.resolve(mixinName + ".java")) ? 1 : 0)
                    + (Files.isRegularFile(era26MixinDir.resolve(mixinName + ".java")) ? 1 : 0)
                    + (Files.isRegularFile(era263MixinDir.resolve(mixinName + ".java")) ? 1 : 0);
            assertEquals(1, count121, "Mixin " + mixinName + " must exist in exactly one 1.21.1 source dir");
            assertEquals(1, count261, "Mixin " + mixinName + " must exist in exactly one 26.1.x source dir");
            assertEquals(1, count263, "Mixin " + mixinName + " must exist in exactly one 26.3.x source dir");
        }

        var mcefMixins = StrictJsonParser.parseObject(Files.readAllBytes(mcefMixinsPath));
        assertNull(mcefMixins.get("refmap"), "chiffon_updater.mcef.mixins.json must NOT hardcode a refmap key");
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

        // Verify processed target resources on the test classpath (JAVA_21 / JAVA_25 + pack.mcmeta format)
        String expectedJava = System.getProperty("chiffon.expected.java.version", "21");
        int expectedPackFormat = Integer.parseInt(System.getProperty("chiffon.expected.pack.format", "34"));

        var processedClientMixins = parseClasspathJson("/chiffon_updater.client.mixins.json");
        var processedMcefMixins = parseClasspathJson("/chiffon_updater.mcef.mixins.json");
        assertEquals("client", ((JsonValue.JsonString) processedClientMixins.get("environment")).value(),
                "Processed chiffon_updater.client.mixins.json must keep environment=client");
        assertTrue(processedClientMixins.get("mixins") == null
                        || ((JsonValue.JsonArray) processedClientMixins.get("mixins")).elements().isEmpty(),
                "Processed chiffon_updater.client.mixins.json must NOT declare common 'mixins' entries");
        assertTrue(processedClientMixins.get("server") == null
                        || ((JsonValue.JsonArray) processedClientMixins.get("server")).elements().isEmpty(),
                "Processed chiffon_updater.client.mixins.json must NOT declare 'server' mixin entries");
        assertTrue(((JsonValue.JsonArray) processedClientMixins.get("client")).elements().stream()
                        .map(v -> ((JsonValue.JsonString) v).value())
                        .collect(Collectors.toSet())
                        .contains("PackRepositoryMixin"),
                "Processed chiffon_updater.client.mixins.json must keep PackRepositoryMixin in 'client'");
        assertEquals("JAVA_" + expectedJava,
                ((JsonValue.JsonString) processedClientMixins.get("compatibilityLevel")).value());
        assertEquals("JAVA_" + expectedJava,
                ((JsonValue.JsonString) processedMcefMixins.get("compatibilityLevel")).value());
        assertNull(processedClientMixins.get("refmap"), "Processed client mixins.json must NOT contain refmap");
        assertNull(processedMcefMixins.get("refmap"), "Processed mcef mixins.json must NOT contain refmap");

        var processedFmj = parseClasspathJson("/fabric.mod.json");
        var processedDepends = (JsonValue.JsonObject) processedFmj.get("depends");
        assertEquals(">=" + expectedJava, ((JsonValue.JsonString) processedDepends.get("java")).value());
        for (String depId : processedDepends.members().keySet()) {
            assertFalse(depId.equals("fabric-api") || depId.equals("fabric") || depId.equals("modmenu")
                            || (depId.startsWith("fabric-") && !depId.equals("fabricloader")),
                    "Processed fabric.mod.json depends must NEVER declare Fabric API or ModMenu: " + depId);
        }

        var processedPackMeta = parseClasspathJson("/pack.mcmeta");
        var packSection = (JsonValue.JsonObject) processedPackMeta.get("pack");
        assertNotNull(packSection, "pack.mcmeta missing pack section");
        assertEquals(expectedPackFormat,
                ((JsonValue.JsonNumber) packSection.get("pack_format")).asIntExact(),
                "pack.mcmeta pack_format mismatch");
        if ("25".equals(expectedJava)) {
            assertTrue(packSection.get("min_format") instanceof JsonValue.JsonArray,
                    "26.x pack.mcmeta must include min_format array");
            assertTrue(packSection.get("max_format") instanceof JsonValue.JsonArray,
                    "26.x pack.mcmeta must include max_format array");
        } else {
            assertNull(packSection.get("min_format"), "1.21.1 pack.mcmeta must NOT contain 26.x min_format");
            assertNull(packSection.get("max_format"), "1.21.1 pack.mcmeta must NOT contain 26.x max_format");
        }
    }

    private static JsonValue.JsonObject parseClasspathJson(String resourcePath) throws Exception {
        try (InputStream in = FabricPlatformBoundaryTest.class.getResourceAsStream(resourcePath)) {
            assertNotNull(in, "Missing processed classpath resource: " + resourcePath);
            return StrictJsonParser.parseObject(in.readAllBytes());
        }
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
