package dev.chiffonupdater.client;

import dev.chiffonupdater.client.port.TranslationProvider;
import dev.chiffonupdater.client.runtime.McefMixinGuardPolicy;
import dev.chiffonupdater.client.ui.OptionalContentCoordinator;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Architectural boundary &amp; unified i18n integrity gate for {@code :client-common}:
 * <ul>
 *   <li>Hard-asserts ZERO references to Minecraft, NeoForge, Fabric, SLF4J, Guava/Gson, :server, or :cli in {@code client-common/src/main/java}</li>
 *   <li>Verifies 100% key symmetry between unified {@code zh_cn.json} and {@code en_us.json}</li>
 *   <li>Verifies ZERO missing keys and ZERO orphan dead keys across {@code :client-common} + {@code :neoforge}</li>
 * </ul>
 */
class ClientCommonArchitectureBoundaryTest {

    private static final List<String> FORBIDDEN_PREFIXES = List.of(
            "net.minecraft.",
            "com.mojang.",
            "net.neoforged.",
            "net.fabricmc.",
            "org.slf4j.",
            "com.google.",
            "dev.chiffonupdater.server.",
            "dev.chiffonupdater.cli.",
            "dev.chiffonupdater.neoforge.",
            "dev.chiffonupdater.fabric.",
            "dev.chiffonupdater.mod."
    );

    @Test
    void clientCommonContainsZeroForbiddenPlatformOrBackendReferences() throws Exception {
        Path javaSrcRoot = Path.of("src/main/java").toAbsolutePath().normalize();
        assertTrue(Files.isDirectory(javaSrcRoot), "Expected client-common src/main/java at " + javaSrcRoot);

        List<String> violations = new ArrayList<>();
        try (var stream = Files.walk(javaSrcRoot)) {
            for (Path p : stream.filter(Files::isRegularFile).filter(f -> f.toString().endsWith(".java")).toList()) {
                String src = Files.readString(p, StandardCharsets.UTF_8);
                int lineNo = 0;
                for (String line : src.split("\\R")) {
                    lineNo++;
                    String trimmed = line.trim();
                    if (trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
                        continue;
                    }
                    for (String forbidden : FORBIDDEN_PREFIXES) {
                        if (trimmed.contains(forbidden)) {
                            violations.add(javaSrcRoot.relativize(p) + ":" + lineNo + " -> " + forbidden + " (" + trimmed + ")");
                        }
                    }
                }
            }
        }

        assertTrue(violations.isEmpty(),
                "Forbidden platform/SLF4J/backend references found in :client-common:\n" + String.join("\n", violations));
    }

    @Test
    void unifiedLangFilesAreSymmetricNonEmptyAndHaveZeroDeadKeysAcrossClientModules() throws Exception {
        byte[] zhBytes;
        byte[] enBytes;
        try (InputStream zhIn = ClientCommonArchitectureBoundaryTest.class.getResourceAsStream("/assets/chiffon_updater/lang/zh_cn.json");
             InputStream enIn = ClientCommonArchitectureBoundaryTest.class.getResourceAsStream("/assets/chiffon_updater/lang/en_us.json")) {
            assertNotNull(zhIn, "Missing unified zh_cn.json in :client-common resources");
            assertNotNull(enIn, "Missing unified en_us.json in :client-common resources");
            zhBytes = zhIn.readAllBytes();
            enBytes = enIn.readAllBytes();
        }

        var zh = StrictJsonParser.parseObject(zhBytes);
        var en = StrictJsonParser.parseObject(enBytes);
        Set<String> zhKeys = zh.members().keySet();
        Set<String> enKeys = en.members().keySet();
        assertFalse(zhKeys.isEmpty(), "zh_cn.json must not be empty");
        assertEquals(zhKeys, enKeys, "zh_cn.json and en_us.json keys must match 100%");

        // P3-2: Dead key chiffon_updater.button.apply_sync must remain removed
        assertFalse(zhKeys.contains("chiffon_updater.button.apply_sync"), "Unused dead key apply_sync must be removed");

        // P2-5: Display name in optional_groups.gate.subtitle must match brand name ("Chiffon Updater")
        String zhGateSub = ((JsonValue.JsonString) zh.get("chiffon_updater.optional_groups.gate.subtitle")).value();
        String enGateSub = ((JsonValue.JsonString) en.get("chiffon_updater.optional_groups.gate.subtitle")).value();
        assertTrue(zhGateSub.contains("Chiffon Updater") && !zhGateSub.contains("chiffon_updater"), zhGateSub);
        assertTrue(enGateSub.contains("Chiffon Updater") && !enGateSub.contains("chiffon_updater"), enGateSub);

        // Scan :client-common and all Stonecutter :mod shared + era-layered neoforge/fabric sources
        List<Path> scanRoots = List.of(
                Path.of("src/main/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/main/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/neoforge/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/neoforge-121/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/neoforge-26/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/fabric/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/fabric-121/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/fabric-26/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/fabric-261/java").toAbsolutePath().normalize(),
                Path.of("../mod/src/fabric-263/java").toAbsolutePath().normalize()
        );
        for (Path root : scanRoots) {
            assertTrue(Files.isDirectory(root), "Expected source root directory at " + root);
        }

        Pattern keyPattern = Pattern.compile("chiffon_updater\\.[a-z0-9_.]+");
        Set<String> referencedInCode = new HashSet<>();
        for (Path root : scanRoots) {
            try (var stream = Files.walk(root)) {
                for (Path p : stream.filter(Files::isRegularFile).filter(f -> f.toString().endsWith(".java")).toList()) {
                    String src = Files.readString(p, StandardCharsets.UTF_8);
                    Matcher m = keyPattern.matcher(src);
                    while (m.find()) {
                        referencedInCode.add(m.group());
                    }
                }
            }
        }

        Set<String> missingInLang = new HashSet<>(referencedInCode);
        missingInLang.removeAll(zhKeys);
        assertTrue(missingInLang.isEmpty(), "Keys referenced in client code but missing in lang JSON: " + missingInLang);

        Set<String> unusedDeadKeys = new HashSet<>(zhKeys);
        unusedDeadKeys.removeAll(referencedInCode);
        assertTrue(unusedDeadKeys.isEmpty(), "Orphan dead keys in lang JSON not referenced anywhere in code: " + unusedDeadKeys);
    }

    @Test
    void optionalContentCoordinatorMixinPolicyAndTranslationProviderWorkPureJava() {
        assertFalse(OptionalContentCoordinator.canTriggerInGameSync(true, true));
        assertTrue(OptionalContentCoordinator.canTriggerInGameSync(false, true));
        assertFalse(OptionalContentCoordinator.hasSelectionChanges(Map.of("a", true), Map.of("a", true)));
        assertTrue(OptionalContentCoordinator.hasSelectionChanges(Map.of("a", true), Map.of("a", false)));

        assertEquals(List.of("WebRuntimeInitGuardMixin", "WebNativeStartupGuardMixin"),
                McefMixinGuardPolicy.resolveDynamicMixins(true, true, true));
        assertTrue(McefMixinGuardPolicy.resolveDynamicMixins(false, true, true).isEmpty());
        assertTrue(McefMixinGuardPolicy.resolveDynamicMixins(true, false, true).isEmpty());

        TranslationProvider tp = TranslationProvider.inMemory(Map.of("greeting", "Hello %s"));
        assertTrue(tp.hasKey("greeting"));
        assertFalse(tp.hasKey("missing"));
        assertEquals("Hello Chiffon", tp.translate("greeting", "Chiffon"));
    }
}
