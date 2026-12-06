package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.mcef.McefPropertiesEditor;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.neoforge.client.runtime.McefStartupPreflight;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link McefStartupPreflight} covering:
 * <ul>
 *   <li>Zero-op fast return when MCEF is not installed</li>
 *   <li>Healthy Windows native libraries + {@code .sha256} marker left completely untouched</li>
 *   <li>Self-healing deletion of corrupted platform dir + {@code .sha256} marker and resetting
 *       {@code skip-download=false} when {@code d3dcompiler_47.dll} is missing or 0 bytes</li>
 *   <li>Safe refusal without out-of-bounds deletion when a symlink/junction directory is encountered</li>
 * </ul>
 */
class McefStartupPreflightTest {

    @Test
    void doesNothingWhenMcefModIsNotInstalled(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Path mcefDir = instanceRoot.resolve("mods/mcef-libraries/windows_amd64");
        Files.createDirectories(mcefDir);
        Path marker = instanceRoot.resolve("mods/mcef-libraries/windows_amd64.tar.gz.sha256");
        Files.writeString(marker, "SHA256-MARKER", StandardCharsets.UTF_8);

        // Intentionally missing d3dcompiler_47.dll, but mcef is NOT installed -> must NOT touch disk
        McefStartupPreflight.PreflightReport report = McefStartupPreflight.run(
                instanceRoot,
                () -> false,
                () -> RuntimePlatform.WIN32_X64,
                new PathSafetyPolicy()
        );
        assertEquals(McefStartupPreflight.Outcome.MCEF_NOT_INSTALLED, report.outcome());
        assertTrue(Files.exists(mcefDir));
        assertTrue(Files.exists(marker));
    }

    @Test
    void preservesHealthyWindowsNativeLibrariesAndChecksumMarker(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Path mcefDir = instanceRoot.resolve("mods/mcef-libraries/windows_amd64");
        Files.createDirectories(mcefDir);
        for (String coreDll : new String[]{"d3dcompiler_47.dll", "libcef.dll", "chrome_elf.dll", "jcef.dll"}) {
            Files.writeString(mcefDir.resolve(coreDll), "VALID-NATIVE-BINARY-" + coreDll, StandardCharsets.UTF_8);
        }
        Path marker = instanceRoot.resolve("mods/mcef-libraries/windows_amd64.tar.gz.sha256");
        Files.writeString(marker, "VALID-CHECKSUM", StandardCharsets.UTF_8);

        Path propsFile = instanceRoot.resolve("config/mcef/mcef.properties");
        Files.createDirectories(propsFile.getParent());
        Files.writeString(propsFile, "skip-download=true\nuse-cache=true\n", StandardCharsets.UTF_8);

        McefStartupPreflight.PreflightReport report = McefStartupPreflight.run(
                instanceRoot,
                () -> true,
                () -> RuntimePlatform.WIN32_X64,
                new PathSafetyPolicy()
        );
        assertEquals(McefStartupPreflight.Outcome.HEALTHY, report.outcome());
        assertTrue(Files.exists(mcefDir.resolve("d3dcompiler_47.dll")));
        assertTrue(Files.exists(marker));
        assertTrue(McefPropertiesEditor.readIfExists(propsFile).orElseThrow().isSkipDownloadTrue());
    }

    @Test
    void healsWhenD3dcompilerIsMissingOrZeroBytesAndResetsSkipDownload(@TempDir Path tempDir) throws Exception {
        // Case 1: d3dcompiler_47.dll is missing (antivirus quarantined) while .sha256 marker still exists
        Path instance1 = tempDir.resolve("instance-missing");
        Path mcefDir1 = instance1.resolve("mods/mcef-libraries/windows_amd64");
        Files.createDirectories(mcefDir1);
        Files.writeString(mcefDir1.resolve("libcef.dll"), "LIBCEF", StandardCharsets.UTF_8);
        Files.writeString(mcefDir1.resolve("chrome_elf.dll"), "ELF", StandardCharsets.UTF_8);
        Files.writeString(mcefDir1.resolve("jcef.dll"), "JCEF", StandardCharsets.UTF_8);
        Path marker1 = instance1.resolve("mods/mcef-libraries/windows_amd64.tar.gz.sha256");
        Files.writeString(marker1, "STALE-MARKER", StandardCharsets.UTF_8);

        Path props1 = instance1.resolve("config/mcef/mcef.properties");
        Files.createDirectories(props1.getParent());
        Files.writeString(
                props1,
                "download-mirror=https\\://cdn.example.com/mcef\nskip-download=true\nuse-cache=false\nuser-agent=MyAgent\n",
                StandardCharsets.UTF_8
        );

        McefStartupPreflight.PreflightReport report1 = McefStartupPreflight.run(
                instance1,
                () -> true,
                () -> RuntimePlatform.WIN32_X64,
                new PathSafetyPolicy()
        );
        assertEquals(McefStartupPreflight.Outcome.HEALED_CORRUPT_CACHE, report1.outcome());
        assertTrue(report1.missingOrEmptyFiles().contains("d3dcompiler_47.dll"));
        assertTrue(report1.propertiesReset());
        assertFalse(Files.exists(mcefDir1));
        assertFalse(Files.exists(marker1));

        var updatedProps = McefPropertiesEditor.readIfExists(props1).orElseThrow();
        assertFalse(updatedProps.isSkipDownloadTrue());
        assertEquals("https://cdn.example.com/mcef", updatedProps.downloadMirror());
        assertEquals("false", updatedProps.entries().get("use-cache"));
        assertEquals("MyAgent", updatedProps.entries().get("user-agent"));

        // Case 2: d3dcompiler_47.dll exists but is truncated to 0 bytes
        Path instance2 = tempDir.resolve("instance-zero");
        Path mcefDir2 = instance2.resolve("mods/mcef-libraries/windows_amd64");
        Files.createDirectories(mcefDir2);
        Files.write(mcefDir2.resolve("d3dcompiler_47.dll"), new byte[0]);
        Files.writeString(mcefDir2.resolve("libcef.dll"), "LIBCEF", StandardCharsets.UTF_8);
        Files.writeString(mcefDir2.resolve("chrome_elf.dll"), "ELF", StandardCharsets.UTF_8);
        Files.writeString(mcefDir2.resolve("jcef.dll"), "JCEF", StandardCharsets.UTF_8);
        Path marker2 = instance2.resolve("mods/mcef-libraries/windows_amd64.tar.gz.sha256");
        Files.writeString(marker2, "STALE-MARKER", StandardCharsets.UTF_8);

        McefStartupPreflight.PreflightReport report2 = McefStartupPreflight.run(
                instance2,
                () -> true,
                () -> RuntimePlatform.WIN32_X64,
                new PathSafetyPolicy()
        );
        assertEquals(McefStartupPreflight.Outcome.HEALED_CORRUPT_CACHE, report2.outcome());
        assertTrue(report2.missingOrEmptyFiles().contains("d3dcompiler_47.dll"));
        assertFalse(Files.exists(mcefDir2));
        assertFalse(Files.exists(marker2));
    }

    @Test
    void refusesToDeleteThroughSymlinkOrWindowsJunctionDirectory(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = Files.createDirectories(tempDir.resolve("instance"));
        Path outsideVictimDir = Files.createDirectories(tempDir.resolve("outside-victim"));
        Path victimFile = outsideVictimDir.resolve("important-user-data.txt");
        Files.writeString(victimFile, "MUST-NEVER-BE-DELETED", StandardCharsets.UTF_8);

        Path mcefRoot = Files.createDirectories(instanceRoot.resolve("mods/mcef-libraries"));
        Path symlinkPlatformDir = mcefRoot.resolve("windows_amd64");
        Files.writeString(mcefRoot.resolve("windows_amd64.tar.gz.sha256"), "MARKER", StandardCharsets.UTF_8);

        boolean linkCreated = false;
        try {
            Files.createSymbolicLink(symlinkPlatformDir, outsideVictimDir);
            linkCreated = true;
        } catch (UnsupportedOperationException | IOException | SecurityException ignored) {
            if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
                Process p = new ProcessBuilder(
                        "cmd.exe", "/c", "mklink", "/J",
                        symlinkPlatformDir.toAbsolutePath().toString(),
                        outsideVictimDir.toAbsolutePath().toString()
                ).redirectErrorStream(true).start();
                linkCreated = p.waitFor() == 0 && Files.exists(symlinkPlatformDir);
            }
        }
        assertTrue(linkCreated, "Expected to create either a symbolic link or Windows NTFS junction");

        McefStartupPreflight.PreflightReport report = McefStartupPreflight.run(
                instanceRoot,
                () -> true,
                () -> RuntimePlatform.WIN32_X64,
                new PathSafetyPolicy()
        );
        assertEquals(McefStartupPreflight.Outcome.ABORTED_SYMLINK_DETECTED, report.outcome());
        assertTrue(Files.exists(victimFile), "Preflight must NEVER delete files outside instance root via symlink/junction");
    }
}
