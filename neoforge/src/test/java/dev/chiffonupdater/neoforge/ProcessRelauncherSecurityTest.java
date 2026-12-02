package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.neoforge.client.platform.ProcessRelauncher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProcessRelauncherSecurityTest {

    @Test
    void f06_detectsSensitiveMinecraftSessionFlagsAndRefusesDiskWrite(@TempDir Path tempDir) throws Exception {
        List<String> officialMcCmd = List.of(
                "C:\\Program Files\\Java\\bin\\javaw.exe",
                "-Xmx4G",
                "cpw.mods.bootstraplauncher.BootstrapLauncher",
                "--username", "Steve",
                "--accessToken", "eyJhbGciOiJSUzI1NiJ9.secret",
                "--uuid", "0123456789abcdef0123456789abcdef",
                "--xuid", "2535400000000000"
        );
        assertTrue(ProcessRelauncher.containsSensitiveArguments(officialMcCmd));
        assertTrue(ProcessRelauncher.containsSensitiveArguments(List.of("java", "-Dminecraft.api.accessToken=abc", "Main")));
        assertTrue(ProcessRelauncher.containsSensitiveArguments(List.of("java", "--clientId=xyz", "Main")));
        assertTrue(ProcessRelauncher.containsSensitiveArguments(List.of("java", "--session", "tok", "Main")));

        assertThrows(IOException.class, () ->
                ProcessRelauncher.writeRelaunchCommandFile(tempDir, tempDir, officialMcCmd));
        assertFalse(Files.exists(tempDir.resolve("relaunch-command.json")),
                "relaunch-command.json must NEVER be created when command contains session credentials");

        List<String> cleanCmd = List.of("java", "-Xmx2G", "-jar", "launcher.jar");
        assertFalse(ProcessRelauncher.containsSensitiveArguments(cleanCmd));
        Path written = ProcessRelauncher.writeRelaunchCommandFile(tempDir, tempDir, cleanCmd);
        assertTrue(Files.isRegularFile(written));
    }
}
