package dev.chiffonupdater.core.security;

import dev.chiffonupdater.core.crypto.HashUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PathSafetyPolicyTest {

    private final PathSafetyPolicy policy = new PathSafetyPolicy();

    @Test
    void allowsNormalUnicodePathsAndNormalizesNfdToNfc(@TempDir Path instanceRoot) {
        Path resolved = policy.resolveManagedFile(instanceRoot, "mods/中文模组 (1.21.1).jar");
        assertTrue(resolved.startsWith(instanceRoot.toAbsolutePath().normalize()));

        Path bg = policy.resolveManagedFile(instanceRoot, "config/chiffon-updater/background.png");
        assertTrue(bg.endsWith(Path.of("config", "chiffon-updater", "background.png")));

        // macOS NFD decomposed "café" (e + combining acute) normalizes cleanly to NFC
        String nfdPath = Normalizer.normalize("mods/café-mod.jar", Normalizer.Form.NFD);
        String nfcPath = Normalizer.normalize("mods/café-mod.jar", Normalizer.Form.NFC);
        assertEquals(nfcPath, policy.validateManifestRelativePath(nfdPath));
    }

    @Test
    void a23_blocksTraversalAbsolutePathsAndExecutableExtensions(@TempDir Path instanceRoot) {
        SecurityPolicyException traversalExe = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "../../evil.exe")
        );
        assertEquals(SecurityErrorCode.PATH_TRAVERSAL, traversalExe.getErrorCode());

        SecurityPolicyException winTraversal = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "..\\..\\evil.exe")
        );
        assertEquals(SecurityErrorCode.PATH_TRAVERSAL, winTraversal.getErrorCode());

        SecurityPolicyException midTraversal = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "mods/../../evil.jar")
        );
        assertEquals(SecurityErrorCode.PATH_TRAVERSAL, midTraversal.getErrorCode());

        SecurityPolicyException unixAbs = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "/etc/passwd")
        );
        assertEquals(SecurityErrorCode.ABSOLUTE_PATH, unixAbs.getErrorCode());

        SecurityPolicyException winDriveAbs = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "C:/Windows/System32/evil.dll")
        );
        assertEquals(SecurityErrorCode.ABSOLUTE_PATH, winDriveAbs.getErrorCode());

        SecurityPolicyException exeInMods = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "mods/evil.exe")
        );
        assertEquals(SecurityErrorCode.EXECUTABLE_NOT_ALLOWED, exeInMods.getErrorCode());

        SecurityPolicyException ps1InConfig = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "config/hook.ps1")
        );
        assertEquals(SecurityErrorCode.EXECUTABLE_NOT_ALLOWED, ps1InConfig.getErrorCode());

        SecurityPolicyException shInMods = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "mods/install.sh")
        );
        assertEquals(SecurityErrorCode.EXECUTABLE_NOT_ALLOWED, shInMods.getErrorCode());
    }

    @Test
    void blocksWindowsReservedNamesIllegalCharsLengthLimitsAndDisallowedDirs(@TempDir Path instanceRoot) {
        SecurityPolicyException con = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "mods/CON.jar")
        );
        assertEquals(SecurityErrorCode.WINDOWS_RESERVED_NAME, con.getErrorCode());

        SecurityPolicyException nul = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "config/nul")
        );
        assertEquals(SecurityErrorCode.WINDOWS_RESERVED_NAME, nul.getErrorCode());

        SecurityPolicyException lpt = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "mods/LPT1.txt")
        );
        assertEquals(SecurityErrorCode.WINDOWS_RESERVED_NAME, lpt.getErrorCode());

        SecurityPolicyException illegalColon = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "mods/bad:name.jar")
        );
        assertEquals(SecurityErrorCode.ILLEGAL_PATH_CHAR, illegalColon.getErrorCode());

        SecurityPolicyException trailingDot = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "mods/evil.exe.")
        );
        assertEquals(SecurityErrorCode.ILLEGAL_PATH_CHAR, trailingDot.getErrorCode());

        String tooLong = "mods/" + "a".repeat(160) + ".jar";
        SecurityPolicyException lengthEx = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, tooLong)
        );
        assertEquals(SecurityErrorCode.PATH_TOO_LONG, lengthEx.getErrorCode());

        SecurityPolicyException disallowedDir = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "saves/world/level.dat")
        );
        assertEquals(SecurityErrorCode.DISALLOWED_DIRECTORY, disallowedDir.getErrorCode());
    }

    @Test
    void allowsFfmpegExecutableOnlyWhenSignedPathAndSha256Match(@TempDir Path instanceRoot) {
        String expectedSha = HashUtil.sha256Hex("fake-ffmpeg-binary".getBytes(StandardCharsets.UTF_8));
        String wrongSha = HashUtil.sha256Hex("tampered-binary".getBytes(StandardCharsets.UTF_8));
        FfmpegBinaryAllowance allowance = new FfmpegBinaryAllowance("ffmpeg/bin/ffmpeg.exe", expectedSha);

        Path ok = policy.resolveFfmpegBinary(instanceRoot, "ffmpeg/bin/ffmpeg.exe", allowance, expectedSha);
        assertTrue(ok.endsWith(Path.of("ffmpeg", "bin", "ffmpeg.exe")));

        SecurityPolicyException wrongHash = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveFfmpegBinary(instanceRoot, "ffmpeg/bin/ffmpeg.exe", allowance, wrongSha)
        );
        assertEquals(SecurityErrorCode.EXECUTABLE_NOT_ALLOWED, wrongHash.getErrorCode());

        SecurityPolicyException noAllowance = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveFfmpegBinary(instanceRoot, "ffmpeg/bin/ffmpeg.exe", null, expectedSha)
        );
        assertEquals(SecurityErrorCode.EXECUTABLE_NOT_ALLOWED, noAllowance.getErrorCode());
    }

    @Test
    void blocksSymbolicLinkDetectedAlongIntermediateComponent(@TempDir Path tempDir) throws IOException {
        Path instanceRoot = Files.createDirectories(tempDir.resolve("instance"));
        Path fakeSymlinkDir = instanceRoot.toAbsolutePath().normalize().resolve("mods");

        PathSafetyPolicy customPolicy = new PathSafetyPolicy(
                PathSafetyPolicy.DEFAULT_ALLOWED_DIRECTORIES,
                PathSafetyPolicy.DEFAULT_MAX_RELATIVE_LENGTH,
                PathSafetyPolicy.DEFAULT_MAX_TOTAL_LENGTH,
                path -> path.toAbsolutePath().normalize().equals(fakeSymlinkDir)
        );

        SecurityPolicyException ex = assertThrows(SecurityPolicyException.class, () ->
                customPolicy.resolveManagedFile(instanceRoot, "mods/escaped.jar")
        );
        assertEquals(SecurityErrorCode.SYMLINK_DETECTED, ex.getErrorCode());
    }

    @Test
    void blocksRealOsLinkOrJunctionEscapingInstanceRoot(@TempDir Path tempDir) throws IOException, InterruptedException {
        Path instanceRoot = Files.createDirectories(tempDir.resolve("instance"));
        Path outsideDir = Files.createDirectories(tempDir.resolve("outside"));
        Path modsLink = instanceRoot.resolve("mods");

        boolean linkCreated = false;
        try {
            Files.createSymbolicLink(modsLink, outsideDir);
            linkCreated = true;
        } catch (UnsupportedOperationException | IOException | SecurityException ignored) {
            if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
                Process p = new ProcessBuilder(
                        "cmd.exe", "/c", "mklink", "/J",
                        modsLink.toAbsolutePath().toString(),
                        outsideDir.toAbsolutePath().toString()
                ).redirectErrorStream(true).start();
                linkCreated = p.waitFor() == 0 && Files.exists(modsLink);
            }
        }

        assertTrue(linkCreated, "Expected to create either a symbolic link or Windows NTFS junction for escape test");

        SecurityPolicyException ex = assertThrows(SecurityPolicyException.class, () ->
                policy.resolveManagedFile(instanceRoot, "mods/escaped.jar")
        );
        assertEquals(SecurityErrorCode.SYMLINK_DETECTED, ex.getErrorCode());
    }

    @Test
    void p0_5_blocksProtectedClientFilesCaseInsensitivelyWhileAllowingBundledConfig(@TempDir Path instanceRoot) {
        for (String protectedPath : java.util.List.of(
                "config/chiffon-updater-user.json",
                "CONFIG/Chiffon-Updater-User.JSON",
                "config/CHIFFON-UPDATER-USER.json",
                "config/chiffon-updater-server.json",
                "options.txt",
                "OPTIONS.TXT",
                "servers.dat",
                ".chiffon-state.json",
                ".chiffon-journal.json"
        )) {
            SecurityPolicyException ex = assertThrows(
                    SecurityPolicyException.class,
                    () -> policy.resolveManagedFile(instanceRoot, protectedPath),
                    "Expected PROTECTED_PATH rejection for " + protectedPath
            );
            assertEquals(SecurityErrorCode.PROTECTED_PATH, ex.getErrorCode(), "Path: " + protectedPath);
            assertTrue(policy.isProtectedPath(protectedPath));
        }

        // Bundled config/chiffon-updater.json and DefaultOptions template MUST remain allowed
        Path bundledCfg = policy.resolveManagedFile(instanceRoot, "config/chiffon-updater.json");
        assertTrue(bundledCfg.endsWith(Path.of("config", "chiffon-updater.json")));
        Path defaultOpts = policy.resolveManagedFile(instanceRoot, "config/defaultoptions/options.txt");
        assertTrue(defaultOpts.endsWith(Path.of("config", "defaultoptions", "options.txt")));
    }

    @Test
    void p1_8_allowsDeepChineseDirectoryPastOld220CapWithinWindows248AndPosix1024(@TempDir Path tempDir) {
        assertEquals(248, PathSafetyPolicy.defaultMaxTotalLength(true));
        assertEquals(1024, PathSafetyPolicy.defaultMaxTotalLength(false));

        // Construct an instance root whose combined resolved path length is 235 chars (> 220 old cap, <= 248 Windows cap)
        PathSafetyPolicy windowsPolicy = new PathSafetyPolicy(
                PathSafetyPolicy.DEFAULT_ALLOWED_DIRECTORIES,
                PathSafetyPolicy.DEFAULT_MAX_RELATIVE_LENGTH,
                PathSafetyPolicy.WINDOWS_MAX_TOTAL_LENGTH
        );
        PathSafetyPolicy posixPolicy = new PathSafetyPolicy(
                PathSafetyPolicy.DEFAULT_ALLOWED_DIRECTORIES,
                PathSafetyPolicy.DEFAULT_MAX_RELATIVE_LENGTH,
                PathSafetyPolicy.POSIX_MAX_TOTAL_LENGTH
        );

        String relPath = "mods/中文深层目录示例/示例模组-1.21.1-neoforge.jar";
        Path base = tempDir.toAbsolutePath().normalize().resolve("OneDrive-我的文档").resolve("PCL2启动器").resolve("整合包版本");
        int basePlusRel = base.toString().length() + 1 + relPath.length();
        int padNeeded = Math.max(0, 232 - basePlusRel);
        Path deepChineseRoot = padNeeded > 0 ? base.resolve("深层路径" + "甲".repeat(Math.max(0, padNeeded - 5))) : base;
        int actualTotal = deepChineseRoot.resolve(relPath).normalize().toString().length();
        assertTrue(actualTotal > 220 && actualTotal <= 248, "Expected length in (220, 248], got " + actualTotal);

        // Must succeed on both Windows (248) and POSIX (1024) policies without false-positive PATH_TOO_LONG
        Path resolvedWin = windowsPolicy.resolveManagedFile(deepChineseRoot, relPath);
        assertTrue(resolvedWin.startsWith(deepChineseRoot));
        Path resolvedPosix = posixPolicy.resolveManagedFile(deepChineseRoot, relPath);
        assertTrue(resolvedPosix.startsWith(deepChineseRoot));

        // Path exceeding 248 chars is blocked on Windows policy but allowed on POSIX 1024 policy
        Path veryDeepRoot = deepChineseRoot.resolve("超长目录".repeat(12));
        SecurityPolicyException winTooLong = assertThrows(SecurityPolicyException.class, () ->
                windowsPolicy.resolveManagedFile(veryDeepRoot, relPath)
        );
        assertEquals(SecurityErrorCode.PATH_TOO_LONG, winTooLong.getErrorCode());
        Path okOnPosix = posixPolicy.resolveManagedFile(veryDeepRoot, relPath);
        assertTrue(okOnPosix.startsWith(veryDeepRoot));
    }
}
