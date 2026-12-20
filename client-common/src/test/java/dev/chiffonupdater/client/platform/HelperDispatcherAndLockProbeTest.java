package dev.chiffonupdater.client.platform;

import dev.chiffonupdater.client.port.PlatformEnvironment;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.tx.TransactionStager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * v0.3.5 release-freeze regression tests for PlatformEnvironment outer-resource fallback,
 * immutable digest-named helper JAR extraction, and structured helper lock probing.
 */
class HelperDispatcherAndLockProbeTest {

    @Test
    void helperDispatcherUsesPlatformEnvironmentOuterResourceFallbackAndImmutableDigestFilename(@TempDir Path root) throws Exception {
        byte[] fakeHelperJarBytes = "PK\003\004fake-embedded-helper-jar-payload".getBytes(StandardCharsets.UTF_8);
        String expectedSha = HashUtil.sha256Hex(fakeHelperJarBytes);
        AtomicInteger fallbackCalls = new AtomicInteger(0);

        PlatformEnvironment customEnv = new PlatformEnvironment() {
            @Override
            public Path gameDirectory() {
                return root;
            }

            @Override
            public String minecraftVersion() {
                return "1.21.1";
            }

            @Override
            public ModLoaderType loaderType() {
                return ModLoaderType.FABRIC;
            }

            @Override
            public String loaderVersion() {
                return "0.16.10";
            }

            @Override
            public String modVersion() {
                return "0.3.5-rc.1";
            }

            @Override
            public boolean isModLoaded(String modId) {
                return false;
            }

            @Override
            public Optional<Path> locateSelfModJar() {
                return Optional.empty();
            }

            @Override
            public Optional<InputStream> openEmbeddedModResource(String resourcePath) throws IOException {
                if (HelperDispatcher.EMBEDDED_HELPER_RESOURCE.equals(resourcePath)) {
                    fallbackCalls.incrementAndGet();
                    return Optional.of(new ByteArrayInputStream(fakeHelperJarBytes));
                }
                return Optional.empty();
            }

            @Override
            public String currentLocale() {
                return "en_us";
            }

            @Override
            public void requestClientShutdown() {
            }

            @Override
            public void requestResourcePackReload() {
            }
        };

        Path stagingRoot = root.resolve(TransactionStager.STAGING_ROOT_DIR);
        Path extracted = HelperDispatcher.extractHelperJar(stagingRoot, customEnv);

        assertTrue(Files.isRegularFile(extracted));
        String fileName = extracted.getFileName().toString();
        assertTrue(fileName.startsWith("chiffon-helper-") && fileName.endsWith(".jar"),
                "Extracted helper JAR must use immutable digest-based filename, got: " + fileName);
        if (HelperDispatcher.class.getResourceAsStream(HelperDispatcher.EMBEDDED_HELPER_RESOURCE) == null) {
            assertEquals(1, fallbackCalls.get(), "Must fall back to PlatformEnvironment.openEmbeddedModResource");
            assertEquals("chiffon-helper-" + expectedSha.substring(0, 16) + ".jar", fileName);
            assertEquals(expectedSha, HashUtil.sha256Hex(extracted));
        }
    }

    @Test
    void probeHelperLockDistinguishesFreeHeldAndUncertainWithoutDeletingLockFile(@TempDir Path root) throws Exception {
        // 1. Absent lockfile -> FREE
        assertEquals(UpdateSessionController.HelperLockProbeStatus.FREE,
                UpdateSessionController.probeHelperLock(root));

        Path stagingRoot = root.resolve(TransactionStager.STAGING_ROOT_DIR);
        Files.createDirectories(stagingRoot);
        Path lockFile = stagingRoot.resolve(UpdateSessionController.HELPER_LOCK_FILENAME);

        // 2. Active FileLock -> HELD (and lockfile remains untouched)
        try (FileChannel ch = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             FileLock lock = ch.tryLock()) {
            assertTrue(lock != null);
            assertEquals(UpdateSessionController.HelperLockProbeStatus.HELD,
                    UpdateSessionController.probeHelperLock(root));
        }
        assertTrue(Files.isRegularFile(lockFile), "Probe must NEVER delete update.lock");
        assertEquals(UpdateSessionController.HelperLockProbeStatus.FREE,
                UpdateSessionController.probeHelperLock(root));

        // 3. Unexpected directory at lock path -> UNCERTAIN (and never deleted)
        Files.delete(lockFile);
        Files.createDirectory(lockFile);
        assertEquals(UpdateSessionController.HelperLockProbeStatus.UNCERTAIN,
                UpdateSessionController.probeHelperLock(root));
        assertTrue(Files.isDirectory(lockFile), "Probe must NEVER delete lock path on UNCERTAIN");
    }
}
