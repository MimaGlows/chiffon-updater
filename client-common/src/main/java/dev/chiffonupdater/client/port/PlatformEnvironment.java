package dev.chiffonupdater.client.port;

import dev.chiffonupdater.core.env.RuntimeEnvironment;
import dev.chiffonupdater.core.mod.ModLoaderType;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.Objects;
import java.util.Optional;

/**
 * Loader-agnostic platform environment port providing instance paths, runtime metadata,
 * mod presence queries, and client lifecycle triggers.
 */
public interface PlatformEnvironment {
    Path gameDirectory();

    default Path configDirectory() {
        return gameDirectory().resolve("config");
    }

    default Path modsDirectory() {
        return gameDirectory().resolve("mods");
    }

    String minecraftVersion();

    ModLoaderType loaderType();

    String loaderVersion();

    default RuntimeEnvironment detectRuntimeEnvironment() {
        return new RuntimeEnvironment(
                minecraftVersion(),
                loaderType(),
                loaderVersion(),
                RuntimeEnvironment.detectCurrentJavaFeatureVersion()
        );
    }

    String modVersion();

    boolean isModLoaded(String modId);

    Optional<Path> locateSelfModJar();

    /**
     * Optional loader-provided fallback to open a resource embedded inside the outer mod container JAR
     * (e.g. {@code META-INF/chiffon/chiffon-helper.jar} when {@code client-common} is nested under
     * {@code META-INF/jars/} and direct classpath resource lookup returns {@code null}).
     */
    default Optional<InputStream> openEmbeddedModResource(String resourcePath) throws IOException {
        return Optional.empty();
    }

    String currentLocale();

    default Path javaExecutablePath() {
        String javaHome = System.getProperty("java.home");
        if (javaHome == null || javaHome.isBlank()) {
            return Path.of("java");
        }
        boolean windows = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win");
        return Path.of(javaHome, "bin", windows ? "java.exe" : "java");
    }

    void requestClientShutdown();

    void requestResourcePackReload();

    /**
     * Pure-Java headless environment suitable for unit tests without a running Minecraft instance.
     */
    static PlatformEnvironment forHeadlessTest(Path instanceRoot, String modVersion) {
        Path normalized = Objects.requireNonNull(instanceRoot, "instanceRoot").toAbsolutePath().normalize();
        String ver = (modVersion == null || modVersion.isBlank()) ? "dev" : modVersion.trim();
        return new PlatformEnvironment() {
            @Override
            public Path gameDirectory() {
                return normalized;
            }

            @Override
            public String minecraftVersion() {
                return "";
            }

            @Override
            public ModLoaderType loaderType() {
                return ModLoaderType.NEOFORGE;
            }

            @Override
            public String loaderVersion() {
                return "";
            }

            @Override
            public String modVersion() {
                return ver;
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
    }
}
