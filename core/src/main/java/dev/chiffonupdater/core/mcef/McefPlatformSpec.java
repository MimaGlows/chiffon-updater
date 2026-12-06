package dev.chiffonupdater.core.mcef;

import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;

import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Single source of truth for MCEF 2.1.6 platform directory conventions, {@code mcef.properties}
 * standard key names, and default startup core native library checks.
 */
public final class McefPlatformSpec {
    public static final String MCEF_LIBRARIES_ROOT = "mods/mcef-libraries";
    public static final String MCEF_LIBRARIES_PREFIX = MCEF_LIBRARIES_ROOT + "/";
    public static final String MCEF_PROPERTIES_PATH = "config/mcef/mcef.properties";

    // Verified against MCEF 2.1.6 config/mcef/mcef.properties
    public static final String PROP_DOWNLOAD_MIRROR = "download-mirror";
    public static final String PROP_SKIP_DOWNLOAD = "skip-download";
    public static final String PROP_USE_CACHE = "use-cache";
    public static final String PROP_USER_AGENT = "user-agent";
    public static final String DEFAULT_DOWNLOAD_MIRROR = "https://mcef-download.cinemamod.com";

    private static final List<String> WINDOWS_CORE_FILES = List.of(
            "d3dcompiler_47.dll",
            "libcef.dll",
            "chrome_elf.dll",
            "jcef.dll"
    );

    private static final List<String> LINUX_CORE_FILES = List.of(
            "libcef.so",
            "libjcef.so"
    );

    private static final List<String> MACOS_CORE_ALTERNATIVES = List.of(
            "jcef_app.app/Contents/Java/libjcef.dylib",
            "libjcef.dylib"
    );

    private McefPlatformSpec() {
    }

    /**
     * Maps Chiffon's {@link RuntimePlatform} to MCEF 2.1.6's {@code <os>_<arch>} folder name.
     */
    public static String mcefPlatformDirName(RuntimePlatform platform) {
        Objects.requireNonNull(platform, "platform");
        return switch (platform) {
            case WIN32_X64 -> "windows_amd64";
            case WIN32_ARM64 -> "windows_arm64";
            case DARWIN_X64 -> "macos_amd64";
            case DARWIN_ARM64 -> "macos_arm64";
            case LINUX_X64 -> "linux_amd64";
            case LINUX_ARM64 -> "linux_arm64";
        };
    }

    public static String defaultTargetDir(RuntimePlatform platform) {
        return MCEF_LIBRARIES_PREFIX + mcefPlatformDirName(platform);
    }

    public static String defaultChecksumFile(RuntimePlatform platform) {
        return MCEF_LIBRARIES_PREFIX + mcefPlatformDirName(platform) + ".tar.gz.sha256";
    }

    /**
     * Core native files that MUST ALL exist as regular non-empty files for this platform.
     * On macOS where JCEF bundle layouts vary, see {@link #coreAnyOfAlternatives(RuntimePlatform)}.
     */
    public static List<String> requiredCoreFiles(RuntimePlatform platform) {
        Objects.requireNonNull(platform, "platform");
        return switch (platform) {
            case WIN32_X64, WIN32_ARM64 -> WINDOWS_CORE_FILES;
            case LINUX_X64, LINUX_ARM64 -> LINUX_CORE_FILES;
            case DARWIN_X64, DARWIN_ARM64 -> List.of();
        };
    }

    /**
     * Alternative core native file paths of which AT LEAST ONE must exist as a regular non-empty file
     * (used on macOS when Chiffon state does not record an explicit {@code required_files} map).
     */
    public static List<String> coreAnyOfAlternatives(RuntimePlatform platform) {
        Objects.requireNonNull(platform, "platform");
        return switch (platform) {
            case DARWIN_X64, DARWIN_ARM64 -> MACOS_CORE_ALTERNATIVES;
            case WIN32_X64, WIN32_ARM64, LINUX_X64, LINUX_ARM64 -> List.of();
        };
    }

    public static boolean isUnderMcefLibraries(String normalizedRelativePath) {
        if (normalizedRelativePath == null) {
            return false;
        }
        String lower = normalizedRelativePath.toLowerCase(Locale.ROOT);
        return lower.startsWith(MCEF_LIBRARIES_PREFIX) && lower.length() > MCEF_LIBRARIES_PREFIX.length();
    }

    public static String lastSegment(String normalizedRelativePath) {
        int slash = normalizedRelativePath.lastIndexOf('/');
        return slash >= 0 ? normalizedRelativePath.substring(slash + 1) : normalizedRelativePath;
    }
}
