package dev.chiffonupdater.core.ffmpeg;

import java.util.Locale;

/**
 * Detects the current {@link RuntimePlatform} from {@code os.name} and {@code os.arch} (FR-6.1).
 */
public final class PlatformDetector {
    private PlatformDetector() {
    }

    public static RuntimePlatform detectCurrent() {
        return detect(System.getProperty("os.name", ""), System.getProperty("os.arch", ""));
    }

    public static RuntimePlatform detect(String osName, String osArch) {
        String os = osName == null ? "" : osName.trim().toLowerCase(Locale.ROOT);
        String arch = osArch == null ? "" : osArch.trim().toLowerCase(Locale.ROOT);

        boolean isX64 = arch.equals("amd64") || arch.equals("x86_64") || arch.equals("x64");
        boolean isArm64 = arch.equals("aarch64") || arch.equals("arm64");

        if (os.contains("win")) {
            if (isArm64) {
                return RuntimePlatform.WIN32_ARM64;
            }
            if (isX64) {
                return RuntimePlatform.WIN32_X64;
            }
            throw new UnsupportedOperationException("Unsupported Windows architecture: " + osArch);
        }
        if (os.contains("mac") || os.contains("darwin") || os.contains("osx")) {
            if (isArm64) {
                return RuntimePlatform.DARWIN_ARM64;
            }
            if (isX64) {
                return RuntimePlatform.DARWIN_X64;
            }
            throw new UnsupportedOperationException("Unsupported macOS architecture: " + osArch);
        }
        if (os.contains("linux")) {
            if (isArm64) {
                return RuntimePlatform.LINUX_ARM64;
            }
            if (isX64) {
                return RuntimePlatform.LINUX_X64;
            }
            throw new UnsupportedOperationException("Unsupported Linux architecture: " + osArch);
        }

        throw new UnsupportedOperationException("Unsupported operating system: " + osName + " (" + osArch + ")");
    }
}
