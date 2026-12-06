package dev.chiffonupdater.core.ffmpeg;

/**
 * Supported runtime platforms for FFmpeg distribution and commit path selection (§6, FR-6.1, FR-7.9, FR-7.10).
 */
public enum RuntimePlatform {
    WIN32_X64("win32-x64", "ffmpeg/bin/ffmpeg.exe", false),
    WIN32_ARM64("win32-arm64", "ffmpeg/bin/ffmpeg.exe", false),
    DARWIN_X64("darwin-x64", "ffmpeg/bin/ffmpeg", true),
    DARWIN_ARM64("darwin-arm64", "ffmpeg/bin/ffmpeg", true),
    LINUX_X64("linux-x64", "ffmpeg/bin/ffmpeg", true),
    LINUX_ARM64("linux-arm64", "ffmpeg/bin/ffmpeg", true);

    private final String manifestKey;
    private final String ffmpegRelativePath;
    private final boolean posix;

    RuntimePlatform(String manifestKey, String ffmpegRelativePath, boolean posix) {
        this.manifestKey = manifestKey;
        this.ffmpegRelativePath = ffmpegRelativePath;
        this.posix = posix;
    }

    public String manifestKey() {
        return manifestKey;
    }

    public String ffmpegRelativePath() {
        return ffmpegRelativePath;
    }

    public boolean isPosix() {
        return posix;
    }

    public boolean isWindows() {
        return !posix;
    }

    public static RuntimePlatform fromManifestKey(String key) {
        for (RuntimePlatform p : values()) {
            if (p.manifestKey.equalsIgnoreCase(key)) {
                return p;
            }
        }
        throw new IllegalArgumentException(
                "Unsupported platform key '" + key
                        + "' (expected one of: win32-x64, win32-arm64, darwin-x64, darwin-arm64, linux-x64, linux-arm64)"
        );
    }
}
