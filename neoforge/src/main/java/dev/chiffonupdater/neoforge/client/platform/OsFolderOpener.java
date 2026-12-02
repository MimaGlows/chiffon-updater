package dev.chiffonupdater.neoforge.client.platform;

import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;

import java.awt.Desktop;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Cross-platform directory opener (FR-7.8):
 * tries {@link Desktop#open}, falls back to OS command ({@code explorer.exe} / {@code open} / {@code xdg-open}),
 * and returns {@code false} if unavailable so the UI can copy the path to clipboard instead.
 */
public final class OsFolderOpener {
    private OsFolderOpener() {
    }

    public static boolean openDirectory(Path dir) {
        if (dir == null) {
            return false;
        }
        Path normalized = dir.toAbsolutePath().normalize();
        try {
            Files.createDirectories(normalized);
        } catch (IOException ignored) {
        }

        try {
            if (Desktop.isDesktopSupported()) {
                Desktop desktop = Desktop.getDesktop();
                if (desktop.isSupported(Desktop.Action.OPEN)) {
                    desktop.open(normalized.toFile());
                    return true;
                }
            }
        } catch (Throwable ignored) {
            // Fall through to OS command fallback
        }

        RuntimePlatform platform = PlatformDetector.detectCurrent();
        String[] cmd;
        if (platform.isWindows()) {
            cmd = new String[]{"explorer.exe", normalized.toString()};
        } else if (platform == RuntimePlatform.DARWIN_X64 || platform == RuntimePlatform.DARWIN_ARM64) {
            cmd = new String[]{"open", normalized.toString()};
        } else {
            cmd = new String[]{"xdg-open", normalized.toString()};
        }
        try {
            new ProcessBuilder(cmd).start();
            return true;
        } catch (IOException | SecurityException e) {
            return false;
        }
    }
}
