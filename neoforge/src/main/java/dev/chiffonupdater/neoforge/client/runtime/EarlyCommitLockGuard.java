package dev.chiffonupdater.neoforge.client.runtime;

import java.awt.GraphicsEnvironment;
import java.nio.file.Path;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.function.Predicate;
import javax.swing.JOptionPane;

/**
 * Earliest-stage client startup guard invoked in {@code ChiffonUpdaterMod} constructor (before
 * {@code FMLClientSetup} / resource loading / {@code TitleScreen}) to prevent Minecraft from booting
 * with half-old, half-new mods while the standalone commit helper holds {@code .chiffon-staging/update.lock}.
 *
 * <p>Because NeoForge has already scanned {@code mods/} before mod constructors run, if the helper
 * is actively replacing files when the JVM launches, continuing inside the same JVM risks loading a
 * mixed mod set. This guard detects the active commit lock immediately, notifies the player clearly,
 * waits briefly (or exits cleanly), and asks the player to relaunch once the commit completes.
 */
public final class EarlyCommitLockGuard {
    public enum Outcome {
        PROCEED_NO_LOCK,
        BLOCKED_COMMIT_IN_PROGRESS
    }

    private EarlyCommitLockGuard() {
    }

    public static Outcome guardClientStartup(Path instanceRoot) {
        return guardClientStartup(
                instanceRoot,
                UpdateSessionController::isHelperLockHeld,
                EarlyCommitLockGuard::showBlockingNoticeIfDesktop,
                code -> System.exit(code)
        );
    }

    static Outcome guardClientStartup(
            Path instanceRoot,
            Predicate<Path> lockProbe,
            Consumer<String> userNotice,
            IntConsumer exitHandler
    ) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(lockProbe, "lockProbe");
        Objects.requireNonNull(userNotice, "userNotice");
        Objects.requireNonNull(exitHandler, "exitHandler");

        if (!lockProbe.test(instanceRoot)) {
            return Outcome.PROCEED_NO_LOCK;
        }

        String msg = "检测到后台更新程序正在应用整合包文件（update.lock 仍被持有）。\n"
                + "为避免新旧模组混杂导致红屏崩溃，已暂停本次启动。\n\n"
                + "请等待后台「正在应用更新」进度窗口自动关闭后，再从启动器重新启动游戏。";
        try {
            new UpdaterFileLogger(instanceRoot).warn(
                    "EarlyCommitLockGuard: helper commit lock is active during mod construction; aborting launch cleanly to avoid mixed-mod crash"
            );
        } catch (Throwable ignored) {
        }
        System.err.println("[Chiffon Updater] " + msg.replace('\n', ' '));

        try {
            userNotice.accept(msg);
        } catch (Throwable ignored) {
        }
        exitHandler.accept(0);
        return Outcome.BLOCKED_COMMIT_IN_PROGRESS;
    }

    private static void showBlockingNoticeIfDesktop(String message) {
        if (Boolean.getBoolean("chiffon.updater.noEarlyDialog")
                || "true".equalsIgnoreCase(System.getenv("CHIFFON_HELPER_NO_UI"))) {
            return;
        }
        try {
            if (GraphicsEnvironment.isHeadless()) {
                return;
            }
            JOptionPane.showMessageDialog(
                    null,
                    message,
                    "Chiffon Updater - 正在应用更新",
                    JOptionPane.INFORMATION_MESSAGE
            );
        } catch (Throwable ignored) {
        }
    }

    static boolean isDesktopUiAvailable(BooleanSupplier headlessProbe) {
        try {
            return !headlessProbe.getAsBoolean();
        } catch (Throwable ignored) {
            return false;
        }
    }
}
