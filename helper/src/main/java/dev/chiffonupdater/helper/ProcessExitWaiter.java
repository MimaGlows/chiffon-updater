package dev.chiffonupdater.helper;

import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Polls and waits for a target OS process (specified by {@code --pid}) to fully terminate before file commit starts
 * (FR-7.9, FR-7.11, A34).
 *
 * <p>Uses bounded polling on the acquired {@link ProcessHandle} so a timeout never leaks a background reaper
 * thread or OS handle.
 */
public final class ProcessExitWaiter {
    public enum Status {
        NO_PID,
        ALREADY_EXITED,
        EXITED,
        TIMED_OUT,
        SELF_PID_ERROR
    }

    public record WaitOutcome(Status status, long elapsedMs, String detail) {
        public boolean canProceedToCommit() {
            return status == Status.NO_PID || status == Status.ALREADY_EXITED || status == Status.EXITED;
        }
    }

    public WaitOutcome waitForExit(
            Long pid,
            long timeoutMs,
            long pollIntervalMs,
            long postExitGraceMs
    ) throws InterruptedException {
        if (pid == null) {
            return new WaitOutcome(Status.NO_PID, 0L, "No --pid specified");
        }
        long selfPid = ProcessHandle.current().pid();
        if (pid == selfPid) {
            return new WaitOutcome(Status.SELF_PID_ERROR, 0L, "Target --pid matches helper's own PID (" + selfPid + ")");
        }

        Optional<ProcessHandle> handleOpt = ProcessHandle.of(pid);
        if (handleOpt.isEmpty() || !handleOpt.get().isAlive()) {
            return new WaitOutcome(Status.ALREADY_EXITED, 0L, "PID " + pid + " is already exited");
        }

        ProcessHandle handle = handleOpt.get();
        long startNanos = System.nanoTime();
        long deadlineNanos = startNanos + TimeUnit.MILLISECONDS.toNanos(timeoutMs);

        while (handle.isAlive()) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0L) {
                if (!handle.isAlive()) {
                    break;
                }
                long elapsedMs = TimeUnit.NANOSECONDS.toMillis(Math.max(0L, System.nanoTime() - startNanos));
                return new WaitOutcome(
                        Status.TIMED_OUT,
                        elapsedMs,
                        "PID " + pid + " did not exit within " + timeoutMs + "ms"
                );
            }
            long sleepMs = Math.min(pollIntervalMs, Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remainingNanos)));
            Thread.sleep(sleepMs);
        }

        if (postExitGraceMs > 0L) {
            Thread.sleep(postExitGraceMs);
        }
        long totalElapsedMs = TimeUnit.NANOSECONDS.toMillis(Math.max(0L, System.nanoTime() - startNanos));
        return new WaitOutcome(Status.EXITED, totalElapsedMs, "PID " + pid + " exited");
    }
}
