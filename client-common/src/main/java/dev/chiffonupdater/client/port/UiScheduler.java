package dev.chiffonupdater.client.port;

import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Pure-Java UI main-thread scheduler and monotonic clock port.
 */
public interface UiScheduler {
    void executeOnRenderThread(Runnable task);

    long nanoTime();

    default long currentTimeMillis() {
        return System.currentTimeMillis();
    }

    static UiScheduler direct() {
        return direct(System::nanoTime);
    }

    static UiScheduler direct(LongSupplier nanoClock) {
        Objects.requireNonNull(nanoClock, "nanoClock");
        return new UiScheduler() {
            @Override
            public void executeOnRenderThread(Runnable task) {
                if (task != null) {
                    task.run();
                }
            }

            @Override
            public long nanoTime() {
                return nanoClock.getAsLong();
            }
        };
    }
}
