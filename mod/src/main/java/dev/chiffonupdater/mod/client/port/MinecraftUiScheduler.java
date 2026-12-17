package dev.chiffonupdater.mod.client.port;

import dev.chiffonupdater.client.port.UiScheduler;
import net.minecraft.client.Minecraft;

import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Loader-agnostic Minecraft client render-thread scheduler and monotonic clock implementation.
 */
public final class MinecraftUiScheduler implements UiScheduler {
    private final LongSupplier nanoClock;

    public MinecraftUiScheduler() {
        this(System::nanoTime);
    }

    public MinecraftUiScheduler(LongSupplier nanoClock) {
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    }

    @Override
    public void executeOnRenderThread(Runnable task) {
        if (task == null) {
            return;
        }
        try {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null) {
                mc.execute(task);
                return;
            }
        } catch (Throwable ignored) {
        }
        task.run();
    }

    @Override
    public long nanoTime() {
        return nanoClock.getAsLong();
    }
}
