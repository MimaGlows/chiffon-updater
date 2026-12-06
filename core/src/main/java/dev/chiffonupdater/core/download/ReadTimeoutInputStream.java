package dev.chiffonupdater.core.download;

import java.io.IOException;
import java.io.InputStream;
import java.net.SocketTimeoutException;
import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Per-read idle/stall timeout wrapper for {@link InputStream} (e.g. JDK 21 {@code HttpClient}
 * {@code BodyHandlers.ofInputStream()} where {@code HttpRequest.timeout} stops applying once
 * response headers arrive).
 *
 * <p>Uses a zero-allocation-per-read design: each {@code read()} merely updates a single
 * {@code volatile long readDeadlineNanos} field, while one shared daemon watchdog thread scans
 * active streams at low frequency and closes any stalled stream so the blocked reader thread
 * deterministically throws {@link SocketTimeoutException}.
 */
public final class ReadTimeoutInputStream extends InputStream {
    private static final long WATCHDOG_POLL_INTERVAL_MS = 50L;
    private static final Set<ReadTimeoutInputStream> ACTIVE_STREAMS = ConcurrentHashMap.newKeySet();
    private static final Object WATCHDOG_LOCK = new Object();
    private static final AtomicBoolean WATCHDOG_STARTED = new AtomicBoolean(false);

    private final InputStream delegate;
    private final long readTimeoutNanos;
    private final long readTimeoutMillis;
    private volatile long readDeadlineNanos;
    private volatile boolean timedOut;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public ReadTimeoutInputStream(InputStream delegate, Duration readTimeout) {
        this.delegate = Objects.requireNonNull(delegate, "delegate");
        Objects.requireNonNull(readTimeout, "readTimeout");
        if (readTimeout.isNegative() || readTimeout.isZero()) {
            throw new IllegalArgumentException("readTimeout must be positive, got: " + readTimeout);
        }
        this.readTimeoutNanos = readTimeout.toNanos();
        this.readTimeoutMillis = Math.max(1L, readTimeout.toMillis());
        registerStream(this);
    }

    /**
     * Returns the count of currently registered active streams (package-private for leak verification tests).
     */
    static int activeStreamCount() {
        return ACTIVE_STREAMS.size();
    }

    private static void registerStream(ReadTimeoutInputStream stream) {
        ensureWatchdogStarted();
        ACTIVE_STREAMS.add(stream);
        synchronized (WATCHDOG_LOCK) {
            WATCHDOG_LOCK.notifyAll();
        }
    }

    private static void ensureWatchdogStarted() {
        if (WATCHDOG_STARTED.compareAndSet(false, true)) {
            Thread watchdog = new Thread(ReadTimeoutInputStream::runWatchdogLoop, "chiffon-read-timeout-watchdog");
            watchdog.setDaemon(true);
            watchdog.start();
        }
    }

    private static void runWatchdogLoop() {
        while (true) {
            try {
                if (ACTIVE_STREAMS.isEmpty()) {
                    synchronized (WATCHDOG_LOCK) {
                        while (ACTIVE_STREAMS.isEmpty()) {
                            WATCHDOG_LOCK.wait();
                        }
                    }
                }
                long now = System.nanoTime();
                for (ReadTimeoutInputStream stream : ACTIVE_STREAMS) {
                    long deadline = stream.readDeadlineNanos;
                    if (deadline != 0L && (now - deadline) >= 0L) {
                        stream.triggerTimeout();
                    }
                }
                Thread.sleep(WATCHDOG_POLL_INTERVAL_MS);
            } catch (InterruptedException ignored) {
                // Keep daemon watchdog alive for JVM lifetime
            } catch (Throwable ignored) {
                // Never let watchdog thread die on unexpected delegate errors
            }
        }
    }

    private void triggerTimeout() {
        this.timedOut = true;
        this.readDeadlineNanos = 0L;
        ACTIVE_STREAMS.remove(this);
        try {
            delegate.close();
        } catch (IOException ignored) {
        }
    }

    @Override
    public int read() throws IOException {
        if (timedOut) {
            throw timeoutException();
        }
        armDeadline();
        try {
            int value = delegate.read();
            if (timedOut) {
                throw timeoutException();
            }
            return value;
        } catch (IOException e) {
            if (timedOut) {
                throw timeoutException(e);
            }
            throw e;
        } finally {
            this.readDeadlineNanos = 0L;
        }
    }

    @Override
    public int read(byte[] b, int off, int len) throws IOException {
        if (timedOut) {
            throw timeoutException();
        }
        armDeadline();
        try {
            int count = delegate.read(b, off, len);
            if (timedOut) {
                throw timeoutException();
            }
            return count;
        } catch (IOException e) {
            if (timedOut) {
                throw timeoutException(e);
            }
            throw e;
        } finally {
            this.readDeadlineNanos = 0L;
        }
    }

    @Override
    public void close() throws IOException {
        if (closed.compareAndSet(false, true)) {
            this.readDeadlineNanos = 0L;
            ACTIVE_STREAMS.remove(this);
            delegate.close();
        }
    }

    private void armDeadline() {
        long deadline = System.nanoTime() + readTimeoutNanos;
        this.readDeadlineNanos = (deadline == 0L) ? 1L : deadline;
    }

    private SocketTimeoutException timeoutException() {
        return new SocketTimeoutException("Read timed out after " + readTimeoutMillis + "ms");
    }

    private SocketTimeoutException timeoutException(Throwable cause) {
        SocketTimeoutException ex = new SocketTimeoutException("Read timed out after " + readTimeoutMillis + "ms");
        ex.initCause(cause);
        return ex;
    }
}
