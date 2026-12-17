package dev.chiffonupdater.client.port;

/**
 * Pluggable web background bridge (e.g. optional MCEF soft-bridge) isolating background orchestration
 * from loader mod-list checks and platform rendering APIs.
 *
 * <p>When MCEF is absent or incompatible (e.g. Fabric or newer MC versions), {@link #unavailable()}
 * cleanly reports not-present and callers automatically fall back to the native slideshow background.
 */
public interface WebBackgroundBridge extends AutoCloseable {
    boolean isModPresent();

    boolean isRuntimeInitialized();

    boolean tryStart(String targetUrl, boolean muted, int fpsLimit, int width, int height);

    boolean isReadyToDisplay();

    boolean isFailed();

    /**
     * Renders the active web background frame onto the opaque platform canvas object.
     *
     * @return {@code true} if a web frame was rendered, or {@code false} if the caller should display the fallback.
     */
    boolean renderFrame(Object platformCanvas, int width, int height, float partialTick);

    @Override
    void close();

    static WebBackgroundBridge unavailable() {
        return Unavailable.INSTANCE;
    }

    final class Unavailable implements WebBackgroundBridge {
        static final Unavailable INSTANCE = new Unavailable();

        private Unavailable() {
        }

        @Override
        public boolean isModPresent() {
            return false;
        }

        @Override
        public boolean isRuntimeInitialized() {
            return false;
        }

        @Override
        public boolean tryStart(String targetUrl, boolean muted, int fpsLimit, int width, int height) {
            return false;
        }

        @Override
        public boolean isReadyToDisplay() {
            return false;
        }

        @Override
        public boolean isFailed() {
            return false;
        }

        @Override
        public boolean renderFrame(Object platformCanvas, int width, int height, float partialTick) {
            return false;
        }

        @Override
        public void close() {
        }
    }
}
