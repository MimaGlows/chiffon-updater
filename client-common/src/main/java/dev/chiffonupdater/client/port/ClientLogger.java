package dev.chiffonupdater.client.port;

/**
 * Pure-Java logging port isolating {@code :client-common} from SLF4J and loader-specific log frameworks.
 */
public interface ClientLogger {
    void info(String message);

    void warn(String message);

    void error(String message, Throwable cause);

    default void error(String message) {
        error(message, null);
    }

    static ClientLogger noop() {
        return Noop.INSTANCE;
    }

    final class Noop implements ClientLogger {
        static final Noop INSTANCE = new Noop();

        private Noop() {
        }

        @Override
        public void info(String message) {
        }

        @Override
        public void warn(String message) {
        }

        @Override
        public void error(String message, Throwable cause) {
        }
    }
}
