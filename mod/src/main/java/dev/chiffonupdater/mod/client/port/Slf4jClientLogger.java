package dev.chiffonupdater.mod.client.port;

import dev.chiffonupdater.client.port.ClientLogger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Loader-agnostic SLF4J-backed {@link ClientLogger} implementation.
 */
public final class Slf4jClientLogger implements ClientLogger {
    private final Logger logger;

    public Slf4jClientLogger(String name) {
        this.logger = LoggerFactory.getLogger(name);
    }

    public Slf4jClientLogger(Class<?> owner) {
        this.logger = LoggerFactory.getLogger(owner);
    }

    @Override
    public void info(String message) {
        logger.info("{}", message);
    }

    @Override
    public void warn(String message) {
        logger.warn("{}", message);
    }

    @Override
    public void error(String message, Throwable cause) {
        if (cause != null) {
            logger.error("{}", message, cause);
        } else {
            logger.error("{}", message);
        }
    }
}
