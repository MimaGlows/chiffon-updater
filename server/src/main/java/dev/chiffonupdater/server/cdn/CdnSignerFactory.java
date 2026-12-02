package dev.chiffonupdater.server.cdn;

import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Function;

/**
 * Factory creating cloud-vendor-neutral {@link CdnSigner} instances purely from {@link CdnSignerConfig}.
 */
public final class CdnSignerFactory {
    private CdnSignerFactory() {
    }

    public static CdnSigner create(CdnSignerConfig config) {
        return create(config, System::getenv);
    }

    public static CdnSigner create(CdnSignerConfig config, Function<String, String> envLookup) {
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(envLookup, "envLookup");
        String type = config.type().toLowerCase(Locale.ROOT);
        return switch (type) {
            case "none" -> new NoneCdnSigner(Duration.ofSeconds(config.ttlSeconds()));
            case "generic-hmac" -> new GenericHmacCdnSigner(config.resolveSecret(envLookup), config);
            case "url-type-a" -> new UrlTypeACdnSigner(config.resolveSecret(envLookup), config);
            case "url-type-d" -> new UrlTypeDCdnSigner(config.resolveSecret(envLookup), config);
            case "header-token" -> new HeaderTokenCdnSigner(config.resolveSecret(envLookup), config);
            case "s3_sigv4", "s3-sigv4" -> new S3SigV4CdnSigner(
                    config.resolveAccessKey(envLookup),
                    config.resolveSecret(envLookup),
                    config
            );
            case "timestamp_hmac", "timestamp-hmac" -> new TimestampHmacCdnSigner(
                    config.resolveSecret(envLookup),
                    config
            );
            default -> throw new IllegalArgumentException(
                    "Unsupported cdn_signer type '" + type
                            + "'. Allowed: none, generic-hmac, url-type-a, url-type-d, header-token, s3_sigv4, timestamp_hmac");
        };
    }
}
