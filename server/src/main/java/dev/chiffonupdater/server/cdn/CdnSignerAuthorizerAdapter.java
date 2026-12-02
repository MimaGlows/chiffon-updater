package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.AuthorizationGrant;
import dev.chiffonupdater.core.auth.DownloadAuthorizer;
import dev.chiffonupdater.core.auth.PathAuthMaterial;

import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Adapts a local {@link CdnSigner} directly into {@link DownloadAuthorizer} for maintainer CLI readback
 * verification ({@code chiffon-updater-tools verify --cdn-signer ...}) when CDN hotlink protection is enabled.
 */
public final class CdnSignerAuthorizerAdapter implements DownloadAuthorizer {
    private final CdnSigner signer;
    private final Clock clock;

    public CdnSignerAuthorizerAdapter(CdnSigner signer) {
        this(signer, Clock.systemUTC());
    }

    public CdnSignerAuthorizerAdapter(CdnSigner signer, Clock clock) {
        this.signer = Objects.requireNonNull(signer, "signer");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public CdnSigner signer() {
        return signer;
    }

    @Override
    public AuthorizationGrant authorize(List<String> normalizedRelativePaths, String optionalPasscode) {
        if (normalizedRelativePaths == null || normalizedRelativePaths.isEmpty()) {
            return AuthorizationGrant.EMPTY;
        }
        Instant now = clock.instant();
        Map<String, PathAuthMaterial> grants = new LinkedHashMap<>();
        for (String raw : normalizedRelativePaths) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String path = raw.startsWith("/") ? raw : "/" + raw;
            if (path.startsWith("/files/")) {
                grants.put(path, signer.sign(path, now));
            }
        }
        return new AuthorizationGrant(grants, signer.redactKeys(), now.plus(signer.ttl()));
    }
}
