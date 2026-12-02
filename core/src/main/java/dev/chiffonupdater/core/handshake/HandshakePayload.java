package dev.chiffonupdater.core.handshake;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.security.PackVersion;

import java.nio.charset.StandardCharsets;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Signed second-anchor handshake payload (§3.4, §12.3, FR-3.14, P1-1).
 *
 * <p>Strictly obeys the FR-3.14 isolation red line: carries ONLY release version fingerprint metadata,
 * anti-replay freshness/nonce fields ({@code issued_at}, {@code expires_at}, {@code nonce}),
 * optional {@link LiveNotice}, and optional {@link DownloadAuthDescriptor}. Never contains file URLs,
 * hostnames, manifests, file hashes, or override directives.
 */
public record HandshakePayload(
        int schemaVersion,
        String version,
        String channel,
        String releaseSha256,
        String publishedRaw,
        OffsetDateTime published,
        Optional<LiveNotice> liveNotice,
        Optional<DownloadAuthDescriptor> downloadAuth,
        Optional<Long> issuedAt,
        Optional<Long> expiresAt,
        Optional<String> nonce,
        Optional<MaintenanceStatus> maintenance,
        Optional<PreviousReleaseRef> previousRelease
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;
    public static final int MAX_NONCE_LENGTH = 128;

    /**
     * Short-lived grace-window fingerprint of the immediately preceding release (F-03 / C11).
     * Allows clients hitting a stale CDN edge right after a publish to pass Key B verification cleanly.
     */
    public record PreviousReleaseRef(
            String version,
            String releaseSha256,
            long expiresAtEpochSec
    ) {
        public PreviousReleaseRef {
            Objects.requireNonNull(version, "version");
            PackVersion.parse(version);
            releaseSha256 = HashUtil.normalizeSha256Hex(Objects.requireNonNull(releaseSha256, "releaseSha256"));
            if (expiresAtEpochSec <= 0L) {
                throw new IllegalArgumentException("previous_release.expires_at must be positive");
            }
        }

        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("version", new JsonValue.JsonString(version));
            obj.put("release_sha256", new JsonValue.JsonString(releaseSha256));
            obj.put("expires_at", JsonValue.JsonNumber.of(expiresAtEpochSec));
            return new JsonValue.JsonObject(obj);
        }
    }

    public HandshakePayload(
            int schemaVersion,
            String version,
            String channel,
            String releaseSha256,
            String publishedRaw,
            OffsetDateTime published,
            Optional<LiveNotice> liveNotice,
            Optional<DownloadAuthDescriptor> downloadAuth,
            Optional<Long> issuedAt,
            Optional<Long> expiresAt,
            Optional<String> nonce,
            Optional<MaintenanceStatus> maintenance
    ) {
        this(
                schemaVersion,
                version,
                channel,
                releaseSha256,
                publishedRaw,
                published,
                liveNotice,
                downloadAuth,
                issuedAt,
                expiresAt,
                nonce,
                maintenance,
                Optional.empty()
        );
    }

    public HandshakePayload(
            int schemaVersion,
            String version,
            String channel,
            String releaseSha256,
            String publishedRaw,
            OffsetDateTime published,
            Optional<LiveNotice> liveNotice,
            Optional<DownloadAuthDescriptor> downloadAuth,
            Optional<Long> issuedAt,
            Optional<Long> expiresAt,
            Optional<String> nonce
    ) {
        this(
                schemaVersion,
                version,
                channel,
                releaseSha256,
                publishedRaw,
                published,
                liveNotice,
                downloadAuth,
                issuedAt,
                expiresAt,
                nonce,
                Optional.empty()
        );
    }

    public HandshakePayload(
            int schemaVersion,
            String version,
            String channel,
            String releaseSha256,
            String publishedRaw,
            OffsetDateTime published,
            Optional<LiveNotice> liveNotice,
            Optional<DownloadAuthDescriptor> downloadAuth
    ) {
        this(
                schemaVersion,
                version,
                channel,
                releaseSha256,
                publishedRaw,
                published,
                liveNotice,
                downloadAuth,
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty()
        );
    }

    public HandshakePayload {
        if (schemaVersion != CURRENT_SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported handshake schema_version: " + schemaVersion);
        }
        Objects.requireNonNull(version, "version");
        PackVersion.parse(version);
        Objects.requireNonNull(channel, "channel");
        if (channel.isBlank()) {
            throw new IllegalArgumentException("channel must not be blank");
        }
        releaseSha256 = HashUtil.normalizeSha256Hex(Objects.requireNonNull(releaseSha256, "releaseSha256"));
        Objects.requireNonNull(publishedRaw, "publishedRaw");
        Objects.requireNonNull(published, "published");
        Objects.requireNonNull(liveNotice, "liveNotice");
        Objects.requireNonNull(downloadAuth, "downloadAuth");
        Objects.requireNonNull(issuedAt, "issuedAt");
        Objects.requireNonNull(expiresAt, "expiresAt");
        Objects.requireNonNull(nonce, "nonce");
        Objects.requireNonNull(maintenance, "maintenance");
        previousRelease = Objects.requireNonNullElse(previousRelease, Optional.empty());

        if (issuedAt.isPresent() != expiresAt.isPresent()) {
            throw new IllegalArgumentException("issued_at and expires_at must either both be present or both absent");
        }
        if (issuedAt.isPresent()) {
            long iat = issuedAt.get();
            long exp = expiresAt.get();
            if (iat <= 0L || exp <= 0L || exp < iat) {
                throw new IllegalArgumentException("Invalid handshake validity window: issued_at=" + iat + ", expires_at=" + exp);
            }
        }
        if (nonce.isPresent() && !isValidNonce(nonce.get())) {
            throw new IllegalArgumentException("Invalid handshake nonce format");
        }
    }

    public boolean isMaintenanceEnabled() {
        return maintenance.map(MaintenanceStatus::enabled).orElse(false);
    }

    public HandshakePayload withMaintenance(Optional<MaintenanceStatus> maintenanceOpt) {
        return new HandshakePayload(
                schemaVersion,
                version,
                channel,
                releaseSha256,
                publishedRaw,
                published,
                liveNotice,
                downloadAuth,
                issuedAt,
                expiresAt,
                nonce,
                Objects.requireNonNull(maintenanceOpt, "maintenanceOpt"),
                previousRelease
        );
    }

    public HandshakePayload withPreviousRelease(Optional<PreviousReleaseRef> previousReleaseOpt) {
        return new HandshakePayload(
                schemaVersion,
                version,
                channel,
                releaseSha256,
                publishedRaw,
                published,
                liveNotice,
                downloadAuth,
                issuedAt,
                expiresAt,
                nonce,
                maintenance,
                Objects.requireNonNull(previousReleaseOpt, "previousReleaseOpt")
        );
    }

    public HandshakePayload withFreshness(long issuedAtEpochSec, long expiresAtEpochSec, Optional<String> nonceOpt) {
        return new HandshakePayload(
                schemaVersion,
                version,
                channel,
                releaseSha256,
                publishedRaw,
                published,
                liveNotice,
                downloadAuth,
                Optional.of(issuedAtEpochSec),
                Optional.of(expiresAtEpochSec),
                Objects.requireNonNull(nonceOpt, "nonceOpt"),
                maintenance,
                previousRelease
        );
    }

    public static boolean isValidNonce(String value) {
        if (value == null || value.isEmpty() || value.length() > MAX_NONCE_LENGTH) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            boolean ok = (ch >= 'a' && ch <= 'z')
                    || (ch >= 'A' && ch <= 'Z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '-' || ch == '_' || ch == '.';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    public JsonValue.JsonObject toJson() {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(schemaVersion));
        root.put("version", new JsonValue.JsonString(version));
        root.put("channel", new JsonValue.JsonString(channel));
        root.put("release_sha256", new JsonValue.JsonString(releaseSha256));
        root.put("published", new JsonValue.JsonString(publishedRaw));
        issuedAt.ifPresent(v -> root.put("issued_at", JsonValue.JsonNumber.of(v)));
        expiresAt.ifPresent(v -> root.put("expires_at", JsonValue.JsonNumber.of(v)));
        nonce.ifPresent(v -> root.put("nonce", new JsonValue.JsonString(v)));
        liveNotice.ifPresent(notice -> root.put("live_notice", notice.toJson()));
        downloadAuth.ifPresent(auth -> root.put("download_auth", auth.toJson()));
        maintenance.ifPresent(m -> root.put("maintenance", m.toJson()));
        previousRelease.ifPresent(prev -> root.put("previous_release", prev.toJson()));
        return new JsonValue.JsonObject(root);
    }

    public byte[] toUtf8Bytes() {
        return JsonWriter.writeCompact(toJson()).getBytes(StandardCharsets.UTF_8);
    }
}
