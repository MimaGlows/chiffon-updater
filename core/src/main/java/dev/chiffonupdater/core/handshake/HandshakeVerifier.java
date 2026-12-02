package dev.chiffonupdater.core.handshake;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.security.PackVersion;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.security.PublicKey;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Pure raw-byte Key B verifier, anti-replay freshness/nonce validator, and FR-3.14 allowlist parser
 * for handshake envelopes (§3.4, §12.3, P1-1).
 */
public final class HandshakeVerifier {
    public static final long MAX_CLOCK_SKEW_SECONDS = 300L;

    private static final Set<String> ALLOWED_PAYLOAD_KEYS = Set.of(
            "schema_version",
            "version",
            "channel",
            "release_sha256",
            "published",
            "issued_at",
            "expires_at",
            "nonce",
            "live_notice",
            "download_auth",
            "maintenance",
            "previous_release",
            "extensions"
    );
    private static final Set<String> ALLOWED_PREVIOUS_RELEASE_KEYS = Set.of(
            "version",
            "release_sha256",
            "expires_at"
    );
    private static final Set<String> ALLOWED_LIVE_NOTICE_KEYS = Set.of(
            "id",
            "published",
            "title",
            "body"
    );
    private static final Set<String> ALLOWED_DOWNLOAD_AUTH_KEYS = Set.of(
            "required",
            "hint"
    );
    private static final Set<String> ALLOWED_MAINTENANCE_KEYS = Set.of(
            "enabled",
            "message",
            "eta"
    );

    private HandshakeVerifier() {
    }

    /**
     * Verifies Key B signature over raw decoded {@code payload_b64} bytes BEFORE parsing JSON,
     * enforces FR-3.14 allowed fields only, validates {@code issued_at}/{@code expires_at} freshness
     * against current UTC time (if present), and returns the verified {@link HandshakePayload}.
     */
    public static HandshakePayload verifyEnvelope(byte[] rawEnvelopeBytes, PublicKey keyBPublic) {
        return verifyEnvelope(rawEnvelopeBytes, keyBPublic, Instant.now(), null);
    }

    /**
     * Verifies Key B signature, FR-3.14 allowlist, freshness against {@code now} ({@code ±300s} clock skew),
     * and strict {@code nonce} equality when {@code expectedNonce != null}.
     */
    public static HandshakePayload verifyEnvelope(
            byte[] rawEnvelopeBytes,
            PublicKey keyBPublic,
            Instant now,
            String expectedNonce
    ) {
        Objects.requireNonNull(now, "now");
        HandshakePayload payload = verifySignatureAndParse(rawEnvelopeBytes, keyBPublic);
        verifyFreshnessAndNonce(payload, now, expectedNonce, expectedNonce != null);
        return payload;
    }

    /**
     * Verifies a handshake envelope against Key B, checks freshness against current UTC time,
     * and cross-checks version, channel, and release SHA-256 against a Key A verified release (FR-3.15, A27, A29).
     */
    public static HandshakePayload verifyAgainstRelease(
            byte[] rawEnvelopeBytes,
            PublicKey keyBPublic,
            VerifiedRelease verifiedRelease
    ) {
        return verifyAgainstRelease(rawEnvelopeBytes, keyBPublic, verifiedRelease, Instant.now(), null);
    }

    /**
     * Verifies a handshake envelope against Key B, checks freshness against {@code now}, enforces strict
     * {@code nonce} equality when {@code expectedNonce != null}, and cross-checks against {@code verifiedRelease}.
     */
    public static HandshakePayload verifyAgainstRelease(
            byte[] rawEnvelopeBytes,
            PublicKey keyBPublic,
            VerifiedRelease verifiedRelease,
            Instant now,
            String expectedNonce
    ) {
        Objects.requireNonNull(verifiedRelease, "verifiedRelease");
        HandshakePayload payload = verifyEnvelope(rawEnvelopeBytes, keyBPublic, now, expectedNonce);
        compareAgainstRelease(payload, verifiedRelease);
        return payload;
    }

    /**
     * Client-side verification helper supporting both dynamic {@code HandshakeServer} responses
     * (where {@code issued_at}/{@code expires_at} are present and echoed {@code nonce} is strictly required)
     * and static offline {@code handshake.json} files (FR-3.19b, no {@code issued_at}/{@code expires_at}/{@code nonce}).
     */
    public static HandshakePayload verifyAgainstReleaseForClient(
            byte[] rawEnvelopeBytes,
            PublicKey keyBPublic,
            VerifiedRelease verifiedRelease,
            Instant now,
            String clientSentNonce
    ) {
        return verifyAgainstReleaseForClient(rawEnvelopeBytes, keyBPublic, verifiedRelease, now, clientSentNonce, false);
    }

    /**
     * Client-side verification helper with explicit anti-replay enforcement (F-05).
     *
     * <p>When {@code requireFreshnessAndNonce} is {@code true} (used for online {@code /pack/handshake} endpoints
     * when {@code verify_required=true}), responses omitting {@code issued_at}/{@code expires_at} or omitting the
     * challenged {@code nonce} are strictly rejected so a stale static {@code handshake.json} can never be replayed.
     */
    public record VerifiedClientHandshake(HandshakePayload payload, PublicKey matchedKeyB) {
    }

    public static HandshakePayload verifyAgainstReleaseForClient(
            byte[] rawEnvelopeBytes,
            PublicKey keyBPublic,
            VerifiedRelease verifiedRelease,
            Instant now,
            String clientSentNonce,
            boolean requireFreshnessAndNonce
    ) {
        return verifyAgainstReleaseForClient(
                rawEnvelopeBytes,
                java.util.List.of(Objects.requireNonNull(keyBPublic, "keyBPublic")),
                verifiedRelease,
                now,
                clientSentNonce,
                requireFreshnessAndNonce
        ).payload();
    }

    /**
     * Multi-Key B client verification helper supporting zero-downtime Key B rotation (F-01),
     * strict online anti-replay (F-05), and dual-version grace window during CDN sync lag (F-03 / C11).
     */
    public static VerifiedClientHandshake verifyAgainstReleaseForClient(
            byte[] rawEnvelopeBytes,
            java.util.List<PublicKey> keyBPublicKeys,
            VerifiedRelease verifiedRelease,
            Instant now,
            String clientSentNonce,
            boolean requireFreshnessAndNonce
    ) {
        Objects.requireNonNull(verifiedRelease, "verifiedRelease");
        Objects.requireNonNull(now, "now");
        VerifiedClientHandshake verified = verifySignatureAndParseAny(rawEnvelopeBytes, keyBPublicKeys);
        HandshakePayload payload = verified.payload();
        if (requireFreshnessAndNonce && (payload.issuedAt().isEmpty() || payload.expiresAt().isEmpty())) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.HANDSHAKE_EXPIRED,
                    "Online handshake response omitted required issued_at/expires_at freshness fields (anti-replay policy)"
            );
        }
        boolean requireNonce = clientSentNonce != null
                && (requireFreshnessAndNonce || payload.issuedAt().isPresent() || payload.nonce().isPresent());
        verifyFreshnessAndNonce(payload, now, clientSentNonce, requireNonce);
        compareAgainstRelease(payload, verifiedRelease, now);
        return verified;
    }

    public static void verifyFreshnessAndNonce(
            HandshakePayload payload,
            Instant now,
            String expectedNonce,
            boolean requireNonceWhenExpected
    ) {
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(now, "now");

        if (payload.issuedAt().isPresent() && payload.expiresAt().isPresent()) {
            long nowSec = now.getEpochSecond();
            long iat = payload.issuedAt().get();
            long exp = payload.expiresAt().get();
            if (iat > nowSec + MAX_CLOCK_SKEW_SECONDS) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.HANDSHAKE_EXPIRED,
                        "Handshake issued_at (" + iat + ") is too far in the future relative to local clock (" + nowSec + ")"
                );
            }
            if (nowSec > exp + MAX_CLOCK_SKEW_SECONDS) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.HANDSHAKE_EXPIRED,
                        "Handshake expired at epoch " + exp + " (local clock=" + nowSec + ", tolerance=±"
                                + MAX_CLOCK_SKEW_SECONDS + "s)"
                );
            }
        }

        if (expectedNonce != null) {
            if (payload.nonce().isPresent()) {
                if (!expectedNonce.equals(payload.nonce().get())) {
                    throw new HandshakeVerificationException(
                            HandshakeVerificationException.ErrorCode.NONCE_MISMATCH,
                            "Handshake nonce mismatch: response does not match request challenge",
                            expectedNonce,
                            payload.nonce().get(),
                            null
                    );
                }
            } else if (requireNonceWhenExpected) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.NONCE_MISMATCH,
                        "Handshake response omitted required challenge nonce",
                        expectedNonce,
                        "<missing>",
                        null
                );
            }
        }
    }

    private static HandshakePayload verifySignatureAndParse(byte[] rawEnvelopeBytes, PublicKey keyBPublic) {
        Objects.requireNonNull(keyBPublic, "keyBPublic");
        return verifySignatureAndParseAny(rawEnvelopeBytes, java.util.List.of(keyBPublic)).payload();
    }

    private static VerifiedClientHandshake verifySignatureAndParseAny(
            byte[] rawEnvelopeBytes,
            java.util.List<PublicKey> keyBPublicKeys
    ) {
        Objects.requireNonNull(rawEnvelopeBytes, "rawEnvelopeBytes");
        Objects.requireNonNull(keyBPublicKeys, "keyBPublicKeys");
        if (keyBPublicKeys.isEmpty()) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.INVALID_SIGNATURE,
                    "No Key B public keys configured"
            );
        }

        HandshakeEnvelope envelope = HandshakeEnvelope.parse(rawEnvelopeBytes);
        byte[] rawPayloadBytes = envelope.decodePayloadBytes();

        PublicKey matchedKey = null;
        for (PublicKey candidate : keyBPublicKeys) {
            if (candidate != null && Ed25519Verifier.verifyBase64(rawPayloadBytes, envelope.sig(), candidate)) {
                matchedKey = candidate;
                break;
            }
        }
        if (matchedKey == null) {
            String fps = keyBPublicKeys.stream()
                    .filter(Objects::nonNull)
                    .map(Ed25519Keys::shortFingerprint)
                    .collect(java.util.stream.Collectors.joining(", "));
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.INVALID_SIGNATURE,
                    "Handshake Ed25519 signature verification failed for Key B (" + fps + ")"
            );
        }

        return new VerifiedClientHandshake(parseAndValidatePayload(rawPayloadBytes), matchedKey);
    }

    public static void compareAgainstRelease(HandshakePayload payload, VerifiedRelease verifiedRelease) {
        compareAgainstRelease(payload, verifiedRelease, Instant.now());
    }

    public static void compareAgainstRelease(HandshakePayload payload, VerifiedRelease verifiedRelease, Instant now) {
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(verifiedRelease, "verifiedRelease");
        Objects.requireNonNull(now, "now");
        ReleaseManifest manifest = verifiedRelease.manifest();

        if (!payload.channel().equals(manifest.channel())) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.CHANNEL_MISMATCH,
                    "Handshake channel '" + payload.channel() + "' does not match release.json channel '"
                            + manifest.channel() + "'",
                    payload.channel(),
                    manifest.channel(),
                    null
            );
        }

        boolean matchesPrimary = payload.version().equals(manifest.version())
                && HashUtil.constantTimeEqualsHex(payload.releaseSha256(), verifiedRelease.releaseSha256());
        if (matchesPrimary) {
            return;
        }

        // F-03 / C11: During the short post-publish grace window, accept the immediately preceding
        // Key B-endorsed release_sha256 so clients served stale CDN cache do not fail hard.
        if (payload.previousRelease().isPresent()) {
            HandshakePayload.PreviousReleaseRef prev = payload.previousRelease().get();
            long nowSec = now.getEpochSecond();
            if (nowSec <= prev.expiresAtEpochSec() + MAX_CLOCK_SKEW_SECONDS
                    && prev.version().equals(manifest.version())
                    && HashUtil.constantTimeEqualsHex(prev.releaseSha256(), verifiedRelease.releaseSha256())) {
                return;
            }
        }

        if (!payload.version().equals(manifest.version())) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.VERSION_MISMATCH,
                    "Handshake version '" + payload.version() + "' does not match release.json version '"
                            + manifest.version() + "'",
                    payload.version(),
                    manifest.version(),
                    null
            );
        }
        if (!HashUtil.constantTimeEqualsHex(payload.releaseSha256(), verifiedRelease.releaseSha256())) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.RELEASE_SHA256_MISMATCH,
                    "Handshake release_sha256 (" + payload.releaseSha256()
                            + ") does not match CDN release.json SHA-256 (" + verifiedRelease.releaseSha256() + ")",
                    payload.releaseSha256(),
                    verifiedRelease.releaseSha256(),
                    null
            );
        }
    }

    public static HandshakePayload parseAndValidatePayload(byte[] rawPayloadBytes) {
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawPayloadBytes);
        } catch (JsonParseException e) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.INVALID_PAYLOAD,
                    "Handshake payload is not valid JSON: " + e.getMessage(),
                    e
            );
        }

        // FR-3.14 isolation red line: strictly allowlist top-level payload keys
        for (String key : root.members().keySet()) {
            if (!ALLOWED_PAYLOAD_KEYS.contains(key)) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.FORBIDDEN_FIELD_VIOLATION,
                        "Handshake payload contains forbidden or unsupported field '" + key + "' (FR-3.14)"
                );
            }
        }

        int schemaVersion = HandshakePayload.CURRENT_SCHEMA_VERSION;
        JsonValue svVal = root.get("schema_version");
        if (svVal != null && !(svVal instanceof JsonValue.JsonNull)) {
            if (!(svVal instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
                throw payloadError("'schema_version' must be an integer");
            }
            try {
                schemaVersion = num.asIntExact();
            } catch (NumberFormatException e) {
                throw payloadError("'schema_version' is out of integer range", e);
            }
            if (schemaVersion != HandshakePayload.CURRENT_SCHEMA_VERSION) {
                throw payloadError("Unsupported handshake payload schema_version: " + schemaVersion);
            }
        }

        String version = requireNonBlankString(root, "version");
        try {
            PackVersion.parse(version);
        } catch (SecurityPolicyException e) {
            throw payloadError("Invalid handshake 'version': " + e.getMessage(), e);
        }

        String channel = requireNonBlankString(root, "channel");
        String releaseSha256 = requireNonBlankString(root, "release_sha256");
        if (!HashUtil.isValidSha256Hex(releaseSha256)) {
            throw payloadError("Handshake 'release_sha256' must be a 64-character SHA-256 hex digest");
        }

        String publishedRaw = requireNonBlankString(root, "published");
        OffsetDateTime published;
        try {
            published = OffsetDateTime.parse(publishedRaw);
        } catch (DateTimeParseException e) {
            throw payloadError("Invalid ISO-8601 timestamp in handshake 'published': " + publishedRaw, e);
        }

        Optional<Long> issuedAt = parseOptionalEpochSeconds(root.get("issued_at"), "issued_at");
        Optional<Long> expiresAt = parseOptionalEpochSeconds(root.get("expires_at"), "expires_at");
        if (issuedAt.isPresent() != expiresAt.isPresent()) {
            throw payloadError("Handshake payload must provide both 'issued_at' and 'expires_at' together");
        }
        if (issuedAt.isPresent() && expiresAt.get() < issuedAt.get()) {
            throw payloadError("Handshake 'expires_at' must be >= 'issued_at'");
        }

        Optional<String> nonce = parseOptionalNonce(root.get("nonce"));

        Optional<LiveNotice> liveNotice = parseLiveNotice(root.get("live_notice"));
        Optional<DownloadAuthDescriptor> downloadAuth = parseDownloadAuth(root.get("download_auth"));
        Optional<MaintenanceStatus> maintenance = parseMaintenance(root.get("maintenance"));
        Optional<HandshakePayload.PreviousReleaseRef> previousRelease = parsePreviousRelease(root.get("previous_release"));
        validateForwardCompatExtensions(root.get("extensions"));

        return new HandshakePayload(
                schemaVersion,
                version,
                channel,
                HashUtil.normalizeSha256Hex(releaseSha256),
                publishedRaw,
                published,
                liveNotice,
                downloadAuth,
                issuedAt,
                expiresAt,
                nonce,
                maintenance,
                previousRelease
        );
    }

    private static Optional<Long> parseOptionalEpochSeconds(JsonValue value, String fieldName) {
        if (value == null || value instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(value instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw payloadError("'" + fieldName + "' must be an integer UTC epoch second");
        }
        long epochSec;
        try {
            epochSec = num.asLongExact();
        } catch (NumberFormatException e) {
            throw payloadError("'" + fieldName + "' is out of long range", e);
        }
        if (epochSec <= 0L) {
            throw payloadError("'" + fieldName + "' must be positive");
        }
        return Optional.of(epochSec);
    }

    private static Optional<String> parseOptionalNonce(JsonValue value) {
        if (value == null || value instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(value instanceof JsonValue.JsonString str) || !HandshakePayload.isValidNonce(str.value())) {
            throw payloadError("'nonce' must be a non-empty alphanumeric/URL-safe string (max "
                    + HandshakePayload.MAX_NONCE_LENGTH + " chars)");
        }
        return Optional.of(str.value());
    }

    private static Optional<LiveNotice> parseLiveNotice(JsonValue value) {
        if (value == null || value instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(value instanceof JsonValue.JsonObject obj)) {
            throw payloadError("'live_notice' must be a JSON object");
        }
        for (String key : obj.members().keySet()) {
            if (!ALLOWED_LIVE_NOTICE_KEYS.contains(key)) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.FORBIDDEN_FIELD_VIOLATION,
                        "live_notice contains forbidden or unsupported field '" + key + "' (FR-3.14)"
                );
            }
        }
        String id = requireNonBlankString(obj, "id", "live_notice.id");
        String publishedRaw = requireNonBlankString(obj, "published", "live_notice.published");
        OffsetDateTime published;
        try {
            published = OffsetDateTime.parse(publishedRaw);
        } catch (DateTimeParseException e) {
            throw payloadError("Invalid ISO-8601 timestamp in 'live_notice.published': " + publishedRaw, e);
        }
        Map<String, String> title = parseLocalizedMap(obj.get("title"), "live_notice.title");
        Map<String, String> body = parseLocalizedMap(obj.get("body"), "live_notice.body");
        return Optional.of(new LiveNotice(id, publishedRaw, published, title, body));
    }

    private static Optional<DownloadAuthDescriptor> parseDownloadAuth(JsonValue value) {
        if (value == null || value instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(value instanceof JsonValue.JsonObject obj)) {
            throw payloadError("'download_auth' must be a JSON object");
        }
        for (String key : obj.members().keySet()) {
            if (!ALLOWED_DOWNLOAD_AUTH_KEYS.contains(key)) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.FORBIDDEN_FIELD_VIOLATION,
                        "download_auth contains forbidden or unsupported field '" + key + "' (FR-3.14)"
                );
            }
        }
        JsonValue reqVal = obj.get("required");
        if (!(reqVal instanceof JsonValue.JsonBoolean bool)) {
            throw payloadError("'download_auth.required' must be a boolean");
        }
        Map<String, String> hint = parseLocalizedMap(obj.get("hint"), "download_auth.hint");
        return Optional.of(new DownloadAuthDescriptor(bool.value(), hint));
    }

    private static final int MAX_EXTENSIONS_DEPTH = 4;

    /**
     * Forward-compatibility channel ({@code extensions}) allowing future server releases to attach
     * non-critical metadata without breaking older clients, while strictly enforcing the FR-3.14
     * isolation red line by rejecting any URL scheme ({@code ://}) anywhere in the subtree.
     */
    private static void validateForwardCompatExtensions(JsonValue value) {
        if (value == null || value instanceof JsonValue.JsonNull) {
            return;
        }
        if (!(value instanceof JsonValue.JsonObject obj)) {
            throw payloadError("'extensions' must be a JSON object");
        }
        validateExtensionsNode(obj, "extensions", 0);
    }

    private static void validateExtensionsNode(JsonValue node, String path, int depth) {
        if (depth > MAX_EXTENSIONS_DEPTH) {
            throw payloadError("'" + path + "' exceeds maximum nesting depth of " + MAX_EXTENSIONS_DEPTH);
        }
        if (node instanceof JsonValue.JsonString str) {
            if (str.value().contains("://")) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.FORBIDDEN_FIELD_VIOLATION,
                        "Handshake extensions field '" + path + "' must not contain URLs ('://') (FR-3.14)"
                );
            }
            return;
        }
        if (node instanceof JsonValue.JsonObject obj) {
            for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
                validateExtensionsNode(entry.getValue(), path + "." + entry.getKey(), depth + 1);
            }
            return;
        }
        if (node instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                validateExtensionsNode(arr.get(i), path + "[" + i + "]", depth + 1);
            }
        }
    }

    private static Optional<HandshakePayload.PreviousReleaseRef> parsePreviousRelease(JsonValue value) {
        if (value == null || value instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(value instanceof JsonValue.JsonObject obj)) {
            throw payloadError("'previous_release' must be a JSON object");
        }
        for (String key : obj.members().keySet()) {
            if (!ALLOWED_PREVIOUS_RELEASE_KEYS.contains(key)) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.FORBIDDEN_FIELD_VIOLATION,
                        "previous_release contains forbidden or unsupported field '" + key + "' (FR-3.14)"
                );
            }
        }
        String prevVer = requireNonBlankString(obj, "version", "previous_release.version");
        try {
            PackVersion.parse(prevVer);
        } catch (SecurityPolicyException e) {
            throw payloadError("Invalid 'previous_release.version': " + e.getMessage(), e);
        }
        String prevSha = requireNonBlankString(obj, "release_sha256", "previous_release.release_sha256");
        if (!HashUtil.isValidSha256Hex(prevSha)) {
            throw payloadError("'previous_release.release_sha256' must be a 64-character SHA-256 hex digest");
        }
        Optional<Long> expOpt = parseOptionalEpochSeconds(obj.get("expires_at"), "previous_release.expires_at");
        if (expOpt.isEmpty()) {
            throw payloadError("Missing required integer 'previous_release.expires_at'");
        }
        return Optional.of(new HandshakePayload.PreviousReleaseRef(prevVer, prevSha, expOpt.get()));
    }

    private static Optional<MaintenanceStatus> parseMaintenance(JsonValue value) {
        if (value == null || value instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(value instanceof JsonValue.JsonObject obj)) {
            throw payloadError("'maintenance' must be a JSON object");
        }
        for (String key : obj.members().keySet()) {
            if (!ALLOWED_MAINTENANCE_KEYS.contains(key)) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.FORBIDDEN_FIELD_VIOLATION,
                        "maintenance contains forbidden or unsupported field '" + key + "' (FR-3.14)"
                );
            }
        }
        boolean enabled = false;
        JsonValue enVal = obj.get("enabled");
        if (enVal != null && !(enVal instanceof JsonValue.JsonNull)) {
            if (!(enVal instanceof JsonValue.JsonBoolean bool)) {
                throw payloadError("'maintenance.enabled' must be a boolean");
            }
            enabled = bool.value();
        }
        Map<String, String> message = parseLocalizedMap(obj.get("message"), "maintenance.message");
        Optional<String> eta = Optional.empty();
        JsonValue etaVal = obj.get("eta");
        if (etaVal != null && !(etaVal instanceof JsonValue.JsonNull)) {
            if (!(etaVal instanceof JsonValue.JsonString etaStr)) {
                throw payloadError("'maintenance.eta' must be a string");
            }
            if (!etaStr.value().isBlank()) {
                eta = Optional.of(etaStr.value().trim());
            }
        }
        return Optional.of(new MaintenanceStatus(enabled, message, eta));
    }

    private static Map<String, String> parseLocalizedMap(JsonValue val, String fieldPath) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw payloadError("'" + fieldPath + "' must be an object mapping locale to text");
        }
        Map<String, String> result = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            if (!(entry.getValue() instanceof JsonValue.JsonString str)) {
                throw payloadError("'" + fieldPath + "." + entry.getKey() + "' must be a string");
            }
            result.put(entry.getKey(), str.value());
        }
        return result;
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key) {
        return requireNonBlankString(obj, key, key);
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key, String path) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString str) || str.value().isBlank()) {
            throw payloadError("Missing or blank required string field '" + path + "'");
        }
        return str.value();
    }

    private static HandshakeVerificationException payloadError(String message) {
        return new HandshakeVerificationException(HandshakeVerificationException.ErrorCode.INVALID_PAYLOAD, message);
    }

    private static HandshakeVerificationException payloadError(String message, Throwable cause) {
        return new HandshakeVerificationException(HandshakeVerificationException.ErrorCode.INVALID_PAYLOAD, message, cause);
    }
}
