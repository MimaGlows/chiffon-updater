package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.core.handshake.LiveNotice;
import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.security.SaltedSecretHash;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Manages persistent server identity (Key B keypair, salted admin token hash), handshake release state
 * ({@code handshake-state.json}), and independent runtime operational overrides ({@code runtime-state.json})
 * in {@code dataDir} (FR-3.13, FR-3.17, FR-3.18).
 *
 * <p>Never modifies or overwrites the maintainer's {@code config/chiffon-updater-server.json}.
 */
public final class ServerStateStore {
    public static final String KEY_B_PRIV_FILE = "key-b.priv";
    public static final String KEY_B_PUB_FILE = "key-b.pub";
    public static final String ADMIN_TOKEN_HASH_FILE = "admin-token.json";
    public static final String STATE_FILE = "handshake-state.json";
    public static final String RUNTIME_STATE_FILE = "runtime-state.json";

    public record BootstrapResult(
            KeyPair keyB,
            SaltedSecretHash adminTokenHash,
            Optional<String> oneTimeAdminToken,
            boolean generatedNewKeyB
    ) {
    }

    public record PersistedState(
            String version,
            String channel,
            String releaseSha256,
            String publishedRaw,
            Optional<LiveNotice> liveNotice,
            Optional<Instant> liveNoticeExpiresAt,
            boolean downloadAuthRequired,
            Optional<SaltedSecretHash> passcodeHash,
            Map<String, String> downloadAuthHint,
            MaintenanceStatus maintenance,
            Optional<HandshakePayload.PreviousReleaseRef> previousRelease
    ) {
        public static final PersistedState EMPTY = new PersistedState(
                null, null, null, null, Optional.empty(), Optional.empty(), false, Optional.empty(), Map.of(), MaintenanceStatus.DISABLED, Optional.empty()
        );

        public PersistedState {
            maintenance = maintenance != null ? maintenance : MaintenanceStatus.DISABLED;
            previousRelease = Objects.requireNonNullElse(previousRelease, Optional.empty());
        }

        public PersistedState(
                String version,
                String channel,
                String releaseSha256,
                String publishedRaw,
                Optional<LiveNotice> liveNotice,
                Optional<Instant> liveNoticeExpiresAt,
                boolean downloadAuthRequired,
                Optional<SaltedSecretHash> passcodeHash,
                Map<String, String> downloadAuthHint,
                MaintenanceStatus maintenance
        ) {
            this(
                    version,
                    channel,
                    releaseSha256,
                    publishedRaw,
                    liveNotice,
                    liveNoticeExpiresAt,
                    downloadAuthRequired,
                    passcodeHash,
                    downloadAuthHint,
                    maintenance,
                    Optional.empty()
            );
        }

        public PersistedState(
                String version,
                String channel,
                String releaseSha256,
                String publishedRaw,
                Optional<LiveNotice> liveNotice,
                Optional<Instant> liveNoticeExpiresAt,
                boolean downloadAuthRequired,
                Optional<SaltedSecretHash> passcodeHash,
                Map<String, String> downloadAuthHint
        ) {
            this(
                    version,
                    channel,
                    releaseSha256,
                    publishedRaw,
                    liveNotice,
                    liveNoticeExpiresAt,
                    downloadAuthRequired,
                    passcodeHash,
                    downloadAuthHint,
                    MaintenanceStatus.DISABLED
            );
        }

        public PersistedState(
                String version,
                String channel,
                String releaseSha256,
                String publishedRaw,
                Optional<LiveNotice> liveNotice,
                boolean downloadAuthRequired,
                Optional<SaltedSecretHash> passcodeHash,
                Map<String, String> downloadAuthHint
        ) {
            this(
                    version,
                    channel,
                    releaseSha256,
                    publishedRaw,
                    liveNotice,
                    Optional.empty(),
                    downloadAuthRequired,
                    passcodeHash,
                    downloadAuthHint,
                    MaintenanceStatus.DISABLED
            );
        }

        public boolean hasPublishedRelease() {
            return version != null && channel != null && releaseSha256 != null && publishedRaw != null;
        }

        public boolean isLiveNoticeExpired(Instant now) {
            return liveNotice.isPresent()
                    && liveNoticeExpiresAt.isPresent()
                    && !now.isBefore(liveNoticeExpiresAt.get());
        }

        public Optional<DownloadAuthDescriptor> downloadAuthDescriptor() {
            if (!downloadAuthRequired && downloadAuthHint.isEmpty()) {
                return Optional.empty();
            }
            return Optional.of(new DownloadAuthDescriptor(downloadAuthRequired, downloadAuthHint));
        }

        public Optional<MaintenanceStatus> maintenanceForPayload() {
            if (maintenance == null || (!maintenance.enabled() && maintenance.message().isEmpty() && maintenance.eta().isEmpty())) {
                return Optional.empty();
            }
            return Optional.of(maintenance);
        }

        public HandshakePayload toHandshakePayload() {
            return toHandshakePayload(Instant.now().getEpochSecond(), false);
        }

        public HandshakePayload toHandshakePayload(long nowEpochSec) {
            return toHandshakePayload(nowEpochSec, false);
        }

        public HandshakePayload toHandshakePayload(long nowEpochSec, boolean emitPreviousRelease) {
            if (!hasPublishedRelease()) {
                throw new IllegalStateException("No release has been published to handshake server yet");
            }
            Optional<HandshakePayload.PreviousReleaseRef> activePrevious = emitPreviousRelease
                    ? previousRelease.filter(prev -> nowEpochSec < prev.expiresAtEpochSec())
                    : Optional.empty();
            return new HandshakePayload(
                    HandshakePayload.CURRENT_SCHEMA_VERSION,
                    version,
                    channel,
                    releaseSha256,
                    publishedRaw,
                    OffsetDateTime.parse(publishedRaw),
                    liveNotice,
                    downloadAuthDescriptor(),
                    Optional.empty(),
                    Optional.empty(),
                    Optional.empty(),
                    maintenanceForPayload(),
                    activePrevious
            );
        }
    }

    private final Path dataDir;

    public ServerStateStore(Path dataDir) {
        this.dataDir = Objects.requireNonNull(dataDir, "dataDir").toAbsolutePath().normalize();
    }

    public Path dataDir() {
        return dataDir;
    }

    public Path runtimeStateFilePath() {
        return dataDir.resolve(RUNTIME_STATE_FILE);
    }

    /**
     * Loads or generates Key B and salted admin token hash on first run.
     * Enforces FR-3.13: rejects startup if Key B matches any trusted Key A public key.
     */
    public BootstrapResult initializeOrLoadIdentity(List<TrustedKey> keyATrustedKeys, PrintStream bootstrapOut)
            throws IOException {
        Files.createDirectories(dataDir);

        Path privFile = dataDir.resolve(KEY_B_PRIV_FILE);
        Path pubFile = dataDir.resolve(KEY_B_PUB_FILE);
        KeyPair keyB;
        boolean generatedKeyB = false;

        if (Files.exists(privFile) && Files.exists(pubFile)) {
            PrivateKey priv = Ed25519Keys.decodePrivateKeyBase64(Files.readString(privFile, StandardCharsets.UTF_8));
            PublicKey pub = Ed25519Keys.decodePublicKeyBase64(Files.readString(pubFile, StandardCharsets.UTF_8));
            keyB = new KeyPair(pub, priv);
        } else {
            keyB = Ed25519Keys.generateKeyPair();
            AtomicFileOps.writeAtomically(
                    privFile,
                    (Ed25519Keys.encodePrivateKeyBase64(keyB.getPrivate()) + "\n").getBytes(StandardCharsets.UTF_8)
            );
            restrictOwnerOnlyBestEffort(privFile);
            AtomicFileOps.writeAtomically(
                    pubFile,
                    (Ed25519Keys.encodePublicKeyBase64(keyB.getPublic()) + "\n").getBytes(StandardCharsets.UTF_8)
            );
            generatedKeyB = true;
        }

        // FR-3.13: Key B MUST NEVER equal any Key A release public key
        for (TrustedKey keyA : keyATrustedKeys) {
            if (Ed25519Keys.samePublicKey(keyA.publicKey(), keyB.getPublic())) {
                throw new IllegalStateException(
                        "Key B public key collides with trusted Key A '" + keyA.keyId() + "' (FR-3.13 violation)");
            }
        }

        Path adminFile = dataDir.resolve(ADMIN_TOKEN_HASH_FILE);
        SaltedSecretHash adminTokenHash;
        Optional<String> oneTimeToken = Optional.empty();

        if (Files.exists(adminFile)) {
            JsonValue.JsonObject obj = StrictJsonParser.parseObject(Files.readAllBytes(adminFile));
            adminTokenHash = SaltedSecretHash.fromJson(obj);
        } else {
            String rawToken = SaltedSecretHash.generateRandomToken();
            adminTokenHash = SaltedSecretHash.hashHighEntropyToken(rawToken);
            AtomicFileOps.writeAtomically(adminFile, JsonWriter.writePrettyBytes(adminTokenHash.toJson()));
            restrictOwnerOnlyBestEffort(adminFile);
            oneTimeToken = Optional.of(rawToken);
        }

        if (bootstrapOut != null) {
            String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyB.getPublic());
            String fp64 = Ed25519Keys.fingerprint(keyB.getPublic());
            String fp16 = Ed25519Keys.shortFingerprint(keyB.getPublic());
            bootstrapOut.println("[Chiffon HandshakeServer] Key B (" + (generatedKeyB ? "generated" : "loaded") + "):");
            bootstrapOut.println("  verify_public_key : " + pubB64);
            bootstrapOut.println("  fingerprint_16    : " + fp16);
            bootstrapOut.println("  fingerprint_64    : " + fp64);
            bootstrapOut.println("[IMPORTANT] Back up '" + dataDir + "' (especially '" + KEY_B_PRIV_FILE
                    + "') securely! Losing Key B will break clients pinned to verify_required=true.");
            if (oneTimeToken.isPresent()) {
                bootstrapOut.println("[Chiffon HandshakeServer] One-time admin token (save securely; only salted hash is stored):");
                bootstrapOut.println("  admin_token       : " + oneTimeToken.get());
            }
        }

        return new BootstrapResult(keyB, adminTokenHash, oneTimeToken, generatedKeyB);
    }

    /**
     * Rotates ONLY {@code admin-token.json} and returns the new one-time plaintext token while strictly
     * preserving existing Key B ({@code key-b.priv} / {@code key-b.pub}) untouched (F-01 / F-08).
     */
    public String resetAdminToken(List<TrustedKey> keyATrustedKeys, PrintStream out) throws IOException {
        Files.createDirectories(dataDir);
        // Ensure Key B exists/loads cleanly without touching it
        BootstrapResult existing = initializeOrLoadIdentity(keyATrustedKeys, null);

        String newToken = SaltedSecretHash.generateRandomToken();
        SaltedSecretHash newHash = SaltedSecretHash.hashHighEntropyToken(newToken);
        Path adminFile = dataDir.resolve(ADMIN_TOKEN_HASH_FILE);
        AtomicFileOps.writeAtomically(adminFile, JsonWriter.writePrettyBytes(newHash.toJson()));
        restrictOwnerOnlyBestEffort(adminFile);

        if (out != null) {
            out.println("[Chiffon Server] Admin token rotated (Key B preserved intact: fp16="
                    + Ed25519Keys.shortFingerprint(existing.keyB().getPublic()) + ")");
            out.println("  new_admin_token : " + newToken);
            out.println("  NOTE: Restart chiffon-server if it is already running so the new hash takes effect.");
        }
        return newToken;
    }

    /**
     * Generates a fresh Key B keypair, preserves the previous public key in {@code key-b.pub.previous},
     * enforces FR-3.13 separation from Key A, and prints both old and new public keys + fingerprints
     * for zero-downtime {@code verify_public_keys} client rollout (F-01, Batch 4).
     */
    public KeyPair rotateKeyB(List<TrustedKey> keyATrustedKeys, PrintStream out) throws IOException {
        Files.createDirectories(dataDir);
        Path privFile = dataDir.resolve(KEY_B_PRIV_FILE);
        Path pubFile = dataDir.resolve(KEY_B_PUB_FILE);
        Path prevPubFile = dataDir.resolve(KEY_B_PUB_FILE + ".previous");

        PublicKey oldPub = null;
        if (Files.isRegularFile(pubFile)) {
            oldPub = Ed25519Keys.decodePublicKeyBase64(Files.readString(pubFile, StandardCharsets.UTF_8));
            AtomicFileOps.writeAtomically(
                    prevPubFile,
                    (Ed25519Keys.encodePublicKeyBase64(oldPub) + "\n").getBytes(StandardCharsets.UTF_8)
            );
        }

        KeyPair newKeyB = Ed25519Keys.generateKeyPair();
        for (TrustedKey keyA : keyATrustedKeys) {
            if (Ed25519Keys.samePublicKey(keyA.publicKey(), newKeyB.getPublic())) {
                throw new IllegalStateException("Generated Key B collided with Key A '" + keyA.keyId() + "'");
            }
        }
        AtomicFileOps.writeAtomically(
                privFile,
                (Ed25519Keys.encodePrivateKeyBase64(newKeyB.getPrivate()) + "\n").getBytes(StandardCharsets.UTF_8)
        );
        restrictOwnerOnlyBestEffort(privFile);
        AtomicFileOps.writeAtomically(
                pubFile,
                (Ed25519Keys.encodePublicKeyBase64(newKeyB.getPublic()) + "\n").getBytes(StandardCharsets.UTF_8)
        );

        if (out != null) {
            String newPubB64 = Ed25519Keys.encodePublicKeyBase64(newKeyB.getPublic());
            out.println("[Chiffon Server] Key B rotated successfully:");
            if (oldPub != null) {
                out.println("  old_verify_public_key : " + Ed25519Keys.encodePublicKeyBase64(oldPub)
                        + " (fp16=" + Ed25519Keys.shortFingerprint(oldPub) + ", saved to " + prevPubFile.getFileName() + ")");
            }
            out.println("  new_verify_public_key : " + newPubB64
                    + " (fp16=" + Ed25519Keys.shortFingerprint(newKeyB.getPublic()) + ")");
            out.println("  Rollout tip: publish verify_public_keys: [old, new] to clients before restarting chiffon-server.");
        }
        return newKeyB;
    }

    public PersistedState loadState() throws IOException {
        Path file = dataDir.resolve(STATE_FILE);
        String version = null;
        String channel = null;
        String releaseSha256 = null;
        String publishedRaw = null;
        Optional<LiveNotice> liveNotice = Optional.empty();
        Optional<Instant> liveNoticeExpiresAt = Optional.empty();
        boolean authRequired = false;
        Optional<SaltedSecretHash> passcodeHash = Optional.empty();
        Map<String, String> hint = Map.of();
        MaintenanceStatus maintenance = MaintenanceStatus.DISABLED;
        Optional<HandshakePayload.PreviousReleaseRef> previousRelease = Optional.empty();

        if (Files.exists(file)) {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(file));
            version = optString(root, "version");
            channel = optString(root, "channel");
            releaseSha256 = optString(root, "release_sha256");
            publishedRaw = optString(root, "published");
            liveNotice = parseLiveNotice(root.get("live_notice"));
            liveNoticeExpiresAt = parseInstant(root.get("live_notice_expires_at"));
            if (root.get("download_auth") instanceof JsonValue.JsonObject authObj) {
                if (authObj.get("required") instanceof JsonValue.JsonBoolean b) {
                    authRequired = b.value();
                }
                if (authObj.get("passcode_hash") instanceof JsonValue.JsonObject hashObj) {
                    passcodeHash = Optional.of(SaltedSecretHash.fromJson(hashObj));
                }
                hint = parseStringMap(authObj.get("hint"));
            }
            if (root.members().containsKey("maintenance")) {
                maintenance = parseMaintenance(root.get("maintenance"));
            }
            if (root.get("previous_release") instanceof JsonValue.JsonObject prevObj) {
                previousRelease = parsePreviousRelease(prevObj);
            }
        }

        // Overlay runtime-state.json (written by WebUI / runtime notice, maintenance & auth-config updates)
        Path runtimeFile = runtimeStateFilePath();
        if (Files.exists(runtimeFile)) {
            JsonValue.JsonObject rt = StrictJsonParser.parseObject(Files.readAllBytes(runtimeFile));
            if (rt.members().containsKey("live_notice")) {
                liveNotice = parseLiveNotice(rt.get("live_notice"));
                liveNoticeExpiresAt = parseInstant(rt.get("live_notice_expires_at"));
            }
            if (rt.get("download_auth") instanceof JsonValue.JsonObject authObj) {
                if (authObj.get("required") instanceof JsonValue.JsonBoolean b) {
                    authRequired = b.value();
                }
                if (authObj.members().containsKey("passcode_hash")) {
                    if (authObj.get("passcode_hash") instanceof JsonValue.JsonObject hashObj) {
                        passcodeHash = Optional.of(SaltedSecretHash.fromJson(hashObj));
                    } else {
                        passcodeHash = Optional.empty();
                    }
                }
                hint = parseStringMap(authObj.get("hint"));
            }
            if (rt.members().containsKey("maintenance")) {
                maintenance = parseMaintenance(rt.get("maintenance"));
            }
        }

        PersistedState state = new PersistedState(
                version,
                channel,
                releaseSha256,
                publishedRaw,
                liveNotice,
                liveNoticeExpiresAt,
                authRequired,
                passcodeHash,
                hint,
                maintenance,
                previousRelease
        );
        if (state.hasPublishedRelease()) {
            HandshakeVerifier.parseAndValidatePayload(state.toHandshakePayload().toUtf8Bytes());
        }
        return state;
    }

    public void saveState(PersistedState state) throws IOException {
        Objects.requireNonNull(state, "state");
        Files.createDirectories(dataDir);
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(1));
        if (state.version() != null) {
            root.put("version", new JsonValue.JsonString(state.version()));
        }
        if (state.channel() != null) {
            root.put("channel", new JsonValue.JsonString(state.channel()));
        }
        if (state.releaseSha256() != null) {
            root.put("release_sha256", new JsonValue.JsonString(state.releaseSha256()));
        }
        if (state.publishedRaw() != null) {
            root.put("published", new JsonValue.JsonString(state.publishedRaw()));
        }
        state.liveNotice().ifPresent(n -> root.put("live_notice", n.toJson()));
        state.liveNoticeExpiresAt().ifPresent(exp -> root.put("live_notice_expires_at", new JsonValue.JsonString(exp.toString())));
        root.put("download_auth", buildDownloadAuthJson(state));
        root.put("maintenance", state.maintenance().toJson());
        state.previousRelease().ifPresent(prev -> root.put("previous_release", prev.toJson()));

        Path stateFile = dataDir.resolve(STATE_FILE);
        AtomicFileOps.writeAtomically(stateFile, JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root)));
        restrictOwnerOnlyBestEffort(stateFile);
    }

    /**
     * Atomically persists operational runtime state (live_notice + expiry + download_auth + maintenance) to
     * {@code <dataDir>/runtime-state.json} without ever modifying {@code config/chiffon-updater-server.json}.
     */
    public void saveRuntimeState(PersistedState state) throws IOException {
        Objects.requireNonNull(state, "state");
        Files.createDirectories(dataDir);
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(1));
        root.put("live_notice", state.liveNotice().map(LiveNotice::toJson).map(v -> (JsonValue) v).orElse(JsonValue.JsonNull.INSTANCE));
        root.put("live_notice_expires_at", state.liveNoticeExpiresAt()
                .map(exp -> (JsonValue) new JsonValue.JsonString(exp.toString()))
                .orElse(JsonValue.JsonNull.INSTANCE));
        root.put("download_auth", buildDownloadAuthJson(state));
        root.put("maintenance", state.maintenance().toJson());
        state.previousRelease().ifPresent(prev -> root.put("previous_release", prev.toJson()));

        Path runtimeFile = runtimeStateFilePath();
        AtomicFileOps.writeAtomically(runtimeFile, JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root)));
        restrictOwnerOnlyBestEffort(runtimeFile);
    }

    private static Optional<HandshakePayload.PreviousReleaseRef> parsePreviousRelease(JsonValue.JsonObject obj) {
        String prevVer = optString(obj, "version");
        String prevSha = optString(obj, "release_sha256");
        JsonValue expVal = obj.get("expires_at");
        if (prevVer == null || prevSha == null || !(expVal instanceof JsonValue.JsonNumber n) || !n.isInteger()) {
            return Optional.empty();
        }
        try {
            long exp = n.asLongExact();
            if (exp <= 0L) {
                return Optional.empty();
            }
            return Optional.of(new HandshakePayload.PreviousReleaseRef(prevVer, prevSha, exp));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static MaintenanceStatus parseMaintenance(JsonValue val) {
        if (!(val instanceof JsonValue.JsonObject obj)) {
            return MaintenanceStatus.DISABLED;
        }
        boolean enabled = obj.get("enabled") instanceof JsonValue.JsonBoolean b && b.value();
        Map<String, String> message = parseStringMap(obj.get("message"));
        String eta = optString(obj, "eta");
        return MaintenanceStatus.of(enabled, message, eta);
    }

    private static JsonValue.JsonObject buildDownloadAuthJson(PersistedState state) {
        Map<String, JsonValue> authObj = new LinkedHashMap<>();
        authObj.put("required", new JsonValue.JsonBoolean(state.downloadAuthRequired()));
        state.passcodeHash().ifPresent(h -> authObj.put("passcode_hash", h.toJson()));
        Map<String, JsonValue> hintObj = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : state.downloadAuthHint().entrySet()) {
            hintObj.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
        }
        authObj.put("hint", new JsonValue.JsonObject(hintObj));
        return new JsonValue.JsonObject(authObj);
    }

    private static Optional<LiveNotice> parseLiveNotice(JsonValue val) {
        if (!(val instanceof JsonValue.JsonObject noticeObj)) {
            return Optional.empty();
        }
        String id = optString(noticeObj, "id");
        String nPub = optString(noticeObj, "published");
        if (id == null || nPub == null) {
            return Optional.empty();
        }
        return Optional.of(new LiveNotice(
                id,
                nPub,
                OffsetDateTime.parse(nPub),
                parseStringMap(noticeObj.get("title")),
                parseStringMap(noticeObj.get("body"))
        ));
    }

    private static Optional<Instant> parseInstant(JsonValue val) {
        if (val instanceof JsonValue.JsonString s && !s.value().isBlank()) {
            return Optional.of(Instant.parse(s.value().trim()));
        }
        return Optional.empty();
    }

    private static String optString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonString s && !s.value().isBlank()) ? s.value() : null;
    }

    private static Map<String, String> parseStringMap(JsonValue val) {
        if (!(val instanceof JsonValue.JsonObject obj)) {
            return Map.of();
        }
        Map<String, String> res = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
            if (e.getValue() instanceof JsonValue.JsonString s) {
                res.put(e.getKey(), s.value());
            }
        }
        return Map.copyOf(res);
    }

    private static void restrictOwnerOnlyBestEffort(Path path) {
        try {
            Files.setPosixFilePermissions(path, Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
            ));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows / non-POSIX filesystems
        }
    }
}
