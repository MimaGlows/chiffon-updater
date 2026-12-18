package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.launcher.LauncherManifest;
import dev.chiffonupdater.core.launcher.LauncherManifestParser;
import dev.chiffonupdater.core.launcher.VerifiedLauncherManifest;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.security.PublicKey;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Verifies the complete offline signature chain (§3.2):
 * {@code release.json (raw bytes) + release.json.sig -> pack.toml (raw bytes sha256) -> index.toml (raw bytes sha256)}.
 *
 * <p>Signature verification is ALWAYS executed on the exact untouched wire bytes of {@code release.json}
 * before any parsed manifest data is trusted (FR-3.1, FR-3.2, FR-3.3, A21, A33).
 */
public final class SignatureChainVerifier {
    private final PathSafetyPolicy pathSafetyPolicy;

    public SignatureChainVerifier() {
        this(new PathSafetyPolicy());
    }

    public SignatureChainVerifier(PathSafetyPolicy pathSafetyPolicy) {
        this.pathSafetyPolicy = Objects.requireNonNull(pathSafetyPolicy, "pathSafetyPolicy");
    }

    /**
     * Stage 1: Verify {@code release.json} raw bytes against {@code signatureBase64} using the key matching
     * {@code key_id} in {@code config.trustedKeys()}, then validate the parsed {@link ReleaseManifest}.
     */
    public VerifiedRelease verifyRelease(byte[] rawReleaseBytes, String signatureBase64, UpdaterConfig config) {
        Objects.requireNonNull(config, "config");
        return verifyRelease(rawReleaseBytes, signatureBase64, config, config.createUrlValidator());
    }

    /**
     * Stage 1 overload using an explicit {@link UrlValidator} while deriving the trusted key ring,
     * expected channel, and expected pack ID from {@code config}.
     *
     * <p>Callers that need deterministic offline validation (for example, unit tests whose fixture
     * hostnames do not exist in DNS) can supply a validator with an injected DNS resolver; production
     * callers should keep using {@link #verifyRelease(byte[], String, UpdaterConfig)} so the
     * SSRF/DNS checks stay enabled.
     */
    public VerifiedRelease verifyRelease(
            byte[] rawReleaseBytes,
            String signatureBase64,
            UpdaterConfig config,
            UrlValidator urlValidator
    ) {
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(urlValidator, "urlValidator");
        return verifyRelease(
                rawReleaseBytes,
                signatureBase64,
                config.trustedKeyRing(),
                urlValidator,
                config.channel(),
                config.packId().orElse(null)
        );
    }

    /**
     * Stage 1 overload accepting an explicit {@link TrustedKeyRing}, {@link UrlValidator}, and optional
     * {@code expectedChannel} (pass {@code null} to accept any valid channel declared by the signed manifest).
     */
    public VerifiedRelease verifyRelease(
            byte[] rawReleaseBytes,
            String signatureBase64,
            TrustedKeyRing keyRing,
            UrlValidator urlValidator,
            String expectedChannel
    ) {
        return verifyRelease(rawReleaseBytes, signatureBase64, keyRing, urlValidator, expectedChannel, null);
    }

    /**
     * Stage 1 overload also enforcing optional {@code expectedPackId} cross-pack isolation (F-02).
     */
    public VerifiedRelease verifyRelease(
            byte[] rawReleaseBytes,
            String signatureBase64,
            TrustedKeyRing keyRing,
            UrlValidator urlValidator,
            String expectedChannel,
            String expectedPackId
    ) {
        Objects.requireNonNull(rawReleaseBytes, "rawReleaseBytes");
        Objects.requireNonNull(keyRing, "keyRing");
        Objects.requireNonNull(urlValidator, "urlValidator");

        JsonValue.JsonObject parsedRoot;
        try {
            parsedRoot = StrictJsonParser.parseObject(rawReleaseBytes);
        } catch (JsonParseException e) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.RELEASE_SIGNATURE,
                    SignatureChainException.ErrorCode.INVALID_RELEASE_JSON,
                    "release.json is not valid JSON: " + e.getMessage(),
                    e
            );
        }

        // Read-only extraction of key_id ONLY; rawReleaseBytes is passed untouched to Ed25519Verifier
        String keyId = null;
        JsonValue keyIdVal = parsedRoot.get("key_id");
        if (keyIdVal instanceof JsonValue.JsonString keyIdStr) {
            keyId = keyIdStr.value();
        }

        SignatureVerificationResult audit = keyRing.verifyWithKeyId(keyId, rawReleaseBytes, signatureBase64);
        if (!audit.valid()) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.RELEASE_SIGNATURE,
                    SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED,
                    audit.detail(),
                    audit
            );
        }

        TrustedKey signingKey = keyRing.findByKeyId(keyId)
                .orElseThrow(() -> new IllegalStateException("Verified key_id disappeared from keyring"));

        // Signature verified: now validate manifest fields and URL policy
        ReleaseManifest manifest = ReleaseManifestParser.parse(parsedRoot, urlValidator);
        if (expectedChannel != null && !expectedChannel.isBlank() && !manifest.channel().equals(expectedChannel)) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.RELEASE_MANIFEST,
                    SignatureChainException.ErrorCode.CHANNEL_MISMATCH,
                    "Release channel '" + manifest.channel() + "' does not match configured channel '" + expectedChannel + "'"
            );
        }
        if (expectedPackId != null && !expectedPackId.isBlank()) {
            String actualPackId = manifest.packId().orElse(null);
            if (!expectedPackId.equals(actualPackId)) {
                throw new SignatureChainException(
                        SignatureChainException.ChainStage.RELEASE_MANIFEST,
                        SignatureChainException.ErrorCode.PACK_ID_MISMATCH,
                        "Release pack_id '" + (actualPackId != null ? actualPackId : "<missing>")
                                + "' does not match configured pack_id '" + expectedPackId + "'"
                );
            }
        }

        return new VerifiedRelease(manifest, rawReleaseBytes, audit.payloadSha256(), signingKey, audit);
    }

    /**
     * Stage 2: Verify {@code pack.toml} raw bytes SHA-256 against {@code release.json}'s {@code pack.sha256},
     * then parse and validate {@code [index]} metadata.
     */
    public VerifiedPackToml verifyPackToml(VerifiedRelease verifiedRelease, byte[] rawPackTomlBytes) {
        Objects.requireNonNull(verifiedRelease, "verifiedRelease");
        Objects.requireNonNull(rawPackTomlBytes, "rawPackTomlBytes");

        String expectedSha256 = verifiedRelease.manifest().pack().sha256();
        String actualSha256 = HashUtil.sha256Hex(rawPackTomlBytes);
        if (!HashUtil.constantTimeEqualsHex(expectedSha256, actualSha256)) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.PACK_TOML,
                    SignatureChainException.ErrorCode.PACK_HASH_MISMATCH,
                    "pack.toml SHA-256 mismatch: expected " + expectedSha256 + " but got " + actualSha256,
                    expectedSha256,
                    actualSha256
            );
        }

        PackTomlIndexInfo indexInfo = PackTomlParser.parse(rawPackTomlBytes);
        if (!"sha256".equals(indexInfo.hashFormat().toLowerCase(Locale.ROOT))) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.PACK_TOML,
                    SignatureChainException.ErrorCode.UNSUPPORTED_INDEX_HASH_FORMAT,
                    "pack.toml index.hash-format must be 'sha256', got '" + indexInfo.hashFormat() + "'"
            );
        }
        if (!HashUtil.isValidSha256Hex(indexInfo.hash())) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.PACK_TOML,
                    SignatureChainException.ErrorCode.INVALID_PACK_TOML,
                    "pack.toml index.hash is not a valid 64-character SHA-256 hex digest"
            );
        }

        String normalizedIndexFile;
        try {
            normalizedIndexFile = pathSafetyPolicy.validateManifestRelativePath(indexInfo.file());
        } catch (SecurityPolicyException e) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.PACK_TOML,
                    SignatureChainException.ErrorCode.INVALID_INDEX_PATH,
                    "pack.toml index.file rejected by path safety policy: " + e.getMessage(),
                    e
            );
        }

        PackTomlIndexInfo normalizedInfo = new PackTomlIndexInfo(
                normalizedIndexFile,
                "sha256",
                HashUtil.normalizeSha256Hex(indexInfo.hash()),
                indexInfo.packName(),
                indexInfo.packVersion(),
                indexInfo.packFormat(),
                indexInfo.versions()
        );
        return new VerifiedPackToml(normalizedInfo, rawPackTomlBytes, actualSha256);
    }

    /**
     * Stage 3: Verify {@code index.toml} raw bytes SHA-256 against {@code pack.toml}'s {@code index.hash}.
     */
    public VerifiedIndexToml verifyIndexToml(VerifiedPackToml verifiedPackToml, byte[] rawIndexTomlBytes) {
        Objects.requireNonNull(verifiedPackToml, "verifiedPackToml");
        Objects.requireNonNull(rawIndexTomlBytes, "rawIndexTomlBytes");

        String expectedSha256 = verifiedPackToml.indexInfo().hash();
        String actualSha256 = HashUtil.sha256Hex(rawIndexTomlBytes);
        if (!HashUtil.constantTimeEqualsHex(expectedSha256, actualSha256)) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.INDEX_TOML,
                    SignatureChainException.ErrorCode.INDEX_HASH_MISMATCH,
                    "index.toml SHA-256 mismatch: expected " + expectedSha256 + " but got " + actualSha256,
                    expectedSha256,
                    actualSha256
            );
        }

        return new VerifiedIndexToml(verifiedPackToml.indexInfo().file(), rawIndexTomlBytes, actualSha256);
    }

    /**
     * Verifies L0 {@code chiffon-launcher.json} exact untouched raw bytes against {@code signatureBase64}
     * using {@code keyRing} (matched via read-only {@code key_id}), then validates URLs and schema.
     */
    public VerifiedLauncherManifest verifyLauncherManifest(
            byte[] rawLauncherBytes,
            String signatureBase64,
            TrustedKeyRing keyRing,
            UrlValidator urlValidator
    ) {
        return verifyLauncherManifest(rawLauncherBytes, signatureBase64, keyRing, urlValidator, false);
    }

    /**
     * Verifies L0 {@code chiffon-launcher.json} raw bytes against a pinned Key A {@link PublicKey}.
     */
    public VerifiedLauncherManifest verifyLauncherManifest(
            byte[] rawLauncherBytes,
            String signatureBase64,
            PublicKey pinnedKeyA,
            UrlValidator urlValidator
    ) {
        Objects.requireNonNull(rawLauncherBytes, "rawLauncherBytes");
        Objects.requireNonNull(pinnedKeyA, "pinnedKeyA");
        Objects.requireNonNull(urlValidator, "urlValidator");

        JsonValue.JsonObject parsedRoot = parseLauncherJsonObject(rawLauncherBytes);
        String keyId = extractKeyId(parsedRoot);
        if (keyId == null || keyId.isBlank()) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.LAUNCHER_SIGNATURE,
                    SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED,
                    "chiffon-launcher.json is missing required string field 'key_id'"
            );
        }
        TrustedKeyRing singleKeyRing = new TrustedKeyRing(List.of(TrustedKey.of(keyId, pinnedKeyA)));
        return verifyLauncherManifest(rawLauncherBytes, signatureBase64, singleKeyRing, urlValidator, false);
    }

    public VerifiedLauncherManifest verifyLauncherManifest(
            byte[] rawLauncherBytes,
            String signatureBase64,
            TrustedKeyRing keyRing,
            UrlValidator urlValidator,
            boolean enforceSsrfOnExternalLinks
    ) {
        Objects.requireNonNull(rawLauncherBytes, "rawLauncherBytes");
        Objects.requireNonNull(keyRing, "keyRing");
        Objects.requireNonNull(urlValidator, "urlValidator");

        JsonValue.JsonObject parsedRoot = parseLauncherJsonObject(rawLauncherBytes);
        String keyId = extractKeyId(parsedRoot);

        // Mandatory raw-byte Ed25519 signature check BEFORE trusting any parsed field
        SignatureVerificationResult audit = keyRing.verifyWithKeyId(keyId, rawLauncherBytes, signatureBase64);
        if (!audit.valid()) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.LAUNCHER_SIGNATURE,
                    SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED,
                    audit.detail(),
                    audit
            );
        }

        TrustedKey signingKey = keyRing.findByKeyId(keyId)
                .orElseThrow(() -> new IllegalStateException("Verified key_id disappeared from keyring"));

        LauncherManifest manifest = LauncherManifestParser.parse(parsedRoot, urlValidator, enforceSsrfOnExternalLinks);
        return new VerifiedLauncherManifest(manifest, rawLauncherBytes, audit.payloadSha256(), signingKey, audit);
    }

    private static JsonValue.JsonObject parseLauncherJsonObject(byte[] rawLauncherBytes) {
        try {
            return StrictJsonParser.parseObject(rawLauncherBytes);
        } catch (JsonParseException e) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.LAUNCHER_SIGNATURE,
                    SignatureChainException.ErrorCode.INVALID_LAUNCHER_JSON,
                    "chiffon-launcher.json is not valid JSON: " + e.getMessage(),
                    e
            );
        }
    }

    private static String extractKeyId(JsonValue.JsonObject root) {
        JsonValue keyIdVal = root.get("key_id");
        return (keyIdVal instanceof JsonValue.JsonString s) ? s.value() : null;
    }

    /**
     * Runs the complete offline verification chain end-to-end.
     */
    public VerifiedSignatureChain verifyChain(
            byte[] rawReleaseBytes,
            String signatureBase64,
            byte[] rawPackTomlBytes,
            byte[] rawIndexTomlBytes,
            UpdaterConfig config
    ) {
        Objects.requireNonNull(config, "config");
        return verifyChain(
                rawReleaseBytes,
                signatureBase64,
                rawPackTomlBytes,
                rawIndexTomlBytes,
                config,
                config.createUrlValidator()
        );
    }

    /**
     * End-to-end verification overload accepting an explicit {@link UrlValidator} for the
     * {@code release.json} URL policy step. See {@link #verifyRelease(byte[], String, UpdaterConfig, UrlValidator)}.
     */
    public VerifiedSignatureChain verifyChain(
            byte[] rawReleaseBytes,
            String signatureBase64,
            byte[] rawPackTomlBytes,
            byte[] rawIndexTomlBytes,
            UpdaterConfig config,
            UrlValidator urlValidator
    ) {
        VerifiedRelease release = verifyRelease(rawReleaseBytes, signatureBase64, config, urlValidator);
        VerifiedPackToml packToml = verifyPackToml(release, rawPackTomlBytes);
        VerifiedIndexToml indexToml = verifyIndexToml(packToml, rawIndexTomlBytes);
        return new VerifiedSignatureChain(release, packToml, indexToml);
    }
}
