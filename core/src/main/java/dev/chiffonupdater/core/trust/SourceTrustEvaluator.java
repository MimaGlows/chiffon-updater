package dev.chiffonupdater.core.trust;

import dev.chiffonupdater.core.config.TrustedSourceRecord;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * First-use server trust &amp; source composition evaluator invoked strictly AFTER Ed25519 signature
 * verification of {@code release.json} and BEFORE downloading the first modpack file.
 *
 * <p>Security boundaries:
 * <ul>
 *   <li>Trust records live exclusively in player-local {@code config/chiffon-updater-user.json}</li>
 *   <li>Server-controlled files ({@code release.json}, {@code chiffon.json}, {@code config/chiffon-updater.json})
 *       cannot skip or pre-approve trust confirmation</li>
 *   <li>Persisting a trust decision requires {@code userExplicitlyConfirmed == true}</li>
 * </ul>
 */
public final class SourceTrustEvaluator {
    public enum TrustStatus {
        TRUSTED,
        NEEDS_FIRST_TIME_CONFIRMATION,
        NEEDS_RECONFIRMATION_KEY_CHANGED
    }

    public record TrustEvaluationResult(
            TrustStatus status,
            String sourceId,
            String sourceOrigin,
            TrustedSourceRecord.TransportMode transportMode,
            String currentKeyAFingerprint,
            String previousKeyAFingerprint,
            TrustedSourceRecord existingRecord,
            SourceCompositionSummary composition
    ) {
        public TrustEvaluationResult {
            Objects.requireNonNull(status, "status");
            Objects.requireNonNull(sourceId, "sourceId");
            Objects.requireNonNull(sourceOrigin, "sourceOrigin");
            Objects.requireNonNull(transportMode, "transportMode");
            currentKeyAFingerprint = HashUtil.normalizeSha256Hex(currentKeyAFingerprint);
            if (previousKeyAFingerprint != null && !previousKeyAFingerprint.isBlank()) {
                previousKeyAFingerprint = HashUtil.normalizeSha256Hex(previousKeyAFingerprint);
            } else {
                previousKeyAFingerprint = null;
            }
            composition = Objects.requireNonNullElse(composition, SourceCompositionSummary.EMPTY);
        }

        public boolean requiresConfirmation() {
            return status != TrustStatus.TRUSTED;
        }
    }

    private SourceTrustEvaluator() {
    }

    /**
     * Evaluates whether {@code verifiedRelease} from {@code releaseUrl} is already trusted by the
     * local player in {@code userPreferences}, and produces a transparent {@link SourceCompositionSummary}.
     */
    public static TrustEvaluationResult evaluate(
            VerifiedRelease verifiedRelease,
            URI releaseUrl,
            List<PackFileSpec> filesToSync,
            UserPreferences userPreferences
    ) {
        return evaluate(verifiedRelease, releaseUrl, filesToSync, userPreferences, Set.of());
    }

    public static TrustEvaluationResult evaluate(
            VerifiedRelease verifiedRelease,
            URI releaseUrl,
            List<PackFileSpec> filesToSync,
            UserPreferences userPreferences,
            Set<String> configuredModrinthMirrorHosts
    ) {
        Objects.requireNonNull(verifiedRelease, "verifiedRelease");
        Objects.requireNonNull(releaseUrl, "releaseUrl");
        UserPreferences prefs = userPreferences != null ? userPreferences : UserPreferences.defaults();

        String sourceOrigin = normalizeOrigin(releaseUrl);
        String sourceId = normalizeSourceId(releaseUrl, verifiedRelease.manifest().packId());
        TrustedSourceRecord.TransportMode transportMode = "http".equalsIgnoreCase(releaseUrl.getScheme())
                ? TrustedSourceRecord.TransportMode.SIGNED_HTTP
                : TrustedSourceRecord.TransportMode.HTTPS;
        String currentFp = verifiedRelease.signingKey().fingerprint();

        SourceCompositionSummary composition = analyzeComposition(filesToSync, configuredModrinthMirrorHosts);

        TrustedSourceRecord existing = prefs.trustedSources().get(sourceId);
        if (existing == null) {
            return new TrustEvaluationResult(
                    TrustStatus.NEEDS_FIRST_TIME_CONFIRMATION,
                    sourceId,
                    sourceOrigin,
                    transportMode,
                    currentFp,
                    null,
                    null,
                    composition
            );
        }

        if (!HashUtil.constantTimeEqualsHex(existing.keyAFingerprint(), currentFp)) {
            return new TrustEvaluationResult(
                    TrustStatus.NEEDS_RECONFIRMATION_KEY_CHANGED,
                    sourceId,
                    sourceOrigin,
                    transportMode,
                    currentFp,
                    existing.keyAFingerprint(),
                    existing,
                    composition
            );
        }

        return new TrustEvaluationResult(
                TrustStatus.TRUSTED,
                sourceId,
                sourceOrigin,
                transportMode,
                currentFp,
                null,
                existing,
                composition
        );
    }

    /**
     * Scans the resolved sync file list and classifies files into Modrinth official/mirror downloads
     * versus self-hosted/third-party files, calling out self-hosted {@code .jar} mods explicitly.
     */
    public static SourceCompositionSummary analyzeComposition(
            List<PackFileSpec> filesToSync,
            Set<String> configuredModrinthMirrorHosts
    ) {
        if (filesToSync == null || filesToSync.isEmpty()) {
            return SourceCompositionSummary.EMPTY;
        }
        Set<String> modrinthHosts = new LinkedHashSet<>();
        modrinthHosts.add(ModrinthClientConfig.DEFAULT_CDN_HOST);
        if (configuredModrinthMirrorHosts != null) {
            for (String h : configuredModrinthMirrorHosts) {
                if (h != null && !h.isBlank()) {
                    modrinthHosts.add(h.trim().toLowerCase(Locale.ROOT));
                }
            }
        }

        int modrinthCount = 0;
        int selfHostedCount = 0;
        List<String> selfHostedJars = new ArrayList<>();
        Map<String, Integer> hostCounts = new LinkedHashMap<>();

        for (PackFileSpec spec : filesToSync) {
            if (spec == null || spec.primaryUrl() == null) {
                continue;
            }
            URI primaryUri = spec.primaryUrl();
            String host = primaryUri.getHost();
            String normHost = host != null ? host.trim().toLowerCase(Locale.ROOT) : "unknown";
            hostCounts.merge(normHost, 1, Integer::sum);

            boolean isOfficialOrConfiguredMirror = modrinthHosts.contains(normHost);
            boolean isKnownPublicMirrorCdnPath = !isOfficialOrConfiguredMirror
                    && "https".equalsIgnoreCase(primaryUri.getScheme())
                    && ModrinthClientConfig.KNOWN_MODRINTH_MIRROR_HOSTS.contains(normHost)
                    && primaryUri.getRawPath() != null
                    && primaryUri.getRawPath().startsWith("/data/");
            boolean isModrinth = isOfficialOrConfiguredMirror || isKnownPublicMirrorCdnPath;
            if (isModrinth) {
                modrinthCount++;
            } else {
                selfHostedCount++;
                String rel = spec.relativePath();
                if (rel != null && rel.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                    selfHostedJars.add(extractFileName(rel));
                }
            }
        }

        selfHostedJars.sort(Comparator.naturalOrder());
        List<String> samples = selfHostedJars.size() <= SourceCompositionSummary.DEFAULT_MAX_JAR_SAMPLES
                ? List.copyOf(selfHostedJars)
                : List.copyOf(selfHostedJars.subList(0, SourceCompositionSummary.DEFAULT_MAX_JAR_SAMPLES));

        return new SourceCompositionSummary(
                modrinthCount + selfHostedCount,
                modrinthCount,
                selfHostedCount,
                selfHostedJars.size(),
                samples,
                hostCounts
        );
    }

    /**
     * Records an explicit player trust confirmation into an immutable {@link UserPreferences} instance.
     * Refuses with {@link SecurityPolicyException} unless {@code userExplicitlyConfirmed == true}.
     */
    public static UserPreferences confirm(
            UserPreferences currentPreferences,
            TrustEvaluationResult evaluation,
            boolean userExplicitlyConfirmed,
            Instant confirmedAt
    ) {
        Objects.requireNonNull(evaluation, "evaluation");
        if (!userExplicitlyConfirmed) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.TRUST_CONFIRMATION_REQUIRED,
                    evaluation.sourceId(),
                    "Refusing to persist trust record for '" + evaluation.sourceId()
                            + "' without explicit player confirmation (userExplicitlyConfirmed=true)"
            );
        }
        UserPreferences base = currentPreferences != null ? currentPreferences : UserPreferences.defaults();
        Instant ts = confirmedAt != null ? confirmedAt : Instant.now();
        TrustedSourceRecord record = TrustedSourceRecord.of(
                evaluation.currentKeyAFingerprint(),
                evaluation.sourceOrigin(),
                evaluation.transportMode(),
                ts
        );
        return base.withTrustedSource(evaluation.sourceId(), record);
    }

    /**
     * Atomically persists an explicit player trust confirmation to {@code config/chiffon-updater-user.json}.
     * Refuses without touching disk unless {@code userExplicitlyConfirmed == true}.
     */
    public static UserPreferences confirmAndSave(
            Path instanceRoot,
            TrustEvaluationResult evaluation,
            boolean userExplicitlyConfirmed,
            Instant confirmedAt
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(evaluation, "evaluation");
        if (!userExplicitlyConfirmed) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.TRUST_CONFIRMATION_REQUIRED,
                    evaluation.sourceId(),
                    "Refusing to persist trust record for '" + evaluation.sourceId()
                            + "' without explicit player confirmation (userExplicitlyConfirmed=true)"
            );
        }
        UserPreferences current = UserPreferencesStore.load(instanceRoot).preferences();
        UserPreferences updated = confirm(current, evaluation, true, confirmedAt);
        UserPreferencesStore.save(instanceRoot, updated);
        return updated;
    }

    /**
     * Derives the canonical {@code source_id} key for {@code trusted_sources} from the normalized
     * release origin, base path, and optional {@code pack_id} — intentionally EXCLUDING Key A's
     * fingerprint so key rotations or replacements on the same server are accurately flagged as
     * {@link TrustStatus#NEEDS_RECONFIRMATION_KEY_CHANGED}.
     */
    public static String normalizeSourceId(URI releaseUrl, Optional<String> packId) {
        Objects.requireNonNull(releaseUrl, "releaseUrl");
        String origin = normalizeOrigin(releaseUrl);
        String rawPath = releaseUrl.getRawPath();
        String basePath = normalizeBasePath(rawPath);
        StringBuilder sb = new StringBuilder();
        sb.append(origin).append(basePath);
        if (packId != null && packId.isPresent() && !packId.get().isBlank()) {
            sb.append("#pack:").append(packId.get().trim());
        }
        return sb.toString();
    }

    public static String normalizeOrigin(URI uri) {
        Objects.requireNonNull(uri, "uri");
        String scheme = uri.getScheme() != null ? uri.getScheme().trim().toLowerCase(Locale.ROOT) : "https";
        String host = uri.getHost() != null ? uri.getHost().trim().toLowerCase(Locale.ROOT) : "";
        if (host.isEmpty()) {
            throw new IllegalArgumentException("Release URI must contain a valid host: " + uri);
        }
        int port = uri.getPort();
        boolean defaultPort = (port <= 0)
                || ("https".equals(scheme) && port == 443)
                || ("http".equals(scheme) && port == 80);
        return defaultPort ? (scheme + "://" + host) : (scheme + "://" + host + ":" + port);
    }

    private static String normalizeBasePath(String rawPath) {
        if (rawPath == null || rawPath.isBlank() || "/".equals(rawPath)) {
            return "/";
        }
        String p = rawPath.trim();
        if (!p.startsWith("/")) {
            p = "/" + p;
        }
        // Strip trailing /release.json (or any filename) to identify the pack base path
        int lastSlash = p.lastIndexOf('/');
        String parent = lastSlash > 0 ? p.substring(0, lastSlash) : "/";
        while (parent.length() > 1 && parent.endsWith("/")) {
            parent = parent.substring(0, parent.length() - 1);
        }
        return parent;
    }

    private static String extractFileName(String relPath) {
        int slash = relPath.lastIndexOf('/');
        return slash >= 0 ? relPath.substring(slash + 1) : relPath;
    }
}
