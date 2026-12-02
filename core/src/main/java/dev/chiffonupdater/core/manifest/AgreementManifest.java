package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.state.LocalState;

import java.net.URI;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Optional pre-download Terms of Use &amp; Privacy Policy declaration inside Key A signed {@code release.json}.
 *
 * <p>When present, the client MUST verify {@code release.json}'s Ed25519 signature first, then fetch and verify
 * {@code content_file} against {@code sha256}, and prompt the player before any passcode dialog or file download
 * unless {@code accepted_agreement_sha256} matches {@code sha256} under the active {@code source_id}.
 */
public record AgreementManifest(
        String version,
        Map<String, String> title,
        String contentFile,
        String sha256,
        List<ExternalLink> externalLinks
) {
    public record ExternalLink(Map<String, String> label, URI url) {
        public ExternalLink {
            label = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(label, "label")));
            Objects.requireNonNull(url, "url");
            if (url.getScheme() == null || !"https".equalsIgnoreCase(url.getScheme())
                    || url.getHost() == null || url.getHost().isBlank()) {
                throw new IllegalArgumentException("agreement external_links URL must use https:// with a valid host: " + url);
            }
        }

        public String labelFor(String locale) {
            return pickLocale(label, locale).orElse(url.getHost());
        }
    }

    public AgreementManifest {
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("agreement.version must not be blank");
        }
        version = version.trim();
        title = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(title, "title")));
        if (contentFile == null || contentFile.isBlank()) {
            throw new IllegalArgumentException("agreement.content_file must not be blank");
        }
        contentFile = contentFile.trim();
        if (!HashUtil.isValidSha256Hex(sha256)) {
            throw new IllegalArgumentException("agreement.sha256 must be a valid 64-character SHA-256 hex digest");
        }
        sha256 = HashUtil.normalizeSha256Hex(sha256);
        externalLinks = List.copyOf(Objects.requireNonNull(externalLinks, "externalLinks"));
    }

    public Optional<String> titleFor(String locale) {
        return pickLocale(title, locale);
    }

    /**
     * Evaluates whether the pre-download agreement confirmation gate must be presented to the player.
     * Returns {@code false} if no agreement is configured, OR if the player has already accepted the exact
     * same {@code agreement.sha256} under the exact same {@code activeSourceId}.
     */
    public static boolean requiresUserAcceptance(
            Optional<AgreementManifest> agreementOpt,
            LocalState localState,
            String activeSourceId
    ) {
        if (agreementOpt == null || agreementOpt.isEmpty()) {
            return false;
        }
        if (localState == null) {
            return true;
        }
        String acceptedHash = localState.acceptedAgreementSha256();
        if (acceptedHash == null || acceptedHash.isBlank()) {
            return true;
        }
        String normalizedCurrentSource = normalizeSourceId(activeSourceId);
        String normalizedStateSource = normalizeSourceId(localState.sourceId());
        if (!Objects.equals(normalizedCurrentSource, normalizedStateSource)) {
            return true;
        }
        return !HashUtil.constantTimeEqualsHex(agreementOpt.get().sha256(), acceptedHash);
    }

    private static String normalizeSourceId(String s) {
        return (s == null || s.isBlank()) ? "" : s.trim();
    }

    private static Optional<String> pickLocale(Map<String, String> map, String locale) {
        if (map.isEmpty()) {
            return Optional.empty();
        }
        if (locale != null && !locale.isBlank()) {
            String lower = locale.toLowerCase(Locale.ROOT);
            if (map.containsKey(lower) && !map.get(lower).isBlank()) {
                return Optional.of(map.get(lower));
            }
            if (lower.startsWith("zh") && map.containsKey("zh_cn") && !map.get("zh_cn").isBlank()) {
                return Optional.of(map.get("zh_cn"));
            }
            if (lower.startsWith("en") && map.containsKey("en_us") && !map.get("en_us").isBlank()) {
                return Optional.of(map.get("en_us"));
            }
        }
        if (map.containsKey("zh_cn") && !map.get("zh_cn").isBlank()) {
            return Optional.of(map.get("zh_cn"));
        }
        if (map.containsKey("en_us") && !map.get("en_us").isBlank()) {
            return Optional.of(map.get("en_us"));
        }
        for (String v : map.values()) {
            if (v != null && !v.isBlank()) {
                return Optional.of(v);
            }
        }
        return Optional.empty();
    }
}
