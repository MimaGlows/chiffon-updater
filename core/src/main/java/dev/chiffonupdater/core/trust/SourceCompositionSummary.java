package dev.chiffonupdater.core.trust;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Transparent breakdown of download origins for a pending sync manifest, shown to the player
 * on first-time server trust confirmation or Key A re-confirmation before any file is downloaded.
 */
public record SourceCompositionSummary(
        int totalFileCount,
        int modrinthOfficialFileCount,
        int selfHostedOrThirdPartyFileCount,
        int selfHostedJarCount,
        List<String> selfHostedJarSamples,
        Map<String, Integer> hostFileCounts
) {
    public static final int DEFAULT_MAX_JAR_SAMPLES = 10;

    public static final SourceCompositionSummary EMPTY = new SourceCompositionSummary(
            0, 0, 0, 0, List.of(), Map.of()
    );

    public SourceCompositionSummary {
        if (totalFileCount < 0
                || modrinthOfficialFileCount < 0
                || selfHostedOrThirdPartyFileCount < 0
                || selfHostedJarCount < 0) {
            throw new IllegalArgumentException("SourceCompositionSummary counts must not be negative");
        }
        selfHostedJarSamples = List.copyOf(Objects.requireNonNullElse(selfHostedJarSamples, List.of()));
        hostFileCounts = Collections.unmodifiableMap(
                new LinkedHashMap<>(Objects.requireNonNullElse(hostFileCounts, Map.of()))
        );
    }

    public boolean hasSelfHostedJars() {
        return selfHostedJarCount > 0;
    }
}
