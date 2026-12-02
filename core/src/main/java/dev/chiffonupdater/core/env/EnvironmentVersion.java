package dev.chiffonupdater.core.env;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Semantic / multi-segment version parser and comparator for runtime environment checks
 * (NeoForge loader versions such as {@code 21.1.65}, {@code 21.1.148}, {@code 21.1.0-beta},
 * {@code 21.1.148-rc1}, {@code 21.1.148-rc.2}).
 *
 * <p>Zero Minecraft / NeoForge dependencies; reusable by the future standalone Chiffon Launcher.
 */
public final class EnvironmentVersion implements Comparable<EnvironmentVersion> {
    private static final Pattern MC_VERSION_PATTERN = Pattern.compile("^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$");

    private final String raw;
    private final List<BigInteger> numericParts;
    private final List<PreToken> preReleaseTokens;
    private final String buildMetadata;

    private record PreToken(String text, BigInteger number) implements Comparable<PreToken> {
        boolean isNumeric() {
            return number != null;
        }

        @Override
        public int compareTo(PreToken other) {
            if (this.isNumeric() && other.isNumeric()) {
                return this.number.compareTo(other.number);
            }
            if (this.isNumeric()) {
                return -1;
            }
            if (other.isNumeric()) {
                return 1;
            }
            return this.text.compareTo(other.text);
        }
    }

    private EnvironmentVersion(
            String raw,
            List<BigInteger> numericParts,
            List<PreToken> preReleaseTokens,
            String buildMetadata
    ) {
        this.raw = raw;
        this.numericParts = List.copyOf(numericParts);
        this.preReleaseTokens = List.copyOf(preReleaseTokens);
        this.buildMetadata = buildMetadata;
    }

    /**
     * Validates a Minecraft version string (supports release SemVer like {@code 1.21.1},
     * two-segment {@code 1.21}, and snapshots/pre-releases like {@code 24w33a} or {@code 1.21.1-rc1}).
     */
    public static String validateMinecraftVersion(String rawVersion) {
        if (rawVersion == null || rawVersion.isBlank()) {
            throw new IllegalArgumentException("Minecraft version must not be blank");
        }
        String trimmed = rawVersion.trim();
        if (!trimmed.equals(rawVersion)) {
            throw new IllegalArgumentException("Minecraft version must not contain surrounding whitespace: '" + rawVersion + "'");
        }
        if (!MC_VERSION_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid Minecraft version format: '" + rawVersion + "'");
        }
        return trimmed;
    }

    /**
     * Parses a multi-segment numeric version with optional pre-release ({@code -beta}, {@code -rc1},
     * {@code -beta.2}) and optional build metadata ({@code +build}).
     */
    public static EnvironmentVersion parse(String version) {
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("Version must not be blank");
        }
        String trimmed = version.trim();
        if (!trimmed.equals(version)) {
            throw new IllegalArgumentException("Version must not contain surrounding whitespace: '" + version + "'");
        }

        String mainAndPre = trimmed;
        String build = null;
        int plusIdx = mainAndPre.indexOf('+');
        if (plusIdx >= 0) {
            build = mainAndPre.substring(plusIdx + 1);
            mainAndPre = mainAndPre.substring(0, plusIdx);
            if (build.isEmpty() || !isValidMetadata(build)) {
                throw new IllegalArgumentException("Invalid build metadata in version '" + version + "'");
            }
        }

        String corePart = mainAndPre;
        List<PreToken> preTokens = List.of();
        int dashIdx = mainAndPre.indexOf('-');
        if (dashIdx >= 0) {
            String preRaw = mainAndPre.substring(dashIdx + 1);
            corePart = mainAndPre.substring(0, dashIdx);
            preTokens = parsePreRelease(preRaw, version);
        }

        if (corePart.isEmpty()) {
            throw new IllegalArgumentException("Missing numeric core in version '" + version + "'");
        }
        String[] segments = corePart.split("\\.", -1);
        List<BigInteger> numbers = new ArrayList<>(segments.length);
        for (String seg : segments) {
            if (seg.isEmpty() || !isAllDigits(seg)) {
                throw new IllegalArgumentException("Invalid numeric segment '" + seg + "' in version '" + version + "'");
            }
            numbers.add(new BigInteger(seg));
        }

        return new EnvironmentVersion(trimmed, numbers, preTokens, build);
    }

    public String raw() {
        return raw;
    }

    public List<BigInteger> numericParts() {
        return numericParts;
    }

    public boolean isPreRelease() {
        return !preReleaseTokens.isEmpty();
    }

    public String buildMetadata() {
        return buildMetadata;
    }

    @Override
    public int compareTo(EnvironmentVersion other) {
        Objects.requireNonNull(other, "other");
        int maxCore = Math.max(this.numericParts.size(), other.numericParts.size());
        for (int i = 0; i < maxCore; i++) {
            BigInteger a = i < this.numericParts.size() ? this.numericParts.get(i) : BigInteger.ZERO;
            BigInteger b = i < other.numericParts.size() ? other.numericParts.get(i) : BigInteger.ZERO;
            int cmp = a.compareTo(b);
            if (cmp != 0) {
                return cmp;
            }
        }

        boolean aPre = !this.preReleaseTokens.isEmpty();
        boolean bPre = !other.preReleaseTokens.isEmpty();
        if (!aPre && !bPre) {
            return 0;
        }
        if (aPre && !bPre) {
            return -1;
        }
        if (!aPre) {
            return 1;
        }

        int minLen = Math.min(this.preReleaseTokens.size(), other.preReleaseTokens.size());
        for (int i = 0; i < minLen; i++) {
            int cmp = this.preReleaseTokens.get(i).compareTo(other.preReleaseTokens.get(i));
            if (cmp != 0) {
                return cmp;
            }
        }
        return Integer.compare(this.preReleaseTokens.size(), other.preReleaseTokens.size());
    }

    @Override
    public boolean equals(Object obj) {
        return this == obj || (obj instanceof EnvironmentVersion other && compareTo(other) == 0);
    }

    @Override
    public int hashCode() {
        int lastNonZero = numericParts.size() - 1;
        while (lastNonZero > 0 && numericParts.get(lastNonZero).equals(BigInteger.ZERO)) {
            lastNonZero--;
        }
        return Objects.hash(numericParts.subList(0, lastNonZero + 1), preReleaseTokens);
    }

    @Override
    public String toString() {
        return raw;
    }

    private static List<PreToken> parsePreRelease(String preRaw, String fullVersion) {
        if (preRaw.isEmpty()) {
            throw new IllegalArgumentException("Empty pre-release suffix in version '" + fullVersion + "'");
        }
        String[] dotParts = preRaw.split("\\.", -1);
        List<PreToken> tokens = new ArrayList<>();
        for (String part : dotParts) {
            if (part.isEmpty()) {
                throw new IllegalArgumentException("Empty pre-release identifier in version '" + fullVersion + "'");
            }
            for (int i = 0; i < part.length(); i++) {
                char ch = part.charAt(i);
                boolean ok = (ch >= '0' && ch <= '9')
                        || (ch >= 'A' && ch <= 'Z')
                        || (ch >= 'a' && ch <= 'z')
                        || ch == '-' || ch == '_';
                if (!ok) {
                    throw new IllegalArgumentException("Illegal character '" + ch + "' in version '" + fullVersion + "'");
                }
            }
            // Split alphanumeric runs like "rc10" -> ["rc", 10] so rc2 < rc10 naturally
            int idx = 0;
            while (idx < part.length()) {
                boolean digitRun = isDigit(part.charAt(idx));
                int start = idx;
                while (idx < part.length() && isDigit(part.charAt(idx)) == digitRun) {
                    idx++;
                }
                String sub = part.substring(start, idx);
                if (digitRun) {
                    tokens.add(new PreToken(sub, new BigInteger(sub)));
                } else {
                    tokens.add(new PreToken(sub.toLowerCase(Locale.ROOT), null));
                }
            }
        }
        return tokens;
    }

    private static boolean isValidMetadata(String build) {
        for (int i = 0; i < build.length(); i++) {
            char ch = build.charAt(i);
            boolean ok = (ch >= '0' && ch <= '9')
                    || (ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || ch == '.' || ch == '-' || ch == '_';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAllDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (!isDigit(s.charAt(i))) {
                return false;
            }
        }
        return !s.isEmpty();
    }

    private static boolean isDigit(char ch) {
        return ch >= '0' && ch <= '9';
    }
}
