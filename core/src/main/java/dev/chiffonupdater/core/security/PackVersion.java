package dev.chiffonupdater.core.security;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Comparable modpack version supporting SemVer 2.0.0 ({@code major.minor.patch[-prerelease][+build]})
 * as well as shorter numeric versions (e.g. {@code 5.4}).
 */
public final class PackVersion implements Comparable<PackVersion> {
    private final String raw;
    private final List<BigInteger> numericParts;
    private final List<String> preRelease;
    private final String buildMetadata;

    private PackVersion(String raw, List<BigInteger> numericParts, List<String> preRelease, String buildMetadata) {
        this.raw = raw;
        this.numericParts = List.copyOf(numericParts);
        this.preRelease = List.copyOf(preRelease);
        this.buildMetadata = buildMetadata;
    }

    public static PackVersion parse(String version) {
        if (version == null || version.isBlank()) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_VERSION, version, "Version must not be blank");
        }
        String trimmed = version.trim();
        if (!trimmed.equals(version)) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_VERSION, version, "Version must not contain surrounding whitespace");
        }

        String mainAndPre = trimmed;
        String build = null;
        int plusIdx = mainAndPre.indexOf('+');
        if (plusIdx >= 0) {
            build = mainAndPre.substring(plusIdx + 1);
            mainAndPre = mainAndPre.substring(0, plusIdx);
            validateIdentifiers(build, version, false);
        }

        String corePart = mainAndPre;
        List<String> pre = List.of();
        int dashIdx = mainAndPre.indexOf('-');
        if (dashIdx >= 0) {
            String preRaw = mainAndPre.substring(dashIdx + 1);
            corePart = mainAndPre.substring(0, dashIdx);
            pre = validateIdentifiers(preRaw, version, true);
        }

        if (corePart.isEmpty()) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_VERSION, version, "Missing numeric version core");
        }
        String[] coreTokens = corePart.split("\\.", -1);
        List<BigInteger> numbers = new ArrayList<>(coreTokens.length);
        for (String token : coreTokens) {
            if (token.isEmpty() || !isAllAsciiDigits(token)) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.INVALID_VERSION,
                        version,
                        "Invalid numeric segment '" + token + "' in version '" + version + "'"
                );
            }
            if (token.length() > 1 && token.charAt(0) == '0') {
                throw new SecurityPolicyException(
                        SecurityErrorCode.INVALID_VERSION,
                        version,
                        "Leading zeros are not allowed in numeric version segment '" + token + "'"
                );
            }
            numbers.add(new BigInteger(token));
        }

        return new PackVersion(version, numbers, pre, build);
    }

    public String raw() {
        return raw;
    }

    public List<BigInteger> numericParts() {
        return numericParts;
    }

    public List<String> preRelease() {
        return preRelease;
    }

    public String buildMetadata() {
        return buildMetadata;
    }

    public boolean isPreRelease() {
        return !preRelease.isEmpty();
    }

    @Override
    public int compareTo(PackVersion other) {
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

        boolean aPre = !this.preRelease.isEmpty();
        boolean bPre = !other.preRelease.isEmpty();
        if (!aPre && !bPre) {
            return 0;
        }
        if (aPre && !bPre) {
            return -1;
        }
        if (!aPre) {
            return 1;
        }

        int minPre = Math.min(this.preRelease.size(), other.preRelease.size());
        for (int i = 0; i < minPre; i++) {
            String idA = this.preRelease.get(i);
            String idB = other.preRelease.get(i);
            boolean numA = isAllAsciiDigits(idA);
            boolean numB = isAllAsciiDigits(idB);
            int cmp;
            if (numA && numB) {
                cmp = new BigInteger(idA).compareTo(new BigInteger(idB));
            } else if (numA) {
                cmp = -1;
            } else if (numB) {
                cmp = 1;
            } else {
                cmp = idA.compareTo(idB);
            }
            if (cmp != 0) {
                return cmp;
            }
        }
        return Integer.compare(this.preRelease.size(), other.preRelease.size());
    }

    @Override
    public boolean equals(Object obj) {
        return this == obj || (obj instanceof PackVersion other && compareTo(other) == 0);
    }

    @Override
    public int hashCode() {
        int lastNonZero = numericParts.size() - 1;
        while (lastNonZero > 0 && numericParts.get(lastNonZero).equals(BigInteger.ZERO)) {
            lastNonZero--;
        }
        return Objects.hash(numericParts.subList(0, lastNonZero + 1), preRelease);
    }

    @Override
    public String toString() {
        return raw;
    }

    private static List<String> validateIdentifiers(String segment, String fullVersion, boolean rejectLeadingZeroNumeric) {
        if (segment.isEmpty()) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_VERSION, fullVersion, "Empty metadata/prerelease segment in version");
        }
        String[] parts = segment.split("\\.", -1);
        List<String> result = new ArrayList<>(parts.length);
        for (String part : parts) {
            if (part.isEmpty()) {
                throw new SecurityPolicyException(SecurityErrorCode.INVALID_VERSION, fullVersion, "Empty identifier in version '" + fullVersion + "'");
            }
            for (int i = 0; i < part.length(); i++) {
                char ch = part.charAt(i);
                boolean ok = (ch >= '0' && ch <= '9')
                        || (ch >= 'A' && ch <= 'Z')
                        || (ch >= 'a' && ch <= 'z')
                        || ch == '-';
                if (!ok) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.INVALID_VERSION,
                            fullVersion,
                            "Illegal character '" + ch + "' in version '" + fullVersion + "'"
                    );
                }
            }
            if (rejectLeadingZeroNumeric && isAllAsciiDigits(part) && part.length() > 1 && part.charAt(0) == '0') {
                throw new SecurityPolicyException(
                        SecurityErrorCode.INVALID_VERSION,
                        fullVersion,
                        "Numeric prerelease identifier must not have leading zeros: '" + part + "'"
                );
            }
            result.add(part);
        }
        return result;
    }

    private static boolean isAllAsciiDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < '0' || ch > '9') {
                return false;
            }
        }
        return !s.isEmpty();
    }
}
