package dev.chiffonupdater.core.env;

import dev.chiffonupdater.core.mod.ModLoaderType;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * Evaluates a signed {@link EnvironmentSpec} against the active {@link RuntimeEnvironment}.
 *
 * <p>Pure Java 21 with zero Minecraft/NeoForge dependencies, reusable by both the in-game updater
 * and the future standalone Chiffon Launcher.
 */
public final class EnvironmentChecker {
    /**
     * Kept stable ({@code MINECRAFT}, {@code NEOFORGE}, {@code JAVA}) for compile-time compatibility
     * with existing {@code :neoforge} exhaustive switch statements; {@link #NEOFORGE} acts as the
     * loader check slot for all loader types in v0.3.0-alpha.1.
     */
    public enum ComponentType {
        MINECRAFT,
        NEOFORGE,
        JAVA
    }

    public enum MismatchCode {
        OK,
        MINECRAFT_MISMATCH,
        LOADER_TYPE_MISMATCH,
        NEOFORGE_BELOW_MIN,
        NEOFORGE_ABOVE_MAX,
        NEOFORGE_UNPARSEABLE,
        JAVA_BELOW_MIN
    }

    public record CheckItem(
            ComponentType component,
            boolean satisfied,
            String actualValue,
            String requiredRange,
            MismatchCode code
    ) {
        public CheckItem {
            Objects.requireNonNull(component, "component");
            actualValue = actualValue == null ? "" : actualValue;
            requiredRange = requiredRange == null ? "" : requiredRange;
            Objects.requireNonNull(code, "code");
        }
    }

    public record CheckResult(
            boolean compatible,
            EnvironmentSpec required,
            RuntimeEnvironment actual,
            List<CheckItem> items
    ) {
        public CheckResult {
            required = Objects.requireNonNullElse(required, EnvironmentSpec.EMPTY);
            Objects.requireNonNull(actual, "actual");
            items = List.copyOf(Objects.requireNonNull(items, "items"));
        }

        public List<CheckItem> mismatches() {
            return items.stream().filter(i -> !i.satisfied()).toList();
        }

        public Optional<CheckItem> itemFor(ComponentType type) {
            for (CheckItem item : items) {
                if (item.component() == type) {
                    return Optional.of(item);
                }
            }
            return Optional.empty();
        }

        public Optional<URI> upgradeGuideUrl() {
            return required.upgradeGuideUrl();
        }

        /**
         * Formats a human-readable summary suitable for clipboard copying and troubleshooting.
         */
        public String toClipboardReport(String packName, String targetPackVersion) {
            StringBuilder sb = new StringBuilder();
            sb.append("[Chiffon Updater - Environment Requirement]\n");
            if (packName != null && !packName.isBlank()) {
                sb.append("Modpack: ").append(packName);
                if (targetPackVersion != null && !targetPackVersion.isBlank()) {
                    sb.append(" (target ").append(targetPackVersion).append(')');
                }
                sb.append('\n');
            }
            String loaderLabel = required.loader().map(l -> l.type().displayName()).orElse("NeoForge");
            for (CheckItem item : items) {
                String label = switch (item.component()) {
                    case MINECRAFT -> "Minecraft";
                    case NEOFORGE -> loaderLabel;
                    case JAVA -> "Java";
                };
                sb.append(label)
                        .append(": current=")
                        .append(item.actualValue().isEmpty() ? "unknown" : item.actualValue())
                        .append(", required=")
                        .append(item.requiredRange())
                        .append(" [")
                        .append(item.satisfied() ? "OK" : item.code().name())
                        .append("]\n");
            }
            if (required.upgradeGuideUrl().isPresent()) {
                sb.append("Upgrade Guide: ").append(required.upgradeGuideUrl().get().toASCIIString()).append('\n');
            }
            return sb.toString();
        }
    }

    private EnvironmentChecker() {
    }

    /**
     * Checks {@code actual} against {@code specOpt}. When {@code specOpt} is empty or has no
     * version constraints, immediately returns a compatible result (100% backward compatible).
     */
    public static CheckResult check(Optional<EnvironmentSpec> specOpt, RuntimeEnvironment actual) {
        Objects.requireNonNull(actual, "actual");
        if (specOpt == null || specOpt.isEmpty() || !specOpt.get().hasAnyVersionConstraint()) {
            return new CheckResult(true, EnvironmentSpec.EMPTY, actual, List.of());
        }
        return check(specOpt.get(), actual);
    }

    public static CheckResult check(EnvironmentSpec spec, RuntimeEnvironment actual) {
        Objects.requireNonNull(spec, "spec");
        Objects.requireNonNull(actual, "actual");
        if (!spec.hasAnyVersionConstraint()) {
            return new CheckResult(true, spec, actual, List.of());
        }

        List<CheckItem> items = new ArrayList<>(3);
        boolean allOk = true;

        // 1. Minecraft exact match
        if (spec.minecraft().isPresent()) {
            String reqMc = spec.minecraft().get();
            String actMc = actual.minecraftVersion();
            boolean ok = !actMc.isEmpty() && actMc.equalsIgnoreCase(reqMc);
            items.add(new CheckItem(
                    ComponentType.MINECRAFT,
                    ok,
                    actMc.isEmpty() ? "unknown" : actMc,
                    reqMc,
                    ok ? MismatchCode.OK : MismatchCode.MINECRAFT_MISMATCH
            ));
            if (!ok) {
                allOk = false;
            }
        }

        // 2. Loader type + version check (supports NeoForge, Forge, Fabric, Vanilla, and legacy neoforge_min/max)
        if (spec.loader().isPresent() || spec.neoforgeMin().isPresent() || spec.neoforgeMax().isPresent()) {
            ModLoaderType requiredType = spec.loader().map(LoaderSpec::type).orElse(ModLoaderType.NEOFORGE);
            boolean typeMatches = actual.loaderType() == requiredType;
            if (!typeMatches) {
                String reqDesc = spec.loader().map(LoaderSpec::displayString)
                        .orElseGet(() -> "NeoForge " + formatNeoForgeRange(spec.neoforgeMin().orElse(null), spec.neoforgeMax().orElse(null)));
                items.add(new CheckItem(
                        ComponentType.NEOFORGE,
                        false,
                        actual.loaderDisplayString(),
                        reqDesc,
                        MismatchCode.LOADER_TYPE_MISMATCH
                ));
                allOk = false;
            } else if (requiredType == ModLoaderType.VANILLA) {
                items.add(new CheckItem(
                        ComponentType.NEOFORGE,
                        true,
                        actual.loaderDisplayString(),
                        ModLoaderType.VANILLA.displayName(),
                        MismatchCode.OK
                ));
            } else {
                String minStr = requiredType == ModLoaderType.NEOFORGE
                        ? spec.neoforgeMin().orElse(spec.loader().map(LoaderSpec::version).filter(v -> !v.isEmpty()).orElse(null))
                        : spec.loader().map(LoaderSpec::version).filter(v -> !v.isEmpty()).orElse(null);
                String maxStr = requiredType == ModLoaderType.NEOFORGE ? spec.neoforgeMax().orElse(null) : null;
                if (minStr != null || maxStr != null) {
                    String rangeDesc = formatNeoForgeRange(minStr, maxStr);
                    String actLoaderVer = actual.loaderVersion();

                    MismatchCode code = MismatchCode.OK;
                    if (actLoaderVer.isEmpty()) {
                        code = MismatchCode.NEOFORGE_UNPARSEABLE;
                    } else {
                        try {
                            EnvironmentVersion actualVer = EnvironmentVersion.parse(actLoaderVer);
                            if (minStr != null) {
                                EnvironmentVersion minVer = EnvironmentVersion.parse(minStr);
                                if (actualVer.compareTo(minVer) < 0) {
                                    code = MismatchCode.NEOFORGE_BELOW_MIN;
                                }
                            }
                            if (code == MismatchCode.OK && maxStr != null) {
                                EnvironmentVersion maxVer = EnvironmentVersion.parse(maxStr);
                                if (actualVer.compareTo(maxVer) > 0) {
                                    code = MismatchCode.NEOFORGE_ABOVE_MAX;
                                }
                            }
                        } catch (IllegalArgumentException e) {
                            // Fallback for non-numeric legacy Forge strings (e.g. 1.7.10-10.13.4.1614-1.7.10)
                            if (minStr != null && actLoaderVer.equalsIgnoreCase(minStr)) {
                                code = MismatchCode.OK;
                            } else {
                                code = MismatchCode.NEOFORGE_UNPARSEABLE;
                            }
                        }
                    }

                    boolean ok = code == MismatchCode.OK;
                    items.add(new CheckItem(
                            ComponentType.NEOFORGE,
                            ok,
                            actLoaderVer.isEmpty() ? "unknown" : actLoaderVer,
                            rangeDesc,
                            code
                    ));
                    if (!ok) {
                        allOk = false;
                    }
                }
            }
        }

        // 3. Java minimum feature version check (supports java_min and java_major)
        OptionalInt javaConstraint = spec.effectiveJavaConstraint();
        if (javaConstraint.isPresent()) {
            int reqJava = javaConstraint.getAsInt();
            int actJava = actual.javaFeatureVersion();
            boolean ok = actJava >= reqJava;
            items.add(new CheckItem(
                    ComponentType.JAVA,
                    ok,
                    actJava > 0 ? ("Java " + actJava) : "unknown",
                    ">= Java " + reqJava,
                    ok ? MismatchCode.OK : MismatchCode.JAVA_BELOW_MIN
            ));
            if (!ok) {
                allOk = false;
            }
        }

        return new CheckResult(allOk, spec, actual, items);
    }

    public static String formatNeoForgeRange(String minStr, String maxStr) {
        if (minStr != null && maxStr != null) {
            if (minStr.equals(maxStr)) {
                return minStr;
            }
            return minStr + " ~ " + maxStr;
        }
        if (minStr != null) {
            return ">= " + minStr;
        }
        if (maxStr != null) {
            return "<= " + maxStr;
        }
        return "";
    }
}
