package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.bootstrap.BootstrapErrorCode;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.bootstrap.ChiffonUriResolver;
import dev.chiffonupdater.core.bootstrap.ParsedChiffonUri;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.MirrorSpec;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.download.DiskSpaceChecker;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.options.OptionalGroupResolver;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterDiagnosticFormatter;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure-Java (zero Minecraft/Screen dependency) helpers shared by client UI screens and unit tests:
 * <ul>
 *   <li>P1-6b: Error-screen "Reconfigure Update Source" escape-hatch predicate</li>
 *   <li>P1-6c: Setup-wizard drag-and-drop {@code chiffon.json} (+ {@code .sig}) / {@code chiffon-updater.json} validation</li>
 *   <li>P2-3: Optional group size/count suffix formatting including {@code total_bytes == -1} ("Size unknown")</li>
 * </ul>
 */
public final class UiFlowHelpers {
    private static final Set<String> RECONFIGURABLE_ERROR_CODES = Set.of(
            "CONFIG_INVALID",
            "MANIFEST_FETCH_FAILED",
            "TIMEOUT_OR_UNREACHABLE",
            "NETWORK_ERROR",
            "INVALID_SIGNATURE"
    );

    public record PendingImport(
            UpdaterConfig config,
            String bootstrapHost,
            List<String> mirrorHosts,
            String verifyHost,
            String keyAFingerprint16,
            boolean fromBootstrapUri
    ) {
    }

    public record DroppedFileResult(
            PendingImport pendingImport,
            String errorKey,
            String errorArg,
            String technicalDetail
    ) {
        public boolean isSuccess() {
            return pendingImport != null;
        }

        public static DroppedFileResult ok(PendingImport pending) {
            return new DroppedFileResult(pending, null, null, null);
        }

        public static DroppedFileResult error(String errorKey, String errorArg, String technicalDetail) {
            return new DroppedFileResult(null, errorKey, errorArg, technicalDetail);
        }
    }

    private UiFlowHelpers() {
    }

    public static boolean shouldShowReconfigureSourceButton(
            UpdaterDiagnosticFormatter.ErrorReport report,
            boolean usingSourceOverride
    ) {
        if (usingSourceOverride || report == null || report.errorCode() == null) {
            return false;
        }
        return RECONFIGURABLE_ERROR_CODES.contains(report.errorCode());
    }

    public static String formatOptionalGroupSizeSuffix(
            OptionalGroupSpec spec,
            OptionalGroupResolver.GroupSummary summary,
            String unknownSizeLabel
    ) {
        long bytes;
        if (spec.totalBytes() >= 0L) {
            bytes = spec.totalBytes();
        } else if (spec.fileCount() >= 0) {
            // Manifest explicitly reported file_count with total_bytes == -1 -> size is unknown
            bytes = -1L;
        } else {
            bytes = summary != null ? summary.knownTotalBytes() : -1L;
        }
        int files = spec.fileCount() >= 0
                ? spec.fileCount()
                : (summary != null ? summary.fileCount() : -1);

        if (bytes < 0L) {
            String unknown = (unknownSizeLabel != null && !unknownSizeLabel.isBlank()) ? unknownSizeLabel : "Size unknown";
            return files > 0 ? (" (" + unknown + ", " + files + ")") : (" (" + unknown + ")");
        }
        if (files > 0) {
            return " (" + DiskSpaceChecker.formatBytes(bytes) + ", " + files + ")";
        }
        if (bytes > 0L) {
            return " (" + DiskSpaceChecker.formatBytes(bytes) + ")";
        }
        return "";
    }

    public static String mapBootstrapErrorKey(BootstrapErrorCode code) {
        return switch (code) {
            case INVALID_URI -> "chiffon_updater.wizard.error.invalid_uri";
            case MISSING_OR_INVALID_PUBLIC_KEY -> "chiffon_updater.wizard.error.invalid_public_key";
            case INSECURE_SCHEME -> "chiffon_updater.wizard.error.insecure_scheme";
            case SSRF_BLOCKED -> "chiffon_updater.wizard.error.ssrf_blocked";
            case REDIRECT_BLOCKED -> "chiffon_updater.wizard.error.redirect_blocked";
            case NETWORK_ERROR, HTTP_ERROR -> "chiffon_updater.wizard.error.network";
            case RESPONSE_TOO_LARGE -> "chiffon_updater.wizard.error.too_large";
            case INVALID_SIGNATURE -> "chiffon_updater.wizard.error.invalid_signature";
            case INVALID_MANIFEST -> "chiffon_updater.wizard.error.invalid_manifest";
            case HOST_POLICY_VIOLATION -> "chiffon_updater.wizard.error.host_policy";
            case KEY_SEPARATION_VIOLATION -> "chiffon_updater.wizard.error.key_separation";
        };
    }

    public static DroppedFileResult inspectDroppedFiles(List<Path> paths, String currentUriInput) {
        if (paths == null || paths.isEmpty()) {
            return DroppedFileResult.error("chiffon_updater.wizard.error.drop_not_json", null, "empty path list");
        }

        Path jsonFile = null;
        for (Path p : paths) {
            if (p != null && Files.isRegularFile(p)
                    && p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".json")) {
                jsonFile = p.toAbsolutePath().normalize();
                break;
            }
        }
        if (jsonFile == null) {
            return DroppedFileResult.error("chiffon_updater.wizard.error.drop_not_json", null, "no .json file in drop");
        }
        if (Files.isSymbolicLink(jsonFile)) {
            return DroppedFileResult.error("chiffon_updater.wizard.error.drop_invalid_file", null, "symlink rejected: " + jsonFile);
        }

        byte[] rawBytes;
        try {
            long size = Files.size(jsonFile);
            if (size <= 0L) {
                return DroppedFileResult.error("chiffon_updater.wizard.error.drop_invalid_file", null, "empty file: " + jsonFile);
            }
            if (size > ChiffonUriResolver.MAX_BOOTSTRAP_JSON_BYTES) {
                return DroppedFileResult.error("chiffon_updater.wizard.error.too_large", null, "size=" + size);
            }
            rawBytes = Files.readAllBytes(jsonFile);
        } catch (IOException e) {
            return DroppedFileResult.error("chiffon_updater.wizard.error.drop_read_failed", null, e.getMessage());
        }

        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(stripUtf8Bom(rawBytes));
        } catch (JsonParseException e) {
            return DroppedFileResult.error("chiffon_updater.wizard.error.drop_invalid_file", null, "JSON parse error: " + e.getMessage());
        }

        // Case 1: Standard chiffon-updater.json (config_version / trusted_keys)
        if (root.get("config_version") != null || root.get("trusted_keys") != null) {
            try {
                UpdaterConfig cfg = UpdaterConfigLoader.load(jsonFile);
                List<String> mirrorHosts = extractMirrorHosts(cfg);
                String verifyHost = cfg.verify().verifyUrl().map(URI::getHost).orElse("");
                String fp = cfg.trustedKeys().isEmpty() ? "" : cfg.trustedKeys().get(0).shortFingerprint();
                return DroppedFileResult.ok(new PendingImport(
                        cfg,
                        jsonFile.getFileName().toString(),
                        mirrorHosts,
                        verifyHost,
                        fp,
                        true
                ));
            } catch (ConfigValidationException e) {
                return DroppedFileResult.error("chiffon_updater.wizard.error.config_invalid", e.getField(), e.getMessage());
            } catch (IOException e) {
                return DroppedFileResult.error("chiffon_updater.wizard.error.drop_read_failed", null, e.getMessage());
            }
        }

        // Case 2: Bootstrap chiffon.json (schema_version) — MUST verify companion .sig against Key A
        if (root.get("schema_version") != null && root.get("release_url") != null) {
            Path sigFile = locateCompanionSig(jsonFile, paths);
            if (sigFile == null || !Files.isRegularFile(sigFile) || Files.isSymbolicLink(sigFile)) {
                return DroppedFileResult.error(
                        "chiffon_updater.wizard.error.drop_missing_sig",
                        jsonFile.getFileName().toString() + ".sig",
                        "companion signature missing for " + jsonFile
                );
            }
            String sigBase64;
            try {
                long sigSize = Files.size(sigFile);
                if (sigSize <= 0L || sigSize > ChiffonUriResolver.MAX_SIGNATURE_BYTES) {
                    return DroppedFileResult.error("chiffon_updater.wizard.error.invalid_signature", null, "sig size=" + sigSize);
                }
                sigBase64 = Files.readString(sigFile, StandardCharsets.UTF_8).trim();
            } catch (IOException e) {
                return DroppedFileResult.error("chiffon_updater.wizard.error.drop_read_failed", null, e.getMessage());
            }

            PublicKey keyA = locateKeyAForDroppedBootstrap(jsonFile, root, paths, currentUriInput);
            if (keyA == null) {
                return DroppedFileResult.error(
                        "chiffon_updater.wizard.error.drop_missing_key",
                        null,
                        "no Key A public key found alongside " + jsonFile
                );
            }
            if (!Ed25519Verifier.verifyBase64(rawBytes, sigBase64, keyA)) {
                return DroppedFileResult.error(
                        "chiffon_updater.wizard.error.invalid_signature",
                        null,
                        "Ed25519 signature verification failed for dropped " + jsonFile
                );
            }
            try {
                BootstrapManifest manifest = BootstrapManifestParser.parseAndValidate(rawBytes, keyA, false);
                UpdaterConfig cfg = manifest.toUpdaterConfig(keyA);
                String verifyHost = manifest.verify().verifyUrl().map(URI::getHost).orElse("");
                return DroppedFileResult.ok(new PendingImport(
                        cfg,
                        jsonFile.getFileName().toString(),
                        manifest.mirrorHosts(),
                        verifyHost,
                        Ed25519Keys.shortFingerprint(keyA),
                        true
                ));
            } catch (BootstrapException be) {
                return DroppedFileResult.error(mapBootstrapErrorKey(be.errorCode()), null, be.getMessage());
            }
        }

        return DroppedFileResult.error("chiffon_updater.wizard.error.drop_unrecognized_json", null, "unrecognized JSON schema: " + jsonFile);
    }

    private static Path locateCompanionSig(Path jsonFile, List<Path> droppedPaths) {
        String expectedSigName = jsonFile.getFileName().toString() + ".sig";
        for (Path p : droppedPaths) {
            if (p != null && Files.isRegularFile(p)
                    && p.getFileName().toString().equalsIgnoreCase(expectedSigName)) {
                return p.toAbsolutePath().normalize();
            }
        }
        Path sibling = jsonFile.resolveSibling(expectedSigName);
        if (Files.isRegularFile(sibling)) {
            return sibling;
        }
        return null;
    }

    private static PublicKey locateKeyAForDroppedBootstrap(
            Path jsonFile,
            JsonValue.JsonObject root,
            List<Path> droppedPaths,
            String currentUriInput
    ) {
        if (currentUriInput != null && !currentUriInput.isBlank()) {
            try {
                ParsedChiffonUri parsed = ChiffonUriResolver.parseUri(currentUriInput.trim());
                return parsed.keyA();
            } catch (BootstrapException ignored) {
            }
        }
        for (Path p : droppedPaths) {
            if (p != null && Files.isRegularFile(p) && !Files.isSymbolicLink(p)
                    && p.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".pub")) {
                PublicKey pub = tryReadPublicKeyFile(p);
                if (pub != null) {
                    return pub;
                }
            }
        }
        List<String> candidateNames = new ArrayList<>();
        if (root.get("key_id") instanceof JsonValue.JsonString kid && !kid.value().isBlank()) {
            candidateNames.add(kid.value().trim() + ".pub");
        }
        String fileName = jsonFile.getFileName().toString();
        if (fileName.toLowerCase(Locale.ROOT).endsWith(".json")) {
            candidateNames.add(fileName.substring(0, fileName.length() - 5) + ".pub");
        }
        candidateNames.add("chiffon.pub");
        for (String name : candidateNames) {
            Path sib = jsonFile.resolveSibling(name);
            if (Files.isRegularFile(sib) && !Files.isSymbolicLink(sib)) {
                PublicKey pub = tryReadPublicKeyFile(sib);
                if (pub != null) {
                    return pub;
                }
            }
        }
        if (root.get("public_key") instanceof JsonValue.JsonString pk && !pk.value().isBlank()) {
            try {
                return Ed25519Keys.decodePublicKeyAnyFormat(pk.value().trim());
            } catch (IllegalArgumentException ignored) {
            }
        }
        return null;
    }

    private static PublicKey tryReadPublicKeyFile(Path path) {
        try {
            if (Files.size(path) <= 0L || Files.size(path) > 4096L) {
                return null;
            }
            String raw = Files.readString(path, StandardCharsets.UTF_8).trim();
            return Ed25519Keys.decodePublicKeyAnyFormat(raw);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    private static List<String> extractMirrorHosts(UpdaterConfig cfg) {
        Set<String> hosts = new LinkedHashSet<>();
        for (MirrorSpec m : cfg.mirrorSpecs()) {
            if (m.baseUrl().getHost() != null && !m.baseUrl().getHost().isBlank()) {
                hosts.add(m.baseUrl().getHost());
            }
        }
        return List.copyOf(hosts);
    }

    private static byte[] stripUtf8Bom(byte[] bytes) {
        if (bytes.length >= 3
                && (bytes[0] & 0xFF) == 0xEF
                && (bytes[1] & 0xFF) == 0xBB
                && (bytes[2] & 0xFF) == 0xBF) {
            byte[] stripped = new byte[bytes.length - 3];
            System.arraycopy(bytes, 3, stripped, 0, stripped.length);
            return stripped;
        }
        return bytes;
    }
}
