package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.CliUrlValidator;
import dev.chiffonupdater.cli.util.GitRepoGuard;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.LiveNotice;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.security.PackVersion;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * {@code chiffon-updater-tools push}: pushes a Key A signed {@code release.json + .sig} (or hot
 * {@code live_notice} / {@code auth-config} update) to {@link HandshakeServer} with admin token,
 * OR exports a static Key B signed {@code handshake.json} compatible with FR-3.19b.
 */
public final class PushCommand {
    private static final String USER_AGENT = "ChiffonUpdater/1.0 (Java 21)";

    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--mode",
            "--url",
            "--release",
            "--sig",
            "--admin-token",
            "--admin-token-env",
            "--key",
            "--key-id",
            "--notice-file",
            "--notice-id",
            "--notice-title-zh",
            "--notice-title-en",
            "--notice-body-zh",
            "--notice-body-en",
            "--auth-required",
            "--auth-passcode",
            "--auth-passcode-env",
            "--auth-hint-zh",
            "--auth-hint-en",
            "--export-static",
            "--key-b",
            "--key-b-pub",
            "--key-a-pub",
            "--reason"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of(
            "--clear-notice",
            "--allow-downgrade"
    );

    private PushCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        Optional<Path> exportStaticOpt = args.getOptionalPath("--export-static");
        if (exportStaticOpt.isPresent()) {
            executeStaticExport(args, exportStaticOpt.get(), out);
            return;
        }

        String mode = args.getOptional("--mode").orElse("publish").trim().toLowerCase();
        String baseUrlRaw = args.getRequired("--url");
        URI baseUri;
        try {
            baseUri = CliUrlValidator.validateBaseUrl(baseUrlRaw);
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Invalid --url: " + e.getMessage(), e);
        }

        String adminToken = resolveSecretOption(args, "--admin-token", "--admin-token-env", "admin token");

        switch (mode) {
            case "publish" -> pushRelease(args, baseUri, adminToken, out);
            case "notice" -> {
                rejectRollbackFlagsOutsidePublish(args, mode);
                pushNotice(args, baseUri, adminToken, out);
            }
            case "auth-config" -> {
                rejectRollbackFlagsOutsidePublish(args, mode);
                pushAuthConfig(args, baseUri, adminToken, out);
            }
            default -> throw CliException.usage("Unknown --mode '" + mode + "'. Allowed: publish, notice, auth-config");
        }
    }

    private static void rejectRollbackFlagsOutsidePublish(CliArgs args, String mode) {
        if (args.hasFlag("--allow-downgrade") || args.getOptional("--reason").isPresent()) {
            throw CliException.usage("--allow-downgrade and --reason are only supported in --mode publish (got --mode " + mode + ")");
        }
    }

    private static void pushRelease(CliArgs args, URI baseUri, String adminToken, PrintStream out) throws IOException {
        Path releasePath = args.getRequiredPath("--release");
        Path sigPath = args.getOptionalPath("--sig").orElseGet(() -> Path.of(releasePath.toString() + ".sig"));
        if (!Files.isRegularFile(releasePath)) {
            throw CliException.failure("release.json does not exist: " + releasePath);
        }
        if (!Files.isRegularFile(sigPath)) {
            throw CliException.failure("release.json.sig does not exist: " + sigPath);
        }

        // Exact raw untouched bytes of release.json (FR-3.2, FR-3.17)
        byte[] rawReleaseBytes = Files.readAllBytes(releasePath);
        if (rawReleaseBytes.length == 0) {
            throw CliException.failure("release.json is empty: " + releasePath);
        }
        if (rawReleaseBytes.length > ServerConfig.MAX_MAX_PUBLISH_BODY_BYTES) {
            throw CliException.failure("release.json size (" + rawReleaseBytes.length
                    + " bytes) exceeds maximum supported publish limit ("
                    + ServerConfig.MAX_MAX_PUBLISH_BODY_BYTES + " bytes)");
        }
        boolean allowDowngrade = args.hasFlag("--allow-downgrade");
        Optional<String> reasonOpt = args.getOptional("--reason");
        if (allowDowngrade && (reasonOpt.isEmpty() || reasonOpt.get().isBlank())) {
            throw CliException.usage("--allow-downgrade requires a non-blank --reason <text> for audit logging");
        }
        if (!allowDowngrade && reasonOpt.isPresent()) {
            throw CliException.usage("--reason can only be used together with --allow-downgrade");
        }
        String rollbackReason = reasonOpt.map(String::trim).orElse(null);
        if (rollbackReason != null && rollbackReason.length() > HandshakeServer.MAX_ROLLBACK_REASON_LENGTH) {
            throw CliException.usage("--reason exceeds maximum length of "
                    + HandshakeServer.MAX_ROLLBACK_REASON_LENGTH + " characters");
        }

        String sigBase64 = Files.readString(sigPath, StandardCharsets.UTF_8).trim();
        URI targetUri = resolveApiEndpoint(baseUri, HandshakeServer.ROUTE_PUBLISH);

        HttpResponse<String> response = sendSignedAdminPost(
                targetUri, rawReleaseBytes, sigBase64, null, null, adminToken, allowDowngrade, rollbackReason
        );
        if (response.statusCode() == 413) {
            String serverLimitText = extractServerMaxBytesHint(response.body());
            throw CliException.failure("HandshakeServer rejected publish (HTTP 413 Payload Too Large): "
                    + "release.json size is " + rawReleaseBytes.length + " bytes"
                    + serverLimitText
                    + "; increase 'max_publish_body_bytes' in chiffon-updater-server.json (default 1048576 / 1 MB) if needed. "
                    + "Server response: " + SensitiveDataRedactor.redactText(response.body(), Set.of()));
        }
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw CliException.failure("HandshakeServer rejected publish (HTTP " + response.statusCode() + "): "
                    + SensitiveDataRedactor.redactText(response.body(), Set.of()));
        }

        boolean rolledBack = isRolledBackResponse(response.body());
        if (rolledBack) {
            out.println("Rolled back release pointer on handshake server (audited):");
            out.println("  endpoint       : " + SensitiveDataRedactor.redactUrl(targetUri, Set.of()));
            out.println("  release_sha256 : " + HashUtil.sha256Hex(rawReleaseBytes));
            out.println("  reason         : " + rollbackReason);
            out.println("  status         : HTTP " + response.statusCode());
            out.println("  [WARN] Clients already on a higher version remain protected by local anti-downgrade baseline.");
            out.println("         For seamless fleet-wide rollback without clearing client state, re-publish the older content under a higher version (+1).");
        } else {
            out.println("Pushed release to handshake server:");
            out.println("  endpoint       : " + SensitiveDataRedactor.redactUrl(targetUri, Set.of()));
            out.println("  release_sha256 : " + HashUtil.sha256Hex(rawReleaseBytes));
            out.println("  status         : HTTP " + response.statusCode());
        }
    }

    private static void pushNotice(CliArgs args, URI baseUri, String adminToken, PrintStream out) throws IOException {
        Path keyAPrivPath = args.getRequiredPath("--key");
        GitRepoGuard.assertNotInsideGitRepository(keyAPrivPath, "Key A private key");
        String keyId = KeyFiles.validateKeyId(args.getRequired("--key-id"));
        PrivateKey keyAPriv = KeyFiles.readPrivateKey(keyAPrivPath);

        long timestampSec = Instant.now().getEpochSecond();
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        if (args.hasFlag("--clear-notice")) {
            obj.put("action", new JsonValue.JsonString("clear"));
        } else if (args.getOptionalPath("--notice-file").isPresent()) {
            JsonValue.JsonObject fileObj;
            try {
                fileObj = StrictJsonParser.parseObject(Files.readAllBytes(args.getOptionalPath("--notice-file").get()));
            } catch (JsonParseException e) {
                throw CliException.failure("Invalid JSON in --notice-file: " + e.getMessage(), e);
            }
            obj.putAll(fileObj.members());
        } else {
            LiveNotice notice = buildLiveNoticeFromArgs(args);
            obj.put("action", new JsonValue.JsonString("set"));
            obj.put("id", new JsonValue.JsonString(notice.id()));
            obj.put("published", new JsonValue.JsonString(notice.publishedRaw()));
            obj.put("title", notice.toJson().get("title"));
            obj.put("body", notice.toJson().get("body"));
        }
        obj.put("timestamp", JsonValue.JsonNumber.of(timestampSec));
        byte[] rawBody = JsonWriter.writeCompact(new JsonValue.JsonObject(obj)).getBytes(StandardCharsets.UTF_8);

        String sigBase64 = Ed25519Signer.signBase64(rawBody, keyAPriv);
        URI targetUri = resolveApiEndpoint(baseUri, HandshakeServer.ROUTE_NOTICE);
        HttpResponse<String> response = sendSignedAdminPost(targetUri, rawBody, sigBase64, keyId, timestampSec, adminToken);
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw CliException.failure("HandshakeServer rejected notice update (HTTP " + response.statusCode() + "): "
                    + SensitiveDataRedactor.redactText(response.body(), Set.of()));
        }
        out.println("Updated live_notice on handshake server (HTTP " + response.statusCode() + ").");
    }

    private static void pushAuthConfig(CliArgs args, URI baseUri, String adminToken, PrintStream out) throws IOException {
        Path keyAPrivPath = args.getRequiredPath("--key");
        GitRepoGuard.assertNotInsideGitRepository(keyAPrivPath, "Key A private key");
        String keyId = KeyFiles.validateKeyId(args.getRequired("--key-id"));
        PrivateKey keyAPriv = KeyFiles.readPrivateKey(keyAPrivPath);

        boolean required = parseRequiredBoolean(args.getRequired("--auth-required"), "--auth-required");
        String passcode = resolveOptionalSecret(args, "--auth-passcode", "--auth-passcode-env");
        Map<String, String> hint = collectHintMap(args);

        long timestampSec = Instant.now().getEpochSecond();
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("required", new JsonValue.JsonBoolean(required));
        if (passcode != null && !passcode.isEmpty()) {
            obj.put("passcode", new JsonValue.JsonString(passcode));
        }
        Map<String, JsonValue> hintObj = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : hint.entrySet()) {
            hintObj.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
        }
        obj.put("hint", new JsonValue.JsonObject(hintObj));
        obj.put("timestamp", JsonValue.JsonNumber.of(timestampSec));

        byte[] rawBody = JsonWriter.writeCompact(new JsonValue.JsonObject(obj)).getBytes(StandardCharsets.UTF_8);
        String sigBase64 = Ed25519Signer.signBase64(rawBody, keyAPriv);
        URI targetUri = resolveApiEndpoint(baseUri, HandshakeServer.ROUTE_AUTH_CONFIG);
        HttpResponse<String> response = sendSignedAdminPost(targetUri, rawBody, sigBase64, keyId, timestampSec, adminToken);
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw CliException.failure("HandshakeServer rejected auth-config update (HTTP " + response.statusCode() + "): "
                    + SensitiveDataRedactor.redactText(response.body(), Set.of()));
        }
        out.println("Updated download auth config on handshake server (required=" + required + ", HTTP " + response.statusCode() + ").");
    }

    /**
     * Exports a static Key B signed {@code handshake.json} compatible with FR-3.19b.
     */
    private static void executeStaticExport(CliArgs args, Path outPath, PrintStream out) throws IOException {
        Path releasePath = args.getRequiredPath("--release");
        Path keyBPrivPath = args.getRequiredPath("--key-b");
        GitRepoGuard.assertNotInsideGitRepository(keyBPrivPath, "Key B private key");
        if (!Files.isRegularFile(releasePath)) {
            throw CliException.failure("release.json does not exist: " + releasePath);
        }

        PrivateKey keyBPriv = KeyFiles.readPrivateKey(keyBPrivPath);
        Optional<String> keyBPubOpt = args.getOptional("--key-b-pub");
        Optional<String> keyAPubOpt = args.getOptional("--key-a-pub");
        if (keyBPubOpt.isPresent() && keyAPubOpt.isPresent()) {
            PublicKey keyBPub = KeyFiles.readPublicKeyOrBase64(keyBPubOpt.get());
            PublicKey keyAPub = KeyFiles.readPublicKeyOrBase64(keyAPubOpt.get());
            if (Ed25519Keys.samePublicKey(keyBPub, keyAPub)) {
                throw CliException.failure("Key B public key must NOT equal Key A public key (FR-3.13)");
            }
        }

        byte[] rawReleaseBytes = Files.readAllBytes(releasePath);
        String releaseSha256 = HashUtil.sha256Hex(rawReleaseBytes);
        JsonValue.JsonObject releaseObj;
        try {
            releaseObj = StrictJsonParser.parseObject(rawReleaseBytes);
        } catch (JsonParseException e) {
            throw CliException.failure("release.json is not valid JSON: " + e.getMessage(), e);
        }

        String version = requireJsonString(releaseObj, "version");
        PackVersion.parse(version);
        String channel = requireJsonString(releaseObj, "channel");
        String publishedRaw = requireJsonString(releaseObj, "published");
        OffsetDateTime published;
        try {
            published = OffsetDateTime.parse(publishedRaw);
        } catch (DateTimeParseException e) {
            throw CliException.failure("Invalid published timestamp in release.json: " + publishedRaw, e);
        }

        Optional<LiveNotice> notice = Optional.empty();
        if (args.getOptionalPath("--notice-file").isPresent()) {
            notice = Optional.of(parseNoticeFile(args.getOptionalPath("--notice-file").get()));
        } else if (args.getOptional("--notice-id").isPresent() || args.getOptional("--notice-body-zh").isPresent()
                || args.getOptional("--notice-body-en").isPresent()) {
            notice = Optional.of(buildLiveNoticeFromArgs(args));
        }

        Optional<DownloadAuthDescriptor> authDesc = Optional.empty();
        if (args.getOptional("--auth-required").isPresent()) {
            boolean req = parseRequiredBoolean(args.getOptional("--auth-required").get(), "--auth-required");
            authDesc = Optional.of(new DownloadAuthDescriptor(req, collectHintMap(args)));
        }

        HandshakePayload payload = new HandshakePayload(
                HandshakePayload.CURRENT_SCHEMA_VERSION,
                version,
                channel,
                releaseSha256,
                publishedRaw,
                published,
                notice,
                authDesc
        );
        HandshakeEnvelope envelope = HandshakeEnvelope.sign(payload, keyBPriv);
        AtomicFileOps.writeAtomically(outPath, envelope.toPrettyUtf8Bytes());

        out.println("Exported static handshake.json (FR-3.19b):");
        out.println("  output         : " + outPath.toAbsolutePath().normalize());
        out.println("  version        : " + version);
        out.println("  channel        : " + channel);
        out.println("  release_sha256 : " + releaseSha256);
    }

    private static HttpResponse<String> sendSignedAdminPost(
            URI endpoint,
            byte[] rawBody,
            String keyASigBase64,
            String keyId,
            Long timestampEpochSec,
            String adminToken
    ) throws IOException {
        return sendSignedAdminPost(endpoint, rawBody, keyASigBase64, keyId, timestampEpochSec, adminToken, false, null);
    }

    private static HttpResponse<String> sendSignedAdminPost(
            URI endpoint,
            byte[] rawBody,
            String keyASigBase64,
            String keyId,
            Long timestampEpochSec,
            String adminToken,
            boolean allowDowngrade,
            String rollbackReason
    ) throws IOException {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(endpoint)
                .POST(HttpRequest.BodyPublishers.ofByteArray(rawBody))
                .timeout(Duration.ofSeconds(15))
                .header("User-Agent", USER_AGENT)
                .header("Content-Type", "application/json; charset=utf-8")
                .header("Authorization", "Bearer " + adminToken)
                .header(HandshakeServer.HEADER_SIGNATURE, keyASigBase64);
        if (keyId != null && !keyId.isBlank()) {
            reqBuilder.header(HandshakeServer.HEADER_KEY_ID, keyId);
        }
        if (timestampEpochSec != null) {
            reqBuilder.header(HandshakeServer.HEADER_TIMESTAMP, Long.toString(timestampEpochSec));
        }
        if (allowDowngrade) {
            reqBuilder.header(HandshakeServer.HEADER_ALLOW_DOWNGRADE, "true");
            if (rollbackReason != null && !rollbackReason.isBlank()) {
                reqBuilder.header(HandshakeServer.HEADER_ROLLBACK_REASON,
                        URLEncoder.encode(rollbackReason, StandardCharsets.UTF_8));
                reqBuilder.header(HandshakeServer.HEADER_ROLLBACK_REASON_ENCODING, "url");
            }
        }
        try {
            return client.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw CliException.failure("HTTP push interrupted", e);
        }
    }

    private static boolean isRolledBackResponse(String responseBody) {
        if (responseBody == null || responseBody.isBlank()) {
            return false;
        }
        try {
            JsonValue.JsonObject obj = StrictJsonParser.parseObject(responseBody.getBytes(StandardCharsets.UTF_8));
            return obj.get("rolled_back") instanceof JsonValue.JsonBoolean b && b.value();
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static String extractServerMaxBytesHint(String responseBody) {
        if (responseBody == null || responseBody.isBlank()) {
            return "";
        }
        try {
            JsonValue.JsonObject obj = StrictJsonParser.parseObject(responseBody.getBytes(StandardCharsets.UTF_8));
            JsonValue maxVal = obj.get("max_bytes");
            if (maxVal instanceof JsonValue.JsonNumber n && n.isInteger()) {
                return " (server limit: " + n.asLongExact() + " bytes)";
            }
        } catch (RuntimeException ignored) {
        }
        return "";
    }

    private static URI resolveApiEndpoint(URI baseUri, String route) {
        String rawPath = baseUri.getRawPath();
        if (rawPath != null && (rawPath.endsWith(HandshakeServer.ROUTE_PUBLISH)
                || rawPath.endsWith(HandshakeServer.ROUTE_RELEASE)
                || rawPath.endsWith(HandshakeServer.ROUTE_NOTICE)
                || rawPath.endsWith(HandshakeServer.ROUTE_AUTH_CONFIG))) {
            return baseUri;
        }
        String base = baseUri.toASCIIString();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return URI.create(base + route);
    }

    private static String resolveSecretOption(CliArgs args, String directFlag, String envFlag, String label) {
        String val = resolveOptionalSecret(args, directFlag, envFlag);
        if (val == null || val.isBlank()) {
            throw CliException.usage("Missing " + label + ": specify " + directFlag + " <value> or " + envFlag + " <ENV_VAR>");
        }
        return val;
    }

    private static String resolveOptionalSecret(CliArgs args, String directFlag, String envFlag) {
        Optional<String> direct = args.getOptional(directFlag);
        if (direct.isPresent()) {
            return direct.get();
        }
        Optional<String> envName = args.getOptional(envFlag);
        if (envName.isPresent()) {
            String envVal = System.getenv(envName.get());
            if (envVal == null || envVal.isBlank()) {
                throw CliException.failure("Environment variable '" + envName.get() + "' is not set or blank");
            }
            return envVal.trim();
        }
        return null;
    }

    private static LiveNotice buildLiveNoticeFromArgs(CliArgs args) {
        String id = args.getOptional("--notice-id")
                .orElse("notice-" + OffsetDateTime.now().toEpochSecond());
        String publishedRaw = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        Map<String, String> title = new LinkedHashMap<>();
        args.getOptional("--notice-title-zh").ifPresent(v -> title.put("zh_cn", v));
        args.getOptional("--notice-title-en").ifPresent(v -> title.put("en_us", v));
        Map<String, String> body = new LinkedHashMap<>();
        args.getOptional("--notice-body-zh").ifPresent(v -> body.put("zh_cn", v));
        args.getOptional("--notice-body-en").ifPresent(v -> body.put("en_us", v));
        if (body.isEmpty()) {
            throw CliException.usage("Notice requires --notice-body-zh and/or --notice-body-en (or --notice-file)");
        }
        return new LiveNotice(id, publishedRaw, OffsetDateTime.parse(publishedRaw), title, body);
    }

    private static LiveNotice parseNoticeFile(Path path) throws IOException {
        JsonValue.JsonObject obj = StrictJsonParser.parseObject(Files.readAllBytes(path));
        String id = requireJsonString(obj, "id");
        String publishedRaw = obj.get("published") instanceof JsonValue.JsonString s && !s.value().isBlank()
                ? s.value()
                : OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS).toString();
        Map<String, String> title = parseJsonStringMap(obj.get("title"));
        Map<String, String> body = parseJsonStringMap(obj.get("body"));
        return new LiveNotice(id, publishedRaw, OffsetDateTime.parse(publishedRaw), title, body);
    }

    private static Map<String, String> collectHintMap(CliArgs args) {
        Map<String, String> hint = new LinkedHashMap<>();
        args.getOptional("--auth-hint-zh").ifPresent(v -> hint.put("zh_cn", v));
        args.getOptional("--auth-hint-en").ifPresent(v -> hint.put("en_us", v));
        return hint;
    }

    private static boolean parseRequiredBoolean(String raw, String optName) {
        if ("true".equalsIgnoreCase(raw.trim())) {
            return true;
        }
        if ("false".equalsIgnoreCase(raw.trim())) {
            return false;
        }
        throw CliException.usage("Option " + optName + " must be 'true' or 'false', got: " + raw);
    }

    private static String requireJsonString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw CliException.failure("JSON missing required string field '" + key + "'");
        }
        return s.value();
    }

    private static Map<String, String> parseJsonStringMap(JsonValue val) {
        if (!(val instanceof JsonValue.JsonObject obj)) {
            return Map.of();
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
            if (e.getValue() instanceof JsonValue.JsonString s) {
                out.put(e.getKey(), s.value());
            }
        }
        return out;
    }

    public static String usage() {
        return """
                Usage:
                  chiffon-updater-tools push --url <server-url> --release <release.json> [--sig <release.json.sig>] [--allow-downgrade --reason <text>] (--admin-token <tok> | --admin-token-env <VAR>)
                  chiffon-updater-tools push --url <server-url> --mode notice (--clear-notice | --notice-id <id> --notice-body-zh <md> ...) --key <keyA.priv> --key-id <id> (--admin-token ...)
                  chiffon-updater-tools push --url <server-url> --mode auth-config --auth-required true|false [--auth-passcode <p> | --auth-passcode-env <VAR>] [--auth-hint-zh <t>] --key <keyA.priv> --key-id <id> (--admin-token ...)
                  chiffon-updater-tools push --export-static <handshake.json> --release <release.json> --key-b <keyB.priv> [--notice-file <json>] [--auth-required true|false ...]

                Pushes signed releases/notices/auth-config to HandshakeServer or exports static handshake.json (FR-3.17, FR-3.19b).
                Audited rollback: pass --allow-downgrade --reason <text> to revert the server pointer (Key A signature still enforced; client anti-downgrade baseline remains active).""";
    }
}
