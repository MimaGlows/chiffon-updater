package dev.chiffonupdater.server.workbench;

import com.sun.net.httpserver.HttpExchange;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthApiException;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.modrinth.ModrinthModels;
import dev.chiffonupdater.core.mrpack.MrpackModels;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.status.MinecraftSlpClient;
import dev.chiffonupdater.core.status.SlpProbeConfig;
import dev.chiffonupdater.core.status.SlpStatusResult;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminAuditLogger;
import dev.chiffonupdater.server.status.ServerStatusProxyService;
import dev.chiffonupdater.server.status.StatusTargetConfig;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Isolated {@code /api/workbench/*} REST API handler mounted exclusively behind {@code AdminHttpHandler}
 * security gates (loopback peer check in standalone mode, Host anti-DNS-rebinding, CSRF, and admin auth).
 *
 * <p>All file uploads stream directly to bounded temporary files on disk (never buffering large archives
 * into heap {@code byte[]}) with per-endpoint size caps.
 */
public final class WorkbenchApiHandler {
    private static final int MAX_JSON_BODY_BYTES = 512 * 1024;
    private static final long MAX_JSON_LOGO_BASE64_BODY_BYTES = 6L * 1024 * 1024;

    public interface WorkbenchRuntimeBridge {
        ServerMode mode();

        Path dataDir();

        Path staticPackDir();

        Path effectiveKeyAStorePath();

        Path configuredUpdaterModJarPath();

        URI effectivePublicBaseUrl(WorkspaceModels.WorkspaceState workspace);

        void updateRuntimePublicBaseUrl(URI nextPublicBaseUrl);

        Optional<String> currentPublishedVersion();

        boolean isStandaloneKeyAUnlocked();

        TrustedKey activeKeyAPublicKey();

        PublicKey keyBPublicKey();

        EncryptedKeyStore.KeyStoreMetadata initializeOrUnlockStandaloneKeyA(String keyId, char[] password)
                throws IOException, EncryptedKeyStore.KeyStoreUnlockException;

        void lockStandaloneKeyA();

        default int businessPort() {
            return dev.chiffonupdater.server.ServerConfig.DEFAULT_STANDALONE_PORT;
        }

        default PublicAddressProbeService.ProbeChallenge issueStandaloneProbeChallenge() {
            return null;
        }
    }

    private final WorkspaceStore store;
    private final WorkspacePublisher publisher;
    private final MrpackBootstrapExporter mrpackExporter;
    private final WorkbenchRuntimeBridge runtime;
    private final AdminAuditLogger auditLogger;
    private final ModrinthApiClient customModrinthClient;
    private final ServerStatusProxyService statusProxyService;
    private final PublicAddressProbeService addressProbeService;
    private final ModpackImportService modpackImportService;
    private final LoaderVersionLookupService loaderVersionLookupService;

    public WorkbenchApiHandler(
            WorkspaceStore store,
            WorkspacePublisher publisher,
            MrpackBootstrapExporter mrpackExporter,
            WorkbenchRuntimeBridge runtime,
            AdminAuditLogger auditLogger
    ) {
        this(store, publisher, mrpackExporter, runtime, auditLogger, null, null);
    }

    public WorkbenchApiHandler(
            WorkspaceStore store,
            WorkspacePublisher publisher,
            MrpackBootstrapExporter mrpackExporter,
            WorkbenchRuntimeBridge runtime,
            AdminAuditLogger auditLogger,
            ModrinthApiClient customModrinthClient
    ) {
        this(store, publisher, mrpackExporter, runtime, auditLogger, customModrinthClient, null);
    }

    public WorkbenchApiHandler(
            WorkspaceStore store,
            WorkspacePublisher publisher,
            MrpackBootstrapExporter mrpackExporter,
            WorkbenchRuntimeBridge runtime,
            AdminAuditLogger auditLogger,
            ModrinthApiClient customModrinthClient,
            ServerStatusProxyService statusProxyService
    ) {
        this.store = Objects.requireNonNull(store, "store");
        this.publisher = Objects.requireNonNull(publisher, "publisher");
        this.mrpackExporter = Objects.requireNonNull(mrpackExporter, "mrpackExporter");
        this.runtime = Objects.requireNonNull(runtime, "runtime");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger");
        this.customModrinthClient = customModrinthClient;
        this.statusProxyService = statusProxyService;
        this.addressProbeService = new PublicAddressProbeService();
        this.modpackImportService = new ModpackImportService();
        this.loaderVersionLookupService = new LoaderVersionLookupService();
    }

    public void close() {
        modpackImportService.close();
    }

    public void handle(HttpExchange exchange, String path, String method, String clientIp) throws IOException {
        try {
            if ("/api/workbench/setup".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetSetup(exchange);
                } else if ("POST".equalsIgnoreCase(method)) {
                    handlePostSetup(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "GET, POST");
                }
                return;
            }
            if ("/api/workbench/setup/updater-mod".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleUploadUpdaterMod(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/setup/probe-address".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleProbePublicAddress(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/loader-versions".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetLoaderVersions(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if ("/api/workbench/scan/preview".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleScanPreview(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/scan/commit".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleScanCommit(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/import-pack/analyze".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleImportPackAnalyze(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/import-pack/commit".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleImportPackCommit(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/import-pack/cancel".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleImportPackCancel(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/mods".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleListMods(exchange);
                } else if ("POST".equalsIgnoreCase(method)) {
                    handleAddMod(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "GET, POST");
                }
                return;
            }
            if (path.startsWith("/api/workbench/mods/")) {
                String tail = path.substring("/api/workbench/mods/".length());
                if (tail.endsWith("/configs")) {
                    String modId = decodeSegment(tail.substring(0, tail.length() - "/configs".length()));
                    if ("GET".equalsIgnoreCase(method)) {
                        handleGetModConfigs(exchange, modId);
                    } else if ("PUT".equalsIgnoreCase(method)) {
                        handlePutModConfigs(exchange, modId, clientIp);
                    } else {
                        sendMethodNotAllowed(exchange, "GET, PUT");
                    }
                    return;
                }
                if (!tail.contains("/")) {
                    String modId = decodeSegment(tail);
                    if ("DELETE".equalsIgnoreCase(method)) {
                        handleDeleteMod(exchange, modId, clientIp);
                    } else {
                        sendMethodNotAllowed(exchange, "DELETE");
                    }
                    return;
                }
            }
            if ("/api/workbench/modrinth/search".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleModrinthSearch(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if (path.startsWith("/api/workbench/modrinth/projects/") && path.endsWith("/versions")) {
                if ("GET".equalsIgnoreCase(method)) {
                    String projectId = decodeSegment(path.substring(
                            "/api/workbench/modrinth/projects/".length(),
                            path.length() - "/versions".length()
                    ));
                    handleModrinthProjectVersions(exchange, projectId);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if ("/api/workbench/modrinth/install".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleModrinthInstall(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/optional-content".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetOptionalContent(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if ("/api/workbench/optional-content/items".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleAddOptionalContentItem(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if (path.startsWith("/api/workbench/optional-content/items/")) {
                String tail = path.substring("/api/workbench/optional-content/items/".length());
                if (!tail.isBlank() && !tail.contains("/")) {
                    String itemId = decodeSegment(tail);
                    if ("PUT".equalsIgnoreCase(method)) {
                        handleUpdateOptionalContentItem(exchange, itemId, clientIp);
                    } else if ("DELETE".equalsIgnoreCase(method)) {
                        handleDeleteOptionalContentItem(exchange, itemId, clientIp);
                    } else {
                        sendMethodNotAllowed(exchange, "PUT, DELETE");
                    }
                    return;
                }
            }
            if (path.startsWith("/api/workbench/optional-content/categories/")) {
                String tail = path.substring("/api/workbench/optional-content/categories/".length());
                if (!tail.isBlank() && !tail.contains("/")) {
                    String catRaw = decodeSegment(tail);
                    if ("PUT".equalsIgnoreCase(method)) {
                        handleUpdateOptionalCategory(exchange, catRaw, clientIp);
                    } else {
                        sendMethodNotAllowed(exchange, "PUT");
                    }
                    return;
                }
            }
            if ("/api/workbench/optional-groups".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleListOptionalGroups(exchange);
                } else if ("POST".equalsIgnoreCase(method)) {
                    handleCreateOptionalGroup(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "GET, POST");
                }
                return;
            }
            if (path.startsWith("/api/workbench/optional-groups/")) {
                String tail = path.substring("/api/workbench/optional-groups/".length());
                String[] parts = tail.split("/", -1);
                if (parts.length == 1 && !parts[0].isBlank()) {
                    String groupId = decodeSegment(parts[0]);
                    if ("PUT".equalsIgnoreCase(method)) {
                        handleUpdateOptionalGroup(exchange, groupId, clientIp);
                    } else if ("DELETE".equalsIgnoreCase(method)) {
                        handleDeleteOptionalGroup(exchange, groupId, clientIp);
                    } else {
                        sendMethodNotAllowed(exchange, "PUT, DELETE");
                    }
                    return;
                }
                if (parts.length == 2 && "items".equals(parts[1])) {
                    String groupId = decodeSegment(parts[0]);
                    if ("POST".equalsIgnoreCase(method)) {
                        handleAddOptionalGroupItem(exchange, groupId, clientIp);
                    } else {
                        sendMethodNotAllowed(exchange, "POST");
                    }
                    return;
                }
                if (parts.length == 3 && "items".equals(parts[1]) && !parts[2].isBlank()) {
                    String groupId = decodeSegment(parts[0]);
                    String itemId = decodeSegment(parts[2]);
                    if ("DELETE".equalsIgnoreCase(method)) {
                        handleDeleteOptionalGroupItem(exchange, groupId, itemId, clientIp);
                    } else {
                        sendMethodNotAllowed(exchange, "DELETE");
                    }
                    return;
                }
            }
            if ("/api/workbench/configs".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetConfigs(exchange);
                } else if ("PUT".equalsIgnoreCase(method)) {
                    handlePutConfigs(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "GET, PUT");
                }
                return;
            }
            if ("/api/workbench/ignores".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetIgnores(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if ("/api/workbench/ignores/unignore".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleUnignore(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/ignores/restore".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleRestoreIgnore(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/ignores/custom".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleAddCustomIgnore(exchange, clientIp);
                } else if ("DELETE".equalsIgnoreCase(method)) {
                    handleDeleteCustomIgnore(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST, DELETE");
                }
                return;
            }
            if ("/api/workbench/branding".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetBranding(exchange);
                } else if ("PUT".equalsIgnoreCase(method)) {
                    handlePutBranding(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "GET, PUT");
                }
                return;
            }
            if ("/api/workbench/branding/logo".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleUploadBrandingLogo(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/branding/asset".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetBrandingAsset(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if ("/api/workbench/launcher".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetLauncher(exchange);
                } else if ("PUT".equalsIgnoreCase(method)) {
                    handlePutLauncher(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "GET, PUT");
                }
                return;
            }
            if ("/api/workbench/status/test".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handlePostStatusTest(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if ("/api/workbench/publish".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleStartPublish(exchange, clientIp);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }
            if (path.startsWith("/api/workbench/publish/")) {
                String jobId = decodeSegment(path.substring("/api/workbench/publish/".length()));
                if ("GET".equalsIgnoreCase(method)) {
                    handleGetPublishJob(exchange, jobId);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if ("/api/workbench/export/mrpack/preview".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handlePreviewMrpack(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if ("/api/workbench/export/mrpack".equals(path)) {
                if ("GET".equalsIgnoreCase(method)) {
                    handleExportMrpack(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "GET");
                }
                return;
            }
            if ("/api/workbench/deploy-kit/preview".equals(path)) {
                if ("POST".equalsIgnoreCase(method)) {
                    handleDeployKitPreview(exchange);
                } else {
                    sendMethodNotAllowed(exchange, "POST");
                }
                return;
            }

            sendError(exchange, 404, "not_found", "Workbench route not found: " + path);
        } catch (ApiErrorException apiEx) {
            sendError(exchange, apiEx.status, apiEx.code, apiEx.getMessage());
        } catch (ModpackImportService.ModpackImportException mie) {
            sendError(exchange, mie.httpStatus(), mie.errorCode(), mie.getMessage());
        } catch (WorkspaceStore.BothSideModConfirmationRequiredException bse) {
            Map<String, JsonValue> errObj = new LinkedHashMap<>();
            errObj.put("error", new JsonValue.JsonString("both_side_confirmation_required"));
            errObj.put("message", new JsonValue.JsonString(bse.getMessage()));
            errObj.put("mod_id", WorkspaceModels.strOrNull(bse.modId()));
            errObj.put("display_name", WorkspaceModels.strOrNull(bse.displayName()));
            errObj.put("filename", WorkspaceModels.strOrNull(bse.filename()));
            sendJson(exchange, 409, new JsonValue.JsonObject(errObj));
        } catch (WorkspaceIgnoreRules.ForbiddenUnignoreException fue) {
            sendError(exchange, 403, "sensitive_file_forbidden", fue.getMessage());
        } catch (WorkspacePublisher.PublishConflictException pce) {
            sendError(exchange, 409, "publish_in_progress", pce.getMessage());
        } catch (ModrinthApiException mre) {
            int st = mre.errorCode() == ModrinthApiException.ErrorCode.RATE_LIMITED ? 429 : 502;
            sendError(exchange, st, "modrinth_" + mre.errorCode().name().toLowerCase(Locale.ROOT), mre.getMessage());
        } catch (SecurityPolicyException | SecurityException se) {
            sendError(exchange, 403, "security_violation", se.getMessage() != null ? se.getMessage() : "Security violation");
        } catch (IllegalArgumentException iae) {
            sendError(exchange, 400, "bad_request", iae.getMessage() != null ? iae.getMessage() : "Bad request");
        } catch (IllegalStateException ise) {
            sendError(exchange, 409, "invalid_state", ise.getMessage() != null ? ise.getMessage() : "Invalid state");
        }
    }

    // ==================== 1. Setup & Bootstrap Wizard ====================

    private void handleGetSetup(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        sendJson(exchange, 200, buildSetupResponse(ws));
    }

    private void handlePostSetup(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String action = optStr(root, "action", null);

        if ("lock".equalsIgnoreCase(action)) {
            if (runtime.mode() != ServerMode.STANDALONE) {
                throw new ApiErrorException(403, "key_a_forbidden_in_production",
                        "Key A keystore operations are strictly forbidden in production mode");
            }
            runtime.lockStandaloneKeyA();
            auditLogger.record(clientIp, "WORKBENCH_KEY_A_LOCK", "SUCCESS", "");
            sendJson(exchange, 200, buildSetupResponse(store.load()));
            return;
        }

        String password = optStrRaw(root, "publishing_password");
        if (password == null) {
            password = optStrRaw(root, "password");
        }
        if (password != null) {
            if (runtime.mode() != ServerMode.STANDALONE) {
                throw new ApiErrorException(403, "key_a_forbidden_in_production",
                        "Key A keystore initialization or unlocking is strictly forbidden in production mode");
            }
            if (password.length() < EncryptedKeyStore.MIN_PASSWORD_LENGTH) {
                throw new ApiErrorException(400, "weak_password",
                        "Publishing password must be at least " + EncryptedKeyStore.MIN_PASSWORD_LENGTH + " characters");
            }
            String keyId = optStr(root, "key_id", "standalone-1");
            char[] pwChars = password.toCharArray();
            try {
                EncryptedKeyStore.KeyStoreMetadata meta = runtime.initializeOrUnlockStandaloneKeyA(keyId, pwChars);
                auditLogger.record(clientIp, "WORKBENCH_KEY_A_UNLOCK", "SUCCESS",
                        "key_id=" + meta.keyId() + " fp16=" + meta.shortFingerprint());
            } catch (EncryptedKeyStore.KeyStoreUnlockException ue) {
                auditLogger.record(clientIp, "WORKBENCH_KEY_A_UNLOCK", "FAILED", "bad_password");
                throw new ApiErrorException(401, "invalid_publishing_password", ue.getMessage());
            } finally {
                java.util.Arrays.fill(pwChars, '\0');
            }
        }

        String rawPublicUrl = optStr(root, "public_base_url", null);
        URI validatedPublicUrl = null;
        if (rawPublicUrl != null) {
            String trimmed = rawPublicUrl.trim();
            while (trimmed.endsWith("/") && trimmed.length() > "http://a".length()) {
                trimmed = trimmed.substring(0, trimmed.length() - 1);
            }
            validatedPublicUrl = HostPolicy.validateUrlStructure(trimmed);
            if (validatedPublicUrl.getRawQuery() != null || validatedPublicUrl.getRawFragment() != null) {
                throw new IllegalArgumentException("public_base_url must not contain query or fragment");
            }
            runtime.updateRuntimePublicBaseUrl(validatedPublicUrl);
        }

        String rawMirror = root.get("modrinth_mirror_host") instanceof JsonValue.JsonNull
                ? ""
                : optStr(root, "modrinth_mirror_host", null);
        if (rawMirror != null && !rawMirror.isBlank()) {
            // Validate mirror host via ModrinthClientConfig
            ModrinthClientConfig.withMirror(rawMirror, true);
        }

        String rawUpdaterJarPath = optStr(root, "updater_mod_jar_path", null);
        if (rawUpdaterJarPath != null) {
            Path jarPath = Path.of(rawUpdaterJarPath.trim()).toAbsolutePath().normalize();
            store.storeUpdaterModJarFromFile(jarPath, jarPath.getFileName().toString());
        }

        final URI finalPublicUrl = validatedPublicUrl;
        final boolean hasAllowOffline = root.get("allow_offline_fallback") instanceof JsonValue.JsonBoolean;
        final boolean allowOfflineVal = optBool(root, "allow_offline_fallback", true);
        final boolean hasRewriteDl = root.get("modrinth_rewrite_downloads") instanceof JsonValue.JsonBoolean;
        final boolean rewriteDlVal = optBool(root, "modrinth_rewrite_downloads", false);

        WorkspaceModels.WorkspaceState updated = store.update(ws -> {
            WorkspaceModels.WorkspaceSetup cur = ws.setup();
            String nextPublic = finalPublicUrl != null ? finalPublicUrl.toASCIIString() : cur.publicBaseUrl();
            boolean nextOffline = hasAllowOffline ? allowOfflineVal : cur.allowOfflineFallback();
            String nextMirror = rawMirror == null ? cur.modrinthMirrorHost() : (rawMirror.isBlank() ? null : rawMirror.trim());
            boolean nextRewrite = hasRewriteDl ? rewriteDlVal : cur.modrinthRewriteDownloads();
            String prevMirror = cur.modrinthMirrorHost();
            // P1-01: When mirror host changes/clears or download rewrite is disabled, canonicalize any
            // previously persisted mirror URLs back to cdn.modrinth.com so republishing reflects the toggle.
            List<WorkspaceModels.WorkspaceMod> nextMods = ws.mods();
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = ws.extraItems();
            if (prevMirror != null && !prevMirror.isBlank()
                    && (!nextRewrite || !prevMirror.equalsIgnoreCase(nextMirror != null ? nextMirror : ""))) {
                nextMods = canonicalizeModList(ws.mods(), prevMirror);
                nextExtras = canonicalizeExtraList(ws.extraItems(), prevMirror);
            }
            return new WorkspaceModels.WorkspaceState(
                    ws.schemaVersion(), ws.updatedAt(),
                    new WorkspaceModels.WorkspaceSetup(nextPublic, nextOffline, nextMirror, nextRewrite, cur.updaterModAssetRelPath()),
                    ws.pack(), nextMods, ws.configs(), ws.optionalGroups(), nextExtras,
                    ws.denseDirectories(), ws.ignores(), ws.branding(), ws.launcher(), ws.status(), ws.bundles()
            );
        });

        auditLogger.record(clientIp, "WORKBENCH_SETUP_UPDATE", "SUCCESS", "mode=" + runtime.mode().jsonValue());
        sendJson(exchange, 200, buildSetupResponse(updated));
    }

    private void handleUploadUpdaterMod(HttpExchange exchange, String clientIp) throws IOException {
        Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String filename = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Filename")),
                query.get("filename")
        );
        if (filename == null) {
            filename = "chiffon-updater.jar";
        }
        Path tmp = streamBodyToTempFile(exchange, store.stagingDir(), WorkspaceStore.MAX_UPDATER_MOD_UPLOAD_BYTES, "32 MB");
        try {
            String assetRel = store.storeUpdaterModJarFromFile(tmp, filename);
            auditLogger.record(clientIp, "WORKBENCH_UPDATER_MOD_UPLOAD", "SUCCESS", "asset=" + assetRel);
            Map<String, JsonValue> resp = new LinkedHashMap<>();
            resp.put("status", new JsonValue.JsonString("uploaded"));
            resp.put("updater_mod_asset_rel_path", new JsonValue.JsonString(assetRel));
            sendJson(exchange, 200, new JsonValue.JsonObject(resp));
        } finally {
            AtomicFileOps.deleteQuietly(tmp);
        }
    }

    private void handleGetLoaderVersions(HttpExchange exchange) throws IOException {
        Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String rawLoader = query.get("loader");
        String mcVersion = query.get("mc_version");
        dev.chiffonupdater.core.mod.ModLoaderType loaderType = dev.chiffonupdater.core.mod.ModLoaderType.parse(rawLoader);
        LoaderVersionLookupService.LookupResult result = loaderVersionLookupService.lookup(loaderType, mcVersion);
        sendJson(exchange, 200, result.toJson());
    }

    private void handleProbePublicAddress(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String url = optStr(root, "url", "");
        String rawMode = optStr(root, "mode", runtime.mode().jsonValue());
        ServerMode probeMode = "production".equalsIgnoreCase(rawMode) ? ServerMode.PRODUCTION : ServerMode.STANDALONE;
        PublicAddressProbeService.ProbeChallenge challenge = probeMode == ServerMode.STANDALONE
                ? runtime.issueStandaloneProbeChallenge()
                : null;
        PublicAddressProbeService.ProbeResult result = addressProbeService.probe(
                url,
                probeMode,
                runtime.businessPort(),
                challenge
        );
        auditLogger.record(clientIp, "WORKBENCH_PROBE_ADDRESS", result.ok() ? "SUCCESS" : "CHECK_FAILED",
                "mode=" + probeMode.jsonValue() + " status=" + result.status());
        sendJson(exchange, 200, result.toJson());
    }

    private JsonValue.JsonObject buildSetupResponse(WorkspaceModels.WorkspaceState ws) {
        URI effectivePublic = runtime.effectivePublicBaseUrl(ws);
        TrustedKey keyA = runtime.activeKeyAPublicKey();
        Path keyAStore = runtime.effectiveKeyAStorePath();
        boolean keyAFileExists = keyAStore != null && Files.isRegularFile(keyAStore, LinkOption.NOFOLLOW_LINKS);

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("mode", new JsonValue.JsonString(runtime.mode().jsonValue()));
        resp.put("key_a_store_exists", new JsonValue.JsonBoolean(keyAFileExists));
        resp.put("key_a_unlocked", new JsonValue.JsonBoolean(runtime.isStandaloneKeyAUnlocked()));
        if (keyA != null) {
            resp.put("key_a_key_id", new JsonValue.JsonString(keyA.keyId()));
            resp.put("key_a_fingerprint_16", new JsonValue.JsonString(keyA.shortFingerprint()));
            resp.put("key_a_fingerprint_64", new JsonValue.JsonString(Ed25519Keys.fingerprint(keyA.publicKey())));
        } else {
            resp.put("key_a_key_id", JsonValue.JsonNull.INSTANCE);
            resp.put("key_a_fingerprint_16", JsonValue.JsonNull.INSTANCE);
            resp.put("key_a_fingerprint_64", JsonValue.JsonNull.INSTANCE);
        }
        resp.put("public_base_url", WorkspaceModels.strOrNull(effectivePublic != null ? effectivePublic.toASCIIString() : null));
        resp.put("pack_base_url", WorkspaceModels.strOrNull(effectivePublic != null ? (effectivePublic.toASCIIString() + "/pack") : null));
        String bootstrapUri = (effectivePublic != null && keyA != null)
                ? WorkspacePublisher.buildBootstrapUri(effectivePublic, keyA.publicKey())
                : null;
        resp.put("bootstrap_uri", WorkspaceModels.strOrNull(bootstrapUri));
        resp.put("allow_offline_fallback", new JsonValue.JsonBoolean(ws.setup().allowOfflineFallback()));
        resp.put("modrinth_mirror_host", WorkspaceModels.strOrNull(ws.setup().modrinthMirrorHost()));
        resp.put("modrinth_rewrite_downloads", new JsonValue.JsonBoolean(ws.setup().modrinthRewriteDownloads()));
        boolean hasUpdaterJar = (ws.setup().updaterModAssetRelPath() != null)
                || (runtime.configuredUpdaterModJarPath() != null && Files.isRegularFile(runtime.configuredUpdaterModJarPath()));
        resp.put("updater_mod_jar_configured", new JsonValue.JsonBoolean(hasUpdaterJar));
        resp.put("static_pack_dir_configured", new JsonValue.JsonBoolean(runtime.staticPackDir() != null));
        resp.put("workspace_initialized", new JsonValue.JsonBoolean(store.exists()));
        resp.put("current_published_version", WorkspaceModels.strOrNull(runtime.currentPublishedVersion().orElse(null)));
        resp.put("download_port", JsonValue.JsonNumber.of(runtime.businessPort()));
        List<JsonValue> ipv4Arr = new ArrayList<>();
        for (PublicAddressProbeService.LocalIpv4Candidate cand : PublicAddressProbeService.enumerateLocalIpv4Addresses()) {
            ipv4Arr.add(cand.toJson());
        }
        resp.put("local_ipv4_addresses", new JsonValue.JsonArray(ipv4Arr));
        return new JsonValue.JsonObject(resp);
    }

    // ==================== 2. Local Instance Scan & Commit ====================

    private void handleScanPreview(HttpExchange exchange) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String dirRaw = reqStr(root, "instance_dir");
        List<String> extraDirs = WorkspaceModels.readStringList(root.get("extra_dirs"));
        boolean useModrinth = optBool(root, "use_modrinth_lookup", true);
        WorkspaceModels.WorkspaceState ws = store.load();
        LocalInstanceScanner scanner = new LocalInstanceScanner(useModrinth ? resolveModrinthClient(ws) : null);
        LocalInstanceScanner.ScanPreviewReport report = scanner.preview(
                Path.of(dirRaw), extraDirs, useModrinth, ws.ignores()
        );
        sendJson(exchange, 200, report.toJson());
    }

    private void handleScanCommit(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String dirRaw = reqStr(root, "instance_dir");
        Set<String> selMods = readOptionalStringSet(root.get("selected_mod_paths"));
        Set<String> selCfgs = readOptionalStringSet(root.get("selected_config_paths"));
        Set<String> selRps = readOptionalStringSet(root.get("selected_resourcepacks"));
        Set<String> selSps = readOptionalStringSet(root.get("selected_shaderpacks"));
        List<String> extraDirs = WorkspaceModels.readStringList(root.get("extra_dirs"));
        boolean useModrinth = optBool(root, "use_modrinth_lookup", true);

        Map<String, Boolean> denseModes = new LinkedHashMap<>();
        if (root.get("dense_dir_modes") instanceof JsonValue.JsonObject dmObj) {
            for (Map.Entry<String, JsonValue> e : dmObj.members().entrySet()) {
                if (e.getValue() instanceof JsonValue.JsonBoolean b) {
                    denseModes.put(e.getKey(), b.value());
                } else if (e.getValue() instanceof JsonValue.JsonString s) {
                    denseModes.put(e.getKey(), "ARCHIVE".equalsIgnoreCase(s.value().trim()));
                }
            }
        }

        WorkspaceModels.WorkspaceState ws = store.load();
        LocalInstanceScanner scanner = new LocalInstanceScanner(useModrinth ? resolveModrinthClient(ws) : null);
        WorkspaceModels.WorkspaceState committed = scanner.commitScan(
                store,
                new LocalInstanceScanner.CommitSelection(
                        Path.of(dirRaw), selMods, selCfgs, selRps, selSps, denseModes, extraDirs, useModrinth
                )
        );
        auditLogger.record(clientIp, "WORKBENCH_SCAN_COMMIT", "SUCCESS",
                "mods=" + committed.mods().size() + " configs=" + committed.configs().size());
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("committed"));
        resp.put("mods_count", JsonValue.JsonNumber.of(committed.mods().size()));
        resp.put("configs_count", JsonValue.JsonNumber.of(committed.configs().size()));
        resp.put("extra_items_count", JsonValue.JsonNumber.of(committed.extraItems().size()));
        resp.put("dense_directories_count", JsonValue.JsonNumber.of(committed.denseDirectories().size()));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleImportPackAnalyze(HttpExchange exchange, String clientIp) throws IOException {
        Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String filename = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Filename")),
                query.get("filename")
        );
        if (filename == null) {
            filename = "modpack.zip";
        }
        String mirrorOverride = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Mirror-Host")),
                query.get("mirror_host")
        );
        Path tmp = streamBodyToTempFile(exchange, store.stagingDir(), WorkspaceStore.MAX_MODPACK_UPLOAD_BYTES, "4096 MB");
        try {
            WorkspaceModels.WorkspaceState ws = store.load();
            ModrinthApiClient mrClient = resolveModrinthClientForImport(ws, mirrorOverride);
            ModpackImportService.AnalyzeReport report = modpackImportService.analyzeArchive(tmp, filename, store, mrClient);
            auditLogger.record(clientIp, "WORKBENCH_MODPACK_ANALYZE", "SUCCESS",
                    "format=" + report.format().wireValue()
                            + " mr=" + report.modrinthOffloadCount()
                            + " self=" + report.selfHostedCount()
                            + " cf_unbundled=" + report.unbundledCurseforgeModCount());
            sendJson(exchange, 200, report.toJson());
        } finally {
            AtomicFileOps.deleteQuietly(tmp);
        }
    }

    private void handleImportPackCommit(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String previewId = reqStr(root, "preview_id");
        String conflictMode = optStr(root, "conflict_mode", "merge");
        String mcVersion = optStr(root, "mc_version", null);
        String loaderType = optStr(root, "loader_type", null);
        String loaderVersion = root.members().containsKey("loader_version")
                ? (root.get("loader_version") instanceof JsonValue.JsonString s ? s.value().trim() : "")
                : null;
        Integer javaMajor = null;
        if (root.get("java_major") instanceof JsonValue.JsonNumber n && n.isInteger()) {
            int jv = n.asIntExact();
            if (jv > 0 && jv <= 999) {
                javaMajor = jv;
            }
        }
        String packName = optStr(root, "pack_name", null);

        ModpackImportService.CommitResult result = modpackImportService.commitPreview(
                previewId,
                store,
                new ModpackImportService.CommitOverrides(conflictMode, mcVersion, loaderType, loaderVersion, javaMajor, packName)
        );
        WorkspaceModels.WorkspaceState committed = result.state();
        auditLogger.record(clientIp, "WORKBENCH_MODPACK_COMMIT", "SUCCESS",
                "mode=" + conflictMode + " mods=" + committed.mods().size() + " configs=" + committed.configs().size());
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("committed"));
        resp.put("pack", committed.pack().toJson());
        resp.put("mods_count", JsonValue.JsonNumber.of(committed.mods().size()));
        resp.put("configs_count", JsonValue.JsonNumber.of(committed.configs().size()));
        resp.put("extra_items_count", JsonValue.JsonNumber.of(committed.extraItems().size()));
        resp.put("dense_directories_count", JsonValue.JsonNumber.of(committed.denseDirectories().size()));
        resp.put("modrinth_offload_count", JsonValue.JsonNumber.of(result.modrinthOffloadCount()));
        resp.put("modrinth_offload_bytes", JsonValue.JsonNumber.of(result.modrinthOffloadBytes()));
        resp.put("self_hosted_count", JsonValue.JsonNumber.of(result.selfHostedCount()));
        resp.put("self_hosted_bytes", JsonValue.JsonNumber.of(result.selfHostedBytes()));
        resp.put("unbundled_curseforge_mod_count", JsonValue.JsonNumber.of(result.unbundledCurseforgeModCount()));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleImportPackCancel(HttpExchange exchange) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String previewId = optStr(root, "preview_id", null);
        boolean cancelled = modpackImportService.cancelPreview(previewId);
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString(cancelled ? "cancelled" : "not_found"));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private ModrinthApiClient resolveModrinthClientForImport(
            WorkspaceModels.WorkspaceState ws,
            String mirrorOverride
    ) {
        if (customModrinthClient != null) {
            return customModrinthClient;
        }
        String effectiveMirror = (mirrorOverride != null && !mirrorOverride.isBlank())
                ? mirrorOverride.trim()
                : ws.setup().modrinthMirrorHost();
        if (effectiveMirror != null && !effectiveMirror.isBlank()) {
            return new ModrinthApiClient(ModrinthClientConfig.withMirror(
                    effectiveMirror,
                    ws.setup().modrinthRewriteDownloads()
            ));
        }
        return new ModrinthApiClient(ModrinthClientConfig.defaults());
    }

    // ==================== 3. Mods & Per-Mod /config/* ====================

    private void handleListMods(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, Integer> cfgCounts = new LinkedHashMap<>();
        for (WorkspaceModels.WorkspaceConfigEntry c : ws.configs()) {
            if (c.linkedModId() != null) {
                cfgCounts.merge(c.linkedModId(), 1, Integer::sum);
            }
        }
        List<JsonValue> arr = new ArrayList<>(ws.mods().size());
        for (WorkspaceModels.WorkspaceMod m : ws.mods()) {
            Map<String, JsonValue> obj = new LinkedHashMap<>(m.toJson().members());
            obj.put("linked_configs_count", JsonValue.JsonNumber.of(cfgCounts.getOrDefault(m.id(), 0)));
            arr.add(new JsonValue.JsonObject(obj));
        }
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("mods", new JsonValue.JsonArray(arr));
        resp.put("max_upload_bytes", JsonValue.JsonNumber.of(WorkspaceStore.MAX_MOD_UPLOAD_BYTES));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleAddMod(HttpExchange exchange, String clientIp) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        WorkspaceModels.WorkspaceMod added;
        if (contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith("application/json")) {
            JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
            String localPath = reqStr(root, "local_path");
            String groupId = optStr(root, "optional_group_id", null);
            Path src = Path.of(localPath.trim()).toAbsolutePath().normalize();
            String filename = optStr(root, "filename", src.getFileName().toString());
            added = store.addLocalModFromFile(src, filename, groupId);
        } else {
            Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
            String filename = firstNonBlank(
                    decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Filename")),
                    query.get("filename")
            );
            String groupId = firstNonBlank(
                    decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Group")),
                    query.get("optional_group_id")
            );
            Path tmp = streamBodyToTempFile(exchange, store.stagingDir(), WorkspaceStore.MAX_MOD_UPLOAD_BYTES, "64 MB");
            try {
                added = store.addLocalModFromFile(tmp, filename, groupId);
            } finally {
                AtomicFileOps.deleteQuietly(tmp);
            }
        }
        auditLogger.record(clientIp, "WORKBENCH_MOD_ADD", "SUCCESS", "id=" + added.id() + " file=" + added.filename());
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("added"));
        resp.put("mod", added.toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleDeleteMod(HttpExchange exchange, String modId, String clientIp) throws IOException {
        Optional<WorkspaceModels.WorkspaceMod> removed = store.deleteMod(modId);
        if (removed.isEmpty()) {
            throw new ApiErrorException(404, "not_found", "Mod not found: " + modId);
        }
        auditLogger.record(clientIp, "WORKBENCH_MOD_DELETE", "SUCCESS", "id=" + modId);
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("deleted"));
        resp.put("id", new JsonValue.JsonString(modId));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleGetModConfigs(HttpExchange exchange, String modId) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        WorkspaceModels.WorkspaceMod mod = ws.mods().stream()
                .filter(m -> m.id().equals(modId))
                .findFirst()
                .orElseThrow(() -> new ApiErrorException(404, "not_found", "Mod not found: " + modId));

        List<JsonValue> linked = new ArrayList<>();
        List<JsonValue> unassigned = new ArrayList<>();
        for (WorkspaceModels.WorkspaceConfigEntry cfg : ws.configs()) {
            if (modId.equals(cfg.linkedModId())) {
                linked.add(cfg.toJson());
            } else if (cfg.linkedModId() == null) {
                unassigned.add(cfg.toJson());
            }
        }
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("mod", mod.toJson());
        resp.put("configs", new JsonValue.JsonArray(linked));
        resp.put("unassigned_configs", new JsonValue.JsonArray(unassigned));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handlePutModConfigs(HttpExchange exchange, String modId, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        Map<String, WorkspaceModels.ConfigSyncStrategy> strategies = new LinkedHashMap<>();
        if (root.get("strategies") instanceof JsonValue.JsonObject stObj) {
            for (Map.Entry<String, JsonValue> e : stObj.members().entrySet()) {
                if (e.getValue() instanceof JsonValue.JsonString s) {
                    strategies.put(e.getKey(), WorkspaceModels.ConfigSyncStrategy.parse(s.value()));
                }
            }
        }
        List<String> bindPaths = WorkspaceModels.readStringList(root.get("bind_paths"));
        List<String> unbindPaths = WorkspaceModels.readStringList(root.get("unbind_paths"));
        boolean hasGroupField = root.members().containsKey("optional_group_id");
        String nextGroupId = hasGroupField ? optStr(root, "optional_group_id", null) : null;
        boolean hasOptionalField = root.members().containsKey("optional");
        boolean nextOptional = hasOptionalField && optBool(root, "optional", false);
        boolean forceBothSide = optBool(root, "force_both_side", false);

        WorkspaceModels.WorkspaceState updated = store.updateModConfigsAndMembership(
                modId, strategies, bindPaths, unbindPaths, hasGroupField && !hasOptionalField, nextGroupId
        );
        if (hasOptionalField) {
            if (nextOptional) {
                boolean defEnabled = optBool(root, "optional_default_enabled", false);
                ApplyMode mode = ApplyMode.parse(optStr(root, "optional_apply_mode", "restart"));
                store.moveExistingModToOptional(modId, defEnabled, mode, nextGroupId, forceBothSide);
            } else {
                store.deleteOptionalItem(modId, true);
            }
            updated = store.load();
        }
        auditLogger.record(clientIp, "WORKBENCH_MOD_CONFIGS_UPDATE", "SUCCESS",
                "mod=" + modId + " updates=" + strategies.size());
        WorkspaceModels.WorkspaceMod updatedMod = updated.mods().stream()
                .filter(m -> m.id().equals(modId)).findFirst().orElseThrow();
        List<JsonValue> linked = updated.configs().stream()
                .filter(c -> modId.equals(c.linkedModId()))
                .map(c -> (JsonValue) c.toJson())
                .toList();
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("updated"));
        resp.put("mod", updatedMod.toJson());
        resp.put("configs", new JsonValue.JsonArray(linked));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    // ==================== 4. Modrinth Search, Versions & Install ====================

    private void handleModrinthSearch(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, String> q = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String query = q.getOrDefault("q", q.getOrDefault("query", ""));
        String projectType = q.getOrDefault("project_type", "mod");
        String mcVersion = q.getOrDefault("mc_version", ws.pack().mcVersion());
        String loader = q.get("loader");
        if (loader == null && "mod".equalsIgnoreCase(projectType)) {
            loader = ws.pack().loaderType().modrinthLoaderSlug();
        }
        int limit = parseIntOrDefault(q.get("limit"), 20);
        int offset = parseIntOrDefault(q.get("offset"), 0);

        ModrinthApiClient client = resolveModrinthClient(ws);
        ModrinthModels.SearchResult result = client.search(
                new ModrinthModels.SearchRequest(query, projectType, mcVersion, loader, limit, offset)
        );
        List<JsonValue> hitsArr = new ArrayList<>(result.hits().size());
        for (ModrinthModels.SearchHit h : result.hits()) {
            Map<String, JsonValue> ho = new LinkedHashMap<>();
            ho.put("project_id", new JsonValue.JsonString(h.projectId()));
            ho.put("slug", new JsonValue.JsonString(h.slug()));
            ho.put("title", new JsonValue.JsonString(h.title()));
            ho.put("description", new JsonValue.JsonString(h.description()));
            ho.put("project_type", new JsonValue.JsonString(h.projectType()));
            ho.put("author", new JsonValue.JsonString(h.author()));
            ho.put("icon_url", WorkspaceModels.strOrNull(h.iconUrl()));
            ho.put("downloads", JsonValue.JsonNumber.of(h.downloads()));
            ho.put("client_side", new JsonValue.JsonString(h.clientSide()));
            ho.put("server_side", new JsonValue.JsonString(h.serverSide()));
            hitsArr.add(new JsonValue.JsonObject(ho));
        }
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("hits", new JsonValue.JsonArray(hitsArr));
        resp.put("offset", JsonValue.JsonNumber.of(result.offset()));
        resp.put("limit", JsonValue.JsonNumber.of(result.limit()));
        resp.put("total_hits", JsonValue.JsonNumber.of(result.totalHits()));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleModrinthProjectVersions(HttpExchange exchange, String projectId) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, String> q = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String mcVersion = q.get("mc_version");
        String loader = q.get("loader");
        if (loader == null && "mod".equalsIgnoreCase(q.getOrDefault("project_type", ""))) {
            loader = ws.pack().loaderType().modrinthLoaderSlug();
        }
        ModrinthApiClient client = resolveModrinthClient(ws);
        List<ModrinthModels.VersionInfo> versions = client.getProjectVersions(projectId, mcVersion, loader);

        List<JsonValue> arr = new ArrayList<>(versions.size());
        for (ModrinthModels.VersionInfo v : versions) {
            Map<String, JsonValue> vo = new LinkedHashMap<>();
            vo.put("id", new JsonValue.JsonString(v.id()));
            vo.put("project_id", new JsonValue.JsonString(v.projectId()));
            vo.put("name", new JsonValue.JsonString(v.name()));
            vo.put("version_number", new JsonValue.JsonString(v.versionNumber()));
            vo.put("version_type", new JsonValue.JsonString(v.versionType()));
            vo.put("date_published", new JsonValue.JsonString(v.datePublished()));
            vo.put("game_versions", WorkspaceModels.stringListJson(v.gameVersions()));
            vo.put("loaders", WorkspaceModels.stringListJson(v.loaders()));
            ModrinthModels.VersionFile pf = v.primaryFile();
            if (pf != null) {
                Map<String, JsonValue> fo = new LinkedHashMap<>();
                fo.put("filename", new JsonValue.JsonString(pf.filename()));
                fo.put("url", new JsonValue.JsonString(pf.url()));
                fo.put("size", JsonValue.JsonNumber.of(pf.size()));
                fo.put("sha512", WorkspaceModels.strOrNull(pf.sha512()));
                vo.put("primary_file", new JsonValue.JsonObject(fo));
            } else {
                vo.put("primary_file", JsonValue.JsonNull.INSTANCE);
            }
            arr.add(new JsonValue.JsonObject(vo));
        }
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("project_id", new JsonValue.JsonString(projectId));
        resp.put("versions", new JsonValue.JsonArray(arr));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleModrinthInstall(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String projectId = reqStr(root, "project_id");
        String requestedVersionId = optStr(root, "version_id", null);
        WorkspaceModels.ExtraItemCategory category = WorkspaceModels.ExtraItemCategory.parse(
                optStr(root, "category", "MOD")
        );
        String optionalGroupId = optStr(root, "optional_group_id", null);
        boolean optionalFlag = optBool(root, "optional", optionalGroupId != null);
        boolean defaultEnabled = optBool(root, "default_enabled", false);
        boolean forceBothSide = optBool(root, "force_both_side", false);

        WorkspaceModels.WorkspaceState ws = store.load();
        ModrinthApiClient client = resolveModrinthClient(ws);
        String loader = (category == WorkspaceModels.ExtraItemCategory.MOD)
                ? ws.pack().loaderType().modrinthLoaderSlug()
                : null;
        String mcVer = ws.pack().mcVersion();

        List<ModrinthModels.VersionInfo> versions = client.getProjectVersions(projectId, mcVer, loader);
        if (versions.isEmpty() && requestedVersionId != null) {
            versions = client.getProjectVersions(projectId, null, (String) null);
        }
        ModrinthModels.VersionInfo chosen = selectModrinthVersion(versions, requestedVersionId);
        if (chosen == null) {
            throw new ApiErrorException(404, "version_not_found",
                    "No compatible Modrinth version found for project '" + projectId + "' (mc=" + mcVer + ")");
        }
        ModrinthModels.VersionFile file = chosen.primaryFile();
        if (file == null) {
            throw new ApiErrorException(422, "no_primary_file", "Modrinth version has no downloadable file");
        }

        Map<String, ModrinthModels.ProjectInfo> projects = client.getProjects(List.of(chosen.projectId()));
        ModrinthModels.ProjectInfo proj = projects.get(chosen.projectId());
        String slug = proj != null ? proj.slug() : projectId;
        String title = proj != null ? proj.title() : chosen.name();
        ModSide side = proj != null ? proj.toModSide() : ModSide.BOTH;

        String canonicalUrl = ModrinthClientConfig.canonicalizeModrinthCdnUrl(
                file.url(), ws.setup().modrinthMirrorHost(), ModrinthClientConfig.DEFAULT_CDN_HOST
        );
        WorkspaceModels.ModrinthRef ref = new WorkspaceModels.ModrinthRef(
                chosen.projectId(), chosen.id(), slug, canonicalUrl
        );

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("installed"));
        if (category == WorkspaceModels.ExtraItemCategory.MOD) {
            WorkspaceModels.WorkspaceMod added = optionalFlag
                    ? store.addOptionalModrinthMod(
                    slug, title, chosen.versionNumber(), file.filename(), side,
                    file.sha512(), file.size(), defaultEnabled, optionalGroupId, forceBothSide, ref
            )
                    : store.addModrinthMod(
                    slug, title, chosen.versionNumber(), file.filename(), side,
                    file.sha512(), file.size(), optionalGroupId, ref
            );
            auditLogger.record(clientIp, "WORKBENCH_MODRINTH_INSTALL", "SUCCESS",
                    "type=MOD project=" + chosen.projectId() + " version=" + chosen.id() + " optional=" + optionalFlag);
            resp.put("mod", added.toJson());
        } else {
            WorkspaceModels.WorkspaceExtraItem added = optionalFlag
                    ? store.addOptionalModrinthExtraItem(
                    category, title, file.filename(), file.sha512(), file.size(), defaultEnabled, optionalGroupId, ref
            )
                    : store.addModrinthExtraItem(
                    category, file.filename(), file.sha512(), file.size(), optionalGroupId, ref
            );
            auditLogger.record(clientIp, "WORKBENCH_MODRINTH_INSTALL", "SUCCESS",
                    "type=" + category.name() + " project=" + chosen.projectId() + " version=" + chosen.id() + " optional=" + optionalFlag);
            resp.put("item", added.toJson());
        }
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private static ModrinthModels.VersionInfo selectModrinthVersion(
            List<ModrinthModels.VersionInfo> versions,
            String requestedVersionId
    ) {
        if (versions == null || versions.isEmpty()) {
            return null;
        }
        if (requestedVersionId != null && !requestedVersionId.isBlank()) {
            for (ModrinthModels.VersionInfo v : versions) {
                if (v.id().equals(requestedVersionId.trim())) {
                    return v;
                }
            }
            return null;
        }
        // Prefer latest 'release' version; fall back to first (latest) beta/alpha
        for (ModrinthModels.VersionInfo v : versions) {
            if ("release".equalsIgnoreCase(v.versionType())) {
                return v;
            }
        }
        return versions.get(0);
    }

    // ==================== 5. Optional Content (v0.2.1 Folder-Level) & Legacy Optional Groups ====================

    private void handleGetOptionalContent(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, String> publishedHashesById = loadPublishedOptionalItemHashes();

        Map<WorkspaceModels.ExtraItemCategory, List<JsonValue>> byCat = new LinkedHashMap<>();
        Map<WorkspaceModels.ExtraItemCategory, Long> catBytes = new LinkedHashMap<>();
        Map<WorkspaceModels.ExtraItemCategory, Boolean> catUnknownBytes = new LinkedHashMap<>();
        Map<WorkspaceModels.ExtraItemCategory, Boolean> catAllDefault = new LinkedHashMap<>();
        List<WorkspaceModels.ExtraItemCategory> folderOrder = List.of(
                WorkspaceModels.ExtraItemCategory.SHADERPACK,
                WorkspaceModels.ExtraItemCategory.RESOURCEPACK,
                WorkspaceModels.ExtraItemCategory.MOD,
                WorkspaceModels.ExtraItemCategory.SAVES
        );
        for (WorkspaceModels.ExtraItemCategory cat : folderOrder) {
            byCat.put(cat, new ArrayList<>());
            catBytes.put(cat, 0L);
            catUnknownBytes.put(cat, Boolean.FALSE);
            catAllDefault.put(cat, Boolean.TRUE);
        }

        List<JsonValue> allItems = new ArrayList<>();
        for (WorkspaceModels.WorkspaceExtraItem item : ws.extraItems()) {
            if (!item.isOptional()) {
                continue;
            }
            WorkspaceModels.ExtraItemCategory cat = item.category();
            JsonValue.JsonObject dto = buildOptionalItemDto(item, publishedHashesById);
            byCat.get(cat).add(dto);
            allItems.add(dto);
            if (item.sizeBytes() >= 0L) {
                catBytes.merge(cat, item.sizeBytes(), Long::sum);
            } else {
                catUnknownBytes.put(cat, Boolean.TRUE);
            }
            if (!item.optionalDefaultEnabled()) {
                catAllDefault.put(cat, Boolean.FALSE);
            }
        }
        for (WorkspaceModels.WorkspaceMod mod : ws.mods()) {
            if (!mod.isOptional()) {
                continue;
            }
            WorkspaceModels.ExtraItemCategory cat = WorkspaceModels.ExtraItemCategory.MOD;
            JsonValue.JsonObject dto = buildOptionalModDto(mod, publishedHashesById);
            byCat.get(cat).add(dto);
            allItems.add(dto);
            if (mod.sizeBytes() >= 0L) {
                catBytes.merge(cat, mod.sizeBytes(), Long::sum);
            } else {
                catUnknownBytes.put(cat, Boolean.TRUE);
            }
            if (!mod.optionalDefaultEnabled()) {
                catAllDefault.put(cat, Boolean.FALSE);
            }
        }

        List<JsonValue> categoriesArr = new ArrayList<>(folderOrder.size());
        for (WorkspaceModels.ExtraItemCategory cat : folderOrder) {
            List<JsonValue> items = byCat.get(cat);
            Map<String, JsonValue> co = new LinkedHashMap<>();
            co.put("id", new JsonValue.JsonString(cat.name()));
            co.put("name", WorkspaceModels.stringMapJson(cat.toOptionalCategory().defaultLocalizedName()));
            co.put("target_dir", new JsonValue.JsonString(cat.targetDir()));
            co.put("item_count", JsonValue.JsonNumber.of(items.size()));
            long total = Boolean.TRUE.equals(catUnknownBytes.get(cat)) ? -1L : catBytes.getOrDefault(cat, 0L);
            co.put("total_bytes", JsonValue.JsonNumber.of(total));
            co.put("all_default_enabled", new JsonValue.JsonBoolean(!items.isEmpty() && Boolean.TRUE.equals(catAllDefault.get(cat))));
            co.put("items", new JsonValue.JsonArray(items));
            categoriesArr.add(new JsonValue.JsonObject(co));
        }

        Map<String, JsonValue> limits = new LinkedHashMap<>();
        limits.put("max_mod_upload_bytes", JsonValue.JsonNumber.of(WorkspaceStore.MAX_MOD_UPLOAD_BYTES));
        limits.put("max_pack_item_upload_bytes", JsonValue.JsonNumber.of(WorkspaceStore.MAX_PACK_ITEM_UPLOAD_BYTES));
        limits.put("max_save_upload_bytes", JsonValue.JsonNumber.of(WorkspaceStore.MAX_SAVE_UPLOAD_BYTES));

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("categories", new JsonValue.JsonArray(categoriesArr));
        resp.put("items", new JsonValue.JsonArray(allItems));
        resp.put("legacy_groups", new JsonValue.JsonArray(ws.optionalGroups().stream().map(g -> (JsonValue) g.toJson()).toList()));
        resp.put("limits", new JsonValue.JsonObject(limits));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleAddOptionalContentItem(HttpExchange exchange, String clientIp) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        Map<String, String> publishedHashes = loadPublishedOptionalItemHashes();

        if (contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith("application/json")) {
            JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
            String moveExistingModId = optStr(root, "existing_mod_id", null);
            boolean defaultEnabled = optBool(root, "default_enabled", false);
            boolean forceBothSide = optBool(root, "force_both_side", false);
            String legacyGroupId = optStr(root, "legacy_group_id", optStr(root, "optional_group_id", null));
            String modeRaw = optStr(root, "apply_mode", null);
            ApplyMode applyMode = modeRaw != null ? ApplyMode.parse(modeRaw) : null;

            if (moveExistingModId != null) {
                WorkspaceModels.WorkspaceMod moved = store.moveExistingModToOptional(
                        moveExistingModId, defaultEnabled, applyMode, legacyGroupId, forceBothSide
                );
                auditLogger.record(clientIp, "WORKBENCH_OPT_CONTENT_MOVE_MOD", "SUCCESS",
                        "mod=" + moved.id() + " side=" + moved.side().name() + " force_both=" + forceBothSide);
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("moved"),
                        "item", buildOptionalModDto(moved, publishedHashes)
                )));
                return;
            }

            WorkspaceModels.ExtraItemCategory category = WorkspaceModels.ExtraItemCategory.parse(reqStr(root, "category"));
            String localPath = reqStr(root, "local_path");
            Path src = Path.of(localPath.trim()).toAbsolutePath().normalize();
            String filename = optStr(root, "filename", src.getFileName().toString());
            String displayName = optStr(root, "name", null);

            if (category == WorkspaceModels.ExtraItemCategory.MOD) {
                WorkspaceModels.WorkspaceMod added = store.addOptionalModFromFile(
                        src, filename, displayName, defaultEnabled, applyMode, legacyGroupId, forceBothSide
                );
                auditLogger.record(clientIp, "WORKBENCH_OPT_CONTENT_ADD", "SUCCESS", "category=MOD id=" + added.id());
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("added"),
                        "item", buildOptionalModDto(added, publishedHashes)
                )));
            } else {
                WorkspaceModels.WorkspaceExtraItem added = store.addOptionalExtraItemFromFile(
                        src, filename, category, displayName, defaultEnabled, applyMode, legacyGroupId
                );
                auditLogger.record(clientIp, "WORKBENCH_OPT_CONTENT_ADD", "SUCCESS",
                        "category=" + category.name() + " id=" + added.id());
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("added"),
                        "item", buildOptionalItemDto(added, publishedHashes)
                )));
            }
            return;
        }

        // Streaming binary upload
        Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String filename = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Filename")),
                query.get("filename")
        );
        String catRaw = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Category")),
                query.get("category")
        );
        String nameOverride = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Name")),
                query.get("name")
        );
        String legacyGroupId = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Group")),
                query.get("legacy_group_id")
        );
        boolean defaultEnabled = "true".equalsIgnoreCase(firstNonBlank(
                exchange.getRequestHeaders().getFirst("X-Chiffon-Default-Enabled"),
                query.get("default_enabled")
        ));
        boolean forceBothSide = "true".equalsIgnoreCase(firstNonBlank(
                exchange.getRequestHeaders().getFirst("X-Chiffon-Force-Both-Side"),
                query.get("force_both_side")
        ));

        WorkspaceModels.ExtraItemCategory category = WorkspaceModels.ExtraItemCategory.parse(catRaw);
        long limit;
        String humanLimit;
        if (category == WorkspaceModels.ExtraItemCategory.MOD) {
            limit = WorkspaceStore.MAX_MOD_UPLOAD_BYTES;
            humanLimit = "64 MB";
        } else if (category == WorkspaceModels.ExtraItemCategory.SAVES) {
            limit = WorkspaceStore.MAX_SAVE_UPLOAD_BYTES;
            humanLimit = "512 MB";
        } else {
            limit = WorkspaceStore.MAX_PACK_ITEM_UPLOAD_BYTES;
            humanLimit = "256 MB";
        }
        Path tmp = streamBodyToTempFile(exchange, store.stagingDir(), limit, humanLimit);
        try {
            if (category == WorkspaceModels.ExtraItemCategory.MOD) {
                WorkspaceModels.WorkspaceMod added = store.addOptionalModFromFile(
                        tmp, filename, nameOverride, defaultEnabled, null, legacyGroupId, forceBothSide
                );
                auditLogger.record(clientIp, "WORKBENCH_OPT_CONTENT_UPLOAD", "SUCCESS", "category=MOD id=" + added.id());
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("added"),
                        "item", buildOptionalModDto(added, publishedHashes)
                )));
            } else {
                WorkspaceModels.WorkspaceExtraItem added = store.addOptionalExtraItemFromFile(
                        tmp, filename, category, nameOverride, defaultEnabled, null, legacyGroupId
                );
                auditLogger.record(clientIp, "WORKBENCH_OPT_CONTENT_UPLOAD", "SUCCESS",
                        "category=" + category.name() + " id=" + added.id());
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("added"),
                        "item", buildOptionalItemDto(added, publishedHashes)
                )));
            }
        } finally {
            AtomicFileOps.deleteQuietly(tmp);
        }
    }

    private void handleUpdateOptionalContentItem(HttpExchange exchange, String itemId, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String name = root.members().containsKey("name") ? optStr(root, "name", null) : null;
        Boolean defaultEnabled = root.members().containsKey("default_enabled")
                ? Boolean.valueOf(optBool(root, "default_enabled", false))
                : null;
        ApplyMode applyMode = root.members().containsKey("apply_mode")
                ? ApplyMode.parse(optStr(root, "apply_mode", "restart"))
                : null;
        boolean updateGroup = root.members().containsKey("legacy_group_id") || root.members().containsKey("optional_group_id");
        String legacyGroupId = root.members().containsKey("legacy_group_id")
                ? optStr(root, "legacy_group_id", null)
                : optStr(root, "optional_group_id", null);
        List<String> requires = root.members().containsKey("requires")
                ? WorkspaceModels.readStringList(root.get("requires"))
                : null;
        List<String> conflicts = root.members().containsKey("conflicts")
                ? WorkspaceModels.readStringList(root.get("conflicts"))
                : null;
        String worldFolderName = root.members().containsKey("world_folder_name")
                ? optStr(root, "world_folder_name", null)
                : null;

        Optional<WorkspaceStore.UpdatedOptionalItem> updatedOpt = store.updateOptionalItem(
                itemId, name, defaultEnabled, applyMode, updateGroup, legacyGroupId, requires, conflicts, worldFolderName
        );
        if (updatedOpt.isEmpty()) {
            throw new ApiErrorException(404, "not_found", "Optional item not found: " + itemId);
        }
        Map<String, String> publishedHashes = loadPublishedOptionalItemHashes();
        WorkspaceStore.UpdatedOptionalItem u = updatedOpt.get();
        JsonValue.JsonObject dto = u.mod() != null
                ? buildOptionalModDto(u.mod(), publishedHashes)
                : buildOptionalItemDto(u.extraItem(), publishedHashes);
        auditLogger.record(clientIp, "WORKBENCH_OPT_CONTENT_UPDATE", "SUCCESS", "id=" + itemId);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("updated"),
                "item", dto
        )));
    }

    private void handleDeleteOptionalContentItem(HttpExchange exchange, String itemId, String clientIp) throws IOException {
        Map<String, String> q = parseQueryParams(exchange.getRequestURI().getRawQuery());
        boolean moveToRequired = "true".equalsIgnoreCase(q.get("move_to_required"));
        boolean removed = store.deleteOptionalItem(itemId, moveToRequired);
        if (!removed) {
            throw new ApiErrorException(404, "not_found", "Optional item not found: " + itemId);
        }
        auditLogger.record(clientIp, "WORKBENCH_OPT_CONTENT_DELETE", "SUCCESS",
                "id=" + itemId + " move_to_required=" + moveToRequired);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString(moveToRequired ? "moved_to_required" : "deleted"),
                "item_id", new JsonValue.JsonString(itemId)
        )));
    }

    private void handleUpdateOptionalCategory(HttpExchange exchange, String catRaw, String clientIp) throws IOException {
        WorkspaceModels.ExtraItemCategory category = WorkspaceModels.ExtraItemCategory.parse(catRaw);
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        boolean defaultEnabled = optBool(root, "default_enabled", false);
        int updated = store.setCategoryDefaultEnabled(category, defaultEnabled);
        auditLogger.record(clientIp, "WORKBENCH_OPT_CATEGORY_TOGGLE", "SUCCESS",
                "category=" + category.name() + " default_enabled=" + defaultEnabled + " count=" + updated);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("updated"),
                "category", new JsonValue.JsonString(category.name()),
                "default_enabled", new JsonValue.JsonBoolean(defaultEnabled),
                "updated_count", JsonValue.JsonNumber.of(updated)
        )));
    }

    private Map<String, String> loadPublishedOptionalItemHashes() {
        Path packDir = runtime.staticPackDir();
        if (packDir == null) {
            return Map.of();
        }
        Path releaseFile = packDir.resolve("release.json");
        if (!Files.isRegularFile(releaseFile, LinkOption.NOFOLLOW_LINKS)) {
            return Map.of();
        }
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(releaseFile));
            if (!(root.get("optional_items") instanceof JsonValue.JsonArray arr)) {
                return Map.of();
            }
            Map<String, String> map = new LinkedHashMap<>();
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonObject obj) {
                    String id = optStr(obj, "id", null);
                    String hash = optStr(obj, "sha256", optStr(obj, "sha512", ""));
                    if (id != null) {
                        map.put(id, hash);
                    }
                }
            }
            return map;
        } catch (IOException | JsonParseException ignored) {
            return Map.of();
        }
    }

    private static JsonValue.JsonObject buildOptionalModDto(
            WorkspaceModels.WorkspaceMod mod,
            Map<String, String> publishedHashesById
    ) {
        String effectiveHash = mod.sha256() != null ? mod.sha256() : (mod.sha512() != null ? mod.sha512() : "");
        String pubHash = publishedHashesById.get(mod.id());
        String pubState = (pubHash != null && (pubHash.isEmpty() || pubHash.equalsIgnoreCase(effectiveHash)))
                ? "published" : "unpublished";

        Map<String, JsonValue> m = new LinkedHashMap<>();
        m.put("id", new JsonValue.JsonString(mod.id()));
        m.put("category", new JsonValue.JsonString("MOD"));
        m.put("name", new JsonValue.JsonString(mod.displayName()));
        m.put("filename", new JsonValue.JsonString(mod.filename()));
        m.put("target_rel_path", new JsonValue.JsonString("mods/" + mod.filename()));
        m.put("size_bytes", JsonValue.JsonNumber.of(mod.sizeBytes()));
        m.put("sha256", WorkspaceModels.strOrNull(mod.sha256()));
        m.put("sha512", WorkspaceModels.strOrNull(mod.sha512()));
        m.put("default_enabled", new JsonValue.JsonBoolean(mod.optionalDefaultEnabled()));
        m.put("apply_mode", new JsonValue.JsonString(mod.optionalApplyMode().jsonValue()));
        m.put("archive_format", new JsonValue.JsonString("raw"));
        m.put("legacy_group_id", WorkspaceModels.strOrNull(mod.optionalGroupId()));
        m.put("side", new JsonValue.JsonString(WorkspaceModels.sideToString(mod.side())));
        m.put("source_type", new JsonValue.JsonString(mod.sourceType().name()));
        m.put("requires", WorkspaceModels.stringListJson(mod.optionalRequires()));
        m.put("conflicts", WorkspaceModels.stringListJson(mod.optionalConflicts()));
        m.put("published_state", new JsonValue.JsonString(pubState));
        return new JsonValue.JsonObject(m);
    }

    private static JsonValue.JsonObject buildOptionalItemDto(
            WorkspaceModels.WorkspaceExtraItem item,
            Map<String, String> publishedHashesById
    ) {
        String effectiveHash = item.sha256() != null ? item.sha256() : (item.sha512() != null ? item.sha512() : "");
        String pubHash = publishedHashesById.get(item.id());
        String pubState = (pubHash != null && (pubHash.isEmpty() || pubHash.equalsIgnoreCase(effectiveHash)))
                ? "published" : "unpublished";

        Map<String, JsonValue> m = new LinkedHashMap<>();
        m.put("id", new JsonValue.JsonString(item.id()));
        m.put("category", new JsonValue.JsonString(item.category().name()));
        m.put("name", new JsonValue.JsonString(item.displayName()));
        m.put("filename", new JsonValue.JsonString(item.filename()));
        m.put("target_rel_path", new JsonValue.JsonString(item.targetRelPath()));
        if (item.worldFolderName() != null) {
            m.put("world_folder_name", new JsonValue.JsonString(item.worldFolderName()));
        }
        m.put("size_bytes", JsonValue.JsonNumber.of(item.sizeBytes()));
        m.put("sha256", WorkspaceModels.strOrNull(item.sha256()));
        m.put("sha512", WorkspaceModels.strOrNull(item.sha512()));
        m.put("default_enabled", new JsonValue.JsonBoolean(item.optionalDefaultEnabled()));
        m.put("apply_mode", new JsonValue.JsonString(item.optionalApplyMode().jsonValue()));
        m.put("archive_format", new JsonValue.JsonString(item.archiveFormat()));
        m.put("legacy_group_id", WorkspaceModels.strOrNull(item.optionalGroupId()));
        m.put("side", new JsonValue.JsonString("client"));
        m.put("source_type", new JsonValue.JsonString(item.sourceType().name()));
        m.put("requires", WorkspaceModels.stringListJson(item.optionalRequires()));
        m.put("conflicts", WorkspaceModels.stringListJson(item.optionalConflicts()));
        m.put("published_state", new JsonValue.JsonString(pubState));
        return new JsonValue.JsonObject(m);
    }

    private void handleListOptionalGroups(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        List<JsonValue> arr = new ArrayList<>(ws.optionalGroups().size());
        for (WorkspaceModels.WorkspaceOptionalGroup g : ws.optionalGroups()) {
            Map<String, JsonValue> obj = new LinkedHashMap<>(g.toJson().members());
            List<JsonValue> items = new ArrayList<>();
            for (WorkspaceModels.WorkspaceMod m : ws.mods()) {
                if (g.id().equals(m.optionalGroupId())) {
                    Map<String, JsonValue> mItem = new LinkedHashMap<>(m.toJson().members());
                    mItem.put("category", new JsonValue.JsonString("MOD"));
                    items.add(new JsonValue.JsonObject(mItem));
                }
            }
            for (WorkspaceModels.WorkspaceExtraItem item : ws.extraItems()) {
                if (g.id().equals(item.optionalGroupId())) {
                    items.add(item.toJson());
                }
            }
            obj.put("items", new JsonValue.JsonArray(items));
            arr.add(new JsonValue.JsonObject(obj));
        }
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "optional_groups", new JsonValue.JsonArray(arr),
                "max_item_upload_bytes", JsonValue.JsonNumber.of(WorkspaceStore.MAX_PACK_ITEM_UPLOAD_BYTES)
        )));
    }

    private void handleCreateOptionalGroup(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        WorkspaceModels.WorkspaceOptionalGroup group = parseOptionalGroupPayload(root, reqStr(root, "id"));
        WorkspaceModels.WorkspaceOptionalGroup created = store.createOptionalGroup(group);
        auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_CREATE", "SUCCESS", "id=" + created.id());
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("created"),
                "group", created.toJson()
        )));
    }

    private void handleUpdateOptionalGroup(HttpExchange exchange, String groupId, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        WorkspaceModels.WorkspaceOptionalGroup group = parseOptionalGroupPayload(root, groupId);
        WorkspaceModels.WorkspaceOptionalGroup updated = store.updateOptionalGroup(group);
        auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_UPDATE", "SUCCESS", "id=" + updated.id());
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("updated"),
                "group", updated.toJson()
        )));
    }

    private void handleDeleteOptionalGroup(HttpExchange exchange, String groupId, String clientIp) throws IOException {
        Map<String, String> q = parseQueryParams(exchange.getRequestURI().getRawQuery());
        boolean moveBack = !"false".equalsIgnoreCase(q.get("move_mods_to_required"));
        boolean removed = store.deleteOptionalGroup(groupId, moveBack);
        if (!removed) {
            throw new ApiErrorException(404, "not_found", "Optional group not found: " + groupId);
        }
        auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_DELETE", "SUCCESS", "id=" + groupId);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("deleted"),
                "id", new JsonValue.JsonString(groupId)
        )));
    }

    private void handleAddOptionalGroupItem(HttpExchange exchange, String groupId, String clientIp) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        if (contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith("application/json")) {
            JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
            String moveExistingModId = optStr(root, "existing_mod_id", null);
            if (moveExistingModId != null) {
                store.updateModConfigsAndMembership(moveExistingModId, Map.of(), List.of(), List.of(), true, groupId);
                auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_MOVE_MOD", "SUCCESS",
                        "group=" + groupId + " mod=" + moveExistingModId);
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("moved"),
                        "group_id", new JsonValue.JsonString(groupId),
                        "mod_id", new JsonValue.JsonString(moveExistingModId)
                )));
                return;
            }
            WorkspaceModels.ExtraItemCategory category = WorkspaceModels.ExtraItemCategory.parse(reqStr(root, "category"));
            String localPath = reqStr(root, "local_path");
            Path src = Path.of(localPath.trim()).toAbsolutePath().normalize();
            String filename = optStr(root, "filename", src.getFileName().toString());
            if (category == WorkspaceModels.ExtraItemCategory.MOD) {
                WorkspaceModels.WorkspaceMod m = store.addLocalModFromFile(src, filename, groupId);
                auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_ADD_ITEM", "SUCCESS", "group=" + groupId + " mod=" + m.id());
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("added"),
                        "mod", m.toJson()
                )));
            } else {
                WorkspaceModels.WorkspaceExtraItem item = store.addLocalExtraItemFromFile(src, filename, category, groupId);
                auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_ADD_ITEM", "SUCCESS", "group=" + groupId + " item=" + item.id());
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("added"),
                        "item", item.toJson()
                )));
            }
            return;
        }

        // Streaming binary upload (up to 256 MB for shaderpacks/resourcepacks, 64 MB for mods)
        Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String filename = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Filename")),
                query.get("filename")
        );
        String catRaw = firstNonBlank(
                decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Category")),
                query.get("category")
        );
        WorkspaceModels.ExtraItemCategory category = WorkspaceModels.ExtraItemCategory.parse(catRaw);
        long limit = category == WorkspaceModels.ExtraItemCategory.MOD
                ? WorkspaceStore.MAX_MOD_UPLOAD_BYTES
                : WorkspaceStore.MAX_PACK_ITEM_UPLOAD_BYTES;
        String humanLimit = category == WorkspaceModels.ExtraItemCategory.MOD ? "64 MB" : "256 MB";
        Path tmp = streamBodyToTempFile(exchange, store.stagingDir(), limit, humanLimit);
        try {
            if (category == WorkspaceModels.ExtraItemCategory.MOD) {
                WorkspaceModels.WorkspaceMod m = store.addLocalModFromFile(tmp, filename, groupId);
                auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_UPLOAD", "SUCCESS", "group=" + groupId + " mod=" + m.id());
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("added"),
                        "mod", m.toJson()
                )));
            } else {
                WorkspaceModels.WorkspaceExtraItem item = store.addLocalExtraItemFromFile(tmp, filename, category, groupId);
                auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_UPLOAD", "SUCCESS", "group=" + groupId + " item=" + item.id());
                sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                        "status", new JsonValue.JsonString("added"),
                        "item", item.toJson()
                )));
            }
        } finally {
            AtomicFileOps.deleteQuietly(tmp);
        }
    }

    private void handleDeleteOptionalGroupItem(
            HttpExchange exchange,
            String groupId,
            String itemId,
            String clientIp
    ) throws IOException {
        Map<String, String> q = parseQueryParams(exchange.getRequestURI().getRawQuery());
        boolean moveToRequired = "true".equalsIgnoreCase(q.get("move_to_required"));
        boolean removed = store.removeOptionalGroupItem(groupId, itemId, moveToRequired);
        if (!removed) {
            throw new ApiErrorException(404, "not_found", "Item '" + itemId + "' not found in optional group '" + groupId + "'");
        }
        auditLogger.record(clientIp, "WORKBENCH_OPT_GROUP_REMOVE_ITEM", "SUCCESS",
                "group=" + groupId + " item=" + itemId + " move_to_required=" + moveToRequired);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString(moveToRequired ? "moved_to_required" : "deleted"),
                "group_id", new JsonValue.JsonString(groupId),
                "item_id", new JsonValue.JsonString(itemId)
        )));
    }

    private static WorkspaceModels.WorkspaceOptionalGroup parseOptionalGroupPayload(JsonValue.JsonObject root, String groupId) {
        Map<String, String> name = WorkspaceModels.readStringMap(root.get("name"));
        if (name.isEmpty()) {
            String plain = optStr(root, "display_name", groupId);
            name = Map.of("zh_cn", plain, "en_us", plain);
        }
        Map<String, String> desc = WorkspaceModels.readStringMap(root.get("description"));
        boolean defaultEnabled = optBool(root, "default_enabled", false);
        ApplyMode applyMode = ApplyMode.parse(optStr(root, "apply_mode", "restart"));
        List<String> requires = WorkspaceModels.readStringList(root.get("requires"));
        List<String> conflicts = WorkspaceModels.readStringList(root.get("conflicts"));
        return new WorkspaceModels.WorkspaceOptionalGroup(groupId, name, desc, defaultEnabled, applyMode, requires, conflicts);
    }

    // ==================== 6. Configs, Dense Dirs & Ignores ====================

    private void handleGetConfigs(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("configs", new JsonValue.JsonArray(ws.configs().stream().map(c -> (JsonValue) c.toJson()).toList()));
        resp.put("dense_directories", new JsonValue.JsonArray(ws.denseDirectories().stream().map(d -> (JsonValue) d.toJson()).toList()));
        resp.put("bundles", ws.bundles().toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handlePutConfigs(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        Map<String, WorkspaceModels.ConfigSyncStrategy> strategies = new LinkedHashMap<>();
        if (root.get("strategies") instanceof JsonValue.JsonObject stObj) {
            for (Map.Entry<String, JsonValue> e : stObj.members().entrySet()) {
                if (e.getValue() instanceof JsonValue.JsonString s) {
                    strategies.put(e.getKey(), WorkspaceModels.ConfigSyncStrategy.parse(s.value()));
                }
            }
        }
        Map<String, Boolean> denseFlags = new LinkedHashMap<>();
        if (root.get("dense_directories") instanceof JsonValue.JsonObject ddObj) {
            for (Map.Entry<String, JsonValue> e : ddObj.members().entrySet()) {
                if (e.getValue() instanceof JsonValue.JsonBoolean b) {
                    denseFlags.put(e.getKey(), b.value());
                }
            }
        }
        WorkspaceModels.WorkspaceBundleConfig bundleOverride = null;
        if (root.get("bundles") instanceof JsonValue.JsonObject bObj) {
            bundleOverride = WorkspaceModels.WorkspaceBundleConfig.fromJson(bObj);
        }
        WorkspaceModels.WorkspaceState updated = store.updateConfigsAndDenseDirs(strategies, denseFlags, bundleOverride);
        auditLogger.record(clientIp, "WORKBENCH_CONFIGS_UPDATE", "SUCCESS",
                "strategies=" + strategies.size() + " dense=" + denseFlags.size()
                        + (bundleOverride != null ? " bundles=" + bundleOverride.enabled() + "/" + bundleOverride.targetShardMb() + "MiB" : ""));
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("updated"));
        resp.put("configs", new JsonValue.JsonArray(updated.configs().stream().map(c -> (JsonValue) c.toJson()).toList()));
        resp.put("dense_directories", new JsonValue.JsonArray(updated.denseDirectories().stream().map(d -> (JsonValue) d.toJson()).toList()));
        resp.put("bundles", updated.bundles().toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleGetIgnores(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Set<String> unignoredLower = new LinkedHashSet<>();
        for (String p : ws.ignores().unignoredPaths()) {
            unignoredLower.add(p.toLowerCase(Locale.ROOT));
        }
        List<JsonValue> sysArr = new ArrayList<>();
        for (WorkspaceIgnoreRules.SystemIgnoreRule r : WorkspaceIgnoreRules.systemRules()) {
            Map<String, JsonValue> o = new LinkedHashMap<>();
            o.put("id", new JsonValue.JsonString(r.id()));
            o.put("pattern", new JsonValue.JsonString(r.pattern()));
            o.put("hard_security_block", new JsonValue.JsonBoolean(r.hardSecurityBlock()));
            o.put("reason_zh", new JsonValue.JsonString(r.reasonZh()));
            o.put("reason_en", new JsonValue.JsonString(r.reasonEn()));
            o.put("unignored", new JsonValue.JsonBoolean(!r.hardSecurityBlock() && unignoredLower.contains(r.pattern().toLowerCase(Locale.ROOT))));
            sysArr.add(new JsonValue.JsonObject(o));
        }
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("system_rules", new JsonValue.JsonArray(sysArr));
        resp.put("unignored_paths", WorkspaceModels.stringListJson(ws.ignores().unignoredPaths()));
        resp.put("custom_patterns", WorkspaceModels.stringListJson(ws.ignores().customPatterns()));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleUnignore(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String path = reqStr(root, "path");
        WorkspaceModels.WorkspaceState updated = store.unignorePath(path);
        auditLogger.record(clientIp, "WORKBENCH_UNIGNORE", "SUCCESS", "path=" + path);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("unignored"),
                "unignored_paths", WorkspaceModels.stringListJson(updated.ignores().unignoredPaths())
        )));
    }

    private void handleRestoreIgnore(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String path = reqStr(root, "path");
        WorkspaceModels.WorkspaceState updated = store.restoreIgnore(path);
        auditLogger.record(clientIp, "WORKBENCH_RESTORE_IGNORE", "SUCCESS", "path=" + path);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("restored"),
                "unignored_paths", WorkspaceModels.stringListJson(updated.ignores().unignoredPaths())
        )));
    }

    private void handleAddCustomIgnore(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String pattern = reqStr(root, "pattern");
        WorkspaceModels.WorkspaceState updated = store.addCustomIgnorePattern(pattern);
        auditLogger.record(clientIp, "WORKBENCH_CUSTOM_IGNORE_ADD", "SUCCESS", "pattern=" + pattern);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("added"),
                "custom_patterns", WorkspaceModels.stringListJson(updated.ignores().customPatterns())
        )));
    }

    private void handleDeleteCustomIgnore(HttpExchange exchange, String clientIp) throws IOException {
        Map<String, String> q = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String pattern = q.get("pattern");
        if (pattern == null || pattern.isBlank()) {
            JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
            pattern = reqStr(root, "pattern");
        }
        WorkspaceModels.WorkspaceState updated = store.removeCustomIgnorePattern(pattern);
        auditLogger.record(clientIp, "WORKBENCH_CUSTOM_IGNORE_DELETE", "SUCCESS", "pattern=" + pattern);
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("deleted"),
                "custom_patterns", WorkspaceModels.stringListJson(updated.ignores().customPatterns())
        )));
    }

    // ==================== 7. Branding, Agreement & Conditional Runtimes ====================

    private void handleGetLauncher(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("launcher", ws.launcher().toJson());
        resp.put("status", ws.status().toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handlePutLauncher(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        WorkspaceModels.WorkspaceState current = store.load();

        WorkspaceModels.WorkspaceLauncherConfig nextLauncher = current.launcher();
        if (root.get("launcher") instanceof JsonValue.JsonObject lObj) {
            nextLauncher = WorkspaceModels.WorkspaceLauncherConfig.fromJson(lObj);
        }
        WorkspaceModels.WorkspaceStatusConfig nextStatus = current.status();
        if (root.get("status") instanceof JsonValue.JsonObject sObj) {
            nextStatus = WorkspaceModels.WorkspaceStatusConfig.fromJson(sObj);
            Set<String> seenIds = new LinkedHashSet<>();
            for (StatusTargetConfig t : nextStatus.targets()) {
                if (!seenIds.add(t.id())) {
                    throw new IllegalArgumentException("Duplicate status target id: '" + t.id() + "'");
                }
            }
        }

        WorkspaceModels.WorkspaceState updated = store.updateLauncherAndStatus(nextLauncher, nextStatus);
        if (statusProxyService != null) {
            statusProxyService.invalidateCache();
        }
        auditLogger.record(clientIp, "WORKBENCH_LAUNCHER_UPDATE", "SUCCESS",
                "launcher_enabled=" + updated.launcher().enabled()
                        + " status_targets=" + updated.status().targets().size());
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("updated"));
        resp.put("launcher", updated.launcher().toJson());
        resp.put("status_config", updated.status().toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handlePostStatusTest(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        String targetId = optStr(root, "target_id", null);
        String host = optStr(root, "host", null);
        int port = StatusTargetConfig.DEFAULT_PORT;
        if (root.get("port") instanceof JsonValue.JsonNumber pn && pn.isInteger()) {
            port = pn.asIntExact();
        }
        Optional<Integer> protocolOpt = Optional.empty();
        if (root.get("protocol_version") instanceof JsonValue.JsonNumber pr && pr.isInteger()) {
            protocolOpt = Optional.of(pr.asIntExact());
        }

        if (targetId != null && !targetId.isBlank()) {
            WorkspaceModels.WorkspaceState ws = store.load();
            StatusTargetConfig found = null;
            for (StatusTargetConfig t : ws.status().targets()) {
                if (t.id().equals(targetId.trim())) {
                    found = t;
                    break;
                }
            }
            if (found == null) {
                throw new ApiErrorException(404, "target_not_found", "Status target not found in workspace: " + targetId);
            }
            host = found.host();
            port = found.port();
        } else if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Either 'target_id' or 'host' is required");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Port must be in [1, 65535]");
        }

        long startNanos = System.nanoTime();
        SlpStatusResult result = statusProxyService != null
                ? statusProxyService.diagnoseDirect(host.trim(), port, protocolOpt)
                : new MinecraftSlpClient().probe(
                        host.trim(),
                        port,
                        protocolOpt.map(SlpProbeConfig.defaults()::withProtocolVersion).orElseGet(SlpProbeConfig::defaults)
                );
        long elapsedMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);

        auditLogger.record(clientIp, "WORKBENCH_STATUS_TEST", result.reachable() ? "SUCCESS" : "FAILED",
                "target=" + (targetId != null ? targetId : (host + ":" + port)) + " error=" + result.errorCode().name());

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("reachable", JsonValue.JsonBoolean.of(result.reachable()));
        resp.put("online_players", JsonValue.JsonNumber.of(result.onlinePlayers()));
        resp.put("max_players", JsonValue.JsonNumber.of(result.maxPlayers()));
        resp.put("motd", new JsonValue.JsonString(result.motdPlain()));
        resp.put("version", new JsonValue.JsonString(result.versionName()));
        resp.put("protocol_version", JsonValue.JsonNumber.of(result.protocolVersion()));
        resp.put("latency_ms", JsonValue.JsonNumber.of(result.latencyMs()));
        resp.put("probe_elapsed_ms", JsonValue.JsonNumber.of(elapsedMs));
        resp.put("probed_at", new JsonValue.JsonString(result.probedAt().toString()));
        resp.put("error_code", new JsonValue.JsonString(result.errorCode().name()));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleGetBranding(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("pack", ws.pack().toJson());
        resp.put("branding", ws.branding().toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handlePutBranding(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        WorkspaceModels.WorkspaceState updated = store.update(ws -> {
            WorkspaceModels.PackMetadata nextPack = ws.pack();
            if (root.get("pack") instanceof JsonValue.JsonObject pObj) {
                Map<String, String> titles = ws.pack().announcementTitle();
                Map<String, String> bodies = ws.pack().announcementBody();
                if (pObj.get("announcement") instanceof JsonValue.JsonObject ann) {
                    titles = WorkspaceModels.readStringMap(ann.get("title"));
                    bodies = WorkspaceModels.readStringMap(ann.get("body"));
                }
                String nextMc = pObj.members().containsKey("minecraft_version")
                        ? optStr(pObj, "minecraft_version", ws.pack().mcVersion())
                        : optStr(pObj, "mc_version", ws.pack().mcVersion());
                dev.chiffonupdater.core.mod.ModLoaderType nextLoaderType = ws.pack().loaderType();
                String nextLoaderVersion = ws.pack().loaderVersion();
                if (pObj.get("loader") instanceof JsonValue.JsonObject loaderObj) {
                    String rawType = optStr(loaderObj, "type", null);
                    if (rawType != null && !rawType.isBlank()) {
                        nextLoaderType = dev.chiffonupdater.core.mod.ModLoaderType.parseDeclared(rawType);
                    }
                    if (loaderObj.members().containsKey("version")) {
                        nextLoaderVersion = optStr(loaderObj, "version", "");
                    }
                } else if (pObj.members().containsKey("neoforge_version")) {
                    nextLoaderType = dev.chiffonupdater.core.mod.ModLoaderType.NEOFORGE;
                    nextLoaderVersion = optStr(pObj, "neoforge_version", ws.pack().neoforgeVersion());
                }
                Integer nextJavaMajor = ws.pack().javaMajor();
                if (pObj.members().containsKey("java_major")) {
                    JsonValue jmVal = pObj.get("java_major");
                    if (jmVal == null || jmVal instanceof JsonValue.JsonNull) {
                        nextJavaMajor = null;
                    } else if (jmVal instanceof JsonValue.JsonNumber n && n.isInteger()) {
                        nextJavaMajor = n.asIntExact();
                    } else {
                        throw new IllegalArgumentException("pack.java_major must be a positive integer");
                    }
                }
                nextPack = new WorkspaceModels.PackMetadata(
                        optStr(pObj, "name", ws.pack().name()),
                        pObj.members().containsKey("pack_id") ? optStr(pObj, "pack_id", null) : ws.pack().packId(),
                        optStr(pObj, "version", ws.pack().version()),
                        optStr(pObj, "channel", ws.pack().channel()),
                        nextMc,
                        nextLoaderType,
                        nextLoaderVersion,
                        nextJavaMajor,
                        optStr(pObj, "maintainer", ws.pack().maintainer()),
                        titles,
                        bodies
                );
            }

            WorkspaceModels.WorkspaceBranding curB = ws.branding();
            WorkspaceModels.WorkspaceBranding nextB = curB;
            if (root.get("branding") instanceof JsonValue.JsonObject bObj) {
                WorkspaceModels.BackgroundMode mode = bObj.members().containsKey("background_mode")
                        ? WorkspaceModels.BackgroundMode.parse(optStr(bObj, "background_mode", curB.backgroundMode().name()))
                        : curB.backgroundMode();

                List<String> ssImages = curB.slideshowImages();
                int ssInterval = curB.slideshowIntervalSeconds();
                int ssFade = curB.slideshowFadeMs();
                if (bObj.get("slideshow") instanceof JsonValue.JsonObject ss) {
                    if (ss.members().containsKey("images")) ssImages = WorkspaceModels.readStringList(ss.get("images"));
                    ssInterval = (int) optLong(ss, "interval_seconds", ssInterval);
                    ssFade = (int) optLong(ss, "fade_ms", ssFade);
                }

                JsonValue.JsonObject ffmpeg = curB.ffmpegConfig();
                if (bObj.get("video") instanceof JsonValue.JsonObject vid
                        && vid.get("ffmpeg") instanceof JsonValue.JsonObject ff) {
                    ffmpeg = ff;
                }

                String webMode = curB.webMode();
                String webEntry = curB.webEntry();
                String webRemoteUrl = curB.webRemoteUrl();
                boolean webMuted = curB.webMuted();
                int webFps = curB.webFpsLimit();
                JsonValue.JsonObject mcef = curB.mcefRuntimeConfig();
                if (bObj.get("web") instanceof JsonValue.JsonObject web) {
                    webMode = optStr(web, "mode", webMode);
                    if (web.members().containsKey("entry")) webEntry = optStr(web, "entry", null);
                    if (web.members().containsKey("remote_url")) webRemoteUrl = optStr(web, "remote_url", null);
                    webMuted = optBool(web, "muted", webMuted);
                    webFps = (int) optLong(web, "fps_limit", webFps);
                    if (web.get("mcef_runtime") instanceof JsonValue.JsonObject mr) {
                        mcef = mr;
                    }
                }

                // P2-09: Merge partial agreement fields against existing agreement instead of resetting omitted 'enabled' to false
                WorkspaceModels.WorkspaceAgreement curAg = curB.agreement();
                WorkspaceModels.WorkspaceAgreement ag = curAg;
                if (bObj.get("agreement") instanceof JsonValue.JsonObject agObj) {
                    ag = new WorkspaceModels.WorkspaceAgreement(
                            agObj.members().containsKey("enabled") ? optBool(agObj, "enabled", curAg.enabled()) : curAg.enabled(),
                            agObj.members().containsKey("version") ? optStr(agObj, "version", curAg.version()) : curAg.version(),
                            agObj.members().containsKey("title") ? WorkspaceModels.readStringMap(agObj.get("title")) : curAg.title(),
                            agObj.members().containsKey("terms_zh") ? optStr(agObj, "terms_zh", "") : curAg.termsZh(),
                            agObj.members().containsKey("terms_en") ? optStr(agObj, "terms_en", "") : curAg.termsEn(),
                            agObj.members().containsKey("privacy_zh") ? optStr(agObj, "privacy_zh", "") : curAg.privacyZh(),
                            agObj.members().containsKey("privacy_en") ? optStr(agObj, "privacy_en", "") : curAg.privacyEn()
                    );
                }

                nextB = new WorkspaceModels.WorkspaceBranding(
                        optStr(bObj, "theme_accent", curB.themeAccent()),
                        curB.logoAssetRelPath(),
                        curB.iconAssetRelPath(),
                        mode, ssImages, ssInterval, ssFade, ffmpeg,
                        webMode, webEntry, webRemoteUrl, webMuted, webFps, mcef, ag
                );
            }

            return new WorkspaceModels.WorkspaceState(
                    ws.schemaVersion(), ws.updatedAt(), ws.setup(), nextPack,
                    ws.mods(), ws.configs(), ws.optionalGroups(), ws.extraItems(),
                    ws.denseDirectories(), ws.ignores(), nextB, ws.launcher(), ws.status(), ws.bundles()
            );
        });
        auditLogger.record(clientIp, "WORKBENCH_BRANDING_UPDATE", "SUCCESS",
                "bg_mode=" + updated.branding().backgroundMode().name());
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("updated"),
                "pack", updated.pack().toJson(),
                "branding", updated.branding().toJson()
        )));
    }

    private void handleUploadBrandingLogo(HttpExchange exchange, String clientIp) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        String filename;
        String slot;
        Path tmp;
        if (contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith("application/json")) {
            JsonValue.JsonObject root = readJsonBody(exchange, (int) MAX_JSON_LOGO_BASE64_BODY_BYTES);
            filename = reqStr(root, "filename");
            slot = optStr(root, "slot", "logo");
            String b64 = reqStr(root, "content_base64");
            byte[] decoded = Base64.getDecoder().decode(b64);
            if (decoded.length > WorkspaceStore.MAX_LOGO_UPLOAD_BYTES) {
                throw new ApiErrorException(413, "payload_too_large", "Logo exceeds 4 MB limit");
            }
            Files.createDirectories(store.stagingDir());
            tmp = store.stagingDir().resolve(".upload-logo-" + UUID.randomUUID() + ".tmp");
            Files.write(tmp, decoded);
        } else {
            Map<String, String> q = parseQueryParams(exchange.getRequestURI().getRawQuery());
            filename = firstNonBlank(decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Filename")), q.get("filename"));
            slot = firstNonBlank(decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Slot")), q.get("slot"));
            if (slot == null) slot = "logo";
            tmp = streamBodyToTempFile(exchange, store.stagingDir(), WorkspaceStore.MAX_LOGO_UPLOAD_BYTES, "4 MB");
        }
        try {
            String assetRel = store.storeBrandingImageFromFile(tmp, filename, slot);
            String finalSlot = slot.toLowerCase(Locale.ROOT);
            store.update(ws -> {
                WorkspaceModels.WorkspaceBranding b = ws.branding();
                String logo = "logo".equals(finalSlot) ? assetRel : b.logoAssetRelPath();
                String icon = "icon".equals(finalSlot) ? assetRel : b.iconAssetRelPath();
                List<String> slides = b.slideshowImages();
                if ("slideshow".equals(finalSlot)) {
                    List<String> nextSlides = new ArrayList<>(slides);
                    nextSlides.add(assetRel);
                    slides = nextSlides;
                }
                WorkspaceModels.WorkspaceBranding nextB = new WorkspaceModels.WorkspaceBranding(
                        b.themeAccent(), logo, icon, b.backgroundMode(), slides,
                        b.slideshowIntervalSeconds(), b.slideshowFadeMs(), b.ffmpegConfig(),
                        b.webMode(), b.webEntry(), b.webRemoteUrl(), b.webMuted(), b.webFpsLimit(),
                        b.mcefRuntimeConfig(), b.agreement()
                );
                return new WorkspaceModels.WorkspaceState(
                        ws.schemaVersion(), ws.updatedAt(), ws.setup(), ws.pack(),
                        ws.mods(), ws.configs(), ws.optionalGroups(), ws.extraItems(),
                        ws.denseDirectories(), ws.ignores(), nextB, ws.launcher(), ws.status(), ws.bundles()
                );
            });
            auditLogger.record(clientIp, "WORKBENCH_BRANDING_UPLOAD", "SUCCESS", "slot=" + finalSlot + " asset=" + assetRel);
            sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                    "status", new JsonValue.JsonString("uploaded"),
                    "slot", new JsonValue.JsonString(finalSlot),
                    "asset_rel_path", new JsonValue.JsonString(assetRel)
            )));
        } finally {
            AtomicFileOps.deleteQuietly(tmp);
        }
    }

    private void handleGetBrandingAsset(HttpExchange exchange) throws IOException {
        Map<String, String> q = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String rawPath = q.get("path");
        if (rawPath == null || rawPath.isBlank()) {
            throw new ApiErrorException(400, "missing_path", "Query parameter 'path' is required");
        }
        String norm = rawPath.trim().replace('\\', '/');
        while (norm.startsWith("/")) {
            norm = norm.substring(1);
        }
        if (!norm.startsWith("branding/") || norm.contains("..") || norm.contains("\0")) {
            throw new ApiErrorException(403, "forbidden_asset_path", "Only branding/* image assets may be accessed");
        }
        String lower = norm.toLowerCase(Locale.ROOT);
        String contentType;
        if (lower.endsWith(".png")) {
            contentType = "image/png";
        } else if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) {
            contentType = "image/jpeg";
        } else if (lower.endsWith(".webp")) {
            contentType = "image/webp";
        } else {
            throw new ApiErrorException(403, "forbidden_asset_type",
                    "Only png, jpg, jpeg, and webp branding images are permitted (SVG is forbidden)");
        }
        Path file = store.resolveAssetPath(norm);
        if (Files.isSymbolicLink(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new ApiErrorException(404, "not_found", "Branding image not found");
        }
        long size = Files.size(file);
        if (size > WorkspaceStore.MAX_LOGO_UPLOAD_BYTES) {
            throw new ApiErrorException(413, "payload_too_large", "Branding image exceeds 4 MB limit");
        }
        byte[] bytes = Files.readAllBytes(file);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Cache-Control", "no-cache");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    // ==================== 8. Publish, .mrpack Export & Deploy Kit ====================

    private void handleStartPublish(HttpExchange exchange, String clientIp) throws IOException {
        String versionOverride = null;
        Map<String, String> titles = null;
        Map<String, String> bodies = null;
        byte[] raw = readBoundedBytes(exchange, MAX_JSON_BODY_BYTES, "512 KB");
        if (raw.length > 0) {
            JsonValue.JsonObject root;
            try {
                root = StrictJsonParser.parseObject(raw);
            } catch (JsonParseException e) {
                throw new IllegalArgumentException("Request body must be valid JSON");
            }
            versionOverride = optStr(root, "version", null);
            if (root.get("announcement") instanceof JsonValue.JsonObject ann) {
                titles = WorkspaceModels.readStringMap(ann.get("title"));
                bodies = WorkspaceModels.readStringMap(ann.get("body"));
            }
        }
        WorkspacePublisher.PublishJobSnapshot job = publisher.startAsync(
                new WorkspacePublisher.PublishRequest(versionOverride, titles, bodies)
        );
        auditLogger.record(clientIp, "WORKBENCH_PUBLISH_START", "SUCCESS", "job_id=" + job.jobId());
        sendJson(exchange, 202, job.toJson());
    }

    private void handleGetPublishJob(HttpExchange exchange, String jobId) throws IOException {
        WorkspacePublisher.PublishJobSnapshot job = publisher.getJob(jobId)
                .orElseThrow(() -> new ApiErrorException(404, "job_not_found", "Publish job not found: " + jobId));
        sendJson(exchange, 200, job.toJson());
    }

    private void handlePreviewMrpack(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
        MrpackModels.ExportMode mode = MrpackModels.ExportMode.parseOrDefault(query.get("mode"));
        String requestedVer = query.get("updater_version");
        MrpackBootstrapExporter.ExportPreview preview = mrpackExporter.preview(
                new MrpackBootstrapExporter.ExportContext(
                        ws,
                        runtime.effectivePublicBaseUrl(ws),
                        runtime.activeKeyAPublicKey(),
                        runtime.keyBPublicKey(),
                        runtime.configuredUpdaterModJarPath(),
                        runtime.currentPublishedVersion().orElse(null),
                        mode,
                        requestedVer
                )
        );
        sendJson(exchange, 200, preview.toJson());
    }

    private void handleExportMrpack(HttpExchange exchange) throws IOException {
        WorkspaceModels.WorkspaceState ws = store.load();
        Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
        MrpackModels.ExportMode mode = MrpackModels.ExportMode.parseOrDefault(query.get("mode"));
        String requestedVer = query.get("updater_version");
        MrpackBootstrapExporter.ExportedMrpack exported;
        try {
            exported = mrpackExporter.export(
                    new MrpackBootstrapExporter.ExportContext(
                            ws,
                            runtime.effectivePublicBaseUrl(ws),
                            runtime.activeKeyAPublicKey(),
                            runtime.keyBPublicKey(),
                            runtime.configuredUpdaterModJarPath(),
                            runtime.currentPublishedVersion().orElse(null),
                            mode,
                            requestedVer
                    )
            );
        } catch (MrpackBootstrapExporter.MrpackExportException exportEx) {
            sendError(exchange, exportEx.httpStatus(), exportEx.errorCode(), exportEx.getMessage());
            return;
        } catch (MrpackModels.OfficialUpdaterResolutionException resEx) {
            int status = switch (resEx.errorCode()) {
                case PROJECT_ID_NOT_CONFIGURED, UNSUPPORTED_ENVIRONMENT, NO_MATCHING_VERSION -> 409;
                case UNTRUSTED_METADATA, NETWORK_ERROR -> 502;
            };
            sendError(exchange, status, resEx.errorCode().name().toLowerCase(Locale.ROOT), resEx.getMessage());
            return;
        }
        exchange.getResponseHeaders().set("Content-Type", "application/x-modrinth-modpack+zip");
        exchange.getResponseHeaders().set("Content-Disposition",
                "attachment; filename=\"" + exported.filename().replaceAll("[^A-Za-z0-9._-]", "_") + "\"");
        exchange.getResponseHeaders().set("X-Chiffon-Export-Mode", exported.effectiveMode().wireValue());
        if (exported.effectiveMode() == MrpackModels.ExportMode.LOCAL_OVERRIDE) {
            // Strictly pure ASCII header value to avoid JDK HttpServer non-ASCII header issues
            exchange.getResponseHeaders().set("X-Chiffon-Security-Warning",
                    MrpackModels.LOCAL_OVERRIDE_HEADER_WARNING_CODE);
        }
        exchange.sendResponseHeaders(200, exported.zipBytes().length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(exported.zipBytes());
        }
    }

    private void handleDeployKitPreview(HttpExchange exchange) throws IOException {
        JsonValue.JsonObject root = readJsonBody(exchange, MAX_JSON_BODY_BYTES);
        ProductionDeployKitGenerator.DeployKitRequest req = new ProductionDeployKitGenerator.DeployKitRequest(
                reqStr(root, "static_domain"),
                reqStr(root, "handshake_domain"),
                optBool(root, "use_cdn", true),
                optStr(root, "cdn_domain", null),
                optStr(root, "data_dir", "/srv/chiffon/server"),
                optStr(root, "pack_dir", "/srv/chiffon/pack"),
                (int) optLong(root, "uid", 1000L),
                (int) optLong(root, "gid", 1000L),
                (int) optLong(root, "handshake_port", 8765L),
                (int) optLong(root, "admin_port", 8766L)
        );
        ProductionDeployKitGenerator.GeneratedDeployKit kit = ProductionDeployKitGenerator.generate(req);
        sendJson(exchange, 200, kit.toJson());
    }

    // ==================== Streaming & HTTP Helpers ====================

    private static List<WorkspaceModels.WorkspaceMod> canonicalizeModList(
            List<WorkspaceModels.WorkspaceMod> mods,
            String prevMirrorHost
    ) {
        List<WorkspaceModels.WorkspaceMod> out = new ArrayList<>(mods.size());
        for (WorkspaceModels.WorkspaceMod m : mods) {
            if (m.modrinth() != null && m.modrinth().downloadUrl() != null) {
                String canonical = ModrinthClientConfig.canonicalizeModrinthCdnUrl(
                        m.modrinth().downloadUrl(), prevMirrorHost, ModrinthClientConfig.DEFAULT_CDN_HOST
                );
                if (!canonical.equals(m.modrinth().downloadUrl())) {
                    WorkspaceModels.ModrinthRef nextRef = new WorkspaceModels.ModrinthRef(
                            m.modrinth().projectId(), m.modrinth().versionId(), m.modrinth().slug(), canonical
                    );
                    out.add(new WorkspaceModels.WorkspaceMod(
                            m.id(), m.modId(), m.displayName(), m.version(), m.filename(), m.side(),
                            m.sourceType(), m.assetRelPath(), m.sha256(), m.sha512(), m.sizeBytes(),
                            m.optionalGroupId(), m.serverOnlyDetected(), nextRef
                    ));
                    continue;
                }
            }
            out.add(m);
        }
        return out;
    }

    private static List<WorkspaceModels.WorkspaceExtraItem> canonicalizeExtraList(
            List<WorkspaceModels.WorkspaceExtraItem> extras,
            String prevMirrorHost
    ) {
        List<WorkspaceModels.WorkspaceExtraItem> out = new ArrayList<>(extras.size());
        for (WorkspaceModels.WorkspaceExtraItem item : extras) {
            if (item.modrinth() != null && item.modrinth().downloadUrl() != null) {
                String canonical = ModrinthClientConfig.canonicalizeModrinthCdnUrl(
                        item.modrinth().downloadUrl(), prevMirrorHost, ModrinthClientConfig.DEFAULT_CDN_HOST
                );
                if (!canonical.equals(item.modrinth().downloadUrl())) {
                    WorkspaceModels.ModrinthRef nextRef = new WorkspaceModels.ModrinthRef(
                            item.modrinth().projectId(), item.modrinth().versionId(), item.modrinth().slug(), canonical
                    );
                    out.add(new WorkspaceModels.WorkspaceExtraItem(
                            item.id(), item.category(), item.targetRelPath(), item.filename(), item.sourceType(),
                            item.assetRelPath(), item.sha256(), item.sha512(), item.sizeBytes(),
                            item.optionalGroupId(), nextRef
                    ));
                    continue;
                }
            }
            out.add(item);
        }
        return out;
    }

    private ModrinthApiClient resolveModrinthClient(WorkspaceModels.WorkspaceState ws) {
        if (customModrinthClient != null) {
            return customModrinthClient;
        }
        String mirror = ws.setup().modrinthMirrorHost();
        if (mirror != null && !mirror.isBlank()) {
            return new ModrinthApiClient(ModrinthClientConfig.withMirror(mirror, ws.setup().modrinthRewriteDownloads()));
        }
        return new ModrinthApiClient(ModrinthClientConfig.defaults());
    }

    private static Path streamBodyToTempFile(
            HttpExchange exchange,
            Path stagingDir,
            long maxBytes,
            String humanLimit
    ) throws IOException {
        String cl = exchange.getRequestHeaders().getFirst("Content-Length");
        if (cl != null && !cl.isBlank()) {
            try {
                if (Long.parseLong(cl.trim()) > maxBytes) {
                    throw new ApiErrorException(413, "payload_too_large", "Upload exceeds " + humanLimit + " limit");
                }
            } catch (NumberFormatException ignored) {
            }
        }
        Files.createDirectories(stagingDir);
        Path tmp = stagingDir.resolve(".upload-" + UUID.randomUUID() + ".tmp");
        boolean ok = false;
        try {
            byte[] buf = new byte[16 * 1024];
            long total = 0L;
            try (InputStream in = exchange.getRequestBody(); OutputStream out = Files.newOutputStream(tmp)) {
                int n;
                while ((n = in.read(buf)) != -1) {
                    total += n;
                    if (total > maxBytes) {
                        throw new ApiErrorException(413, "payload_too_large", "Upload exceeds " + humanLimit + " limit");
                    }
                    out.write(buf, 0, n);
                }
            }
            if (total == 0L) {
                throw new IllegalArgumentException("Uploaded file body must not be empty");
            }
            ok = true;
            return tmp;
        } finally {
            if (!ok) {
                AtomicFileOps.deleteQuietly(tmp);
            }
        }
    }

    private static byte[] readBoundedBytes(HttpExchange exchange, int maxBytes, String humanLimit) throws IOException {
        String cl = exchange.getRequestHeaders().getFirst("Content-Length");
        if (cl != null && !cl.isBlank()) {
            try {
                if (Long.parseLong(cl.trim()) > maxBytes) {
                    throw new ApiErrorException(413, "payload_too_large", "Request body exceeds " + humanLimit + " limit");
                }
            } catch (NumberFormatException ignored) {
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        try (InputStream in = exchange.getRequestBody()) {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) {
                    throw new ApiErrorException(413, "payload_too_large", "Request body exceeds " + humanLimit + " limit");
                }
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
    }

    private static JsonValue.JsonObject readJsonBody(HttpExchange exchange, int maxBytes) throws IOException {
        byte[] raw = readBoundedBytes(exchange, maxBytes, (maxBytes / 1024) + " KB");
        try {
            return StrictJsonParser.parseObject(raw);
        } catch (JsonParseException e) {
            throw new IllegalArgumentException("Request body must be valid JSON: " + e.getMessage());
        }
    }

    private static String decodeSegment(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Missing path segment");
        }
        String decoded = URLDecoder.decode(raw, StandardCharsets.UTF_8);
        if (decoded.contains("/") || decoded.contains("\\") || decoded.contains("..") || ".".equals(decoded)) {
            throw new IllegalArgumentException("Illegal path segment: " + decoded);
        }
        return decoded;
    }

    private static Map<String, String> parseQueryParams(String rawQuery) {
        Map<String, String> map = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isBlank()) {
            return map;
        }
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String k = eq >= 0 ? pair.substring(0, eq) : pair;
            String v = eq >= 0 ? pair.substring(eq + 1) : "";
            try {
                map.put(URLDecoder.decode(k, StandardCharsets.UTF_8), URLDecoder.decode(v, StandardCharsets.UTF_8));
            } catch (IllegalArgumentException ignored) {
            }
        }
        return map;
    }

    private static String decodeHeaderValue(String raw) {
        if (raw == null || raw.isBlank()) return null;
        try {
            return URLDecoder.decode(raw.trim(), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return raw.trim();
        }
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a;
        return (b != null && !b.isBlank()) ? b : null;
    }

    private static Set<String> readOptionalStringSet(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return null;
        }
        return new LinkedHashSet<>(WorkspaceModels.readStringList(val));
    }

    private static String reqStr(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonString s && !s.value().isBlank()) {
            return s.value().trim();
        }
        throw new IllegalArgumentException("Missing required string field '" + key + "'");
    }

    private static String optStr(JsonValue.JsonObject obj, String key, String def) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s && !s.value().isBlank()) ? s.value().trim() : def;
    }

    private static String optStrRaw(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s) ? s.value() : null;
    }

    private static boolean optBool(JsonValue.JsonObject obj, String key, boolean def) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonBoolean b) ? b.value() : def;
    }

    private static long optLong(JsonValue.JsonObject obj, String key, long def) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonNumber n && n.isInteger()) {
            try {
                return n.asLongExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return def;
    }

    private static int parseIntOrDefault(String raw, int def) {
        if (raw == null || raw.isBlank()) return def;
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    private static void sendJson(HttpExchange exchange, int status, JsonValue.JsonObject payload) throws IOException {
        byte[] bytes = JsonWriter.writeCompact(payload).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static void sendError(HttpExchange exchange, int status, String code, String message) throws IOException {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("error", new JsonValue.JsonString(code));
        obj.put("message", new JsonValue.JsonString(message != null ? message : code));
        sendJson(exchange, status, new JsonValue.JsonObject(obj));
    }

    private static void sendMethodNotAllowed(HttpExchange exchange, String allowed) throws IOException {
        exchange.getResponseHeaders().set("Allow", allowed);
        sendError(exchange, 405, "method_not_allowed", "Allowed method: " + allowed);
    }

    private static final class ApiErrorException extends RuntimeException {
        final int status;
        final String code;

        ApiErrorException(int status, String code, String message) {
            super(message);
            this.status = status;
            this.code = code;
        }
    }
}
