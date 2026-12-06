package dev.chiffonupdater.neoforge.client.runtime;

import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.FieldViolation;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadFailureReason;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.SameVersionLoopRecord;
import dev.chiffonupdater.core.tx.CommitFailure;
import dev.chiffonupdater.core.tx.CommitFailureCategory;
import dev.chiffonupdater.core.tx.RestartLoopGuard;
import dev.chiffonupdater.core.tx.SyncResult;

import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Classifies updater failures into structured, redacted {@link ErrorReport} models for
 * {@code UpdaterErrorScreen} and clipboard diagnostics (FR-2.2, FR-4.5, FR-5.11, FR-9.8).
 */
public final class UpdaterDiagnosticFormatter {
    public record ErrorReport(
            String errorCode,
            String titleKey,
            String summaryKey,
            String summaryDetail,
            Map<String, String> technicalDetails,
            List<String> adviceKeys,
            String logRelativePath,
            String trustedFingerprint,
            boolean circuitBroken,
            String lockedFilePath
    ) {
        public ErrorReport {
            technicalDetails = Collections.unmodifiableMap(new LinkedHashMap<>(technicalDetails));
            adviceKeys = List.copyOf(adviceKeys);
        }

        public String toClipboardText(String resolvedTitle, String resolvedSummary) {
            StringBuilder sb = new StringBuilder();
            sb.append("[Chiffon Updater Diagnostics]\n");
            sb.append("Code: ").append(errorCode).append('\n');
            sb.append("Title: ").append(resolvedTitle).append('\n');
            sb.append("Summary: ").append(resolvedSummary).append('\n');
            for (Map.Entry<String, String> entry : technicalDetails.entrySet()) {
                sb.append(entry.getKey()).append(": ").append(entry.getValue()).append('\n');
            }
            if (trustedFingerprint != null && !trustedFingerprint.isBlank()) {
                sb.append("TrustedKeyFP: ").append(trustedFingerprint).append('\n');
            }
            sb.append("Java: ").append(System.getProperty("java.version", "unknown"))
                    .append(" / ").append(System.getProperty("os.name", "unknown"))
                    .append(" (").append(System.getProperty("os.arch", "unknown")).append(")\n");
            return sb.toString();
        }
    }

    private UpdaterDiagnosticFormatter() {
    }

    public static ErrorReport helperBusy(String trustedFp) {
        Map<String, String> details = new LinkedHashMap<>();
        details.put("Category", "HELPER_LOCK_ACTIVE");
        details.put("LockFile", ".chiffon-staging/update.lock");
        details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
        details.put("CommitLog", "<instance>/logs/chiffon-commit.log");
        return new ErrorReport(
                "HELPER_BUSY",
                "chiffon_updater.error.helper_busy.title",
                "chiffon_updater.error.helper_busy.summary",
                "",
                details,
                List.of(
                        "chiffon_updater.advice.wait_background_helper",
                        "chiffon_updater.advice.close_duplicate_java"
                ),
                UpdaterFileLogger.LOG_RELATIVE_PATH,
                trustedFp,
                false,
                ".chiffon-staging/update.lock"
        );
    }

    public static ErrorReport fromSyncResult(SyncResult result, Path instanceRoot, String trustedFp) {
        Map<String, String> details = new LinkedHashMap<>();
        CommitFailure failure = result.commitFailure();
        RestartLoopGuard.RestartDecision guard = result.restartDecision();

        boolean circuitBroken = result.status() == SyncResult.Status.CIRCUIT_BROKEN
                || (guard != null && guard.circuitBroken());
        String offendingPath = failure != null ? failure.offendingPath() : null;

        if (failure != null && failure.category() == CommitFailureCategory.SAME_VERSION_UPDATE_LOOP) {
            List<String> rewrittenList = failure.offendingPaths();
            int totalRewritten = Math.max(failure.totalOffendingCount(), rewrittenList.size());
            int displayCount = Math.min(rewrittenList.size(), SameVersionLoopRecord.MAX_RECORDED_PATHS);

            details.put("Category", "SAME_VERSION_UPDATE_LOOP");
            if (result.targetVersion() != null) {
                details.put("TargetVersion", result.targetVersion());
            }
            if (guard != null) {
                details.put("RepeatCycles", guard.attempts() + " / " + guard.maxAttempts());
            }
            if (totalRewritten > 0) {
                details.put("RewrittenCount", Integer.toString(totalRewritten));
            }
            if (displayCount > 0) {
                for (int i = 0; i < displayCount; i++) {
                    details.put("RewrittenFile[" + (i + 1) + "]", rewrittenList.get(i));
                }
                if (totalRewritten > displayCount) {
                    details.put(
                            "RewrittenFilesOmitted",
                            "+" + (totalRewritten - displayCount) + " more (total " + totalRewritten + ")"
                    );
                }
            } else if (offendingPath != null && !offendingPath.isBlank()) {
                details.put("ModifiedFiles", offendingPath);
            }
            details.put(
                    "PreserveHint",
                    "Mark mod-rewritten configs as preserve in build-rules.json / index.toml (no need to inspect chiffon-commit.log)"
            );
            if (failure.technicalDetail() != null && !failure.technicalDetail().isBlank()) {
                details.put("Detail", SensitiveDataRedactor.redactText(failure.technicalDetail(), Set.of()));
            }
            details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
            details.put("CommitLog", "<instance>/logs/chiffon-commit.log");

            String summaryPreview;
            if (!rewrittenList.isEmpty()) {
                int previewCount = Math.min(3, rewrittenList.size());
                String head = String.join(", ", rewrittenList.subList(0, previewCount));
                int remaining = Math.max(0, totalRewritten - previewCount);
                summaryPreview = remaining > 0
                        ? head + " (+" + remaining + " more, total " + totalRewritten + ")"
                        : head;
            } else {
                summaryPreview = offendingPath != null ? offendingPath : "";
            }

            return new ErrorReport(
                    "SAME_VERSION_UPDATE_LOOP",
                    "chiffon_updater.error.update_loop.title",
                    "chiffon_updater.error.update_loop.summary",
                    summaryPreview,
                    details,
                    List.of(
                            "chiffon_updater.advice.mark_preserve_or_full_config",
                            "chiffon_updater.advice.send_diagnostics",
                            "chiffon_updater.advice.retry_after_fix"
                    ),
                    UpdaterFileLogger.LOG_RELATIVE_PATH,
                    trustedFp,
                    true,
                    summaryPreview
            );
        }

        CommitFailureCategory cat = failure != null ? failure.category() : null;
        boolean isFileLocked = cat == CommitFailureCategory.FILE_LOCKED_OR_ACCESS_DENIED;
        boolean isStagingCorrupted = cat == CommitFailureCategory.STAGING_CORRUPTED;
        boolean isStagingMissing = cat == CommitFailureCategory.STAGING_FILE_MISSING;
        boolean isSecurityViolation = cat == CommitFailureCategory.SECURITY_POLICY_VIOLATION;

        details.put("Category", circuitBroken ? "RESTART_LOOP_BREAKER" : "COMMIT_FAILED");
        if (result.targetVersion() != null) {
            details.put("TargetVersion", result.targetVersion());
        }
        if (guard != null) {
            details.put("RestartAttempts", guard.attempts() + " / " + guard.maxAttempts());
        }
        if (failure != null) {
            details.put("FailureType", failure.category().name());
            if (offendingPath != null && !offendingPath.isBlank()) {
                details.put(isFileLocked ? "LockedFile" : "FailedFile", offendingPath);
            }
            if (failure.technicalDetail() != null && !failure.technicalDetail().isBlank()) {
                details.put("Detail", SensitiveDataRedactor.redactText(failure.technicalDetail(), Set.of()));
            }
        }
        details.put("CommitLog", "<instance>/logs/chiffon-commit.log");

        String titleKey;
        String summaryKey;
        List<String> adviceKeys;
        String summaryDetail = offendingPath != null && !offendingPath.isBlank()
                ? offendingPath
                : (failure != null ? failure.messageZhCn() : "");
        String lockedFilePath = null;

        if (isStagingCorrupted) {
            titleKey = circuitBroken
                    ? "chiffon_updater.error.staging_corrupted_breaker.title"
                    : "chiffon_updater.error.staging_corrupted.title";
            summaryKey = "chiffon_updater.error.staging_corrupted.summary";
            adviceKeys = List.of(
                    "chiffon_updater.advice.retry_redownload_staging",
                    "chiffon_updater.advice.wait_cdn_cache",
                    "chiffon_updater.advice.send_diagnostics"
            );
        } else if (isStagingMissing) {
            titleKey = circuitBroken
                    ? "chiffon_updater.error.staging_missing_breaker.title"
                    : "chiffon_updater.error.staging_missing.title";
            summaryKey = "chiffon_updater.error.staging_missing.summary";
            adviceKeys = List.of(
                    "chiffon_updater.advice.retry_redownload_staging",
                    "chiffon_updater.advice.pause_antivirus_sync",
                    "chiffon_updater.advice.send_diagnostics"
            );
        } else if (isSecurityViolation) {
            titleKey = "chiffon_updater.error.security.title";
            summaryKey = "chiffon_updater.error.security.summary";
            adviceKeys = List.of(
                    "chiffon_updater.advice.verify_fingerprint",
                    "chiffon_updater.advice.send_diagnostics"
            );
        } else if (isFileLocked) {
            titleKey = circuitBroken
                    ? "chiffon_updater.error.circuit_breaker.title"
                    : "chiffon_updater.error.commit.title";
            summaryKey = circuitBroken
                    ? "chiffon_updater.error.circuit_breaker.summary"
                    : "chiffon_updater.error.commit.summary";
            adviceKeys = List.of(
                    "chiffon_updater.advice.close_duplicate_java",
                    "chiffon_updater.advice.pause_antivirus_sync",
                    "chiffon_updater.advice.retry_resume_staged"
            );
            lockedFilePath = offendingPath;
        } else {
            titleKey = circuitBroken
                    ? "chiffon_updater.error.commit_breaker.title"
                    : "chiffon_updater.error.commit.title";
            summaryKey = "chiffon_updater.error.commit.summary";
            summaryDetail = failure != null ? failure.messageZhCn() : summaryDetail;
            adviceKeys = List.of(
                    "chiffon_updater.advice.retry_redownload_staging",
                    "chiffon_updater.advice.send_diagnostics"
            );
        }

        return new ErrorReport(
                circuitBroken ? "RESTART_LOOP_BREAKER" : "COMMIT_FAILED",
                titleKey,
                summaryKey,
                summaryDetail,
                details,
                adviceKeys,
                "logs/chiffon-commit.log",
                trustedFp,
                circuitBroken,
                lockedFilePath
        );
    }

    public static ErrorReport fromThrowable(
            Throwable error,
            Path instanceRoot,
            String trustedFp,
            Set<String> extraRedactKeys
    ) {
        Set<String> redactKeys = extraRedactKeys != null ? extraRedactKeys : Set.of();
        Map<String, String> details = new LinkedHashMap<>();

        if (error instanceof ConfigValidationException cve) {
            details.put("ConfigFile", "config/chiffon-updater.json");
            details.put("PrimaryField", cve.getField());
            details.put("ErrorCode", cve.getErrorCode().name());
            int idx = 1;
            for (FieldViolation v : cve.getViolations()) {
                details.put("Violation[" + idx++ + "]", v.field() + " (" + v.code() + "): " + v.message());
            }
            details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
            return new ErrorReport(
                    "CONFIG_INVALID",
                    "chiffon_updater.error.config.title",
                    "chiffon_updater.error.config.summary",
                    cve.getField(),
                    details,
                    List.of(
                            "chiffon_updater.advice.check_config_fields",
                            "chiffon_updater.advice.reimport_modpack"
                    ),
                    UpdaterFileLogger.LOG_RELATIVE_PATH,
                    trustedFp,
                    false,
                    null
            );
        }

        if (error instanceof SignatureChainException sce) {
            details.put("Stage", sce.getStage().name());
            details.put("ErrorCode", sce.getErrorCode().name());
            if (sce.getSignatureResult() != null) {
                details.put("KeyId", String.valueOf(sce.getSignatureResult().keyId()));
                if (sce.getSignatureResult().shortFingerprint() != null) {
                    details.put("KeyFP", sce.getSignatureResult().shortFingerprint());
                }
                if (sce.getSignatureResult().payloadSha256() != null) {
                    details.put("PayloadSHA256", sce.getSignatureResult().payloadSha256());
                }
            }
            if (sce.getExpectedHash() != null) {
                details.put("ExpectedSHA256", sce.getExpectedHash());
            }
            if (sce.getActualHash() != null) {
                details.put("ActualSHA256", sce.getActualHash());
            }
            details.put("Detail", SensitiveDataRedactor.redactText(sce.getMessage(), redactKeys));
            details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
            return new ErrorReport(
                    sce.getErrorCode().name(),
                    "chiffon_updater.error.signature.title",
                    "chiffon_updater.error.signature.summary",
                    sce.getErrorCode().name(),
                    details,
                    List.of(
                            "chiffon_updater.advice.wait_cdn_cache",
                            "chiffon_updater.advice.verify_fingerprint",
                            "chiffon_updater.advice.send_diagnostics"
                    ),
                    UpdaterFileLogger.LOG_RELATIVE_PATH,
                    trustedFp,
                    false,
                    null
            );
        }

        if (error instanceof SecurityPolicyException spe) {
            details.put("SecurityCode", spe.getErrorCode().name());
            details.put("Detail", SensitiveDataRedactor.redactText(spe.getMessage(), redactKeys));
            details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
            String titleKey = spe.getErrorCode() == SecurityErrorCode.DOWNGRADE_BLOCKED
                    ? "chiffon_updater.error.downgrade.title"
                    : "chiffon_updater.error.security.title";
            String summaryKey = spe.getErrorCode() == SecurityErrorCode.DOWNGRADE_BLOCKED
                    ? "chiffon_updater.error.downgrade.summary"
                    : "chiffon_updater.error.security.summary";
            return new ErrorReport(
                    spe.getErrorCode().name(),
                    titleKey,
                    summaryKey,
                    spe.getErrorCode().name(),
                    details,
                    List.of(
                            "chiffon_updater.advice.verify_fingerprint",
                            "chiffon_updater.advice.send_diagnostics"
                    ),
                    UpdaterFileLogger.LOG_RELATIVE_PATH,
                    trustedFp,
                    false,
                    null
            );
        }

        if (error instanceof HandshakeVerificationException hve) {
            details.put("HandshakeCode", hve.errorCode().name());
            if (hve.expectedFingerprint() != null) {
                details.put("HandshakeExpected", hve.expectedFingerprint());
            }
            if (hve.actualFingerprint() != null) {
                details.put("CdnActual", hve.actualFingerprint());
            }
            details.put("Detail", SensitiveDataRedactor.redactText(hve.getMessage(), redactKeys));
            details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
            if (hve.errorCode() == HandshakeVerificationException.ErrorCode.CLOCK_SKEW) {
                return new ErrorReport(
                        hve.errorCode().name(),
                        "chiffon_updater.error.clock_skew.title",
                        "chiffon_updater.error.clock_skew.summary",
                        hve.errorCode().name(),
                        details,
                        List.of(
                                "chiffon_updater.advice.sync_system_clock",
                                "chiffon_updater.advice.retry_after_fix"
                        ),
                        UpdaterFileLogger.LOG_RELATIVE_PATH,
                        trustedFp,
                        false,
                        null
                );
            }
            boolean timeout = hve.errorCode() == HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE;
            return new ErrorReport(
                    hve.errorCode().name(),
                    timeout ? "chiffon_updater.error.handshake_timeout.title" : "chiffon_updater.error.handshake.title",
                    timeout ? "chiffon_updater.error.handshake_timeout.summary" : "chiffon_updater.error.handshake.summary",
                    hve.errorCode().name(),
                    details,
                    List.of(
                            "chiffon_updater.advice.check_network",
                            "chiffon_updater.advice.verify_fingerprint",
                            "chiffon_updater.advice.send_diagnostics"
                    ),
                    UpdaterFileLogger.LOG_RELATIVE_PATH,
                    trustedFp,
                    false,
                    null
            );
        }

        if (error instanceof DownloadException de) {
            details.put("Reason", de.reason().name());
            if (!de.attemptedUrls().isEmpty()) {
                List<String> safeUrls = new ArrayList<>(de.attemptedUrls().size());
                for (URI u : de.attemptedUrls()) {
                    safeUrls.add(SensitiveDataRedactor.redactUrl(u, redactKeys).toASCIIString());
                }
                details.put("URL", safeUrls.get(safeUrls.size() - 1));
            }
            if (de.lastHttpStatus() > 0) {
                details.put("HTTPStatus", Integer.toString(de.lastHttpStatus()));
            }
            if (de.expectedHash() != null) {
                details.put("ExpectedHash", de.expectedHash());
            }
            if (de.actualHash() != null) {
                details.put("ActualHash", de.actualHash());
            }
            details.put("Detail", SensitiveDataRedactor.redactText(de.getMessage(), redactKeys));
            details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
            boolean hashIssue = de.reason() == DownloadFailureReason.HASH_MISMATCH_POSSIBLE_STALE_CDN;
            boolean diskIssue = de.reason() == DownloadFailureReason.INSUFFICIENT_DISK_SPACE;
            String titleKey = diskIssue
                    ? "chiffon_updater.error.disk_space.title"
                    : (hashIssue ? "chiffon_updater.error.hash.title" : "chiffon_updater.error.download.title");
            String summaryKey = diskIssue
                    ? "chiffon_updater.error.disk_space.summary"
                    : (hashIssue ? "chiffon_updater.error.hash.summary" : "chiffon_updater.error.download.summary");
            return new ErrorReport(
                    de.reason().name(),
                    titleKey,
                    summaryKey,
                    de.userHint() != null ? de.userHint() : "",
                    details,
                    diskIssue
                            ? List.of("chiffon_updater.advice.free_disk_space")
                            : List.of(
                            "chiffon_updater.advice.check_network",
                            "chiffon_updater.advice.wait_cdn_cache",
                            "chiffon_updater.advice.send_diagnostics"
                    ),
                    UpdaterFileLogger.LOG_RELATIVE_PATH,
                    trustedFp,
                    false,
                    null
            );
        }

        if (error instanceof DownloadAuthException dae) {
            details.put("AuthCode", dae.errorCode().name());
            details.put("Detail", SensitiveDataRedactor.redactText(dae.getMessage(), redactKeys));
            details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
            return new ErrorReport(
                    dae.errorCode().name(),
                    "chiffon_updater.error.auth.title",
                    "chiffon_updater.error.auth.summary",
                    dae.errorCode().name(),
                    details,
                    List.of(
                            "chiffon_updater.advice.check_passcode",
                            "chiffon_updater.advice.check_network"
                    ),
                    UpdaterFileLogger.LOG_RELATIVE_PATH,
                    trustedFp,
                    false,
                    null
            );
        }

        if (error instanceof ManifestHttpFetcher.ManifestFetchException mfe) {
            details.put("URL", mfe.redactedUrl() != null ? mfe.redactedUrl().toASCIIString() : "unknown");
            if (mfe.httpStatus() > 0) {
                details.put("HTTPStatus", Integer.toString(mfe.httpStatus()));
            }
            details.put("Detail", SensitiveDataRedactor.redactText(mfe.getMessage(), redactKeys));
            details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
            return new ErrorReport(
                    "MANIFEST_FETCH_FAILED",
                    "chiffon_updater.error.network.title",
                    "chiffon_updater.error.network.summary",
                    "",
                    details,
                    List.of(
                            "chiffon_updater.advice.check_network",
                            "chiffon_updater.advice.send_diagnostics"
                    ),
                    UpdaterFileLogger.LOG_RELATIVE_PATH,
                    trustedFp,
                    false,
                    null
            );
        }

        details.put("Exception", error.getClass().getSimpleName());
        details.put("Detail", SensitiveDataRedactor.redactText(
                error.getMessage() != null ? error.getMessage() : error.toString(),
                redactKeys
        ));
        details.put("LogFile", UpdaterFileLogger.LOG_RELATIVE_PATH);
        return new ErrorReport(
                "UNEXPECTED_ERROR",
                "chiffon_updater.error.generic.title",
                "chiffon_updater.error.generic.summary",
                "",
                details,
                List.of(
                        "chiffon_updater.advice.check_network",
                        "chiffon_updater.advice.send_diagnostics"
                ),
                UpdaterFileLogger.LOG_RELATIVE_PATH,
                trustedFp,
                false,
                null
        );
    }
}
