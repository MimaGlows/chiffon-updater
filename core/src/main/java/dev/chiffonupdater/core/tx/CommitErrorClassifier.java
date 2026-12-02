package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.NoSuchFileException;
import java.util.Locale;

/**
 * Translates low-level filesystem and verification exceptions into readable {@link CommitFailure} diagnostics
 * per FR-5.11:
 * <ul>
 *   <li>{@link AccessDeniedException} (or Windows sharing lock) -> "文件被占用（杀毒/同步盘/另一个游戏进程）"</li>
 *   <li>{@link NoSuchFileException} on staging -> "暂存文件丢失，请重新更新"</li>
 * </ul>
 */
public final class CommitErrorClassifier {
    private CommitErrorClassifier() {
    }

    public static CommitFailure classify(Throwable error, String offendingPath) {
        String pathLabel = offendingPath != null ? offendingPath : "<unknown>";

        if (error instanceof SecurityPolicyException spe) {
            return new CommitFailure(
                    CommitFailureCategory.SECURITY_POLICY_VIOLATION,
                    pathLabel,
                    "安全策略拦截文件：" + pathLabel + "（" + spe.getErrorCode() + "）",
                    "Security policy rejected file: " + pathLabel + " (" + spe.getErrorCode() + ")",
                    spe.getMessage()
            );
        }

        if (error instanceof AccessDeniedException || isFileLockFileSystemException(error)) {
            return new CommitFailure(
                    CommitFailureCategory.FILE_LOCKED_OR_ACCESS_DENIED,
                    pathLabel,
                    "文件被占用（杀毒/同步盘/另一个游戏进程）：" + pathLabel,
                    "File is locked or access denied (antivirus / sync drive / another game process): " + pathLabel,
                    error.toString()
            );
        }

        if (error instanceof NoSuchFileException) {
            return new CommitFailure(
                    CommitFailureCategory.STAGING_FILE_MISSING,
                    pathLabel,
                    "暂存文件丢失，请重新更新：" + pathLabel,
                    "Staged file is missing, please restart the update: " + pathLabel,
                    error.toString()
            );
        }

        return new CommitFailure(
                CommitFailureCategory.IO_ERROR,
                pathLabel,
                "提交文件失败：" + pathLabel + "（" + error.getMessage() + "）",
                "Failed to commit file " + pathLabel + ": " + error.getMessage(),
                error.toString()
        );
    }

    public static CommitFailure stagingMissing(String offendingPath, String detail) {
        String pathLabel = offendingPath != null ? offendingPath : "<unknown>";
        return new CommitFailure(
                CommitFailureCategory.STAGING_FILE_MISSING,
                pathLabel,
                "暂存文件丢失，请重新更新：" + pathLabel,
                "Staged file is missing, please restart the update: " + pathLabel,
                detail
        );
    }

    public static CommitFailure stagingCorrupted(String offendingPath, String expectedHash, String actualHash) {
        String pathLabel = offendingPath != null ? offendingPath : "<unknown>";
        return new CommitFailure(
                CommitFailureCategory.STAGING_CORRUPTED,
                pathLabel,
                "暂存文件校验失败（已损坏），请重新更新：" + pathLabel,
                "Staged file checksum mismatch (corrupted), please restart the update: " + pathLabel,
                "expected=" + expectedHash + ", actual=" + actualHash
        );
    }

    private static boolean isFileLockFileSystemException(Throwable error) {
        if (!(error instanceof FileSystemException fse)) {
            return false;
        }
        String msg = fse.getMessage();
        if (msg == null) {
            return false;
        }
        String lower = msg.toLowerCase(Locale.ROOT);
        return lower.contains("being used by another process")
                || lower.contains("another process has locked")
                || lower.contains("sharing violation")
                || lower.contains("access is denied")
                || lower.contains("permission denied");
    }
}
