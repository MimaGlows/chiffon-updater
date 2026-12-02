package dev.chiffonupdater.core.tx;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.Objects;

/**
 * Append-only per-operation commit audit logger writing to {@code <instance>/logs/chiffon-commit.log}
 * (FR-5.7, §12.4). Every line is flushed immediately to pinpoint exact failure points on crash or lock.
 */
public final class CommitLogWriter implements AutoCloseable {
    public static final String COMMIT_LOG_RELATIVE_PATH = "logs/chiffon-commit.log";

    private final BufferedWriter writer;

    private CommitLogWriter(BufferedWriter writer) {
        this.writer = writer;
    }

    public static Path logPath(Path instanceRoot) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        return instanceRoot.toAbsolutePath().normalize().resolve("logs").resolve("chiffon-commit.log");
    }

    public static CommitLogWriter open(Path instanceRoot) throws IOException {
        Path path = logPath(instanceRoot);
        Path parent = path.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        BufferedWriter bw = Files.newBufferedWriter(
                path,
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND,
                StandardOpenOption.WRITE
        );
        return new CommitLogWriter(bw);
    }

    public void logTransactionStart(TransactionJournal journal) throws IOException {
        writeLine("TX_START tx=" + journal.transactionId()
                + " targetVersion=" + journal.targetVersion()
                + " ops=" + journal.operations().size()
                + (journal.backupMoves().isEmpty() ? "" : " backupMoves=" + journal.backupMoves().size())
                + " attempt=" + journal.attempts());
    }

    public void logOperation(int index, int total, JournalOperation op, String status, String detail) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("OP [").append(index + 1).append('/').append(total).append("] ")
                .append(op.type().name())
                .append(" path=").append(op.targetRelativePath())
                .append(" status=").append(status);
        if (detail != null && !detail.isBlank()) {
            sb.append(" detail=").append(sanitize(detail));
        }
        writeLine(sb.toString());
    }

    public void logTransactionEnd(TransactionJournal journal, String status, String detail) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("TX_END tx=").append(journal.transactionId())
                .append(" targetVersion=").append(journal.targetVersion())
                .append(" status=").append(status);
        if (detail != null && !detail.isBlank()) {
            sb.append(" detail=").append(sanitize(detail));
        }
        writeLine(sb.toString());
    }

    /**
     * Appends a structured helper/lifecycle event line to {@code logs/chiffon-commit.log} with immediate flush.
     */
    public void logEvent(String event, String detail) throws IOException {
        Objects.requireNonNull(event, "event");
        StringBuilder sb = new StringBuilder(sanitize(event));
        if (detail != null && !detail.isBlank()) {
            sb.append(' ').append(sanitize(detail));
        }
        writeLine(sb.toString());
    }

    private void writeLine(String message) throws IOException {
        writer.write(Instant.now().toString());
        writer.write(' ');
        writer.write(message);
        writer.newLine();
        writer.flush();
    }

    private static String sanitize(String s) {
        return s.replace('\r', ' ').replace('\n', ' ');
    }

    @Override
    public void close() throws IOException {
        writer.close();
    }
}
