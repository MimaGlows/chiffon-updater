package dev.chiffonupdater.helper;

import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

/**
 * Tiny standalone child JVM helper used by {@link HelperCommitAcceptanceTest} to simulate:
 * <ul>
 *   <li>A Minecraft process holding an OS file handle/lock on a mod JAR and exiting (A34)</li>
 *   <li>A process holding a file lock indefinitely (A35 / PID wait timeout)</li>
 *   <li>A relaunched game process writing a UTF-8 marker file with exact arguments (A34 / FR-7.7)</li>
 * </ul>
 */
public final class TestChildProcessHelper {
    private TestChildProcessHelper() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Missing mode");
            System.exit(2);
        }
        String mode = args[0];
        switch (mode) {
            case "lock-and-exit" -> {
                Path target = Path.of(args[1]);
                Path readyFile = Path.of(args[2]);
                long holdMs = Long.parseLong(args[3]);
                try (FileChannel ch = FileChannel.open(target, StandardOpenOption.READ, StandardOpenOption.WRITE);
                     FileLock ignored = ch.lock()) {
                    writeAtomically(readyFile, Long.toString(ProcessHandle.current().pid()));
                    Thread.sleep(holdMs);
                }
            }
            case "lock-until-killed" -> {
                Path target = Path.of(args[1]);
                Path readyFile = Path.of(args[2]);
                try (FileChannel ch = FileChannel.open(target, StandardOpenOption.READ, StandardOpenOption.WRITE);
                     FileLock ignored = ch.lock()) {
                    writeAtomically(readyFile, Long.toString(ProcessHandle.current().pid()));
                    Thread.sleep(60_000L);
                }
            }
            case "sleep-until-killed" -> {
                Path readyFile = Path.of(args[1]);
                writeAtomically(readyFile, Long.toString(ProcessHandle.current().pid()));
                Thread.sleep(60_000L);
            }
            case "write-marker" -> {
                Path markerFile = Path.of(args[1]);
                String payload = args.length > 2
                        ? String.join("|", Arrays.copyOfRange(args, 2, args.length))
                        : "LAUNCHED";
                writeAtomically(markerFile, payload);
            }
            default -> {
                System.err.println("Unknown mode: " + mode);
                System.exit(3);
            }
        }
    }

    private static void writeAtomically(Path target, String content) throws Exception {
        Path normalized = target.toAbsolutePath().normalize();
        Path parent = normalized.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = normalized.resolveSibling(normalized.getFileName() + ".tmp");
        Files.writeString(tmp, content, StandardCharsets.UTF_8);
        Files.move(tmp, normalized, StandardCopyOption.REPLACE_EXISTING);
    }
}
