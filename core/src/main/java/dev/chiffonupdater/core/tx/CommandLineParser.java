package dev.chiffonupdater.core.tx;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Windows-safe command-line capture and argument parsing utilities for reliable game relaunch
 * when instance directories, version names, or launcher paths contain spaces (FR-7.7, FR-7.11).
 */
public final class CommandLineParser {
    private static final Set<String> KNOWN_MINECRAFT_BOOLEAN_FLAGS = Set.of(
            "--demo",
            "--fullscreen",
            "--disableMultiplayer",
            "--disableChat"
    );

    private CommandLineParser() {
    }

    /**
     * Queries the verbatim Win32 {@code CommandLine} (preserving original double-quoting) for {@code pid}
     * via PowerShell CIM ({@code Win32_Process}), compatible with Windows 10 and Windows 11 (including 24H2+
     * where {@code wmic} is absent).
     */
    public static Optional<String> queryWindowsProcessCommandLine(long pid) {
        if (pid <= 0L) {
            return Optional.empty();
        }
        Process proc = null;
        try {
            String psCommand = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
                    + "(Get-CimInstance Win32_Process -Filter \"ProcessId=" + pid + "\").CommandLine";
            proc = new ProcessBuilder(
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    psCommand
            ).redirectErrorStream(false).start();

            StringBuilder out = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (!out.isEmpty()) {
                        out.append('\n');
                    }
                    out.append(line);
                }
            }

            boolean finished = proc.waitFor(5, TimeUnit.SECONDS);
            if (!finished || proc.exitValue() != 0) {
                return Optional.empty();
            }
            String cmdLine = out.toString().trim();
            return cmdLine.isEmpty() ? Optional.empty() : Optional.of(cmdLine);
        } catch (IOException e) {
            return Optional.empty();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } finally {
            if (proc != null && proc.isAlive()) {
                proc.destroyForcibly();
            }
        }
    }

    /**
     * Parses a Windows command-line string following Microsoft {@code CommandLineToArgvW} rules:
     * <ul>
     *   <li>Whitespace outside double quotes delimits arguments</li>
     *   <li>Double quotes toggle quoted mode; spaces inside quotes are preserved</li>
     *   <li>{@code 2n} backslashes followed by {@code "} emit {@code n} backslashes and toggle quotes;
     *       {@code 2n+1} backslashes followed by {@code "} emit {@code n} backslashes plus a literal {@code "}</li>
     *   <li>Backslashes NOT followed by {@code "} are emitted literally (preserving Windows paths)</li>
     * </ul>
     */
    public static List<String> parseWindowsCommandLine(String commandLine) {
        if (commandLine == null || commandLine.isBlank()) {
            return List.of();
        }
        List<String> args = new ArrayList<>();
        int len = commandLine.length();
        int i = 0;

        while (i < len) {
            while (i < len && isAsciiWhitespace(commandLine.charAt(i))) {
                i++;
            }
            if (i >= len) {
                break;
            }

            StringBuilder current = new StringBuilder();
            boolean inQuotes = false;

            while (i < len) {
                char ch = commandLine.charAt(i);
                if (!inQuotes && isAsciiWhitespace(ch)) {
                    break;
                }
                if (ch == '\\') {
                    int slashCount = 0;
                    while (i < len && commandLine.charAt(i) == '\\') {
                        slashCount++;
                        i++;
                    }
                    if (i < len && commandLine.charAt(i) == '"') {
                        // Emit floor(slashCount / 2) backslashes
                        for (int s = 0; s < slashCount / 2; s++) {
                            current.append('\\');
                        }
                        if ((slashCount & 1) == 1) {
                            // Odd number of backslashes escapes the double quote
                            current.append('"');
                            i++;
                        } else {
                            // Even number of backslashes leaves quote unescaped; process quote in next iteration
                        }
                    } else {
                        // Backslashes not immediately followed by quote are literal
                        for (int s = 0; s < slashCount; s++) {
                            current.append('\\');
                        }
                    }
                } else if (ch == '"') {
                    if (inQuotes && i + 1 < len && commandLine.charAt(i + 1) == '"') {
                        // Doubled quote inside quotes emits a single literal quote per MS CRT rules
                        current.append('"');
                        i += 2;
                    } else {
                        inQuotes = !inQuotes;
                        i++;
                    }
                } else {
                    current.append(ch);
                    i++;
                }
            }
            args.add(current.toString());
        }
        return List.copyOf(args);
    }

    /**
     * Fallback parser for {@code System.getProperty("sun.java.command")} when OS-level verbatim command line
     * is unavailable. Because the JVM joins already-parsed argv elements with single spaces (losing quotes),
     * this parser preserves multi-word values following Minecraft/FML {@code --<option>} flags up to the next
     * {@code --<option>} flag, while keeping known boolean switches valueless.
     */
    public static List<String> splitSunJavaCommandFlagAware(String sunJavaCommand) {
        if (sunJavaCommand == null || sunJavaCommand.isBlank()) {
            return List.of();
        }
        List<String> raw = parseWindowsCommandLine(sunJavaCommand);
        if (raw.size() <= 1) {
            return raw;
        }

        List<String> result = new ArrayList<>(raw.size());
        // Token 0 is always main class / jar / module entry
        result.add(raw.get(0));

        int i = 1;
        while (i < raw.size()) {
            String token = raw.get(i);
            if (isOptionFlag(token)) {
                result.add(token);
                i++;
                if (KNOWN_MINECRAFT_BOOLEAN_FLAGS.contains(token)) {
                    continue;
                }
                // Consume all subsequent non-flag tokens as a single space-joined option value
                if (i < raw.size() && !isOptionFlag(raw.get(i))) {
                    StringBuilder value = new StringBuilder(raw.get(i));
                    i++;
                    while (i < raw.size() && !isOptionFlag(raw.get(i))) {
                        value.append(' ').append(raw.get(i));
                        i++;
                    }
                    result.add(value.toString());
                }
            } else {
                result.add(token);
                i++;
            }
        }
        return List.copyOf(result);
    }

    private static boolean isOptionFlag(String token) {
        return token.length() > 2 && token.startsWith("--");
    }

    private static boolean isAsciiWhitespace(char ch) {
        return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
    }
}
