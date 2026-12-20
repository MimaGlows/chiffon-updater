package dev.chiffonupdater.client.platform;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.tx.CommandLineParser;

import java.io.File;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Captures the current JVM launch command (preferring {@link ProcessHandle#current()} with
 * {@code RuntimeMXBean} + {@code sun.java.command} fallback) and writes the UTF-8 JSON command
 * file consumed by {@code chiffon-helper.jar --relaunch <file>} (FR-7.7, FR-7.11).
 */
public final class ProcessRelauncher {
    private static final int RELAUNCH_SCHEMA_VERSION = 1;

    private ProcessRelauncher() {
    }

    public static Optional<List<String>> captureCurrentCommand() {
        // 1. Primary (POSIX): ProcessHandle.current().info() exact OS argv array
        ProcessHandle currentHandle = ProcessHandle.current();
        ProcessHandle.Info info = currentHandle.info();
        Optional<String> cmdOpt = info.command();
        Optional<String[]> argsOpt = info.arguments();
        if (cmdOpt.isPresent() && !cmdOpt.get().isBlank() && argsOpt.isPresent() && argsOpt.get().length > 0) {
            List<String> full = new ArrayList<>(1 + argsOpt.get().length);
            full.add(cmdOpt.get());
            for (String arg : argsOpt.get()) {
                if (arg != null) {
                    full.add(arg);
                }
            }
            return Optional.of(List.copyOf(full));
        }

        // 2. Primary (OS commandLine string with quotes preserved, when populated by JVM)
        Optional<String> cmdLineOpt = info.commandLine();
        if (cmdLineOpt.isPresent() && !cmdLineOpt.get().isBlank()) {
            List<String> parsed = CommandLineParser.parseWindowsCommandLine(cmdLineOpt.get());
            if (!parsed.isEmpty()) {
                return Optional.of(normalizeExecutableFirstToken(parsed, cmdOpt.orElse(null)));
            }
        }

        // 3. Primary (Windows): JVM ProcessHandle leaves arguments() & commandLine() empty on Windows,
        //    so query Win32_Process.CommandLine directly to preserve original quotes around paths with spaces.
        if (PlatformDetector.detectCurrent().isWindows()) {
            Optional<String> winCmdLine = CommandLineParser.queryWindowsProcessCommandLine(currentHandle.pid());
            if (winCmdLine.isPresent()) {
                List<String> parsed = CommandLineParser.parseWindowsCommandLine(winCmdLine.get());
                if (parsed.size() >= 2) {
                    return Optional.of(normalizeExecutableFirstToken(parsed, cmdOpt.orElse(null)));
                }
            }
        }

        // 4. Fallback: reconstruct from java.home + RuntimeMXBean input args + classpath + flag-aware sun.java.command
        Optional<Path> javaBin = resolveCurrentJavaBinary(false);
        String sunJavaCommand = System.getProperty("sun.java.command", "").trim();
        if (javaBin.isEmpty() || sunJavaCommand.isEmpty()) {
            return Optional.empty();
        }

        List<String> argv = new ArrayList<>();
        argv.add(javaBin.get().toString());

        List<String> vmArgs = ManagementFactory.getRuntimeMXBean().getInputArguments();
        boolean hasExplicitClassPath = false;
        boolean hasExplicitModule = false;
        for (String arg : vmArgs) {
            if (arg == null || arg.isBlank()) {
                continue;
            }
            if ("-cp".equals(arg) || "-classpath".equals(arg) || arg.startsWith("--class-path")) {
                hasExplicitClassPath = true;
            }
            if ("-m".equals(arg) || "--module".equals(arg) || arg.startsWith("--module=")) {
                hasExplicitModule = true;
            }
            argv.add(arg);
        }

        List<String> mainTokens = CommandLineParser.splitSunJavaCommandFlagAware(sunJavaCommand);
        if (mainTokens.isEmpty()) {
            return Optional.empty();
        }

        String firstToken = mainTokens.get(0);
        String moduleMain = System.getProperty("jdk.module.main", "").trim();
        if (!hasExplicitModule && !moduleMain.isEmpty() && firstToken.startsWith(moduleMain)) {
            argv.add("-m");
            argv.addAll(mainTokens);
        } else if (firstToken.endsWith(".jar") && Files.isRegularFile(Path.of(firstToken))) {
            argv.add("-jar");
            argv.addAll(mainTokens);
        } else {
            String cp = System.getProperty("java.class.path", "");
            if (!hasExplicitClassPath && !cp.isBlank()) {
                argv.add("-cp");
                argv.add(cp);
            }
            argv.addAll(mainTokens);
        }

        return Optional.of(List.copyOf(argv));
    }

    private static List<String> normalizeExecutableFirstToken(List<String> parsed, String resolvedExecutable) {
        if (parsed.isEmpty() || resolvedExecutable == null || resolvedExecutable.isBlank()) {
            return parsed;
        }
        String first = parsed.get(0);
        if (!first.contains("\\") && !first.contains("/") && Files.isRegularFile(Path.of(resolvedExecutable))) {
            List<String> updated = new ArrayList<>(parsed);
            updated.set(0, resolvedExecutable);
            return List.copyOf(updated);
        }
        return parsed;
    }

    public static Optional<Path> resolveCurrentJavaBinary(boolean preferWindowlessOnWindows) {
        String javaHome = System.getProperty("java.home");
        if (javaHome == null || javaHome.isBlank()) {
            return Optional.empty();
        }
        Path binDir = Path.of(javaHome, "bin");
        boolean windows = PlatformDetector.detectCurrent().isWindows();
        if (windows) {
            Path preferred = binDir.resolve(preferWindowlessOnWindows ? "javaw.exe" : "java.exe");
            if (Files.isRegularFile(preferred)) {
                return Optional.of(preferred.toAbsolutePath().normalize());
            }
            Path alt = binDir.resolve(preferWindowlessOnWindows ? "java.exe" : "javaw.exe");
            if (Files.isRegularFile(alt)) {
                return Optional.of(alt.toAbsolutePath().normalize());
            }
            return Optional.empty();
        }
        Path posixJava = binDir.resolve("java");
        return Files.isRegularFile(posixJava)
                ? Optional.of(posixJava.toAbsolutePath().normalize())
                : Optional.empty();
    }

    private static final java.util.Set<String> SENSITIVE_ARG_FLAGS = java.util.Set.of(
            "--accesstoken",
            "--uuid",
            "--xuid",
            "--clientid",
            "--userproperties",
            "--session"
    );

    /**
     * Returns {@code true} if {@code command} contains Minecraft session credentials or tokens
     * (such as {@code --accessToken}, {@code --uuid}, {@code --xuid}, {@code --clientId}, {@code --userProperties},
     * {@code --session}) that MUST NEVER be persisted to disk in {@code relaunch-command.json} (F-06).
     */
    public static boolean containsSensitiveArguments(List<String> command) {
        if (command == null || command.isEmpty()) {
            return false;
        }
        for (String arg : command) {
            if (arg == null || arg.isBlank()) {
                continue;
            }
            String lower = arg.trim().toLowerCase(java.util.Locale.ROOT);
            if (SENSITIVE_ARG_FLAGS.contains(lower)) {
                return true;
            }
            int eq = lower.indexOf('=');
            if (eq > 0) {
                String key = lower.substring(0, eq);
                if (SENSITIVE_ARG_FLAGS.contains(key)
                        || key.endsWith(".accesstoken")
                        || key.endsWith("accesstoken")) {
                    return true;
                }
            }
        }
        return false;
    }

    public static Path writeRelaunchCommandFile(Path stagingDir, Path workingDir, List<String> command)
            throws IOException {
        return writeRelaunchCommandFile(stagingDir, workingDir, command, "relaunch-command.json");
    }

    public static Path writeRelaunchCommandFile(Path stagingDir, Path workingDir, List<String> command, String filename)
            throws IOException {
        if (containsSensitiveArguments(command)) {
            throw new IOException("Refusing to write relaunch command file containing sensitive Minecraft session arguments (F-06)");
        }
        String safeName = (filename == null || filename.isBlank()) ? "relaunch-command.json" : filename.trim();
        if (safeName.contains("/") || safeName.contains("\\") || safeName.contains("..")) {
            throw new IOException("Invalid relaunch command filename: " + safeName);
        }
        Files.createDirectories(stagingDir);
        Path target = stagingDir.resolve(safeName);

        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", new JsonValue.JsonNumber(Integer.toString(RELAUNCH_SCHEMA_VERSION)));
        root.put("working_dir", workingDir == null
                ? JsonValue.JsonNull.INSTANCE
                : new JsonValue.JsonString(workingDir.toAbsolutePath().normalize().toString()));
        List<JsonValue> cmdArr = new ArrayList<>(command.size());
        for (String arg : command) {
            cmdArr.add(new JsonValue.JsonString(arg));
        }
        root.put("command", new JsonValue.JsonArray(cmdArr));

        byte[] bytes = JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root));
        AtomicFileOps.writeAtomically(target, bytes);
        AtomicFileOps.setPosixOwnerReadWrite600(target);
        return target;
    }

    public static boolean launchDetached(Path workingDir, List<String> command) {
        if (command == null || command.isEmpty()) {
            return false;
        }
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            if (workingDir != null) {
                pb.directory(workingDir.toAbsolutePath().normalize().toFile());
            }
            File nullFile = PlatformDetector.detectCurrent().isWindows()
                    ? new File("NUL")
                    : new File("/dev/null");
            pb.redirectInput(ProcessBuilder.Redirect.from(nullFile));
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            pb.start();
            return true;
        } catch (IOException | SecurityException e) {
            return false;
        }
    }
}
