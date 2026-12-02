package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * UTF-8 JSON command file format for {@code --relaunch <commandFile>} (FR-7.7, FR-7.11).
 *
 * <p>Passing the relaunch argv array via a UTF-8 JSON file avoids Windows command-line quoting hazards
 * and 32 KB command-line length limits when forwarding full Minecraft/NeoForge JVM arguments.
 */
public record RelaunchCommand(
        int schemaVersion,
        String workingDir,
        List<String> command
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    public RelaunchCommand {
        if (schemaVersion != CURRENT_SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported relaunch schema_version: " + schemaVersion);
        }
        Objects.requireNonNull(command, "command");
        if (command.isEmpty()) {
            throw new IllegalArgumentException("Relaunch command list must not be empty");
        }
        for (int i = 0; i < command.size(); i++) {
            String arg = command.get(i);
            if (arg == null) {
                throw new IllegalArgumentException("Relaunch command[" + i + "] must not be null");
            }
            if (i == 0 && arg.isBlank()) {
                throw new IllegalArgumentException("Relaunch executable command[0] must not be blank");
            }
        }
        command = List.copyOf(command);
        if (workingDir != null && workingDir.isBlank()) {
            workingDir = null;
        }
    }

    public static RelaunchCommand of(Path workingDir, List<String> command) {
        String wd = workingDir != null ? workingDir.toAbsolutePath().normalize().toString() : null;
        return new RelaunchCommand(CURRENT_SCHEMA_VERSION, wd, command);
    }

    public static RelaunchCommand readFromFile(Path file) throws IOException {
        Objects.requireNonNull(file, "file");
        byte[] raw = Files.readAllBytes(file);
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(raw);
            JsonValue schemaVal = root.get("schema_version");
            if (!(schemaVal instanceof JsonValue.JsonNumber n)) {
                throw new IllegalArgumentException("Required integer field 'schema_version' is missing or invalid");
            }
            int schemaVersion = n.asIntExact();

            String workingDir = null;
            JsonValue wdVal = root.get("working_dir");
            if (wdVal != null && !(wdVal instanceof JsonValue.JsonNull)) {
                if (!(wdVal instanceof JsonValue.JsonString s)) {
                    throw new IllegalArgumentException("Field 'working_dir' must be a string or null");
                }
                workingDir = s.value();
            }

            JsonValue cmdVal = root.get("command");
            if (!(cmdVal instanceof JsonValue.JsonArray arr) || arr.size() == 0) {
                throw new IllegalArgumentException("Required non-empty string array 'command' is missing or invalid");
            }
            List<String> args = new ArrayList<>(arr.size());
            for (int i = 0; i < arr.size(); i++) {
                if (!(arr.get(i) instanceof JsonValue.JsonString s)) {
                    throw new IllegalArgumentException("command[" + i + "] must be a string");
                }
                args.add(s.value());
            }
            return new RelaunchCommand(schemaVersion, workingDir, args);
        } catch (JsonParseException | IllegalArgumentException e) {
            throw new IOException("Invalid relaunch command file " + file + ": " + e.getMessage(), e);
        }
    }

    public void writeToFile(Path file) throws IOException {
        Objects.requireNonNull(file, "file");
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", new JsonValue.JsonNumber(Integer.toString(schemaVersion)));
        root.put("working_dir", workingDir == null ? JsonValue.JsonNull.INSTANCE : new JsonValue.JsonString(workingDir));

        List<JsonValue> cmdArr = new ArrayList<>(command.size());
        for (String arg : command) {
            cmdArr.add(new JsonValue.JsonString(arg));
        }
        root.put("command", new JsonValue.JsonArray(cmdArr));

        byte[] bytes = JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root));
        AtomicFileOps.writeAtomically(file, bytes);
    }

    /**
     * Launches the configured command as a detached child process whose I/O streams do not block on helper exit.
     */
    public Process launch() throws IOException {
        ProcessBuilder pb = new ProcessBuilder(command);
        if (workingDir != null) {
            pb.directory(Path.of(workingDir).toFile());
        }
        pb.redirectInput(ProcessBuilder.Redirect.from(nullInputFallbackOrDiscard()));
        pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
        pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        return pb.start();
    }

    private static java.io.File nullInputFallbackOrDiscard() {
        String os = System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT);
        return os.contains("win") ? new java.io.File("NUL") : new java.io.File("/dev/null");
    }
}
