package dev.chiffonupdater.core.options;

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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Atomic persistence for {@code <instance>/.chiffon-options.json} (§12.4, §4.4, A13).
 * Missing or corrupt files gracefully fall back to empty selection (all optional groups unchecked).
 */
public final class OptionalGroupStore {
    public static final String OPTIONS_FILE_NAME = ".chiffon-options.json";

    private OptionalGroupStore() {
    }

    public static Path optionsFilePath(Path instanceRoot) {
        return Objects.requireNonNull(instanceRoot, "instanceRoot").toAbsolutePath().normalize().resolve(OPTIONS_FILE_NAME);
    }

    public static OptionalGroupSelection load(Path instanceRoot) {
        Path file = optionsFilePath(instanceRoot);
        if (Files.notExists(file)) {
            return OptionalGroupSelection.EMPTY;
        }
        try {
            byte[] raw = Files.readAllBytes(file);
            JsonValue.JsonObject root = StrictJsonParser.parseObject(raw);
            JsonValue sv = root.get("schema_version");
            if (!(sv instanceof JsonValue.JsonNumber num) || !num.isInteger()
                    || num.asIntExact() != OptionalGroupSelection.CURRENT_SCHEMA_VERSION) {
                return OptionalGroupSelection.EMPTY;
            }
            JsonValue groupsVal = root.get("enabled_groups");
            if (!(groupsVal instanceof JsonValue.JsonArray arr)) {
                return OptionalGroupSelection.EMPTY;
            }
            Set<String> enabled = new LinkedHashSet<>(arr.size());
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    enabled.add(s.value().trim());
                }
            }
            return OptionalGroupSelection.of(enabled);
        } catch (IOException | JsonParseException | IllegalArgumentException e) {
            return OptionalGroupSelection.EMPTY;
        }
    }

    public static void save(Path instanceRoot, OptionalGroupSelection selection) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(selection, "selection");
        Path file = optionsFilePath(instanceRoot);
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(selection.schemaVersion()));
        List<JsonValue> arr = new ArrayList<>(selection.enabledGroups().size());
        for (String id : selection.enabledGroups()) {
            arr.add(new JsonValue.JsonString(id));
        }
        root.put("enabled_groups", new JsonValue.JsonArray(arr));
        AtomicFileOps.writeAtomically(file, JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root)));
    }
}
