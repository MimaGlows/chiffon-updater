package dev.chiffonupdater.core.json;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Pure Java 21 RFC 8259 JSON serializer paired with {@link StrictJsonParser} and {@link JsonValue}.
 */
public final class JsonWriter {
    private JsonWriter() {
    }

    public static String writePretty(JsonValue value) {
        Objects.requireNonNull(value, "value");
        StringBuilder sb = new StringBuilder(256);
        writeValue(value, sb, true, 0);
        sb.append('\n');
        return sb.toString();
    }

    public static String writeCompact(JsonValue value) {
        Objects.requireNonNull(value, "value");
        StringBuilder sb = new StringBuilder(128);
        writeValue(value, sb, false, 0);
        return sb.toString();
    }

    public static byte[] writePrettyBytes(JsonValue value) {
        return writePretty(value).getBytes(StandardCharsets.UTF_8);
    }

    private static void writeValue(JsonValue value, StringBuilder sb, boolean pretty, int indent) {
        switch (value) {
            case JsonValue.JsonObject obj -> writeObject(obj, sb, pretty, indent);
            case JsonValue.JsonArray arr -> writeArray(arr, sb, pretty, indent);
            case JsonValue.JsonString str -> writeString(str.value(), sb);
            case JsonValue.JsonNumber num -> sb.append(num.raw());
            case JsonValue.JsonBoolean bool -> sb.append(bool.value() ? "true" : "false");
            case JsonValue.JsonNull ignored -> sb.append("null");
        }
    }

    private static void writeObject(JsonValue.JsonObject obj, StringBuilder sb, boolean pretty, int indent) {
        Map<String, JsonValue> members = obj.members();
        if (members.isEmpty()) {
            sb.append("{}");
            return;
        }
        sb.append('{');
        int childIndent = indent + 2;
        boolean first = true;
        for (Map.Entry<String, JsonValue> entry : members.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            if (pretty) {
                sb.append('\n');
                appendIndent(sb, childIndent);
            }
            writeString(entry.getKey(), sb);
            sb.append(pretty ? ": " : ":");
            writeValue(entry.getValue(), sb, pretty, childIndent);
        }
        if (pretty) {
            sb.append('\n');
            appendIndent(sb, indent);
        }
        sb.append('}');
    }

    private static void writeArray(JsonValue.JsonArray arr, StringBuilder sb, boolean pretty, int indent) {
        List<JsonValue> elements = arr.elements();
        if (elements.isEmpty()) {
            sb.append("[]");
            return;
        }
        sb.append('[');
        int childIndent = indent + 2;
        for (int i = 0; i < elements.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            if (pretty) {
                sb.append('\n');
                appendIndent(sb, childIndent);
            }
            writeValue(elements.get(i), sb, pretty, childIndent);
        }
        if (pretty) {
            sb.append('\n');
            appendIndent(sb, indent);
        }
        sb.append(']');
    }

    private static void writeString(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static void appendIndent(StringBuilder sb, int spaces) {
        for (int i = 0; i < spaces; i++) {
            sb.append(' ');
        }
    }
}
