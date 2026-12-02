package dev.chiffonupdater.core.json;

import java.math.BigDecimal;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable RFC 8259 JSON value AST with strict typing (no implicit coercions).
 */
public sealed interface JsonValue permits
        JsonValue.JsonObject,
        JsonValue.JsonArray,
        JsonValue.JsonString,
        JsonValue.JsonNumber,
        JsonValue.JsonBoolean,
        JsonValue.JsonNull {

    String typeName();

    final class JsonObject implements JsonValue {
        private final Map<String, JsonValue> members;

        public JsonObject(Map<String, JsonValue> members) {
            Objects.requireNonNull(members, "members");
            this.members = Collections.unmodifiableMap(new LinkedHashMap<>(members));
        }

        public Map<String, JsonValue> members() {
            return members;
        }

        public JsonValue get(String key) {
            return members.get(key);
        }

        public boolean containsKey(String key) {
            return members.containsKey(key);
        }

        public Set<String> keySet() {
            return members.keySet();
        }

        public int size() {
            return members.size();
        }

        public boolean isEmpty() {
            return members.isEmpty();
        }

        @Override
        public String typeName() {
            return "object";
        }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof JsonObject other && members.equals(other.members));
        }

        @Override
        public int hashCode() {
            return members.hashCode();
        }

        @Override
        public String toString() {
            return "JsonObject" + members;
        }
    }

    final class JsonArray implements JsonValue {
        private final List<JsonValue> elements;

        public JsonArray(List<JsonValue> elements) {
            Objects.requireNonNull(elements, "elements");
            this.elements = List.copyOf(elements);
        }

        public List<JsonValue> elements() {
            return elements;
        }

        public JsonValue get(int index) {
            return elements.get(index);
        }

        public int size() {
            return elements.size();
        }

        public boolean isEmpty() {
            return elements.isEmpty();
        }

        @Override
        public String typeName() {
            return "array";
        }

        @Override
        public boolean equals(Object o) {
            return this == o || (o instanceof JsonArray other && elements.equals(other.elements));
        }

        @Override
        public int hashCode() {
            return elements.hashCode();
        }

        @Override
        public String toString() {
            return "JsonArray" + elements;
        }
    }

    record JsonString(String value) implements JsonValue {
        public JsonString {
            Objects.requireNonNull(value, "value");
        }

        @Override
        public String typeName() {
            return "string";
        }
    }

    record JsonNumber(String raw) implements JsonValue {
        public JsonNumber {
            Objects.requireNonNull(raw, "raw");
        }

        public static JsonNumber of(int value) {
            return new JsonNumber(Integer.toString(value));
        }

        public static JsonNumber of(long value) {
            return new JsonNumber(Long.toString(value));
        }

        public boolean isInteger() {
            return raw.indexOf('.') < 0 && raw.indexOf('e') < 0 && raw.indexOf('E') < 0;
        }

        public int asIntExact() {
            if (!isInteger()) {
                throw new NumberFormatException("JSON number is not an integer: " + raw);
            }
            return Integer.parseInt(raw);
        }

        public long asLongExact() {
            if (!isInteger()) {
                throw new NumberFormatException("JSON number is not an integer: " + raw);
            }
            return Long.parseLong(raw);
        }

        public BigDecimal asBigDecimal() {
            return new BigDecimal(raw);
        }

        @Override
        public String typeName() {
            return "number";
        }
    }

    record JsonBoolean(boolean value) implements JsonValue {
        public static final JsonBoolean TRUE = new JsonBoolean(true);
        public static final JsonBoolean FALSE = new JsonBoolean(false);

        public static JsonBoolean of(boolean value) {
            return value ? TRUE : FALSE;
        }

        @Override
        public String typeName() {
            return "boolean";
        }
    }

    final class JsonNull implements JsonValue {
        public static final JsonNull INSTANCE = new JsonNull();

        private JsonNull() {
        }

        @Override
        public String typeName() {
            return "null";
        }

        @Override
        public String toString() {
            return "null";
        }
    }
}
