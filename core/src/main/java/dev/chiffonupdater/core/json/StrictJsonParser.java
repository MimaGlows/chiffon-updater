package dev.chiffonupdater.core.json;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Strict RFC 8259 JSON parser in pure Java 21.
 * Rejects duplicate keys, trailing tokens, comments, trailing commas, unescaped control chars,
 * and nesting deeper than {@value #MAX_DEPTH}.
 */
public final class StrictJsonParser {
    public static final int MAX_DEPTH = 64;

    private final String input;
    private final int length;
    private int pos;
    private int line = 1;
    private int column = 1;

    private StrictJsonParser(String input) {
        this.input = Objects.requireNonNull(input, "input");
        this.length = input.length();
    }

    public static JsonValue parse(byte[] utf8Bytes) {
        Objects.requireNonNull(utf8Bytes, "utf8Bytes");
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            CharBuffer decoded = decoder.decode(ByteBuffer.wrap(utf8Bytes));
            return parse(decoded.toString());
        } catch (CharacterCodingException e) {
            throw new JsonParseException("Input is not valid UTF-8", e);
        }
    }

    public static JsonValue parse(String text) {
        StrictJsonParser parser = new StrictJsonParser(text);
        parser.skipWhitespace();
        if (parser.isAtEnd()) {
            throw parser.error("Empty JSON input");
        }
        JsonValue value = parser.parseValue(0);
        parser.skipWhitespace();
        if (!parser.isAtEnd()) {
            throw parser.error("Unexpected trailing character '" + parser.peek() + "'");
        }
        return value;
    }

    public static JsonValue.JsonObject parseObject(byte[] utf8Bytes) {
        JsonValue value = parse(utf8Bytes);
        if (value instanceof JsonValue.JsonObject obj) {
            return obj;
        }
        throw new JsonParseException("Expected root JSON object but got " + value.typeName(), 1, 1, 0);
    }

    public static JsonValue.JsonObject parseObject(String text) {
        JsonValue value = parse(text);
        if (value instanceof JsonValue.JsonObject obj) {
            return obj;
        }
        throw new JsonParseException("Expected root JSON object but got " + value.typeName(), 1, 1, 0);
    }

    private JsonValue parseValue(int depth) {
        if (depth > MAX_DEPTH) {
            throw error("Maximum JSON nesting depth (" + MAX_DEPTH + ") exceeded");
        }
        skipWhitespace();
        if (isAtEnd()) {
            throw error("Unexpected end of JSON input");
        }
        char ch = peek();
        return switch (ch) {
            case '{' -> parseObject(depth + 1);
            case '[' -> parseArray(depth + 1);
            case '"' -> new JsonValue.JsonString(parseString());
            case 't' -> parseLiteral("true", JsonValue.JsonBoolean.TRUE);
            case 'f' -> parseLiteral("false", JsonValue.JsonBoolean.FALSE);
            case 'n' -> parseLiteral("null", JsonValue.JsonNull.INSTANCE);
            default -> {
                if (ch == '-' || (ch >= '0' && ch <= '9')) {
                    yield parseNumber();
                }
                throw error("Unexpected character '" + ch + "'");
            }
        };
    }

    private JsonValue.JsonObject parseObject(int depth) {
        expect('{');
        skipWhitespace();
        Map<String, JsonValue> members = new LinkedHashMap<>();
        if (match('}')) {
            return new JsonValue.JsonObject(members);
        }
        while (true) {
            skipWhitespace();
            if (isAtEnd() || peek() != '"') {
                throw error("Expected string key in JSON object");
            }
            int keyLine = line;
            int keyCol = column;
            int keyOffset = pos;
            String key = parseString();
            if (members.containsKey(key)) {
                throw new JsonParseException("Duplicate key '" + key + "' in JSON object", keyLine, keyCol, keyOffset);
            }
            skipWhitespace();
            expect(':');
            JsonValue val = parseValue(depth);
            members.put(key, val);
            skipWhitespace();
            if (match('}')) {
                return new JsonValue.JsonObject(members);
            }
            expect(',');
        }
    }

    private JsonValue.JsonArray parseArray(int depth) {
        expect('[');
        skipWhitespace();
        List<JsonValue> elements = new ArrayList<>();
        if (match(']')) {
            return new JsonValue.JsonArray(elements);
        }
        while (true) {
            elements.add(parseValue(depth));
            skipWhitespace();
            if (match(']')) {
                return new JsonValue.JsonArray(elements);
            }
            expect(',');
        }
    }

    private String parseString() {
        expect('"');
        StringBuilder sb = new StringBuilder();
        while (!isAtEnd()) {
            char ch = advance();
            if (ch == '"') {
                return sb.toString();
            }
            if (ch < 0x20) {
                throw error("Unescaped control character U+" + String.format("%04X", (int) ch) + " in string");
            }
            if (ch == '\\') {
                if (isAtEnd()) {
                    throw error("Unterminated escape sequence in string");
                }
                char esc = advance();
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> sb.append(parseUnicodeEscape());
                    default -> throw error("Invalid escape sequence '\\" + esc + "'");
                }
            } else {
                sb.append(ch);
            }
        }
        throw error("Unterminated JSON string");
    }

    private char parseUnicodeEscape() {
        if (pos + 4 > length) {
            throw error("Incomplete \\uXXXX escape sequence");
        }
        int codePoint = 0;
        for (int i = 0; i < 4; i++) {
            char hex = advance();
            int digit = Character.digit(hex, 16);
            if (digit < 0) {
                throw error("Invalid hex digit '" + hex + "' in \\uXXXX escape");
            }
            codePoint = (codePoint << 4) | digit;
        }
        return (char) codePoint;
    }

    private JsonValue.JsonNumber parseNumber() {
        int start = pos;
        if (peek() == '-') {
            advance();
        }
        if (isAtEnd()) {
            throw error("Invalid number");
        }
        if (peek() == '0') {
            advance();
            if (!isAtEnd() && isDigit(peek())) {
                throw error("Leading zeros are not allowed in JSON numbers");
            }
        } else if (isDigit(peek())) {
            while (!isAtEnd() && isDigit(peek())) {
                advance();
            }
        } else {
            throw error("Expected digit in number");
        }

        if (!isAtEnd() && peek() == '.') {
            advance();
            if (isAtEnd() || !isDigit(peek())) {
                throw error("Expected digit after decimal point");
            }
            while (!isAtEnd() && isDigit(peek())) {
                advance();
            }
        }

        if (!isAtEnd() && (peek() == 'e' || peek() == 'E')) {
            advance();
            if (!isAtEnd() && (peek() == '+' || peek() == '-')) {
                advance();
            }
            if (isAtEnd() || !isDigit(peek())) {
                throw error("Expected digit in exponent");
            }
            while (!isAtEnd() && isDigit(peek())) {
                advance();
            }
        }

        return new JsonValue.JsonNumber(input.substring(start, pos));
    }

    private JsonValue parseLiteral(String literal, JsonValue result) {
        for (int i = 0; i < literal.length(); i++) {
            if (isAtEnd() || advance() != literal.charAt(i)) {
                throw error("Invalid literal, expected '" + literal + "'");
            }
        }
        return result;
    }

    private void skipWhitespace() {
        while (!isAtEnd()) {
            char ch = peek();
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
                advance();
            } else {
                break;
            }
        }
    }

    private void expect(char expected) {
        if (isAtEnd() || peek() != expected) {
            throw error("Expected '" + expected + "'");
        }
        advance();
    }

    private boolean match(char expected) {
        if (!isAtEnd() && peek() == expected) {
            advance();
            return true;
        }
        return false;
    }

    private boolean isAtEnd() {
        return pos >= length;
    }

    private char peek() {
        return input.charAt(pos);
    }

    private char advance() {
        char ch = input.charAt(pos++);
        if (ch == '\n') {
            line++;
            column = 1;
        } else {
            column++;
        }
        return ch;
    }

    private static boolean isDigit(char ch) {
        return ch >= '0' && ch <= '9';
    }

    private JsonParseException error(String message) {
        return new JsonParseException(message, line, column, pos);
    }
}
