package dev.chiffonupdater.core.manifest;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pure Java 21 minimal TOML parser tailored for Packwiz {@code pack.toml}.
 * Extracts top-level metadata, {@code [index]} ({@code file}, {@code hash-format}, {@code hash}),
 * and optional {@code [versions]} entries.
 */
public final class PackTomlParser {
    private PackTomlParser() {
    }

    public static PackTomlIndexInfo parse(byte[] rawUtf8Bytes) {
        Objects.requireNonNull(rawUtf8Bytes, "rawUtf8Bytes");
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        String text;
        try {
            CharBuffer decoded = decoder.decode(ByteBuffer.wrap(rawUtf8Bytes));
            text = decoded.toString();
        } catch (CharacterCodingException e) {
            throw packError("pack.toml is not valid UTF-8", e);
        }
        return parse(text);
    }

    public static PackTomlIndexInfo parse(String tomlText) {
        Objects.requireNonNull(tomlText, "tomlText");
        Map<String, String> root = new LinkedHashMap<>();
        Map<String, String> index = new LinkedHashMap<>();
        Map<String, String> versions = new LinkedHashMap<>();
        String currentSection = "";
        boolean sawIndexSection = false;

        String[] lines = tomlText.split("\\r?\\n", -1);
        for (int lineIdx = 0; lineIdx < lines.length; lineIdx++) {
            int lineNo = lineIdx + 1;
            String trimmed = stripTrailingCommentOutsideQuotes(lines[lineIdx]).trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (trimmed.startsWith("[")) {
                if (trimmed.startsWith("[[") || !trimmed.endsWith("]")) {
                    throw packError("Malformed TOML table header at line " + lineNo + ": " + trimmed);
                }
                currentSection = trimmed.substring(1, trimmed.length() - 1).trim();
                if (currentSection.isEmpty()) {
                    throw packError("Empty TOML table header at line " + lineNo);
                }
                if ("index".equals(currentSection)) {
                    sawIndexSection = true;
                }
                continue;
            }

            int eq = findKeyValueSeparator(trimmed);
            if (eq <= 0) {
                throw packError("Malformed TOML key-value pair at line " + lineNo);
            }
            String rawKey = trimmed.substring(0, eq).trim();
            String rawVal = trimmed.substring(eq + 1).trim();
            String key = parseKey(rawKey, lineNo);
            String value = parseStringValue(rawVal, lineNo);

            Map<String, String> target = switch (currentSection) {
                case "" -> root;
                case "index" -> index;
                case "versions" -> versions;
                default -> null;
            };
            if (target != null) {
                if (target.put(key, value) != null) {
                    throw packError("Duplicate key '" + key + "' in section [" + currentSection + "] at line " + lineNo);
                }
            }
        }

        if (!sawIndexSection) {
            throw packError("pack.toml is missing required [index] section");
        }
        String file = requireNonBlank(index, "file", "index.file");
        String hashFormat = requireNonBlank(index, "hash-format", "index.hash-format");
        String hash = requireNonBlank(index, "hash", "index.hash");

        return new PackTomlIndexInfo(
                file,
                hashFormat,
                hash,
                root.get("name"),
                root.get("version"),
                root.get("pack-format"),
                versions
        );
    }

    private static String requireNonBlank(Map<String, String> map, String key, String fieldPath) {
        String value = map.get(key);
        if (value == null || value.isBlank()) {
            throw packError("pack.toml is missing required field '" + fieldPath + "'");
        }
        return value;
    }

    private static String stripTrailingCommentOutsideQuotes(String line) {
        boolean inBasic = false;
        boolean inLiteral = false;
        boolean escaped = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (inBasic) {
                if (escaped) {
                    escaped = false;
                } else if (ch == '\\') {
                    escaped = true;
                } else if (ch == '"') {
                    inBasic = false;
                }
            } else if (inLiteral) {
                if (ch == '\'') {
                    inLiteral = false;
                }
            } else {
                if (ch == '"') {
                    inBasic = true;
                } else if (ch == '\'') {
                    inLiteral = true;
                } else if (ch == '#') {
                    return line.substring(0, i);
                }
            }
        }
        return line;
    }

    private static int findKeyValueSeparator(String line) {
        boolean inBasic = false;
        boolean inLiteral = false;
        boolean escaped = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (inBasic) {
                if (escaped) {
                    escaped = false;
                } else if (ch == '\\') {
                    escaped = true;
                } else if (ch == '"') {
                    inBasic = false;
                }
            } else if (inLiteral) {
                if (ch == '\'') {
                    inLiteral = false;
                }
            } else {
                if (ch == '"') {
                    inBasic = true;
                } else if (ch == '\'') {
                    inLiteral = true;
                } else if (ch == '=') {
                    return i;
                }
            }
        }
        return -1;
    }

    private static String parseKey(String rawKey, int lineNo) {
        if (rawKey.isEmpty()) {
            throw packError("Empty key at line " + lineNo);
        }
        if ((rawKey.startsWith("\"") && rawKey.endsWith("\"")) || (rawKey.startsWith("'") && rawKey.endsWith("'"))) {
            return parseStringValue(rawKey, lineNo);
        }
        for (int i = 0; i < rawKey.length(); i++) {
            char ch = rawKey.charAt(i);
            boolean ok = (ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '_' || ch == '-';
            if (!ok) {
                throw packError("Illegal character '" + ch + "' in TOML bare key at line " + lineNo);
            }
        }
        return rawKey;
    }

    private static String parseStringValue(String rawVal, int lineNo) {
        if (rawVal.length() >= 2 && rawVal.startsWith("\"") && rawVal.endsWith("\"")) {
            String inner = rawVal.substring(1, rawVal.length() - 1);
            StringBuilder sb = new StringBuilder(inner.length());
            for (int i = 0; i < inner.length(); i++) {
                char ch = inner.charAt(i);
                if (ch == '\\') {
                    if (i + 1 >= inner.length()) {
                        throw packError("Unterminated escape in TOML string at line " + lineNo);
                    }
                    char esc = inner.charAt(++i);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (i + 4 >= inner.length()) {
                                throw packError("Incomplete \\uXXXX escape at line " + lineNo);
                            }
                            String hex = inner.substring(i + 1, i + 5);
                            try {
                                sb.append((char) Integer.parseInt(hex, 16));
                            } catch (NumberFormatException e) {
                                throw packError("Invalid \\uXXXX escape at line " + lineNo, e);
                            }
                            i += 4;
                        }
                        default -> throw packError("Unsupported TOML escape '\\" + esc + "' at line " + lineNo);
                    }
                } else {
                    sb.append(ch);
                }
            }
            return sb.toString();
        }
        if (rawVal.length() >= 2 && rawVal.startsWith("'") && rawVal.endsWith("'")) {
            return rawVal.substring(1, rawVal.length() - 1);
        }
        throw packError("Expected quoted TOML string value at line " + lineNo + ", got: " + rawVal);
    }

    private static SignatureChainException packError(String message) {
        return new SignatureChainException(
                SignatureChainException.ChainStage.PACK_TOML,
                SignatureChainException.ErrorCode.INVALID_PACK_TOML,
                message
        );
    }

    private static SignatureChainException packError(String message, Throwable cause) {
        return new SignatureChainException(
                SignatureChainException.ChainStage.PACK_TOML,
                SignatureChainException.ErrorCode.INVALID_PACK_TOML,
                message,
                cause
        );
    }
}
