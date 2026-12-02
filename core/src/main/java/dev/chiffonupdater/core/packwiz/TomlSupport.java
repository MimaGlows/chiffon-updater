package dev.chiffonupdater.core.packwiz;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * Shared strict UTF-8 and TOML primitive parsing utilities for Packwiz manifests.
 */
final class TomlSupport {
    private TomlSupport() {
    }

    static String decodeStrictUtf8(byte[] rawBytes, String fileLabel) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            CharBuffer decoded = decoder.decode(ByteBuffer.wrap(rawBytes));
            String text = decoded.toString();
            if (!text.isEmpty() && text.charAt(0) == '\uFEFF') {
                text = text.substring(1);
            }
            return text;
        } catch (CharacterCodingException e) {
            throw new PackwizParseException(fileLabel + " is not valid UTF-8", e);
        }
    }

    static String stripTrailingCommentOutsideQuotes(String line) {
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

    static int findKeyValueSeparator(String line) {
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

    static String parseKey(String rawKey, int lineNo, String fileLabel) {
        if (rawKey.isEmpty()) {
            throw new PackwizParseException(fileLabel + ": empty key at line " + lineNo);
        }
        if ((rawKey.startsWith("\"") && rawKey.endsWith("\"")) || (rawKey.startsWith("'") && rawKey.endsWith("'"))) {
            return parseStringValue(rawKey, lineNo, fileLabel);
        }
        for (int i = 0; i < rawKey.length(); i++) {
            char ch = rawKey.charAt(i);
            boolean ok = (ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '_' || ch == '-';
            if (!ok) {
                throw new PackwizParseException(fileLabel + ": illegal character '" + ch + "' in bare key at line " + lineNo);
            }
        }
        return rawKey;
    }

    static String parseStringValue(String rawVal, int lineNo, String fileLabel) {
        if (rawVal.length() >= 2 && rawVal.startsWith("\"") && rawVal.endsWith("\"")) {
            String inner = rawVal.substring(1, rawVal.length() - 1);
            StringBuilder sb = new StringBuilder(inner.length());
            for (int i = 0; i < inner.length(); i++) {
                char ch = inner.charAt(i);
                if (ch != '\\') {
                    sb.append(ch);
                    continue;
                }
                if (i + 1 >= inner.length()) {
                    throw new PackwizParseException(fileLabel + ": trailing backslash in string at line " + lineNo);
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
                            throw new PackwizParseException(fileLabel + ": incomplete \\u escape at line " + lineNo);
                        }
                        String hex = inner.substring(i + 1, i + 5);
                        sb.append((char) parseHexInt(hex, lineNo, fileLabel));
                        i += 4;
                    }
                    case 'U' -> {
                        if (i + 8 >= inner.length()) {
                            throw new PackwizParseException(fileLabel + ": incomplete \\U escape at line " + lineNo);
                        }
                        String hex = inner.substring(i + 1, i + 9);
                        int cp = parseHexInt(hex, lineNo, fileLabel);
                        if (!Character.isValidCodePoint(cp)) {
                            throw new PackwizParseException(fileLabel + ": invalid Unicode code point at line " + lineNo);
                        }
                        sb.appendCodePoint(cp);
                        i += 8;
                    }
                    default -> throw new PackwizParseException(
                            fileLabel + ": unsupported escape '\\" + esc + "' at line " + lineNo
                    );
                }
            }
            return sb.toString();
        }
        if (rawVal.length() >= 2 && rawVal.startsWith("'") && rawVal.endsWith("'")) {
            return rawVal.substring(1, rawVal.length() - 1);
        }
        throw new PackwizParseException(fileLabel + ": expected TOML string value at line " + lineNo + ": " + rawVal);
    }

    static boolean parseBooleanValue(String rawVal, int lineNo, String fileLabel) {
        if ("true".equals(rawVal)) {
            return true;
        }
        if ("false".equals(rawVal)) {
            return false;
        }
        throw new PackwizParseException(fileLabel + ": expected TOML boolean value at line " + lineNo + ": " + rawVal);
    }

    private static int parseHexInt(String hex, int lineNo, String fileLabel) {
        try {
            return Integer.parseInt(hex, 16);
        } catch (NumberFormatException e) {
            throw new PackwizParseException(fileLabel + ": invalid hex escape '" + hex + "' at line " + lineNo, e);
        }
    }
}
