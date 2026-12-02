package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pure Java 21 parser for Packwiz {@code .pw.toml} files (FR-9.3).
 */
public final class PwTomlParser {
    private PwTomlParser() {
    }

    public static PwTomlMeta parse(byte[] rawUtf8Bytes, String fileLabel) {
        Objects.requireNonNull(rawUtf8Bytes, "rawUtf8Bytes");
        String label = (fileLabel == null || fileLabel.isBlank()) ? ".pw.toml" : fileLabel;
        return parse(TomlSupport.decodeStrictUtf8(rawUtf8Bytes, label), label);
    }

    public static PwTomlMeta parse(String tomlText, String fileLabel) {
        Objects.requireNonNull(tomlText, "tomlText");
        String label = (fileLabel == null || fileLabel.isBlank()) ? ".pw.toml" : fileLabel;

        Map<String, String> root = new LinkedHashMap<>();
        Map<String, String> download = new LinkedHashMap<>();
        Map<String, Object> option = new LinkedHashMap<>();
        Long downloadSize = null;
        String currentSection = "";

        String[] lines = tomlText.split("\\r?\\n", -1);
        for (int idx = 0; idx < lines.length; idx++) {
            int lineNo = idx + 1;
            String trimmed = TomlSupport.stripTrailingCommentOutsideQuotes(lines[idx]).trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (trimmed.startsWith("[")) {
                if (trimmed.startsWith("[[")) {
                    currentSection = "__ignored__";
                    continue;
                }
                if (!trimmed.endsWith("]")) {
                    throw new PackwizParseException(label + ": malformed table header at line " + lineNo);
                }
                currentSection = trimmed.substring(1, trimmed.length() - 1).trim();
                continue;
            }

            if (!"".equals(currentSection) && !"download".equals(currentSection) && !"option".equals(currentSection)) {
                // Ignore [update.*] and other auxiliary metadata tables
                continue;
            }

            int eq = TomlSupport.findKeyValueSeparator(trimmed);
            if (eq <= 0) {
                throw new PackwizParseException(label + ": malformed key-value pair at line " + lineNo);
            }
            String key = TomlSupport.parseKey(trimmed.substring(0, eq).trim(), lineNo, label);
            String rawVal = trimmed.substring(eq + 1).trim();

            switch (currentSection) {
                case "" -> {
                    if ("name".equals(key) || "filename".equals(key) || "side".equals(key)) {
                        putUnique(root, key, TomlSupport.parseStringValue(rawVal, lineNo, label), label, lineNo);
                    }
                }
                case "download" -> {
                    if ("url".equals(key) || "hash-format".equals(key) || "hash".equals(key) || "mode".equals(key)) {
                        putUnique(download, key, TomlSupport.parseStringValue(rawVal, lineNo, label), label, lineNo);
                    } else if ("size".equals(key)) {
                        if (downloadSize != null) {
                            throw new PackwizParseException(label + ": duplicate key 'size' at line " + lineNo);
                        }
                        downloadSize = parseNonNegativeLong(rawVal, lineNo, label);
                    }
                }
                case "option" -> {
                    if ("optional".equals(key) || "default".equals(key)) {
                        option.put(key, TomlSupport.parseBooleanValue(rawVal, lineNo, label));
                    }
                }
                default -> {
                }
            }
        }

        String filename = requireNonBlank(root, "filename", label);
        ModSide side = ModSide.parse(root.get("side"));
        String hashFormatRaw = requireNonBlank(download, "hash-format", label + " [download]");
        String hash = requireNonBlank(download, "hash", label + " [download]");
        HashAlgorithm algo;
        try {
            algo = HashAlgorithm.fromPackwizName(hashFormatRaw);
        } catch (IllegalArgumentException e) {
            throw new PackwizParseException(label + ": " + e.getMessage(), e);
        }
        if (!HashUtil.isValidHex(algo, hash)) {
            throw new PackwizParseException(label + ": invalid " + algo.packwizName() + " hash");
        }

        String url = download.get("url");
        String mode = download.get("mode");
        if (side.appliesToClient() && (url == null || url.isBlank())) {
            throw new PackwizParseException(label + ": missing required [download].url for client mod");
        }

        boolean optional = Boolean.TRUE.equals(option.get("optional"));
        boolean optionDefault = option.containsKey("default") ? Boolean.TRUE.equals(option.get("default")) : true;

        return new PwTomlMeta(
                root.get("name"),
                filename,
                side,
                url,
                algo,
                hash,
                mode,
                optional,
                optionDefault,
                downloadSize != null ? downloadSize : -1L
        );
    }

    private static long parseNonNegativeLong(String rawVal, int lineNo, String label) {
        try {
            long val = Long.parseLong(rawVal.replace("_", ""));
            if (val < 0L) {
                throw new PackwizParseException(label + ": [download].size must be non-negative at line " + lineNo);
            }
            return val;
        } catch (NumberFormatException e) {
            throw new PackwizParseException(label + ": invalid integer [download].size at line " + lineNo, e);
        }
    }

    private static void putUnique(Map<String, String> map, String key, String val, String label, int lineNo) {
        if (map.put(key, val) != null) {
            throw new PackwizParseException(label + ": duplicate key '" + key + "' at line " + lineNo);
        }
    }

    private static String requireNonBlank(Map<String, String> map, String key, String context) {
        String val = map.get(key);
        if (val == null || val.isBlank()) {
            throw new PackwizParseException(context + ": missing required field '" + key + "'");
        }
        return val;
    }
}
