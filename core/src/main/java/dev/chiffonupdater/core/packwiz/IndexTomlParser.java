package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Pure Java 21 parser for Packwiz {@code index.toml} (FR-9.3).
 */
public final class IndexTomlParser {
    private static final String FILE_LABEL = "index.toml";

    private IndexTomlParser() {
    }

    public static IndexToml parse(byte[] rawUtf8Bytes, PathSafetyPolicy pathPolicy) {
        Objects.requireNonNull(rawUtf8Bytes, "rawUtf8Bytes");
        return parse(TomlSupport.decodeStrictUtf8(rawUtf8Bytes, FILE_LABEL), pathPolicy);
    }

    public static IndexToml parse(String tomlText, PathSafetyPolicy pathPolicy) {
        Objects.requireNonNull(tomlText, "tomlText");
        Objects.requireNonNull(pathPolicy, "pathPolicy");

        String defaultHashFormatRaw = "sha256";
        boolean sawTopHashFormat = false;
        boolean inFilesEntry = false;
        boolean inUnknownTable = false;

        List<Map<String, Object>> rawEntries = new ArrayList<>();
        Map<String, Object> currentEntry = null;

        String[] lines = tomlText.split("\\r?\\n", -1);
        for (int idx = 0; idx < lines.length; idx++) {
            int lineNo = idx + 1;
            String trimmed = TomlSupport.stripTrailingCommentOutsideQuotes(lines[idx]).trim();
            if (trimmed.isEmpty()) {
                continue;
            }

            if (trimmed.startsWith("[[")) {
                if (!trimmed.endsWith("]]")) {
                    throw new PackwizParseException(FILE_LABEL + ": malformed array-of-tables header at line " + lineNo);
                }
                String name = trimmed.substring(2, trimmed.length() - 2).trim();
                if ("files".equals(name)) {
                    currentEntry = new LinkedHashMap<>();
                    rawEntries.add(currentEntry);
                    inFilesEntry = true;
                    inUnknownTable = false;
                } else {
                    currentEntry = null;
                    inFilesEntry = false;
                    inUnknownTable = true;
                }
                continue;
            }

            if (trimmed.startsWith("[")) {
                if (!trimmed.endsWith("]")) {
                    throw new PackwizParseException(FILE_LABEL + ": malformed table header at line " + lineNo);
                }
                currentEntry = null;
                inFilesEntry = false;
                inUnknownTable = true;
                continue;
            }

            if (inUnknownTable) {
                continue;
            }

            int eq = TomlSupport.findKeyValueSeparator(trimmed);
            if (eq <= 0) {
                throw new PackwizParseException(FILE_LABEL + ": malformed key-value pair at line " + lineNo);
            }
            String key = TomlSupport.parseKey(trimmed.substring(0, eq).trim(), lineNo, FILE_LABEL);
            String rawVal = trimmed.substring(eq + 1).trim();

            if (!inFilesEntry) {
                if ("hash-format".equals(key)) {
                    if (sawTopHashFormat) {
                        throw new PackwizParseException(FILE_LABEL + ": duplicate top-level 'hash-format' at line " + lineNo);
                    }
                    defaultHashFormatRaw = TomlSupport.parseStringValue(rawVal, lineNo, FILE_LABEL);
                    sawTopHashFormat = true;
                }
                continue;
            }

            Object parsedVal = switch (key) {
                case "metafile", "preserve", "extract" -> TomlSupport.parseBooleanValue(rawVal, lineNo, FILE_LABEL);
                case "file", "hash", "hash-format", "alias", "extract-dir", "group", "optional-item-id" ->
                        TomlSupport.parseStringValue(rawVal, lineNo, FILE_LABEL);
                case "size" -> parseNonNegativeLong(rawVal, lineNo);
                default -> rawVal;
            };
            if (currentEntry.put(key, parsedVal) != null) {
                throw new PackwizParseException(FILE_LABEL + ": duplicate key '" + key + "' in [[files]] at line " + lineNo);
            }
        }

        HashAlgorithm defaultAlgorithm;
        try {
            defaultAlgorithm = HashAlgorithm.fromPackwizName(defaultHashFormatRaw);
        } catch (IllegalArgumentException e) {
            throw new PackwizParseException(FILE_LABEL + ": " + e.getMessage(), e);
        }

        List<IndexFileEntry> entries = new ArrayList<>(rawEntries.size());
        for (int i = 0; i < rawEntries.size(); i++) {
            Map<String, Object> raw = rawEntries.get(i);
            String rawFile = requireString(raw, "file", i);
            String rawHash = requireString(raw, "hash", i);
            String entryFormatRaw = (String) raw.get("hash-format");

            HashAlgorithm entryAlgo = defaultAlgorithm;
            if (entryFormatRaw != null) {
                try {
                    entryAlgo = HashAlgorithm.fromPackwizName(entryFormatRaw);
                } catch (IllegalArgumentException e) {
                    throw new PackwizParseException(FILE_LABEL + " files[" + i + "]: " + e.getMessage(), e);
                }
            }

            if (!HashUtil.isValidHex(entryAlgo, rawHash)) {
                throw new PackwizParseException(FILE_LABEL + " files[" + i + "]: invalid "
                        + entryAlgo.packwizName() + " hash for '" + rawFile + "'");
            }

            String alias = (String) raw.get("alias");
            if (alias != null) {
                try {
                    alias = pathPolicy.validateManifestRelativePath(alias);
                } catch (SecurityPolicyException e) {
                    throw new PackwizParseException(FILE_LABEL + " files[" + i + "]: unsafe alias '" + alias + "': " + e.getMessage(), e);
                }
            }

            String normalizedFile;
            try {
                normalizedFile = alias != null
                        ? pathPolicy.validateManifestSourcePathWithTargetAlias(rawFile, alias)
                        : pathPolicy.validateManifestRelativePath(rawFile);
            } catch (SecurityPolicyException e) {
                throw new PackwizParseException(FILE_LABEL + " files[" + i + "]: unsafe path '" + rawFile + "': " + e.getMessage(), e);
            }

            boolean metafile = Boolean.TRUE.equals(raw.get("metafile"));
            boolean preserve = Boolean.TRUE.equals(raw.get("preserve"));
            boolean extract = Boolean.TRUE.equals(raw.get("extract"));
            String extractDir = (String) raw.get("extract-dir");
            if (extractDir != null && !extractDir.isBlank()) {
                try {
                    extractDir = pathPolicy.validateManifestRelativePath(extractDir);
                } catch (SecurityPolicyException e) {
                    throw new PackwizParseException(FILE_LABEL + " files[" + i + "]: unsafe extract-dir '" + extractDir + "': " + e.getMessage(), e);
                }
            } else {
                extractDir = null;
            }

            long sizeBytes = raw.get("size") instanceof Long l ? l : -1L;
            String group = (String) raw.get("group");
            if (group != null) {
                if (group.isBlank()) {
                    throw new PackwizParseException(FILE_LABEL + " files[" + i + "]: 'group' must not be blank");
                }
                group = group.trim();
            }
            String optionalItemId = (String) raw.get("optional-item-id");
            if (optionalItemId != null) {
                if (optionalItemId.isBlank()) {
                    throw new PackwizParseException(FILE_LABEL + " files[" + i + "]: 'optional-item-id' must not be blank");
                }
                optionalItemId = optionalItemId.trim();
            }
            entries.add(new IndexFileEntry(
                    normalizedFile,
                    entryAlgo,
                    rawHash,
                    metafile,
                    preserve,
                    alias,
                    extract,
                    extractDir,
                    sizeBytes,
                    group,
                    optionalItemId
            ));
        }

        return new IndexToml(defaultAlgorithm, entries);
    }

    private static Long parseNonNegativeLong(String rawVal, int lineNo) {
        try {
            long val = Long.parseLong(rawVal.replace("_", ""));
            if (val < 0) {
                throw new PackwizParseException(FILE_LABEL + ": 'size' must be non-negative at line " + lineNo);
            }
            return val;
        } catch (NumberFormatException e) {
            throw new PackwizParseException(FILE_LABEL + ": invalid integer 'size' at line " + lineNo, e);
        }
    }

    private static String requireString(Map<String, Object> map, String key, int entryIdx) {
        Object val = map.get(key);
        if (!(val instanceof String s) || s.isBlank()) {
            throw new PackwizParseException(FILE_LABEL + " files[" + entryIdx + "]: missing required field '" + key + "'");
        }
        return s;
    }
}
