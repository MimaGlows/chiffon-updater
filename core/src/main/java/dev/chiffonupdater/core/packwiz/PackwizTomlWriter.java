package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Pure Java 21 deterministic UTF-8 (LF) Packwiz TOML writer generating {@code pack.toml},
 * {@code index-<hash8>.toml}, and {@code .pw.toml} files 100% compatible with {@code :core} parsers.
 */
public final class PackwizTomlWriter {
    public record IndexEntryData(
            String file,
            String alias,
            String sha256,
            boolean metafile,
            boolean preserve,
            boolean extract,
            String extractDir,
            long sizeBytes,
            String group,
            String optionalItemId
    ) {
        public IndexEntryData(
                String file,
                String alias,
                String sha256,
                boolean metafile,
                boolean preserve,
                boolean extract,
                String extractDir,
                long sizeBytes,
                String group
        ) {
            this(file, alias, sha256, metafile, preserve, extract, extractDir, sizeBytes, group, null);
        }

        public IndexEntryData {
            Objects.requireNonNull(file, "file");
            Objects.requireNonNull(sha256, "sha256");
            if (group != null && group.isBlank()) {
                group = null;
            }
            if (optionalItemId != null && optionalItemId.isBlank()) {
                optionalItemId = null;
            }
        }
    }

    public record PwTomlWriteSpec(
            String name,
            String filename,
            ModSide side,
            String downloadUrl,
            HashAlgorithm hashFormat,
            String hash,
            long downloadSize,
            boolean optional,
            boolean optionDefault,
            String modrinthProjectId,
            String modrinthVersionId
    ) {
        public PwTomlWriteSpec {
            Objects.requireNonNull(filename, "filename");
            side = side != null ? side : ModSide.BOTH;
            Objects.requireNonNull(downloadUrl, "downloadUrl");
            Objects.requireNonNull(hashFormat, "hashFormat");
            hash = HashUtil.normalizeHex(hashFormat, hash);
            if (downloadSize < -1L) {
                downloadSize = -1L;
            }
        }
    }

    private PackwizTomlWriter() {
    }

    public static byte[] writePackToml(
            String packName,
            String packVersion,
            String packFormat,
            String indexFile,
            String indexSha256,
            Map<String, String> versions
    ) {
        StringBuilder sb = new StringBuilder(512);
        if (packName != null && !packName.isBlank()) {
            appendStringKeyValue(sb, "name", packName);
        }
        if (packVersion != null && !packVersion.isBlank()) {
            appendStringKeyValue(sb, "version", packVersion);
        }
        if (packFormat != null && !packFormat.isBlank()) {
            appendStringKeyValue(sb, "pack-format", packFormat);
        }
        if (!sb.isEmpty()) {
            sb.append('\n');
        }

        sb.append("[index]\n");
        appendStringKeyValue(sb, "file", indexFile);
        appendStringKeyValue(sb, "hash-format", "sha256");
        appendStringKeyValue(sb, "hash", indexSha256);

        if (versions != null && !versions.isEmpty()) {
            sb.append("\n[versions]\n");
            for (Map.Entry<String, String> entry : versions.entrySet()) {
                appendStringKeyValue(sb, entry.getKey(), entry.getValue());
            }
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] writeIndexToml(List<IndexEntryData> entries) {
        StringBuilder sb = new StringBuilder(Math.max(256, entries.size() * 160));
        appendStringKeyValue(sb, "hash-format", "sha256");

        for (IndexEntryData entry : entries) {
            sb.append("\n[[files]]\n");
            appendStringKeyValue(sb, "file", entry.file());
            if (entry.alias() != null && !entry.alias().isBlank() && !entry.alias().equals(entry.file())) {
                appendStringKeyValue(sb, "alias", entry.alias());
            }
            appendStringKeyValue(sb, "hash", entry.sha256());
            if (entry.metafile()) {
                sb.append("metafile = true\n");
            }
            if (entry.preserve()) {
                sb.append("preserve = true\n");
            }
            if (entry.extract()) {
                sb.append("extract = true\n");
            }
            if (entry.extractDir() != null && !entry.extractDir().isBlank()) {
                appendStringKeyValue(sb, "extract-dir", entry.extractDir());
            }
            if (entry.sizeBytes() >= 0L) {
                sb.append("size = ").append(entry.sizeBytes()).append('\n');
            }
            if (entry.group() != null && !entry.group().isBlank()) {
                appendStringKeyValue(sb, "group", entry.group());
            }
            if (entry.optionalItemId() != null && !entry.optionalItemId().isBlank()) {
                appendStringKeyValue(sb, "optional-item-id", entry.optionalItemId());
            }
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] writePwToml(PwTomlWriteSpec spec) {
        Objects.requireNonNull(spec, "spec");
        StringBuilder sb = new StringBuilder(384);
        String name = (spec.name() != null && !spec.name().isBlank()) ? spec.name() : spec.filename();
        appendStringKeyValue(sb, "name", name);
        appendStringKeyValue(sb, "filename", spec.filename());
        appendStringKeyValue(sb, "side", sideToTomlValue(spec.side()));

        sb.append("\n[download]\n");
        appendStringKeyValue(sb, "url", spec.downloadUrl());
        appendStringKeyValue(sb, "hash-format", spec.hashFormat().packwizName());
        appendStringKeyValue(sb, "hash", spec.hash());
        if (spec.downloadSize() >= 0L) {
            sb.append("size = ").append(spec.downloadSize()).append('\n');
        }

        if (spec.optional()) {
            sb.append("\n[option]\n");
            sb.append("optional = true\n");
            sb.append("default = ").append(spec.optionDefault() ? "true" : "false").append('\n');
        }

        if (spec.modrinthProjectId() != null && !spec.modrinthProjectId().isBlank()
                && spec.modrinthVersionId() != null && !spec.modrinthVersionId().isBlank()) {
            sb.append("\n[update]\n");
            sb.append("[update.modrinth]\n");
            appendStringKeyValue(sb, "mod-id", spec.modrinthProjectId());
            appendStringKeyValue(sb, "version", spec.modrinthVersionId());
        }

        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static String sideToTomlValue(ModSide side) {
        return switch (side) {
            case CLIENT -> "client";
            case SERVER -> "server";
            case BOTH -> "both";
        };
    }

    private static void appendStringKeyValue(StringBuilder sb, String key, String value) {
        appendKey(sb, key);
        sb.append(" = ");
        appendBasicString(sb, value);
        sb.append('\n');
    }

    private static void appendKey(StringBuilder sb, String key) {
        boolean bare = !key.isEmpty();
        for (int i = 0; i < key.length(); i++) {
            char ch = key.charAt(i);
            boolean ok = (ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '_' || ch == '-';
            if (!ok) {
                bare = false;
                break;
            }
        }
        if (bare) {
            sb.append(key);
        } else {
            appendBasicString(sb, key);
        }
    }

    private static void appendBasicString(StringBuilder sb, String value) {
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20 || ch == 0x7F) {
                        sb.append(String.format("\\u%04x", (int) ch));
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }
}
