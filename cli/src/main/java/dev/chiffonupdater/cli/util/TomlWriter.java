package dev.chiffonupdater.cli.util;

import dev.chiffonupdater.core.packwiz.PackwizTomlWriter;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * CLI compatibility facade delegating directly to {@link PackwizTomlWriter} in {@code :core}.
 */
public final class TomlWriter {
    public record IndexEntryData(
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
        public IndexEntryData(
                String file,
                String alias,
                String sha256,
                boolean metafile,
                boolean preserve,
                boolean extract,
                String extractDir,
                long sizeBytes
        ) {
            this(file, alias, sha256, metafile, preserve, extract, extractDir, sizeBytes, null);
        }

        public IndexEntryData(
                String file,
                String alias,
                String sha256,
                boolean metafile,
                boolean preserve,
                boolean extract,
                String extractDir
        ) {
            this(file, alias, sha256, metafile, preserve, extract, extractDir, -1L, null);
        }

        public IndexEntryData {
            Objects.requireNonNull(file, "file");
            Objects.requireNonNull(sha256, "sha256");
            if (group != null && group.isBlank()) {
                group = null;
            }
        }

        PackwizTomlWriter.IndexEntryData toCore() {
            return new PackwizTomlWriter.IndexEntryData(
                    file, alias, sha256, metafile, preserve, extract, extractDir, sizeBytes, group
            );
        }
    }

    private TomlWriter() {
    }

    public static byte[] writePackToml(
            String packName,
            String packVersion,
            String packFormat,
            String indexFile,
            String indexSha256,
            Map<String, String> versions
    ) {
        return PackwizTomlWriter.writePackToml(packName, packVersion, packFormat, indexFile, indexSha256, versions);
    }

    public static byte[] writeIndexToml(List<IndexEntryData> entries) {
        List<PackwizTomlWriter.IndexEntryData> coreEntries = entries.stream()
                .map(IndexEntryData::toCore)
                .toList();
        return PackwizTomlWriter.writeIndexToml(coreEntries);
    }
}
