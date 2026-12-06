package dev.chiffonupdater.core.modrinth;

import dev.chiffonupdater.core.packwiz.ModSide;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Pure Java 21 DTOs for Modrinth API v2 search, project lookup, version listing, and SHA-512 hash resolution.
 */
public final class ModrinthModels {
    private ModrinthModels() {
    }

    public record SearchRequest(
            String query,
            String projectType,
            String mcVersion,
            String loader,
            int limit,
            int offset
    ) {
        public SearchRequest {
            query = query != null ? query.trim() : "";
            projectType = (projectType == null || projectType.isBlank()) ? "mod" : projectType.trim().toLowerCase(Locale.ROOT);
            mcVersion = (mcVersion == null || mcVersion.isBlank()) ? null : mcVersion.trim();
            loader = (loader == null || loader.isBlank()) ? null : loader.trim().toLowerCase(Locale.ROOT);
            if (limit <= 0) {
                limit = 20;
            }
            if (limit > 100) {
                limit = 100;
            }
            if (offset < 0) {
                offset = 0;
            }
        }
    }

    public record SearchHit(
            String projectId,
            String slug,
            String title,
            String description,
            String projectType,
            String author,
            String iconUrl,
            long downloads,
            String clientSide,
            String serverSide,
            List<String> versions,
            List<String> categories
    ) {
        public SearchHit {
            Objects.requireNonNull(projectId, "projectId");
            versions = List.copyOf(Objects.requireNonNullElse(versions, List.of()));
            categories = List.copyOf(Objects.requireNonNullElse(categories, List.of()));
        }

        public ModSide toModSide() {
            return resolveModSide(clientSide, serverSide);
        }
    }

    public record SearchResult(
            List<SearchHit> hits,
            int offset,
            int limit,
            int totalHits
    ) {
        public SearchResult {
            hits = List.copyOf(Objects.requireNonNull(hits, "hits"));
        }
    }

    public record ProjectInfo(
            String id,
            String slug,
            String title,
            String description,
            String projectType,
            String clientSide,
            String serverSide,
            String iconUrl
    ) {
        public ProjectInfo {
            Objects.requireNonNull(id, "id");
        }

        public boolean isServerOnly() {
            return "unsupported".equalsIgnoreCase(clientSide);
        }

        public ModSide toModSide() {
            return resolveModSide(clientSide, serverSide);
        }
    }

    public record VersionDependency(
            String versionId,
            String projectId,
            String fileName,
            String dependencyType
    ) {
    }

    public record VersionFile(
            String filename,
            String url,
            long size,
            boolean primary,
            String sha512,
            String sha1
    ) {
        public VersionFile {
            Objects.requireNonNull(filename, "filename");
            Objects.requireNonNull(url, "url");
        }
    }

    public record VersionInfo(
            String id,
            String projectId,
            String name,
            String versionNumber,
            String versionType,
            String datePublished,
            List<String> gameVersions,
            List<String> loaders,
            List<VersionDependency> dependencies,
            List<VersionFile> files
    ) {
        public VersionInfo {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(projectId, "projectId");
            gameVersions = List.copyOf(Objects.requireNonNullElse(gameVersions, List.of()));
            loaders = List.copyOf(Objects.requireNonNullElse(loaders, List.of()));
            dependencies = List.copyOf(Objects.requireNonNullElse(dependencies, List.of()));
            files = List.copyOf(Objects.requireNonNullElse(files, List.of()));
        }

        public VersionFile primaryFile() {
            for (VersionFile f : files) {
                if (f.primary()) {
                    return f;
                }
            }
            return files.isEmpty() ? null : files.get(0);
        }
    }

    public record HashMatch(
            String sha512,
            VersionInfo version,
            VersionFile matchedFile,
            ProjectInfo project
    ) {
        public boolean isServerOnly() {
            return project != null && project.isServerOnly();
        }
    }

    public record BatchHashLookupResult(
            Map<String, HashMatch> matches,
            List<String> unmatchedHashes
    ) {
        public BatchHashLookupResult {
            matches = Map.copyOf(Objects.requireNonNull(matches, "matches"));
            unmatchedHashes = List.copyOf(Objects.requireNonNull(unmatchedHashes, "unmatchedHashes"));
        }
    }

    public static ModSide resolveModSide(String clientSide, String serverSide) {
        boolean clientUnsupported = "unsupported".equalsIgnoreCase(clientSide);
        boolean serverUnsupported = "unsupported".equalsIgnoreCase(serverSide);
        if (clientUnsupported && !serverUnsupported) {
            return ModSide.SERVER;
        }
        if (serverUnsupported && !clientUnsupported) {
            return ModSide.CLIENT;
        }
        return ModSide.BOTH;
    }
}
