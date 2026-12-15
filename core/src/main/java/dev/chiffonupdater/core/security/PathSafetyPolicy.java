package dev.chiffonupdater.core.security;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.mcef.McefPlatformSpec;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.text.Normalizer;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Cross-platform path &amp; executable security policy (FR-3.8~3.10, FR-7.1, FR-7.3, FR-7.4, A23).
 *
 * <p>Uses {@link Path} + UTF-8 NFC normalization, rejects traversal ({@code ..}), absolute/drive/UNC paths,
 * symlinks, Windows reserved device names, illegal characters, excessive lengths, disallowed directories,
 * and non-whitelisted executable extensions.
 */
public final class PathSafetyPolicy {
    public static final int DEFAULT_MAX_RELATIVE_LENGTH = 160;
    public static final int WINDOWS_MAX_TOTAL_LENGTH = 248;
    public static final int POSIX_MAX_TOTAL_LENGTH = 1024;
    public static final int DEFAULT_MAX_TOTAL_LENGTH = WINDOWS_MAX_TOTAL_LENGTH;

    public static int defaultMaxTotalLength(boolean isWindows) {
        return isWindows ? WINDOWS_MAX_TOTAL_LENGTH : POSIX_MAX_TOTAL_LENGTH;
    }

    public static int defaultMaxTotalLengthForCurrentOs() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return defaultMaxTotalLength(os.contains("win"));
    }

    public static final Set<String> DEFAULT_ALLOWED_DIRECTORIES = Set.of(
            "mods",
            "config",
            "defaultconfigs",
            "resourcepacks",
            "shaderpacks",
            "kubejs",
            "scripts",
            "datapacks",
            "tacz",
            "openloader",
            "global_packs",
            "fancymenu_data",
            "patchouli_books",
            "schematics",
            "assets"
    );

    private static final Set<String> WINDOWS_RESERVED_NAMES = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );

    private static final Set<String> DENIED_EXECUTABLE_EXTENSIONS = Set.of(
            ".exe", ".bat", ".cmd", ".com", ".msi", ".msp", ".scr", ".pif",
            ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".cpl",
            ".dll", ".sys", ".drv", ".ocx", ".reg", ".inf", ".lnk",
            ".sh", ".bash", ".zsh", ".csh", ".ksh", ".command",
            ".app", ".dmg", ".pkg", ".dylib", ".so", ".elf", ".run", ".bin",
            ".py", ".pyc", ".rb", ".pl", ".php"
    );

    private static final String ILLEGAL_WINDOWS_CHARS = "<>:\"|?*";

    /**
     * Client-protected relative paths (lowercase NFC POSIX form) that MUST NEVER be added, overwritten,
     * extracted, or deleted by any remote manifest or transaction commit (P0-5).
     *
     * <p>Note: {@code config/chiffon-updater.json} is intentionally NOT in this set so modpack updates
     * signed by Key A can update bundled updater configuration normally, while player-local
     * {@code config/chiffon-updater-user.json} and core player/state files remain strictly protected.
     */
    public static final Set<String> PROTECTED_CLIENT_PATHS = Set.of(
            "config/chiffon-updater-user.json",
            "config/chiffon-updater-server.json",
            "options.txt",
            "servers.dat",
            "servers.dat_old",
            ".chiffon-state.json",
            ".chiffon-state.json.bak",
            ".chiffon-journal.json",
            ".chiffon-options.json",
            ".chiffon-mcef-guard.json"
    );

    private final Set<String> allowedTopLevelDirectories;
    private final int maxRelativeLength;
    private final int maxTotalLength;
    private final Predicate<Path> symlinkDetector;

    public PathSafetyPolicy() {
        this(DEFAULT_ALLOWED_DIRECTORIES, DEFAULT_MAX_RELATIVE_LENGTH, defaultMaxTotalLengthForCurrentOs(), Files::isSymbolicLink);
    }

    public int maxRelativeLength() {
        return maxRelativeLength;
    }

    public int maxTotalLength() {
        return maxTotalLength;
    }

    public PathSafetyPolicy(Set<String> allowedTopLevelDirectories, int maxRelativeLength, int maxTotalLength) {
        this(allowedTopLevelDirectories, maxRelativeLength, maxTotalLength, Files::isSymbolicLink);
    }

    PathSafetyPolicy(
            Set<String> allowedTopLevelDirectories,
            int maxRelativeLength,
            int maxTotalLength,
            Predicate<Path> symlinkDetector
    ) {
        Objects.requireNonNull(allowedTopLevelDirectories, "allowedTopLevelDirectories");
        Objects.requireNonNull(symlinkDetector, "symlinkDetector");
        if (maxRelativeLength <= 0 || maxTotalLength <= 0) {
            throw new IllegalArgumentException("Path length limits must be positive");
        }
        Set<String> lower = new LinkedHashSet<>();
        for (String dir : allowedTopLevelDirectories) {
            lower.add(Normalizer.normalize(dir, Normalizer.Form.NFC).toLowerCase(Locale.ROOT));
        }
        this.allowedTopLevelDirectories = Collections.unmodifiableSet(lower);
        this.maxRelativeLength = maxRelativeLength;
        this.maxTotalLength = maxTotalLength;
        this.symlinkDetector = symlinkDetector;
    }

    public Set<String> allowedTopLevelDirectories() {
        return allowedTopLevelDirectories;
    }

    /**
     * Validates and NFC-normalizes a manifest-relative path (such as {@code index.toml} or a pack file path)
     * without requiring a specific top-level directory or executable allowance.
     */
    public String validateManifestRelativePath(String rawPath) {
        return normalizeAndValidateSegments(rawPath, false, false);
    }

    /**
     * Validates a manifest source {@code file} path when paired with an already-validated local target
     * {@code alias}. All path-traversal, illegal-character, reserved-name, length, and denied executable
     * checks still run on {@code rawFile}, while the {@code .js}-inside-{@code kubejs/} placement rule
     * is evaluated against the final local target {@code validatedAlias} when {@code rawFile} is a
     * content-addressed {@code files/...} staging path targeting {@code kubejs/}.
     */
    public String validateManifestSourcePathWithTargetAlias(String rawFile, String validatedAlias) {
        boolean allowContentAddressedKubeJs = validatedAlias != null
                && validatedAlias.toLowerCase(Locale.ROOT).startsWith("kubejs/")
                && rawFile != null
                && rawFile.replace('\\', '/').toLowerCase(Locale.ROOT).startsWith("files/");
        return normalizeAndValidateSegments(rawFile, false, allowContentAddressedKubeJs);
    }

    /**
     * Returns {@code true} if {@code rawPath} (after NFC normalization and case-folding) refers to a
     * client-protected player/updater file that manifests are forbidden from adding, overwriting, or deleting.
     */
    public boolean isProtectedPath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return false;
        }
        String normalized = Normalizer.normalize(rawPath.replace('\\', '/'), Normalizer.Form.NFC)
                .toLowerCase(Locale.ROOT);
        return PROTECTED_CLIENT_PATHS.contains(normalized);
    }

    /**
     * Throws {@link SecurityPolicyException} ({@link SecurityErrorCode#PROTECTED_PATH}) if {@code rawPath}
     * matches any protected client-local path (case-insensitive NFC matching).
     */
    public void enforceNotProtectedPath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return;
        }
        String normalized = Normalizer.normalize(rawPath.replace('\\', '/'), Normalizer.Form.NFC)
                .toLowerCase(Locale.ROOT);
        if (PROTECTED_CLIENT_PATHS.contains(normalized)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PROTECTED_PATH,
                    rawPath,
                    "Protected client-local path cannot be added, modified, or deleted by a manifest: " + rawPath
            );
        }
    }

    /**
     * Resolves a managed modpack file path inside {@code instanceRoot}, enforcing all path,
     * protected-file, directory whitelist, symlink, length, and executable extension policies (A23, P0-5).
     */
    public Path resolveManagedFile(Path instanceRoot, String rawPath) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        String normalizedRelative = normalizeAndValidateSegments(rawPath, false);
        enforceNotProtectedPath(normalizedRelative);
        enforceAllowedDirectory(normalizedRelative);
        enforceNoExecutableExtension(normalizedRelative);
        return resolveAndVerifyInsideRoot(instanceRoot, normalizedRelative);
    }

    /**
     * Validates and resolves a managed top-level or nested directory (such as {@code extract-dir = "tacz"}
     * or {@code "config/custom"}) inside {@code instanceRoot}, enforcing the allowed top-level directory
     * whitelist, symlink containment, and length limits.
     */
    public Path resolveManagedDirectory(Path instanceRoot, String rawDirPath) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        String normalizedRelative = normalizeAndValidateSegments(rawDirPath, false);
        enforceNotProtectedPath(normalizedRelative);
        enforceAllowedDirectoryTarget(normalizedRelative);
        return resolveAndVerifyInsideRoot(instanceRoot, normalizedRelative);
    }

    /**
     * Validates that a directory path (e.g. {@code "tacz"} or {@code "config/sub"}) targets an allowed
     * top-level managed directory without touching the filesystem.
     */
    public String validateAllowedDirectoryPath(String rawDirPath) {
        String normalizedRelative = normalizeAndValidateSegments(rawDirPath, false);
        enforceNotProtectedPath(normalizedRelative);
        enforceAllowedDirectoryTarget(normalizedRelative);
        return normalizedRelative;
    }

    /**
     * Resolves {@code relativePosixPath} inside {@code trustedRoot}, performing segment-by-segment
     * symbolic link and Windows NTFS Junction containment verification using this policy's symlink detector (P1-4).
     */
    public Path resolveInsideTrustedDir(Path trustedRoot, String relativePosixPath) {
        return resolveInsideDirectoryNoSymlinks(trustedRoot, relativePosixPath, this.symlinkDetector);
    }

    /**
     * Verifies that {@code trustedDir} itself is not a symbolic link or redirected mount/junction (P1-4).
     */
    public void verifyDirectoryNotSymlink(Path trustedDir) {
        verifyNotSymlinkPath(trustedDir, this.symlinkDetector);
    }

    /**
     * Unified segment-by-segment path resolver inside a trusted root directory that rejects traversal,
     * absolute paths, symbolic links, and Windows NTFS Junction redirects along every segment (P1-4).
     */
    public static Path resolveInsideDirectoryNoSymlinks(Path trustedRoot, String relativePosixPath) {
        return resolveInsideDirectoryNoSymlinks(trustedRoot, relativePosixPath, Files::isSymbolicLink);
    }

    /**
     * Unified segment-by-segment path resolver inside {@code trustedRoot} with pluggable symlink detector (P1-4).
     */
    public static Path resolveInsideDirectoryNoSymlinks(
            Path trustedRoot,
            String relativePosixPath,
            Predicate<Path> symlinkDetector
    ) {
        Objects.requireNonNull(trustedRoot, "trustedRoot");
        Objects.requireNonNull(symlinkDetector, "symlinkDetector");
        if (relativePosixPath == null || relativePosixPath.isBlank()) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EMPTY_PATH,
                    relativePosixPath,
                    "Relative path must not be blank"
            );
        }

        String nfc = Normalizer.normalize(relativePosixPath, Normalizer.Form.NFC);
        for (int i = 0; i < nfc.length(); i++) {
            char ch = nfc.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.ILLEGAL_PATH_CHAR,
                        relativePosixPath,
                        "Path contains control character U+" + String.format("%04X", (int) ch)
                );
            }
        }
        if (nfc.startsWith("/") || nfc.startsWith("\\")
                || (nfc.length() >= 2 && isAsciiLetter(nfc.charAt(0)) && nfc.charAt(1) == ':')) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ABSOLUTE_PATH,
                    relativePosixPath,
                    "Absolute path is not allowed inside trusted directory: " + relativePosixPath
            );
        }

        String[] segments = nfc.split("[/\\\\]", -1);
        for (String seg : segments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.PATH_TRAVERSAL,
                        relativePosixPath,
                        "Illegal segment in relative path: " + relativePosixPath
                );
            }
        }
        if (nfc.indexOf('\\') >= 0) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ILLEGAL_PATH_CHAR,
                    relativePosixPath,
                    "Backslash '\\' is forbidden in relative path: " + relativePosixPath
            );
        }

        Path normalizedRoot = trustedRoot.toAbsolutePath().normalize();
        verifyNotSymlinkPath(normalizedRoot, symlinkDetector);

        Path realRoot;
        try {
            realRoot = Files.exists(normalizedRoot, LinkOption.NOFOLLOW_LINKS)
                    ? normalizedRoot.toRealPath()
                    : normalizedRoot;
        } catch (IOException e) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.SYMLINK_DETECTED,
                    relativePosixPath,
                    "Failed to resolve real path of trusted root: " + e.getMessage(),
                    e
            );
        }

        Path current = normalizedRoot;
        Path realParent = realRoot;
        boolean parentExisted = Files.exists(normalizedRoot, LinkOption.NOFOLLOW_LINKS);
        for (String seg : segments) {
            current = current.resolve(seg);
            if (symlinkDetector.test(current)) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.SYMLINK_DETECTED,
                        relativePosixPath,
                        "Symbolic link detected along path: " + current
                );
            }
            if (Files.exists(current, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Path realCurrent = current.toRealPath();
                    if (!realCurrent.startsWith(realRoot)) {
                        throw new SecurityPolicyException(
                                SecurityErrorCode.SYMLINK_DETECTED,
                                relativePosixPath,
                                "Real path '" + realCurrent + "' escapes trusted root '" + realRoot + "'"
                        );
                    }
                    if (parentExisted) {
                        Path realCurParent = realCurrent.getParent();
                        Path realCurName = realCurrent.getFileName();
                        boolean sameParent = realCurParent != null && realCurParent.equals(realParent);
                        boolean sameName = realCurName != null && realCurName.toString().equalsIgnoreCase(seg);
                        if (!sameParent || !sameName) {
                            throw new SecurityPolicyException(
                                    SecurityErrorCode.SYMLINK_DETECTED,
                                    relativePosixPath,
                                    "Directory junction or link redirect detected at '" + current
                                            + "' -> '" + realCurrent + "'"
                            );
                        }
                    }
                    realParent = realCurrent;
                    parentExisted = true;
                } catch (IOException e) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.SYMLINK_DETECTED,
                            relativePosixPath,
                            "Failed to verify real path containment for " + current + ": " + e.getMessage(),
                            e
                    );
                }
            } else {
                parentExisted = false;
            }
        }

        Path resolved = current.normalize();
        if (!resolved.startsWith(normalizedRoot)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TRAVERSAL,
                    relativePosixPath,
                    "Resolved path escapes trusted root: " + resolved
            );
        }
        return resolved;
    }

    private static void verifyNotSymlinkPath(Path path, Predicate<Path> symlinkDetector) {
        Path normalized = path.toAbsolutePath().normalize();
        if (symlinkDetector.test(normalized)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.SYMLINK_DETECTED,
                    normalized.toString(),
                    "Symbolic link detected at trusted root path: " + normalized
            );
        }
        if (Files.exists(normalized, LinkOption.NOFOLLOW_LINKS)) {
            Path parent = normalized.getParent();
            if (parent != null && Files.exists(parent, LinkOption.NOFOLLOW_LINKS)) {
                try {
                    Path realParent = parent.toRealPath();
                    Path realSelf = normalized.toRealPath();
                    Path selfName = normalized.getFileName();
                    Path realCurParent = realSelf.getParent();
                    Path realCurName = realSelf.getFileName();
                    if (selfName != null
                            && (realCurParent == null || !realCurParent.equals(realParent)
                            || realCurName == null || !realCurName.toString().equalsIgnoreCase(selfName.toString()))) {
                        throw new SecurityPolicyException(
                                SecurityErrorCode.SYMLINK_DETECTED,
                                normalized.toString(),
                                "Directory junction or link redirect detected at root '" + normalized
                                        + "' -> '" + realSelf + "'"
                        );
                    }
                } catch (IOException e) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.SYMLINK_DETECTED,
                            normalized.toString(),
                            "Failed to verify root path '" + normalized + "': " + e.getMessage(),
                            e
                    );
                }
            }
        }
    }

    /**
     * Resolves the runtime FFmpeg binary path inside {@code instanceRoot}, permitting the executable
     * ONLY if the path sits under {@code ffmpeg/}, matches {@code allowance.normalizedRelativePath()},
     * and {@code actualBinarySha256} matches the signed manifest's {@code binary_sha256} (FR-3.9).
     */
    public Path resolveFfmpegBinary(
            Path instanceRoot,
            String rawPath,
            FfmpegBinaryAllowance allowance,
            String actualBinarySha256
    ) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        String normalizedRelative = normalizeAndValidateSegments(rawPath, true);
        if (!normalizedRelative.toLowerCase(Locale.ROOT).startsWith("ffmpeg/")) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.DISALLOWED_DIRECTORY,
                    rawPath,
                    "FFmpeg binary must reside inside 'ffmpeg/' directory: " + normalizedRelative
            );
        }

        if (allowance == null) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EXECUTABLE_NOT_ALLOWED,
                    rawPath,
                    "Executable file requires a signed FFmpeg manifest allowance: " + normalizedRelative
            );
        }

        String allowedNormalized = normalizeAndValidateSegments(allowance.normalizedRelativePath(), true);
        if (!normalizedRelative.equals(allowedNormalized)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EXECUTABLE_NOT_ALLOWED,
                    rawPath,
                    "FFmpeg path '" + normalizedRelative + "' does not match allowed path '" + allowedNormalized + "'"
            );
        }

        if (!HashUtil.isValidSha256Hex(actualBinarySha256)
                || !HashUtil.constantTimeEqualsHex(allowance.expectedSha256(), actualBinarySha256)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EXECUTABLE_NOT_ALLOWED,
                    rawPath,
                    "FFmpeg binary SHA-256 does not match signed manifest allowance"
            );
        }

        return resolveAndVerifyInsideRoot(instanceRoot, normalizedRelative);
    }

    /**
     * Validates a relative path intended to live strictly inside {@code mods/mcef-libraries/}.
     * Executable extensions are permitted here ONLY because callers must pair this with
     * {@link McefRuntimeAllowance} when resolving disk targets.
     */
    public String validateMcefLibraryPath(String rawPath) {
        String normalized = normalizeAndValidateSegments(rawPath, true);
        if (!McefPlatformSpec.isUnderMcefLibraries(normalized)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.DISALLOWED_DIRECTORY,
                    rawPath,
                    "MCEF runtime path must reside inside '" + McefPlatformSpec.MCEF_LIBRARIES_PREFIX
                            + "': " + normalized
            );
        }
        return normalized;
    }

    /**
     * Validates a relative subpath beneath an MCEF runtime {@code target_dir} (for {@code required_files}
     * keys and archive entry paths). Rejects absolute paths, backslashes, traversal, control chars,
     * illegal Windows characters, and reserved device names.
     */
    public String validateMcefRelativeSubpath(String rawSubpath) {
        return normalizeAndValidateSegments(rawSubpath, true);
    }

    /**
     * Resolves an MCEF runtime directory ({@code mods/mcef-libraries/<platformDir>}) inside
     * {@code instanceRoot}, enforcing containment, length limits, and symlink/junction protection.
     */
    public Path resolveMcefRuntimeDirectory(Path instanceRoot, String rawTargetDir) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        String normalizedDir = validateMcefLibraryPath(rawTargetDir);
        return resolveAndVerifyInsideRoot(instanceRoot, normalizedDir);
    }

    /**
     * Resolves an MCEF runtime native library or checksum file inside {@code instanceRoot}.
     * Permits executable extensions (.dll/.exe/.so/.dylib/etc.) ONLY when {@code allowance} is
     * non-null and the normalized path lies strictly inside {@code allowance.normalizedTargetDir() + "/"}
     * or matches {@code allowance.normalizedChecksumFile()}.
     */
    public Path resolveMcefRuntimeFile(Path instanceRoot, String rawPath, McefRuntimeAllowance allowance) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        String normalizedRelative = validateMcefLibraryPath(rawPath);
        if (allowance == null) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EXECUTABLE_NOT_ALLOWED,
                    rawPath,
                    "MCEF runtime file requires a signed McefRuntimeAllowance: " + normalizedRelative
            );
        }
        String allowedDir = validateMcefLibraryPath(allowance.normalizedTargetDir());
        String allowedDirPrefix = allowedDir.toLowerCase(Locale.ROOT) + "/";
        String lowerRel = normalizedRelative.toLowerCase(Locale.ROOT);
        boolean insideTargetDir = lowerRel.startsWith(allowedDirPrefix)
                && lowerRel.length() > allowedDirPrefix.length();
        boolean matchesChecksum = allowance.normalizedChecksumFile().isPresent()
                && validateMcefLibraryPath(allowance.normalizedChecksumFile().get()).equalsIgnoreCase(normalizedRelative);
        if (!insideTargetDir && !matchesChecksum) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.EXECUTABLE_NOT_ALLOWED,
                    rawPath,
                    "MCEF runtime path '" + normalizedRelative + "' is outside allowed target '" + allowedDir + "'"
            );
        }
        return resolveAndVerifyInsideRoot(instanceRoot, normalizedRelative);
    }

    /**
     * Resolves {@code config/mcef/mcef.properties} inside {@code instanceRoot} with full
     * containment and segment-by-segment symlink/junction verification.
     */
    public Path resolveMcefPropertiesFile(Path instanceRoot) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        String normalized = normalizeAndValidateSegments(McefPlatformSpec.MCEF_PROPERTIES_PATH, false);
        return resolveAndVerifyInsideRoot(instanceRoot, normalized);
    }

    /**
     * Dedicated save-folder validator for {@code OptionalSaveInstaller}.
     *
     * <p>Notice that {@code saves} is intentionally NEVER added to {@link #DEFAULT_ALLOWED_DIRECTORIES};
     * generic Packwiz {@code index.toml} resolution still rejects {@code saves/} with
     * {@link SecurityErrorCode#DISALLOWED_DIRECTORY}.
     */
    public String validateSingleSaveFolderName(String rawFolderName) {
        if (rawFolderName == null || rawFolderName.isBlank()) {
            throw new SecurityPolicyException(SecurityErrorCode.EMPTY_PATH, rawFolderName, "Save world folder name must not be blank");
        }
        String nfc = Normalizer.normalize(rawFolderName.trim(), Normalizer.Form.NFC);
        if (nfc.indexOf('/') >= 0 || nfc.indexOf('\\') >= 0 || "..".equals(nfc) || ".".equals(nfc)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TRAVERSAL,
                    rawFolderName,
                    "Save world folder name must be a single path segment: " + rawFolderName
            );
        }
        for (int i = 0; i < nfc.length(); i++) {
            char ch = nfc.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.ILLEGAL_PATH_CHAR,
                        rawFolderName,
                        "Save folder name contains control character"
                );
            }
        }
        validateSegment(nfc, rawFolderName);
        if (nfc.length() > 96) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TOO_LONG,
                    rawFolderName,
                    "Save world folder name exceeds 96 characters"
            );
        }
        return nfc;
    }

    /**
     * Resolves {@code saves/<safeWorldFolderName>} inside {@code instanceRoot} with full containment
     * and segment-by-segment symlink/junction verification, strictly for {@code OptionalSaveInstaller}.
     */
    public Path resolveManagedSaveDirectory(Path instanceRoot, String safeWorldFolderName) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        String validatedFolder = validateSingleSaveFolderName(safeWorldFolderName);
        String relative = "saves/" + validatedFolder;
        return resolveAndVerifyInsideRoot(instanceRoot, relative);
    }

    /**
     * Resolves {@code saves/} root directory inside {@code instanceRoot} with symlink/junction checks,
     * strictly for {@code OptionalSaveInstaller}.
     */
    public Path resolveSavesRootDirectory(Path instanceRoot) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        return resolveAndVerifyInsideRoot(instanceRoot, "saves");
    }

    /**
     * Sanitizes an arbitrary world or archive name into a safe single-segment directory name
     * suitable for {@link #validateSingleSaveFolderName(String)}.
     */
    public static String sanitizeWorldFolderName(String raw) {
        String base = raw == null ? "" : Normalizer.normalize(raw.trim(), Normalizer.Form.NFC);
        if (base.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            base = base.substring(0, base.length() - 4);
        }
        StringBuilder sb = new StringBuilder(base.length());
        for (int i = 0; i < base.length(); i++) {
            char ch = base.charAt(i);
            if (ch < 0x20 || ch == 0x7F || ch == '/' || ch == '\\' || ILLEGAL_WINDOWS_CHARS.indexOf(ch) >= 0) {
                sb.append('_');
            } else {
                sb.append(ch);
            }
        }
        String cleaned = sb.toString().trim();
        while (cleaned.endsWith(".") || cleaned.endsWith(" ")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        if (cleaned.isEmpty() || ".".equals(cleaned) || "..".equals(cleaned)) {
            cleaned = "world";
        }
        int dotIdx = cleaned.indexOf('.');
        String checkBase = (dotIdx >= 0 ? cleaned.substring(0, dotIdx) : cleaned).toUpperCase(Locale.ROOT);
        if (WINDOWS_RESERVED_NAMES.contains(checkBase)) {
            cleaned = "world_" + cleaned;
        }
        if (cleaned.length() > 64) {
            cleaned = cleaned.substring(0, 64).trim();
            while (cleaned.endsWith(".") || cleaned.endsWith(" ")) {
                cleaned = cleaned.substring(0, cleaned.length() - 1);
            }
        }
        return cleaned.isEmpty() ? "world" : cleaned;
    }

    /**
     * Checks whether a relative path ends with a forbidden executable extension (reused by save archive inspection).
     */
    public void enforceNoExecutableExtensionForArchiveEntry(String normalizedRelative) {
        enforceNoExecutableExtension(normalizedRelative);
    }

    private String normalizeAndValidateSegments(String rawPath, boolean allowFfmpegExecutable) {
        return normalizeAndValidateSegments(rawPath, allowFfmpegExecutable, false);
    }

    private String normalizeAndValidateSegments(
            String rawPath,
            boolean allowFfmpegExecutable,
            boolean allowContentAddressedKubeJs
    ) {
        if (rawPath == null || rawPath.isBlank()) {
            throw new SecurityPolicyException(SecurityErrorCode.EMPTY_PATH, rawPath, "Path must not be empty");
        }

        String nfc = Normalizer.normalize(rawPath, Normalizer.Form.NFC);

        for (int i = 0; i < nfc.length(); i++) {
            char ch = nfc.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.ILLEGAL_PATH_CHAR,
                        rawPath,
                        "Path contains control character U+" + String.format("%04X", (int) ch)
                );
            }
        }

        // Check absolute / drive / UNC patterns before splitting
        if (nfc.startsWith("/") || nfc.startsWith("\\")) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ABSOLUTE_PATH,
                    rawPath,
                    "Absolute or UNC paths are forbidden: " + rawPath
            );
        }
        if (nfc.length() >= 2 && isAsciiLetter(nfc.charAt(0)) && nfc.charAt(1) == ':') {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ABSOLUTE_PATH,
                    rawPath,
                    "Windows drive-qualified paths are forbidden: " + rawPath
            );
        }

        // Split on both '/' and '\' so Windows-style "..\..\evil.exe" is explicitly caught as traversal on all OSes
        String[] segments = nfc.split("[/\\\\]", -1);
        for (String segment : segments) {
            if ("..".equals(segment) || ".".equals(segment)) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.PATH_TRAVERSAL,
                        rawPath,
                        "Path traversal segment '" + segment + "' is forbidden: " + rawPath
                );
            }
        }

        if (nfc.indexOf('\\') >= 0) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ILLEGAL_PATH_CHAR,
                    rawPath,
                    "Backslash '\\' is forbidden in normalized paths (use '/'): " + rawPath
            );
        }

        for (String segment : segments) {
            if (segment.isEmpty()) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.ILLEGAL_PATH_CHAR,
                        rawPath,
                        "Empty path segment (leading/trailing/double slash) is forbidden: " + rawPath
                );
            }
            validateSegment(segment, rawPath);
        }

        if (nfc.length() > maxRelativeLength) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TOO_LONG,
                    rawPath,
                    "Relative path length " + nfc.length() + " exceeds limit of " + maxRelativeLength + " characters"
            );
        }

        if (!allowFfmpegExecutable) {
            // Also check for non-whitelisted executable extensions on manifest-relative paths
            enforceNoExecutableExtension(nfc, allowContentAddressedKubeJs);
        }

        return nfc;
    }

    private void validateSegment(String segment, String rawPath) {
        if (segment.endsWith(" ") || segment.endsWith(".")) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.ILLEGAL_PATH_CHAR,
                    rawPath,
                    "Path segment must not end with space or dot: '" + segment + "'"
            );
        }

        for (int i = 0; i < segment.length(); i++) {
            char ch = segment.charAt(i);
            if (ILLEGAL_WINDOWS_CHARS.indexOf(ch) >= 0) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.ILLEGAL_PATH_CHAR,
                        rawPath,
                        "Illegal character '" + ch + "' in path segment '" + segment + "'"
                );
            }
        }

        int dotIdx = segment.indexOf('.');
        String baseName = (dotIdx >= 0 ? segment.substring(0, dotIdx) : segment).toUpperCase(Locale.ROOT);
        if (WINDOWS_RESERVED_NAMES.contains(baseName)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.WINDOWS_RESERVED_NAME,
                    rawPath,
                    "Windows reserved device name '" + baseName + "' is forbidden in path: " + rawPath
            );
        }
    }

    private void enforceAllowedDirectory(String normalizedRelative) {
        int slashIdx = normalizedRelative.indexOf('/');
        if (slashIdx <= 0) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.DISALLOWED_DIRECTORY,
                    normalizedRelative,
                    "Managed files must be placed inside an allowed subdirectory, got root file: " + normalizedRelative
            );
        }
        String topDir = normalizedRelative.substring(0, slashIdx).toLowerCase(Locale.ROOT);
        if (!allowedTopLevelDirectories.contains(topDir)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.DISALLOWED_DIRECTORY,
                    normalizedRelative,
                    "Target directory '" + topDir + "' is not in allowed directories: " + allowedTopLevelDirectories
            );
        }
    }

    private void enforceAllowedDirectoryTarget(String normalizedRelative) {
        int slashIdx = normalizedRelative.indexOf('/');
        String topDir = (slashIdx > 0 ? normalizedRelative.substring(0, slashIdx) : normalizedRelative)
                .toLowerCase(Locale.ROOT);
        if (!allowedTopLevelDirectories.contains(topDir)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.DISALLOWED_DIRECTORY,
                    normalizedRelative,
                    "Target directory '" + topDir + "' is not in allowed directories: " + allowedTopLevelDirectories
            );
        }
    }

    private void enforceNoExecutableExtension(String normalizedRelative) {
        enforceNoExecutableExtension(normalizedRelative, false);
    }

    private void enforceNoExecutableExtension(String normalizedRelative, boolean allowContentAddressedKubeJs) {
        int lastSlash = normalizedRelative.lastIndexOf('/');
        String fileName = lastSlash >= 0 ? normalizedRelative.substring(lastSlash + 1) : normalizedRelative;
        String lowerName = fileName.toLowerCase(Locale.ROOT);

        int lastDot = lowerName.lastIndexOf('.');
        if (lastDot >= 0) {
            String ext = lowerName.substring(lastDot);
            if (DENIED_EXECUTABLE_EXTENSIONS.contains(ext)) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.EXECUTABLE_NOT_ALLOWED,
                        normalizedRelative,
                        "Executable file extension '" + ext + "' is forbidden: " + normalizedRelative
                );
            }
            // Also block .js outside kubejs/ (Windows Script Host risk)
            if (".js".equals(ext)
                    && !allowContentAddressedKubeJs
                    && !normalizedRelative.toLowerCase(Locale.ROOT).startsWith("kubejs/")) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.EXECUTABLE_NOT_ALLOWED,
                        normalizedRelative,
                        "Script extension '.js' is forbidden outside 'kubejs/': " + normalizedRelative
                );
            }
        }
    }

    private Path resolveAndVerifyInsideRoot(Path instanceRoot, String normalizedRelative) {
        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        String[] segments = normalizedRelative.split("/");
        Path current = normalizedRoot;
        for (String seg : segments) {
            current = current.resolve(seg);
        }
        Path resolved = current.normalize();

        if (!resolved.startsWith(normalizedRoot)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TRAVERSAL,
                    normalizedRelative,
                    "Resolved path escapes instance root: " + resolved
            );
        }

        if (resolved.toString().length() > maxTotalLength) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.PATH_TOO_LONG,
                    normalizedRelative,
                    "Resolved absolute path length " + resolved.toString().length()
                            + " exceeds limit of " + maxTotalLength + " characters"
            );
        }

        verifyNoSymlinksInsideRoot(normalizedRoot, segments, normalizedRelative);
        return resolved;
    }

    private void verifyNoSymlinksInsideRoot(Path normalizedRoot, String[] segments, String rawRelative) {
        Path realRoot;
        try {
            realRoot = Files.exists(normalizedRoot) ? normalizedRoot.toRealPath() : normalizedRoot;
        } catch (IOException e) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.SYMLINK_DETECTED,
                    rawRelative,
                    "Failed to resolve real path of instance root: " + e.getMessage(),
                    e
            );
        }

        Path probe = normalizedRoot;
        Path deepestExisting = null;
        for (String seg : segments) {
            probe = probe.resolve(seg);
            if (symlinkDetector.test(probe)) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.SYMLINK_DETECTED,
                        rawRelative,
                        "Symbolic link detected along target path: " + probe
                );
            }
            if (Files.exists(probe)) {
                deepestExisting = probe;
            }
        }

        if (deepestExisting != null) {
            try {
                Path realDeepest = deepestExisting.toRealPath();
                if (!realDeepest.startsWith(realRoot)) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.SYMLINK_DETECTED,
                            rawRelative,
                            "Real path '" + realDeepest + "' escapes instance root '" + realRoot + "'"
                    );
                }
            } catch (IOException e) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.SYMLINK_DETECTED,
                        rawRelative,
                        "Failed to verify real path containment for " + deepestExisting,
                        e
                );
            }
        }
    }

    private static boolean isAsciiLetter(char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
    }
}
