package dev.chiffonupdater.core.launcher;

import dev.chiffonupdater.core.bootstrap.BootstrapErrorCode;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SignedHttpOrigin;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 coverage for {@code chiffon.json} v1 backward-compatible {@code launcher} pointers,
 * L0 {@link LauncherManifest} raw-byte Ed25519 signing/verification, and constrained
 * {@code chiffon-http://} ({@link SignedHttpOrigin}) security boundaries.
 */
class LauncherManifestAndBootstrapTest {

    @Test
    void bootstrapV1SupportsOptionalLauncherPointerAndRemainsCompatibleWithLegacyManifests() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();

        // 1. Legacy v1 chiffon.json without "launcher" block -> parses cleanly with empty launcher
        String legacyJson = """
                {
                  "schema_version": 1,
                  "pack_name": "Legacy Pack",
                  "key_id": "key-1",
                  "release_url": "https://pack.example.com/pack/release.json",
                  "allowed_hosts": ["pack.example.com"]
                }
                """;
        BootstrapManifest legacy = BootstrapManifestParser.parseAndValidate(
                legacyJson.getBytes(StandardCharsets.UTF_8), keyA.getPublic()
        );
        assertEquals(1, legacy.schemaVersion());
        assertTrue(legacy.launcher().isEmpty());

        // 2. Extended v1 chiffon.json WITH "launcher" pointer -> schema_version stays 1 & round-trips losslessly
        BootstrapManifest extended = new BootstrapManifest(
                BootstrapManifest.CURRENT_SCHEMA_VERSION,
                "Modern Server",
                Optional.of("key-1"),
                URI.create("https://pack.example.com/pack/release.json"),
                List.of(),
                List.of("pack.example.com"),
                VerifyConfig.of(URI.create("https://pack.example.com/pack/handshake"), keyB.getPublic(), false),
                Optional.of("modern-srv"),
                false,
                true,
                Optional.of(new BootstrapManifest.LauncherPointer(
                        URI.create("https://pack.example.com/pack/chiffon-launcher.json"),
                        Optional.of(new GameEndpoint("play.example.com", 25565)),
                        List.of("multi_profile", "status_proxy", "bundles")
                ))
        );
        byte[] serialized = JsonWriter.writePrettyBytes(extended.toJsonObject());
        BootstrapManifest parsed = BootstrapManifestParser.parseAndValidate(serialized, keyA.getPublic());
        assertEquals(1, parsed.schemaVersion());
        assertTrue(parsed.launcher().isPresent());
        assertEquals(URI.create("https://pack.example.com/pack/chiffon-launcher.json"),
                parsed.launcher().get().descriptorUrl());
        assertEquals(Optional.of(new GameEndpoint("play.example.com", 25565)),
                parsed.launcher().get().gameEndpoint());
        assertEquals(List.of("multi_profile", "status_proxy", "bundles"),
                parsed.launcher().get().features());
    }

    @Test
    void verifiesLauncherManifestRawBytesAndRejectsAnySingleByteTampering() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trustedA = TrustedKey.of("srv-key-a", keyA.getPublic());
        TrustedKeyRing ring = new TrustedKeyRing(List.of(trustedA));
        HostPolicy hostPolicy = new HostPolicy(List.of("pack.example.com", "cdn.example.com"));

        LauncherManifest draft = new LauncherManifest(
                LauncherManifest.CURRENT_SCHEMA_VERSION,
                "srv-key-a",
                "aurora-realm",
                "Aurora Realm",
                "Cross-Era Modpack Network",
                "Welcome to Aurora",
                Optional.of(URI.create("https://cdn.example.com/assets/icon.png")),
                Optional.of(URI.create("https://cdn.example.com/assets/banner.jpg")),
                "#3B82F6",
                List.of(new LauncherManifest.ExternalLink("wiki", "Official Wiki", URI.create("https://wiki.example.com"))),
                List.of(new LauncherManifest.BannerCard(
                        "season-4", "Season 4 Launch", "New dungeons",
                        URI.create("https://cdn.example.com/banners/s4.png"),
                        Optional.of(URI.create("https://news.example.com/s4"))
                )),
                List.of(
                        new LauncherManifest.ProfileEntry(
                                "main", "Main Server (1.21.1)", "stable",
                                URI.create("https://pack.example.com/main/release.json"),
                                Optional.of(URI.create("https://pack.example.com/pack/handshake")),
                                Optional.of(new GameEndpoint("play.example.com", 25565)),
                                Optional.of(EnvironmentSpec.standardized("1.21.1", LoaderSpec.neoforge("21.1.264"), OptionalInt.of(21), Optional.empty())),
                                true
                        ),
                        new LauncherManifest.ProfileEntry(
                                "retro", "Retro 1.7.10", "legacy",
                                URI.create("https://pack.example.com/retro/release.json"),
                                Optional.empty(),
                                Optional.of(new GameEndpoint("retro.example.com", 25566)),
                                Optional.of(EnvironmentSpec.standardized("1.7.10", LoaderSpec.forge("10.13.4.1614"), OptionalInt.of(8), Optional.empty())),
                                false
                        )
                ),
                Optional.of(URI.create("https://pack.example.com/api/v1/status"))
        );

        byte[] rawBytes = LauncherManifestWriter.toPrettyUtf8Bytes(draft);
        String sigB64 = Ed25519Signer.signBase64(rawBytes, keyA.getPrivate());

        SignatureChainVerifier verifier = new SignatureChainVerifier();
        UrlValidator offlineValidator = UrlValidator.fromHostPolicy(hostPolicy, true, null);
        VerifiedLauncherManifest verified = verifier.verifyLauncherManifest(
                rawBytes, sigB64, ring, offlineValidator
        );
        assertEquals("aurora-realm", verified.manifest().serverId());
        assertEquals(2, verified.manifest().profiles().size());
        assertEquals("main", verified.manifest().defaultProfile().orElseThrow().id());
        assertEquals(Optional.of(URI.create("https://pack.example.com/api/v1/status")), verified.manifest().statusUrl());

        // Single-byte tampering (whitespace/text change) MUST fail raw-byte Ed25519 verification
        byte[] tampered = new String(rawBytes, StandardCharsets.UTF_8)
                .replace("Aurora Realm", "Aurora Ream!")
                .getBytes(StandardCharsets.UTF_8);
        SignatureChainException ex = assertThrows(
                SignatureChainException.class,
                () -> verifier.verifyLauncherManifest(tampered, sigB64, ring, offlineValidator)
        );
        assertEquals(SignatureChainException.ChainStage.LAUNCHER_SIGNATURE, ex.getStage());
        assertEquals(SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED, ex.getErrorCode());
    }

    @Test
    void signedHttpAllowsOnlyBoundPrimaryOriginForDescriptorAndForcesHttpsForExternalLinks() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        SignedHttpOrigin boundOrigin = SignedHttpOrigin.fromHttpUri(URI.create("http://frp.example.net:23456"));

        // 1. chiffon.json v1 under chiffon-http:// permits descriptor_url on exact bound (host, port)
        String validSignedHttpBoot = """
                {
                  "schema_version": 1,
                  "pack_name": "FRP Pack",
                  "key_id": "frp-key",
                  "release_url": "http://frp.example.net:23456/pack/release.json",
                  "allowed_hosts": ["frp.example.net", "evil-other.example.org"],
                  "allow_signed_http": true,
                  "launcher": {
                    "descriptor_url": "http://frp.example.net:23456/pack/chiffon-launcher.json",
                    "features": ["status_proxy"]
                  }
                }
                """;
        BootstrapManifest okBoot = BootstrapManifestParser.parseAndValidate(
                validSignedHttpBoot.getBytes(StandardCharsets.UTF_8), keyA.getPublic(), false, boundOrigin
        );
        assertTrue(okBoot.allowSignedHttp());
        assertTrue(okBoot.launcher().isPresent());

        // 2. descriptor_url pointing to http:// on a DIFFERENT host or port MUST be rejected with INSECURE_SCHEME
        String badCrossHostBoot = validSignedHttpBoot.replace(
                "http://frp.example.net:23456/pack/chiffon-launcher.json",
                "http://evil-other.example.org/chiffon-launcher.json"
        );
        BootstrapException crossHostEx = assertThrows(
                BootstrapException.class,
                () -> BootstrapManifestParser.parseAndValidate(
                        badCrossHostBoot.getBytes(StandardCharsets.UTF_8), keyA.getPublic(), false, boundOrigin
                )
        );
        assertEquals(BootstrapErrorCode.INSECURE_SCHEME, crossHostEx.errorCode());

        // 3. chiffon-launcher.json under SignedHttpOrigin permits primary origin HTTP, but STILL rejects http:// external links
        HostPolicy hp = new HostPolicy(List.of("frp.example.net"));
        UrlValidator signedHttpValidator = UrlValidator.fromHostPolicyWithSignedHttp(hp, boundOrigin, true, null);

        LauncherManifest validHttpLauncher = new LauncherManifest(
                1, "frp-key", "frp-srv", "FRP Realm", "", "",
                Optional.empty(), Optional.empty(), "#4A90E2",
                List.of(new LauncherManifest.ExternalLink("home", "Website", URI.create("https://frp.example.net/site"))),
                List.of(),
                List.of(new LauncherManifest.ProfileEntry(
                        "default", "Default", "stable",
                        URI.create("http://frp.example.net:23456/pack/release.json"),
                        Optional.of(URI.create("http://frp.example.net:23456/pack/handshake")),
                        Optional.empty(), Optional.empty(), true
                )),
                Optional.of(URI.create("http://frp.example.net:23456/api/v1/status"))
        );
        byte[] okBytes = LauncherManifestWriter.toPrettyUtf8Bytes(validHttpLauncher);
        String okSig = Ed25519Signer.signBase64(okBytes, keyA.getPrivate());
        VerifiedLauncherManifest verifiedHttp = new SignatureChainVerifier().verifyLauncherManifest(
                okBytes, okSig, keyA.getPublic(), signedHttpValidator
        );
        assertEquals("frp-srv", verifiedHttp.manifest().serverId());

        // HTTP external link inside signed launcher manifest MUST be rejected even with valid Key A signature
        String badLinkJson = new String(okBytes, StandardCharsets.UTF_8)
                .replace("https://frp.example.net/site", "http://frp.example.net:23456/insecure-link");
        byte[] badLinkBytes = badLinkJson.getBytes(StandardCharsets.UTF_8);
        String badLinkSig = Ed25519Signer.signBase64(badLinkBytes, keyA.getPrivate());
        SignatureChainException urlEx = assertThrows(
                SignatureChainException.class,
                () -> new SignatureChainVerifier().verifyLauncherManifest(badLinkBytes, badLinkSig, keyA.getPublic(), signedHttpValidator)
        );
        assertEquals(SignatureChainException.ErrorCode.URL_POLICY_VIOLATION, urlEx.getErrorCode());

        // Invalid signature under chiffon-http:// MUST still fail hard
        SignatureChainException sigEx = assertThrows(
                SignatureChainException.class,
                () -> new SignatureChainVerifier().verifyLauncherManifest(okBytes, "AAAA", keyA.getPublic(), signedHttpValidator)
        );
        assertEquals(SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED, sigEx.getErrorCode());
    }
}
