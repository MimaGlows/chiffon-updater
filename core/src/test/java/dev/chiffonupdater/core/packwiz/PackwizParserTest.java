package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PackwizParserTest {
    private final PathSafetyPolicy pathPolicy = new PathSafetyPolicy();

    @Test
    void parsesIndexTomlWithPreserveMetafileAndExtractFlags() {
        String h1 = HashUtil.sha256Hex("cfg".getBytes(StandardCharsets.UTF_8));
        String h2 = HashUtil.sha256Hex("pw".getBytes(StandardCharsets.UTF_8));
        String h3 = HashUtil.sha256Hex("zip".getBytes(StandardCharsets.UTF_8));

        String toml = """
                hash-format = "sha256"

                [[files]]
                file = "config/sodium-options.json"
                hash = "%s"
                preserve = true

                [[files]]
                file = "mods/example.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "tacz/gunpack.zip"
                hash = "%s"
                extract = true
                """.formatted(h1, h2, h3);

        IndexToml index = IndexTomlParser.parse(toml, pathPolicy);
        assertEquals(HashAlgorithm.SHA256, index.defaultHashFormat());
        assertEquals(3, index.files().size());

        assertTrue(index.files().get(0).preserve());
        assertFalse(index.files().get(0).metafile());
        assertTrue(index.files().get(1).metafile());
        assertTrue(index.files().get(2).extract());
    }

    @Test
    void parsesPwTomlAndResolvesSkippingServerSide() throws Exception {
        String clientJarHash = HashUtil.sha512Hex("client-jar".getBytes(StandardCharsets.UTF_8));
        String serverJarHash = HashUtil.sha512Hex("server-jar".getBytes(StandardCharsets.UTF_8));

        String clientPw = """
                name = "Client Mod"
                filename = "client-mod-1.0.jar"
                side = "client"

                [download]
                url = "https://cdn.example.com/files/client-mod-1.0.jar"
                hash-format = "sha512"
                hash = "%s"

                [update.modrinth]
                mod-id = "abc"
                version = "123"
                """.formatted(clientJarHash);

        String serverPw = """
                name = "Server Only"
                filename = "server-only-1.0.jar"
                side = "server"

                [download]
                url = "https://cdn.example.com/files/server-only-1.0.jar"
                hash-format = "sha512"
                hash = "%s"
                """.formatted(serverJarHash);

        PwTomlMeta parsedClient = PwTomlParser.parse(clientPw, "mods/client.pw.toml");
        assertEquals(ModSide.CLIENT, parsedClient.side());
        assertEquals(HashAlgorithm.SHA512, parsedClient.hashFormat());
        assertEquals(clientJarHash, parsedClient.hash());

        PwTomlMeta parsedServer = PwTomlParser.parse(serverPw, "mods/server.pw.toml");
        assertEquals(ModSide.SERVER, parsedServer.side());
        assertFalse(parsedServer.side().appliesToClient());
    }

    @Test
    void resolverSkipsServerModsAndEncodesUnicodeFilenames(@TempDir Path tempDir) throws Exception {
        byte[] clientPwBytes = ("""
                name = "Both Mod"
                filename = "中文 模组 (1.0).jar"
                side = "both"

                [download]
                url = "https://cdn.example.com/mods/%%E4%%B8%%AD%%E6%%96%%87.jar"
                hash-format = "sha512"
                hash = "%s"
                """.formatted(HashUtil.sha512Hex("jar".getBytes(StandardCharsets.UTF_8))))
                .getBytes(StandardCharsets.UTF_8);

        byte[] serverPwBytes = ("""
                name = "Server Only"
                filename = "server-only.jar"
                side = "server"

                [download]
                url = "https://cdn.example.com/mods/server.jar"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex("srv".getBytes(StandardCharsets.UTF_8))))
                .getBytes(StandardCharsets.UTF_8);

        String directHash = HashUtil.sha256Hex("cfg".getBytes(StandardCharsets.UTF_8));
        String indexTomlText = """
                hash-format = "sha256"

                [[files]]
                file = "config/测试 (配置) 文件.toml"
                hash = "%s"
                preserve = true

                [[files]]
                file = "mods/client.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "mods/server.pw.toml"
                hash = "%s"
                metafile = true
                """.formatted(directHash, HashUtil.sha256Hex(clientPwBytes), HashUtil.sha256Hex(serverPwBytes));

        IndexToml index = IndexTomlParser.parse(indexTomlText, pathPolicy);
        Map<String, byte[]> metaMap = Map.of(
                "/pack/mods/client.pw.toml", clientPwBytes,
                "/pack/mods/server.pw.toml", serverPwBytes
        );

        PackwizResolver resolver = new PackwizResolver(pathPolicy);
        List<PackFileSpec> specs = resolver.resolve(
                tempDir,
                URI.create("https://cdn.example.com/pack/pack.toml"),
                List.of(URI.create("https://mirror.example.com/pack")),
                index,
                (primary, mirrors, algo, expected) -> metaMap.get(primary.getRawPath())
        );

        assertEquals(2, specs.size());
        assertEquals("config/测试 (配置) 文件.toml", specs.get(0).relativePath());
        assertTrue(specs.get(0).preserve());
        assertTrue(specs.get(0).primaryUrl().toASCIIString().contains("%20"));
        assertTrue(specs.get(0).primaryUrl().toASCIIString().contains("%28"));
        assertEquals("mods/中文 模组 (1.0).jar", specs.get(1).relativePath());
    }

    @Test
    void rejectsTraversalPathInIndexToml() {
        String h = HashUtil.sha256Hex("x".getBytes(StandardCharsets.UTF_8));
        String bad = """
                hash-format = "sha256"
                [[files]]
                file = "../../evil.jar"
                hash = "%s"
                """.formatted(h);
        assertThrows(PackwizParseException.class, () -> IndexTomlParser.parse(bad, pathPolicy));
    }

    @Test
    void cacheBusterAppendsQueryCleanly() {
        URI plain = URI.create("https://cdn.example.com/pack/mods/a.jar");
        URI withQuery = URI.create("https://cdn.example.com/pack/mods/a.jar?token=xyz");
        assertEquals("https://cdn.example.com/pack/mods/a.jar?v=abcdef12",
                PackUrlEncoder.withCacheBuster(plain, "abcdef1234567890").toASCIIString());
        assertEquals("https://cdn.example.com/pack/mods/a.jar?token=xyz&v=abcdef12",
                PackUrlEncoder.withCacheBuster(withQuery, "abcdef1234567890").toASCIIString());
    }
}
