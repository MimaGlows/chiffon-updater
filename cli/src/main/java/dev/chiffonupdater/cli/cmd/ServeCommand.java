package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.cdn.CdnSigner;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import dev.chiffonupdater.server.security.ClientIpResolver;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;

/**
 * {@code chiffon-updater-tools serve}: thin CLI runner invoking the embeddable {@link HandshakeServer#start()}
 * lifecycle without coupling {@link HandshakeServer} to {@code main()} or {@link System#exit(int)}.
 */
public final class ServeCommand {
    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--config",
            "--host",
            "--port",
            "--data-dir",
            "--key-id",
            "--public-key",
            "--channel",
            "--trusted-proxy",
            "--cdn-signer",
            "--cdn-config",
            "--cdn-secret-env",
            "--cdn-sign-param",
            "--cdn-time-param",
            "--cdn-hash-alg",
            "--cdn-ttl",
            "--cdn-time-format",
            "--cdn-header-name",
            "--cdn-path-prefix",
            "--bootstrap-file"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of();

    private ServeCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        HandshakeServer server = createServer(args, out);
        CountDownLatch stopLatch = new CountDownLatch(1);
        Thread shutdownHook = new Thread(() -> {
            server.stop(1);
            stopLatch.countDown();
        }, "chiffon-serve-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);

        server.start();
        try {
            stopLatch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            server.stop(0);
            try {
                Runtime.getRuntime().removeShutdownHook(shutdownHook);
            } catch (IllegalStateException ignored) {
            }
        }
    }

    /**
     * Builds a configured {@link HandshakeServer} from CLI options without blocking (useful for embedded callers/tests).
     */
    public static HandshakeServer createServer(CliArgs args, PrintStream out) throws IOException {
        ServerConfig config;
        Optional<Path> configPathOpt = args.getOptionalPath("--config");
        if (configPathOpt.isPresent()) {
            config = ServerConfig.loadJson(configPathOpt.get());
        } else {
            String host = args.getOptional("--host").orElse(ServerConfig.DEFAULT_BIND_HOST);
            int port = (int) args.getOptional("--port").map(ServeCommand::parsePort).orElse(ServerConfig.DEFAULT_PORT);
            Path dataDir = args.getOptionalPath("--data-dir").orElse(Path.of("./chiffon-server-data"));
            String channel = args.getOptional("--channel").orElse(null);

            List<String> keyIds = args.getAll("--key-id");
            List<String> pubKeys = args.getAll("--public-key");
            if (keyIds.isEmpty() || keyIds.size() != pubKeys.size()) {
                throw CliException.usage("Provide --config <server.json> OR matching --key-id <id> --public-key <b64-or-file> pairs");
            }
            List<TrustedKey> trustedKeys = new ArrayList<>(keyIds.size());
            for (int i = 0; i < keyIds.size(); i++) {
                String kid = KeyFiles.validateKeyId(keyIds.get(i));
                PublicKey pub = KeyFiles.readPublicKeyOrBase64(pubKeys.get(i));
                trustedKeys.add(TrustedKey.of(kid, pub));
            }

            Set<String> proxies = ClientIpResolver.DEFAULT_TRUSTED_PROXIES;
            List<String> cliProxies = args.getAll("--trusted-proxy");
            if (!cliProxies.isEmpty()) {
                proxies = new LinkedHashSet<>(cliProxies);
            }

            CdnSignerConfig cdnCfg = parseCdnSignerConfig(args);
            Path bootstrapFile = args.getOptionalPath("--bootstrap-file").orElse(null);
            config = ServerConfig.builder(dataDir, trustedKeys)
                    .bindHost(host)
                    .port(port)
                    .expectedChannel(channel)
                    .trustedProxies(proxies)
                    .cdnSignerConfig(cdnCfg)
                    .bootstrapFilePath(bootstrapFile)
                    .build();
        }

        CdnSigner signer = CdnSignerFactory.create(config.cdnSignerConfig());
        return new HandshakeServer(config, signer, Clock.systemUTC(), out);
    }

    public static CdnSignerConfig parseCdnSignerConfig(CliArgs args) throws IOException {
        Optional<Path> cdnCfgFile = args.getOptionalPath("--cdn-config");
        CdnSignerConfig base = CdnSignerConfig.none();
        if (cdnCfgFile.isPresent()) {
            base = CdnSignerConfig.fromJson(StrictJsonParser.parseObject(Files.readAllBytes(cdnCfgFile.get())));
        }
        String type = args.getOptional("--cdn-signer").orElse(base.type());
        String secretEnv = args.getOptional("--cdn-secret-env").orElse(base.secretEnv());
        String signParam = args.getOptional("--cdn-sign-param").orElse(base.signParam());
        String timeParam = args.getOptional("--cdn-time-param").orElse(base.timeParam());
        String hashAlg = args.getOptional("--cdn-hash-alg").orElse(base.hashAlgorithm());
        long ttl = args.getOptionalPositiveLong("--cdn-ttl").orElse(base.ttlSeconds());
        String timeFormat = args.getOptional("--cdn-time-format").orElse(base.timeFormat());
        String headerName = args.getOptional("--cdn-header-name").orElse(base.headerName());
        String pathPrefix = args.getOptional("--cdn-path-prefix").orElse(base.pathPrefix());

        return new CdnSignerConfig(
                type,
                secretEnv,
                base.directSecret(),
                pathPrefix,
                signParam,
                timeParam,
                hashAlg,
                ttl,
                timeFormat,
                base.messageTemplate(),
                base.encoding(),
                base.useExpiryTimestamp(),
                base.uid(),
                base.randLength(),
                base.payloadOrder(),
                headerName,
                base.timeHeaderName(),
                base.tokenFormat()
        );
    }

    private static int parsePort(String raw) {
        try {
            int p = Integer.parseInt(raw.trim());
            if (p < 0 || p > 65535) {
                throw CliException.usage("Invalid --port: " + raw);
            }
            return p;
        } catch (NumberFormatException e) {
            throw CliException.usage("Invalid integer for --port: " + raw);
        }
    }

    public static String usage() {
        return """
                Usage:
                  chiffon-updater-tools serve --config <server-config.json>
                  chiffon-updater-tools serve --key-id <id> --public-key <b64-or-pubfile> [--host 127.0.0.1] [--port 8080] [--data-dir <dir>] [cdn options]

                Starts the embeddable Java 21 HandshakeServer (defaults to 127.0.0.1 loopback behind Nginx/Caddy HTTPS).""";
    }
}
