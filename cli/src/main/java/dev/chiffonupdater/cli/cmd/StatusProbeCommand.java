package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.status.MinecraftSlpClient;
import dev.chiffonupdater.core.status.SlpProbeConfig;
import dev.chiffonupdater.core.status.SlpStatusResult;

import java.io.PrintStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * {@code chiffon-updater-tools status-probe}: local pure-Java Minecraft SLP diagnostic command.
 */
public final class StatusProbeCommand {
    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--host",
            "--port",
            "--protocol",
            "--timeout-ms"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of("--json");

    private StatusProbeCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        String host = args.getRequired("--host").trim();
        int port = parseIntOption(args, "--port", 25565, 1, 65535);
        int protocol = parseIntOption(args, "--protocol", SlpProbeConfig.DEFAULT_PROTOCOL_VERSION, -1, 1_000_000);
        int timeoutMs = parseIntOption(args, "--timeout-ms", SlpProbeConfig.DEFAULT_CONNECT_TIMEOUT_MS,
                SlpProbeConfig.MIN_TIMEOUT_MS, SlpProbeConfig.MAX_TIMEOUT_MS);
        boolean asJson = args.hasFlag("--json");

        SlpProbeConfig cfg = SlpProbeConfig.defaults()
                .withTimeouts(timeoutMs, timeoutMs)
                .withProtocolVersion(protocol);
        SlpStatusResult result = new MinecraftSlpClient().probe(host, port, cfg);

        if (asJson) {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("reachable", JsonValue.JsonBoolean.of(result.reachable()));
            obj.put("online_players", JsonValue.JsonNumber.of(result.onlinePlayers()));
            obj.put("max_players", JsonValue.JsonNumber.of(result.maxPlayers()));
            obj.put("motd", new JsonValue.JsonString(result.motdPlain()));
            obj.put("version", new JsonValue.JsonString(result.versionName()));
            obj.put("protocol_version", JsonValue.JsonNumber.of(result.protocolVersion()));
            obj.put("latency_ms", JsonValue.JsonNumber.of(result.latencyMs()));
            obj.put("probed_at", new JsonValue.JsonString(result.probedAt().toString()));
            obj.put("error_code", new JsonValue.JsonString(result.errorCode().name()));
            out.println(JsonWriter.writePretty(new JsonValue.JsonObject(obj)));
        } else {
            out.println("Minecraft SLP Probe Result (" + host + ":" + port + "):");
            out.println("  reachable        : " + result.reachable());
            if (result.reachable()) {
                out.println("  players          : " + result.onlinePlayers() + " / " + result.maxPlayers());
                out.println("  version          : " + result.versionName() + " (protocol=" + result.protocolVersion() + ")");
                out.println("  latency_ms       : " + result.latencyMs());
                out.println("  motd             : " + result.motdPlain().replace("\n", " | "));
            } else {
                out.println("  error_code       : " + result.errorCode());
            }
        }

        if (!result.reachable()) {
            throw CliException.failure("Minecraft SLP probe unreachable: " + result.errorCode());
        }
    }

    private static int parseIntOption(CliArgs args, String opt, int defaultVal, int min, int max) {
        if (args.getOptional(opt).isEmpty()) {
            return defaultVal;
        }
        String raw = args.getOptional(opt).get().trim();
        try {
            int v = Integer.parseInt(raw);
            if (v < min || v > max) {
                throw CliException.usage("Option " + opt + " must be in [" + min + ", " + max + "], got " + v);
            }
            return v;
        } catch (NumberFormatException e) {
            throw CliException.usage("Invalid integer for " + opt + ": " + raw);
        }
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools status-probe --host <host> [--port 25565] [--protocol 767] [--timeout-ms 3000] [--json]

                Performs a pure Java 21 Minecraft Server List Ping (SLP) TCP probe for operator diagnostics.""";
    }
}
