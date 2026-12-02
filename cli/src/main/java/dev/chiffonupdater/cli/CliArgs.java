package dev.chiffonupdater.cli;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;

/**
 * Zero-dependency command-line option parser supporting {@code --flag value},
 * {@code --flag=value}, repeatable value flags, and boolean switches.
 */
public final class CliArgs {
    private final Map<String, List<String>> options;
    private final Set<String> flags;
    private final List<String> positionals;

    private CliArgs(Map<String, List<String>> options, Set<String> flags, List<String> positionals) {
        this.options = options;
        this.flags = flags;
        this.positionals = positionals;
    }

    public static CliArgs parse(String[] args, Set<String> booleanFlags) {
        Set<String> boolSet = booleanFlags == null ? Set.of() : booleanFlags;
        Map<String, List<String>> options = new LinkedHashMap<>();
        Set<String> flags = new LinkedHashSet<>();
        List<String> positionals = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            String token = args[i];
            if (token == null) {
                continue;
            }
            if ("-h".equals(token) || "--help".equals(token)) {
                flags.add("--help");
                continue;
            }
            if (token.startsWith("--")) {
                int eq = token.indexOf('=');
                if (eq > 0) {
                    String name = token.substring(0, eq);
                    String value = token.substring(eq + 1);
                    if (boolSet.contains(name)) {
                        if ("true".equalsIgnoreCase(value)) {
                            flags.add(name);
                        } else if (!"false".equalsIgnoreCase(value)) {
                            throw CliException.usage("Invalid boolean value for " + name + ": " + value);
                        }
                    } else {
                        options.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
                    }
                } else if (boolSet.contains(token)) {
                    flags.add(token);
                } else {
                    if (i + 1 >= args.length) {
                        throw CliException.usage("Missing value for option " + token);
                    }
                    String value = args[++i];
                    options.computeIfAbsent(token, k -> new ArrayList<>()).add(value);
                }
            } else {
                positionals.add(token);
            }
        }

        return new CliArgs(
                Collections.unmodifiableMap(options),
                Collections.unmodifiableSet(flags),
                List.copyOf(positionals)
        );
    }

    public boolean hasHelp() {
        return flags.contains("--help");
    }

    public boolean hasFlag(String name) {
        return flags.contains(name);
    }

    public List<String> positionals() {
        return positionals;
    }

    public void rejectUnknownOptions(Set<String> allowedValueOptions, Set<String> allowedBooleanFlags) {
        for (String key : options.keySet()) {
            if (!allowedValueOptions.contains(key)) {
                throw CliException.usage("Unknown option: " + key);
            }
        }
        for (String flag : flags) {
            if (!"--help".equals(flag) && !allowedBooleanFlags.contains(flag)) {
                throw CliException.usage("Unknown flag: " + flag);
            }
        }
        if (!positionals.isEmpty()) {
            throw CliException.usage("Unexpected positional argument: " + positionals.get(0));
        }
    }

    public Optional<String> getOptional(String name) {
        List<String> values = options.get(name);
        if (values == null || values.isEmpty()) {
            return Optional.empty();
        }
        if (values.size() > 1) {
            throw CliException.usage("Option " + name + " may only be specified once");
        }
        String val = values.get(0);
        if (val == null || val.isBlank()) {
            throw CliException.usage("Option " + name + " must not be blank");
        }
        return Optional.of(val);
    }

    public Optional<String> getOptionalRaw(String name) {
        List<String> values = options.get(name);
        if (values == null || values.isEmpty()) {
            return Optional.empty();
        }
        if (values.size() > 1) {
            throw CliException.usage("Option " + name + " may only be specified once");
        }
        return Optional.ofNullable(values.get(0));
    }

    public String getRequired(String name) {
        return getOptional(name)
                .orElseThrow(() -> CliException.usage("Missing required option: " + name));
    }

    public List<String> getAll(String name) {
        List<String> values = options.get(name);
        return values == null ? List.of() : List.copyOf(values);
    }

    public Optional<Path> getOptionalPath(String name) {
        return getOptional(name).map(Path::of);
    }

    public Path getRequiredPath(String name) {
        return Path.of(getRequired(name));
    }

    public OptionalLong getOptionalPositiveLong(String name) {
        Optional<String> raw = getOptional(name);
        if (raw.isEmpty()) {
            return OptionalLong.empty();
        }
        try {
            long parsed = Long.parseLong(raw.get().trim());
            if (parsed <= 0L) {
                throw CliException.usage("Option " + name + " must be a positive integer, got: " + raw.get());
            }
            return OptionalLong.of(parsed);
        } catch (NumberFormatException e) {
            throw CliException.usage("Invalid integer for option " + name + ": " + raw.get());
        }
    }
}
