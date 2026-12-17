package dev.chiffonupdater.client.port;

import java.text.MessageFormat;
import java.util.Map;
import java.util.Objects;

/**
 * Pure-Java translation lookup port shielding {@code :client-common} from Minecraft's {@code Component.translatable}.
 */
public interface TranslationProvider {
    String translate(String key, Object... args);

    boolean hasKey(String key);

    static TranslationProvider inMemory(Map<String, String> dictionary) {
        Map<String, String> copy = Map.copyOf(Objects.requireNonNull(dictionary, "dictionary"));
        return new TranslationProvider() {
            @Override
            public String translate(String key, Object... args) {
                String template = copy.getOrDefault(key, key);
                if (args == null || args.length == 0) {
                    return template;
                }
                try {
                    return String.format(template, args);
                } catch (RuntimeException ignored) {
                    try {
                        return MessageFormat.format(template, args);
                    } catch (RuntimeException ignoredAgain) {
                        return template;
                    }
                }
            }

            @Override
            public boolean hasKey(String key) {
                return key != null && copy.containsKey(key);
            }
        };
    }

    static TranslationProvider passthrough() {
        return new TranslationProvider() {
            @Override
            public String translate(String key, Object... args) {
                return key == null ? "" : key;
            }

            @Override
            public boolean hasKey(String key) {
                return false;
            }
        };
    }
}
