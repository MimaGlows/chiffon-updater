package dev.chiffonupdater.core.manifest;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Localized announcement title and Markdown body from {@code release.json} (§12.2).
 */
public record AnnouncementContent(Map<String, String> title, Map<String, String> body) {
    public AnnouncementContent {
        title = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(title, "title")));
        body = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(body, "body")));
    }

    public Optional<String> titleFor(String locale) {
        if (locale != null && title.containsKey(locale)) {
            return Optional.of(title.get(locale));
        }
        if (title.containsKey("en_us")) {
            return Optional.of(title.get("en_us"));
        }
        return title.values().stream().findFirst();
    }

    public Optional<String> bodyFor(String locale) {
        if (locale != null && body.containsKey(locale)) {
            return Optional.of(body.get(locale));
        }
        if (body.containsKey("en_us")) {
            return Optional.of(body.get("en_us"));
        }
        return body.values().stream().findFirst();
    }
}
