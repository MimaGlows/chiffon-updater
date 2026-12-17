package dev.chiffonupdater.mod.client.ui.compat;

import net.minecraft.client.gui.components.EditBox;
import net.minecraft.util.FormattedCharSequence;

import java.util.function.BiFunction;
import java.util.function.Consumer;

/**
 * Stonecutter-preprocessed {@link EditBox} helper isolating 26.1+ removals/renames
 * ({@code setFilter} removal and {@code setFormatter} -&gt; {@code addFormatter}).
 */
public final class UiWidgetCompat {
    private UiWidgetCompat() {
    }

    public static void configureDigitsOnlyEditBox(EditBox box, Consumer<String> onDigitsChanged) {
        if (box == null) {
            return;
        }
        //? if >=26.1 {
        /*box.setResponder(raw -> {
            String safe = raw == null ? "" : raw;
            String digits = sanitizeDigits(safe);
            if (!digits.equals(safe)) {
                box.setValue(digits);
                return;
            }
            if (onDigitsChanged != null) {
                onDigitsChanged.accept(digits);
            }
        });
        *///?} else {
        box.setFilter(s -> s.isEmpty() || s.chars().allMatch(Character::isDigit));
        if (onDigitsChanged != null) {
            box.setResponder(onDigitsChanged);
        }
        //?}
    }

    public static void setEditBoxFormatter(EditBox box, BiFunction<String, Integer, FormattedCharSequence> formatter) {
        if (box == null || formatter == null) {
            return;
        }
        //? if >=26.1 {
        /*box.addFormatter(formatter::apply);
        *///?} else {
        box.setFormatter(formatter);
        //?}
    }

    private static String sanitizeDigits(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (Character.isDigit(c)) {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
