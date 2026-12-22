package org.humancentered.nextshield;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** Versioned, reviewed policies. Module is bound by the adapter, never selected by a request. */
final class TypedSanitizer {
    private static final String FEEDBACK_TEXT = "nextvoice-feedback-text-v1";
    private static final String FEEDBACK_JSON = "nextvoice-feedback-json-v1";
    private static final Set<String> FEEDBACK_KINDS = Set.of(
            "PROBLEM", "SUGGESTION", "REQUEST", "COMPLAINT", "OBJECTION", "OTHER", "APPRECIATION", "THANKS");
    private static final Set<String> FEEDBACK_FIELDS = Set.of("kind", "title", "description");

    record Result(String body, String contentType) {
        @Override public String toString() { return "Result[redacted]"; }
    }

    static Result sanitize(PrivacyShield shield, String credential, String boundModule,
                           String profile, String mode, String format, String text) {
        if (!"nextvoice".equals(boundModule) || !"strict".equals(mode)) throw invalid();
        if (FEEDBACK_TEXT.equals(profile) && "TEXT".equals(format)) {
            return new Result(shield.sanitize(credential, text, PrivacyShield.Mode.DEEP), "text/plain; charset=utf-8");
        }
        if (!FEEDBACK_JSON.equals(profile) || !"JSON".equals(format)) throw invalid();
        shield.requireSanitizeAccess(credential);
        var fields = new Json(text).readObject();
        var out = new LinkedHashMap<String, String>();
        String kind = fields.get("kind");
        if (kind != null && FEEDBACK_KINDS.contains(kind)) out.put("kind", kind);
        projectText(fields, out, "title", 160);
        projectText(fields, out, "description", 10_000);
        var result = new StringBuilder("{");
        for (var entry : out.entrySet()) {
            if (result.length() > 1) result.append(',');
            quote(result, entry.getKey());
            result.append(':');
            quote(result, entry.getValue());
        }
        return new Result(result.append('}').toString(), "application/json; charset=utf-8");
    }

    private static void projectText(Map<String, String> fields, Map<String, String> output,
                                    String key, int max) {
        String text = fields.get(key);
        if (text == null) return;
        if (text.length() > max) throw invalid();
        // In a structured sharing profile, arbitrary text is never represented as safe
        // after a regex pass. Keep only its shape, not its value or length.
        output.put(key, "[NS_REDACTED]");
    }

    // Keys are reserved literals; string output is always JSON-escaped by construction.
    private static void quote(StringBuilder output, String value) {
        output.append('"');
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch == '"' || ch == '\\') output.append('\\').append(ch);
            else if (ch < 0x20) {
                output.append("\\u00").append(Character.forDigit(ch >> 4, 16)).append(Character.forDigit(ch & 15, 16));
            } else output.append(ch);
        }
        output.append('"');
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("sanitizer_input_not_allowed");
    }

    /** Bounded RFC 8259 grammar; only registered top-level strings are retained for projection. */
    private static final class Json {
        private final String input;
        private final Map<String, String> kept = new LinkedHashMap<>();
        private int at, values;

        Json(String input) {
            if (input == null || input.length() > 16_000) throw invalid();
            this.input = input;
        }

        Map<String, String> readObject() {
            ws();
            object(1, true);
            ws();
            if (at != input.length()) throw invalid();
            return kept;
        }

        private void object(int depth, boolean top) {
            if (depth > 8) throw invalid();
            charExpected('{');
            if (take('}')) return;
            var names = new HashSet<String>();
            do {
                if (names.size() >= 128) throw invalid();
                String name = string();
                if (!names.add(name)) throw invalid();
                charExpected(':');
                String value = value(depth);
                if (top && value != null && FEEDBACK_FIELDS.contains(name)) kept.put(name, value);
            } while (take(','));
            charExpected('}');
        }

        private String value(int depth) {
            if (++values > 512 || depth > 8) throw invalid();
            ws();
            return switch (peek()) {
                case '"' -> string();
                case '{' -> { object(depth + 1, false); yield null; }
                case '[' -> {
                    if (depth >= 8) throw invalid();
                    at++;
                    if (!take(']')) {
                        do { value(depth + 1); } while (take(','));
                        charExpected(']');
                    }
                    yield null;
                }
                case 't' -> { literal("true"); yield null; }
                case 'f' -> { literal("false"); yield null; }
                case 'n' -> { literal("null"); yield null; }
                default -> { number(); yield null; }
            };
        }

        private void number() {
            if (peek() == '-') at++;
            if (peek() == '0') at++;
            else digits();
            if (peek() == '.') { at++; digits(); }
            if (peek() == 'e' || peek() == 'E') {
                at++;
                if (peek() == '+' || peek() == '-') at++;
                digits();
            }
        }

        private void digits() {
            int start = at;
            while (peek() >= '0' && peek() <= '9') at++;
            if (start == at) throw invalid();
        }

        private void literal(String token) {
            if (!input.startsWith(token, at)) throw invalid();
            at += token.length();
        }

        private String string() {
            charExpected('"');
            var text = new StringBuilder();
            while (at < input.length()) {
                char ch = input.charAt(at++);
                if (ch == '"') {
                    for (int i = 0; i < text.length(); i++) {
                        char c = text.charAt(i);
                        if (Character.isHighSurrogate(c)) {
                            if (++i >= text.length() || !Character.isLowSurrogate(text.charAt(i))) throw invalid();
                        } else if (Character.isLowSurrogate(c)) throw invalid();
                    }
                    return text.toString();
                }
                if (ch < 0x20) throw invalid();
                if (ch != '\\') { text.append(ch); continue; }
                if (at == input.length()) throw invalid();
                text.append(switch (input.charAt(at++)) {
                    case '"', '\\', '/' -> input.charAt(at - 1);
                    case 'b' -> '\b';
                    case 'f' -> '\f';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case 't' -> '\t';
                    case 'u' -> unicode();
                    default -> throw invalid();
                });
            }
            throw invalid();
        }

        private char unicode() {
            int value = 0;
            for (int i = 0; i < 4; i++) {
                char ch = peek();
                if (ch > 127) throw invalid();
                int digit = Character.digit(ch, 16);
                if (digit < 0) throw invalid();
                value = value * 16 + digit;
                at++;
            }
            return (char) value;
        }

        private char peek() { return at < input.length() ? input.charAt(at) : '\0'; }
        private void ws() {
            while (peek() == ' ' || peek() == '\n' || peek() == '\r' || peek() == '\t') at++;
        }
        private boolean take(char c) {
            ws();
            if (peek() != c) return false;
            at++;
            return true;
        }
        private void charExpected(char c) { if (!take(c)) throw invalid(); }
    }
}
