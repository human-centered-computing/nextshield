package org.humancentered.nextshield;

public class TypedSanitizerTest {
    private static final PrivacyShield SHIELD = new PrivacyShield(
            credential -> "allowed".equals(credential)
                    ? new PrivacyShield.Actor(PrivacyShield.ActorType.SERVICE, "test", "fixture") : null,
            new byte[32]);
    private static final String PROFILE = "nextvoice-feedback-json-v1";
    private static int checks;

    static void check(boolean ok) {
        if (!ok) throw new AssertionError("control " + (checks + 1));
        checks++;
    }
    static void reject(Runnable r) {
        try {
            r.run();
        } catch (IllegalArgumentException expected) { checks++; return; }
        throw new AssertionError("expected rejection");
    }
    static String json(String body) {
        return TypedSanitizer.sanitize(SHIELD, "allowed", "nextvoice", PROFILE, "strict", "JSON", body).body();
    }
    public static void main(String[] args) {
        check(json("""
                {"kind":"SUGGESTION","title":"Fixture Human","description":"an unlabeled fictional name",
                "userId":13215,"name@example.invalid":"data","extra":{"token":"sample"}}
                """).equals("""
                {"kind":"SUGGESTION","title":"[NS_REDACTED]","description":"[NS_REDACTED]"}"""));
        check(json("""
                {"kind":"synthetic person","title":5353,"description":false,"elsewhere":[null, -12.4e+8]}
                """).equals("{}"));
        check(json("{\"title\":\"\\\"Quoted\\\", and escaped \\uD834\\uDD1E\"}").equals("{\"title\":\"[NS_REDACTED]\"}"));
        reject(() -> json("{\"title\":\"A\",\"title\":\"B\"}"));
        reject(() -> json("{\"title\":\"A\",\"titl\\u0065\":\"B\"}"));
        reject(() -> json("{\"ignored\":{\"a\":1,\"a\":null}}"));
        reject(() -> json("{\"title\":\"\\uD834\"}"));
        reject(() -> json("{\"title\":\"\\uDD1E\"}"));
        reject(() -> json("{\"title\":\"\\u１２３４\"}"));
        reject(() -> json("{\"unknown\":02}"));
        reject(() -> json("{\"unknown\":-01}"));
        reject(() -> json("{\"unknown\":+5}"));
        reject(() -> json("{\"unknown\":3.}"));
        reject(() -> json("{\"unknown\":3e}"));
        reject(() -> json("{\"unknown\":3e-}"));
        reject(() -> json("{\"unknown\":[1,]}"));
        reject(() -> json("{\"unknown\":false,}"));
        reject(() -> json("{} {}"));
        reject(() -> json("[]"));
        reject(() -> json("{\"ignored\":"+"[".repeat(12)+"0"+"]".repeat(12)+"}"));
        reject(() -> json("{\"ignored\":["+"0,".repeat(513)+"0]}"));
        reject(() -> json("{\"title\":\""+"x".repeat(161)+"\"}"));
        reject(() -> json("{\"description\":\""+"x".repeat(10_001)+"\"}"));
        reject(() -> json("{\"ignored\":\""+"x".repeat(16_001)+"\"}"));
        reject(() -> TypedSanitizer.sanitize(SHIELD, "allowed", "nextorg", PROFILE, "strict", "JSON", "{}"));
        reject(() -> TypedSanitizer.sanitize(SHIELD, "allowed", "", PROFILE, "strict", "JSON", "{}"));
        reject(() -> TypedSanitizer.sanitize(SHIELD, "allowed", "nextvoice", "fixture-json-v1", "strict", "JSON", "{}"));
        reject(() -> TypedSanitizer.sanitize(SHIELD, "allowed", "nextvoice", PROFILE, "normal", "JSON", "{}"));
        reject(() -> TypedSanitizer.sanitize(SHIELD, "allowed", "nextvoice", PROFILE, "strict", "TEXT", "{}"));
        reject(() -> TypedSanitizer.sanitize(SHIELD, "denied", "nextvoice", PROFILE, "strict", "JSON", "{}"));
        var text = TypedSanitizer.sanitize(SHIELD, "allowed", "nextvoice",
                "nextvoice-feedback-text-v1", "strict", "TEXT", "name@example.invalid");
        check(text.contentType().equals("text/plain; charset=utf-8"));
        check(text.body().equals("[NS_REDACTED]"));
        check(text.toString().equals("Result[redacted]"));
        System.out.println("NextShield typed sanitizer synthetic controls passed: " + checks);
    }
}
