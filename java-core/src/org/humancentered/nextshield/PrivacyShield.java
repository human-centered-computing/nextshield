package org.humancentered.nextshield;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.util.regex.Pattern;

/** Local-only privacy pilot. A trusted host must verify credentials before supplying an actor. */
public final class PrivacyShield {
    public enum Mode {
        NORMAL, DEEP;
        public static Mode parse(String input) {
            if (input == null || input.equals("normal")) return NORMAL;
            if (input.equals("deep")) return DEEP;
            throw failure("invalid_mode");
        }
    }
    public enum ActorType { USER, SERVICE }
    public record Actor(ActorType type, String tenant, String subject) {
        public Actor {
            if (type == null || !validIdentity(tenant) || !validIdentity(subject)) {
                throw failure("unauthorized");
            }
        }
    }
    /** Only a trusted adapter should construct this boundary. Null means denied. */
    @FunctionalInterface public interface Authenticate { Actor verify(String credential); }

    public record EncodeResult(String maskedText, String receipt, Mode mode) {
        @Override public String toString() { return "EncodeResult[redacted]"; }
    }

    private static final int MAX_ENCODE = 16_000, MAX_DECODE = 48_000;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern TOKEN = Pattern.compile("\\[NS_PII_[A-F0-9]{32}_[0-9]{4}\\]");
    private record Rule(String kind, Pattern pattern, int priority) {}
    private record Span(int start, int end, String kind, int priority) {}
    private record Masked(String text, Map<String,String> values) {}

    private final Authenticate authenticator;
    private final SecretKeySpec key;

    /** The host supplies a dedicated secret and obtains identity from verified authentication only. */
    public PrivacyShield(Authenticate authenticator, byte[] receiptKey) {
        this.authenticator = Objects.requireNonNull(authenticator);
        if (receiptKey == null || receiptKey.length < 32) throw failure("invalid_configuration");
        this.key = new SecretKeySpec(receiptKey, "HmacSHA256");
    }

    public EncodeResult encode(String credential, String original, List<String> terms, String mode) {
        Actor actor = authorize(credential);
        Mode effective = Mode.parse(mode);
        byte[] nonce = randomBytes(16);
        Masked result = mask(original, terms, effective, nonce);
        String receipt = Base64.getUrlEncoder().withoutPadding().encodeToString(
            ByteBuffer.allocate(48).put(nonce).put(signature(actor, effective, nonce, original, result.text())).array());
        return new EncodeResult(result.text(), receipt, effective);
    }

    void requireSanitizeAccess(String credential) { authorize(credential); }

    /** One-way rule-based redaction: does not create identifiers, mappings or restoration proof. */
    public String sanitize(String credential, String original, Mode mode) {
        authorize(credential);
        if (mode == null) throw failure("invalid_mode");
        validateInput(original, List.of());
        var out = new StringBuilder();
        int at = 0, count = 0;
        for (Span span : find(original, List.of(), mode)) {
            if (++count > 500) throw failure("mask_capacity");
            out.append(original, at, span.start()).append("[NS_REDACTED]");
            at = span.end();
        }
        out.append(original, at, original.length());
        if (out.length() > MAX_DECODE) throw failure("mask_capacity");
        return out.toString();
    }

    public String restore(String credential, String original, String masked, String processed,
                          List<String> terms, String mode, String receipt) {
        Actor actor = authorize(credential);
        Mode effective = Mode.parse(mode);
        if (original == null || original.length() > MAX_ENCODE || masked == null || masked.length() > MAX_DECODE
                || processed == null || processed.length() > MAX_DECODE || receipt == null || receipt.length() != 64) {
            throw failure("invalid_request");
        }
        byte[] proof;
        try { proof = Base64.getUrlDecoder().decode(receipt); }
        catch (IllegalArgumentException ignored) { throw failure("invalid_receipt"); }
        if (proof.length != 48) throw failure("invalid_receipt");
        byte[] nonce = Arrays.copyOf(proof,16);
        if (!MessageDigest.isEqual(Arrays.copyOfRange(proof,16,48),
                signature(actor,effective,nonce,original,masked))) throw failure("invalid_receipt");
        Masked verified = mask(original,terms,effective,nonce);
        if (!verified.text().equals(masked)) throw failure("mask_mismatch");

        var matcher = TOKEN.matcher(processed);
        var out = new StringBuilder();
        var seen = new HashSet<String>();
        int at = 0;
        while (matcher.find()) {
            String plain = processed.substring(at, matcher.start());
            String value = verified.values().get(matcher.group());
            if (plain.contains("[NS_PII_") || value == null || !seen.add(matcher.group())) {
                throw failure("unverified_placeholder");
            }
            out.append(plain).append(value);
            at = matcher.end();
        }
        String tail = processed.substring(at);
        if (tail.contains("[NS_PII_") || seen.size() != verified.values().size()) {
            throw failure("unverified_placeholder");
        }
        return out.append(tail).toString();
    }

    private static void validateInput(String original, List<String> terms) {
        if (original == null || original.isEmpty() || original.length() > MAX_ENCODE ||
            original.contains("[NS_PII_") || terms == null || terms.size() > 50 ||
            terms.stream().anyMatch(t -> t == null || t.length() < 2 || t.length() > 250 || t.isBlank())) {
            throw failure("invalid_input");
        }
    }

    private static Masked mask(String original, List<String> terms, Mode mode, byte[] nonce) {
        validateInput(original, terms);
        String prefix = "[NS_PII_" + HexFormat.of().withUpperCase().formatHex(nonce) + "_";
        var values = new HashMap<String,String>();
        var out = new StringBuilder();
        int at = 0;
        for (Span s : find(original, terms, mode)) {
            if (values.size() >= 500) throw failure("mask_capacity");
            String token = prefix + String.format(Locale.ROOT, "%04d", values.size() + 1) + "]";
            values.put(token, original.substring(s.start(),s.end()));
            out.append(original,at,s.start()).append(token);
            at = s.end();
        }
        out.append(original,at,original.length());
        if (out.length() > MAX_DECODE) throw failure("mask_capacity");
        return new Masked(out.toString(),values);
    }

    private byte[] signature(Actor actor, Mode mode, byte[] nonce, String original, String masked) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            mac.update(nonce);
            for (String item : List.of("nextshield-stateless-v1",actor.type().name(),actor.tenant(),
                                       actor.subject(),mode.name(),original,masked)) {
                if (!StandardCharsets.UTF_8.newEncoder().canEncode(item)) throw failure("invalid_text_encoding");
                byte[] bytes = item.getBytes(StandardCharsets.UTF_8);
                mac.update(ByteBuffer.allocate(4).putInt(bytes.length).array());
                mac.update(bytes);
            }
            return mac.doFinal();
        } catch (java.security.GeneralSecurityException ignored) {
            throw new IllegalStateException("receipt_failure");
        }
    }

    private Actor authorize(String credential) {
        if (credential == null || credential.isBlank() || credential.length() > 16384) {
            throw failure("unauthorized");
        }
        Actor actor;
        try { actor = authenticator.verify(credential); }
        catch (RuntimeException ex) { throw failure("unauthorized"); }
        if (actor == null) throw failure("unauthorized");
        return actor;
    }

    private static List<Span> find(String text, List<String> manualTerms, Mode mode) {
        var candidates = new ArrayList<Span>();
        collect(text, NORMAL_RULES, candidates);
        if (mode == Mode.DEEP) collect(text, DEEP_RULES, candidates);
        for (String term : manualTerms) {
            var matcher = Pattern.compile(Pattern.quote(term), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE).matcher(text);
            while (matcher.find()) candidates.add(new Span(matcher.start(), matcher.end(), "CUSTOM", 200));
        }
        candidates.sort(Comparator.comparingInt(Span::start).thenComparingInt(Span::end));
        var selected = new ArrayList<Span>();
        for (Span s : candidates) {
            if (!selected.isEmpty() && s.start() < selected.get(selected.size() - 1).end()) {
                var previous = selected.remove(selected.size() - 1);
                var best = s.priority() > previous.priority() ? s : previous;
                selected.add(new Span(previous.start(), Math.max(previous.end(), s.end()), best.kind(), best.priority()));
            } else selected.add(s);
        }
        return selected;
    }

    private static void collect(String text, List<Rule> rules, List<Span> out) {
        for (Rule rule : rules) {
            var match = rule.pattern().matcher(text);
            while (match.find()) {
                int group = match.groupCount() > 0 ? 1 : 0;
                int start = match.start(group), end = match.end(group);
                if (start < 0) continue;
                while (start < end && Character.isWhitespace(text.charAt(start))) start++;
                while (end > start && Character.isWhitespace(text.charAt(end - 1))) end--;
                if (start < end) out.add(new Span(start, end, rule.kind(), rule.priority()));
            }
        }
    }

    private static Rule rule(String kind, String expression, int priority, int flags) {
        return new Rule(kind, Pattern.compile(expression, flags | Pattern.UNICODE_CHARACTER_CLASS), priority);
    }

    private static boolean validIdentity(String s) { return s != null && !s.isBlank() && s.length() <= 256; }
    private static IllegalArgumentException failure(String code) { return new IllegalArgumentException(code); }
    private static byte[] randomBytes(int n) { byte[] bytes = new byte[n]; RANDOM.nextBytes(bytes); return bytes; }

    private static final List<Rule> NORMAL_RULES = List.of(
        rule("EMAIL", "(?<![\\w.+-])[\\w.+-]+@[\\w.-]+\\.[A-Za-z]{2,}(?!\\w)", 100, 0),
        rule("IBAN", "(?<!\\w)TR\\s*\\d{2}(?:[\\s-]*\\d){22}(?!\\w)", 100, 2),
        rule("NATIONAL_ID", "(?<!\\d)[1-9]\\d{10}(?!\\d)", 95, 0),
        rule("PHONE", "(?<!\\d)(?:\\+90[\\s.-]?|0090[\\s.-]?|0)?5\\d{2}[\\s.-]?\\d{3}[\\s.-]?\\d{2}[\\s.-]?\\d{2}(?!\\d)", 90, 0),
        rule("PHONE", "(?<!\\w)\\+\\d{1,3}(?:[ .-]?\\d){8,12}(?!\\d)", 90, 0),
        rule("DATE_OF_BIRTH", "(?im)\\b(?:doğum tarihi|date of birth|geburtsdatum)\\s*[:=]\\s*(\\d{1,4}[./-]\\d{1,2}[./-]\\d{2,4})", 90, 0),
        rule("IPV4", "(?<![\\w.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![\\w.])", 70, 0),
        rule("CREDIT_CARD", "(?<!\\d)(?:\\d[ -]?){13,19}(?!\\d)", 65, 0),
        rule("API_KEY", "(?im)\\b(?:api[_ -]?key|client[_ -]?secret|access[_ -]?token|password|parola|şifre)\\s*[:=]\\s*[\"\\x27]?([^\\s\"\\x27,;]{6,})", 95, 0),
        rule("PERSON", "(?im)^\\s*(?:adı\\s*soyadı|ad\\s*soyad|full\\s*name|name\\s*and\\s*surname|isim\\s*soyisim)\\s*[:=]\\s*([^\\r\\n;]{3,100})", 85, 0),
        rule("ADDRESS", "(?im)^\\s*(?:ikamet\\s*adres[ıi]|açık\\s*adres|address|ev\\s*adresi)\\s*[:=]\\s*([^\\r\\n]{5,180})", 85, 0)
    );
    private static final List<Rule> DEEP_RULES = List.of(
        rule("AFFILIATION", "^[ \\t]*(?:kurum üyeliği|üyelik|kurum bağı|institutional affiliation|affiliation|membership)[ \\t]*[:=][ \\t]*([^\\r\\n;]{1,160})", 90, 74),
        rule("PERSON", "^\\s*(?:name|first name|last name|surname|given name|ad|soyad|nom|prénom|nombre|apellido)\\s*[:=][ \\t]*([^\\r\\n;]{1,140})", 85, 10),
        rule("IDENTIFIER", "\\b(?:passport(?:[ _-]?(?:number|no))?|tax[ _-]?id|patient[ _-]?id|medical[ _-]?record[ _-]?(?:number|no)|employee[ _-]?id|student[ _-]?id|pasaport(?:[ _-]?no)?|vergi[ _-]?(?:numarası|no))\\b[ \\t]*[:=][ \\t]*(?:\"[^\"\\r\\n]{1,128}\"|[^\\r\\n;,]{1,128})", 91, 2),
        rule("ADDRESS", "^\\s*(?:billing address|shipping address|postal address|mailing address|adres|teslimat adresi)\\s*[:=][ \\t]*([^\\r\\n]{1,220})", 86, 10),
        rule("PHONE", "\\b(?:mobile|phone|telephone|telefon|cep telefonu)\\s*[:=][ \\t]*([+\\d(][\\d(). +\\t-]{4,35}(?:[ \\t]*(?:ext\\.?|x)[ \\t]*\\d{1,8})?)", 90, 2),
        rule("CREDENTIAL", "\\bbearer[ \\t]+([A-Za-z0-9._~+/-]{8,2048}={0,3})", 105, 2),
        rule("PRIVATE_KEY", "-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\\s\\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|\\Z)", 110, 0),
        rule("DATE_OF_BIRTH", "\\b(?:dob|birthdate|geburtstag|fecha de nacimiento)\\s*[:=][ \\t]*([^\\r\\n;,]{1,60})", 90, 2)
    );
}
