package org.humancentered.nextshield;

import com.sun.net.httpserver.*;
import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.nio.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.*;

/** Internal API for one explicit service principal. Do not route to public ingress. */
public final class InternalApi {
    private static final int MAX_BODY = 1_000_000;
    private static final String MASK = "/v1/mask", SANITIZE = "/v1/sanitize", RESTORE = "/v1/restore", HEALTH = "/v1/health";
    private final byte[] pin;
    private final PrivacyShield shield;
    private final String sanitizeModule;

    InternalApi(byte[] pin, byte[] receiptKey, String tenant, String subject, String sanitizeModule) {
        if (!Set.of("", "nextvoice").contains(sanitizeModule)) throw new IllegalArgumentException();
        this.sanitizeModule = sanitizeModule;
        this.pin = pin.clone();
        var actor = new PrivacyShield.Actor(PrivacyShield.ActorType.SERVICE, tenant, subject);
        shield = new PrivacyShield(credential ->
            MessageDigest.isEqual(this.pin, HexFormat.of().parseHex(credential)) ? actor : null, receiptKey);
    }

    void handle(HttpExchange raw) {
        try (raw) {
            var x = (HttpsExchange) raw;
            var h = x.getResponseHeaders();
            h.set("Content-Type", "text/plain; charset=utf-8");
            h.set("Cache-Control", "no-store");
            h.set("X-Content-Type-Options", "nosniff");
            var uri = x.getRequestURI();
            var path = uri.getRawPath();
            if (uri.getRawQuery() != null || !Set.of(MASK, SANITIZE, RESTORE, HEALTH).contains(path)) {
                send(x, 404, "NOT_FOUND"); return;
            }
            String method = x.getRequestMethod();
            if (!(path.equals(HEALTH) ? method.equals("GET") : method.equals("POST"))) {
                h.set("Allow", path.equals(HEALTH) ? "GET" : "POST");
                send(x, 405, "METHOD_NOT_ALLOWED"); return;
            }
            // A valid chain alone is insufficient: bind to the exact authorized leaf.
            var cert = (X509Certificate) x.getSSLSession().getPeerCertificates()[0];
            var fingerprint = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
            if (!MessageDigest.isEqual(pin, fingerprint)) { send(x, 403, "FORBIDDEN"); return; }
            if (path.equals(HEALTH)) { send(x, 200, "OK"); return; }
            var ht = x.getRequestHeaders();
            if (ht.containsKey("Origin") || ht.containsKey("Content-Encoding")) {
                send(x, 415, "UNSUPPORTED_MEDIA"); return;
            }
            if (!List.of("application/x-www-form-urlencoded").equals(ht.get("Content-Type"))) {
                send(x, 415, "UNSUPPORTED_MEDIA"); return;
            }
            int limit = path.equals(SANITIZE) ? 262_144 : MAX_BODY;
            byte[] bytes = x.getRequestBody().readNBytes(limit + 1);
            try {
                if (bytes.length > limit) { send(x, 413, "REQUEST_TOO_LARGE"); return; }
                var form = parse(bytes);
                var cred = HexFormat.of().formatHex(fingerprint);
                var mode = form.get("mode");
                if (path.equals(SANITIZE)) {
                    if (form.keySet().equals(Set.of("text", "mode", "format", "profile"))) {
                        var result = TypedSanitizer.sanitize(shield, cred, sanitizeModule,
                                form.get("profile"), mode, form.get("format"), form.get("text"));
                        h.set("Content-Type", result.contentType());
                        h.set("X-NextShield-Mode", mode);
                        h.set("X-NextShield-Profile", form.get("profile"));
                        send(x, 200, result.body());
                        return;
                    }
                    if (!form.keySet().equals(Set.of("text", "mode"))) throw new IllegalArgumentException();
                    var chosen = switch (mode) {
                        case "normal" -> PrivacyShield.Mode.NORMAL;
                        case "strict" -> PrivacyShield.Mode.DEEP;
                        default -> throw new IllegalArgumentException();
                    };
                    var result = shield.sanitize(cred, form.get("text"), chosen);
                    h.set("X-NextShield-Mode", mode);
                    send(x, 200, result);
                    return;
                }
                mode = mode == null || mode.equals("normal") ? "normal" : mode.equals("strict") ? "deep" : "";
                if (path.equals(MASK)) {
                    if (!Set.of("text", "mode").containsAll(form.keySet())) throw new IllegalArgumentException();
                    var result = shield.encode(cred, form.get("text"), List.of(), mode);
                    h.set("X-NextShield-Receipt", result.receipt());
                    h.set("X-NextShield-Mode", mode.equals("deep") ? "strict" : "normal");
                    send(x, 200, result.maskedText());
                } else {
                    if (!Set.of("original", "masked", "processed", "mode", "receipt").containsAll(form.keySet()))
                        throw new IllegalArgumentException();
                    send(x, 200, shield.restore(cred, form.get("original"), form.get("masked"),
                        form.get("processed"), List.of(), mode, form.get("receipt")));
                }
            } catch (IllegalArgumentException ex) {
                send(x, 422, "REQUEST_NOT_VERIFIED");
            } catch (IllegalStateException ex) {
                send(x, 503, "SHIELD_UNAVAILABLE");
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } catch (IOException | GeneralSecurityException | RuntimeException ignored) {
            // Disconnect without recording headers, exception text, or content.
        }
    }

    private static Map<String, String> parse(byte[] bytes) {
        var fields = new HashMap<String, String>();
        for (String part : new String(bytes, StandardCharsets.ISO_8859_1).split("&", -1)) {
            int eq = part.indexOf('=');
            if (eq < 1 || fields.size() >= 5) throw new IllegalArgumentException();
            String name = part.substring(0, eq);
            byte[] output = new byte[part.length() - eq - 1];
            int length = 0;
            for (int i = eq + 1; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c == '%') {
                    if (i + 2 >= part.length()) throw new IllegalArgumentException();
                    int hi = Character.digit(part.charAt(++i), 16);
                    int lo = Character.digit(part.charAt(++i), 16);
                    if (hi < 0 || lo < 0) throw new IllegalArgumentException();
                    output[length++] = (byte) ((hi << 4) | lo);
                } else {
                    if (c < 0x21 || c >= 0x7f) throw new IllegalArgumentException();
                    output[length++] = (byte) (c == '+' ? ' ' : c);
                }
            }
            try {
                String value = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(output, 0, length)).toString();
                if (fields.putIfAbsent(name, value) != null) throw new IllegalArgumentException();
            } catch (CharacterCodingException ex) {
                throw new IllegalArgumentException();
            } finally {
                Arrays.fill(output, (byte) 0);
            }
        }
        return fields;
    }

    private static void send(HttpExchange x, int status, String text) throws IOException {
        byte[] body = text.getBytes(StandardCharsets.UTF_8);
        try {
            x.sendResponseHeaders(status, body.length);
            x.getResponseBody().write(body);
        } finally { Arrays.fill(body, (byte) 0); }
    }

    private static String required(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) throw new IllegalArgumentException();
        return v;
    }
    private static KeyStore store(String name, char[] password) throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(Path.of(required(name)))) { store.load(in, password); }
        return store;
    }
    private static char[] password(String name) throws Exception {
        return Files.readString(Path.of(required(name)), StandardCharsets.UTF_8).stripTrailing().toCharArray();
    }
    static HttpsServer listen(InetSocketAddress address, SSLContext tls, InternalApi api) throws IOException {
        var server = HttpsServer.create(address, 8);
        server.setHttpsConfigurator(new HttpsConfigurator(tls) {
            @Override public void configure(HttpsParameters params) {
                var p = tls.getDefaultSSLParameters();
                p.setProtocols(new String[]{"TLSv1.3"});
                p.setNeedClientAuth(true);
                params.setSSLParameters(p);
            }
        });
        server.createContext("/", api::handle);
        var pool = new ThreadPoolExecutor(4, 4, 0, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(16), new ThreadPoolExecutor.AbortPolicy());
        server.setExecutor(pool);
        return server;
    }

    public static void main(String[] args) {
        try {
            java.util.logging.Logger.getLogger("com.sun.net.httpserver").setLevel(java.util.logging.Level.OFF);
            java.util.logging.Logger.getLogger("sun.net.httpserver").setLevel(java.util.logging.Level.OFF);
            System.setProperty("sun.net.httpserver.maxReqTime", "10");
            System.setProperty("sun.net.httpserver.maxRspTime", "10");
            var keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            char[] kp = password("NEXTSHIELD_KEYSTORE_PASSWORD_FILE");
            char[] tp = password("NEXTSHIELD_TRUSTSTORE_PASSWORD_FILE");
            try {
                keys.init(store("NEXTSHIELD_KEYSTORE_FILE", kp), kp);
                trust.init(store("NEXTSHIELD_TRUSTSTORE_FILE", tp));
            } finally { Arrays.fill(kp, '\0'); Arrays.fill(tp, '\0'); }
            var ssl = SSLContext.getInstance("TLS");
            ssl.init(keys.getKeyManagers(), trust.getTrustManagers(), null);
            byte[] pin = HexFormat.of().parseHex(required("NEXTSHIELD_CLIENT_SHA256"));
            if (pin.length != 32) throw new IllegalArgumentException();
            byte[] rk;
            try (var in = Files.newInputStream(Path.of(required("NEXTSHIELD_RECEIPT_KEY_FILE")))) {
                rk = in.readNBytes(33);
            }
            if (rk.length != 32) throw new IllegalArgumentException();
            var api = new InternalApi(pin, rk, required("NEXTSHIELD_TENANT"), required("NEXTSHIELD_SUBJECT"),
                    System.getenv().getOrDefault("NEXTSHIELD_SANITIZE_MODULE", ""));
            Arrays.fill(rk, (byte) 0);
            int port = Integer.parseInt(System.getenv().getOrDefault("NEXTSHIELD_PORT", "8443"));
            if (port < 1024 || port > 65535) throw new IllegalArgumentException();
            String addr = System.getenv().getOrDefault("NEXTSHIELD_BIND", "127.0.0.1");
            listen(new InetSocketAddress(addr, port), ssl, api).start();
        } catch (Exception ex) {
            System.err.println("NEXTSHIELD_STARTUP_FAILED");
            System.exit(1);
        }
    }
}
