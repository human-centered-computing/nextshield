import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;
import java.util.regex.Pattern;
import org.humancentered.nextshield.PrivacyShield;

public class ShieldDemo {
    private static final String FIXTURE = "E-posta: iletisim@ornek.invalid\nKurum üyeliği: Örnek Eğitim Birimi\nTeslimat adresi: Örnek Sokak, 10";
    private static final Pattern TOKEN = Pattern.compile("\\[NS_PII_[A-F0-9]{32}_[0-9]{4}\\]");
    private static String html(String s) {
        return s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;");
    }
    private static String visible(String s) {
        return TOKEN.matcher(html(s)).replaceAll("<mark>[MASKELENDİ]</mark>");
    }
    public static void main(String[] args) throws Exception {
        byte[] key = new byte[32]; new SecureRandom().nextBytes(key);
        var shield = new PrivacyShield(c -> "demo".equals(c)
            ? new PrivacyShield.Actor(PrivacyShield.ActorType.SERVICE,"synthetic-lab","demo") : null, key);
        var normal = shield.encode("demo", FIXTURE, List.of(), "normal").maskedText();
        var deep = shield.encode("demo", FIXTURE, List.of(), "deep").maskedText();
        if (normal.contains("iletisim@ornek.invalid") || !normal.contains("Örnek Eğitim Birimi")
            || deep.contains("Örnek Eğitim Birimi") || deep.contains("Örnek Sokak")) {
            throw new IllegalStateException("Synthetic masking did not match expectations");
        }
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1",0), 4);
        int port = server.getAddress().getPort();
        String head = """
        <!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>NextShield · Java pilotu</title>
        <style>
        *{box-sizing:border-box}body{margin:0;background:#101920;color:#eff6fa;font:16px/1.6 system-ui,sans-serif}
        main{max-width:980px;margin:auto;padding:48px 22px}h1{font-size:clamp(36px,7vw,64px);letter-spacing:-.05em;margin:4px 0}
        h2{font-size:18px;margin:0 0 12px}.tag{color:#a0edc7;font-weight:700}.sub{color:#bccbd5;margin:0 0 28px}
        .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:14px}
        article{background:#17252f;border:1px solid #3a505e;border-radius:14px;padding:18px}
        pre{white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.8 system-ui,sans-serif;margin:0}
        mark{background:#a0edc7;border-radius:3px;color:#12291f;font-weight:700;padding:1px 4px}
        footer{margin-top:22px;color:#bccbd5;font-size:14px}
        </style><main><div class="tag">YEREL DEMO · YALNIZ SENTETİK VERİ</div>
        <h1>NextShield</h1><p class="sub">Aynı örnek metin, Java maskeleme motorunda iki ayrı modda işlendi.</p><div class="grid">
        """;
        String page = head + "<article><h2>Örnek metin</h2><pre>" + html(FIXTURE)
          + "</pre></article><article><h2>Normal filtre</h2><pre>" + visible(normal)
          + "</pre></article><article><h2>Derin filtre</h2><pre>" + visible(deep)
          + "</pre></article></div><footer>Java kaynağı: 2927a7d. Köşeli etiketler okunması için kısaltıldı. Bu önizleme metin kabul etmez, dış hizmet çağırmaz ve mevcut NextLife veya NextAI’a bağlı değildir.</footer></main></html>";
        byte[] body = page.getBytes(StandardCharsets.UTF_8);
        server.createContext("/nextshield", x -> {
            try {
                if (!x.getRequestMethod().equals("GET") || !x.getRequestURI().toString().equals("/nextshield")
                    || !("nextlife.localhost:"+port).equals(x.getRequestHeaders().getFirst("Host"))) {
                    x.sendResponseHeaders(404,-1); return;
                }
                var headers=x.getResponseHeaders();
                headers.set("Content-Type","text/html; charset=utf-8");
                headers.set("Cache-Control","no-store");
                headers.set("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'");
                headers.set("X-Content-Type-Options","nosniff");
                x.sendResponseHeaders(200,body.length); x.getResponseBody().write(body);
            } finally { x.close(); }
        });
        server.start();
        System.out.println("http://nextlife.localhost:"+port+"/nextshield");
    }
}
