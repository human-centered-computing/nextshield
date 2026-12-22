[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield

NextShield, metni maskeleyen ve yalnız doğrulanmış işaretleri kurum içinde geri açan bir Java 17 servisidir. İsteklere ait eşleştirmeleri saklamaz, dış yapay zekâ sağlayıcılarına bağlanmaz. Maskeleme, anonimlik garantisi değildir.

- **Derleme:** `docker build -t nextshield-java:local .`
- **Çalıştırma:** `.env.example` dosyasını `.env` olarak kopyalayın. Yetkili tek servis kimliğini ve gizli dosya dizinini ayarladıktan sonra `docker compose up --build -d` komutunu kullanın.
- **Erişim:** Docker ana makineye port açmaz. Kurum içindeki yetkili çağıran kendi istemci sertifikasını sunar. Servisin hazır olduğunu aynı çağıranın `GET /v1/health` sonucu doğrular.
- **Geçiş:** Tarayıcı için NextID bağlantısı ve NextAI’nin yeni çağrı biçimi bu pakete dahil değildir. Bunlar, servis kesilince korunan isteklerin engellendiği ve geri dönüş yolu doğrulanmadan mevcut Harran kurulumunu değiştirmeyin.

[Gizli dosyalar ve kurum içi API](java-core/README.md) · [Tehdit modeli](docs/THREAT-MODEL.md)

- **Tek yönlü maskeleme:** Yetkili iç servis, `/v1/sanitize` uç noktasına veri ve `normal` veya `strict` seçimini yollar; yalnız dönüşü kullanır. Geri açma makbuzu veya eşleştirmesi dönmez. Tanınmayan kişisel bilgiler kalabilir; bu çıktı anonimlik kanıtı değildir.
- **Teknik kayıt:** NextLog’a serbest metin göndermek yerine [NextShield tanı politikası](policies/README.md) kullanılır.

NextVoice pilotu, yetkili servis kimliğine bağlı `nextvoice-feedback-text-v1` ve `nextvoice-feedback-json-v1` tiplerini destekler. JSON yalnız sabit alan dizilimini ve izinli geri bildirim kategorisini korur; metin alanları sabit işaretle değiştirilir, dinamik anahtarlar ve kişisel kimlikler çıktıya alınmaz. Modüller yeni tipleri çalışma anında değil, NextShield politika sürümüyle ekler.
