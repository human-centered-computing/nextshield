[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield

NextShield, metni maskeleyen ve yalnız doğrulanmış işaretleri kurum içinde geri açan bir Java 17 servisidir. İsteklere ait eşleştirmeleri saklamaz, dış yapay zekâ sağlayıcılarına bağlanmaz. Maskeleme, anonimlik garantisi değildir.

- **Derleme:** `docker build -t nextshield-java:local .`
- **Çalıştırma:** `.env.example` dosyasını `.env` olarak kopyalayın. Yetkili tek servis kimliğini ve gizli dosya dizinini ayarladıktan sonra `docker compose up --build -d` komutunu kullanın.
- **Erişim:** Docker ana makineye port açmaz. Kurum içindeki yetkili çağıran kendi istemci sertifikasını sunar. Servisin hazır olduğunu aynı çağıranın `GET /v1/health` sonucu doğrular.
- **Geçiş:** Tarayıcı için NextID bağlantısı ve NextAI’nin yeni çağrı biçimi bu pakete dahil değildir. Bunlar, servis kesilince korunan isteklerin engellendiği ve geri dönüş yolu doğrulanmadan mevcut Harran kurulumunu değiştirmeyin.

[Gizli dosyalar ve kurum içi API](java-core/README.md) · [Tehdit modeli](docs/THREAT-MODEL.md)
