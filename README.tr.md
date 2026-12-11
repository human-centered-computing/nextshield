[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield — NextLife kişisel veri koruma geçidi

**Durum:** Çalıştırılabilir prototip; üretime hazır değil.

- **Arayüz:** Metni maskele, manuel hassas değer ekle, sonucu kontrol et ve yapay zekâ yanıtındaki işaretleri geri çöz.
- **API:** NextAI harici yapay zekâya çıkmadan önce metni maskeleyip cevabı kurum içinde geri çözebilir. Eşleştirme yalnızca kurum içi bellekte tutulur; oturum 15 dakika sonra sona erer.
- **Çalıştırma:** `cp .env.example .env` ile gizli anahtarı tanımla; `docker compose up --build -d`; `http://127.0.0.1:8188/`.
- **Önemli:** Kurallı maskeleme tüm kişisel verileri garantiyle bulmaz. İnsan kontrolü gerekir; NextAI'nin CONFIDENTIAL/RESTRICTED sınırlamaları korunur.
- Kurumun gerçek arayüzü için NextID/NextRole ve sunucu tarafı kullanıcı oturum geçidi gereklidir. Bu pilot arayüz sadece geliştirme içindir.

Detaylar için [English README](README.md); geliştirilmiş kaynak arayüz [pii-shield](https://github.com/human-centered-computing/pii-shield).


**API:** `POST /api/v1/encode` · `POST /api/v1/decode` · `DELETE /api/v1/sessions/{session_id}`.

## NextLife entegrasyonu — yerel pilot

Modül, NextLife ortak kabuğunda ve dört dilli arayüzünde `/nextshield` yolundadır. Tarayıcı istekleri `nextshield-api` hedefli RS256 NextID erişim belirteci, yapılandırılan `institution_id` ve tam `nextshield.view` rolünü gerektirir. `NEXTSHIELD_ISSUER`, `NEXTSHIELD_JWKS_URL`, `NEXTSHIELD_INSTITUTION_ID` ayarlanır. Ortak servis anahtarı yalnızca güvenilir NextAI çağrılarında kullanılır; tarayıcıya gönderilmez. Maskeleme, geri yükleme ve silme oturum sahibine bağlıdır. Başka kullanıcı veya servis, oturum anahtarlarını bilse de kullanıcının verilerini geri yükleyemez. [NextConfig dağıtımı](https://github.com/human-centered-computing/nextconfig/tree/main/harran.edu.tr/NextShield). Metin tespiti eksik olabilir; üretim onayı değildir.

PII-Shield arayüz incelemesiyle TXT/CSV/TSV/MD içe aktarma, seçili metni elle maskeleme, yalnızca oturum sahibine açık özel sözlük ve üç adımlı akış eklendi. Kod ve varlıklar kopyalanmadan bağımsız uygulandı. [Referans sürüm](https://github.com/human-centered-computing/pii-shield/tree/23e10f7275a1f0491b7ec5aecc97c40d1456e709). PDF/DOCX/UDF/OCR ve NER planlanmıştır. Sözlük dış modele gönderilmez ve bu arayüzde kalıcı kaydedilmez.
