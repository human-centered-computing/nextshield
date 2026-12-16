# NextShield Java yerel kabulü

- Ana çalışma kopyası: bu depo. Önizleme `./java-core/demo/start.sh` komutuyla buradaki `PrivacyShield.java` dosyasından derlenir.
- Tarayıcı adresi `http://nextlife.localhost:<port>/nextshield`. Port Terminal'de gösterilir. Var olan NextLife ağ geçidi veya oturum yetkileri değiştirilmez.
- Örnek sentetiktir. Normal kip e-postayı, derin kip ayrıca kurum üyeliği ve teslimat adresini maskeler. Önizleme veri girişi veya yükleme kabul etmez.
- Java-only kaynak sürümü `2927a7d`: çekirdek 17 sentetik kontrol; bağımsız, ağsız Docker doğrulamasında 12 mTLS ve yalıtım kontrolü geçti. Bu sonuç yerel AMD64 imajına aittir, yayımlanmış bir GHCR sürümü değildir.
- NextAI uyumluluk adayı ayrı bir NextAI çalışma kopyasında Java hizmetiyle sentetik sınandı. Gerçek sağlayıcı, var olan NextLife kurulumu, kurum verileri veya kullanıcı girişleri kullanılmadı. NextSetup’a otomatik kurulum ve açılış yetkisi bu kanıtla verilmez.
