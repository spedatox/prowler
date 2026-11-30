# PROWLER yapılandırma kılavuzu

## Ayarları hazırlama ve uygulama

1. Yönetim konsolunu açın. Demo için adres `http://localhost:8081/admin` ve demo yönetici hesabı **Selin Demir**’dir.
2. Üst menüde **TR**, ardından **Ayarlar** seçeneğini seçin. Ağ adlarını, kullanıcı adı kurallarını, Entra uygulama bilgilerini, sunucu adreslerini ve oturum sürelerini formdan düzenleyin.
3. **Ayarları doğrula ve indir** düğmesini seçin. Sunucudaki `.env` dosyasını yedekleyin ve aynı adlı satırları indirilen dosyadaki satırlarla değiştirin. İlk kurulumda `.env.example` dosyasını `.env` olarak kopyalayın ve dosya izinlerini `chmod 600 .env` ile sınırlandırın.
4. Demo için `docker compose up -d --wait`, HTTPS laboratuvar kurulumu için `docker compose -f docker-compose.yml -f compose.tls.yml up -d --wait` çalıştırın. İndirme tek başına çalışan hizmeti değiştirmez.

## Microsoft Entra ID

- Kurum kiracısında tek kiracılı bir Web uygulaması kaydedin. **Dizin (kiracı) kimliği** ve **Uygulama (istemci) kimliği** değerlerini Ayarlar ekranına girin.
- Portal adresine `/auth/callback`, yönetim adresine `/admin/callback` ekleyerek iki HTTPS Web yönlendirme URI’sini kaydedin.
- **Token configuration** bölümünden `acct` isteğe bağlı talebini **ID token** türüne ekleyin. Bu talep yoksa veya kullanıcı misafir ise oturum açma reddedilir.
- İstemci gizli anahtarını sunucudaki `.env` dosyasına `PROWLER_CLIENT_SECRET` olarak ekleyin. Ayarlar ekranı ve indirme gizli anahtarı içermez.
- Yönetici atamak için `kiracı-kimliği:nesne-kimliği` çiftlerini virgülle ayırın veya yapılandırdığınız Entra uygulama rolünü yöneticilere atayın.
- Uygulama kaydı tamamlandığında önce yönetim konsolundan yetkili bir kurum hesabını ve misafir reddini deneyin. WS6008 üzerinden canlı ağ yetkilendirmesi, denetleyici protokolü doğrulanana kadar kapalıdır.

Ayrıntılar için [Entra uygulama kaydı](ENTRA.md) ve [Ruijie laboratuvar kılavuzuna](RUIJIE.md) bakın.
