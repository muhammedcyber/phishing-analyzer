"""Arayüzde 'Örnek yükle' butonları için hazır test verileri (tamamen uydurma)."""

ORNEK_LINKLER = {
    "Sahte banka": "http://garanti-bbva-guvenlik.xyz/hesap/dogrula?id=88213",
    "Harf hilesi": "https://www.paypa1.com/signin",
    "IP + @ hilesi": "http://www.google.com@203.0.113.12/login",
    "Gerçek site": "https://www.turkiye.gov.tr",
}

ORNEK_EPOSTA_SAHTE = """From: "e-Devlet Kapisi" <bildirim@edevlet-destek.top>
Reply-To: destek@edevlet-yardim.example
Return-Path: <bounce@mailer.example>
To: kullanici@example.com
Subject: ACIL: Hesabiniz 24 saat icinde askiya alinacak
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=mailer.example; dkim=none; dmarc=fail
Content-Type: text/html; charset="utf-8"

<p>Sayın vatandaşımız,</p>
<p>Hesabınızda olağandışı bir giriş tespit edildi. 24 saat içinde doğrulamazsanız
hesabınız askıya alınacaktır.</p>
<p>Lütfen TC kimlik numaranızı ve şifrenizi aşağıdaki bağlantıdan hemen doğrulayın:</p>
<p><a href="http://edevlet-dogrulama.top/giris">https://www.turkiye.gov.tr/giris</a></p>
<p>e-Devlet Kapısı</p>
"""

ORNEK_EPOSTA_GERCEK = """From: "GitHub" <noreply@github.com>
To: kullanici@example.com
Subject: Your weekly digest
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=github.com; dkim=pass; dmarc=pass
Content-Type: text/plain; charset="utf-8"

Hi,

Here is what happened in your repositories this week.
View it on GitHub: https://github.com/notifications
"""

ORNEK_KARGO_SMS = """PTT: Paketiniz adres eksikliği nedeniyle depoda bekliyor. 24 saat içinde teslimat ücretini ödemezseniz iade edilecektir: http://ptt-kargo-teslimat.xyz/odeme
"""

ORNEK_NORMAL_SMS = """Merhaba, yarınki toplantı saat 14.00'e alındı. Notları akşam paylaşırım, görüşürüz.
"""

ORNEK_EPOSTA_FATURA = """From: "Turkcell Fatura" <fatura@turkcell-odeme.top>
Reply-To: muhasebe@fatura-destek.example
To: kullanici@example.com
Subject: Odenmemis faturaniz bulunmaktadir
Authentication-Results: mx.example.com; spf=softfail; dkim=none; dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="sinir"

--sinir
Content-Type: text/plain; charset="utf-8"

Sayın müşterimiz, ödenmemiş faturanız ekte yer almaktadır. Hattınızın kapanmaması için hemen inceleyin.

--sinir
Content-Type: application/octet-stream; name="fatura.pdf.exe"
Content-Disposition: attachment; filename="fatura.pdf.exe"

Bu bir test ekidir, zararli icerik yoktur.
--sinir--
"""

ORNEK_METIN = """Tebrikler! Trendyol çekilişinde 5.000 TL hediye çeki kazandınız. Ödülünüzü almak için son gün bugün. Kart numaranızı girerek kargo ücretini ödeyin: https://bit.ly/trendy0l-hediye
"""
