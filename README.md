# 🎣 Phishing Analizörü

![Phishing Analizörü ana sayfası](gorseller/1-ana-sayfa.png)

Şüpheli linkleri ve e-postaları inceleyip **0–100 arası risk skoru** veren, sonucu da **yapay zeka ile sade Türkçe** olarak açıklayan bir güvenlik aracı.

> Kural motoru *ne* olduğunu bulur, yapay zeka *neden* tehlikeli olduğunu anlatır.

## Özellikler

**Link analizi**
- Marka taklidi tespiti (`garanti-bbva-guvenlik.xyz`)
- Harf hilesi tespiti (`paypa1.com`, `g00gle.com`, `rnicrosoft.com`)
- IP adresli linkler ve `@` hilesi (`google.com@203.0.113.12`)
- Punycode / Unicode taklidi (`xn--`, Kiril harfiyle yazılmış `аpple.com`)
- Şüpheli uzantılar (`.xyz`, `.top`, `.tk` …) ve link kısaltıcılar
- HTTPS, port, subdomain sayısı, link uzunluğu kontrolleri
- *(İsteğe bağlı)* Yönlendirme zinciri ve alan adı yaşı (WHOIS)

**E-posta analizi**
- SPF / DKIM / DMARC sonuçları
- `From`, `Reply-To` ve `Return-Path` uyuşmazlığı
- Gönderen adı ile alan adı uyuşmazlığı ("e-Devlet" adı, `.top` adresi)
- Görünen link ile gerçek link farkı (HTML)
- Aciliyet dili, hassas bilgi talebi, ödül vaadi (Türkçe + İngilizce, büyük harfli ve Türkçe karaktersiz yazım dahil)
- Tehlikeli ve çift uzantılı ekler (`fatura.pdf.exe`)

**Yapay zeka açıklaması**
- **Ollama** ile tamamen yerel çalışabilir: e-posta içeriği bilgisayardan çıkmaz
- AI'ya ulaşılamazsa kural tabanlı açıklamaya otomatik geçer

## Mimari

```
Girdi (link / e-posta)
        │
        ▼
analyzer.py  ──►  13 link kontrolü + başlık ve içerik kontrolleri
        │
        ▼
Risk skoru (0-100) + bulgular
        │
        ▼
ai_explainer.py  ──►  LLM: Karar / Neden? / Ne yapmalısın?
        │
        ▼
app.py (Streamlit arayüzü)
```

![Örnek analiz sonucu](gorseller/2-analiz-sonucu.png)

## Kurulum

Python 3.10 veya üstü gerekir.

```bash
git clone https://github.com/muhammedcyber/phishing-analyzer.git
cd phishing-analyzer
pip install -r requirements.txt
```

### Yerel yapay zeka (önerilen, ücretsiz)

1. [ollama.com](https://ollama.com) adresinden Ollama'yı kur
2. Türkçesi iyi bir model indir:
   ```bash
   ollama pull qwen2.5:7b
   ```

### Çalıştır

```bash
py -m streamlit run app.py
```

Tarayıcıda `http://localhost:8501` açılır. Arayüzdeki örnek butonlarıyla hemen deneyebilirsin.

## Skorlama

| Skor | Sonuç |
|------|-------|
| 0–24 | Güvenli görünüyor |
| 25–59 | Şüpheli |
| 60–100 | Tehlikeli |

Her bulgu ağırlığına göre puan ekler (ör. harf hilesi +60, SPF başarısız +20, HTTP +10).

## Testler

```bash
pip install pytest
python -m pytest -q
```

Testler sahte ve gerçek örneklerin skorlarını, büyük harfli Türkçe metinleri, bozuk linkleri ve harf hilelerini denetler. `test-mesajlari/` klasöründe arayüzde elle denenebilecek örnekler vardır.

## Sınırlamalar

- Kural tabanlıdır: bilinen işaretleri arar, yeni ve iyi hazırlanmış bir saldırıyı kaçırabilir.
- Marka listesi sınırlıdır; listede olmayan bir kurumun taklidi yalnızca diğer işaretlerden anlaşılır.
- Google Forms gibi güvenilir bir site üzerinde hazırlanmış sahte sayfaları ayırt edemez.
- SPF, DKIM ve DMARC sonuçları e-postanın başlığından okunur, yeniden doğrulanmaz.

## Yol haritası

- [ ] VirusTotal / Google Safe Browsing API entegrasyonu
- [x] `.eml` dosyası yükleme
- [x] İnceleme geçmişi ve indirilebilir rapor
- [ ] Etiketli veri setiyle ML sınıflandırıcı (URL özellikleri + Random Forest)
- [ ] Tarayıcı eklentisi

## Uyarı

Sonuçlar otomatik üretilir ve kesin değildir. Şüpheli durumlarda kurumun resmi kanallarından doğrulama yap. Örnek veriler tamamen uydurmadır; örneklerdeki adresleri tarayıcıda açma. Adı geçen markalarla bir bağlantısı yoktur.

## Lisans

© 2026 **Muhammed Sakzeki**. Tüm hakları saklıdır. Kod incelenebilir ve kişisel olarak denenebilir; yazılı izin olmadan kopyalanamaz, değiştirilemez, dağıtılamaz veya başka bir projede kullanılamaz. Ayrıntılar: [LICENSE](LICENSE)
