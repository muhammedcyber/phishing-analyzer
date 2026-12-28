"""
Phishing Analizörü - analiz motoru
Link (URL) ve e-posta içeriğini kural tabanlı kontrollerle inceler,
0-100 arası bir risk skoru ve Türkçe bulgular üretir.
"""

import html
import ipaddress
import re
import unicodedata
from email import message_from_string
from email.header import decode_header, make_header
from email.utils import parseaddr
from urllib.parse import urljoin, urlparse

# ----------------------------------------------------------------------------
# Sabit listeler
# ----------------------------------------------------------------------------

# Taklit edilmesi sık görülen markalar ve gerçek alan adları
MARKALAR = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "google.com.tr", "gmail.com", "youtube.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"],
    "amazon": ["amazon.com", "amazon.com.tr"],
    "netflix": ["netflix.com"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com", "fb.com"],
    "whatsapp": ["whatsapp.com"],
    "edevlet": ["turkiye.gov.tr"],
    "turkiye": ["turkiye.gov.tr"],
    "ptt": ["ptt.gov.tr", "pttavm.com"],
    "garanti": ["garantibbva.com.tr", "garantibbvayatirim.com.tr"],
    "ziraat": ["ziraatbank.com.tr", "ziraatkatilim.com.tr"],
    "halkbank": ["halkbank.com.tr"],
    "vakifbank": ["vakifbank.com.tr"],
    "denizbank": ["denizbank.com"],
    "kuveytturk": ["kuveytturk.com.tr"],
    "isbank": ["isbank.com.tr"],
    "akbank": ["akbank.com"],
    "yapikredi": ["yapikredi.com.tr"],
    "turkcell": ["turkcell.com.tr"],
    "vodafone": ["vodafone.com.tr"],
    "trendyol": ["trendyol.com"],
    "hepsiburada": ["hepsiburada.com"],
    "sahibinden": ["sahibinden.com"],
    "yemeksepeti": ["yemeksepeti.com"],
}

# İçinde marka adı geçmesi normal olan bilinen siteler (ör. github.com/google)
GUVENILIR_SITELER = {
    "github.com", "gitlab.com", "wikipedia.org", "linkedin.com", "stackoverflow.com",
    "medium.com", "reddit.com", "x.com", "turkiyefinans.com.tr", "apply.com",
}

# Yalnızca yetkili kurumlara verilen uzantılar: marka taklidi kontrolü yapılmaz
KISITLI_UZANTILAR = (".gov.tr", ".edu.tr", ".k12.tr", ".bel.tr", ".pol.tr", ".tsk.tr")

# Kısa oldukları için başka kelimelerin içinde de geçebilen marka adları
# (ör. "thisbank" içinde "isbank"): yalnızca kelime başında aranır
KELIME_ICINDE_ARANMAYAN = {"isbank", "akbank"}

# Latin harflerine benzeyen Kiril ve Yunan harfleri (homograf saldırısı)
BENZER_HARFLER = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l", "к": "k", "т": "t", "м": "m", "н": "h",
    "в": "b", "α": "a", "ο": "o", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t",
})

# İki parçalı uzantılar (ör. site.com.tr -> kayıtlı alan "site.com.tr")
IKI_PARCALI_UZANTILAR = {
    "com.tr", "gov.tr", "org.tr", "net.tr", "edu.tr", "k12.tr", "bel.tr",
    "co.uk", "org.uk", "com.br", "com.au", "co.jp",
}

SUPHELI_UZANTILAR = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click",
    "link", "rest", "country", "kim", "work", "support", "live", "icu", "buzz",
}

KISALTICILAR = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc",
}

LINK_KELIMELERI = [
    "login", "signin", "verify", "update", "secure", "account", "banking",
    "confirm", "password", "giris", "dogrula", "guncelle", "hesap", "sifre",
    "odeme", "iade", "kargo",
]

ACIL_IFADELER = [
    "acil", "hemen", "son gün", "24 saat", "askıya alın", "kapatılacak",
    "bloke", "doğrulamazsanız", "iptal edilecek", "son uyarı", "derhal",
    "urgent", "immediately", "suspended", "within 24 hours", "final notice",
    "verify your account", "unusual activity", "olağandışı",
]

HASSAS_TALEPLER = [
    "şifre", "parola", "kart numara", "kart bilgi", "cvv", "son kullanma", "tc kimlik",
    "sms kodu", "doğrulama kodu", "password", "credit card", "ssn",
    "bank details", "iban",
]

ODUL_IFADELERI = [
    "kazandınız", "tebrikler", "hediye", "ödül", "çekiliş", "iade tutarı",
    "you won", "congratulations", "gift card", "prize", "refund",
]

TEHLIKELI_EKLER = (
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar",
    ".iso", ".img", ".html", ".htm", ".docm", ".xlsm", ".pptm", ".lnk", ".hta",
)

# ----------------------------------------------------------------------------
# Yardımcı fonksiyonlar
# ----------------------------------------------------------------------------

def _birlesik_isaretsiz(metin: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFC", metin) if not unicodedata.combining(c))


def _turkcesiz(metin: str) -> str:
    """şifre -> sifre, askıya -> askiya"""
    return metin.translate(str.maketrans("çğıöşü", "cgiosu"))


def metin_bicimleri(metin: str) -> tuple:
    """Aynı metnin küçük harfli üç biçimi: Türkçe (I -> ı), İngilizce (I -> i) ve
    Türkçe harfsiz. Python'un lower() fonksiyonu 'İ' ve 'I' harflerini Türkçe
    kurala göre çevirmediği için BÜYÜK HARFLİ mesajlar başka türlü gözden kaçar."""
    metin = _birlesik_isaretsiz(metin).replace("İ", "i")
    turkce = metin.replace("I", "ı").lower()
    ingilizce = metin.lower()
    return turkce, ingilizce, _turkcesiz(ingilizce)


def ifadeleri_bul(metin: str, ifadeler: list) -> list:
    """Listedeki ifadelerden metinde (kelime başında) geçenleri döndürür."""
    turkce, ingilizce, sade = metin_bicimleri(metin)
    bulunan = []
    for ifade in ifadeler:
        kalip = r"(?<!\w)" + re.escape(ifade)
        if re.search(kalip, turkce) or re.search(kalip, ingilizce):
            bulunan.append(ifade)
        elif _turkcesiz(ifade) != ifade and re.search(r"(?<!\w)" + re.escape(_turkcesiz(ifade)), sade):
            bulunan.append(ifade)
    return bulunan


def levenshtein(a: str, b: str) -> int:
    """İki kelime arasındaki düzenleme mesafesi (kaç harf farklı).
    Yan yana iki harfin yer değiştirmesi (gogole) tek hata sayılır."""
    iki_onceki, onceki = [], list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        simdiki = [i]
        for j, cb in enumerate(b, 1):
            deger = min(onceki[j] + 1, simdiki[j - 1] + 1, onceki[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                deger = min(deger, iki_onceki[j - 2] + 1)
            simdiki.append(deger)
        iki_onceki, onceki = onceki, simdiki
    return onceki[-1]


def harf_hilesini_coz(metin: str) -> str:
    """paypa1 -> paypal, rnicrosoft -> microsoft gibi hileleri normale çevirir."""
    metin = metin.lower()
    for eski, yeni in (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"),
                       ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"), ("@", "a")):
        metin = metin.replace(eski, yeni)
    return metin


def kayitli_alan_adi(host: str) -> str:
    """mail.giris.paypal.com.tr -> paypal.com.tr"""
    parcalar = host.lower().strip(".").split(".")
    if len(parcalar) >= 3 and ".".join(parcalar[-2:]) in IKI_PARCALI_UZANTILAR:
        return ".".join(parcalar[-3:])
    return ".".join(parcalar[-2:])


def host_coz(host: str) -> str:
    """xn--pple-43d.com -> аpple.com (punycode'u okunur harflere çevirir)."""
    etiketler = []
    for e in host.split("."):
        if e.startswith("xn--"):
            try:
                e = e[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        etiketler.append(e)
    return ".".join(etiketler)


def marka_geciyor(marka: str, etiket: str) -> bool:
    """Marka adı bu alan adı parçasında kelime olarak geçiyor mu?
    'e-devlet-giris' -> edevlet: evet, 'pineapple' -> apple: hayır"""
    parcalar = [x for x in etiket.split("-") if x]
    if marka == "turkiye":  # ülke adı olduğu için yalnızca tek başına ya da 'turkiyegov' ise
        return any(x == marka or x.startswith("turkiyegov") for x in parcalar)
    if any("".join(parcalar[i:]).startswith(marka) for i in range(len(parcalar))):
        return True
    return (len(marka) >= 6 and marka not in KELIME_ICINDE_ARANMAYAN
            and any(marka in x for x in parcalar))


def resmi_alan_mi(alan: str) -> bool:
    return any(alan == r for liste in MARKALAR.values() for r in liste)


def bulgu(seviye: str, puan: int, mesaj: str) -> dict:
    return {"seviye": seviye, "puan": puan, "mesaj": mesaj}


def skor_ve_sonuc(bulgular: list) -> dict:
    skor = min(100, sum(b["puan"] for b in bulgular))
    if skor >= 60:
        sonuc = "Tehlikeli"
    elif skor >= 25:
        sonuc = "Şüpheli"
    else:
        sonuc = "Güvenli görünüyor"
    # En riskli bulgular üstte olsun
    bulgular = sorted(bulgular, key=lambda b: -b["puan"])
    return {"skor": skor, "sonuc": sonuc, "bulgular": bulgular}

# ----------------------------------------------------------------------------
# Link analizi
# ----------------------------------------------------------------------------

def link_analiz(url: str) -> dict:
    url = url.strip()
    semasiz = not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url)
    if semasiz:
        url = "http://" + url
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:  # bozuk IPv6 adresi, 65535'ten büyük port vb.
        host = ""
    if not host:
        return {"url": url, "host": "", "skor": 0, "sonuc": "Geçersiz link", "bulgular": []}
    bulgular = []

    alan = kayitli_alan_adi(host)
    uzanti = host.rsplit(".", 1)[-1]
    tam = url.lower()

    # 1) IP adresi ile link
    try:
        ipaddress.ip_address(host)
        bulgular.append(bulgu("yüksek", 30, f"Alan adı yerine doğrudan IP adresi kullanılmış ({host})."))
    except ValueError:
        pass

    # 2) @ işareti hilesi
    if "@" in p.netloc:
        bulgular.append(bulgu("yüksek", 30, "Linkte '@' işareti var. Tarayıcı '@' işaretinden önceki kısmı yok sayar, gerçek adres sonrasıdır."))

    # 3) Punycode (Unicode harf taklidi: аpple.com gibi)
    if "xn--" in host:
        bulgular.append(bulgu("yüksek", 30, "Alan adı punycode (xn--) içeriyor. Latin harflerine benzeyen yabancı harflerle taklit yapılmış olabilir."))
    okunur = host_coz(host)
    latin = okunur.translate(BENZER_HARFLER)

    # 4) Marka taklidi
    resmi = resmi_alan_mi(alan)
    if not resmi and alan not in GUVENILIR_SITELER and not host.endswith(KISITLI_UZANTILAR):
        etiketler = okunur.split(".")[:-1]
        ana_etiket = alan.split(".")[0]
        yol = p.path.lower()
        yolda_gecen = None
        for marka, resmi_alanlar in MARKALAR.items():
            # Yabancı harfle taklit: аpple.com ("а" Kiril harfi)
            if latin != okunur and any(marka_geciyor(marka, e) for e in latin.split(".")[:-1]):
                bulgular.append(bulgu("yüksek", 60,
                    f"Harf hilesi: '{okunur}' adresinde Latin harflerine benzeyen yabancı harflerle '{marka}' yazılmış."))
                break
            # Harf hilesi: paypa1, g00gle, rnicrosoft
            hileli = [e for e in etiketler + ([yol] if len(marka) >= 5 else [])
                      if marka not in e and marka in harf_hilesini_coz(e)]
            if hileli:
                bulgular.append(bulgu("yüksek", 60,
                    f"Harf hilesi: '{hileli[0].strip('/')}' ifadesi '{marka}' gibi görünecek şekilde yazılmış."))
                break
            # Marka adı alan adında geçiyor ama alan resmi değil
            if any(marka_geciyor(marka, e) for e in etiketler):
                bulgular.append(bulgu("yüksek", 35,
                    f"'{marka}' markası geçiyor ama alan adı resmi değil ({alan}). Resmi adres: {resmi_alanlar[0]}"))
                break
            # Benzer yazım: paypall, gooogle, amazom
            if len(marka) >= 5 and 0 < levenshtein(ana_etiket, marka) <= (2 if len(marka) >= 9 else 1):
                bulgular.append(bulgu("yüksek", 35,
                    f"Benzer yazım: '{ana_etiket}' alan adı '{marka}' markasına çok benziyor."))
                break
            if yolda_gecen is None and re.search(rf"(?<![a-z]){marka}(?![a-z])", yol):
                yolda_gecen = marka
        else:
            # Yalnızca linkin devamında geçmesi zayıf bir işarettir (haber, blog vb. olabilir)
            if yolda_gecen:
                bulgular.append(bulgu("orta", 15,
                    f"Linkin devamında '{yolda_gecen}' markası geçiyor ama site bu markaya ait değil ({alan})."))

    # 5) HTTPS yok
    if semasiz:
        bulgular.append(bulgu("bilgi", 0, "Link http/https olmadan yazılmış, bağlantının şifreli olup olmadığı bilinmiyor."))
    elif p.scheme == "http":
        bulgular.append(bulgu("orta", 10, "Bağlantı şifresiz (HTTP). Girilen bilgiler açık metin olarak gider."))

    # 6) Şüpheli uzantı
    if uzanti in SUPHELI_UZANTILAR:
        bulgular.append(bulgu("orta", 15, f"'.{uzanti}' uzantısı ucuz ve dolandırıcılıkta sık kullanılan bir uzantı."))

    # 7) Link kısaltıcı
    if alan in KISALTICILAR:
        bulgular.append(bulgu("orta", 15, f"Link kısaltıcı ({alan}) kullanılmış. Gerçek hedef gizleniyor."))

    # 8) Çok fazla subdomain
    nokta = host.count(".")
    if nokta >= 4:
        bulgular.append(bulgu("orta", 15, f"Çok fazla alt alan adı var ({nokta + 1} parça). Gerçek alan adını gizlemek için kullanılır."))

    # 9) Çok uzun link
    if len(url) > 100:
        bulgular.append(bulgu("düşük", 5, f"Link alışılmadık derecede uzun ({len(url)} karakter)."))

    # 10) Tehlikeli kelimeler
    kelimeler = [k for k in LINK_KELIMELERI if k in tam]
    if kelimeler and not resmi:
        bulgular.append(bulgu("orta", 10, "Linkte giriş/doğrulama kelimeleri var: " + ", ".join(kelimeler[:4])))

    # 11) Çok sayıda tire
    if host.count("-") >= 3:
        bulgular.append(bulgu("düşük", 5, "Alan adında çok sayıda tire (-) var."))

    # 12) Standart dışı port
    if port and port not in (80, 443):
        bulgular.append(bulgu("orta", 10, f"Standart dışı port kullanılmış (:{port})."))

    # 13) Linkin içinde dosya indirme
    if p.path.lower().endswith(TEHLIKELI_EKLER):
        bulgular.append(bulgu("yüksek", 25, "Link doğrudan çalıştırılabilir/tehlikeli bir dosyaya gidiyor."))

    if resmi and not bulgular:
        bulgular.append(bulgu("bilgi", 0, f"{alan} bilinen resmi bir alan adı."))

    sonuc = skor_ve_sonuc(bulgular)
    sonuc.update({"url": url, "host": host, "alan": alan})
    return sonuc

# ----------------------------------------------------------------------------
# Çevrimiçi kontroller (isteğe bağlı, internet gerekir)
# ----------------------------------------------------------------------------

def ic_ag_adresi_mi(host: str) -> bool:
    """Adres bu bilgisayara ya da yerel ağa mı gidiyor? (şüpheli link modeme istek attırmasın)"""
    import socket
    try:
        adresler = {b[4][0].split("%")[0] for b in socket.getaddrinfo(host, None)}
    except OSError:
        return True
    return any(not ipaddress.ip_address(a).is_global for a in adresler)


def _yonlendirmeleri_izle(url: str, en_fazla: int = 6) -> list:
    """Sayfa içeriğini indirmeden yönlendirme zincirini çıkarır."""
    import requests
    zincir = [url]
    while len(zincir) <= en_fazla:
        if (urlparse(zincir[-1]).scheme not in ("http", "https")
                or ic_ag_adresi_mi(urlparse(zincir[-1]).hostname or "")):
            break
        with requests.get(zincir[-1], timeout=6, allow_redirects=False, stream=True,
                          headers={"User-Agent": "Mozilla/5.0 PhishingAnalyzer"}) as r:
            hedef = r.headers.get("Location") if r.is_redirect else None
        if not hedef:
            break
        zincir.append(urljoin(zincir[-1], hedef))
    return zincir


def cevrimici_kontrol(url: str) -> list:
    """Yönlendirme zincirini ve alan adı yaşını kontrol eder.
    Gerekli kütüphaneler yoksa ya da internet yoksa sessizce atlar."""
    bulgular = []
    try:
        zincir = _yonlendirmeleri_izle(url)
        if len(zincir) > 1:
            son = kayitli_alan_adi(urlparse(zincir[-1]).hostname or "")
            ilk = kayitli_alan_adi(urlparse(url).hostname or "")
            seviye, puan = ("orta", 15) if son != ilk else ("düşük", 0)
            bulgular.append(bulgu(seviye, puan,
                f"{len(zincir) - 1} yönlendirme var. Son adres: {zincir[-1]}"))
    except Exception:
        pass

    try:
        import whois
        from datetime import datetime
        alan = kayitli_alan_adi(urlparse(url).hostname or "")
        w = whois.whois(alan)
        tarih = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        if tarih:
            gun = (datetime.now() - tarih.replace(tzinfo=None)).days
            if gun < 30:
                bulgular.append(bulgu("yüksek", 30, f"Alan adı çok yeni: {gun} gün önce alınmış."))
            elif gun < 180:
                bulgular.append(bulgu("orta", 10, f"Alan adı yeni sayılır: {gun} gün önce alınmış."))
            else:
                bulgular.append(bulgu("bilgi", 0, f"Alan adı {gun // 365} yıldan eski."))
    except Exception:
        pass
    return bulgular

# ----------------------------------------------------------------------------
# E-posta analizi
# ----------------------------------------------------------------------------

LINK_REGEX = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
HTML_LINK_REGEX = re.compile(r"<a\s[^>]*?href\s*=\s*[\"']?([^\"'\s>]+)[^>]*>(.*?)</a>",
                             re.IGNORECASE | re.DOTALL)
# http yazılmadan paylaşılan adresler: www.site.com, site.xyz/giris
CIPLAK_LINK_REGEX = re.compile(
    r"(?<![\w@./:-])(?:[\w-]+\.)+(?:com|net|org|info|biz|site|online|shop|store|app|tr|"
    + "|".join(sorted(SUPHELI_UZANTILAR - {"zip", "mov"})) + r")(?![\w@-]|\.\w)(?:[/:?][^\s\"'<>)\]]*)?",
    re.IGNORECASE)


def linkleri_bul(govde: str) -> list:
    """Mesajdaki bütün linkleri (http yazılmamış olanlar dahil) tekrarsız döndürür."""
    linkler = LINK_REGEX.findall(html.unescape(govde))
    duz = LINK_REGEX.sub(" ", html.unescape(re.sub(r"<[^>]+>", " ", govde)))
    linkler += CIPLAK_LINK_REGEX.findall(duz)
    return list(dict.fromkeys(l.rstrip(".,;:!?…") for l in linkler))


def _parca_metni(part) -> str:
    cte = (part.get("Content-Transfer-Encoding") or "").lower()
    if cte in ("base64", "quoted-printable"):
        yuk = part.get_payload(decode=True) or b""
        try:
            return yuk.decode(part.get_content_charset() or "utf-8", "ignore")
        except LookupError:  # mesajda uydurma bir karakter kodlaması yazıyor
            return yuk.decode("utf-8", "ignore")
    return str(part.get_payload())


def _govde_al(msg) -> str:
    if not msg.is_multipart():
        return _parca_metni(msg)
    return "\n".join(_parca_metni(p) for p in msg.walk()
                     if p.get_content_type() in ("text/plain", "text/html"))


def _ekleri_al(msg) -> list:
    ekler = []
    for part in msg.walk():
        ad = part.get_filename()
        if ad:
            ekler.append(ad)
    return ekler


def _baslik(msg, ad: str) -> str:
    """Kodlanmış başlıkları (=?UTF-8?...?=) okunur metne çevirir."""
    ham = msg.get(ad, "")
    try:
        return str(make_header(decode_header(ham)))
    except Exception:
        return str(ham)


def _host_al(link: str) -> str:
    try:
        return urlparse(link if link.lower().startswith("http") else "http://" + link).hostname or ""
    except ValueError:
        return ""


def eposta_analiz(ham: str) -> dict:
    ham = ham.strip()
    basliklar_var = bool(re.search(r"^(From|Subject|Received|Return-Path):", ham, re.M | re.I))
    bulgular = []

    if basliklar_var:
        msg = message_from_string(ham)
        govde = _govde_al(msg)
        ekler = _ekleri_al(msg)
        gonderen_ad, gonderen = parseaddr(_baslik(msg, "From"))
        _, yanit = parseaddr(msg.get("Reply-To", ""))
        _, donus = parseaddr(msg.get("Return-Path", ""))
        konu = _baslik(msg, "Subject")
        dogrulama = " ".join(msg.get_all("Authentication-Results", []) or []).lower()
    else:
        govde, ekler = ham, []
        gonderen_ad = gonderen = yanit = donus = konu = dogrulama = ""
        bulgular.append(bulgu("bilgi", 0,
            "Yalnızca mesaj metni incelendi. Bu bir e-postaysa gönderen kontrolü için tam halini yapıştır."))

    gonderen_alan = kayitli_alan_adi(gonderen.split("@")[-1]) if "@" in gonderen else ""

    # --- Başlık kontrolleri ---
    if dogrulama:
        for ad, puan in (("spf", 20), ("dkim", 20), ("dmarc", 25)):
            m = re.search(ad + r"=(\w+)", dogrulama)
            if m and m.group(1) in ("fail", "softfail", "none", "permerror"):
                bulgular.append(bulgu("yüksek", puan,
                    f"{ad.upper()} kontrolü başarısız ({m.group(1)}). Gönderen adres sahte olabilir."))
            elif m and m.group(1) == "pass":
                bulgular.append(bulgu("bilgi", 0, f"{ad.upper()} kontrolü geçti."))

    if yanit and "@" in yanit and gonderen_alan:
        yanit_alan = kayitli_alan_adi(yanit.split("@")[-1])
        if yanit_alan != gonderen_alan:
            bulgular.append(bulgu("yüksek", 25,
                f"Yanıt adresi farklı bir alana gidiyor: Gönderen {gonderen_alan}, Reply-To {yanit_alan}."))

    if donus and "@" in donus and gonderen_alan:
        donus_alan = kayitli_alan_adi(donus.split("@")[-1])
        if donus_alan != gonderen_alan:
            bulgular.append(bulgu("orta", 10,
                f"Return-Path ({donus_alan}) ile gönderen alan adı ({gonderen_alan}) farklı."))

    if gonderen_ad and gonderen_alan:
        ad_kucuk = harf_hilesini_coz(gonderen_ad.replace(" ", "").replace("-", ""))
        for marka, resmi_alanlar in MARKALAR.items():
            if marka in ad_kucuk and gonderen_alan not in resmi_alanlar:
                bulgular.append(bulgu("yüksek", 30,
                    f"Gönderen adı '{gonderen_ad}' ama e-posta {gonderen_alan} adresinden geliyor (resmi: {resmi_alanlar[0]})."))
                break

    if gonderen_alan:
        link_sonuc = link_analiz("https://" + gonderen_alan)
        for b in link_sonuc["bulgular"]:
            if b["puan"] >= 30:
                bulgular.append(bulgu(b["seviye"], b["puan"], "Gönderen alan adı: " + b["mesaj"]))

    # --- İçerik kontrolleri ---
    metin = konu + "\n" + html.unescape(re.sub(r"<[^>]+>", " ", govde))

    acil = ifadeleri_bul(metin, ACIL_IFADELER)
    if acil:
        bulgular.append(bulgu("orta", 15, "Aciliyet/baskı dili kullanılmış: " + ", ".join(acil[:4])))

    hassas = ifadeleri_bul(metin, HASSAS_TALEPLER)
    if hassas:
        bulgular.append(bulgu("yüksek", 20, "Hassas bilgi isteniyor: " + ", ".join(hassas[:4])))

    odul = ifadeleri_bul(metin, ODUL_IFADELERI)
    if odul:
        bulgular.append(bulgu("orta", 10, "Ödül/kazanç vaadi var: " + ", ".join(odul[:3])))

    # HTML'de görünen link ile gerçek link farklı mı?
    for href, yazi in HTML_LINK_REGEX.findall(govde):
        href, yazi = html.unescape(href), html.unescape(yazi)
        yazi_temiz = re.sub(r"<[^>]+>", "", yazi).strip()
        gorunen = LINK_REGEX.search(yazi_temiz) or re.search(r"[\w-]+\.[\w.]+", yazi_temiz)
        if gorunen and href.startswith("http"):
            g_host, h_host = _host_al(gorunen.group(0)), _host_al(href)
            if g_host and h_host and kayitli_alan_adi(g_host) != kayitli_alan_adi(h_host):
                bulgular.append(bulgu("yüksek", 30,
                    f"Görünen link '{g_host}' ama tıklayınca '{h_host}' adresine gidiyor."))
                break

    # Gövdedeki tüm linkleri tek tek incele
    link_sonuclari = [link_analiz(l) for l in linkleri_bul(govde)[:50]]
    en_riskli = max(link_sonuclari, key=lambda s: s["skor"], default=None)
    if en_riskli and en_riskli["skor"] >= 25:
        bulgular.append(bulgu("yüksek", en_riskli["skor"],
            f"Mesajdaki link riskli ({en_riskli['host']}, skor {en_riskli['skor']}): "
            + en_riskli["bulgular"][0]["mesaj"]))

    # Ekler
    for ek in ekler:
        if ek.lower().endswith(TEHLIKELI_EKLER):
            bulgular.append(bulgu("yüksek", 30, f"Tehlikeli dosya eki: {ek}"))
        elif re.search(r"\.(pdf|docx?|xlsx?|jpg|png)\.\w+$", ek.lower()):
            bulgular.append(bulgu("yüksek", 30, f"Çift uzantılı ek (gerçek türünü gizliyor): {ek}"))

    sonuc = skor_ve_sonuc(bulgular)
    sonuc.update({
        "gonderen": f"{gonderen_ad} <{gonderen}>" if gonderen else "",
        "konu": konu,
        "linkler": link_sonuclari,
        "ekler": ekler,
    })
    return sonuc
