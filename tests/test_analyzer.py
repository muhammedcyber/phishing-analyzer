"""Analiz motorunun testleri. Çalıştırmak için: python -m pytest -q"""

import sys
from pathlib import Path

import pytest

KOK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KOK))

from analyzer import eposta_analiz, ic_ag_adresi_mi, levenshtein, link_analiz, linkleri_bul  # noqa: E402
from ornekler import ORNEK_KARGO_SMS, ORNEK_METIN, ORNEK_NORMAL_SMS  # noqa: E402


@pytest.mark.parametrize("url, skor", [
    ("http://garanti-bbva-guvenlik.xyz/hesap/dogrula", 70),
    ("https://www.paypa1.com/signin", 70),
    ("https://turkiye.gov.tr.giris-dogrula.com", 60),
    ("https://ptt-kargo-teslimat.com/odeme", 45),
    ("https://www.garantibbva.com.tr/giris", 0),
    ("https://www.turkiye.gov.tr", 0),
])
def test_rehberdeki_link_skorlari(url, skor):
    assert link_analiz(url)["skor"] == skor


@pytest.mark.parametrize("url", [
    "g00gle.com", "rnicrosoft.com", "https://\u0430pple.com", "https://xn--pple-43d.com",
    "http://www.google.com@203.0.113.12/login",
])
def test_tehlikeli_linkler(url):
    assert link_analiz(url)["sonuc"] == "Tehlikeli"


@pytest.mark.parametrize("url", [
    "https://paypall.com", "https://gogole.com", "https://e-devlet-giris.com", "https://guvenlipaypal.com",
])
def test_supheli_linkler(url):
    assert link_analiz(url)["skor"] >= 25


@pytest.mark.parametrize("url", [
    "https://www.halkbank.com.tr", "https://www.pttavm.com", "https://github.com/google/guava",
    "https://tr.wikipedia.org/wiki/Netflix", "https://www.turkiyefinans.com.tr",
    "https://www.garantibbvayatirim.com.tr", "https://pineapple.com", "https://www.fsm.edu.tr",
    "https://www.izu.edu.tr", "google.com", "https://ornekhaber.com/teknoloji/apple-yeni-telefon",
])
def test_gercek_siteler_supheli_cikmaz(url):
    assert link_analiz(url)["sonuc"] == "Güvenli görünüyor"


@pytest.mark.parametrize("url", ["http://a.com:99999", "http://[abc", "", "http://"])
def test_bozuk_link_cokmez(url):
    assert link_analiz(url)["sonuc"] == "Geçersiz link"
    eposta_analiz(f"Merhaba {url} bak")


@pytest.mark.parametrize("metin", [
    "acil! şifrenizi doğrulayın, hesabınız askıya alınacak",
    "ACİL! ŞİFRENİZİ DOĞRULAYIN, HESABINIZ ASKIYA ALINACAK",
    "ACIL! SIFRENIZI DOGRULAYIN, HESABINIZ ASKIYA ALINACAK",
])
def test_buyuk_harf_ve_turkcesiz_yazim(metin):
    assert eposta_analiz(metin)["skor"] == 35


def test_benzer_kelime_acil_sayilmaz():
    assert eposta_analiz("Yeni şubemizin AÇILIŞ töreni cuma günü.")["skor"] == 0


def test_http_yazilmamis_link():
    assert linkleri_bul("Giriş: www.garanti-guvenlik.xyz/giris.") == ["www.garanti-guvenlik.xyz/giris"]
    assert linkleri_bul("Adresim kisi@ornek.com, dosya: rapor.pdf") == []
    assert eposta_analiz("Hesabınız bloke: www.garanti-guvenlik.xyz/giris")["sonuc"] == "Tehlikeli"


def test_ornek_mesajlar():
    assert eposta_analiz(ORNEK_KARGO_SMS)["skor"] == 85
    assert eposta_analiz(ORNEK_METIN)["skor"] == 100
    assert eposta_analiz(ORNEK_NORMAL_SMS)["skor"] == 0


@pytest.mark.parametrize("dosya, skor", [
    ("1-sahte-edevlet.eml", 100), ("2-sahte-fatura.eml", 100), ("3-gercek-eposta.eml", 0),
])
def test_eml_dosyalari(dosya, skor):
    assert eposta_analiz((KOK / "test-mesajlari" / dosya).read_text(encoding="utf-8"))["skor"] == skor


def test_bilinmeyen_karakter_kodlamasi():
    eposta_analiz('From: a@ornek.com\nContent-Type: text/plain; charset="yok"\n'
                  "Content-Transfer-Encoding: base64\n\nc2VsYW0=")


def test_tirnaksiz_html_linki():
    s = eposta_analiz("From: a@ornek.com\nContent-Type: text/html\n\n"
                      "<a href=http://kotu.xyz>https://google.com</a>")
    assert any("Görünen link" in b["mesaj"] for b in s["bulgular"])


def test_yerel_ag_adresleri():
    assert ic_ag_adresi_mi("127.0.0.1") and ic_ag_adresi_mi("10.0.0.1")
    assert not ic_ag_adresi_mi("8.8.8.8")


def test_levenshtein():
    assert levenshtein("google", "gogole") == 1
    assert levenshtein("halkbank", "akbank") == 2
