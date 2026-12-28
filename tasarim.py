"""Sayfanın görsel bölümleri: stil, logo, giriş kartı, kontrol listesi, alt bilgi."""

import base64
from html import escape

import streamlit as st

from analyzer import eposta_analiz
from ornekler import ORNEK_KARGO_SMS

_LOGO_SVG = """<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48' fill='none'>
<path d='M24 3 42 9v14c0 11-7.500 18.500-18 22C13.500 41.500 6 34 6 23V9z' fill='{zemin}'/>
<path d='M28 12v15a6 6 0 0 1-12 0v-3l4 3.500' stroke='{cizgi}' stroke-width='3.200' stroke-linecap='round' stroke-linejoin='round'/>
<circle cx='28' cy='12' r='2.600' fill='{cizgi}'/></svg>"""


def _logo(zemin: str, cizgi: str) -> str:
    veri = base64.b64encode(_LOGO_SVG.format(zemin=zemin, cizgi=cizgi).encode()).decode()
    return f"<img alt='' width='36' height='36' src='data:image/svg+xml;base64,{veri}'>"


STIL = """<style>
/* Yumuşak geçişler; işletim sisteminde hareket azaltma açıksa uygulanmaz */
[data-testid="stMain"] :is(h1,h2,h3) { scroll-margin-top:5rem; }
@media (prefers-reduced-motion:no-preference) {
  html, [data-testid="stMain"] { scroll-behavior:smooth; }
  .st-key-sonuc_link, .st-key-sonuc_eposta, .st-key-gecmis { animation:pa-belir .35s ease-out; }
  .st-key-menu a { transition:color .2s; }
  .st-key-arac button { transition:background-color .2s, border-color .2s, transform .15s; }
  .st-key-arac button:active { transform:scale(.98); }
}
/* Menüden gidilen başlık kısa süre vurgulanır */
[data-testid="stMain"] h2:target { animation:pa-vurgu 1.8s ease-out; border-radius:8px; }
@keyframes pa-vurgu { 0%,45% { background:#FBE3B0; box-shadow:0 0 0 8px #FBE3B0; } 100% { background:transparent; box-shadow:0 0 0 8px transparent; } }
@keyframes pa-belir { from { opacity:0; transform:translateY(12px); } to { opacity:1; transform:none; } }
.st-key-tanitim { background:#0A3437; color:#EAF3F3; padding:4.5rem 0 8rem;
  box-shadow:0 0 0 100vmax #0A3437; clip-path:inset(0 -100vmax); }
.st-key-arac { background:#fff; border-radius:20px; padding:1.5rem 2rem 2rem; margin-top:-6.5rem;
  position:relative; z-index:2; border:1px solid #DCE6E6; box-shadow:0 24px 60px -20px rgba(10,52,55,.35); }
.st-key-altbilgi { background:#0A3437; padding:2.5rem 0 2rem; margin-top:3rem;
  box-shadow:0 0 0 100vmax #0A3437; clip-path:inset(0 -100vmax -100vmax); }
.st-key-menu a { color:#29474B; text-decoration:none; font-weight:500; }
.st-key-menu a:hover { color:#0B7476; text-decoration:underline; }

/* Dosya yükleyicinin İngilizce düğme yazısını Türkçeleştirir */
[data-testid="stFileUploaderDropzoneInstructions"] { display:none; }
.st-key-eml section button p { font-size:0; }
.st-key-eml section button p::after { content:"Dosya seç"; font-size:.95rem; }

.pa-marka { display:flex; align-items:center; gap:.6rem; font-size:1.2rem; font-weight:700; color:#0A3437; }
.pa-giris h1 { font-size:clamp(2.1rem,4.4vw,3.4rem); line-height:1.1; font-weight:700; margin:0 0 1.1rem;
  padding:0; color:#fff; letter-spacing:-.02em; text-wrap:balance; }
.pa-giris p { font-size:1.12rem; line-height:1.6; margin:0; max-width:34rem; color:#CFE0E1; }
.pa-giris ul { list-style:none; margin:1.6rem 0 0; padding:0; display:grid; gap:.6rem; }
.pa-giris li { margin:0; color:#EAF3F3; }
.pa-giris li::before { content:'✓'; color:#F4B942; font-weight:700; margin-right:.6rem; }

.pa-telefon { background:#fff; color:#16252A; border-radius:18px; padding:1.25rem 1.35rem;
  box-shadow:0 30px 60px -20px rgba(0,0,0,.55); }
.pa-telefon small { color:#54696D; font-size:.82rem; }
.pa-balon { background:#E9EFEF; border-radius:4px 16px 16px 16px; padding:.85rem 1rem; margin:.5rem 0 1.1rem;
  line-height:1.5; overflow-wrap:anywhere; }
.pa-balon b { color:#B3261E; font-weight:600; }
.pa-skor { display:flex; align-items:center; gap:.9rem; padding-bottom:.8rem; }
.pa-skor strong { font-size:1.9rem; color:#B3261E; line-height:1; }
.pa-skor span { background:#FBE4E2; color:#96201A; border-radius:99px; padding:.25rem .8rem; font-weight:600; font-size:.88rem; }
.pa-bulgu { border-top:1px solid #E1E9E9; padding:.6rem 0; font-size:.92rem; line-height:1.45; overflow-wrap:anywhere; }

.pa-ikili { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:1.25rem; }
.pa-panel { border-radius:18px; padding:1.75rem; background:#EDF4F4; }
.pa-panel.koyu { background:#0A3437; color:#EAF3F3; }
.pa-panel h3 { margin:0 0 1rem; padding:0; font-size:1.25rem; color:inherit; }
.pa-panel ul { list-style:none; margin:0; padding:0; }
.pa-panel li { margin:0; padding:.6rem 0; border-top:1px solid rgba(90,130,133,.3); line-height:1.45; }
.pa-panel li b { display:block; font-weight:600; }
.pa-panel li span { font-size:.92rem; opacity:.85; }

.pa-adimlar { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:2rem; counter-reset:adim; }
.pa-adimlar div { counter-increment:adim; line-height:1.55; }
.pa-adimlar div::before { content:counter(adim); display:grid; place-items:center; width:2.4rem; height:2.4rem;
  border-radius:50%; background:#F4B942; color:#2B2003; font-weight:700; margin-bottom:.8rem; }
.pa-adimlar b { display:block; font-size:1.1rem; margin-bottom:.3rem; }

.pa-alt { display:flex; flex-wrap:wrap; justify-content:space-between; gap:1.5rem; color:#CFE0E1; line-height:1.6; }
.pa-alt .pa-marka { color:#fff; margin-bottom:.5rem; }
.pa-alt p { margin:0; max-width:36rem; font-size:.92rem; }

@media (max-width:760px) {
  .pa-ikili, .pa-adimlar { grid-template-columns:minmax(0,1fr); }
  .st-key-arac { padding:1rem; } .st-key-tanitim { padding-top:2.5rem; }
}
</style>"""


def marka():
    st.html(f"<div class='pa-marka'>{_logo('#0B7476', '#FFFFFF')}<span>Phishing Analizörü</span></div>")


def giris_metni():
    st.html("""<div class='pa-giris'><h1>Tıklamadan önce kontrol et</h1>
<p>Şüpheli bir link, e-posta veya SMS mi geldi? Yapıştır, risk skorunu ve nedenlerini saniyeler içinde gör.</p>
<ul><li>İnceleme bu bilgisayarda yapılır</li><li>Üyelik ve ücret yok</li>
<li>Sonuç sade Türkçe ile açıklanır</li></ul></div>""")


def ornek_kart():
    """Girişteki örnek SMS. Skor ve bulgular gerçek analiz motorundan gelir."""
    metin, adres = ORNEK_KARGO_SMS.strip().rsplit(" ", 1)
    s = eposta_analiz(ORNEK_KARGO_SMS)
    bulgular = "".join(f"<div class='pa-bulgu'>{escape(b['mesaj'])}</div>" for b in s["bulgular"] if b["puan"])
    st.html(f"""<div class='pa-telefon'><small>Örnek SMS</small>
<div class='pa-balon'>{escape(metin)} <b>{escape(adres)}</b></div>
<div class='pa-skor'><strong>{s['skor']} / 100</strong><span>{escape(s['sonuc'])}</span></div>{bulgular}</div>""")


def _liste(baslik: str, maddeler: list, sinif: str = "") -> str:
    li = "".join(f"<li><b>{escape(a)}</b><span>{escape(b)}</span></li>" for a, b in maddeler)
    return f"<div class='pa-panel {sinif}'><h3>{escape(baslik)}</h3><ul>{li}</ul></div>"


def kontroller():
    st.html("<div class='pa-ikili'>" + _liste("Linklerde", [
        ("Marka taklidi", "Bilinen bir markanın adı resmi olmayan bir adreste mi geçiyor?"),
        ("Harf hilesi", "paypa1.com gibi benzer karakterler veya yabancı harfler var mı?"),
        ("Gizlenen adres", "IP adresi, @ işareti, link kısaltıcı veya fazla alt alan adı kullanılmış mı?"),
        ("Güvensiz bağlantı", "Şifresiz HTTP, sıra dışı port veya riskli uzantı var mı?"),
        ("Tehlikeli dosya", "Link doğrudan çalıştırılabilir bir dosyaya mı gidiyor?"),
    ]) + _liste("E-posta ve mesajlarda", [
        ("Gönderen doğrulaması", "SPF, DKIM ve DMARC sonuçları geçerli mi?"),
        ("Sahte kimlik", "Gönderen adı ile e-posta adresi, yanıt adresi ile gönderen uyuşuyor mu?"),
        ("Aldatıcı link", "Yazıda görünen adres ile gidilen adres aynı mı?"),
        ("Baskı ve vaat dili", "Acele ettiriyor, ödül vaat ediyor, şifre veya kimlik istiyor mu?"),
        ("Riskli ekler", "fatura.pdf.exe gibi gerçek türünü gizleyen dosya var mı?"),
    ], "koyu") + "</div>")


def adimlar():
    st.html("""<div class='pa-adimlar'>
<div><b>Yapıştır veya yükle</b>Linki ya da mesajı yapıştır. E-postayı .eml dosyası olarak da yükleyebilirsin.</div>
<div><b>Skoru ve nedenleri gör</b>Her bulgu puan ekler. Toplam 25 ve üstü şüpheli, 60 ve üstü tehlikelidir.</div>
<div><b>Açıklamayı al, raporu indir</b>Yerel yapay zeka ne yapman gerektiğini anlatır. Raporu saklayabilir veya paylaşabilirsin.</div>
</div>""")


def alt_bilgi():
    st.html(f"""<div class='pa-alt'><div><div class='pa-marka'>{_logo('#F4B942', '#0A3437')}
<span>Phishing Analizörü</span></div><p>Şüpheli link, e-posta ve SMS inceleme aracı. Sonuçlar otomatik üretilir ve kesin hüküm değildir,
şüphelendiğinde kurumu resmi kanallarından ara. Adı geçen markalarla bir bağlantısı yoktur.</p></div>
<p>© 2026 Muhammed Sakzeki</p></div>""")
