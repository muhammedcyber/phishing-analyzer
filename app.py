"""
Phishing Analizörü - Streamlit arayüzü
Çalıştırmak için:  py -m streamlit run app.py
"""

import re
from datetime import datetime

import streamlit as st

import tasarim
from analyzer import link_analiz, eposta_analiz, cevrimici_kontrol, skor_ve_sonuc
from ai_explainer import acikla
from ornekler import (ORNEK_LINKLER, ORNEK_EPOSTA_SAHTE, ORNEK_EPOSTA_GERCEK, ORNEK_EPOSTA_FATURA,
                      ORNEK_METIN, ORNEK_KARGO_SMS, ORNEK_NORMAL_SMS)

st.set_page_config(page_title="Phishing Analizörü", page_icon=":material/phishing:", layout="wide")

ORNEK_EPOSTALAR = {
    "Sahte e-Devlet": ORNEK_EPOSTA_SAHTE,
    "Sahte fatura": ORNEK_EPOSTA_FATURA,
    "Gerçek e-posta": ORNEK_EPOSTA_GERCEK,
    "Kargo SMS'i": ORNEK_KARGO_SMS,
    "Çekiliş SMS'i": ORNEK_METIN,
    "Normal SMS": ORNEK_NORMAL_SMS,
}

# sonuç -> (kutu türü, simge, ölçek rengi, tek cümlelik öneri)
KARARLAR = {
    "Tehlikeli": (st.error, ":material/gpp_bad:", "#D9483B",
                  "Büyük ihtimalle oltalama. Linke tıklama, bilgi girme."),
    "Şüpheli": (st.warning, ":material/gpp_maybe:", "#D98A1F",
                "Şüpheli işaretler var. Başka bir kanaldan doğrulamadan işlem yapma."),
    "Güvenli görünüyor": (st.success, ":material/verified_user:", "#2A9D66",
                          "Belirgin bir risk işareti bulunmadı. Yine de dikkatli ol."),
}
SEVIYELER = {
    "yüksek": ("Yüksek", "red"),
    "orta": ("Orta", "orange"),
    "düşük": ("Düşük", "gray"),
    "bilgi": ("Bilgi", "blue"),
}


# --------------------------------------------------------------------------- #
# Yardımcılar
# --------------------------------------------------------------------------- #
def guvenli_metin(metin: str) -> str:
    """AI açıklamasını düzenler; içindeki şüpheli adresler tıklanabilir link
    veya internetten yüklenen resim olarak gösterilmez."""
    metin = metin.replace("![", "[").replace("](", "] (")
    metin = re.sub(r"http(s?)://", r"hxxp\1://", metin, flags=re.I)
    metin = re.sub(r"www\.", "www\u200b.", metin, flags=re.I)
    # Modelin aynen tekrarladığı talimat parçalarını at
    metin = re.sub(r"\s*\((?:tek cümle|en önemli[^)]*|2-3 somut adım)\)", "", metin)
    # Başlıkları ayır, tek satıra sıkışmış maddeleri alt alta yaz
    satirlar = []
    for satir in metin.splitlines():
        m = re.match(r"^\W*\d\.\s*\**(Karar|Neden\s*\??|Ne yapmal\w+\s*\??)\**\s*:?\**\s*(.*)$", satir)
        if m:
            satirlar += ["", f"**{m.group(1)}**", ""]
            satir = m.group(2)
            if satir.startswith("- "):
                satir = satir.replace(" - ", "\n- ")
        satirlar.append(satir.strip())
    return "\n".join(satirlar).strip()


def kaydet(tur: str, girdi: str, ozet: str, sonuc: dict) -> dict:
    """İncelemeyi geçmişe ekler. Geçmiş yalnızca açık sayfada tutulur, diske yazılmaz."""
    kayit = {"tur": tur, "girdi": girdi, "ozet": ozet, "sonuc": sonuc, "zaman": datetime.now()}
    if sonuc["sonuc"] in KARARLAR:
        st.session_state["gecmis"].insert(0, kayit)
    return kayit


def rapor_metni(kayit: dict) -> str:
    s = kayit["sonuc"]
    satirlar = ["PHISHING ANALİZ RAPORU", "=" * 40,
                f"Tarih       : {kayit['zaman']:%d.%m.%Y %H:%M}",
                f"Tür         : {kayit['tur']}", f"İncelenen   : {kayit['ozet']}",
                f"Risk skoru  : {s['skor']} / 100", f"Sonuç       : {s['sonuc']}", "", "BULGULAR", "-" * 40]
    satirlar += [f"[{SEVIYELER.get(b['seviye'], ('Bilgi',))[0]}] {b['mesaj']}" for b in s["bulgular"]] or [
        "Belirgin bir risk işareti bulunmadı."]
    if kayit.get("aciklama"):
        satirlar += ["", f"AÇIKLAMA ({kayit['aciklama'][1]})", "-" * 40,
                     guvenli_metin(kayit["aciklama"][0]).replace("**", "").replace("\u200b", "")]
    satirlar += ["", "Bu rapor otomatik üretilmiştir ve kesin hüküm değildir.",
                 "Kesin karar için kurumun resmi kanallarından doğrulama yapın."]
    return "\n".join(satirlar)


def link_incele(url: str, cevrimici: bool = False):
    if not url.strip():
        st.session_state["link_kayit"] = None
        return
    sonuc = link_analiz(url)
    if cevrimici and sonuc.get("host"):
        ek = cevrimici_kontrol(sonuc["url"])
        if ek:
            sonuc.update(skor_ve_sonuc(sonuc["bulgular"] + ek))
    st.session_state["link_kayit"] = kaydet("Link", url.strip(), url.strip(), sonuc)


def eposta_incele(metin: str):
    if not metin.strip():
        st.session_state["eposta_kayit"] = None
        return
    sonuc = eposta_analiz(metin)
    ozet = sonuc["konu"] or " ".join(metin.split())[:80]
    st.session_state["eposta_kayit"] = kaydet("E-posta" if sonuc["gonderen"] else "Mesaj",
                                              metin, ozet, sonuc)


def dosya_yukle():
    dosya = st.session_state["eml"]
    if dosya:
        veri = dosya.getvalue()
        try:
            metin = veri.decode("utf-8-sig")
        except UnicodeDecodeError:  # eski Türkçe Windows e-postaları
            metin = veri.decode("cp1254", "replace")
        ornek_eposta(metin)


def ornek_link(url: str):
    # Örnekler her zaman çevrimdışı incelenir
    st.session_state["link"] = url
    link_incele(url)


def ornek_eposta(metin: str):
    st.session_state["eposta"] = metin
    eposta_incele(metin)


def risk_olcegi(skor: int, renk: str):
    """0-100 ölçeği; çizgiler 'şüpheli' (25) ve 'tehlikeli' (60) sınırlarını gösterir."""
    cizgi = "position:absolute;top:0;width:2px;height:100%;background:rgba(127,127,127,.75)"
    st.html(
        f"<div role='img' aria-label='Risk skoru 100 üzerinden {skor}' style='position:relative;"
        f"height:12px;border-radius:6px;overflow:hidden;background:rgba(127,127,127,.22)'>"
        f"<div style='width:{skor}%;height:100%;background:{renk}'></div>"
        f"<div style='{cizgi};left:25%'></div><div style='{cizgi};left:60%'></div></div>"
        f"<div style='position:relative;height:1.3rem;margin-top:4px;font-size:.8rem;opacity:.8'>"
        f"<span style='position:absolute;left:0'>Güvenli</span>"
        f"<span style='position:absolute;left:25%'>Şüpheli</span>"
        f"<span style='position:absolute;left:60%'>Tehlikeli</span></div>"
    )


def bilgi_satiri(etiket: str, deger: str):
    # Dışarıdan gelen metin st.text ile yazılır: link veya resim olarak yorumlanmaz
    with st.container(gap=None):
        st.caption(etiket)
        st.text(deger)


def bos_sonuc(mesaj: str):
    with st.container(border=True, height=300, horizontal_alignment="center",
                      vertical_alignment="center"):
        st.markdown("### :material/search: Sonuç burada görünecek", text_alignment="center")
        st.caption(mesaj, text_alignment="center")


def sonuc_goster(kayit: dict, tur: str, anahtar: str):
    sonuc = kayit["sonuc"]
    if sonuc["sonuc"] not in KARARLAR:
        st.warning("Adresi kontrol edip yeniden dene.", title="Bu geçerli bir link değil",
                   icon=":material/link_off:")
        return

    kutu, simge, renk, oneri = KARARLAR[sonuc["sonuc"]]
    kutu(oneri, title=sonuc["sonuc"], icon=simge)

    with st.container(border=True):
        st.metric("Risk skoru", f"{sonuc['skor']} / 100")
        risk_olcegi(sonuc["skor"], renk)

        if tur == "Link":
            bilgi_satiri("Alan adı", sonuc.get("alan", "-"))
        elif sonuc["gonderen"]:
            bilgi_satiri("Gönderen", sonuc["gonderen"])
            bilgi_satiri("Konu", sonuc["konu"] or "-")

    with st.container(border=True):
        st.markdown("### Bulgular")
        if not sonuc["bulgular"]:
            st.markdown("Belirgin bir risk işareti bulunmadı.")
        for b in sonuc["bulgular"]:
            etiket, etiket_rengi = SEVIYELER.get(b["seviye"], ("Bilgi", "blue"))
            with st.container(horizontal=True, wrap=False, gap="small"):
                st.badge(etiket, color=etiket_rengi, width=64)
                st.text(b["mesaj"], width="stretch")

    if sonuc.get("linkler"):
        with st.expander(f"Mesajdaki linkler ({len(sonuc['linkler'])})", icon=":material/link:"):
            for l in sonuc["linkler"]:
                st.text(f"{l.get('host', l['url'])}: {l['skor']} / 100, {l['sonuc']}")

    with st.container(border=True):
        st.markdown("### Açıklama")
        saglayici = "ollama" if st.session_state["ai_acik"] else "none"
        aciklama = kayit.get("aciklama")
        if not aciklama:
            st.caption("Sonucu sade Türkçe ile açıklar. Yaklaşık bir dakika sürebilir."
                       if saglayici == "ollama" else
                       "Yapay zeka kapalı. Hazır kurallardan bir açıklama yazılır.")
        if st.button("Yeniden açıkla" if aciklama else "AI ile açıkla" if saglayici == "ollama" else "Açıkla",
                     key=anahtar, type="secondary" if aciklama else "primary",
                     icon=":material/auto_awesome:"):
            with st.spinner("Açıklama yazılıyor...", show_time=True):
                kayit["aciklama"] = acikla(kayit["tur"], kayit["girdi"], sonuc, saglayici)
            st.rerun()
        if aciklama:
            st.markdown(guvenli_metin(aciklama[0]))
            st.caption(f"Kaynak: {aciklama[1]}. Yapay zeka hata yapabilir, risk skorunu esas al."
                       if "Ollama" in aciklama[1] else f"Kaynak: {aciklama[1]}")

    st.download_button("Raporu indir", rapor_metni(kayit), key=f"rapor_{anahtar}",
                       file_name=f"phishing-raporu-{kayit['zaman']:%Y%m%d-%H%M%S}.txt",
                       mime="text/plain", icon=":material/download:", on_click="ignore")


def gecmis_goster():
    gecmis = st.session_state["gecmis"]
    if not gecmis:
        bos_sonuc("Yaptığın incelemeler bu sekmede listelenir.")
        return
    with st.container(horizontal=True):
        st.metric("Toplam inceleme", len(gecmis), border=True)
        for sonuc in KARARLAR:
            st.metric(sonuc, sum(k["sonuc"]["sonuc"] == sonuc for k in gecmis), border=True)
    st.dataframe(
        [{"Saat": f"{k['zaman']:%H:%M:%S}", "Tür": k["tur"], "İncelenen": k["ozet"],
          "Risk": k["sonuc"]["skor"], "Sonuç": k["sonuc"]["sonuc"]} for k in gecmis],
        hide_index=True, alt="Bu oturumda yapılan incelemeler, risk skorları ve sonuçları",
        column_config={"İncelenen": st.column_config.TextColumn(width="large"),
                       "Risk": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%d")})
    with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
        st.caption("Geçmiş yalnızca bu sayfa açıkken tutulur, diske kaydedilmez.")
        if st.button("Geçmişi temizle", icon=":material/delete:"):
            st.session_state["gecmis"] = []
            st.rerun()


def sorular():
    st.header("Sık sorulanlar", anchor="sorular")
    with st.expander("Yapıştırdığım veriler bir yere gönderiliyor mu?"):
        st.markdown("Varsayılan ayarlarda hayır. İnceleme ve yapay zeka bu bilgisayarda çalışır. "
                    "Yalnızca Ayarlar'dan çevrimiçi kontrolleri açarsan, incelediğin linke ve alan adı "
                    "kayıt sunucularına istek gönderilir.")
    with st.expander("Risk skorunu yapay zeka mı veriyor?"):
        st.markdown("Hayır. Skoru, her bulguya puan veren sabit kurallar hesaplar: aynı girdi her zaman "
                    "aynı skoru alır. Yapay zeka yalnızca sonucu açıklar.")
    with st.expander("\"Güvenli görünüyor\" sonucu kesin mi?"):
        st.markdown("Hayır. Bilinen işaretlerin bulunmadığını gösterir. Yeni veya iyi hazırlanmış bir "
                    "saldırı gözden kaçabilir, şüphen varsa kurumu resmi numarasından ara.")


# --------------------------------------------------------------------------- #
# Sayfa
# --------------------------------------------------------------------------- #
st.session_state.setdefault("link_kayit", None)
st.session_state.setdefault("eposta_kayit", None)
st.session_state.setdefault("gecmis", [])

with st.container(horizontal_alignment="center"):
    sayfa = st.container(width=1180)

st.html(tasarim.STIL)

with sayfa:
    with st.container(horizontal=True, horizontal_alignment="distribute", vertical_alignment="center"):
        with st.container(width="content"):
            tasarim.marka()
        with st.container(key="menu", horizontal=True, width="content", gap="medium", vertical_alignment="center"):
            st.markdown("[Kontroller](#kontroller)", width="content")
            st.markdown("[Nasıl çalışır](#nasil)", width="content")
            st.markdown("[Sorular](#sorular)", width="content")
            ayarlar = st.container(width="content")
        with ayarlar.popover("Ayarlar", icon=":material/tune:"):
            st.toggle("Yapay zeka açıklaması", value=True, key="ai_acik",
                      help="Ollama ile bu bilgisayarda çalışır, ücretsizdir.")
            cevrimici = st.toggle(
                "Çevrimiçi kontroller (internet kullanır)", value=False,
                help="Yönlendirmeleri takip eder ve alan adı yaşına bakar. "
                     "Linke gerçekten istek atar, şüpheli linklerde dikkatli kullan.")
    with st.container(key="tanitim"):
        sol, sag = st.columns([6, 5], gap="large", vertical_alignment="center")
        with sol:
            tasarim.giris_metni()
        with sag:
            tasarim.ornek_kart()

    arac = st.container(key="arac")
    sekme_link, sekme_eposta, sekme_gecmis = arac.tabs([
        ":material/link: Link", ":material/mail: E-posta veya mesaj", ":material/history: Geçmiş"])

    with sekme_link:
        giris, cikti = st.columns([5, 6], gap="large")
        with giris:
            with st.form("link_form", border=False):
                url = st.text_input("İncelenecek link", key="link",
                                    placeholder="https://ornek-site.com/giris")
                gonder = st.form_submit_button("Analiz et", key="link_btn", type="primary",
                                               width="stretch", icon=":material/search:")
            if gonder:
                if url.strip():
                    with st.spinner("İnceleniyor..."):
                        link_incele(url, cevrimici)
                else:
                    link_incele("")
                    st.warning("Önce bir link gir.")
            st.caption("Ya da bir örnek dene")
            with st.container(horizontal=True):
                for ad, ornek in ORNEK_LINKLER.items():
                    st.button(ad, key=f"ornek_{ad}", on_click=ornek_link, args=(ornek,))
        with cikti:
            if st.session_state["link_kayit"]:
                with st.container(key="sonuc_link"):
                    sonuc_goster(st.session_state["link_kayit"], "Link", "ai_link")
            else:
                bos_sonuc("Bir link yapıştır ya da örneklerden birini seç.")

    with sekme_eposta:
        giris, cikti = st.columns([5, 6], gap="large")
        with giris:
            with st.form("eposta_form", border=False):
                metin = st.text_area(
                    "E-posta ya da mesaj metni", key="eposta", height=200,
                    placeholder="Mesajı buraya yapıştır",
                    help="Gmail: e-postayı aç → ⋮ → 'Orijinali göster' → tümünü kopyala. "
                         "Başlıklar SPF/DKIM/DMARC kontrolü için gereklidir.")
                gonder = st.form_submit_button("Analiz et", key="eposta_btn", type="primary",
                                               width="stretch", icon=":material/search:")
            if gonder:
                eposta_incele(metin)
                if not metin.strip():
                    st.warning("Önce bir e-posta ya da mesaj yapıştır.")
            with st.expander("E-posta dosyası yükle (.eml)", icon=":material/upload_file:"):
                st.file_uploader("E-posta dosyası, en fazla 10 MB", type="eml", key="eml",
                                 max_upload_size=10, on_change=dosya_yukle)
            st.caption("Ya da bir örnek dene")
            with st.container(horizontal=True):
                for ad, ornek in ORNEK_EPOSTALAR.items():
                    st.button(ad, key=f"ornek_{ad}", on_click=ornek_eposta, args=(ornek,))
        with cikti:
            if st.session_state["eposta_kayit"]:
                with st.container(key="sonuc_eposta"):
                    sonuc_goster(st.session_state["eposta_kayit"], "E-posta", "ai_eposta")
            else:
                bos_sonuc("Bir mesaj yapıştır ya da örneklerden birini seç.")

    with sekme_gecmis, st.container(key="gecmis"):
        gecmis_goster()

    st.space("large")
    st.header("Neleri kontrol ediyor?", anchor="kontroller")
    tasarim.kontroller()
    st.space("large")
    st.header("Nasıl çalışır?", anchor="nasil")
    tasarim.adimlar()
    st.space("large")
    sorular()
    with st.container(key="altbilgi"):
        tasarim.alt_bilgi()
