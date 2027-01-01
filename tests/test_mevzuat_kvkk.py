"""KVKK uyarlayıcısı (telveguard_mevzuat.kvkk) ve başlığa göre hariç tutma.

Ağa çıkılmaz: www.kvkk.gov.tr'nin gerçek sayfaları (yalnızca <main> bölümü, yan menü dahil)
tests/fixtures/mevzuat/kvkk_* altında, HTTP httpx.MockTransport ile."""
from datetime import date
from pathlib import Path

import httpx
import pytest
import yaml

from scripts import mevzuat_veri_seti as veri_seti
from telveguard_mevzuat import cli
from telveguard_mevzuat.depo import Depo
from telveguard_mevzuat.filtre import Filtre
from telveguard_mevzuat.kvkk import (BOLUMLER, hedef, karar_sayisi, parse_detay, parse_liste,
                                     tr_tarih)
from telveguard_mevzuat.resmi_gazete import fihrist_url, kalem_from_url, parse_fihrist

FIX = Path(__file__).parent / "fixtures" / "mevzuat"
REAL_CLIENT = httpx.Client


def fx(name: str) -> bytes:
    return (FIX / name).read_bytes()


# ---------------- ayrıştırma ----------------

@pytest.mark.parametrize("fixture,bolum,n,kinds", [
    ("kvkk_ilke_p1.html", "ilke_kararlari", 10, {"rg", "icerik"}),
    ("kvkk_ilke_p2.html", "ilke_kararlari", 7, {"rg", "icerik"}),
    ("kvkk_ozet_p1.html", "kurul_karar_ozetleri", 10, {"icerik"}),
    ("kvkk_rehber_p1.html", "rehberler", 8, {"pdf"}),
    ("kvkk_duyuru_p1.html", "duyurular", 12, {"icerik", "pdf"}),
])
def test_parse_list_pages(fixture, bolum, n, kinds):
    items = parse_liste(fx(fixture), BOLUMLER[bolum])
    assert len(items) == n and len({i.url for i in items}) == n
    assert {hedef(i.url) for i in items} == kinds
    assert all(i.baslik and "<" not in i.baslik for i in items)
    assert not any("sidebar" in i.url for i in items)


def test_list_titles_and_dates():
    ilke = parse_liste(fx("kvkk_ilke_p1.html"), BOLUMLER["ilke_kararlari"])[0]
    assert ilke.url == "https://www.resmigazete.gov.tr/eskiler/2026/10/20261008-6.pdf"
    assert "2026/2035 Sayılı İlke Kararı" in ilke.baslik and karar_sayisi(ilke.baslik) == "2026/2035"
    duyuru = parse_liste(fx("kvkk_duyuru_p1.html"), BOLUMLER["duyurular"])
    assert duyuru[0].tarih == date(2026, 12, 31) and all(d.tarih for d in duyuru)


def test_parse_detail_page():
    title, tarih, body, ekler = parse_detay(fx("kvkk_icerik_8870.html"), "https://www.kvkk.gov.tr/Icerik/8870/2024-2196")
    assert tarih == date(2026, 8, 10) and karar_sayisi(title) == "2024/2196"
    assert len(body) > 5000 and "Avrupa Vaka Çözümleme" not in body          # yan menü gövdeye girmez
    title, tarih, body, ekler = parse_detay(fx("kvkk_icerik_9343.html"), "https://www.kvkk.gov.tr/Icerik/9343/x")
    assert tarih == date(2026, 12, 31)
    assert ekler == ["https://www.kvkk.gov.tr/SharedFolderServer/CMSFiles/MTZiMzYxNDU3MmQzMTc.pdf"]


@pytest.mark.parametrize("text,expected", [
    ("31 Aralık 2026, Perşembe", date(2026, 12, 31)), ("10 Ağustos 2025", date(2025, 8, 10)),
    ("1 Şubat 2024", date(2024, 2, 1)), ("7 Mayıs 2023, Pazar", date(2023, 5, 7)),
    ("30 Şubat 2024", None), ("tarih yok", None),
])
def test_turkish_dates(text, expected):
    assert tr_tarih(text) == expected


@pytest.mark.parametrize("url,kind", [
    ("https://www.resmigazete.gov.tr/eskiler/2026/10/20261008-6.pdf", "rg"),
    ("https://www.kvkk.gov.tr/Icerik/8870/2024-2196", "icerik"),
    ("https://www.kvkk.gov.tr/SharedFolderServer/CMSFiles/MTZi.pdf", "pdf"),
    ("http://www.mevzuat.gov.tr/Metin1.Aspx?MevzuatKod=1.5.6698", None),
    ("https://www.kvkk.gov.tr/iletisim", None),
])
def test_link_kinds(url, kind):
    assert hedef(url) == kind


def test_rg_link_gets_same_id_as_gazette_index():
    """KVKK listesindeki Resmî Gazete bağlantısı fihristteki kalemle aynı id'yi alır: tek kayıt."""
    gun = date(2024, 3, 12)
    items, _ = parse_fihrist(fx("rg_20240312_fihrist.htm"), gun, fihrist_url(gun))
    k = kalem_from_url(items[0].url, "KVKK'daki başlık")
    assert (k.id, k.yayim_tarihi, k.kaynak_tur) == (items[0].id, gun, "resmi_gazete")
    assert kalem_from_url("https://www.kvkk.gov.tr/Icerik/1/x", "b") is None


# ---------------- başlığa göre hariç tutma ----------------

@pytest.fixture(scope="module")
def filtre():
    return Filtre.yukle()


KVKK_METNI = "6698 sayılı Kişisel Verilerin Korunması Kanunu kapsamında Kişisel Verileri Koruma Kurulu"


@pytest.mark.parametrize("baslik,haric", [
    ("Kamuoyu Duyurusu (Veri İhlali Bildirimi) – Ekşi Teknoloji ve Bilişim AŞ", "veri_ihlali_bildirimi"),
    ("Çalışma Hayatında Kişisel Verilerin Korunmasına İlişkin Çalıştay Gerçekleştirildi", "etkinlik_haberi"),
    ("Kaza Mağdurlarının Kişisel Verilerinin İşlenmesi Hakkında İlke Kararı", None),
    # Canlı denemede yanlışlıkla eleniyordu: kural koyan karar, ihlal duyurusu değil
    ("Veri sorumlusu tarafından ilgili kişiye yapılan veri ihlali bildiriminde yer alması gereken asgari "
     "unsurlara ilişkin, Kişisel Verileri Koruma Kurulunun 18.09.2019 tarih ve 2019/271 sayılı Kararı", None),
])
def test_title_exclusions(filtre, baslik, haric):
    k = filtre.degerlendir(KVKK_METNI, baslik=baslik)
    assert k.haric == haric and k.aday is (haric is None) and k.puan >= filtre.esik
    assert ("haric" in k.to_dict()) is (haric is not None)


def test_decision_list_discovery_makes_unreadable_decision_a_candidate(filtre):
    """Canlı denemede kaçan 2026/2035 sayılı ilke kararı: taranmış PDF (OCR yok), başlıkta "Kurulun"."""
    baslik = ("İşverenler Tarafından Çalışanlara Tahsis Edilen Kurumsal E-Posta Hesapları ... Hakkında "
              "Kurulun 16/09/2026 Tarihli ve 2026/2035 Sayılı İlke Kararı")
    assert not filtre.degerlendir("CUMHURBAŞKANLIĞI", eksik_metin=True, baslik=baslik).aday
    k = filtre.degerlendir("CUMHURBAŞKANLIĞI", eksik_metin=True, baslik=baslik, kesif="kvkk/ilke_kararlari")
    assert k.aday and k.eksik_metin
    assert filtre.degerlendir("x", kesif="kvkk/kurul_karar_ozetleri").puan == 0   # özetlerde metin karar verir


def test_invalid_rule_field_rejected(tmp_path):
    p = tmp_path / "k.yaml"
    p.write_text(yaml.safe_dump({"esik": 3, "kurallar": [{"ad": "a", "puan": 3, "desen": "x", "alan": "url"}]}),
                 encoding="utf-8")
    with pytest.raises(ValueError, match="alan"):
        Filtre.yukle(str(p))


def test_measure_uses_discovery(tmp_path, filtre):
    from telveguard_mevzuat.olcum import olc
    base = tmp_path / "vs"
    (base / "kayitlar").mkdir(parents=True)
    (base / "metinler").mkdir()
    (base / "metinler" / "2026-rg-20261008-6.txt").write_text("CUMHURBAŞKANLIĞI", encoding="utf-8")
    (base / "kayitlar" / "2026-rg-20261008-6.yaml").write_text(yaml.safe_dump({
        "id": "2026-rg-20261008-6", "etiket": {"ilgili": True},
        "kaynak": {"baslik": "Kurulun 2026/2035 Sayılı İlke Kararı", "metin": "metinler/2026-rg-20261008-6.txt",
                   "kesif": "kvkk/ilke_kararlari"}}, allow_unicode=True), encoding="utf-8")
    assert olc(base, filtre)["yakalama"] == 1.0


def test_exclusions_need_reason(tmp_path):
    p = tmp_path / "k.yaml"
    p.write_text(yaml.safe_dump({"esik": 3, "kurallar": [{"ad": "a", "puan": 3, "desen": "x"}],
                                 "haric": [{"ad": "b", "desen": "y"}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="gerekce"):
        Filtre.yukle(str(p))


# ---------------- toplama (sahte HTTP) ----------------

RG_PDF = fx("rg_20240312-8.pdf")
RG_HTM = fx("rg_20240312-1.htm")
SYNTH_LIST = ('<main><section class="members"><div class="members__item d-flex"><div class="members__item-meta w-100">'
              '<h2>Kurulun 2024/100 Sayılı Kararı (eş belge)</h2>'
              '<a href="https://www.resmigazete.gov.tr/eskiler/2024/03/20240312-1.htm" class="read-more">Devamını Gör</a>'
              '</div></div><div class="members__item d-flex"><div class="members__item-meta w-100">'
              '<h2>Kanun metni</h2><a href="http://www.mevzuat.gov.tr/Metin1.Aspx?MevzuatNo=6698" class="read-more">Gör</a>'
              '</div></div><div class="members__item d-flex"><div class="members__item-meta w-100">'
              '<h2>Kurulun 2024/101 Sayılı Kararı</h2>'
              '<a href="https://www.resmigazete.gov.tr/eskiler/2024/03/20240312-8.pdf" class="read-more">Devamını Gör</a>'
              '</div></div></section></main>').encode()

LISTS = {  # bölüm -> sayfa -> fikstür; son sayfadan sonrası son sayfayı tekrarlar (gerçek site gibi)
    "ilke-kararlari": ["kvkk_ilke_p1.html", "kvkk_ilke_p2.html"],
    "kurul-kararlari": [SYNTH_LIST],
    "kurul-karar-ozetleri": ["kvkk_ozet_p1.html"],
    "rehberler": ["kvkk_rehber_p1.html"],
    "Duyurular": ["kvkk_duyuru_p1.html"],
}


def _transport(calls):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        if url.startswith("https://www.kvkk.gov.tr/Icerik/") and "?page=" in url:
            kisa = url.split("/")[5].split("?")[0]
            pages = LISTS[kisa]
            page = pages[min(int(url.split("page=")[1]), len(pages)) - 1]
            return httpx.Response(200, content=page if isinstance(page, bytes) else fx(page))
        if url.startswith("https://www.kvkk.gov.tr/Icerik/"):
            return httpx.Response(200, content=fx("kvkk_icerik_9343.html" if "/9343/" in url else "kvkk_icerik_8870.html"))
        if url.endswith(".pdf"):
            return httpx.Response(200, content=RG_PDF)
        if url.endswith("20240312-1.htm"):
            return httpx.Response(200, content=RG_HTM)
        if url.endswith("20240312.htm"):
            return httpx.Response(200, content=fx("rg_20240312_fihrist.htm"))
        if "resmigazete.gov.tr/eskiler/2024/03/20240312-" in url:
            return httpx.Response(200, content="<p>Uygulama ve Araştırma Merkezi Yönetmeliği</p>".encode())
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def _run(monkeypatch, out, *args):
    calls = []
    monkeypatch.setattr(cli.httpx, "Client", lambda **kw: REAL_CLIENT(transport=_transport(calls), **kw))
    monkeypatch.setattr(cli.Tesseract, "available", property(lambda self: False))
    rc = cli.main(["topla", "--cikti", str(out), "--bekleme", "0", *args])
    return rc, calls


@pytest.fixture
def kvkk_tum(tmp_path, monkeypatch, capsys):
    out = tmp_path / "c"
    rc, calls = _run(monkeypatch, out, "--kaynak", "kvkk", "--tum")
    return out, rc, calls, capsys.readouterr().out


def test_collect_kvkk_archive(kvkk_tum):
    out, rc, calls, stdout = kvkk_tum
    assert rc == 0
    docs = {d["id"]: d for d in Depo(out).belgeler()}
    by_url = {d["kaynak"]["url"]: d for d in docs.values()}
    assert len(by_url) == len(docs)                                          # aynı adres iki kez yok

    ilke = by_url["https://www.resmigazete.gov.tr/eskiler/2026/10/20261008-6.pdf"]   # RG bağlantısı
    assert ilke["id"] == "2026-rg-20261008-6" and ilke["kaynak"]["tur"] == "resmi_gazete"
    assert ilke["kaynak"]["sayi"] == "2026/2035" and ilke["kaynak"]["kesif"] == "kvkk/ilke_kararlari"
    assert ilke["filtre"]["aday"] and any(e["kural"] == "kvkk_karar_listesi" for e in ilke["filtre"]["eslesmeler"])

    ozet = by_url["https://www.kvkk.gov.tr/Icerik/8870/2024-2196"]          # içerik sayfası
    assert ozet["id"] == "2026-kvkk-8870" and ozet["kaynak"]["tur"] == "kvkk_karar"
    assert ozet["kaynak"]["yayim_tarihi"] == "2026-08-10" and ozet["filtre"]["aday"]

    rehber = next(d for d in docs.values() if d["kaynak"]["tur"] == "kvkk_rehber")   # doğrudan PDF
    assert "-kvkk-dosya-" in rehber["id"] and rehber["toplama"]["tarih_tahmini"] == "pdf_olusturma"
    assert rehber["kaynak"]["yayim_tarihi"] == "2024-03-11"

    duyuru = by_url["https://www.kvkk.gov.tr/Icerik/9343/6698-sayili-kisisel-verilerin-korunmasi-kanunu-kapsaminda-2027-yili-idari-para-cezasi-tutarlari"]
    assert duyuru["kaynak"]["tur"] == "kvkk_duyuru" and duyuru["toplama"]["ek_sayisi"] == 1
    assert "[Ek: https://www.kvkk.gov.tr/SharedFolderServer/CMSFiles/MTZiMzYxNDU3MmQzMTc.pdf]" in \
        (out / "metinler" / f"{duyuru['id']}.txt").read_text(encoding="utf-8")

    assert "2024-rg-20240312-1" in docs                                      # kurul listesindeki RG eşi
    assert not any("mevzuat.gov.tr" in u for u in calls)                     # dış bağlantı alınmaz
    assert sum("ilke-kararlari?page=" in u for u in calls) == 3              # 1, 2, 3 (=2 tekrar) -> dur
    line = next(ln for ln in stdout.splitlines() if '"kvkk"' in ln)
    assert '"dis_baglanti": 1' in line


def test_kvkk_records_are_valid_dataset_records(kvkk_tum):
    out = kvkk_tum[0]
    for d in Depo(out).belgeler():
        rec = {"id": d["id"], "kaynak": d["kaynak"],
               "etiket": {"ilgili": False, "gerekce": "test"}, "etiketleyen": {"rumuz": "U1", "tarih": "2027-01-01"}}
        assert veri_seti.validate_record(rec, out / "kayitlar" / f"{d['id']}.yaml", out) == [], d["id"]


def test_daily_run_stops_at_known_page(kvkk_tum, monkeypatch):
    out = kvkk_tum[0]
    rc, calls = _run(monkeypatch, out, "--kaynak", "kvkk")
    assert rc == 0
    assert all("?page=1" in u for u in calls)                                # her bölümde yalnızca 1. sayfa
    assert len(calls) == len(BOLUMLER)                                       # belge indirilmez


def test_gazette_skips_document_already_found_via_kvkk(kvkk_tum, monkeypatch):
    out = kvkk_tum[0]
    rc, calls = _run(monkeypatch, out, "--kaynak", "resmi-gazete", "--baslangic", "2024-03-12")
    assert rc == 0 and not any(u.endswith("20240312-1.htm") for u in calls)


def test_empty_list_page_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setitem(LISTS, "rehberler", [b"<main>yeni tasarim</main>"])
    rc, _ = _run(monkeypatch, tmp_path / "c", "--kaynak", "kvkk", "--bolum", "rehberler")
    assert rc == 1
    assert Depo(tmp_path / "c").durum()["kvkk"]["son_hatalar"][0]["hata"].startswith("liste boş")


def test_gazette_first_then_kvkk_list_adds_discovery(tmp_path, monkeypatch):
    """Resmî Gazete'den aday olmadan toplanan belge KVKK Kurul kararları listesinde görülünce yeniden
    değerlendirilir: keşif kaydedilir, aday olur, belge tekrar indirilmez."""
    out = tmp_path / "c"
    assert _run(monkeypatch, out, "--kaynak", "resmi-gazete", "--baslangic", "2024-03-12")[0] == 0
    before = yaml.safe_load((out / "belgeler" / "2024-rg-20240312-8.yaml").read_text(encoding="utf-8"))
    assert not before["filtre"]["aday"] and "kesif" not in before["kaynak"]
    rc, calls = _run(monkeypatch, out, "--kaynak", "kvkk", "--bolum", "kurul_kararlari")
    assert rc == 0 and not any(u.endswith("20240312-8.pdf") for u in calls)
    after = yaml.safe_load((out / "belgeler" / "2024-rg-20240312-8.yaml").read_text(encoding="utf-8"))
    assert after["kaynak"]["kesif"] == "kvkk/kurul_kararlari" and after["filtre"]["aday"]
    assert after["kaynak"]["baslik"] == before["kaynak"]["baslik"]          # fihrist başlığı korunur


# ---------------- TLS: eksik ara sertifika ----------------

def test_bundled_intermediates_load_and_are_not_expiring(tmp_path):
    """ca/*.pem yüklenir; süresinin bitmesine 60 günden az kala test kırılır (yenilemeyi unutmamak için)."""
    import ssl
    from datetime import datetime, timedelta, timezone

    from telveguard_mevzuat.tls import CA_KLASORU, ssl_baglami
    pems = sorted(CA_KLASORU.glob("*.pem"))
    assert [p.name for p in pems] == ["globalsign-gcc-r46-ov-tls-ca-2025.pem"]
    only = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    only.load_verify_locations(cafile=str(pems[0]))
    cert = only.get_ca_certs()[0]
    assert dict(x[0] for x in cert["subject"])["commonName"] == "GlobalSign GCC R46 OV TLS CA 2025"
    bitis = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
    assert bitis - datetime.now(timezone.utc) > timedelta(days=60), \
        f"{pems[0].name} {bitis:%Y-%m-%d} tarihinde bitiyor: yenisini ekleyin (README: TLS)"
    ctx = ssl_baglami()
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert len(ctx.get_ca_certs()) > 100                                    # certifi kökleri de yüklü
    bad = tmp_path / "bad.pem"
    bad.write_text("bozuk", encoding="utf-8")
    with pytest.raises(ssl.SSLError):
        ssl_baglami(str(bad))
