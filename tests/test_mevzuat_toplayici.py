"""Mevzuat toplayıcı (packages/telveguard-mevzuat): Resmî Gazete uyarlayıcısı, filtre, depo, ölçüm.

Ağa çıkılmaz: gerçek 12.3.2024 fihristi ve iki belgesi (7499 sayılı Kanun, taranmış ekli bir
Cumhurbaşkanı Kararı) tests/fixtures/mevzuat altında, HTTP httpx.MockTransport ile."""
import json
import shutil
from datetime import date
from pathlib import Path

import httpx
import pytest
import yaml

from scripts import mevzuat_veri_seti as veri_seti
from telveguard_mevzuat import cli
from telveguard_mevzuat.depo import Depo
from telveguard_mevzuat.filtre import Filtre, katla
from telveguard_mevzuat.metin import html_text, pdf_text
from telveguard_mevzuat.olcum import olc, ozet
from telveguard_mevzuat.resmi_gazete import FihristYok, ResmiGazete, fihrist_url, parse_fihrist

FIX = Path(__file__).parent / "fixtures" / "mevzuat"
GUN = date(2024, 3, 12)
FIHRIST = (FIX / "rg_20240312_fihrist.htm").read_bytes()
KANUN = (FIX / "rg_20240312-1.htm").read_bytes()
PDF = (FIX / "rg_20240312-8.pdf").read_bytes()
REAL_CLIENT = httpx.Client   # testler cli.httpx.Client'ı sahtesiyle değiştirir


# ---------------- fihrist ve metin ----------------

def test_parse_fihrist_real_index():
    items, extra = parse_fihrist(FIHRIST, GUN, fihrist_url(GUN))
    assert extra == [] and len(items) == 24                      # ilan bölümü ve gazetenin tamamı yok
    k = items[0]
    assert (k.id, k.bolum, k.tur_basligi, k.sayi) == ("2024-rg-20240312-1", "YASAMA BÖLÜMÜ", "KANUN", "7499")
    assert k.baslik == "Ceza Muhakemesi Kanunu ile Bazı Kanunlarda Değişiklik Yapılmasına Dair Kanun"
    assert k.url == "https://www.resmigazete.gov.tr/eskiler/2024/03/20240312-1.htm"
    by = {i.id: i for i in items}
    assert by["2024-rg-20240312-8"].sayi == "8246" and "\n" not in by["2024-rg-20240312-8"].baslik
    assert by["2024-rg-20240312-24"].bolum == "YARGI BÖLÜMÜ"
    assert all("ilanlar" not in i.url for i in items)
    assert all(veri_seti.ID_RE.match(i.id) for i in items)      # veri seti id biçimi


def test_parse_fihrist_follows_mukerrer():
    html = FIHRIST.replace(b"20240312-25.htm", b"20240312M1.htm")
    items, extra = parse_fihrist(html, GUN, fihrist_url(GUN))
    assert extra == ["https://www.resmigazete.gov.tr/eskiler/2024/03/20240312M1.htm"]
    mitems, _ = parse_fihrist(FIHRIST.replace(b"20240312-1.htm", b"20240312M1-1.htm"), GUN, extra[0])
    assert mitems[0].id == "2024-rg-20240312m1-1"


def test_html_text_full_law():
    text = html_text(KANUN)
    assert "Kanun No. 7499" in text and "6698 sayılı Kişisel Verilerin Korunması Kanununun" in text
    assert "beş iş günü içinde" in text and "<" not in text[:500]


def test_pdf_scanned_pages_are_reported_or_ocrd():
    text, stats = pdf_text(PDF)
    assert "Karar Sayısı: 8246" in text
    assert stats == {"sayfa": 3, "ocr_sayfa": 0, "okunamayan_sayfa": 2}   # ek sayfalar görüntü
    text, stats = pdf_text(PDF, ocr=lambda image: "OCR METNİ")
    assert stats["ocr_sayfa"] == 2 and stats["okunamayan_sayfa"] == 0 and text.count("OCR METNİ") == 2


@pytest.mark.skipif(shutil.which("tesseract") is None, reason="tesseract kurulu değil")
def test_pdf_real_ocr():
    from telveguard_mevzuat.metin import Tesseract
    text, stats = pdf_text(PDF, ocr=Tesseract())
    assert stats["ocr_sayfa"] == 2 and len(text) > 500


# ---------------- filtre ----------------

@pytest.fixture(scope="module")
def filtre():
    return Filtre.yukle()


def test_filter_flags_kvkk_change_hidden_behind_unrelated_title(filtre):
    k = filtre.degerlendir(html_text(KANUN))
    assert k.aday and k.puan >= filtre.esik
    hits = {h["kural"]: h["alinti"] for h in k.eslesmeler}
    assert {"kvkk_kanun_atfi", "kvkk_kanun_adi", "yurt_disi_aktarim"} <= set(hits)
    assert "6698 sayılı" in hits["kvkk_kanun_atfi"]               # alıntı orijinal yazımla


def test_filter_ignores_unrelated_and_marks_missing_text(filtre):
    text, stats = pdf_text(PDF)
    k = filtre.degerlendir(text, eksik_metin=stats["okunamayan_sayfa"] > 0)
    assert not k.aday and k.eksik_metin and k.to_dict()["eksik_metin"] is True


@pytest.mark.parametrize("text", [
    "KİŞİSEL VERİLERİN KORUNMASI KANUNU", "Kişisel Verileri Koruma Kurulunun kararı",
    "yapay zekâ sistemleri", "YAPAY ZEKA", "Veri Sorumluları Sicili", "yurtdışına aktarılması",
])
def test_filter_turkish_case_and_circumflex_insensitive(filtre, text):
    assert filtre.degerlendir(text).aday


def test_fold_keeps_length():
    s = "İSTANBUL ılık Işık yapay zekâ"
    assert katla(s) == "istanbul ilik işik yapay zeka" and len(katla(s)) == len(s)
    assert katla("İ I ı i â") == "i i i i a"


@pytest.mark.parametrize("cfg,msg", [
    ({"esik": 0, "kurallar": [{"ad": "a", "puan": 1, "desen": "x"}]}, "esik"),
    ({"esik": 3, "kurallar": []}, "boş olmayan"),
    ({"esik": 3, "kurallar": [{"ad": "a", "puan": 1, "desen": "("}]}, "geçersiz desen"),
    ({"esik": 3, "kurallar": [{"ad": "a", "puan": "x", "desen": "y"}]}, "tam sayı"),
    ({"esik": 3, "kurallar": [{"ad": "a", "puan": 1, "desen": "x"}, {"ad": "a", "puan": 1, "desen": "y"}]}, "iki kez"),
])
def test_invalid_rules_rejected(tmp_path, cfg, msg):
    p = tmp_path / "k.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    with pytest.raises(ValueError, match=msg):
        Filtre.yukle(str(p))


# ---------------- istemci ve toplama ----------------

def _transport(calls, fihrist=FIHRIST, fail=()):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append(url)
        if any(f in url for f in fail):
            return httpx.Response(503)
        if url.endswith("20240312.htm"):
            return httpx.Response(200, content=fihrist)
        if url.endswith("20240312-1.htm"):
            return httpx.Response(200, content=KANUN)
        if url.endswith(".pdf"):
            return httpx.Response(200, content=PDF)
        if url.endswith(".htm") and "/2024/03/20240312-" in url:
            return httpx.Response(200, content="<html><body><p>Uygulama ve Araştırma Merkezi Yönetmeliği</p></body></html>".encode())
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def _rg(calls, **kw):
    return ResmiGazete(REAL_CLIENT(transport=_transport(calls, **kw)), bekleme=0, uyu=lambda s: None)


def test_missing_index_raises(monkeypatch):
    calls = []
    with pytest.raises(FihristYok):
        _rg(calls).fihrist(date(2024, 3, 13))


def test_retries_server_errors_then_gives_up():
    calls = []
    with pytest.raises(httpx.HTTPStatusError):
        _rg(calls, fail=("20240312.htm",)).fihrist(GUN)
    assert len(calls) == 3


@pytest.fixture
def toplanmis(tmp_path, monkeypatch):
    """CLI ile bir günün toplanması (HTTP sahte, OCR yok)."""
    calls = []
    monkeypatch.setattr(cli.httpx, "Client", lambda **kw: REAL_CLIENT(transport=_transport(calls), **kw))
    monkeypatch.setattr(cli.Tesseract, "available", property(lambda self: False))
    out = tmp_path / "cikti"
    rc = cli.main(["topla", "--cikti", str(out), "--baslangic", "2024-03-12", "--bekleme", "0"])
    return out, rc, calls


def test_collect_day_end_to_end(toplanmis, capsys):
    out, rc, calls = toplanmis
    assert rc == 0
    depo = Depo(out)
    docs = {d["id"]: d for d in depo.belgeler()}
    assert len(docs) == 24
    kanun = docs["2024-rg-20240312-1"]
    assert kanun["filtre"]["aday"] and kanun["kaynak"]["sayi"] == "7499"
    assert kanun["toplama"]["bolum"] == "YASAMA BÖLÜMÜ" and len(kanun["toplama"]["parmak_izi"]) == 64
    assert [d for d in docs if docs[d]["filtre"]["aday"]] == ["2024-rg-20240312-1"]
    assert docs["2024-rg-20240312-8"]["filtre"].get("eksik_metin") is True
    assert (out / "metinler" / "2024-rg-20240312-1.txt").read_text(encoding="utf-8").startswith("12 Mart 2024")
    assert depo.durum()["resmi_gazete"]["son_gun"] == "2024-03-12"
    s = ozet(depo.belgeler())
    assert s["belge"] == 24 and s["gun"] == 1 and s["aday"] == 1 and s["haftalik_aday"] == 7.0


def test_collect_is_idempotent(toplanmis, monkeypatch):
    out, _, calls = toplanmis
    calls.clear()
    monkeypatch.setattr(cli.httpx, "Client", lambda **kw: REAL_CLIENT(transport=_transport(calls), **kw))
    assert cli.main(["topla", "--cikti", str(out), "--baslangic", "2024-03-12", "--bekleme", "0"]) == 0
    assert calls == ["https://www.resmigazete.gov.tr/eskiler/2024/03/20240312.htm"]   # yalnızca fihrist


def test_failed_day_does_not_advance_progress(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli.httpx, "Client", lambda **kw: REAL_CLIENT(transport=_transport(calls), **kw))
    monkeypatch.setattr(cli.Tesseract, "available", property(lambda self: False))
    out = tmp_path / "c"
    rc = cli.main(["topla", "--cikti", str(out), "--baslangic", "2024-03-11", "--bitis", "2024-03-12",
                   "--bekleme", "0"])
    assert rc == 1                                            # 11 Mart fihristi yok (sahte sunucuda)
    d = Depo(out).durum()["resmi_gazete"]
    assert "son_gun" not in d                                 # 12 Mart başarılı ama 11 Mart tekrar denensin
    assert d["son_hatalar"][0]["gun"] == "2024-03-11"


def test_collected_record_is_valid_dataset_record(toplanmis):
    """Toplanan belge + etiket = geçerli veri seti kaydı (etiketleme doğrudan başlar)."""
    out, _, _ = toplanmis
    rec = yaml.safe_load((out / "belgeler" / "2024-rg-20240312-1.yaml").read_text(encoding="utf-8"))
    kanit = "Standart sözleşme, imzalanmasından itibaren beş iş günü içinde veri sorumlusu veya veri işleyen tarafından Kuruma bildirilir."
    labeled = {"id": rec["id"], "kaynak": rec["kaynak"],
               "etiket": {"ilgili": True, "gerekce": "KVKK md. 9 yurt dışı aktarım usulü değişti.",
                          "etkiler": [{"hedef": "katalog", "alan": "verbis.transfer_basis_hint.text",
                                       "islem": "guncelle", "eski": "x", "yeni": "y", "madde": "md. 9/5",
                                       "kanit": kanit}]},
               "etiketleyen": {"rumuz": "U1", "tarih": "2026-12-13"}}
    path = out / "kayitlar" / f"{rec['id']}.yaml"
    assert veri_seti.validate_record(labeled, path, out) == []


# ---------------- ölçüm ----------------

def _dataset(tmp_path, records):
    base = tmp_path / "vs"
    (base / "kayitlar").mkdir(parents=True)
    (base / "metinler").mkdir()
    for rid, text, ilgili in records:
        (base / "metinler" / f"{rid}.txt").write_text(text, encoding="utf-8")
        (base / "kayitlar" / f"{rid}.yaml").write_text(yaml.safe_dump(
            {"id": rid, "kaynak": {"metin": f"metinler/{rid}.txt"}, "etiket": {"ilgili": ilgili}},
            allow_unicode=True), encoding="utf-8")
    return base


def test_measure_recall_and_precision(tmp_path, filtre, capsys):
    base = _dataset(tmp_path, [
        ("2024-kanun-7499", html_text(KANUN), True),
        ("2024-ai", "Bu yönetmelik yapay zekâ sistemlerinin kamuda kullanımını düzenler.", True),
        ("2024-balon", pdf_text(PDF)[0], False),
        ("2024-universite", "Öğrencilerin kişisel verileri ve kimlik numarası işlenir.", False),
    ])
    r = olc(base, filtre)
    assert (r["dogru_pozitif"], r["kacan"], r["yanlis_alarm"], r["dogru_negatif"]) == (2, 0, 0, 2)
    assert r["yakalama"] == 1.0 and r["kesinlik"] == 1.0
    assert cli.main(["olc", "--veri-seti", str(base)]) == 0


def test_measure_reports_missed_records_and_fails_gate(tmp_path):
    base = _dataset(tmp_path, [("2024-gizli", "Bu karar sağlık verilerinin aktarımını düzenler.", True)])
    r = olc(base, Filtre.yukle())
    assert r["kacan_kayitlar"] == ["2024-gizli"] and r["yakalama"] == 0.0
    assert cli.main(["olc", "--veri-seti", str(base)]) == 2


def test_measure_empty_dataset(capsys):
    assert cli.main(["olc", "--veri-seti", "datasets/mevzuat"]) == 0
    assert json.loads(capsys.readouterr().out)["yakalama"] is None


def test_title_is_scanned_when_body_is_image(tmp_path):
    """Gövdesi taranmış bir KVKK Kurul kararı OCR olmadan da başlığından aday olur."""
    from telveguard_mevzuat.belge import Belge, Kalem
    k = Kalem("resmi_gazete", "2026-rg-20261201-5", "Kişisel Verileri Koruma Kurulunun 2026/123 Sayılı Kararı",
              "https://www.resmigazete.gov.tr/eskiler/2026/12/20261201-5.pdf", date(2026, 12, 1))
    kayit = Depo(tmp_path).kaydet(Belge(k, "KURUL KARARI", "pdf", ek={"okunamayan_sayfa": 3}), Filtre.yukle())
    assert kayit["filtre"]["aday"] and kayit["filtre"]["eksik_metin"] is True


def test_summary_counts_collected_days_only():
    docs = [{"kaynak": {"yayim_tarihi": d}, "filtre": {"aday": True, "eslesmeler": []}}
            for d in ("2024-03-12", "2026-12-12")]
    s = ozet(docs)
    assert s["gun"] == 2 and s["haftalik_aday"] == 7.0   # 2 gün, 2 aday: haftada 7
