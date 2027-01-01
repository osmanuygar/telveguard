"""EUR-Lex uyarlayıcısı (telveguard_mevzuat.eurlex): CELLAR SPARQL + içerik eşleştirmesi.

Ağa çıkılmaz: AB Yayın Ofisi'nin gerçek SPARQL yanıtları (AI Act ve GDPR ile ilişkili işlemler) ve
bir gerçek XHTML belge tests/fixtures/mevzuat/eurlex_* altında, HTTP httpx.MockTransport ile."""
import json
from datetime import date
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from scripts import mevzuat_veri_seti as veri_seti
from telveguard_mevzuat import cli
from telveguard_mevzuat.depo import Depo
from telveguard_mevzuat.eurlex import (ILISKILER, IZLENEN, baglayici, belge_id, eurlex_url, parse_sonuc,
                                       sayi, sorgu)
from telveguard_mevzuat.filtre import Filtre

FIX = Path(__file__).parent / "fixtures" / "mevzuat"
REAL_CLIENT = httpx.Client
SPARQL_JSON = {ad: json.loads((FIX / f"eurlex_sparql_{ad}.json").read_text(encoding="utf-8")) for ad in IZLENEN}
XHTML = (FIX / "eurlex_32025D1226.xhtml").read_bytes()
PDF = (FIX / "rg_20240312-8.pdf").read_bytes()


# ---------------- sorgu ve sonuç ----------------

def test_query_covers_watched_act_and_all_relations():
    q = sorgu("32024R1689")
    assert '"32024R1689"^^' in q and "language/ENG" in q
    assert all(prop in q for prop in ILISKILER.values())


def test_parse_real_ai_act_results():
    items = parse_sonuc(SPARQL_JSON["ai_act"], "ai_act")
    assert len(items) == 19
    by = {i.celex: i for i in items}
    omnibus = by["32026R1744"]
    assert (omnibus.iliski, omnibus.tarih, omnibus.ingilizce) == ("amends", date(2026, 7, 8), True)
    assert omnibus.baslik.startswith("Regulation (EU) 2026/1744") and omnibus.kesif == "eurlex/ai_act_amends"
    assert not by["32024R1689R(03)"].ingilizce                      # yalnızca Çekçe düzeltme
    kept = [i.celex for i in items if baglayici(i.celex) and i.ingilizce]
    assert sorted(kept) == ["32025R0454", "32026R1744", "32026R1755", "32026R2487", "52026XC06005"]


@pytest.mark.parametrize("celex,ok", [
    ("32026R1744", True), ("32021D0914", True), ("32024R1689R(04)", True), ("52026XC06005", True),
    ("52026IP0183", False), ("52026DC0234", False), ("52025PC0836", False),
])
def test_binding_acts_only(celex, ok):
    assert baglayici(celex) is ok


def test_ids_numbers_and_links():
    assert belge_id("32026R1744", date(2026, 7, 8)) == "2026-eurlex-32026r1744"
    assert belge_id("32024R1689R(04)", date(2026, 5, 4)) == "2026-eurlex-32024r1689r-04"
    assert veri_seti.ID_RE.match(belge_id("32024R1689R(04)", date(2026, 5, 4)))
    assert (sayi("32026R1744"), sayi("32021D0914"), sayi("52026XC06005")) == ("2026/1744", "2021/914", None)
    assert eurlex_url("32026R1744") == "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32026R1744"


def test_discovery_rule_makes_related_acts_candidates():
    f = Filtre.yukle()
    assert f.degerlendir("Commission Implementing Decision", kesif="eurlex/gdpr_based_on").aday
    assert f.degerlendir("x", kesif="eurlex/baska_islem_amends").puan == 0
    assert f.degerlendir("adequate level of protection for personal data under Regulation (EU) 2016/679").puan >= 4


# ---------------- toplama (sahte HTTP) ----------------

def _transport(calls, sparql=None, fail_xhtml=("32026R2835",)):
    sparql = sparql or SPARQL_JSON

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        calls.append((url, request.headers.get("accept", "")))
        if url.startswith("https://publications.europa.eu/webapi/rdf/sparql"):
            q = parse_qs(urlparse(url).query)["query"][0]
            ad = next(a for a, c in IZLENEN.items() if f'"{c}"' in q)
            body = sparql[ad]
            return httpx.Response(body, json={}) if isinstance(body, int) else httpx.Response(200, json=body)
        if url.startswith("http://publications.europa.eu/resource/celex/"):
            celex = url.rsplit("/", 1)[1]
            if "xhtml" in request.headers.get("accept", ""):
                if any(c in celex for c in fail_xhtml):
                    return httpx.Response(406)          # yalnızca PDF olan eski belge gibi
                return httpx.Response(200, content=XHTML, headers={"content-type": "application/xhtml+xml;charset=UTF-8"})
            return httpx.Response(200, content=PDF, headers={"content-type": "application/pdf"})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def _run(monkeypatch, out, **kw):
    calls = []
    monkeypatch.setattr(cli.httpx, "Client", lambda **k: REAL_CLIENT(transport=_transport(calls, **kw), **k))
    monkeypatch.setattr(cli.Tesseract, "available", property(lambda self: False))
    rc = cli.main(["topla", "--cikti", str(out), "--kaynak", "eurlex", "--bekleme", "0"])
    return rc, calls


@pytest.fixture
def toplanmis(tmp_path, monkeypatch, capsys):
    out = tmp_path / "c"
    rc, calls = _run(monkeypatch, out)
    return out, rc, calls, capsys.readouterr().out


def test_collect_related_acts(toplanmis):
    out, rc, calls, stdout = toplanmis
    assert rc == 0
    line = json.loads(next(ln for ln in stdout.splitlines() if '"eur_lex"' in ln))
    assert (line["kalem"], line["yeni"], line["baglayici_degil"], line["ingilizce_yok"], line["hata"]) == (111, 20, 85, 6, 0)
    docs = {d["id"]: d for d in Depo(out).belgeler()}
    omnibus = docs["2026-eurlex-32026r1744"]
    assert omnibus["kaynak"]["tur"] == "eur_lex" and omnibus["kaynak"]["sayi"] == "2026/1744"
    assert omnibus["kaynak"]["kesif"] == "eurlex/ai_act_amends" and omnibus["filtre"]["aday"]
    assert omnibus["kaynak"]["url"] == eurlex_url("32026R1744") and omnibus["toplama"]["celex"] == "32026R1744"
    assert docs["2026-eurlex-32026r2835"]["toplama"]["bicim"] == "pdf"          # XHTML yoksa PDF
    assert all(d["filtre"]["aday"] for d in docs.values())
    sparql_calls = [(u, a) for u, a in calls if "sparql" in u]
    assert len(sparql_calls) == 2 and all("sparql-results+json" in a for _, a in sparql_calls)
    assert not any("32024R1689R" in u for u, _ in calls)                       # İngilizcesi olmayan düzeltme


def test_eurlex_records_are_valid_dataset_records(toplanmis):
    out = toplanmis[0]
    for d in Depo(out).belgeler():
        rec = {"id": d["id"], "kaynak": d["kaynak"],
               "etiket": {"ilgili": False, "gerekce": "test"}, "etiketleyen": {"rumuz": "U1", "tarih": "2027-01-01"}}
        assert veri_seti.validate_record(rec, out / "kayitlar" / f"{d['id']}.yaml", out) == [], d["id"]


def test_second_run_downloads_nothing(toplanmis, monkeypatch):
    out = toplanmis[0]
    rc, calls = _run(monkeypatch, out)
    assert rc == 0 and all("sparql" in u for u, _ in calls) and len(calls) == 2


@pytest.mark.parametrize("sparql,msg", [
    ({"ai_act": {"head": {}, "results": {"bindings": []}}, "gdpr": SPARQL_JSON["gdpr"]}, "SPARQL sonucu boş"),
    ({"ai_act": 503, "gdpr": SPARQL_JSON["gdpr"]}, "SPARQL sorgusu başarısız"),
])
def test_sparql_problems_are_errors(tmp_path, monkeypatch, sparql, msg):
    import functools
    monkeypatch.setattr(cli, "NazikIstemci", functools.partial(cli.NazikIstemci, uyu=lambda s: None))  # 5xx beklemesi
    rc, _ = _run(monkeypatch, tmp_path / "c", sparql=sparql)
    assert rc == 1
    hata = Depo(tmp_path / "c").durum()["eur_lex"]["son_hatalar"][0]
    assert hata["izlenen"] == "ai_act" and hata["hata"].startswith(msg)
    assert len(list(Depo(tmp_path / "c").belgeler())) == 15                    # GDPR yine toplandı
