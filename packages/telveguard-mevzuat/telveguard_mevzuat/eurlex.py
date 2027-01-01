"""
EUR-Lex uyarlayıcısı: AB Yayın Ofisi'nin açık CELLAR SPARQL uç noktası (kayıt gerekmez).

Tüm Resmî Gazete'yi taramak yerine izlenen işlemlerle İLİŞKİLİ belgeler sorulur: değiştiren (amends),
düzelten (corrects), yürürlükten kaldıran (repeals) ve dayanağı olan (based_on: uygulama / yetki
devri işlemleri, yeterlilik kararları). Sorgunun kendisi ilk filtredir.

  * Yalnızca bağlayıcı işlemler (CELEX sektör 3) ve Resmî Gazete C serisindeki Komisyon kılavuzları
    (52...XC) alınır; Parlamento kararları, Komisyon iletişimleri, öneriler alınmaz (`baglayici_degil`).
  * Yalnızca İngilizce sürümü olan belgeler: düzeltmeler dile özgüdür (AI Act'in dört düzeltmesinin hiçbiri
    İngilizce değil); İngilizce metni değiştirmeyen düzeltme kataloğu etkilemez (`ingilizce_yok`).
  * Metin CELLAR içerik eşleştirmesiyle (XHTML, yoksa PDF) alınır. Bağlantı olarak EUR-Lex sayfası saklanır.
"""
import re
from dataclasses import dataclass
from datetime import date
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

from .belge import Belge, Kalem
from .http import NazikIstemci
from .metin import html_text, pdf_text

SPARQL = "https://publications.europa.eu/webapi/rdf/sparql"
CELLAR = "http://publications.europa.eu/resource/celex/"
KAYNAK_TUR = "eur_lex"

# Kataloğun dayandığı AB işlemleri (gateway/app/catalog/regulation.yaml: ai_act, digital_omnibus) ve
# yurt dışı aktarımın AB karşılığı (GDPR: yeterlilik kararları, standart sözleşme maddeleri).
IZLENEN: Dict[str, str] = {"ai_act": "32024R1689", "gdpr": "32016R0679"}
ILISKILER = {
    "amends": "resource_legal_amends_resource_legal",
    "corrects": "resource_legal_corrects_resource_legal",
    "repeals": "resource_legal_repeals_resource_legal",
    "based_on": "resource_legal_based_on_resource_legal",
}
_ENG = "http://publications.europa.eu/resource/authority/language/ENG"


def sorgu(celex: str) -> str:
    unions = "\n  UNION ".join(
        f'{{ ?w cdm:{prop} ?base . BIND("{rel}" AS ?rel) }}' for rel, prop in ILISKILER.items())
    return f"""PREFIX cdm: <http://publications.europa.eu/ontology/cdm#>
SELECT ?celex ?rel ?date (SAMPLE(?t) AS ?title) (COUNT(?e) AS ?eng) WHERE {{
  ?base cdm:resource_legal_id_celex "{celex}"^^<http://www.w3.org/2001/XMLSchema#string> .
  {unions}
  ?w cdm:resource_legal_id_celex ?celex .
  OPTIONAL {{ ?w cdm:work_date_document ?date }}
  OPTIONAL {{ ?e cdm:expression_belongs_to_work ?w ; cdm:expression_uses_language <{_ENG}> .
             OPTIONAL {{ ?e cdm:expression_title ?t }} }}
}} GROUP BY ?celex ?rel ?date ORDER BY DESC(?date) LIMIT 2000"""


def baglayici(celex: str) -> bool:
    return celex.startswith("3") or bool(re.match(r"^5\d{4}XC", celex))


def eurlex_url(celex: str) -> str:
    return f"https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:{celex}"


def belge_id(celex: str, tarih: date) -> str:
    slug = "-".join(p for p in re.split(r"[^a-z0-9]+", celex.lower()) if p)
    return f"{tarih.year}-eurlex-{slug}"


def sayi(celex: str) -> Optional[str]:
    """32026R1744 -> 2026/1744 (tüzük / yönerge / karar numarası)."""
    m = re.match(r"^3(\d{4})[RLD](\d{4})", celex)
    return f"{m.group(1)}/{int(m.group(2))}" if m else None


@dataclass
class Iliskili:
    izlenen: str          # ai_act | gdpr
    celex: str
    iliski: str           # amends | corrects | repeals | based_on
    tarih: Optional[date]
    baslik: str
    ingilizce: bool

    @property
    def kesif(self) -> str:
        return f"eurlex/{self.izlenen}_{self.iliski}"


def parse_sonuc(data: Dict[str, Any], izlenen: str) -> List[Iliskili]:
    out = []
    for b in data["results"]["bindings"]:
        d = b.get("date", {}).get("value")
        try:
            tarih = date.fromisoformat(d[:10]) if d else None
        except ValueError:
            tarih = None
        out.append(Iliskili(izlenen, b["celex"]["value"], b["rel"]["value"], tarih,
                            " ".join(b.get("title", {}).get("value", "").split()),
                            int(b.get("eng", {}).get("value", "0")) > 0))
    return out


class EurLex:
    def __init__(self, http: NazikIstemci, ocr: Optional[Callable[[Any], str]] = None):
        self.http, self.ocr = http, ocr

    def iliskili(self, izlenen: str) -> List[Iliskili]:
        r = self.http.get(f"{SPARQL}?{urlencode({'query': sorgu(IZLENEN[izlenen])})}",
                          headers={"Accept": "application/sparql-results+json"})
        r.raise_for_status()
        return parse_sonuc(r.json(), izlenen)

    def _metin(self, celex: str) -> Tuple[str, str, Dict[str, int]]:
        url = CELLAR + quote(celex, safe="")
        r = self.http.get(url, headers={"Accept": "application/xhtml+xml, text/html;q=0.9",
                                        "Accept-Language": "eng"})
        if r.status_code == 200 and "html" in r.headers.get("content-type", ""):
            return html_text(r.content), "htm", {}
        r = self.http.get(url, headers={"Accept": "application/pdf", "Accept-Language": "eng"})
        r.raise_for_status()
        text, stats = pdf_text(r.content, self.ocr)
        return text, "pdf", stats

    def belge(self, i: Iliskili) -> Belge:
        text, bicim, stats = self._metin(i.celex)
        tarih = i.tarih or date.today()
        ek: Dict[str, Any] = {"kesif": i.kesif, "celex": i.celex, **stats}
        if i.tarih is None:
            ek["tarih_tahmini"] = "toplama_gunu"
        kalem = Kalem(KAYNAK_TUR, belge_id(i.celex, tarih), i.baslik or i.celex, eurlex_url(i.celex), tarih,
                      sayi=sayi(i.celex))
        return Belge(kalem, text, bicim, ek=ek)
