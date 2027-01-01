"""
KVKK uyarlayıcısı (www.kvkk.gov.tr): İlke Kararları, Kurul Kararları, Kurul Karar Özetleri, Rehberler,
Duyurular.

Liste sayfaları `/Icerik/<no>/<kısa-ad>?page=N`, en yeniden eskiye. Son sayfadan sonraki numara son
sayfayı tekrar döndürür: bu çalıştırmada görülmüş bağlantılar tekrar gelince bölüm biter.

Listedeki bağlantı üç türden biridir:
  * Resmî Gazete PDF'i (İlke / Kurul kararları): Resmî Gazete uyarlayıcısıyla AYNI id'yle alınır, aynı
    belge iki kez toplanmaz (hangisi önce bulursa o kaydeder).
  * KVKK içerik sayfası (karar özeti, duyuru): gövde + sayfadaki KVKK PDF ekleri.
  * KVKK PDF'i (rehber, bülten): tarih listede yoksa PDF'in oluşturulma tarihi (tahmin, kayda yazılır).
Başka sitelere giden bağlantılar (ör. mevzuat.gov.tr) alınmaz, sayılır.
"""
import hashlib
import re
from dataclasses import dataclass
from datetime import date
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from .belge import Belge, Kalem
from .filtre import katla
from .http import NazikIstemci
from .metin import decode_html, html_text, pdf_date, pdf_text
from .resmi_gazete import ResmiGazete, kalem_from_url

BASE = "https://www.kvkk.gov.tr"
HOST = "www.kvkk.gov.tr"
MAX_SAYFA = 100        # bir bölümde en fazla (bugün en uzun bölüm 40 sayfa)
MAX_EK = 5             # içerik sayfası başına alınan PDF eki

AYLAR = {"ocak": 1, "subat": 2, "mart": 3, "nisan": 4, "mayis": 5, "haziran": 6, "temmuz": 7,
         "agustos": 8, "eylul": 9, "ekim": 10, "kasim": 11, "aralik": 12}
_TR_ASCII = str.maketrans("şçğüöı", "scguoi")


@dataclass(frozen=True)
class Bolum:
    ad: str
    no: int
    kisa: str
    tur: str           # datasets/mevzuat kaynak.tur

    def url(self, sayfa: int) -> str:
        return f"{BASE}/Icerik/{self.no}/{self.kisa}?page={sayfa}"


BOLUMLER: Dict[str, Bolum] = {b.ad: b for b in (
    Bolum("ilke_kararlari", 7201, "ilke-kararlari", "kvkk_karar"),
    Bolum("kurul_kararlari", 5419, "kurul-kararlari", "kvkk_karar"),
    Bolum("kurul_karar_ozetleri", 5406, "kurul-karar-ozetleri", "kvkk_karar"),
    Bolum("rehberler", 2030, "rehberler", "kvkk_rehber"),
    Bolum("duyurular", 2015, "Duyurular", "kvkk_duyuru"),
)}


@dataclass
class ListeKalemi:
    bolum: Bolum
    baslik: str
    url: str
    tarih: Optional[date] = None


def tr_tarih(text: str) -> Optional[date]:
    """'31 Aralık 2026, Perşembe' / '10 Ağustos 2025' -> date."""
    m = re.search(r"(\d{1,2})\s+([^\s\d,]+)\s+(\d{4})", text or "")
    if not m:
        return None
    ay = AYLAR.get(katla(m.group(2)).translate(_TR_ASCII))
    try:
        return date(int(m.group(3)), ay, int(m.group(1))) if ay else None
    except ValueError:
        return None


def karar_sayisi(baslik: str) -> Optional[str]:
    m = re.search(r"(\d{4}/\d+)\s*say", katla(baslik))
    return m.group(1) if m else None


def hedef(url: str) -> Optional[str]:
    """Bağlantının türü: 'rg' | 'icerik' | 'pdf' | None (dış bağlantı, alınmaz)."""
    if "resmigazete.gov.tr/eskiler/" in url:
        return "rg"
    u = urlparse(url)
    if u.netloc != HOST:
        return None
    if u.path.startswith("/Icerik/"):
        return "icerik"
    if u.path.lower().endswith(".pdf"):
        return "pdf"
    return None


def _text(fragment: str) -> str:
    return " ".join(html_text(f"<p>{fragment}</p>".encode("utf-8")).split())


_BLOCK_RE = re.compile(r'class="(?:members__item|news__box)[ "]')


def parse_liste(raw: bytes, bolum: Bolum) -> List[ListeKalemi]:
    t = decode_html(raw)
    starts = [m.start() for m in _BLOCK_RE.finditer(t)]
    out: List[ListeKalemi] = []
    seen = set()
    for i, s in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else t.find("</section>", s)
        block = t[s:end if end > s else None]
        link = re.search(r'<a href="([^"]+)"\s+class="read-more"', block) or re.search(r'<a[^>]+href="([^"]+)"', block)
        if not link:
            continue
        url = urljoin(BASE + "/", link.group(1).strip())
        h2 = re.search(r"<h2[^>]*>(.*?)</h2>", block, re.S)
        title = _text(h2.group(1)) if h2 else ""
        if not title:
            a = re.search(r'<a[^>]+title="([^"]+)"', block)
            title = _text(a.group(1)) if a else ""
        d = re.search(r'<p class="date">([^<]+)</p>', block)
        if title and url not in seen:
            seen.add(url)
            out.append(ListeKalemi(bolum, title, url, tr_tarih(d.group(1)) if d else None))
    return out


def parse_detay(raw: bytes, base_url: str) -> Tuple[Optional[str], Optional[date], str, List[str]]:
    """İçerik sayfası -> (başlık, yayım tarihi, gövde metni, KVKK PDF ekleri)."""
    t = decode_html(raw)
    d = re.search(r"Yayınlanma Tarihi:\s*</span>\s*<span>([^<]+)</span>", t)
    h = re.search(r'<h2 class="news__detail-article-title">(.*?)</h2>', t, re.S)
    s = t.find('class="news__detail-article')
    body = ""
    if s >= 0:
        e = min([x for x in (t.find('class="col-lg-4', s), t.find("sidebar-widget", s), t.find("</main>", s))
                 if x > 0] or [len(t)])
        body = t[s:e]
    text = html_text(f'<div {body}'.encode("utf-8")) if body else ""
    ekler = []
    for href in re.findall(r'href="([^"]+)"', body):
        u = urljoin(base_url, href)
        if hedef(u) == "pdf" and u not in ekler:
            ekler.append(u)
    return (_text(h.group(1)) if h else None), (tr_tarih(d.group(1)) if d else None), text, ekler[:MAX_EK]


def _stats_sum(a: Dict[str, int], b: Dict[str, int]) -> Dict[str, int]:
    return {k: a.get(k, 0) + b.get(k, 0) for k in ("sayfa", "ocr_sayfa", "okunamayan_sayfa")}


class Kvkk:
    def __init__(self, http: NazikIstemci, ocr: Optional[Callable[[Any], str]] = None,
                 bugun: Callable[[], date] = date.today):
        self.http, self.ocr, self._bugun = http, ocr, bugun
        self.rg = ResmiGazete(http, ocr=ocr)

    def liste(self, bolum: Bolum, sayfa: int) -> List[ListeKalemi]:
        r = self.http.get(bolum.url(sayfa))
        r.raise_for_status()
        return parse_liste(r.content, bolum)

    def _pdf(self, url: str) -> Tuple[str, Dict[str, int], Optional[date]]:
        r = self.http.get(url)
        r.raise_for_status()
        text, stats = pdf_text(r.content, self.ocr)
        return text, stats, pdf_date(r.content)

    def belge(self, lk: ListeKalemi) -> Optional[Belge]:
        kind = hedef(lk.url)
        kesif = {"kesif": f"kvkk/{lk.bolum.ad}"}
        if kind == "rg":
            kalem = kalem_from_url(lk.url, lk.baslik, karar_sayisi(lk.baslik))
            b = self.rg.belge(kalem)
            b.ek.update(kesif)
            return b
        if kind == "icerik":
            r = self.http.get(lk.url)
            r.raise_for_status()
            title, tarih, text, ekler = parse_detay(r.content, str(r.url))
            tarih = tarih or lk.tarih
            ek: Dict[str, Any] = {**kesif, "ek_sayisi": len(ekler)}
            stats: Dict[str, int] = {}
            for u in ekler:
                t2, s2, _ = self._pdf(u)
                text += f"\n\n[Ek: {u}]\n{t2}"
                stats = _stats_sum(stats, s2)
            ek.update(stats)
            if tarih is None:
                tarih, ek["tarih_tahmini"] = self._bugun(), "toplama_gunu"
            no = re.search(r"/Icerik/(\d+)", lk.url).group(1)
            kalem = Kalem(lk.bolum.tur, f"{tarih.year}-kvkk-{no}", title or lk.baslik, lk.url, tarih,
                          sayi=karar_sayisi(title or lk.baslik))
            return Belge(kalem, text, "htm", ek=ek)
        if kind == "pdf":
            text, stats, meta = self._pdf(lk.url)
            ek = {**kesif, **stats}
            tarih = lk.tarih
            if tarih is None and meta:
                tarih, ek["tarih_tahmini"] = meta, "pdf_olusturma"
            if tarih is None:
                tarih, ek["tarih_tahmini"] = self._bugun(), "toplama_gunu"
            h = hashlib.sha1(lk.url.encode("utf-8")).hexdigest()[:10]
            kalem = Kalem(lk.bolum.tur, f"{tarih.year}-kvkk-dosya-{h}", lk.baslik, lk.url, tarih,
                          sayi=karar_sayisi(lk.baslik))
            return Belge(kalem, text, "pdf", ek=ek)
        return None
