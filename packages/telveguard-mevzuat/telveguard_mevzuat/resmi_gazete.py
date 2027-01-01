"""
Resmî Gazete uyarlayıcısı.

Günlük fihrist: https://www.resmigazete.gov.tr/eskiler/YYYY/MM/YYYYMMDD.htm (windows-1254). Fihrist
paragraflardan oluşur: büyük harfli paragraflar bölüm (YASAMA BÖLÜMÜ...) ya da tür (KANUN,
YÖNETMELİKLER...) başlığıdır; bağlantı içeren paragraflar kalemdir. Kalem metni .htm ya da .pdf'tir.
İlân bölümü (ihale, icra, döviz kuru) mevzuat değildir, alınmaz. Mükerrer sayılar
(YYYYMMDDM1.htm) fihristten izlenir.
"""
import re
import time
from datetime import date
from html.parser import HTMLParser
from typing import Any, Callable, List, Optional, Tuple
from urllib.parse import urljoin

import httpx

from .belge import Belge, Kalem
from .http import NazikIstemci
from .metin import clean, decode_html, html_text, pdf_text

BASE = "https://www.resmigazete.gov.tr/eskiler/"
KAYNAK_TUR = "resmi_gazete"
BOLUMLER = {"YASAMA BÖLÜMÜ", "YÜRÜTME VE İDARE BÖLÜMÜ", "YARGI BÖLÜMÜ", "İLÂN BÖLÜMÜ", "İLAN BÖLÜMÜ"}
ILAN = {"İLÂN BÖLÜMÜ", "İLAN BÖLÜMÜ"}

_ITEM_RE = re.compile(r"(?:^|/)(\d{8})((?:M\d+)?)-(\d+)\.(htm|pdf)$", re.I)
_MUKERRER_RE = re.compile(r"(?:^|/)(\d{8})(M\d+)\.htm$", re.I)
_KARAR_SAYISI_RE = re.compile(r"Karar Sayısı\s*:\s*([\d/]+)", re.I)
_KANUN_NO_RE = re.compile(r"^(\d{3,5})\s+(.+)$")


def fihrist_url(gun: date, mukerrer: str = "") -> str:
    return f"{BASE}{gun:%Y/%m/%Y%m%d}{mukerrer}.htm"


def _upper(text: str) -> bool:
    letters = [c for c in text if c.isalpha()]
    return bool(letters) and all(c.isupper() for c in letters)


class _FihristParser(HTMLParser):
    """Paragrafları sırayla çıkarır: (metin, [(href, bağlantı metni)])."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.paragraphs: List[Tuple[str, List[Tuple[str, str]]]] = []
        self._text: List[str] = []
        self._links: List[Tuple[str, str]] = []
        self._href: Optional[str] = None
        self._atext: List[str] = []
        self._skip = 0

    def _flush(self):
        text = clean(" ".join(self._text))
        if text or self._links:
            self.paragraphs.append((text, self._links))
        self._text, self._links = [], []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self._skip += 1
        elif tag == "p":
            self._flush()
        elif tag == "a":
            self._href, self._atext = dict(attrs).get("href"), []

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head"):
            self._skip = max(0, self._skip - 1)
        elif tag == "p":
            self._flush()
        elif tag == "a" and self._href is not None:
            self._links.append((self._href, clean(" ".join(self._atext))))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self._text.append(data)
        if self._href is not None:
            self._atext.append(data)

    def close(self):
        super().close()
        self._flush()


def _title(text: str) -> str:
    return " ".join(re.sub(r"^[\s\-–—]+", "", text.replace("\xa0", " ")).split())


def parse_fihrist(raw: bytes, gun: date, url: str) -> Tuple[List[Kalem], List[str]]:
    """Fihrist -> (kalemler, izlenecek mükerrer fihrist adresleri)."""
    p = _FihristParser()
    p.feed(decode_html(raw))
    p.close()
    items: List[Kalem] = []
    extra: List[str] = []
    bolum = tur = None
    for text, links in p.paragraphs:
        if not links:
            if _upper(text) and len(text) < 80:
                if text in BOLUMLER:
                    bolum, tur = text, None
                elif text != "MEVZUAT":
                    tur = text
            continue
        for href, atext in links:
            full = urljoin(url, href)
            if _MUKERRER_RE.search(full):
                extra.append(full)
                continue
            m = _ITEM_RE.search(full)
            if not m or bolum in ILAN or not atext:
                continue                      # ilan, gazetenin tamamı (PDF), dış bağlantı
            title, sayi = _title(atext), None
            if tur == "KANUN" and (k := _KANUN_NO_RE.match(title)):
                sayi, title = k.group(1), k.group(2).strip()
            elif k := _KARAR_SAYISI_RE.search(title):
                sayi = k.group(1)
            ymd, muk, sira = m.group(1), m.group(2).lower(), m.group(3)
            items.append(Kalem(kaynak_tur=KAYNAK_TUR, id=f"{ymd[:4]}-rg-{ymd}{muk}-{sira}", baslik=title,
                               url=full, yayim_tarihi=gun, sayi=sayi, bolum=bolum, tur_basligi=tur))
    return items, extra


def kalem_from_url(url: str, baslik: str, sayi: Optional[str] = None) -> Optional[Kalem]:
    """Başka bir kaynağın (ör. KVKK karar listesi) Resmî Gazete bağlantısı -> fihristtekiyle aynı id'li kalem.

    Aynı belge iki uyarlayıcıdan gelirse tek kayıt olur: hangisi önce bulursa o kaydeder."""
    m = _ITEM_RE.search(url)
    if not m or "resmigazete.gov.tr/eskiler/" not in url:
        return None
    ymd, muk, sira = m.group(1), m.group(2).lower(), m.group(3)
    return Kalem(kaynak_tur=KAYNAK_TUR, id=f"{ymd[:4]}-rg-{ymd}{muk}-{sira}", baslik=baslik, url=url,
                 yayim_tarihi=date(int(ymd[:4]), int(ymd[4:6]), int(ymd[6:])), sayi=sayi)


class FihristYok(Exception):
    """O gün için fihrist bulunamadı (Resmî Gazete her gün yayımlanır: anormal)."""


class ResmiGazete:
    """Fihrist ve belge indirme; bekleme / yeniden deneme NazikIstemci'de."""

    def __init__(self, client, bekleme: float = 1.0, deneme: int = 3,
                 uyu: Callable[[float], None] = time.sleep, ocr: Optional[Callable[[Any], str]] = None):
        self.http = client if isinstance(client, NazikIstemci) else NazikIstemci(client, bekleme, deneme, uyu)
        self.ocr = ocr

    def _get(self, url: str) -> httpx.Response:
        return self.http.get(url)

    def fihrist(self, gun: date) -> List[Kalem]:
        r = self._get(fihrist_url(gun))
        if r.status_code == 404:
            raise FihristYok(fihrist_url(gun))
        r.raise_for_status()
        items, extra = parse_fihrist(r.content, gun, str(r.url))
        seen = {fihrist_url(gun)}
        while extra:
            url = extra.pop(0)
            if url in seen:
                continue
            seen.add(url)
            rm = self._get(url)
            if rm.status_code == 200:
                more, further = parse_fihrist(rm.content, gun, url)
                items += more
                extra += further
        return items

    def belge(self, kalem: Kalem) -> Belge:
        r = self._get(kalem.url)
        r.raise_for_status()
        if kalem.url.lower().endswith(".pdf"):
            text, stats = pdf_text(r.content, self.ocr)
            return Belge(kalem, text, "pdf", ek=stats)
        return Belge(kalem, html_text(r.content), "htm")
