"""HTML ve PDF'ten düz metin: filtre ve etiketleme tam metin üzerinde çalışır (başlık yetmez)."""
import html
import io
import os
import re
import shutil
import subprocess
from datetime import date
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Tuple

_CHARSET_RE = re.compile(rb"charset\s*=\s*[\"']?([A-Za-z0-9_\-]+)", re.I)
_BLOCK_TAGS = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "td"}


def decode_html(raw: bytes) -> str:
    """Sayfanın beyan ettiği karakter kümesiyle çözer (Resmî Gazete: windows-1254)."""
    m = _CHARSET_RE.search(raw[:4096])
    for enc in ([m.group(1).decode("ascii")] if m else []) + ["utf-8", "windows-1254"]:
        try:
            return raw.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("utf-8", errors="replace")


def clean(text: str) -> str:
    """Satır içi boşlukları sadeleştirir, boş satırları tekler."""
    text = text.replace("\xa0", " ").replace("\r", "")
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.split("\n")]
    out: List[str] = []
    for line in lines:
        if line or (out and out[-1]):
            out.append(line)
    return "\n".join(out).strip()


class _TextParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head"):
            self._skip += 1
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head"):
            self._skip = max(0, self._skip - 1)
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data.replace("\n", " "))


def html_text(raw: bytes) -> str:
    p = _TextParser()
    p.feed(decode_html(raw))
    p.close()
    return clean(html.unescape("".join(p.parts)))


MIN_PAGE_TEXT = 50          # bundan az metinli ve görsel içeren sayfa taranmış sayılır
MAX_RENDER_SIDE = 3000


class Tesseract:
    """`tesseract` komut satırı; gateway'in ek taramasıyla aynı yaklaşım (Python sarmalayıcısı yok)."""

    def __init__(self, langs: str = "tur", timeout: int = 60):
        self.cmd = shutil.which("tesseract")
        self.langs, self.timeout = langs, timeout

    @property
    def available(self) -> bool:
        return self.cmd is not None

    def __call__(self, image) -> str:
        buf = io.BytesIO()
        image.save(buf, format="PNG")
        proc = subprocess.run([self.cmd, "stdin", "stdout", "-l", self.langs, "--psm", "3"],
                              input=buf.getvalue(), capture_output=True, timeout=self.timeout,
                              env={**os.environ, "OMP_THREAD_LIMIT": "1"}, check=True)
        return proc.stdout.decode("utf-8", "replace")


def pdf_text(raw: bytes, ocr: Optional[Callable[[Any], str]] = None) -> Tuple[str, Dict[str, int]]:
    """PDF -> (metin, {"sayfa", "ocr_sayfa", "okunamayan_sayfa"}).

    Taranmış sayfa (metin katmanı yok, görsel var) `ocr` verilmişse OCR'dan geçer; verilmemişse
    okunamayan sayılır. Okunamayan sayfa sessizce yok sayılmaz: filtre ve özet bunu raporlar."""
    import pypdfium2 as pdfium   # gateway'in ek taramasında da kullanılan kütüphane
    import pypdfium2.raw as pdfium_c

    pdf = pdfium.PdfDocument(raw)
    stats = {"sayfa": len(pdf), "ocr_sayfa": 0, "okunamayan_sayfa": 0}
    try:
        pages = []
        for page in pdf:
            tp = page.get_textpage()
            text = tp.get_text_range()
            tp.close()
            if len(text.strip()) < MIN_PAGE_TEXT and next(
                    page.get_objects(filter=[pdfium_c.FPDF_PAGEOBJ_IMAGE], max_depth=2), None) is not None:
                if ocr is not None:
                    w, h = page.get_size()
                    scale = min(3.0, MAX_RENDER_SIDE / max(w, h, 1))
                    text = (text + "\n" + ocr(page.render(scale=scale).to_pil().convert("RGB"))).strip()
                    stats["ocr_sayfa"] += 1
                else:
                    stats["okunamayan_sayfa"] += 1
            pages.append(text)
            page.close()
        return clean("\n".join(pages)), stats
    finally:
        pdf.close()


def pdf_date(raw: bytes) -> Optional[date]:
    """PDF'in oluşturulma tarihi (CreationDate, 'D:YYYYMMDD...'); yoksa ya da bozuksa None."""
    import pypdfium2 as pdfium

    try:
        pdf = pdfium.PdfDocument(raw)
    except Exception:
        return None
    try:
        meta = pdf.get_metadata_dict()
    finally:
        pdf.close()
    m = re.match(r"(?:D:)?(\d{4})(\d{2})(\d{2})", (meta.get("CreationDate") or "").strip())
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None
