"""Kural tabanlı ilgi filtresi: tam metinde puanlama, her eşleşmenin metindeki yeriyle birlikte."""
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

VARSAYILAN_KURALLAR = Path(__file__).parent / "kurallar.yaml"
_FOLD = str.maketrans({"İ": "i", "I": "i", "ı": "i", "â": "a", "Â": "a", "î": "i", "Î": "i", "û": "u", "Û": "u"})
BAGLAM = 90   # eşleşmenin iki yanından alıntıya giren karakter


def katla(text: str) -> str:
    """Türkçe i / İ / ı ve şapka farkını kaldırır; uzunluğu korur (alıntı konumu bozulmasın)."""
    return text.translate(_FOLD).lower()


ALANLAR = ("metin", "kesif")   # metin: başlık + tam metin; kesif: belgenin bulunduğu liste (ör. kvkk/ilke_kararlari)


@dataclass
class Kural:
    ad: str
    puan: int
    desen: re.Pattern
    alan: str = "metin"


@dataclass
class HaricKural:
    ad: str
    desen: re.Pattern
    gerekce: str


@dataclass
class Karar:
    aday: bool
    puan: int
    eslesmeler: List[Dict[str, Any]] = field(default_factory=list)
    eksik_metin: bool = False   # okunamayan (OCR'sız taranmış) sayfa var: karar eksik metne dayanıyor
    haric: Optional[str] = None  # başlığı bir hariç tutma kuralına uydu (kuralın adı)

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"aday": self.aday, "puan": self.puan, "eslesmeler": self.eslesmeler}
        if self.eksik_metin:
            d["eksik_metin"] = True
        if self.haric:
            d["haric"] = self.haric
        return d


class Filtre:
    def __init__(self, esik: int, kurallar: List[Kural], surum: Any = None,
                 haric: Optional[List[HaricKural]] = None):
        self.esik, self.kurallar, self.surum, self.haric = esik, kurallar, surum, haric or []

    @classmethod
    def yukle(cls, path: Optional[str] = None) -> "Filtre":
        with open(path or VARSAYILAN_KURALLAR, encoding="utf-8") as f:
            cfg = yaml.safe_load(f)
        if not isinstance(cfg, dict) or not isinstance(cfg.get("esik"), int) or cfg["esik"] < 1:
            raise ValueError("kurallar: 'esik' pozitif tam sayı olmalı")
        rules = cfg.get("kurallar")
        if not isinstance(rules, list) or not rules:
            raise ValueError("kurallar: 'kurallar' boş olmayan bir liste olmalı")
        out, seen = [], set()
        for i, r in enumerate(rules):
            if not isinstance(r, dict) or not r.get("ad") or not isinstance(r.get("puan"), int) or not r.get("desen"):
                raise ValueError(f"kurallar[{i}]: 'ad', 'puan' (tam sayı) ve 'desen' gerekli")
            if r["ad"] in seen:
                raise ValueError(f"kurallar[{i}]: '{r['ad']}' iki kez tanımlı")
            seen.add(r["ad"])
            if r.get("alan", "metin") not in ALANLAR:
                raise ValueError(f"kurallar[{i}] ({r['ad']}): 'alan' {', '.join(ALANLAR)} olmalı")
            try:
                pat = re.compile(katla(r["desen"]))
            except re.error as e:
                raise ValueError(f"kurallar[{i}] ({r['ad']}): geçersiz desen: {e}") from None
            out.append(Kural(r["ad"], r["puan"], pat, r.get("alan", "metin")))
        excl = []
        for i, r in enumerate(cfg.get("haric") or []):
            if not isinstance(r, dict) or not r.get("ad") or not r.get("desen") or not r.get("gerekce"):
                raise ValueError(f"haric[{i}]: 'ad', 'desen' ve 'gerekce' gerekli")
            if r["ad"] in seen:
                raise ValueError(f"haric[{i}]: '{r['ad']}' iki kez tanımlı")
            seen.add(r["ad"])
            try:
                excl.append(HaricKural(r["ad"], re.compile(katla(r["desen"])), r["gerekce"]))
            except re.error as e:
                raise ValueError(f"haric[{i}] ({r['ad']}): geçersiz desen: {e}") from None
        return cls(cfg["esik"], out, cfg.get("surum"), excl)

    def degerlendir(self, metin: str, eksik_metin: bool = False, baslik: Optional[str] = None,
                    kesif: Optional[str] = None) -> Karar:
        """Başlık verilirse hem puana girer (metnin başına eklenir) hem hariç tutma kurallarına bakılır.
        kesif: belgenin bulunduğu liste; `alan: kesif` kuralları buna bakar (metin okunamasa da çalışır)."""
        if baslik:
            metin = f"{baslik}\n{metin}"
        folded = katla(metin)
        hits, puan = [], 0
        for k in self.kurallar:
            if k.alan == "kesif":
                if kesif and k.desen.search(katla(kesif)):
                    puan += k.puan
                    hits.append({"kural": k.ad, "puan": k.puan, "alinti": f"kesif: {kesif}"})
                continue
            m = k.desen.search(folded)
            if not m:
                continue
            puan += k.puan
            a, b = max(0, m.start() - BAGLAM), min(len(metin), m.end() + BAGLAM)
            hits.append({"kural": k.ad, "puan": k.puan,
                         "alinti": " ".join(metin[a:b].split())})
        haric = None
        if baslik:
            fb = katla(" ".join(baslik.split()))
            haric = next((h.ad for h in self.haric if h.desen.search(fb)), None)
        return Karar(puan >= self.esik and haric is None, puan, hits, eksik_metin, haric)
