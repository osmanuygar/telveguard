"""Toplanan belge: veri setiyle (datasets/mevzuat) aynı `kaynak` biçimini üretir."""
import hashlib
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Dict, Optional


@dataclass
class Kalem:
    """Bir kaynağın fihristindeki tek kayıt (henüz indirilmemiş)."""
    kaynak_tur: str            # datasets/mevzuat kaynak.tur değerleri
    id: str                    # YYYY-kisa-ad; veri seti kayıt id'siyle aynı biçim
    baslik: str
    url: str
    yayim_tarihi: date
    sayi: Optional[str] = None
    bolum: Optional[str] = None      # ör. YASAMA BÖLÜMÜ
    tur_basligi: Optional[str] = None  # ör. KANUN, YÖNETMELİKLER


@dataclass
class Belge:
    kalem: Kalem
    metin: str
    bicim: str                 # htm | pdf
    ek: Dict[str, Any] = field(default_factory=dict)

    @property
    def parmak_izi(self) -> str:
        return hashlib.sha256(self.metin.encode("utf-8")).hexdigest()

    def kaynak(self) -> Dict[str, Any]:
        """Veri seti kaydının `kaynak` bloğu: etiketlemeye doğrudan kopyalanabilir."""
        k = self.kalem
        out: Dict[str, Any] = {"tur": k.kaynak_tur, "baslik": k.baslik}
        if k.sayi:
            out["sayi"] = k.sayi
        out.update({"yayim_tarihi": k.yayim_tarihi.isoformat(), "url": k.url, "metin": f"metinler/{k.id}.txt"})
        return out
