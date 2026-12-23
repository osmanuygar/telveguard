"""
Toplama çıktısı: veri setiyle (datasets/mevzuat) aynı düzen, etiketlemeye doğrudan aday olur.

    <cikti>/belgeler/<id>.yaml   kaynak (veri seti biçimi) + filtre kararı + toplama bilgisi
    <cikti>/metinler/<id>.txt    tam metin
    <cikti>/durum.json           kaynak başına son başarılı gün ve son hatalar (sağlık izleme)
"""
import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional

import yaml

from .belge import Belge
from .filtre import Filtre

SON_HATA = 50   # durum.json'da tutulan son hata sayısı


class Depo:
    def __init__(self, root: Path):
        self.root = Path(root)
        (self.root / "belgeler").mkdir(parents=True, exist_ok=True)
        (self.root / "metinler").mkdir(parents=True, exist_ok=True)

    def var(self, belge_id: str) -> bool:
        return (self.root / "belgeler" / f"{belge_id}.yaml").is_file()

    def kaydet(self, belge: Belge, filtre: Filtre) -> Dict[str, Any]:
        k = belge.kalem
        # Başlık da taranır: gövdesi taranmış görüntü olan bir Kurul kararı OCR olmadan da başlığından yakalanır
        karar = filtre.degerlendir(f"{k.baslik}\n{belge.metin}", eksik_metin=belge.ek.get("okunamayan_sayfa", 0) > 0)
        kayit = {
            "id": k.id,
            "kaynak": belge.kaynak(),
            "filtre": {**karar.to_dict(), "kurallar_surum": filtre.surum, "esik": filtre.esik},
            "toplama": {"bolum": k.bolum, "tur_basligi": k.tur_basligi, "bicim": belge.bicim,
                        "parmak_izi": belge.parmak_izi, **belge.ek,
                        "alindi": datetime.now(timezone.utc).isoformat(timespec="seconds")},
        }
        (self.root / "metinler" / f"{k.id}.txt").write_text(belge.metin + "\n", encoding="utf-8")
        (self.root / "belgeler" / f"{k.id}.yaml").write_text(
            yaml.safe_dump(kayit, allow_unicode=True, sort_keys=False, width=110), encoding="utf-8")
        return kayit

    def belgeler(self) -> Iterator[Dict[str, Any]]:
        for p in sorted((self.root / "belgeler").glob("*.yaml")):
            yield yaml.safe_load(p.read_text(encoding="utf-8"))

    # ---------------- durum ----------------

    def durum(self) -> Dict[str, Any]:
        p = self.root / "durum.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}

    def durum_yaz(self, kaynak: str, son_gun: Optional[date], hatalar: List[Dict[str, str]]) -> None:
        d = self.durum()
        k = d.setdefault(kaynak, {})
        if son_gun and (not k.get("son_gun") or son_gun.isoformat() > k["son_gun"]):
            k["son_gun"] = son_gun.isoformat()
        k["son_calisma"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        k["son_hatalar"] = (k.get("son_hatalar", []) + hatalar)[-SON_HATA:]
        (self.root / "durum.json").write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")


def gunler(baslangic: date, bitis: date) -> Iterable[date]:
    d = baslangic
    while d <= bitis:
        yield d
        d += timedelta(days=1)
