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
        self._urls = None

    def var(self, belge_id: str) -> bool:
        return (self.root / "belgeler" / f"{belge_id}.yaml").is_file()

    def _url_index(self) -> Dict[str, str]:
        if self._urls is None:
            self._urls = {(d.get("kaynak") or {}).get("url"): d["id"] for d in self.belgeler()}
        return self._urls

    def url_bilinen(self, url: str) -> bool:
        """Bu adresten belge daha önce kaydedildi mi (id'si indirmeden önce bilinmeyen KVKK belgeleri için)."""
        return url in self._url_index()

    def _yaz(self, kayit: Dict[str, Any]) -> None:
        (self.root / "belgeler" / f"{kayit['id']}.yaml").write_text(
            yaml.safe_dump(kayit, allow_unicode=True, sort_keys=False, width=110), encoding="utf-8")

    @staticmethod
    def _filtrele(filtre: Filtre, metin: str, kaynak: Dict[str, Any], eksik: bool) -> Dict[str, Any]:
        # Başlık da taranır: gövdesi taranmış görüntü olan bir Kurul kararı OCR olmadan da başlığından yakalanır
        karar = filtre.degerlendir(metin, eksik_metin=eksik, baslik=kaynak.get("baslik"), kesif=kaynak.get("kesif"))
        return {**karar.to_dict(), "kurallar_surum": filtre.surum, "esik": filtre.esik}

    def kaydet(self, belge: Belge, filtre: Filtre) -> Dict[str, Any]:
        k = belge.kalem
        ek = dict(belge.ek)
        kaynak = belge.kaynak()
        if ek.get("kesif"):
            kaynak["kesif"] = ek.pop("kesif")   # veri seti kaydına geçer: olc aynı kararı yeniden üretir
        kayit = {
            "id": k.id,
            "kaynak": kaynak,
            "filtre": self._filtrele(filtre, belge.metin, kaynak, ek.get("okunamayan_sayfa", 0) > 0),
            "toplama": {"bolum": k.bolum, "tur_basligi": k.tur_basligi, "bicim": belge.bicim,
                        "parmak_izi": belge.parmak_izi, **ek,
                        "alindi": datetime.now(timezone.utc).isoformat(timespec="seconds")},
        }
        (self.root / "metinler" / f"{k.id}.txt").write_text(belge.metin + "\n", encoding="utf-8")
        self._yaz(kayit)
        if self._urls is not None:
            self._urls[k.url] = k.id
        return kayit

    def kesif_ekle(self, url: str, kesif: str, filtre: Filtre) -> Optional[Dict[str, Any]]:
        """Daha önce başka yoldan (ör. Resmî Gazete fihristi) toplanmış belge bir listede de görüldü:
        keşif bilgisi eklenir ve filtre yeniden çalışır. Kayıt değiştiyse güncel kaydı döndürür."""
        bid = self._url_index().get(url)
        if bid is None:
            return None
        path = self.root / "belgeler" / f"{bid}.yaml"
        kayit = yaml.safe_load(path.read_text(encoding="utf-8"))
        if kayit["kaynak"].get("kesif"):
            return None
        kayit["kaynak"]["kesif"] = kesif
        metin = (self.root / "metinler" / f"{bid}.txt").read_text(encoding="utf-8")
        kayit["filtre"] = self._filtrele(filtre, metin, kayit["kaynak"],
                                         kayit.get("toplama", {}).get("okunamayan_sayfa", 0) > 0)
        self._yaz(kayit)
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
