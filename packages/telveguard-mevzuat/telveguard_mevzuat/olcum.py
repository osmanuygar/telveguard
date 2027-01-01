"""
Ölçüm: filtre, uyum biriminin etiketlediği referans veri setine (datasets/mevzuat) karşı.

İP2 geçidi: ilgili metinlerin en az %95'i yakalanmalı (recall). Yanlış alarm, veri setinde değil
gerçek akışta ölçülür (ilgisiz örnekler veri setine 5'e 1 örneklenir): `ozet` toplanan belgelerde
haftalık aday sayısını verir.
"""
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any, Dict, Iterable, List

import yaml

from .filtre import Filtre


def _oran(pay: int, payda: int):
    return round(pay / payda, 4) if payda else None


def olc(veri_seti: Path, filtre: Filtre, yalniz_gozden_gecen: bool = False) -> Dict[str, Any]:
    tp = fn = fp = tn = 0
    kacan: List[str] = []
    yanlis_alarm: List[str] = []
    atlanan = 0
    for p in sorted((Path(veri_seti) / "kayitlar").glob("*.yaml")):
        rec = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        ilgili = (rec.get("etiket") or {}).get("ilgili")
        metin_yolu = Path(veri_seti) / ((rec.get("kaynak") or {}).get("metin") or "")
        if not isinstance(ilgili, bool) or not metin_yolu.is_file() or (
                yalniz_gozden_gecen and not rec.get("ikinci_goz")):
            atlanan += 1
            continue
        # Toplayıcıyla aynı: başlık puana ve hariç tutma kurallarına, keşif listesi kesif kurallarına girer
        kaynak = rec.get("kaynak") or {}
        aday = filtre.degerlendir(metin_yolu.read_text(encoding="utf-8"), baslik=kaynak.get("baslik"),
                                  kesif=kaynak.get("kesif")).aday
        if ilgili and aday:
            tp += 1
        elif ilgili:
            fn += 1
            kacan.append(rec.get("id", p.stem))
        elif aday:
            fp += 1
            yanlis_alarm.append(rec.get("id", p.stem))
        else:
            tn += 1
    return {"kayit": tp + fn + fp + tn, "atlanan": atlanan,
            "dogru_pozitif": tp, "kacan": fn, "yanlis_alarm": fp, "dogru_negatif": tn,
            "yakalama": _oran(tp, tp + fn), "kesinlik": _oran(tp, tp + fp),
            "kacan_kayitlar": kacan, "yanlis_alarm_kayitlari": yanlis_alarm}


def ozet(belgeler: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Toplanan belgeler: toplam, aday, haftalık aday ortalaması (toplanan günlere göre), okunamayan,
    kural dağılımı."""
    toplam = aday = eksik = 0
    tarihler: List[date] = []
    kurallar: Counter = Counter()
    for b in belgeler:
        toplam += 1
        f = b.get("filtre") or {}
        tarihler.append(date.fromisoformat(str(b["kaynak"]["yayim_tarihi"])))
        if f.get("eksik_metin"):
            eksik += 1
        if f.get("aday"):
            aday += 1
            kurallar.update(e["kural"] for e in f.get("eslesmeler", []))
    hafta = len(set(tarihler)) / 7   # toplanan gün sayısına göre: aradaki toplanmamış günler sayılmaz
    return {"belge": toplam, "gun": len(set(tarihler)), "aday": aday, "eksik_metin": eksik,
            "donem": [min(tarihler).isoformat(), max(tarihler).isoformat()] if tarihler else None,
            "haftalik_aday": round(aday / hafta, 2) if hafta else None,
            "aday_kurallari": dict(kurallar.most_common())}
