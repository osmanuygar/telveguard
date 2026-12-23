"""
telve-mevzuat: mevzuat toplayıcı (Ar-Ge İP2).

    telve-mevzuat topla --cikti /veri/mevzuat --baslangic 2024-03-12 [--bitis 2024-03-20]
    telve-mevzuat topla --cikti /veri/mevzuat                 # son başarılı günden bugüne (cron)
    telve-mevzuat ozet  --cikti /veri/mevzuat
    telve-mevzuat olc   --veri-seti datasets/mevzuat [--yalniz-gozden-gecen]

Çıkış kodu: hata yoksa 0; fihrist / belge alınamadıysa 1 (cron uyarısı için), ölçümde yakalama
hedefin altındaysa 2.
"""
import argparse
import json
import logging
import os
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import List, Optional

import httpx

from . import __version__
from .depo import Depo, gunler
from .filtre import Filtre
from .metin import Tesseract
from .olcum import olc, ozet
from .resmi_gazete import KAYNAK_TUR, FihristYok, ResmiGazete

log = logging.getLogger("telveguard.mevzuat")
HEDEF_YAKALAMA = 0.95
# Kuruma ya da kişiye işaret etmeyen genel bir istemci adı; MEVZUAT_USER_AGENT ile değiştirilebilir
USER_AGENT = os.getenv("MEVZUAT_USER_AGENT", f"mevzuat-toplayici/{__version__}")


def _date(s: str) -> date:
    return date.fromisoformat(s)


def topla(args) -> int:
    depo = Depo(Path(args.cikti))
    filtre = Filtre.yukle(args.kurallar)
    son = depo.durum().get(KAYNAK_TUR, {}).get("son_gun")
    bas = args.baslangic or (_date(son) + timedelta(days=1) if son else date.today())
    bit = args.bitis or (args.baslangic if args.baslangic else date.today())
    ocr = Tesseract()
    if not ocr.available:
        log.warning("tesseract yok: taranmış PDF sayfaları okunamayacak (belgede eksik_metin işaretlenir)")
    hatalar: List[dict] = []
    sayac = {"gun": 0, "kalem": 0, "yeni": 0, "aday": 0, "eksik_metin": 0}
    son_basarili: Optional[date] = None
    kesildi = False   # son başarılı gün yalnızca kesintisiz ilerler: başarısız gün cron'da tekrar denenir
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=30, follow_redirects=True) as client:
        rg = ResmiGazete(client, bekleme=args.bekleme, ocr=ocr if ocr.available else None)
        for gun in gunler(bas, bit):
            sayac["gun"] += 1
            try:
                kalemler = rg.fihrist(gun)
            except FihristYok as e:
                hatalar.append({"gun": gun.isoformat(), "hata": f"fihrist yok: {e}"})
                kesildi = True
                continue
            except httpx.HTTPError as e:
                hatalar.append({"gun": gun.isoformat(), "hata": f"fihrist alınamadı: {e}"})
                kesildi = True
                continue
            if not kalemler:
                hatalar.append({"gun": gun.isoformat(), "hata": "fihristte mevzuat kalemi yok"})
            gun_hatasi = False
            for k in kalemler:
                sayac["kalem"] += 1
                if depo.var(k.id):
                    continue
                try:
                    kayit = depo.kaydet(rg.belge(k), filtre)
                except Exception as e:   # tek belge tüm günü durdurmasın; hata kaydedilir
                    hatalar.append({"gun": gun.isoformat(), "id": k.id, "hata": f"{type(e).__name__}: {e}"})
                    gun_hatasi = True
                    continue
                sayac["yeni"] += 1
                sayac["aday"] += kayit["filtre"]["aday"]
                sayac["eksik_metin"] += bool(kayit["filtre"].get("eksik_metin"))
                if kayit["filtre"]["aday"]:
                    log.info("aday %s (%s puan): %s", k.id, kayit["filtre"]["puan"], k.baslik[:100])
            if gun_hatasi:
                kesildi = True
            elif not kesildi:
                son_basarili = gun
    depo.durum_yaz(KAYNAK_TUR, son_basarili, hatalar)
    print(json.dumps({**sayac, "hata": len(hatalar)}, ensure_ascii=False))
    for h in hatalar:
        print("HATA", json.dumps(h, ensure_ascii=False), file=sys.stderr)
    return 1 if hatalar else 0


def ozet_cmd(args) -> int:
    print(json.dumps(ozet(Depo(Path(args.cikti)).belgeler()), ensure_ascii=False, indent=2))
    return 0


def olc_cmd(args) -> int:
    r = olc(Path(args.veri_seti), Filtre.yukle(args.kurallar), args.yalniz_gozden_gecen)
    print(json.dumps(r, ensure_ascii=False, indent=2))
    if r["yakalama"] is None:
        print("Ölçüm için etiketli ilgili kayıt yok (datasets/mevzuat/README.md).", file=sys.stderr)
        return 0
    return 0 if r["yakalama"] >= HEDEF_YAKALAMA else 2


def main(argv: Optional[List[str]] = None) -> int:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)   # istek başına satır basmasın
    ap = argparse.ArgumentParser(prog="telve-mevzuat", description="Mevzuat toplayıcı (Ar-Ge İP2)")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="komut", required=True)

    t = sub.add_parser("topla", help="Resmî Gazete'den belgeleri topla ve filtrele")
    t.add_argument("--cikti", required=True, help="çıktı klasörü (belgeler/, metinler/, durum.json)")
    t.add_argument("--baslangic", type=_date, help="YYYY-MM-DD (yoksa son başarılı günün ertesi)")
    t.add_argument("--bitis", type=_date, help="YYYY-MM-DD (yoksa başlangıç günü; başlangıç da yoksa bugün)")
    t.add_argument("--bekleme", type=float, default=1.0, help="istekler arası saniye (varsayılan 1)")
    t.add_argument("--kurallar", help="kural dosyası (varsayılan: paketteki kurallar.yaml)")
    t.set_defaults(func=topla)

    o = sub.add_parser("ozet", help="toplanan belgelerin özeti (haftalık aday sayısı)")
    o.add_argument("--cikti", required=True)
    o.set_defaults(func=ozet_cmd)

    m = sub.add_parser("olc", help="filtreyi etiketli veri setine karşı ölç")
    m.add_argument("--veri-seti", required=True)
    m.add_argument("--kurallar")
    m.add_argument("--yalniz-gozden-gecen", action="store_true", help="yalnızca ikinci gözden geçmiş kayıtlar")
    m.set_defaults(func=olc_cmd)

    args = ap.parse_args(argv)
    if args.komut == "topla" and args.bitis and args.baslangic and args.bitis < args.baslangic:
        ap.error("--bitis, --baslangic'tan önce olamaz")
    return args.func(args)
