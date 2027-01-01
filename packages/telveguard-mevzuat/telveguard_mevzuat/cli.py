"""
telve-mevzuat: mevzuat toplayıcı (Ar-Ge İP2).

    telve-mevzuat topla --cikti /veri/mevzuat --baslangic 2024-03-12 [--bitis 2024-03-20]
    telve-mevzuat topla --cikti /veri/mevzuat                 # son başarılı günden bugüne (cron)
    telve-mevzuat topla --cikti /veri/mevzuat --kaynak kvkk --tum   # KVKK arşivinin tamamı (ilk kurulum)
    telve-mevzuat topla --cikti /veri/mevzuat --kaynak eurlex       # AI Act / GDPR ile ilişkili AB işlemleri
    telve-mevzuat topla --cikti /veri/mevzuat --kaynak hepsi        # günlük: Resmî Gazete + KVKK + EUR-Lex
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
from .eurlex import IZLENEN, EurLex
from .eurlex import KAYNAK_TUR as EURLEX_TUR
from .eurlex import baglayici, eurlex_url
from .http import NazikIstemci
from .kvkk import BOLUMLER, MAX_SAYFA, Kvkk
from .kvkk import hedef as kvkk_hedef
from .resmi_gazete import KAYNAK_TUR as RG_TUR
from .resmi_gazete import FihristYok, ResmiGazete
from .tls import ssl_baglami

log = logging.getLogger("telveguard.mevzuat")
HEDEF_YAKALAMA = 0.95
KVKK_TUR = "kvkk"            # durum.json anahtarı
# Kuruma ya da kişiye işaret etmeyen genel bir istemci adı; MEVZUAT_USER_AGENT ile değiştirilebilir
USER_AGENT = os.getenv("MEVZUAT_USER_AGENT", f"mevzuat-toplayici/{__version__}")


def _date(s: str) -> date:
    return date.fromisoformat(s)


def _kaydet(depo: Depo, belge, filtre: Filtre, sayac: dict) -> None:
    kayit = depo.kaydet(belge, filtre)
    f = kayit["filtre"]
    sayac["yeni"] += 1
    sayac["aday"] += f["aday"]
    sayac["eksik_metin"] += bool(f.get("eksik_metin"))
    sayac["haric"] += bool(f.get("haric"))
    if f["aday"]:
        log.info("aday %s (%s puan): %s", belge.kalem.id, f["puan"], belge.kalem.baslik[:100])


def _sayac() -> dict:
    return {"kalem": 0, "yeni": 0, "aday": 0, "haric": 0, "eksik_metin": 0}


def _topla_rg(args, http: NazikIstemci, ocr, depo: Depo, filtre: Filtre) -> List[dict]:
    son = depo.durum().get(RG_TUR, {}).get("son_gun")
    bas = args.baslangic or (_date(son) + timedelta(days=1) if son else date.today())
    bit = args.bitis or (args.baslangic if args.baslangic else date.today())
    rg = ResmiGazete(http, ocr=ocr)
    hatalar: List[dict] = []
    sayac = {"gun": 0, **_sayac()}
    son_basarili: Optional[date] = None
    kesildi = False   # son başarılı gün yalnızca kesintisiz ilerler: başarısız gün cron'da tekrar denenir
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
                _kaydet(depo, rg.belge(k), filtre, sayac)
            except Exception as e:   # tek belge tüm günü durdurmasın; hata kaydedilir
                hatalar.append({"gun": gun.isoformat(), "id": k.id, "hata": f"{type(e).__name__}: {e}"})
                gun_hatasi = True
        if gun_hatasi:
            kesildi = True
        elif not kesildi:
            son_basarili = gun
    depo.durum_yaz(RG_TUR, son_basarili, hatalar)
    print(json.dumps({"kaynak": RG_TUR, **sayac, "hata": len(hatalar)}, ensure_ascii=False))
    return hatalar


def _topla_kvkk(args, http: NazikIstemci, ocr, depo: Depo, filtre: Filtre) -> List[dict]:
    """En yeniden eskiye. --tum yoksa, bilinmeyen belge içermeyen ilk sayfada bölüm biter (cron)."""
    kv = Kvkk(http, ocr=ocr)
    hatalar: List[dict] = []
    sayac = {"sayfa": 0, **_sayac(), "dis_baglanti": 0, "kesif_guncellendi": 0}
    for ad in args.bolum or list(BOLUMLER):
        b = BOLUMLER[ad]
        gorulen: set = set()
        for sayfa in range(1, MAX_SAYFA + 1):
            try:
                kalemler = kv.liste(b, sayfa)
            except httpx.HTTPError as e:
                hatalar.append({"bolum": ad, "sayfa": sayfa, "hata": f"liste alınamadı: {e}"})
                break
            kalemler = [k for k in kalemler if k.url not in gorulen]
            if not kalemler:
                if sayfa == 1:
                    hatalar.append({"bolum": ad, "hata": "liste boş (sayfa yapısı değişmiş olabilir)"})
                break                              # son sayfa tekrarlandı: bölüm bitti
            sayac["sayfa"] += 1
            gorulen |= {k.url for k in kalemler}
            bilinmeyen = 0
            for lk in kalemler:
                sayac["kalem"] += 1
                if kvkk_hedef(lk.url) is None:
                    sayac["dis_baglanti"] += 1
                    continue
                if depo.url_bilinen(lk.url):
                    # Önce Resmî Gazete'den toplandıysa: bu listede görülmesi de bir işaret (ör. ilke kararı)
                    guncel = depo.kesif_ekle(lk.url, f"kvkk/{ad}", filtre)
                    if guncel is not None:
                        sayac["kesif_guncellendi"] += 1
                        if guncel["filtre"]["aday"]:
                            log.info("aday (keşifle) %s: %s", guncel["id"], guncel["kaynak"]["baslik"][:100])
                    continue
                bilinmeyen += 1
                try:
                    belge = kv.belge(lk)
                    if belge is not None and not depo.var(belge.kalem.id):
                        _kaydet(depo, belge, filtre, sayac)
                except Exception as e:
                    hatalar.append({"bolum": ad, "url": lk.url, "hata": f"{type(e).__name__}: {e}"})
            if not args.tum and bilinmeyen == 0:
                break
    depo.durum_yaz(KVKK_TUR, None, hatalar)
    print(json.dumps({"kaynak": KVKK_TUR, **sayac, "hata": len(hatalar)}, ensure_ascii=False))
    return hatalar


def _topla_eurlex(args, http: NazikIstemci, ocr, depo: Depo, filtre: Filtre) -> List[dict]:
    """İzlenen her AB işlemi için ilişkili belgeler tek sorguyla gelir (birkaç düzine): her çalıştırmada
    tamamı sorulur, yalnızca yeni olanlar indirilir."""
    ex = EurLex(http, ocr=ocr)
    hatalar: List[dict] = []
    sayac = {**_sayac(), "baglayici_degil": 0, "ingilizce_yok": 0}
    for izlenen in IZLENEN:
        try:
            iliskililer = ex.iliskili(izlenen)
        except (httpx.HTTPError, ValueError, KeyError) as e:
            hatalar.append({"izlenen": izlenen, "hata": f"SPARQL sorgusu başarısız: {type(e).__name__}: {e}"})
            continue
        if not iliskililer:
            hatalar.append({"izlenen": izlenen, "hata": "SPARQL sonucu boş (uç nokta ya da şema değişmiş olabilir)"})
        for i in iliskililer:
            sayac["kalem"] += 1
            if not baglayici(i.celex):
                sayac["baglayici_degil"] += 1
                continue
            if not i.ingilizce:
                sayac["ingilizce_yok"] += 1
                continue
            url = eurlex_url(i.celex)
            if depo.url_bilinen(url):
                continue        # aynı belge iki ilişkiyle (ör. amends + based_on) gelirse ilki kaydeder
            try:
                _kaydet(depo, ex.belge(i), filtre, sayac)
            except Exception as e:
                hatalar.append({"izlenen": izlenen, "celex": i.celex, "hata": f"{type(e).__name__}: {e}"})
    depo.durum_yaz(EURLEX_TUR, None, hatalar)
    print(json.dumps({"kaynak": EURLEX_TUR, **sayac, "hata": len(hatalar)}, ensure_ascii=False))
    return hatalar


def topla(args) -> int:
    depo = Depo(Path(args.cikti))
    filtre = Filtre.yukle(args.kurallar)
    ocr = Tesseract()
    if not ocr.available:
        log.warning("tesseract yok: taranmış PDF sayfaları okunamayacak (belgede eksik_metin işaretlenir)")
    hatalar: List[dict] = []
    with httpx.Client(headers={"User-Agent": USER_AGENT}, timeout=30, follow_redirects=True,
                      verify=ssl_baglami()) as client:
        http = NazikIstemci(client, bekleme=args.bekleme)
        o = ocr if ocr.available else None
        if args.kaynak in ("resmi-gazete", "hepsi"):
            hatalar += _topla_rg(args, http, o, depo, filtre)
        if args.kaynak in ("kvkk", "hepsi"):
            hatalar += _topla_kvkk(args, http, o, depo, filtre)
        if args.kaynak in ("eurlex", "hepsi"):
            hatalar += _topla_eurlex(args, http, o, depo, filtre)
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

    t = sub.add_parser("topla", help="kaynaklardan belgeleri topla ve filtrele")
    t.add_argument("--cikti", required=True, help="çıktı klasörü (belgeler/, metinler/, durum.json)")
    t.add_argument("--kaynak", choices=["resmi-gazete", "kvkk", "eurlex", "hepsi"], default="resmi-gazete")
    t.add_argument("--baslangic", type=_date, help="Resmî Gazete: YYYY-MM-DD (yoksa son başarılı günün ertesi)")
    t.add_argument("--bitis", type=_date, help="Resmî Gazete: YYYY-MM-DD (yoksa başlangıç; o da yoksa bugün)")
    t.add_argument("--tum", action="store_true",
                   help="KVKK: tüm sayfaları tara (ilk kurulum); yoksa bilinen belgeye ulaşınca durur")
    t.add_argument("--bolum", action="append", choices=list(BOLUMLER), help="KVKK: yalnızca bu bölüm(ler)")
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
