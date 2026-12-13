#!/usr/bin/env python3
"""
Mevzuat referans veri seti doğrulayıcısı (Ar-Ge İP1).

datasets/mevzuat/kayitlar/*.yaml kayıtlarını biçime göre denetler ve özet verir. Kayıt biçimi ve
etiketleme kuralları: datasets/mevzuat/README.md.

    python3 scripts/mevzuat_veri_seti.py                  # datasets/mevzuat
    python3 scripts/mevzuat_veri_seti.py /baska/klasor

En önemli denetim: her etkinin `kanit` alıntısı kaynak metinde BİREBİR geçmelidir (boşluk farkı hariç).
İP3'te modelin önerileri aynı kuralla ölçülür; referans veride uydurma alıntı olursa ölçüm anlamsızlaşır.

Çıkış kodu: hata yoksa 0, varsa 1. CI'da tests/test_mevzuat_veri_seti.py üzerinden koşar.
"""
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "datasets" / "mevzuat"

SOURCE_TYPES = ("resmi_gazete", "kvkk_karar", "kvkk_rehber", "kvkk_duyuru", "eur_lex")
TARGETS = ("katalog", "politika", "dedektor", "diger")
OPERATIONS = ("ekle", "guncelle", "kaldir")
REVIEW = ("kabul", "duzeltildi")

ID_RE = re.compile(r"^\d{4}-[a-z0-9]+(-[a-z0-9]+)*$")
SLUG = r"[a-z0-9_]+"
# Katalog alanlarının dil bilgisi (gateway/app/catalog/regulation.yaml). Varlık değil BİÇİM denetlenir:
# veri seti geçmiş değişiklikleri içerir, katalog ise bugünkü hali gösterir (eklenen bir kullanım türü
# bugün katalogda vardır, kaldırılan yoktur).
CATALOG_FIELD_RES = [re.compile(p) for p in (
    rf"^use_cases\.{SLUG}$",
    rf"^use_cases\.{SLUG}\.(label|risk|ref|applies_from|sources|extra_obligations)$",
    r"^texts\.(disclaimer|ai_literacy|prohibited|high_risk_deployer|high_risk_timing)$",
    rf"^sources\.{SLUG}$",
    rf"^sources\.{SLUG}\.(title|scope|in_force)$",
    r"^verbis\.categories\.[A-Z][A-Z0-9_]*$",
    r"^verbis\.(transfer_basis_hint\.text|notes)$",
)]


def _norm(text: str) -> str:
    return " ".join(text.split())


def _date(value: Any) -> bool:
    if isinstance(value, date):          # YAML tırnaksız tarihi date olarak okur
        return True
    try:
        date.fromisoformat(str(value))
        return True
    except ValueError:
        return False


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate_record(rec: Any, path: Path, base: Path) -> List[str]:
    """Tek kayıt: hata iletileri (boşsa geçerli)."""
    errs: List[str] = []
    if not isinstance(rec, dict):
        return ["YAML kökü bir sözlük olmalı"]

    rid = rec.get("id")
    if not _text(rid) or not ID_RE.match(rid):
        errs.append("id: 'YYYY-kisa-ad' biçiminde olmalı (küçük harf, rakam, tire)")
    elif path.stem != rid:
        errs.append(f"id '{rid}' dosya adıyla ({path.name}) aynı olmalı")

    src = rec.get("kaynak") or {}
    text = None
    if src.get("tur") not in SOURCE_TYPES:
        errs.append(f"kaynak.tur: {', '.join(SOURCE_TYPES)} değerlerinden biri olmalı")
    if not _text(src.get("baslik")):
        errs.append("kaynak.baslik gerekli")
    if not _date(src.get("yayim_tarihi")):
        errs.append("kaynak.yayim_tarihi YYYY-MM-DD olmalı")
    metin = src.get("metin")
    if not _text(metin):
        errs.append("kaynak.metin gerekli (metinler/ altındaki tam metin dosyası)")
    else:
        mpath = (base / metin).resolve()
        if base.resolve() not in mpath.parents:
            errs.append("kaynak.metin veri seti klasörünün içinde olmalı")
        elif not mpath.is_file():
            errs.append(f"kaynak.metin: dosya yok ({metin})")
        else:
            text = _norm(mpath.read_text(encoding="utf-8"))
            if not text:
                errs.append(f"kaynak.metin: dosya boş ({metin})")

    lab = rec.get("etiket") or {}
    relevant = lab.get("ilgili")
    effects = lab.get("etkiler") or []
    if not isinstance(relevant, bool):
        errs.append("etiket.ilgili true ya da false olmalı")
    if not _text(lab.get("gerekce")):
        errs.append("etiket.gerekce gerekli (neden ilgili / ilgisiz, 1-2 cümle)")
    if relevant is True and not effects:
        errs.append("etiket.etkiler: ilgili kayıtta en az bir etki gerekli")
    if relevant is False and effects:
        errs.append("etiket.etkiler: ilgisiz kayıtta etki olmamalı")
    if not isinstance(effects, list):
        errs.append("etiket.etkiler bir liste olmalı")
        effects = []
    for i, e in enumerate(effects):
        w = f"etiket.etkiler[{i}]"
        if not isinstance(e, dict):
            errs.append(f"{w}: sözlük olmalı")
            continue
        if e.get("hedef") not in TARGETS:
            errs.append(f"{w}.hedef: {', '.join(TARGETS)} değerlerinden biri olmalı")
        if not _text(e.get("alan")):
            errs.append(f"{w}.alan gerekli")
        elif e.get("hedef") == "katalog" and not any(r.match(e["alan"]) for r in CATALOG_FIELD_RES):
            errs.append(f"{w}.alan: '{e['alan']}' geçerli bir katalog alanı değil (README: Katalog alanları)")
        op = e.get("islem")
        if op not in OPERATIONS:
            errs.append(f"{w}.islem: {', '.join(OPERATIONS)} değerlerinden biri olmalı")
        if op in ("guncelle", "kaldir") and not _text(e.get("eski")):
            errs.append(f"{w}.eski: '{op}' işleminde gerekli")
        if op in ("ekle", "guncelle") and not _text(e.get("yeni")):
            errs.append(f"{w}.yeni: '{op}' işleminde gerekli")
        if "yururluk" in e and not _date(e["yururluk"]):
            errs.append(f"{w}.yururluk YYYY-MM-DD olmalı")
        if not _text(e.get("madde")):
            errs.append(f"{w}.madde gerekli (ör. 'md. 9/4', 'Ek III 4(a)')")
        kanit = e.get("kanit")
        if not _text(kanit):
            errs.append(f"{w}.kanit gerekli (kaynak metinden birebir alıntı)")
        elif text is not None and _norm(kanit) not in text:
            errs.append(f"{w}.kanit kaynak metinde birebir bulunamadı: \"{_norm(kanit)[:80]}\"")

    who = rec.get("etiketleyen") or {}
    if not _text(who.get("rumuz")) or not _date(who.get("tarih")):
        errs.append("etiketleyen: 'rumuz' ve 'tarih' (YYYY-MM-DD) gerekli")
    rev = rec.get("ikinci_goz")
    if rev is not None:
        if not isinstance(rev, dict) or not _text(rev.get("rumuz")) or not _date(rev.get("tarih")):
            errs.append("ikinci_goz: 'rumuz' ve 'tarih' (YYYY-MM-DD) gerekli")
        else:
            if rev["rumuz"] == who.get("rumuz"):
                errs.append("ikinci_goz: etiketleyenden farklı biri olmalı")
            if rev.get("karar") not in REVIEW:
                errs.append(f"ikinci_goz.karar: {', '.join(REVIEW)} değerlerinden biri olmalı")
    return errs


def validate_dir(base: Path) -> Tuple[Dict[str, List[str]], Dict[str, Any]]:
    """Klasördeki tüm kayıtlar: (dosya -> hatalar, özet)."""
    errors: Dict[str, List[str]] = {}
    records = []
    seen: Dict[str, str] = {}
    for path in sorted((base / "kayitlar").glob("*.yaml")):
        try:
            rec = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            errors[path.name] = [f"YAML okunamadı: {e}"]
            continue
        errs = validate_record(rec, path, base)
        rid = rec.get("id") if isinstance(rec, dict) else None
        if rid in seen:
            errs.append(f"id '{rid}' {seen[rid]} dosyasında da var")
        elif rid:
            seen[rid] = path.name
        if errs:
            errors[path.name] = errs
        records.append(rec if isinstance(rec, dict) else {})

    labels = [r.get("etiket") or {} for r in records]
    summary = {
        "kayit": len(records),
        "ilgili": sum(1 for lab in labels if lab.get("ilgili") is True),
        "ilgisiz": sum(1 for lab in labels if lab.get("ilgili") is False),
        "ikinci_gozden_gecen": sum(1 for r in records if r.get("ikinci_goz")),
        "etki": sum(len(lab.get("etkiler") or []) for lab in labels),
        "kaynak_turu": dict(Counter((r.get("kaynak") or {}).get("tur", "?") for r in records)),
    }
    return errors, summary


def main(argv: List[str]) -> int:
    base = Path(argv[1]) if len(argv) > 1 else DEFAULT_DIR
    errors, s = validate_dir(base)
    for name, errs in errors.items():
        for e in errs:
            print(f"HATA  {name}: {e}")
    print(f"{s['kayit']} kayıt: {s['ilgili']} ilgili, {s['ilgisiz']} ilgisiz, {s['etki']} etki; "
          f"ikinci gözden geçen {s['ikinci_gozden_gecen']}")
    if s["kaynak_turu"]:
        print("kaynak türü: " + ", ".join(f"{k} {v}" for k, v in sorted(s["kaynak_turu"].items())))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
