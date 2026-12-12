"""
AI envanteri, EU AI Act risk sınıflandırması ve VERBİS taslağı.

ÖNEMLİ: Çıktılar TASLAKTIR, hukuki tavsiye değildir; hukuk biriminin onayı gerekir.

Risk sınıfını model ya da trafik değil KULLANIM AMACI belirler: aynı model müşteri sorularını
yanıtlarken "sınırlı", işe alımda aday elerken "yüksek" risklidir. Bu yüzden kurum AI
sistemlerini `inventory.yaml`'da beyan eder (ad, ekip, modeller, kullanım amacı); Telveguard
beyanı mevzuat kataloğuna göre sınıflandırır ve denetim kayıtlarında görülüp hiçbir beyana
uymayan kullanımları "beyan edilmemiş" diye işaretler.

Mevzuat bilgisi (kullanım türleri, risk sınıfları, yürürlük tarihleri, yükümlülük metinleri,
VERBİS kategorileri ve kaynaklar) kodda değil `catalog/regulation.yaml`'dadır. Mevzuat değişince
o dosya güncellenir; başka bir katalog için TELVEGUARD_REGULATION_CATALOG.
"""
import csv
import io
import os
from datetime import date
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .xray import _csv_safe  # CSV formül enjeksiyonu koruması (KVKK raporuyla aynı)

# ---------------- mevzuat kataloğu ----------------

DEFAULT_CATALOG_PATH = Path(__file__).parent / "catalog" / "regulation.yaml"
CATALOG_SCHEMA = 1
RISKS = ("prohibited", "high", "limited", "minimal")
_TEXT_KEYS = ("disclaimer", "ai_literacy", "prohibited", "high_risk_deployer", "high_risk_timing")


def _fail(msg: str) -> None:
    raise ValueError(f"mevzuat kataloğu: {msg}")


def _is_text_list(v: Any) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(x, str) and x for x in v)


def _check_sources(where: str, refs: Any, sources: Dict[str, Any]) -> None:
    if not _is_text_list(refs):
        _fail(f"{where}: 'sources' boş olmayan bir liste olmalı")
    unknown = [r for r in refs if r not in sources]
    if unknown:
        _fail(f"{where}: tanımsız kaynak(lar): {', '.join(unknown)}")


def validate_catalog(cat: Any) -> None:
    """Yanlış bir katalog sessizce yanlış rapor üretmesin: açılışta reddedilir."""
    if not isinstance(cat, dict):
        _fail("YAML kökü bir sözlük olmalı")
    if cat.get("schema") != CATALOG_SCHEMA:
        _fail(f"desteklenmeyen schema {cat.get('schema')!r} (beklenen {CATALOG_SCHEMA})")
    for k in ("version", "as_of"):
        if not isinstance(cat.get(k), str) or not cat[k]:
            _fail(f"'{k}' metin olmalı")
    sources = cat.get("sources")
    if not isinstance(sources, dict) or not sources:
        _fail("'sources' boş olmayan bir sözlük olmalı")
    for sid, src in sources.items():
        if not isinstance(src, dict) or not src.get("title"):
            _fail(f"sources.{sid}: 'title' gerekli")
        if "in_force" in src:
            try:
                date.fromisoformat(src["in_force"])
            except (TypeError, ValueError):
                _fail(f"sources.{sid}: 'in_force' YYYY-MM-DD olmalı")

    texts = cat.get("texts") or {}
    missing = [k for k in _TEXT_KEYS if not texts.get(k)]
    if missing:
        _fail(f"texts: eksik alan(lar): {', '.join(missing)}")
    if not _is_text_list(texts["high_risk_deployer"]):
        _fail("texts.high_risk_deployer metin listesi olmalı")
    for k in ("prohibited", "high_risk_timing"):
        try:
            texts[k].format(ref="x", applies_from="x")
        except (KeyError, IndexError, ValueError, AttributeError) as e:
            _fail(f"texts.{k}: yalnızca {{ref}} ve {{applies_from}} kullanılabilir ({e})")

    use_cases = cat.get("use_cases")
    if not isinstance(use_cases, dict) or not use_cases:
        _fail("'use_cases' boş olmayan bir sözlük olmalı")
    for uid, uc in use_cases.items():
        where = f"use_cases.{uid}"
        if not isinstance(uc, dict):
            _fail(f"{where}: sözlük olmalı")
        miss = [k for k in ("label", "risk", "ref", "applies_from") if not uc.get(k)]
        if miss:
            _fail(f"{where}: eksik alan(lar): {', '.join(miss)}")
        if uc["risk"] not in RISKS:
            _fail(f"{where}: bilinmeyen risk '{uc['risk']}' (geçerli: {', '.join(RISKS)})")
        try:
            date.fromisoformat(uc["applies_from"])
        except (TypeError, ValueError):
            _fail(f"{where}: 'applies_from' YYYY-MM-DD olmalı")
        _check_sources(where, uc.get("sources"), sources)
        if "extra_obligations" in uc and not _is_text_list(uc["extra_obligations"]):
            _fail(f"{where}: 'extra_obligations' metin listesi olmalı")

    verbis = cat.get("verbis") or {}
    _check_sources("verbis", verbis.get("sources"), sources)
    cats = verbis.get("categories")
    if not isinstance(cats, dict) or not cats or not all(isinstance(v, str) and v for v in cats.values()):
        _fail("verbis.categories: veri türü -> kategori metni sözlüğü olmalı")
    hint = verbis.get("transfer_basis_hint") or {}
    if not hint.get("text"):
        _fail("verbis.transfer_basis_hint.text gerekli")
    _check_sources("verbis.transfer_basis_hint", hint.get("sources"), sources)
    if not _is_text_list(verbis.get("notes")):
        _fail("verbis.notes metin listesi olmalı")


def load_catalog(path: Optional[str] = None) -> Dict[str, Any]:
    path = path or os.getenv("TELVEGUARD_REGULATION_CATALOG") or DEFAULT_CATALOG_PATH
    with open(path, encoding="utf-8") as f:
        cat = yaml.safe_load(f)
    validate_catalog(cat)
    return cat


def use_catalog(cat: Dict[str, Any]) -> None:
    """Kataloğu modülün geri kalanına uygular (açılışta bir kez; testler başka katalogla çağırabilir)."""
    global CATALOG, DISCLAIMER, AI_LITERACY, HIGH_RISK_DEPLOYER, USE_CASES, VERBIS_CATEGORIES
    validate_catalog(cat)
    t = cat["texts"]
    CATALOG = cat
    DISCLAIMER = t["disclaimer"]
    AI_LITERACY = t["ai_literacy"]
    HIGH_RISK_DEPLOYER = list(t["high_risk_deployer"])
    USE_CASES = {k: {f: uc[f] for f in ("label", "risk", "ref", "applies_from")}
                 for k, uc in cat["use_cases"].items()}
    VERBIS_CATEGORIES = dict(cat["verbis"]["categories"])


def catalog_info() -> Dict[str, str]:
    """Raporlarda ve konsolda: sistem hangi mevzuat kataloğuna göre çalışıyor."""
    return {"version": CATALOG["version"], "as_of": CATALOG["as_of"]}


def use_case_sources(use_case: str) -> List[Dict[str, Any]]:
    """Bir kullanım türünün dayandığı kaynaklar (id + katalogdaki kayıt)."""
    return [{"id": s, **CATALOG["sources"][s]} for s in CATALOG["use_cases"][use_case]["sources"]]


CATALOG: Dict[str, Any] = {}
DISCLAIMER: str = ""
AI_LITERACY: str = ""
HIGH_RISK_DEPLOYER: List[str] = []
USE_CASES: Dict[str, Dict[str, Any]] = {}
VERBIS_CATEGORIES: Dict[str, str] = {}
use_catalog(load_catalog())

RISK_LABELS = {"prohibited": "Yasak", "high": "Yüksek risk", "limited": "Sınırlı risk (şeffaflık)",
               "minimal": "Minimal risk", "unclassified": "Sınıflandırılmamış"}
RISK_ORDER = {"prohibited": 0, "unclassified": 1, "high": 2, "limited": 3, "minimal": 4}


def obligations(use_case: str) -> List[str]:
    uc = USE_CASES[use_case]
    t = CATALOG["texts"]
    risk = uc["risk"]
    if risk == "prohibited":
        return [t["prohibited"].format(ref=uc["ref"], applies_from=uc["applies_from"])]
    out = [AI_LITERACY]
    if risk == "high":
        out += HIGH_RISK_DEPLOYER
        out.append(t["high_risk_timing"].format(ref=uc["ref"], applies_from=uc["applies_from"]))
    out += CATALOG["use_cases"][use_case].get("extra_obligations", [])
    return out


# ---------------- envanter beyanları ----------------

REQUIRED = ("id", "name", "owner_team", "models", "use_case", "purpose")


def load_inventory(path: Optional[str]) -> Dict[str, Any]:
    """inventory.yaml: yoksa boş envanter (tüm kullanımlar 'beyan edilmemiş' görünür)."""
    if not path:
        return {"systems": []}
    try:
        with open(path, encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {"systems": []}
    validate_inventory(cfg)
    return cfg


def validate_inventory(cfg: Dict[str, Any]) -> None:
    seen = set()
    for i, s in enumerate(cfg.get("systems") or []):
        missing = [k for k in REQUIRED if not s.get(k)]
        if missing:
            raise ValueError(f"inventory.systems[{i}]: eksik alan(lar): {', '.join(missing)}")
        if s["use_case"] not in USE_CASES:
            raise ValueError(f"inventory.systems[{i}] ({s['id']}): bilinmeyen use_case '{s['use_case']}'. "
                             f"Geçerli: {', '.join(sorted(USE_CASES))}")
        if s["id"] in seen:
            raise ValueError(f"inventory: '{s['id']}' iki kez tanımlı")
        seen.add(s["id"])


def _teams(system: Dict[str, Any]) -> set:
    t = system["owner_team"]
    return set(t) if isinstance(t, list) else {t}


def _match(system: Dict[str, Any], team: str, model: str) -> bool:
    return team in _teams(system) and any(fnmatchcase(model, p) for p in system["models"])


def is_declared(cfg: Dict[str, Any], teams, model: str) -> Optional[bool]:
    """Politikadaki `declared` koşulu için: kullanıcının ekiplerinden biri bu modeli içeren
    bir sistem beyan etmiş mi. Envanterde hiç sistem yoksa None (koşul eşleşmez): envanter
    dosyası unutuldu diye tüm trafik "beyan edilmemiş" sayılıp engellenmesin."""
    systems = cfg.get("systems") or []
    if not systems:
        return None
    return any(_match(s, team, model) for s in systems for team in teams)


def build_inventory(cfg: Dict[str, Any], usage: List[Dict[str, Any]], today: Optional[date] = None) -> Dict[str, Any]:
    """Beyanlar + gözlenen kullanım (ClickHouse: ekip x model) -> envanter."""
    today = today or date.today()
    systems = []
    matched = set()
    for s in cfg.get("systems") or []:
        uc = USE_CASES[s["use_case"]]
        rows = [u for u in usage if _match(s, u["team"], u["model"])]
        matched |= {(u["team"], u["model"]) for u in rows}
        entities = sorted({e for u in rows for e in u.get("entities", [])})
        warnings = []
        if uc["risk"] == "minimal" and s.get("decides_about_people"):
            warnings.append("Kişiler hakkında karar veriliyor ama kullanım 'minimal' beyan edilmiş: "
                            "Ek III kapsamı (işe alım, kredi, sigorta...) gözden geçirilmeli.")
        if uc["risk"] != "prohibited" and not rows:
            warnings.append("Bu dönemde trafik görülmedi (model / ekip beyanı güncel mi?).")
        if any(u.get("external_with_pii", 0) for u in rows):
            warnings.append("Kişisel veri yurt dışı modele gitmiş: KVKK md. 9 aktarım dayanağı gerekli.")
        systems.append({
            "id": s["id"], "name": s["name"], "owner_team": s["owner_team"], "models": s["models"],
            "purpose": s["purpose"], "use_case": s["use_case"], "use_case_label": uc["label"],
            "risk": uc["risk"], "risk_label": RISK_LABELS[uc["risk"]], "legal_ref": uc["ref"],
            "applies_from": uc["applies_from"], "legal_sources": use_case_sources(s["use_case"]),
            "in_force": date.fromisoformat(uc["applies_from"]) <= today,
            "obligations": obligations(s["use_case"]), "warnings": warnings,
            "observed": {"requests": sum(u["requests"] for u in rows), "users": sum(u["users"] for u in rows),
                         "entities": entities, "destinations": sorted({u["destination"] for u in rows})},
        })
    undeclared = [
        {**u, "risk": "unclassified", "risk_label": RISK_LABELS["unclassified"],
         "action": "Bu kullanımı inventory.yaml'da bir sisteme bağlayın ve kullanım amacını beyan edin."}
        for u in usage if (u["team"], u["model"]) not in matched]
    systems.sort(key=lambda s: (RISK_ORDER[s["risk"]], s["name"]))
    counts = {r: sum(1 for s in systems if s["risk"] == r) for r in ("prohibited", "high", "limited", "minimal")}
    counts["unclassified"] = len(undeclared)
    return {"disclaimer": DISCLAIMER, "as_of": today.isoformat(), "catalog": catalog_info(), "summary": counts,
            "systems": systems, "undeclared": undeclared}


# ---------------- VERBİS taslağı ----------------

PROVIDER_COUNTRY = {"OpenAI": "ABD", "Anthropic": "ABD", "Google": "ABD", "Mistral": "Fransa (AB)",
                    "Cohere": "Kanada"}
TO_LEGAL = "Hukuk birimi belirleyecek"


def build_verbis(cfg: Dict[str, Any], rows: List[Dict[str, Any]], retention: str,
                 provider_countries: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """rows: ClickHouse'tan (entity, destination, provider, team, requests). Kategori başına bir satır.
    provider_countries: politikadaki `providers[].country` (ör. Azure bölgesi), tahminden önce gelir."""
    countries = {**PROVIDER_COUNTRY, **(provider_countries or {})}
    verbis = CATALOG["verbis"]
    systems = cfg.get("systems") or []
    by_cat: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        cat = VERBIS_CATEGORIES.get(r["entity"])
        if cat is None:
            continue  # kişisel veri değil (API anahtarı, kurum adı...)
        c = by_cat.setdefault(cat, {"types": set(), "teams": set(), "providers": set(),
                                    "external": False, "requests": 0})
        c["types"].add(r["entity"])
        c["teams"].add(r["team"])
        c["requests"] += int(r["requests"])
        if r["destination"] == "external":
            c["external"] = True
            c["providers"].add(r["provider"])
    out = []
    for cat, c in sorted(by_cat.items()):
        related = [s for s in systems if _teams(s) & c["teams"]]   # bu kategoriyi gönderen ekiplerin sistemleri
        purposes = sorted({s["purpose"] for s in related})
        subjects = sorted({g for s in related for g in s.get("data_subjects", [])})
        providers = sorted(c["providers"])
        out.append({
            "veri_kategorisi": cat,
            "tespit_edilen_turler": sorted(c["types"]),
            "isleme_amaclari": purposes or [TO_LEGAL],
            "veri_konusu_kisi_gruplari": subjects or [TO_LEGAL],
            "alici_gruplari": ["Yapay zekâ hizmet sağlayıcıları (veri işleyen)"] if providers else ["Kurum içi"],
            "yurt_disina_aktarim": "Evet" if c["external"] else "Hayır",
            "aktarilan_ulkeler": sorted({countries.get(p, "Bilinmiyor - sözleşmeye bakın") for p in providers}),
            "saglayicilar": providers,
            "aktarim_dayanagi_kvkk_9": f"{TO_LEGAL} {verbis['transfer_basis_hint']['text']}" if c["external"] else "-",
            "azami_saklama_suresi": retention,
            "gozlenen_istek": c["requests"],
        })
    return {"disclaimer": DISCLAIMER, "catalog": catalog_info(), "rows": out, "notes": list(verbis["notes"])}


VERBIS_COLUMNS = [
    ("veri_kategorisi", "Veri kategorisi"), ("tespit_edilen_turler", "Tespit edilen veri türleri"),
    ("isleme_amaclari", "İşleme amaçları"), ("veri_konusu_kisi_gruplari", "Veri konusu kişi grupları"),
    ("alici_gruplari", "Alıcı grupları"), ("yurt_disina_aktarim", "Yurt dışına aktarım"),
    ("aktarilan_ulkeler", "Aktarılan ülkeler"), ("saglayicilar", "Sağlayıcılar"),
    ("aktarim_dayanagi_kvkk_9", "Aktarım dayanağı (KVKK md. 9)"), ("azami_saklama_suresi", "Azami saklama süresi"),
    ("gozlenen_istek", "Gözlenen istek"),
]


def verbis_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow([report["disclaimer"]])
    w.writerow([label for _, label in VERBIS_COLUMNS])
    for r in report["rows"]:
        w.writerow([_csv_safe(", ".join(v) if isinstance(v, list) else v) for v in (r[k] for k, _ in VERBIS_COLUMNS)])
    return buf.getvalue()
