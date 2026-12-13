"""Mevzuat referans veri seti (datasets/mevzuat) ve doğrulayıcısı (scripts/mevzuat_veri_seti.py)."""
import copy
from pathlib import Path

import pytest
import yaml

from scripts import mevzuat_veri_seti as ds

ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "datasets" / "mevzuat" / "_sablon.yaml"
KANIT = "Bu karar yayımı tarihinde yürürlüğe girer ve aktarım bildirimi beş iş günü içinde yapılır."


def _record():
    rec = yaml.safe_load(TEMPLATE.read_text(encoding="utf-8"))
    rec["etiket"]["etkiler"][0]["kanit"] = KANIT
    return rec


def _write(base: Path, rec, text: str = "Giriş.\n" + KANIT.replace(" ve ", "\n  ve ") + "\nSon.") -> Path:
    (base / "kayitlar").mkdir(parents=True, exist_ok=True)
    (base / "metinler").mkdir(parents=True, exist_ok=True)
    (base / "metinler" / f"{rec['id']}.txt").write_text(text, encoding="utf-8")
    path = base / "kayitlar" / f"{rec['id']}.yaml"
    path.write_text(yaml.safe_dump(rec, allow_unicode=True), encoding="utf-8")
    return path


def test_shipped_dataset_is_valid():
    errors, summary = ds.validate_dir(ds.DEFAULT_DIR)
    assert errors == {}
    assert summary["kayit"] == summary["ilgili"] + summary["ilgisiz"]


def test_template_record_is_valid(tmp_path):
    """Şablon doğrulayıcıyla uyumlu kalsın (kanıt satır sonuna bölünse de bulunur)."""
    _write(tmp_path, _record())
    errors, summary = ds.validate_dir(tmp_path)
    assert errors == {}
    assert summary == {"kayit": 1, "ilgili": 1, "ilgisiz": 0, "ikinci_gozden_gecen": 0, "etki": 1,
                       "kaynak_turu": {"kvkk_karar": 1}}


def test_irrelevant_record_and_review(tmp_path):
    rec = _record()
    rec["etiket"] = {"ilgili": False, "gerekce": "Başka bir sektörü düzenliyor."}
    rec["ikinci_goz"] = {"rumuz": "U2", "tarih": "2026-01-03", "karar": "kabul"}
    _write(tmp_path, rec)
    errors, summary = ds.validate_dir(tmp_path)
    assert errors == {} and summary["ilgisiz"] == 1 and summary["ikinci_gozden_gecen"] == 1


def _catalog_paths(node, prefix=""):
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            yield p
            yield from _catalog_paths(v, p)


def test_catalog_field_grammar_matches_catalog():
    """regulation.yaml'daki her etiketlenebilir alan doğrulayıcının dil bilgisine uyar."""
    cat = yaml.safe_load((ROOT / "gateway" / "app" / "catalog" / "regulation.yaml").read_text(encoding="utf-8"))
    skip = {"schema", "version", "as_of", "sources", "texts", "use_cases", "verbis", "verbis.categories",
            "verbis.sources", "verbis.transfer_basis_hint", "verbis.transfer_basis_hint.sources"}
    paths = [p for p in _catalog_paths(cat) if p not in skip]
    unmatched = [p for p in paths if not any(r.match(p) for r in ds.CATALOG_FIELD_RES)]
    assert unmatched == []
    assert len(paths) > 150


def _set(rec, path, value):
    *keys, last = path
    node = rec
    for k in keys:
        node = node[k]
    if value is KeyError:
        del node[last]
    else:
        node[last] = value


@pytest.mark.parametrize("path,value,msg", [
    (["id"], "Örnek Kayıt", "id:"),
    (["kaynak", "tur"], "gazete", "kaynak.tur"),
    (["kaynak", "yayim_tarihi"], "1.1.2026", "yayim_tarihi"),
    (["kaynak", "metin"], "metinler/yok.txt", "dosya yok"),
    (["kaynak", "metin"], "../../etc/passwd", "klasörünün içinde"),
    (["etiket", "ilgili"], "evet", "true ya da false"),
    (["etiket", "gerekce"], KeyError, "gerekce"),
    (["etiket", "etkiler"], [], "en az bir etki"),
    (["etiket", "etkiler", 0, "hedef"], "kod", "hedef"),
    (["etiket", "etkiler", 0, "alan"], "verbis.kategoriler.TCKN", "geçerli bir katalog alanı değil"),
    (["etiket", "etkiler", 0, "islem"], "degistir", "islem"),
    (["etiket", "etkiler", 0, "eski"], KeyError, "eski"),
    (["etiket", "etkiler", 0, "yururluk"], "yakında", "yururluk"),
    (["etiket", "etkiler", 0, "madde"], KeyError, "madde"),
    (["etiket", "etkiler", 0, "kanit"], "Aktarım bildirimi beş gün içinde yapılır.", "birebir bulunamadı"),
    (["etiketleyen", "rumuz"], KeyError, "etiketleyen"),
    (["ikinci_goz"], {"rumuz": "U1", "tarih": "2026-01-03", "karar": "kabul"}, "farklı biri"),
    (["ikinci_goz"], {"rumuz": "U2", "tarih": "2026-01-03", "karar": "olur"}, "ikinci_goz.karar"),
])
def test_invalid_records_rejected(tmp_path, path, value, msg):
    rec = _record()
    _write(tmp_path, copy.deepcopy(rec))          # metin dosyası her zaman var
    _set(rec, path, value)
    p = tmp_path / "kayitlar" / f"{_record()['id']}.yaml"
    errs = ds.validate_record(rec, p, tmp_path)
    assert any(msg in e for e in errs), errs


def test_irrelevant_record_must_not_have_effects(tmp_path):
    rec = _record()
    rec["etiket"]["ilgili"] = False
    errs = ds.validate_record(rec, _write(tmp_path, rec), tmp_path)
    assert any("ilgisiz kayıtta etki olmamalı" in e for e in errs)


def test_duplicate_ids_and_cli_exit_code(tmp_path, capsys):
    rec = _record()
    _write(tmp_path, rec)
    (tmp_path / "kayitlar" / "kopya.yaml").write_text(yaml.safe_dump(rec, allow_unicode=True), encoding="utf-8")
    errors, _ = ds.validate_dir(tmp_path)
    assert any("dosyasında da var" in e for e in errors["kopya.yaml"])
    assert ds.main(["x", str(tmp_path)]) == 1
    assert "HATA  kopya.yaml" in capsys.readouterr().out
