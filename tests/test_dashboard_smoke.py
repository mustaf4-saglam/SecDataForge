"""Streamlit paneli duman testi (gerçek ağ/LLM çağrısı yok).

Eski hata: ``st.cache_resource`` ile paylaşılan DB bağlantısı her betik
çalıştırmasının sonunda kapatılıyordu; panel ikinci etkileşimde
"Cannot operate on a closed database" hatası veriyordu. Bu test paneli iki kez
çalıştırarak (rerun simülasyonu) hatanın geri dönmediğini doğrular.
"""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("streamlit")

from streamlit.testing.v1 import AppTest  # noqa: E402

_DASHBOARD = Path(__file__).resolve().parent.parent / "app" / "dashboard.py"


def test_dashboard_renders_and_survives_rerun(tmp_path, monkeypatch):
    from secdataforge.config import settings

    # Testte kullanıcı veritabanına dokunmamak için geçici DB yolu kullan
    monkeypatch.setattr(settings, "db_path", tmp_path / "dashboard.db")

    at = AppTest.from_file(str(_DASHBOARD), default_timeout=60)
    at.run()
    assert not at.exception

    # Rerun simülasyonu: eski kod ikinci çalıştırmada kapalı bağlantıya erişirdi
    at.run()
    assert not at.exception

    # Temel panel öğeleri görünmeli
    assert any("SecDataForge" in t.value for t in at.title)


def test_dashboard_rejects_path_prefix(tmp_path, monkeypatch):
    from secdataforge.config import settings

    monkeypatch.setattr(settings, "db_path", tmp_path / "prefix.db")
    monkeypatch.setattr(settings, "exports_dir", tmp_path / "exports")
    at = AppTest.from_file(str(_DASHBOARD), default_timeout=60).run()
    prefix = next(item for item in at.text_input if "Dosya adı öneki" in item.label)
    prefix.set_value("../outside")
    at.run()
    assert not at.exception
    assert any("Dosya öneki" in error.value for error in at.error)
    assert not (tmp_path / "outside.jsonl").exists()


def test_dashboard_explicit_review_actions(tmp_path, monkeypatch):
    from secdataforge.config import settings
    from secdataforge.database import Database
    from tests.test_safety_updates import advisory, qa

    monkeypatch.setattr(settings, "db_path", tmp_path / "review.db")
    with Database(settings.db_path) as db:
        db.insert_advisory(advisory(quality_status="review", llm_review_required=True))
        db.insert_qa_pair(qa())
    at = AppTest.from_file(str(_DASHBOARD), default_timeout=60).run()
    next(
        item for item in at.checkbox if item.label == "Kaynak ve üretilen metinleri inceledim"
    ).check()
    at.run()
    next(item for item in at.button if item.label == "Kaydı Onayla").click()
    at.run()
    assert not at.exception
    with Database(settings.db_path) as db:
        assert db.get_advisory("gh:GHSA-test").quality_status == "valid"
    next(
        item
        for item in at.checkbox
        if item.label == "Soruyu, cevabı ve kaynak dayanaklarını inceledim"
    ).check()
    at.run()
    next(item for item in at.button if item.label == "QA Onayla").click()
    at.run()
    assert not at.exception
    with Database(settings.db_path) as db:
        assert db.get_qa_pair("qa:test").validation_status == "approved"
