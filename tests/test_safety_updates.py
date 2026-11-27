"""İnceleme, güncelleme, seçim ve güvenli çıktı regresyonları; ağ çağrısı yok."""

import json
from datetime import datetime, timezone
from unittest.mock import Mock

import httpx
import pytest
from typer.testing import CliRunner

from secdataforge.cli import app
from secdataforge.config import settings
from secdataforge.database import Database
from secdataforge.exporters import export_jsonl, export_qa_csv, export_qa_jsonl, safe_export_path
from secdataforge.llm.base import BaseLLMProvider
from secdataforge.pipeline import Pipeline, run_enrichment
from secdataforge.quality import review_advisory, review_qa
from secdataforge.schemas import QAPair, SecurityAdvisory
from secdataforge.sources.base import ConnectorConfig, FetchResult
from secdataforge.sources.github_advisories import GitHubAdvisoriesConnector
from secdataforge.sources.osv import OSVConnector


@pytest.fixture
def db(tmp_path):
    with Database(tmp_path / "test.db") as database:
        yield database


def advisory(**kwargs):
    return SecurityAdvisory(
        **{
            "record_id": "gh:GHSA-test",
            "source": "github",
            "source_id": "GHSA-test",
            "collected_at": datetime.now(timezone.utc),
            "title": "Test",
            "description_original": "Source description",
            "license": "CC-BY-4.0",
            "license_status": "allowed",
            "quality_status": "valid",
            **kwargs,
        }
    )


def qa(**kwargs):
    return QAPair(
        **{
            "qa_id": "qa:test",
            "question": "Soru?",
            "answer": "Cevap",
            "source_record_ids": ["gh:GHSA-test"],
            "grounding_fields": ["description_original"],
            "model_used": "mock",
            "generated_at": datetime.now(timezone.utc),
            **kwargs,
        }
    )


class GoodProvider(BaseLLMProvider):
    def __init__(self):
        super().__init__("mock", "https://example.invalid", enabled=True)
        self.calls = []
        self.fail_remediation = False

    def is_available(self):
        return True

    def _chat_json(self, system_prompt, user_prompt):
        if '"translation"' in system_prompt:
            self.calls.append("translation")
            return {"translation": "Türkçe metin"}
        if '"remediation"' in system_prompt:
            self.calls.append("remediation")
            if self.fail_remediation:
                raise RuntimeError("HTTP 429")
            return {"remediation": "Önlem"}
        self.calls.append("qa")
        return {
            "question": "Soru?",
            "answer": "Cevap",
            "supported": True,
            "grounding_fields": ["description_original"],
        }


def test_validate_cannot_approve_llm_content(db, monkeypatch):
    db.insert_advisory(advisory())
    run_enrichment(db, GoodProvider(), provider_name="test")
    monkeypatch.setattr(settings, "db_path", db.db_path)
    result = CliRunner().invoke(app, ["validate"])
    assert result.exit_code == 0, result.output
    adv = db.get_advisory("gh:GHSA-test")
    assert adv.quality_status == "review"
    assert adv.llm_review_required
    review_advisory(db, adv.record_id, approved=True)
    result = CliRunner().invoke(app, ["validate"])
    assert result.exit_code == 0
    assert db.get_advisory(adv.record_id).quality_status == "valid"
    assert not db.get_advisory(adv.record_id).llm_review_required


def test_rejected_advisory_stays_rejected(db):
    adv = advisory(quality_status="rejected")
    assert Pipeline(db)._validate_advisory(adv)[0] == "rejected"


def test_review_commands_require_explicit_decision(db, monkeypatch):
    db.insert_advisory(advisory(llm_review_required=True, quality_status="review"))
    db.insert_qa_pair(qa())
    monkeypatch.setattr(settings, "db_path", db.db_path)
    runner = CliRunner()
    assert runner.invoke(app, ["review", "gh:GHSA-test"]).exit_code != 0
    assert runner.invoke(app, ["review-qa", "qa:test", "--approve"]).exit_code == 1
    result = runner.invoke(app, ["review", "gh:GHSA-test", "--approve"])
    assert result.exit_code == 0, result.output
    result = runner.invoke(app, ["review-qa", "qa:test", "--approve"])
    assert result.exit_code == 0, result.output
    assert db.get_qa_pair("qa:test").validation_status == "approved"
    assert not db.get_qa_pair("qa:test").needs_human_review
    assert runner.invoke(app, ["review", "gh:GHSA-test", "--reject"]).exit_code == 0
    assert db.get_advisory("gh:GHSA-test").quality_status == "rejected"


def test_review_cannot_override_license(db):
    db.insert_advisory(advisory(license_status="unknown", quality_status="review"))
    with pytest.raises(ValueError, match="lisans"):
        review_advisory(db, "gh:GHSA-test", approved=True)


@pytest.mark.parametrize("workers", [1, 3])
def test_enrichment_selects_valid_records_and_skips_completed(db, workers):
    db.insert_advisory(advisory())
    provider = GoodProvider()
    assert run_enrichment(db, provider, provider_name="test", workers=workers)["processed"] == 1
    assert len(provider.calls) == 3
    assert db.get_advisory("gh:GHSA-test").enriched_at is not None
    assert run_enrichment(db, provider, provider_name="test")["processed"] == 0
    assert len(provider.calls) == 3
    assert run_enrichment(db, provider, provider_name="test", force=True)["processed"] == 1
    assert len(provider.calls) == 6


def test_partial_enrichment_retries_only_failed_tasks(db):
    db.insert_advisory(advisory())
    provider = GoodProvider()
    provider.fail_remediation = True
    seen = []
    run_enrichment(db, provider, provider_name="test", on_progress=seen.append)
    assert "429" in seen[0]["errors"][0]
    adv = db.get_advisory("gh:GHSA-test")
    assert set(adv.enrichment_tasks) == {"translation", "qa"}
    assert adv.enriched_at is None
    assert len(db.list_errors()) == 1
    provider.fail_remediation = False
    run_enrichment(db, provider, provider_name="test")
    assert provider.calls.count("translation") == 1
    assert provider.calls.count("qa") == 1
    assert provider.calls.count("remediation") == 2
    assert db.get_advisory("gh:GHSA-test").enriched_at is not None


def test_rejected_records_are_not_enriched_even_with_force(db):
    db.insert_advisory(advisory(quality_status="rejected"))
    provider = GoodProvider()
    assert run_enrichment(db, provider, provider_name="test", force=True)["processed"] == 0
    assert provider.calls == []


def test_source_update_preserves_raw_history_and_invalidates_derivatives(db):
    connector = GitHubAdvisoriesConnector()
    raw = {
        "ghsa_id": "GHSA-test",
        "summary": "Old",
        "description": "Old text",
        "identifiers": [{"type": "CVE", "value": "CVE-2024-0001"}],
    }
    connector.fetch = Mock(return_value=FetchResult("github", [raw]))
    pipeline = Pipeline(db)
    try:
        assert pipeline.run_source("github", connector).inserted == 1
        run_enrichment(db, GoodProvider(), provider_name="test")
        review_advisory(db, "gh:GHSA-test", approved=True)
        qa_id = db.list_qa_pairs()[0].qa_id
        review_qa(db, qa_id, approved=True)
        updated = {**raw, "summary": "New", "description": "New text", "severity": "critical"}
        connector.fetch = Mock(return_value=FetchResult("github", [updated]))
        result = pipeline.run_source("github", connector)
        assert (result.inserted, result.updated, result.duplicates) == (0, 1, 0)
        assert db.get_latest_source_run("github").records_updated == 1
        adv = db.get_advisory("gh:GHSA-test")
        assert adv.description_original == "New text"
        assert adv.severity == "critical"
        assert adv.description_tr is None and adv.remediation_tr is None
        assert adv.enriched_at is None and adv.enrichment_tasks == []
        assert db.get_qa_pair(qa_id).needs_human_review
        assert db.get_qa_pair(qa_id).validation_status == "pending"
        assert db.conn.execute("SELECT COUNT(*) FROM raw_record_versions").fetchone()[0] == 2
        payload = db.conn.execute("SELECT raw_payload FROM raw_records").fetchone()[0]
        assert json.loads(payload)["summary"] == "New"
        assert pipeline.run_source("github", connector).duplicates == 1
        assert db.get_latest_source_run("github").records_updated == 0
    finally:
        connector.close()


@pytest.mark.parametrize("exporter", [export_qa_jsonl, export_qa_csv])
@pytest.mark.parametrize(
    "case",
    [
        "pending",
        "review_flag",
        "unknown_license",
        "restricted_license",
        "orphan",
        "missing_second_source",
        "review_source",
        "llm_source",
    ],
)
def test_qa_exports_fail_closed(db, tmp_path, exporter, case):
    changes = {}
    if case.endswith("_license"):
        changes["license_status"] = case.removesuffix("_license")
    if case == "review_source":
        changes["quality_status"] = "review"
    if case == "llm_source":
        changes["llm_review_required"] = True
    db.insert_advisory(advisory(**changes))
    changes = {"validation_status": "approved", "needs_human_review": False}
    if case == "pending":
        changes["validation_status"] = "pending"
    if case == "review_flag":
        changes["needs_human_review"] = True
    if case == "orphan":
        changes["source_record_ids"] = ["missing"]
    if case == "missing_second_source":
        changes["source_record_ids"] = ["gh:GHSA-test", "missing"]
    db.insert_qa_pair(qa(**changes))
    assert exporter(db, tmp_path / "safe", validation_status=None) == 0
    assert exporter(db, tmp_path / "unsafe", validation_status=None, allow_unsafe=True) == 1


def test_normal_export_does_not_trust_quality_status_alone(db, tmp_path):
    db.insert_advisory(advisory(llm_review_required=True))
    assert export_jsonl(db, tmp_path / "safe.jsonl") == 0


@pytest.mark.parametrize(
    "prefix", ["../escape", "/tmp/escape", "foo/bar", "foo\\bar", ".", "..", "", "x" * 129]
)
def test_export_prefix_cannot_escape_directory(tmp_path, prefix):
    with pytest.raises(ValueError):
        safe_export_path(tmp_path, prefix, "jsonl")


def test_export_rejects_symlink_escape(tmp_path):
    exports = tmp_path / "exports"
    exports.mkdir()
    (exports / "dataset.jsonl").symlink_to(tmp_path / "outside.jsonl")
    with pytest.raises(ValueError):
        safe_export_path(exports, "dataset", "jsonl")
    assert safe_export_path(exports, "dataset_2024-01", "csv").parent == exports


def test_cli_rejects_prefix_before_creating_output(tmp_path):
    result = CliRunner().invoke(
        app, ["export", "--output", str(tmp_path / "out"), "--prefix", "../escape"]
    )
    assert result.exit_code == 1
    assert not (tmp_path / "out").exists()


def test_legacy_database_migration_preserves_content_and_requires_review(tmp_path):
    path = tmp_path / "old.db"
    with Database(path) as old:
        old.insert_advisory(advisory(description_tr="Eski çeviri"))
        for column in ("llm_review_required", "enrichment_tasks", "enriched_at"):
            old.conn.execute(f"ALTER TABLE security_advisories DROP COLUMN {column}")
        old.conn.execute("ALTER TABLE source_runs DROP COLUMN records_updated")
        old.conn.commit()
    with Database(path) as migrated:
        adv = migrated.get_advisory("gh:GHSA-test")
        assert adv.description_tr == "Eski çeviri"
        assert adv.llm_review_required and adv.quality_status == "review"
        review_advisory(migrated, adv.record_id, approved=True)
    with Database(path) as reopened:
        assert not reopened.get_advisory("gh:GHSA-test").llm_review_required


def test_invalid_since_does_not_fetch(db):
    connector = Mock()
    with pytest.raises(ValueError):
        Pipeline(db).run_source("test", connector, since="invalid")
    connector.fetch.assert_not_called()


def test_failed_page_keeps_resume_checkpoint(db):
    connector = Mock()
    connector.fetch.return_value = FetchResult("test", [], errors=["failure"])
    Pipeline(db).run_source("test", connector, cursor="saved")
    assert db.get_latest_source_run("test").next_cursor == "saved"
    Pipeline(db).run_source("test", connector, resume=True)
    assert connector.fetch.call_args.kwargs["cursor"] == "saved"


def test_default_refresh_ignores_old_cursor(db):
    connector = Mock()
    connector.fetch.return_value = FetchResult("test", [], errors=["failed"])
    Pipeline(db).run_source("test", connector, cursor="old")
    assert db.get_latest_source_run("test").next_cursor == "old"
    connector.fetch.return_value = FetchResult("test", [])
    Pipeline(db).run_source("test", connector)
    assert connector.fetch.call_args.kwargs["cursor"] is None


def test_full_history_ignores_explicit_cursor(db):
    connector = Mock()
    connector.fetch.return_value = FetchResult("test", [])
    Pipeline(db).run_source("test", connector, cursor="old", full_history=True)
    assert connector.fetch.call_args.kwargs["cursor"] is None


@pytest.mark.parametrize("supported", ["false", "true", 1, None])
def test_qa_supported_must_be_a_boolean(supported):
    provider = GoodProvider()
    provider._chat_json = Mock(return_value={"supported": supported})
    with pytest.raises(ValueError, match="supported"):
        provider.generate_qa(advisory(), "mock")


def test_qa_rejects_nonexistent_grounding():
    provider = GoodProvider()
    provider._chat_json = Mock(
        return_value={
            "supported": True,
            "question": "Q",
            "answer": "A",
            "grounding_fields": ["imaginary_field"],
        }
    )
    with pytest.raises(ValueError, match="dayanak"):
        provider.generate_qa(advisory(), "mock")


def test_qa_identity_tracks_source_version():
    provider = GoodProvider()
    first = provider.generate_qa(advisory(raw_hash="first"), "mock")
    second = provider.generate_qa(advisory(raw_hash="second"), "mock")
    assert first.question == second.question
    assert first.qa_id != second.qa_id


def test_github_cursor_uses_next_link_not_previous():
    response = httpx.Response(
        200,
        headers={
            "Link": '<https://api.github.com/advisories?after=previous>; rel="prev", '
            '<https://api.github.com/advisories?after=next%3D%3D>; rel="next"'
        },
    )
    assert GitHubAdvisoriesConnector._next_page(response) == "next=="


def test_osv_ids_use_vulns_endpoint(monkeypatch):
    connector = OSVConnector(
        ConnectorConfig(
            "osv", "https://example.invalid/v1", filters={"cves": ["CVE-2024-0001", "GHSA-test"]}
        )
    )
    request = Mock(
        side_effect=[
            httpx.Response(200, json={"id": "CVE-2024-0001"}),
            httpx.Response(200, json={"id": "GHSA-test"}),
        ]
    )
    monkeypatch.setattr(connector, "_request_with_retry", request)
    try:
        first = connector.fetch(limit=1)
        second = connector.fetch(limit=1, cursor=first.next_cursor)
        assert first.records[0]["id"] == "CVE-2024-0001"
        assert second.records[0]["id"] == "GHSA-test"
        assert second.next_cursor is None
        assert request.call_args_list[0].args == (
            "GET",
            "https://example.invalid/v1/vulns/CVE-2024-0001",
        )
    finally:
        connector.close()


def test_osv_pagination_retains_unconsumed_records_and_empty_pages(db, monkeypatch):
    connector = OSVConnector(
        ConnectorConfig(
            "osv", "https://example.invalid/v1", filters={"package": "foo", "ecosystem": "PyPI"}
        )
    )
    tokens = []

    def request(method, url, *, json):
        token = json.get("page_token")
        tokens.append(token)
        if token is None:
            return httpx.Response(
                200,
                json={"vulns": [{"id": "a"}, {"id": "b"}, {"id": "c"}], "next_page_token": "empty"},
            )
        if token == "empty":
            return httpx.Response(200, json={"next_page_token": "last"})
        return httpx.Response(200, json={"vulns": [{"id": "d"}]})

    monkeypatch.setattr(connector, "_request_with_retry", request)
    try:
        first = Pipeline(db).run_source("osv", connector, limit=2)
        assert first.inserted == 2
        second = Pipeline(db).run_source("osv", connector, resume=True, limit=10)
        assert second.inserted == 2
        assert {a.source_id for a in db.list_advisories()} == {"a", "b", "c", "d"}
        assert tokens == [None, None, "empty", "last"]
    finally:
        connector.close()


def test_osv_missing_filters_is_reported_as_error():
    with OSVConnector() as connector:
        result = connector.fetch()
        assert result.errors and not result.records
