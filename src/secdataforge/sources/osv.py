"""OSV Vulnerability API bağlayıcısı.

Dokümantasyon: https://google.github.io/osv.dev/api/

Sorgular: POST /v1/query (CVE, GHSA veya paket/sürüm), GET /v1/vulns/{id}.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from ..config import settings
from ..schemas import LicenseStatus
from .base import BaseConnector, ConnectorConfig, FetchResult


class OSVConnector(BaseConnector):
    def __init__(self, config: ConnectorConfig | None = None) -> None:
        if config is None:
            config = ConnectorConfig(
                name="osv",
                base_url=settings.osv_base_url,
                license=None,
                license_status=LicenseStatus.unknown,
            )
        super().__init__(config)
        self._query_url = f"{config.base_url}/query"
        self._vuln_url = f"{config.base_url}/vulns"

    def fetch(self, limit: int | None = None, cursor: Any = None) -> FetchResult:
        limit = self.config.record_limit if limit is None else limit
        if limit < 1:
            raise ValueError("Kayıt limiti en az 1 olmalıdır")
        filters = self.config.filters
        queries: list[str | dict[str, Any]] = [
            *(filters.get("cves") or []),
            *(filters.get("ghsas") or []),
        ]
        if filters.get("package"):
            if not filters.get("ecosystem"):
                raise ValueError("OSV paket sorgusu için ecosystem gereklidir")
            query = {"package": {"name": filters["package"], "ecosystem": filters["ecosystem"]}}
            if filters.get("version"):
                query["version"] = filters["version"]
            queries.append(query)
        if not queries:
            return FetchResult(
                "osv", [], errors=["OSV için --cve, --ghsa veya --package ile --ecosystem belirtin"]
            )
        fingerprint = hashlib.sha256(json.dumps(queries, sort_keys=True).encode()).hexdigest()
        state = {"query": 0, "offset": 0, "page_token": None, "filters": fingerprint}
        if cursor is not None:
            decoded = json.loads(str(cursor))
            if isinstance(decoded, int):  # Eski sorgu-indeksi imleçleri
                state["query"] = decoded
            elif isinstance(decoded, dict) and decoded.get("filters") == fingerprint:
                state.update(decoded)
            else:
                raise ValueError("OSV imleci bu filtrelerle eşleşmiyor; --resume olmadan başlayın")
        idx, offset = state["query"], state["offset"]
        if type(idx) is not int or type(offset) is not int or idx < 0 or offset < 0:
            raise ValueError("Geçersiz OSV imleci")
        if idx >= len(queries):
            return FetchResult("osv", [])
        query = queries[idx]
        try:
            if isinstance(query, str):
                response = self._request_with_retry(
                    "GET", f"{self._vuln_url}/{quote(query, safe='')}"
                )
            else:
                body = dict(query)
                if state["page_token"]:
                    body["page_token"] = state["page_token"]
                response = self._request_with_retry("POST", self._query_url, json=body)
            if response.status_code != 200:
                raise RuntimeError(f"OSV HTTP {response.status_code}")
            payload = response.json()
            vulns = [payload] if isinstance(query, str) else payload.get("vulns", [])
            if not isinstance(vulns, list) or any(not isinstance(v, dict) for v in vulns):
                raise ValueError("Beklenmeyen OSV yanıtı")
            records = vulns[offset : offset + limit]
            if offset + len(records) < len(vulns):
                state["offset"] = offset + len(records)
            elif isinstance(query, dict) and payload.get("next_page_token"):
                state["page_token"] = payload["next_page_token"]
                state["offset"] = 0
            else:
                state.update(query=idx + 1, offset=0, page_token=None)
            next_cursor = (
                json.dumps(state, sort_keys=True) if state["query"] < len(queries) else None
            )
            return FetchResult("osv", records, next_cursor=next_cursor)
        except Exception as exc:
            return FetchResult("osv", [], errors=[f"OSV sorgu hatası: {exc}"], next_cursor=cursor)

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        aliases = raw.get("aliases") or []
        cve_ids: list[str] = [a for a in aliases if isinstance(a, str) and a.startswith("CVE-")]
        ghsa_ids: list[str] = [a for a in aliases if isinstance(a, str) and a.startswith("GHSA-")]
        source_id = str(raw.get("id") or "")
        if not source_id and ghsa_ids:
            source_id = ghsa_ids[0]
        if not source_id and cve_ids:
            source_id = cve_ids[0]
        if not source_id:
            # Kimlik yoksa içerik özetinden deterministik bir yedek üret
            digest = hashlib.sha256(
                json.dumps(raw, ensure_ascii=False, sort_keys=True).encode("utf-8")
            ).hexdigest()
            source_id = f"auto-{digest[:12]}"

        packages: list[str] = []
        for affected in raw.get("affected") or []:
            if not isinstance(affected, dict):
                continue
            pkg = affected.get("package") or {}
            name = pkg.get("name")
            ecosystem = pkg.get("ecosystem")
            label = f"{name}@{ecosystem}" if name and ecosystem else name or ""
            if label:
                packages.append(label)

        severity = None
        sev_list = raw.get("severity") or []
        if sev_list and isinstance(sev_list, list) and sev_list:
            first = sev_list[0]
            if isinstance(first, dict):
                severity = first.get("score") or first.get("type")

        refs: list[str] = []
        for ref in raw.get("references") or []:
            if isinstance(ref, dict) and ref.get("url"):
                refs.append(ref["url"])

        published_at = self._parse_ts(raw.get("published"))
        modified_at = self._parse_ts(raw.get("modified"))

        return {
            "record_id": f"osv:{source_id}",
            "source": "osv",
            "source_id": source_id,
            "source_url": f"https://osv.dev/vulnerability/{source_id}",
            "license": None,
            "license_status": "unknown",
            "collected_at": None,
            "published_at": published_at.isoformat() if published_at else None,
            "modified_at": modified_at.isoformat() if modified_at else None,
            "title": raw.get("summary"),
            "description_original": raw.get("details") or raw.get("summary"),
            "description_tr": None,
            "cve_ids": cve_ids or None,
            "cwe_ids": None,
            "affected_packages": packages or None,
            "severity": severity,
            "references": refs or None,
            "remediation_tr": None,
            "raw_hash": None,
            "quality_status": "pending",
            "quality_issues": None,
        }

    def enrich(self, source_id: str) -> dict[str, Any] | None:
        url = f"{self._vuln_url}/{source_id}"
        try:
            response = self._request_with_retry("GET", url)
            if response.status_code == 200:
                return response.json()
            if response.status_code == 404:
                return None
        except Exception:
            return None
        return None

    @staticmethod
    def _parse_ts(value: Any) -> datetime | None:
        if not value:
            return None
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(
                timezone.utc
            )
        except Exception:
            return None
