"""Tests for the KEV/EPSS enrichment service (network fully mocked)."""

import json

import pytest
from hinoki.http.clients import ClientConnectError, ClientResponse

from cvewatcher.config import get_settings
from cvewatcher.services import enrichment
from cvewatcher.services.enrichment import EnrichmentService


def _as_async(fn):
    async def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper


def FakeResponse(payload, status_code=200):
    return ClientResponse(
        status=status_code,
        headers={"content-type": "application/json"},
        body=json.dumps(payload).encode(),
        url="https://example.invalid/",
    )


@pytest.fixture(autouse=True)
def _enable_enrichment(monkeypatch):
    monkeypatch.setenv("CVEWATCHER_ENRICH_ENABLED", "true")
    get_settings.cache_clear()


async def test_kev_ids_parses_and_caches(monkeypatch):
    calls = {"n": 0}

    def fake_get(url, **kwargs):
        calls["n"] += 1
        return FakeResponse(
            {
                "vulnerabilities": [
                    {"cveID": "CVE-2021-1"},
                    {"cveID": "cve-2021-2"},
                    {"notACve": "x"},
                ]
            }
        )

    monkeypatch.setattr(enrichment, "_http_get", _as_async(fake_get))
    service = EnrichmentService()

    assert await service.kev_ids() == {"CVE-2021-1", "CVE-2021-2"}
    # Second call is served from cache (no extra HTTP request).
    assert await service.kev_ids() == {"CVE-2021-1", "CVE-2021-2"}
    assert calls["n"] == 1


async def test_kev_ids_degrades_to_empty_on_failure(monkeypatch):
    def boom(url, **kwargs):
        raise ClientConnectError("down")

    monkeypatch.setattr(enrichment, "_http_get", _as_async(boom))
    service = EnrichmentService()
    assert await service.kev_ids() == set()


async def test_epss_scores_parses_and_caches(monkeypatch):
    calls = {"n": 0}

    def fake_get(url, **kwargs):
        calls["n"] += 1
        return FakeResponse(
            {
                "data": [
                    {"cve": "CVE-2021-1", "epss": "0.97"},
                    {"cve": "CVE-2021-2", "epss": "0.10"},
                ]
            }
        )

    monkeypatch.setattr(enrichment, "_http_get", _as_async(fake_get))
    service = EnrichmentService()

    scores = await service.epss_scores(["CVE-2021-1", "CVE-2021-2"])
    assert scores == {"CVE-2021-1": 0.97, "CVE-2021-2": 0.10}
    # Cached: asking again does not trigger another request.
    await service.epss_scores(["CVE-2021-1"])
    assert calls["n"] == 1


async def test_enrich_adds_kev_and_epss(monkeypatch):
    def fake_get(url, **kwargs):
        if "known_exploited" in url:
            return FakeResponse({"vulnerabilities": [{"cveID": "CVE-2021-1"}]})
        return FakeResponse({"data": [{"cve": "CVE-2021-1", "epss": "0.5"}]})

    monkeypatch.setattr(enrichment, "_http_get", _as_async(fake_get))
    service = EnrichmentService()

    findings = [
        {"cve_id": "CVE-2021-1"},
        {"cve_id": "CVE-2021-2"},
    ]
    await service.enrich(findings)

    assert findings[0]["kev"] is True
    assert findings[0]["epss"] == 0.5
    assert findings[1]["kev"] is False
    assert findings[1]["epss"] is None


async def test_enrich_disabled_sets_defaults_without_network(monkeypatch):
    monkeypatch.setenv("CVEWATCHER_ENRICH_ENABLED", "false")
    get_settings.cache_clear()

    def boom(url, **kwargs):
        raise AssertionError("network must not be touched when disabled")

    monkeypatch.setattr(enrichment, "_http_get", _as_async(boom))
    service = EnrichmentService()

    findings = [{"cve_id": "CVE-2021-1"}]
    await service.enrich(findings)
    assert findings[0]["kev"] is False
    assert findings[0]["epss"] is None
