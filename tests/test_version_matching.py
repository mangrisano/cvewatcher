"""Unit tests for version-aware CVE relevance matching."""

from datetime import datetime
from types import SimpleNamespace
from uuid import uuid4

from cvewatcher.services import matching
from cvewatcher.services.monitoring import CVEMonitoringService
from cvewatcher.services.sources import NvdSource


def _service():
    # The service has no "db=None" mode any more: find_vulnerabilities reads the
    # triage status of each finding, so the tests that call it use `database`.
    return CVEMonitoringService()


def _asset(name="nginx", version=None):
    return SimpleNamespace(name=name, version=version, cpe=None)


def _cve(summary="", affected_products=None):
    return SimpleNamespace(
        summary=summary,
        affected_products=affected_products or [],
    )


def test_version_in_range_is_relevant():
    cve = _cve(
        summary="A flaw in nginx",
        affected_products=[
            {
                "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                "version_start": "1.20.0",
                "version_end": "1.25.0",
                "version_start_excluding": None,
                "version_end_including": None,
            }
        ],
    )
    assert matching.is_relevant(cve, _asset(version="1.24.0")) is True


def test_version_below_range_is_not_relevant():
    # "nginx before 1.13.6": vulnerable only for versions < 1.13.6.
    cve = _cve(
        summary="nginx before 1.13.6 has a buffer overflow",
        affected_products=[
            {
                "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                "version_start": None,
                "version_end": "1.13.6",
                "version_start_excluding": None,
                "version_end_including": None,
            }
        ],
    )
    assert matching.is_relevant(cve, _asset(version="1.24.0")) is False


def test_exact_cpe_version_match():
    cve = _cve(
        affected_products=[
            {
                "cpe": "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
                "version_start": None,
                "version_end": None,
                "version_start_excluding": None,
                "version_end_including": None,
            }
        ],
    )
    assert matching.is_relevant(cve, _asset(version="1.24.0")) is True
    assert matching.is_relevant(cve, _asset(version="1.23.0")) is False


def test_third_party_product_with_version_is_filtered_out():
    # CVE only mentions nginx in text; affected CPE is a different product.
    cve = _cve(
        summary="Pascom Cloud Phone System used in NGINX deployments",
        affected_products=[
            {
                "cpe": "cpe:2.3:a:pascom:cloud_phone_system:7.0:*:*:*:*:*:*:*",
                "version_start": None,
                "version_end": "7.20",
                "version_start_excluding": None,
                "version_end_including": None,
            }
        ],
    )
    # The CVE has CPE data but none reference nginx -> not relevant, even though
    # the summary mentions nginx. This is the Step B product-identity filter.
    assert matching.is_relevant(cve, _asset(version="1.24.0")) is False


def test_third_party_product_without_version_is_filtered_out():
    cve = _cve(
        summary="Authelia, a portal often deployed behind nginx, has a flaw",
        affected_products=[
            {
                "cpe": "cpe:2.3:a:authelia:authelia:4.0:*:*:*:*:*:*:*",
                "version_start": None,
                "version_end": "4.30",
                "version_start_excluding": None,
                "version_end_including": None,
            }
        ],
    )
    # Even without an asset version, a CVE whose CPEs are all foreign products
    # is filtered out when CPE data is present.
    assert matching.is_relevant(cve, _asset(version=None)) is False


def test_no_version_keeps_name_based_relevance():
    cve = _cve(summary="A flaw in nginx web server")
    assert matching.is_relevant(cve, _asset(version=None)) is True


def test_similar_named_product_is_not_matched():
    # "nginx_proxy_manager" is a different product and must not match "nginx".
    cve = _cve(
        summary="jc21 Nginx Proxy Manager before 2.9.17 allows XSS",
        affected_products=[
            {
                "cpe": "cpe:2.3:a:jc21:nginx_proxy_manager:2.9.0:*:*:*:*:*:*:*",
                "version_start": None,
                "version_end": "2.9.17",
                "version_start_excluding": None,
                "version_end_including": None,
            }
        ],
    )
    assert matching.is_relevant(cve, _asset(version="1.24.0")) is False


def test_unparseable_asset_version_is_not_dropped():
    cve = _cve(
        affected_products=[
            {
                "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                "version_start": "1.0.0",
                "version_end": "2.0.0",
                "version_start_excluding": None,
                "version_end_including": None,
            }
        ],
    )
    assert matching.is_relevant(cve, _asset(version="weird-build")) is True


def test_full_cpe_pads_partial_cpe():
    # A partial CPE is padded to the 13-component CPE 2.3 form NVD requires.
    assert (
        matching.full_cpe("cpe:2.3:a:f5:nginx:1.24.0")
        == "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
    )


def test_full_cpe_keeps_complete_cpe():
    full = "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
    assert matching.full_cpe(full) == full


def test_full_cpe_rejects_non_cpe_values():
    assert matching.full_cpe(None) is None
    assert matching.full_cpe("nginx 1.24.0") is None
    assert matching.full_cpe("") is None


async def test_asset_with_cpe_uses_precise_nvd_lookup(monkeypatch, database):
    # When an asset declares a CPE, NVD's cpeName filter is used directly and
    # the imprecise keyword search must NOT run.
    svc = _service()
    calls = {}

    async def fake_search(*, cpe_name=None, keyword=None, **kwargs):
        calls["cpe_name"] = cpe_name
        calls["keyword"] = keyword
        return [
            SimpleNamespace(
                cve_id="CVE-2024-7347",
                summary="nginx mp4 module issue",
                severity="HIGH",
                score=7.5,
                publish_date=datetime(2024, 8, 14),
                modified_date=datetime(2024, 8, 15),
            )
        ]

    monkeypatch.setattr(svc.sources[0].client, "search_cves", fake_search)

    asset = SimpleNamespace(
        id=uuid4(),
        name="nginx",
        version="1.24.0",
        cpe="cpe:2.3:a:f5:nginx:1.24.0",
    )
    result = await svc.find_vulnerabilities(asset)

    assert calls["cpe_name"] == "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"
    assert calls["keyword"] is None
    assert [v["cve_id"] for v in result] == ["CVE-2024-7347"]
    assert result[0]["relevance_reason"].startswith("NVD matched CPE")

    svc = _service()
    cve = _cve(
        affected_products=[
            {
                "cpe": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                "version_start": None,
                "version_end": None,
                "version_start_excluding": None,
                "version_end_including": None,
            }
        ],
    )
    assert matching.is_relevant(cve, _asset(version="1.24.0")) is True


class _FakeCpeClient:
    def __init__(self, names):
        self.names = names
        self.calls = 0

    async def find_cpe_names(self, keyword, limit=500):
        self.calls += 1
        return self.names


async def test_resolve_cpes_builds_version_injected_cpes():
    svc = NvdSource(None)
    svc.client = _FakeCpeClient(
        [
            "cpe:2.3:a:nginx:nginx:0.1.27:*:*:*:*:*:*:*",
            "cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*",
            "cpe:2.3:o:some:os:1:*:*:*:*:*:*:*",  # product mismatch -> skipped
            "cpe:2.3:a:jc21:nginx_proxy_manager:1:*:*:*:*:*:*:*",  # other product
            "cpe:2.3:a:f5:nginx:1.26.0:*:*:*:*:*:*:*",  # dup vendor/product
        ]
    )
    cpes = await svc._resolve_cpes(_asset(name="nginx", version="1.24.0"))
    # The asset version is injected and each vendor/product pair appears once.
    assert cpes == [
        "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
        "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
    ]


async def test_resolve_cpes_uses_wildcard_when_no_version():
    svc = NvdSource(None)
    svc.client = _FakeCpeClient(["cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*"])
    cpes = await svc._resolve_cpes(_asset(name="nginx", version=None))
    assert cpes == ["cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"]


async def test_resolve_cpes_matches_vendor_plus_product():
    # A display name that differs from the bare product still resolves when it
    # equals "vendor + product" (e.g. Apache HTTP Server -> apache:http_server).
    svc = NvdSource(None)
    svc.client = _FakeCpeClient(
        [
            "cpe:2.3:a:apache:http_server:2.4.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:other:http_server:1.0:*:*:*:*:*:*:*",  # vendor mismatch -> skip
        ]
    )
    cpes = await svc._resolve_cpes(_asset(name="Apache HTTP Server", version="2.4.58"))
    assert cpes == ["cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"]


async def test_resolve_cpes_includes_operating_systems():
    # Operating systems (part "o") are resolved too, preserving the part.
    svc = NvdSource(None)
    svc.client = _FakeCpeClient(["cpe:2.3:o:microsoft:windows_10:21h2:*:*:*:*:*:*:*"])
    cpes = await svc._resolve_cpes(_asset(name="windows 10", version="22h2"))
    assert cpes == ["cpe:2.3:o:microsoft:windows_10:22h2:*:*:*:*:*:*:*"]


async def test_resolve_cpes_returns_empty_when_lookup_fails():
    svc = NvdSource(None)

    class _Boom:
        async def find_cpe_names(self, *a, **k):
            raise RuntimeError("NVD down")

    svc.client = _Boom()
    assert await svc._resolve_cpes(_asset(name="nginx")) == []


async def test_nvd_skips_ecosystem_packages_without_a_cpe():
    class _Client:
        async def find_cpe_names(self, *a, **k):
            raise AssertionError("NVD must not be queried")

        async def search_cves(self, *a, **k):
            raise AssertionError("NVD must not be queried")

    package = SimpleNamespace(
        name="requests", version="2.31.0", cpe=None, ecosystem="PyPI"
    )
    result = await NvdSource(_Client()).search(package, None, None, True)
    assert result.findings == [] and not result.unavailable


async def test_nvd_still_searches_ecosystem_packages_with_a_cpe():
    searched = []

    class _Client:
        async def search_cves(self, *, cpe_name=None, **kwargs):
            searched.append(cpe_name)
            return []

    package = SimpleNamespace(
        name="django",
        version="4.2",
        cpe="cpe:2.3:a:djangoproject:django:4.2",
        ecosystem="PyPI",
    )
    await NvdSource(_Client()).search(package, None, None, True)
    assert searched == ["cpe:2.3:a:djangoproject:django:4.2:*:*:*:*:*:*:*"]


async def test_resolve_cpes_without_name_skips_lookup():
    svc = NvdSource(None)
    client = _FakeCpeClient(["cpe:2.3:a:f5:nginx:1.25.0:*:*:*:*:*:*:*"])
    svc.client = client
    assert await svc._resolve_cpes(_asset(name=None)) == []
    assert client.calls == 0


async def test_multiple_cpes_are_searched_concurrently_and_merged(database):
    # An asset resolving to several vendor CPEs is searched across all of them;
    # results are merged and deduplicated (a CVE shared by two CPEs appears once).
    svc = _service()

    def _cveobj(cve_id, severity, score):
        return SimpleNamespace(
            cve_id=cve_id,
            summary="",
            severity=severity,
            score=score,
            publish_date=None,
            modified_date=None,
        )

    class _Client:
        async def find_cpe_names(self, keyword, limit=500):
            return [
                "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*",
                "cpe:2.3:a:redhat:openssl:3.0.0:*:*:*:*:*:*:*",
            ]

        async def search_cves(self, *, cpe_name=None, **kwargs):
            if cpe_name and cpe_name.startswith("cpe:2.3:a:openssl:openssl"):
                return [
                    _cveobj("CVE-A", "HIGH", 7.5),
                    _cveobj("CVE-SHARED", "CRITICAL", 9.8),
                ]
            return [
                _cveobj("CVE-B", "MEDIUM", 5.0),
                _cveobj("CVE-SHARED", "CRITICAL", 9.8),
            ]

    svc.sources = [NvdSource(_Client())]
    asset = SimpleNamespace(id=uuid4(), name="openssl", version="3.0.0", cpe=None)
    result = await svc.find_vulnerabilities(asset)

    assert {v["cve_id"] for v in result} == {"CVE-A", "CVE-B", "CVE-SHARED"}
    assert len(result) == 3
    # KEV-first then severity: the CRITICAL CVE sorts first.
    assert result[0]["cve_id"] == "CVE-SHARED"
