import json

import pytest

from cvewatcher.services.sbom import MAX_COMPONENTS, SbomError, parse_purl, parse_sbom


async def _login(client, username):
    email = f"{username}@example.com"
    await client.post(
        "/auth/register",
        json={"username": username, "email": email, "password": "Password123"},
    )
    reply = await client.post(
        "/auth/login", json={"email": email, "password": "Password123"}
    )
    assert reply.status == 200, reply.body
    return reply.body["access_token"]


def _cyclonedx(*purls, project="shop"):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"name": project}},
        "components": [{"name": p.split("/")[-1], "purl": p} for p in purls],
    }


async def _import(client, document=None, token=None, raw=None):
    """POST /assets/import-sbom with a raw JSON body, as the dashboard does."""
    body = raw if raw is not None else json.dumps(document).encode()
    return await client.post(
        "/assets/import-sbom",
        body=body,
        headers={"content-type": "application/json"},
        token=token,
    )


@pytest.mark.parametrize(
    "purl, expected",
    [
        ("pkg:pypi/requests@2.31.0", ("pypi", "requests", "2.31.0")),
        ("pkg:npm/%40angular/core@17.0.1", ("npm", "@angular/core", "17.0.1")),
        ("pkg:npm/@angular/core@17.0.1", ("npm", "@angular/core", "17.0.1")),
        ("pkg:npm/@angular/core", ("npm", "@angular/core", None)),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar",
            ("maven", "org.apache.logging.log4j:log4j-core", "2.14.1"),
        ),
        (
            "pkg:golang/github.com/gorilla/mux@v1.8.0#sub",
            ("golang", "github.com/gorilla/mux", "v1.8.0"),
        ),
        ("pkg:PyPI/Django@4.2", ("pypi", "Django", "4.2")),
        ("requests==2.31.0", None),
        ("pkg:pypi/", None),
    ],
)
def test_parse_purl(purl, expected):
    assert parse_purl(purl) == expected


def test_parse_cyclonedx_maps_ecosystems_and_nested_components():
    document = _cyclonedx("pkg:pypi/flask@3.0.0", "pkg:cargo/serde@1.0.190")
    document["components"][0]["components"] = [
        {"name": "jinja2", "purl": "pkg:pypi/jinja2@3.1.2"}
    ]
    document["components"].append({"name": "libfoo"})
    document["components"].append({"name": "x", "purl": "pkg:deb/debian/curl@7.88"})

    sbom = parse_sbom(document)

    assert sbom.project == "shop"
    assert [(p.name, p.version, p.ecosystem) for p in sbom.packages] == [
        ("flask", "3.0.0", "PyPI"),
        ("jinja2", "3.1.2", "PyPI"),
        ("serde", "1.0.190", "crates.io"),
    ]
    assert sbom.unsupported == ["libfoo", "pkg:deb/debian/curl@7.88"]


def test_parse_spdx_reads_purl_external_refs():
    document = {
        "spdxVersion": "SPDX-2.3",
        "name": "api-server",
        "packages": [
            {
                "name": "lodash",
                "externalRefs": [
                    {"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:x"},
                    {
                        "referenceType": "purl",
                        "referenceLocator": "pkg:npm/lodash@4.17.20",
                    },
                ],
            },
            {"name": "api-server"},
        ],
    }
    sbom = parse_sbom(document)
    assert sbom.project == "api-server"
    assert [(p.name, p.version, p.ecosystem) for p in sbom.packages] == [
        ("lodash", "4.17.20", "npm")
    ]
    assert sbom.unsupported == ["api-server"]


def test_parse_sbom_drops_duplicate_packages():
    sbom = parse_sbom(_cyclonedx("pkg:pypi/six@1.16.0", "pkg:pypi/six@1.16.0"))
    assert len(sbom.packages) == 1


@pytest.mark.parametrize("document", [[], {"foo": "bar"}, {"bomFormat": "Other"}])
def test_parse_sbom_rejects_unknown_documents(document):
    with pytest.raises(SbomError):
        parse_sbom(document)


def test_parse_sbom_rejects_too_many_components():
    purls = [f"pkg:pypi/p{i}@1.0" for i in range(MAX_COMPONENTS + 1)]
    with pytest.raises(SbomError, match="more than"):
        parse_sbom(_cyclonedx(*purls))


async def test_import_sbom_creates_assets_and_skips_existing(client):
    token = await _login(client, "sbomuser")
    await client.post(
        "/assets/",
        json={"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"},
        token=token,
    )
    document = _cyclonedx(
        "pkg:pypi/requests@2.31.0",
        "pkg:npm/lodash@4.17.20",
        f"pkg:pypi/{'x' * 101}@1.0",
        "pkg:deb/debian/curl@7.88",
    )

    response = await _import(client, document, token)

    assert response.status == 200, response.body
    assert response.body == {
        "project": "shop",
        "imported_into": None,
        "created": 1,
        "restored": [],
        "removed": [],
        "archived": [],
        "skipped_existing": ["requests@2.31.0"],
        "skipped_invalid": [f"{'x' * 101}@1.0"],
        "unsupported": ["pkg:deb/debian/curl@7.88"],
    }
    assets = (await client.get("/assets/", token=token)).body
    lodash = next(a for a in assets if a["name"] == "lodash")
    assert lodash["ecosystem"] == "npm"
    assert lodash["description"] == "Imported from SBOM: shop"

    # Importing the same SBOM again creates nothing new.
    again = (await _import(client, document, token)).body
    assert again["created"] == 0


async def test_import_sbom_keeps_the_same_package_from_another_ecosystem(client):
    token = await _login(client, "sbomtwin")
    await client.post(
        "/assets/",
        json={"name": "debug", "version": "4.3.4", "ecosystem": "PyPI"},
        token=token,
    )
    document = _cyclonedx("pkg:npm/debug@4.3.4")
    body = (await _import(client, document, token)).body
    assert body["created"] == 1 and body["skipped_existing"] == []


async def test_imported_assets_page_without_repeats(client):
    token = await _login(client, "sbompager")
    purls = [f"pkg:pypi/page{i}@1.0" for i in range(150)]
    await _import(client, _cyclonedx(*purls), token)
    # Imported together, the assets share created_at: paging must stay stable.
    names = [
        a["name"]
        for offset in (0, 100)
        for a in (
            await client.get(
                "/assets/", query=f"limit=100&offset={offset}", token=token
            )
        ).body
    ]
    assert sorted(names) == sorted(f"page{i}" for i in range(150))


async def test_import_sbom_assets_belong_to_the_importer(client):
    alice = await _login(client, "sbomalice")
    bob = await _login(client, "sbombob")
    await _import(client, _cyclonedx("pkg:pypi/rich@13.0.0"), alice)
    assets = (await client.get("/assets/", token=bob)).body
    assert all(a["name"] != "rich" for a in assets)


async def test_import_sbom_rejects_bad_input(client):
    token = await _login(client, "sbombad")
    assert (await _import(client, token=token, raw=b"{nope")).status == 400
    assert (await _import(client, {"a": 1}, token)).status == 400
    too_big = b" " * (5 * 1024 * 1024 + 1)
    assert (await _import(client, token=token, raw=too_big)).status == 413
    assert (await _import(client, _cyclonedx())).status == 401
