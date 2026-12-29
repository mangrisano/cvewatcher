"""The CI check: ``POST /check/sbom`` and the command that calls it."""

import importlib.util
import io
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from hinoki.http.clients import ClientConnectError
from tests.test_api_tokens import _create
from tests.test_audit import _sign_in
from tests.test_sbom import _cyclonedx

import cvewatcher
from cvewatcher.apps.inventory.models import Asset, AssetCve, Cve
from cvewatcher.services import osv
from cvewatcher.services.osv import OsvClient, OsvError
from cvewatcher.utils import ratelimit

_SCRIPT = Path(cvewatcher.__file__).parent / "static/ci/check.py"
_spec = importlib.util.spec_from_file_location("cvw_check", _SCRIPT)
command = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(command)


def _advisory(osv_id, severity=None, cve=None, fixed=None, package="lodash"):
    return {
        "id": osv_id,
        "summary": f"About {osv_id}",
        "aliases": [cve] if cve else [],
        "database_specific": {"severity": severity} if severity else {},
        "affected": [
            {
                "package": {"name": package, "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"fixed": fixed}]}],
            }
        ]
        if fixed
        else [],
    }


@pytest.fixture
def osv_answers(monkeypatch):
    """OSV.dev knowing only the advisories the test puts here, by package."""
    known: dict[str, list] = {}
    calls = []

    async def post(url, json, timeout):
        calls.append(url)
        if url == osv.OSV_BATCH_URL:
            payload = {
                "results": [
                    {"vulns": [{"id": v["id"]} for v in found]} if found else {}
                    for query in json["queries"]
                    for found in [known.get(query["package"]["name"])]
                ]
            }
        else:
            payload = {"vulns": known.get(json["package"]["name"], [])}
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: payload)

    monkeypatch.setattr(osv, "_http_post", post)
    monkeypatch.setattr(ratelimit.live_lookup_rate_limiter, "max_attempts", 1000)
    return SimpleNamespace(known=known, calls=calls)


async def _check(client, token, *purls, query="", raw=None):
    body = raw if raw is not None else json.dumps(_cyclonedx(*purls)).encode()
    return await client.post(
        "/check/sbom",
        query=query,
        body=body,
        headers={"content-type": "application/json"},
        token=token,
    )


LODASH = "pkg:npm/lodash@4.17.15"


async def test_the_threshold_decides(client, osv_answers):
    osv_answers.known["lodash"] = [
        _advisory("GHSA-m", "MODERATE", "CVE-2020-1"),
        _advisory("GHSA-h", "HIGH", "CVE-2020-2", fixed="4.17.21"),
        # The same CVE again, from a source that gives no severity.
        _advisory("PYSEC-h", None, "CVE-2020-2"),
        _advisory("GHSA-x"),
    ]
    _, session = await _sign_in(client, "builder")
    token, _ = await _create(client, session)  # read-only is enough

    body = (await _check(client, token, LODASH, "pkg:npm/clean@1.0")).body
    assert (body["passed"], body["fail_on"], body["checked"]) == (False, "high", 2)
    assert body["by_severity"] == {"HIGH": 1, "MEDIUM": 1, "UNKNOWN": 1}
    first = body["vulnerabilities"][0]
    assert (first["cve_id"], first["blocking"], first["fixed_versions"]) == (
        "CVE-2020-2",
        True,
        ["4.17.21"],
    )
    # One batch, then the details of the one vulnerable package.
    assert osv_answers.calls == [osv.OSV_BATCH_URL, osv.OSV_QUERY_URL]

    outcomes = {}
    for level in ("critical", "high", "medium", "low"):
        reply = await _check(client, token, LODASH, query=f"fail_on={level}")
        outcomes[level] = sum(v["blocking"] for v in reply.body["vulnerabilities"])
        assert reply.body["passed"] is (outcomes[level] == 0)
    assert outcomes == {"critical": 0, "high": 1, "medium": 2, "low": 2}
    bad = await _check(client, token, LODASH, query="fail_on=nothing")
    assert bad.status == 422


async def test_a_malicious_package_always_fails(client, osv_answers):
    osv_answers.known["evil"] = [_advisory("MAL-2026-1")]
    _, session = await _sign_in(client, "victim")
    reply = await _check(client, session, "pkg:npm/evil@1.0", query="fail_on=critical")
    assert reply.body["passed"] is False


async def test_triage_is_respected_on_the_same_version_only(client, osv_answers):
    osv_answers.known["lodash"] = [
        _advisory("GHSA-1", "HIGH", "CVE-2020-1"),
        _advisory("GHSA-2", "HIGH", "CVE-2020-2"),
        _advisory("GHSA-3", "HIGH", "CVE-2020-3"),
    ]
    email, session = await _sign_in(client, "triager")
    _, other = await _sign_in(client, "stranger")
    await client.post(
        "/assets/",
        json={"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
        token=session,
    )
    (asset,) = await Asset.filter(user_email=email)
    for number, status in ((1, "accepted_risk"), (2, "false_positive"), (3, "fixed")):
        await Cve.acreate(id=f"CVE-2020-{number}")
        await AssetCve.acreate(
            asset_id=asset.id, cve_id=f"CVE-2020-{number}", status=status
        )

    async def found(token, purl):
        body = (await _check(client, token, purl)).body
        return [v["cve_id"] for v in body["vulnerabilities"]], body["dismissed"]

    # "Fixed" is not believed: the build still ships that version.
    assert await found(session, LODASH) == (["CVE-2020-3"], 2)
    everything = ["CVE-2020-1", "CVE-2020-2", "CVE-2020-3"]
    assert await found(session, "pkg:npm/lodash@4.17.16") == (everything, 0)
    assert await found(other, LODASH) == (everything, 0)


async def test_nothing_is_stored(client, osv_answers):
    osv_answers.known["lodash"] = [_advisory("GHSA-1", "HIGH", "CVE-2020-1")]
    _, session = await _sign_in(client, "tidy")
    assert (await _check(client, session, LODASH)).status == 200
    assert await Asset.all().acount() == 0
    assert await AssetCve.all().acount() == 0


async def test_an_osv_outage_is_not_a_clean_build(client, osv_answers, monkeypatch):
    _, session = await _sign_in(client, "unlucky")

    async def down(url, json, timeout):
        raise ClientConnectError("down")

    monkeypatch.setattr(osv, "_http_post", down)
    assert (await _check(client, session, LODASH)).status == 503


async def test_an_outage_between_the_two_steps_neither(
    client, osv_answers, monkeypatch
):
    osv_answers.known["lodash"] = [_advisory("GHSA-1", "HIGH")]
    _, session = await _sign_in(client, "halfway")

    async def fails(self, *args):
        raise OsvError("down")

    monkeypatch.setattr(OsvClient, "search", fails)
    assert (await _check(client, session, LODASH)).status == 503


async def test_what_was_not_checked_is_said(client, osv_answers):
    _, session = await _sign_in(client, "curious")
    purls = (LODASH, "pkg:npm/noversion", "pkg:deb/debian/openssl@3.0")
    body = (await _check(client, session, *purls)).body
    assert (body["passed"], body["checked"]) == (True, 1)
    assert body["unversioned"] == ["noversion"]
    assert body["unsupported"] == ["pkg:deb/debian/openssl@3.0"]
    # Nothing to check at all is an error, not a pass.
    for only in ((), purls[1:]):
        assert (await _check(client, session, *only)).status == 400


async def test_bad_requests_and_quota(client, osv_answers, monkeypatch):
    _, session = await _sign_in(client, "clumsy")
    assert (await _check(client, None, LODASH)).status == 401
    assert (await _check(client, session, raw=b"{nope")).status == 400
    too_big = b" " * (5 * 1024 * 1024 + 1)
    assert (await _check(client, session, raw=too_big)).status == 413
    # The limiter outlives a test: start from an empty one.
    limiter = ratelimit.InMemoryRateLimiter(max_attempts=1, window_seconds=3600)
    monkeypatch.setattr(ratelimit, "live_lookup_rate_limiter", limiter)
    assert (await _check(client, session, LODASH)).status == 200
    assert (await _check(client, session, LODASH)).status == 429


async def test_large_sboms_are_split_in_batches(osv_answers, monkeypatch):
    monkeypatch.setattr(osv, "BATCH_SIZE", 2)
    osv_answers.known["p4"] = [_advisory("GHSA-1")]
    packages = [("npm", f"p{i}", "1.0") for i in range(5)]
    assert await OsvClient().affected(packages) == [("npm", "p4", "1.0")]
    assert len(osv_answers.calls) == 3


async def test_a_short_batch_answer_is_an_error(monkeypatch):
    async def short(url, json, timeout):
        return SimpleNamespace(
            raise_for_status=lambda: None, json=lambda: {"results": [{}]}
        )

    monkeypatch.setattr(osv, "_http_post", short)
    with pytest.raises(OsvError):
        await OsvClient().affected([("npm", "a", "1"), ("npm", "b", "1")])


async def test_the_command_is_served(client):
    reply = await client.get("/static/ci/check.py")
    assert reply.status == 200 and reply.raw == _SCRIPT.read_bytes()


# The command, against a small server that answers what the test says.


@pytest.fixture
def server(monkeypatch, tmp_path):
    seen, answers = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen.append((self.path, self.headers["Authorization"], body))
            status, payload, headers = answers.pop(0)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode())

        def log_message(self, *args):
            pass

    http_server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http_server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{http_server.server_port}"
    monkeypatch.setenv("CVEWATCHER_URL", url + "/")
    monkeypatch.setenv("CVEWATCHER_TOKEN", "cvw_secret")
    monkeypatch.setattr(command.time, "sleep", lambda seconds: None)
    sbom = tmp_path / "sbom.json"
    sbom.write_bytes(b"{}")
    yield SimpleNamespace(
        seen=seen,
        url=url,
        sbom=str(sbom),
        answer=lambda status, payload=None, **headers: answers.append(
            (status, payload, headers)
        ),
    )
    http_server.shutdown()
    http_server.server_close()


def _result(*vulnerabilities, **values):
    return {
        "passed": not any(v["blocking"] for v in vulnerabilities),
        "fail_on": "high",
        "checked": 3,
        "dismissed": 0,
        "vulnerabilities": list(vulnerabilities),
        "unversioned": [],
        "unsupported": [],
        **values,
    }


def _found(**values):
    return {
        "package": "lodash",
        "version": "4.17.15",
        "cve_id": "CVE-2020-1",
        "severity": "HIGH",
        "summary": "Bad",
        "fixed_versions": ["4.17.21"],
        "cve_url": "https://example.com",
        "blocking": True,
        **values,
    }


def test_exit_codes_pass_and_fail(server, capsys):
    server.answer(200, _result())
    assert command.main([server.sbom]) == 0
    assert server.seen == [("/check/sbom?fail_on=high", "Bearer cvw_secret", b"{}")]
    assert "PASSED" in capsys.readouterr().out

    server.answer(200, _result(_found()))
    assert command.main([server.sbom, "--fail-on", "low"]) == 1
    out = capsys.readouterr().out
    assert "lodash 4.17.15 CVE-2020-1 fixed in 4.17.21" in out and "FAILED" in out


def test_a_short_outage_is_tried_again_a_long_one_is_an_error(server, capsys):
    server.answer(503, {"detail": "OSV.dev did not answer"})
    server.answer(200, _result())
    assert command.main([server.sbom]) == 0
    for _ in range(3):
        server.answer(503, {"detail": "OSV.dev did not answer"})
    assert command.main([server.sbom]) == 2
    assert "NOT CHECKED: OSV.dev did not answer" in capsys.readouterr().err


@pytest.mark.parametrize(
    "status, payload, message",
    [
        (401, {"detail": "x"}, "wrong, expired or revoked"),
        (400, {"detail": "The SBOM is not valid JSON"}, "not valid JSON (HTTP 400)"),
        (200, ["a proxy's page"], "does not answer like CVE Watcher"),
        (200, {"passed": True}, "unexpected answer"),
    ],
)
def test_errors_are_never_a_pass(server, capsys, status, payload, message):
    server.answer(status, payload)
    assert command.main([server.sbom]) == 2
    assert message in capsys.readouterr().err


def test_the_token_does_not_follow_a_redirect(server, capsys):
    server.answer(302, None, Location=server.url + "/elsewhere")
    assert command.main([server.sbom]) == 2
    assert len(server.seen) == 1
    assert "use the final address" in capsys.readouterr().err


def test_missing_settings_and_files(server, capsys, monkeypatch):
    assert command.main(["/no/such/sbom.json"]) == 2
    monkeypatch.delenv("CVEWATCHER_TOKEN")
    assert command.main([server.sbom]) == 2
    assert server.seen == []


def test_the_sbom_can_come_from_stdin(server, monkeypatch):
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=io.BytesIO(b"[1]")))
    server.answer(200, _result())
    assert command.main(["-"]) == 0
    assert server.seen[0][2] == b"[1]"


def test_untrusted_text_cannot_command_the_build_log(server, capsys):
    server.answer(
        200, _result(_found(summary="::set-env name=A::b\n::x\x1b[2J###vso[task]"))
    )
    command.main([server.sbom])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "##" not in out
    assert not any(line.strip().startswith("::") for line in out.splitlines())


# Updating a project after the check.

UPDATE = ["--project", "Customer portal", "--update"]


def _updated(**values):
    return {
        "imported_into": {"name": "Customer portal", "assets": 3},
        "created": 2,
        "restored": [],
        "removed": ["lodash@4.17.15"],
        **values,
    }


@pytest.mark.parametrize("found, code", [((), 0), ((_found(),), 1)])
def test_the_project_is_updated_whatever_the_check_finds(server, capsys, found, code):
    server.answer(200, _result(*found))
    server.answer(200, _updated())
    assert command.main([server.sbom, *UPDATE]) == code
    assert server.seen[1] == (
        "/assets/import-sbom?project=Customer+portal",
        "Bearer cvw_secret",
        b"{}",
    )
    assert (
        "UPDATED: project Customer portal uses 3 packages (2 added, 1 no longer used)"
        in capsys.readouterr().out
    )


def test_the_project_is_updated_when_the_check_cannot_be_made(server, capsys):
    server.answer(400, {"detail": "The SBOM lists no package that can be checked"})
    server.answer(200, _updated(created=0, removed=[]))
    assert command.main([server.sbom, *UPDATE]) == 2
    out, err = capsys.readouterr()
    assert "(nothing changed)" in out and "NOT CHECKED" in err


@pytest.mark.parametrize(
    "status, payload, message",
    [
        (403, {"detail": "x"}, "may not change assets"),
        (400, {"detail": "The project is unchanged"}, "is unchanged (HTTP 400)"),
        (200, {"imported_into": None}, "does not answer like CVE Watcher"),
        (200, {"imported_into": {}}, "unexpected answer"),
    ],
)
def test_a_project_not_updated_is_an_error(server, capsys, status, payload, message):
    server.answer(200, _result())
    server.answer(status, payload)
    assert command.main([server.sbom, *UPDATE]) == 2
    err = capsys.readouterr().err
    assert "NOT UPDATED" in err and message in err


def test_the_build_log_has_the_check_before_the_update(server):
    server.answer(200, _result())
    server.answer(403, {"detail": "x"})
    done = subprocess.run(
        [sys.executable, str(_SCRIPT), server.sbom, *UPDATE],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    assert done.returncode == 2
    assert 0 <= done.stdout.find("PASSED") < done.stdout.find("NOT UPDATED")


@pytest.mark.parametrize(
    "options", [["--update"], UPDATE[:2], ["--project", " ", "--update"]]
)
def test_a_project_is_only_updated_if_both_options_say_so(server, options):
    with pytest.raises(SystemExit) as stopped:
        command.main([server.sbom, *options])
    assert stopped.value.code == 2
    assert server.seen == []


async def test_a_token_that_only_checks_cannot_update_a_project(client, osv_answers):
    _, session = await _sign_in(client, "releaser")
    body = json.dumps(_cyclonedx(LODASH)).encode()
    for permissions, status in (
        (["sbom:check"], 403),
        (["sbom:check", "assets:write"], 200),
    ):
        token, _ = await _create(client, session, permissions=permissions)
        assert (await _check(client, token, LODASH)).status == 200
        reply = await client.post(
            "/assets/import-sbom",
            query="project=portal",
            body=body,
            headers={"content-type": "application/json"},
            token=token,
        )
        assert reply.status == status, reply.body
    # The command reads these from the real answer.
    assert command.update_report(reply.body) == (
        "UPDATED: project portal uses 1 package (1 added)"
    )
