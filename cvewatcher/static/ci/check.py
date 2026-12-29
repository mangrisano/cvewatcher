#!/usr/bin/env python3
"""Fail a build when its SBOM has known vulnerabilities, using CVE Watcher.

    CVEWATCHER_URL=https://cvw.example.com CVEWATCHER_TOKEN=cvw_... \\
        python3 check.py sbom.json --fail-on high

Needs Python 3.9 or later and nothing else. The token can be read-only.

With --project NAME --update the packages of the SBOM also become the ones that
project uses in CVE Watcher, whatever the check finds: for a release, not for
every branch. The token must then be allowed to change assets too.

Exit codes: 0 nothing at or above the severity, 1 vulnerabilities found,
2 the check, or the update, could not be made (never to be read as "no
vulnerabilities").
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlencode, urlsplit

OK, VULNERABLE, FAILED = 0, 1, 2

TIMEOUT_SECONDS = 180
# Waits before trying again when the server or OSV.dev is down for a moment.
RETRY_WAITS = (5, 15)
RETRIED_STATUSES = (502, 503, 504)


class CheckError(Exception):
    """The server could not be asked, or did not do it."""


class Forbidden(CheckError):
    """The token is valid, but may not do this."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would send the token on to wherever the redirect points."""

    def redirect_request(self, *args, **kwargs):
        return None


def request_check(url, token, sbom, fail_on, waits=RETRY_WAITS):
    result = _post(
        url, "/check/sbom?" + urlencode({"fail_on": fail_on}), token, sbom, waits
    )
    if not isinstance(result.get("passed"), bool):
        raise CheckError(f"{url} does not answer like CVE Watcher")
    return result


def request_update(url, token, sbom, project, waits=RETRY_WAITS):
    """Make the SBOM's packages the ones the project uses; safe to repeat."""
    path = "/assets/import-sbom?" + urlencode({"project": project})
    try:
        result = _post(url, path, token, sbom, waits)
    except Forbidden:
        raise CheckError(
            "the token may not change assets: use one with that permission"
        ) from None
    if not isinstance(result.get("imported_into"), dict):
        raise CheckError(f"{url} does not answer like CVE Watcher")
    return result


def _post(url, path, token, sbom, waits):
    request = urllib.request.Request(
        url.rstrip("/") + path,
        data=sbom,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "cvewatcher-check",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirect)
    for wait in (*waits, None):
        try:
            with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
                result = json.load(response)
            if not isinstance(result, dict):
                raise CheckError(f"{url} does not answer like CVE Watcher")
            return result
        except urllib.error.HTTPError as e:
            if e.code == 403:
                raise Forbidden(_http_problem(e)) from None
            problem = _http_problem(e)
            if e.code not in RETRIED_STATUSES:
                raise CheckError(problem) from None
        except ValueError:
            raise CheckError(f"{url} does not answer like CVE Watcher") from None
        except OSError as e:
            problem = f"cannot reach {url}: {getattr(e, 'reason', None) or e}"
        if wait is None:
            raise CheckError(problem)
        print(f"{clean(problem)}; trying again in {wait} s", file=sys.stderr)
        time.sleep(wait)


def _http_problem(error):
    if 300 <= error.code < 400:
        where = error.headers.get("Location", "elsewhere")
        return f"the server redirects to {where}: use the final address"
    if error.code == 401:
        return "the token is wrong, expired or revoked"
    try:
        detail = json.load(error)["detail"]
    except (ValueError, KeyError, TypeError, OSError):
        detail = error.reason
    if error.code == 429:
        seconds = error.headers.get("Retry-After", "?")
        return f"{detail} (retry in {seconds} s)"
    return f"{detail} (HTTP {error.code})"


def clean(text):
    """Text from the SBOM or an advisory, safe on one line of a build log."""
    printable = "".join(c if c.isprintable() else " " for c in str(text or ""))
    # Build systems obey "::command::" at the start of a line (report() never
    # starts one with this text) and "##[command]" or "##vso[...]" anywhere.
    while "##" in printable:
        printable = printable.replace("##", "#")
    return " ".join(printable.split())


def report(result):
    """The lines to print for a check's answer."""
    found = result["vulnerabilities"]
    blocking = [v for v in found if v["blocking"]]
    for v in blocking:
        fixed = v["fixed_versions"]
        yield clean(
            f"{v['severity']:<8} {v['package']} {v['version']}  {v['cve_id']}  "
            + (f"fixed in {fixed[0]}" if fixed else "no fix known")
        )
        yield f"  | {clean(v['summary'])[:100] or '(no summary)'}"
        yield f"  | {clean(v['cve_url'])}"
    if blocking:
        yield ""

    yield f"{result['checked']} packages checked, {len(found)} vulnerabilities"
    below = [v for v in found if not v["blocking"]]
    unknown = sum(v["severity"] == "UNKNOWN" for v in below)
    if len(below) > unknown:
        yield f"- {len(below) - unknown} below the severity that fails the build"
    if unknown:
        yield f"- {unknown} of unknown severity, which do not fail the build"
    if result["dismissed"]:
        yield (
            f"- {result['dismissed']} more left out: accepted risk or false "
            "positive in CVE Watcher"
        )
    skipped = [*result["unversioned"], *result["unsupported"]]
    if skipped:
        names = ", ".join(clean(name) for name in skipped[:5])
        more = f" and {len(skipped) - 5} more" if len(skipped) > 5 else ""
        yield f"- {len(skipped)} not checked (no version, or type): {names}{more}"

    if result["passed"]:
        yield f"PASSED: nothing of severity {result['fail_on']} or above"
    else:
        yield (
            f"FAILED: {len(blocking)} of severity {result['fail_on']} or above, "
            "or malicious"
        )


def update_report(result):
    """The line to print for an update's answer."""
    project = result["imported_into"]
    changes = [
        (result["created"], "added"),
        (len(result["restored"]), "tracked again"),
        (len(result["removed"]), "no longer used"),
    ]
    done = ", ".join(f"{count} {what}" for count, what in changes if count)
    count = project["assets"]
    return (
        f"UPDATED: project {clean(project['name'])} uses {count} "
        f"package{'' if count == 1 else 's'} ({done or 'nothing changed'})"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Fail a build when its SBOM has known vulnerabilities.",
        epilog="The token is read from CVEWATCHER_TOKEN. Exit codes: 0 passed, "
        "1 vulnerabilities found, 2 the check or the update could not be made.",
    )
    parser.add_argument("sbom", help="CycloneDX or SPDX JSON file, - for stdin")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default="high",
        help="lowest severity that fails the build (default: high)",
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("CVEWATCHER_URL"),
        help="address of CVE Watcher (default: CVEWATCHER_URL)",
    )
    parser.add_argument("--project", help="project of CVE Watcher to update")
    parser.add_argument(
        "--update",
        action="store_true",
        help="make the SBOM's packages the ones --project uses, even if the check "
        "fails; created if missing. For releases only",
    )
    args = parser.parse_args(argv)
    if args.update != bool((args.project or "").strip()):
        parser.error("--project and --update go together")

    try:
        token = os.environ.get("CVEWATCHER_TOKEN", "").strip()
        if not args.url or not token:
            raise CheckError("set CVEWATCHER_URL and CVEWATCHER_TOKEN")
        address = urlsplit(args.url)
        if address.scheme not in ("http", "https") or not address.hostname:
            raise CheckError(f"not a web address: {args.url}")
        if address.scheme == "http" and address.hostname not in (
            "localhost",
            "127.0.0.1",
            "::1",
        ):
            print("Warning: the token is sent unencrypted (http)", file=sys.stderr)
        try:
            if args.sbom == "-":
                sbom = sys.stdin.buffer.read()
            else:
                with open(args.sbom, "rb") as file:
                    sbom = file.read()
        except OSError as e:
            raise CheckError(f"cannot read {args.sbom}: {e.strerror}") from None
    except CheckError as e:
        print(f"NOT CHECKED: {clean(e)}", file=sys.stderr)
        return FAILED

    code = _check(args, token, sbom)
    # Whatever the check says: what is released is what the project uses.
    if args.update and not _update(args, token, sbom):
        return FAILED
    return code


_UNEXPECTED = "unexpected answer, download check.py again from your server"


def _check(args, token, sbom):
    try:
        result = request_check(args.url, token, sbom, args.fail_on)
        lines = list(report(result))
    except CheckError as e:
        print(f"NOT CHECKED: {clean(e)}", file=sys.stderr)
        return FAILED
    except (KeyError, TypeError, IndexError):
        print(f"NOT CHECKED: {_UNEXPECTED}", file=sys.stderr)
        return FAILED
    print("\n".join(lines), flush=True)
    return OK if result["passed"] else VULNERABLE


def _update(args, token, sbom):
    try:
        print(
            update_report(request_update(args.url, token, sbom, args.project)),
            flush=True,
        )
    except CheckError as e:
        print(f"NOT UPDATED: {clean(e)}", file=sys.stderr)
        return False
    except (KeyError, TypeError):
        print(f"NOT UPDATED: {_UNEXPECTED}", file=sys.stderr)
        return False
    return True


if __name__ == "__main__":
    # Python exits with 1 on an unexpected error: here 1 means "vulnerable".
    try:
        sys.exit(main())
    except Exception as e:
        print(f"NOT CHECKED: {clean(repr(e))}", file=sys.stderr)
        sys.exit(FAILED)
